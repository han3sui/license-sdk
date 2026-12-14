package license

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func generateTestKeyPair(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal pub: %v", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	return priv, pubPEM
}

func signTestBytes(t *testing.T, priv *rsa.PrivateKey, data []byte) string {
	t.Helper()
	h := sha256.Sum256(data)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

func makeSignedHTTPResponse(t *testing.T, priv *rsa.PrivateKey, payload interface{}) []byte {
	t.Helper()
	dataBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	raw, err := json.Marshal(signedResponse{
		Data:      dataBytes,
		Signature: signTestBytes(t, priv, dataBytes),
	})
	if err != nil {
		t.Fatalf("marshal signed: %v", err)
	}
	return raw
}

func makeOfflineLicBase64(t *testing.T, priv *rsa.PrivateKey, payload LicensePayload) string {
	t.Helper()
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	env, err := json.Marshal(LicenseFile{
		FormatVersion: 2,
		PayloadB64:    base64.StdEncoding.EncodeToString(rawPayload),
		Signature:     signTestBytes(t, priv, rawPayload),
	})
	if err != nil {
		t.Fatalf("marshal env: %v", err)
	}
	return base64.StdEncoding.EncodeToString(env)
}

func TestOnlineReplayProtectionAndLeaseRecovery(t *testing.T) {
	priv, pubPEM := generateTestKeyPair(t)
	tmpDir := t.TempDir()
	stateFile := filepath.Join(tmpDir, "license.json")

	var serverDown atomic.Bool
	var replayStaticNonce atomic.Bool
	var lastCapturedResp []byte
	exp := time.Now().UTC().Add(30 * 24 * time.Hour)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serverDown.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"code":503,"message":"maintenance"}`))
			return
		}
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)

		if replayStaticNonce.Load() && len(lastCapturedResp) > 0 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(lastCapturedResp)
			return
		}

		now := time.Now().UTC()
		leaseUntil := now.Add(7 * 24 * time.Hour)
		resp := VerifyResult{
			Valid:               true,
			LicenseCode:         req["license_code"],
			ProductCode:         "corp-agent-platform",
			LicenseType:         "subscription",
			ExpiresAt:           &exp,
			MaxInstances:        1,
			Features:            `{"max_users":50,"max_models":10}`,
			HardwareFingerprint: req["hardware_fingerprint"],
			Nonce:               req["nonce"],
			ServerTime:          &now,
			LeaseUntil:          &leaseUntil,
		}
		signed := makeSignedHTTPResponse(t, priv, resp)
		lastCapturedResp = signed
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(signed)
	}))
	defer srv.Close()

	// 1. 正常在线激活
	mgr := NewManager(ManagerConfig{
		StateFile:           stateFile,
		ServerURL:           srv.URL,
		PublicKey:           pubPEM,
		ExpectedProductCode: "corp-agent-platform",
		HeartbeatInterval:   1 * time.Hour,
	})
	defer mgr.Stop()

	if err := mgr.ActivateOnline("LIC-TEST-001"); err != nil {
		t.Fatalf("ActivateOnline failed: %v", err)
	}
	if !mgr.IsActivated() {
		t.Fatalf("expected activated")
	}

	// 2. 授权中心短暂不可达（503）：重建 Manager 走签名租约容灾恢复
	serverDown.Store(true)
	mgr2 := NewManager(ManagerConfig{
		StateFile:           stateFile,
		ServerURL:           srv.URL,
		PublicKey:           pubPEM,
		ExpectedProductCode: "corp-agent-platform",
		HeartbeatInterval:   1 * time.Hour,
	})
	defer mgr2.Stop()

	if !mgr2.IsActivated() {
		t.Fatalf("expected lease fallback activation during server outage, status=%+v", mgr2.Status())
	}

	// 3. 重放上次抓包的合法签名响应（nonce 不一致）：Heartbeat 必须拒绝
	serverDown.Store(false)
	replayStaticNonce.Store(true)
	c := NewClient(Config{
		LicenseCode:         "LIC-TEST-001",
		ServerURL:           srv.URL,
		PublicKey:           pubPEM,
		ExpectedProductCode: "corp-agent-platform",
		Fingerprint:         mgr.Status().Fingerprint,
	})
	if _, err := c.Heartbeat(); err == nil {
		t.Fatalf("expected replayed signed response with stale nonce to be rejected")
	}
}

func TestOfflineActivation_DoesNotCorruptExistingStateAndRejectsLegacyV1(t *testing.T) {
	priv, pubPEM := generateTestKeyPair(t)
	tmpDir := t.TempDir()
	stateFile := filepath.Join(tmpDir, "license.json")

	mgr := NewManager(ManagerConfig{
		StateFile:               stateFile,
		PublicKey:               pubPEM,
		ExpectedProductCode:     "kms-server",
		OfflineWatchdogInterval: 1 * time.Hour,
	})
	defer mgr.Stop()
	fp := mgr.Status().Fingerprint
	exp := time.Now().UTC().Add(24 * time.Hour)

	// 1. 正常离线激活
	valid := makeOfflineLicBase64(t, priv, LicensePayload{
		Code:                "LIC-OFF-V2",
		ProductCode:         "kms-server",
		LicenseType:         "trial",
		IssuedAt:            time.Now().UTC(),
		ExpiresAt:           &exp,
		HardwareFingerprint: fp,
		Features:            `{"max_documents":100}`,
	})
	if err := mgr.ActivateOffline(valid); err != nil {
		t.Fatalf("offline activate failed: %v", err)
	}

	// 2. 提交错误签名的离线文件不能破坏磁盘已有有效授权
	wrongPriv, _ := generateTestKeyPair(t)
	bad := makeOfflineLicBase64(t, wrongPriv, LicensePayload{
		Code:                "LIC-BAD",
		ProductCode:         "kms-server",
		LicenseType:         "permanent",
		IssuedAt:            time.Now().UTC(),
		HardwareFingerprint: fp,
	})
	if err := mgr.ActivateOffline(bad); err == nil {
		t.Fatalf("expected invalid signature rejected")
	}
	mgrReload := NewManager(ManagerConfig{
		StateFile:               stateFile,
		PublicKey:               pubPEM,
		ExpectedProductCode:     "kms-server",
		OfflineWatchdogInterval: 1 * time.Hour,
	})
	defer mgrReload.Stop()
	if !mgrReload.IsActivated() || mgrReload.Status().LicenseCode != "LIC-OFF-V2" {
		t.Fatalf("existing offline state was corrupted: %+v", mgrReload.Status())
	}

	// 3. 过期 trial 类型（非 subscription）必须被拒绝
	past := time.Now().UTC().Add(-1 * time.Minute)
	expiredTrial := makeOfflineLicBase64(t, priv, LicensePayload{
		Code:                "LIC-TRIAL-EXP",
		ProductCode:         "kms-server",
		LicenseType:         "trial",
		IssuedAt:            past.Add(-time.Hour),
		ExpiresAt:           &past,
		HardwareFingerprint: fp,
	})
	if err := mgrReload.ActivateOffline(expiredTrial); err == nil {
		t.Fatalf("expected expired trial license rejected")
	}

	// 4. 不再接受旧版 v1 离线格式
	legacyV1 := base64.StdEncoding.EncodeToString([]byte(`{"license":{"code":"OLD"},"signature":"abc"}`))
	if err := mgrReload.ActivateOffline(legacyV1); err == nil {
		t.Fatalf("expected legacy v1 offline format rejected")
	}
}

func TestIsActivated_RealTimeExpiryWithoutWaitingWatchdog(t *testing.T) {
	priv, pubPEM := generateTestKeyPair(t)
	tmpDir := t.TempDir()
	stateFile := filepath.Join(tmpDir, "license.json")

	mgr := NewManager(ManagerConfig{
		StateFile:               stateFile,
		PublicKey:               pubPEM,
		ExpectedProductCode:     "iot-platform",
		OfflineWatchdogInterval: 24 * time.Hour,
	})
	defer mgr.Stop()

	exp := time.Now().UTC().Add(150 * time.Millisecond)
	lic := makeOfflineLicBase64(t, priv, LicensePayload{
		Code:                "LIC-SHORT",
		ProductCode:         "iot-platform",
		LicenseType:         "subscription",
		IssuedAt:            time.Now().UTC(),
		ExpiresAt:           &exp,
		HardwareFingerprint: mgr.Status().Fingerprint,
	})
	if err := mgr.ActivateOffline(lic); err != nil {
		t.Fatalf("activate short license failed: %v", err)
	}
	if !mgr.IsActivated() {
		t.Fatalf("expected active before expiry")
	}
	time.Sleep(220 * time.Millisecond)
	if mgr.IsActivated() {
		t.Fatalf("expected IsActivated to immediately return false after ExpiresAt passed")
	}
}

func TestFallbackIDPersistence(t *testing.T) {
	tmpDir := t.TempDir()
	fb := filepath.Join(tmpDir, ".machine_id")
	id1 := loadOrCreateFallbackID(fb)
	id2 := loadOrCreateFallbackID(fb)
	if id1 == "" || id1 != id2 {
		t.Fatalf("expected stable fallback id, got id1=%q id2=%q", id1, id2)
	}
	if _, err := os.Stat(fb); err != nil {
		t.Fatalf("expected fallback file created: %v", err)
	}
}
