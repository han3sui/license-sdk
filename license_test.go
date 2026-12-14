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
	"strings"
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

func signTestBytes(t *testing.T, priv *rsa.PrivateKey, domain string, data []byte) string {
	t.Helper()
	h := sha256.New()
	if domain != "" {
		h.Write([]byte(domain))
	}
	h.Write(data)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h.Sum(nil))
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
		Signature: signTestBytes(t, priv, SignDomainOnline, dataBytes),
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
		Signature:     signTestBytes(t, priv, SignDomainOffline, rawPayload),
	})
	if err != nil {
		t.Fatalf("marshal env: %v", err)
	}
	return base64.StdEncoding.EncodeToString(env)
}

func TestOnlineReplayProtectionLeaseRecoveryAndDomainSeparation(t *testing.T) {
	priv, pubPEM := generateTestKeyPair(t)
	tmpDir := t.TempDir()
	stateFile := filepath.Join(tmpDir, "license.json")

	var serverDown atomic.Bool
	var replayStaticNonce atomic.Bool
	var returnValidFalse atomic.Bool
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
		valid := !returnValidFalse.Load()
		resp := VerifyResult{
			Valid:               valid,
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
		if !valid {
			resp.Reason = "授权已停用"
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

	// 2. 域分离严格验证：完全合法的离线 LicensePayload 用在线域签名必须被拒，用离线域签名必须通过
	completePayload := LicensePayload{
		Code:                "LIC-DOMAIN-TEST",
		ProductCode:         "corp-agent-platform",
		LicenseType:         "permanent",
		IssuedAt:            time.Now().UTC(),
		HardwareFingerprint: mgr.Status().Fingerprint,
	}
	completeRaw, _ := json.Marshal(completePayload)
	onlineSignedEnv, _ := json.Marshal(LicenseFile{
		FormatVersion: 2,
		PayloadB64:    base64.StdEncoding.EncodeToString(completeRaw),
		Signature:     signTestBytes(t, priv, SignDomainOnline, completeRaw),
	})
	if err := mgr.ActivateOffline(base64.StdEncoding.EncodeToString(onlineSignedEnv)); err == nil {
		t.Fatalf("expected payload signed with SignDomainOnline rejected by ActivateOffline")
	}
	// 同时验证直接重包装抓包的在线响应也会被拒
	var captured signedResponse
	if err := json.Unmarshal(lastCapturedResp, &captured); err != nil {
		t.Fatalf("unmarshal captured: %v", err)
	}
	launderedEnv, _ := json.Marshal(LicenseFile{
		FormatVersion: 2,
		PayloadB64:    base64.StdEncoding.EncodeToString(captured.Data),
		Signature:     captured.Signature,
	})
	if err := mgr.ActivateOffline(base64.StdEncoding.EncodeToString(launderedEnv)); err == nil {
		t.Fatalf("expected online signed response rejected as offline certificate (domain separation)")
	}

	// 3. 授权中心 503 维护：重建 Manager 走签名租约容灾恢复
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
		t.Fatalf("expected lease fallback activation during 503 outage, status=%+v", mgr2.Status())
	}

	// 4. 重放上次抓包响应（nonce 校验失败）：重建 Manager 不得走租约容灾！
	serverDown.Store(false)
	replayStaticNonce.Store(true)
	mgrReplay := NewManager(ManagerConfig{
		StateFile:           stateFile,
		ServerURL:           srv.URL,
		PublicKey:           pubPEM,
		ExpectedProductCode: "corp-agent-platform",
		HeartbeatInterval:   1 * time.Hour,
	})
	defer mgrReplay.Stop()
	if mgrReplay.IsActivated() {
		t.Fatalf("expected Manager NOT to recover via lease when nonce verification fails")
	}

	// 5. 定时心跳返回 HTTP 200 但 valid=false 时必须立刻下线
	replayStaticNonce.Store(false)
	returnValidFalse.Store(false)
	mgrHB := NewManager(ManagerConfig{
		StateFile:           stateFile,
		ServerURL:           srv.URL,
		PublicKey:           pubPEM,
		ExpectedProductCode: "corp-agent-platform",
		HeartbeatInterval:   40 * time.Millisecond,
	})
	defer mgrHB.Stop()
	if err := mgrHB.ActivateOnline("LIC-TEST-001"); err != nil {
		t.Fatalf("reactivate for heartbeat test: %v", err)
	}
	returnValidFalse.Store(true)
	time.Sleep(150 * time.Millisecond)
	if mgrHB.IsActivated() {
		t.Fatalf("expected Manager deactivated when heartbeat returns valid=false")
	}
}

func TestOfflineActivation_NoTempTGLeakAndStateProtected(t *testing.T) {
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

	// 1. 正常离线激活，并确认无 .lic-verify-*.tg 残留文件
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
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".lic-verify-") {
			t.Fatalf("unexpected leftover temp file: %s", e.Name())
		}
	}

	// 2. 分别验证单独缺少 Code、单独缺少 IssuedAt 的离线证书均被拒绝
	missingCode := makeOfflineLicBase64(t, priv, LicensePayload{
		ProductCode:         "kms-server",
		LicenseType:         "permanent",
		IssuedAt:            time.Now().UTC(),
		HardwareFingerprint: fp,
	})
	if err := mgr.ActivateOffline(missingCode); err == nil {
		t.Fatalf("expected offline cert missing Code rejected")
	}
	missingIssuedAt := makeOfflineLicBase64(t, priv, LicensePayload{
		Code:                "LIC-NO-ISSUED-AT",
		ProductCode:         "kms-server",
		LicenseType:         "permanent",
		HardwareFingerprint: fp,
	})
	if err := mgr.ActivateOffline(missingIssuedAt); err == nil {
		t.Fatalf("expected offline cert missing IssuedAt rejected")
	}

	// 3. 提交错误签名的离线文件不能破坏磁盘已有有效授权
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
	// 4. 离线注销即使配置了 ServerURL 也不得发起远程 HTTP 调用
	var remoteCalls atomic.Int32
	fakeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remoteCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer fakeServer.Close()

	mgrReload := NewManager(ManagerConfig{
		StateFile:               stateFile,
		ServerURL:               fakeServer.URL,
		PublicKey:               pubPEM,
		ExpectedProductCode:     "kms-server",
		OfflineWatchdogInterval: 1 * time.Hour,
	})
	defer mgrReload.Stop()
	if !mgrReload.IsActivated() || mgrReload.Status().LicenseCode != "LIC-OFF-V2" {
		t.Fatalf("existing offline state was corrupted: %+v", mgrReload.Status())
	}
	if err := mgrReload.Deactivate(); err != nil {
		t.Fatalf("offline deactivate should succeed locally without remote call: %v", err)
	}
	if got := remoteCalls.Load(); got != 0 {
		t.Fatalf("expected 0 remote HTTP calls on offline deactivate, got %d", got)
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
