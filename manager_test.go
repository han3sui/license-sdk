package license

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestOnlineDeactivate_AfterStopAndAfterHeartbeatGraceExpired(t *testing.T) {
	priv, pubPEM := generateTestKeyPair(t)
	exp := time.Now().UTC().Add(30 * 24 * time.Hour)

	var heartbeatFail atomic.Bool
	var deactivateFail atomic.Bool
	var deactivateCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		now := time.Now().UTC()
		leaseUntil := now.Add(7 * 24 * time.Hour)

		switch r.URL.Path {
		case "/api/v1/license/activate":
			signed := makeSignedHTTPResponse(t, priv, VerifyResult{
				Valid:               true,
				LicenseCode:         req["license_code"],
				ProductCode:         "corp-agent-platform",
				LicenseType:         "subscription",
				ExpiresAt:           &exp,
				MaxInstances:        1,
				HardwareFingerprint: req["hardware_fingerprint"],
				Nonce:               req["nonce"],
				ServerTime:          &now,
				LeaseUntil:          &leaseUntil,
			})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(signed)
		case "/api/v1/license/heartbeat":
			if heartbeatFail.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"code":503,"message":"outage"}`))
				return
			}
			signed := makeSignedHTTPResponse(t, priv, VerifyResult{
				Valid:               true,
				LicenseCode:         req["license_code"],
				ProductCode:         "corp-agent-platform",
				LicenseType:         "subscription",
				ExpiresAt:           &exp,
				MaxInstances:        1,
				HardwareFingerprint: req["hardware_fingerprint"],
				Nonce:               req["nonce"],
				ServerTime:          &now,
				LeaseUntil:          &leaseUntil,
			})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(signed)
		case "/api/v1/license/deactivate":
			deactivateCalls.Add(1)
			if deactivateFail.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"code":500,"message":"db down"}`))
				return
			}
			signed := makeSignedHTTPResponse(t, priv, VerifyResult{
				Valid:               false,
				LicenseCode:         req["license_code"],
				HardwareFingerprint: req["hardware_fingerprint"],
				Nonce:               req["nonce"],
				ServerTime:          &now,
			})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(signed)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 场景 1: 在线激活 -> Stop() -> Deactivate() 仍必须发起远程释放，并在远程失败时返回错误
	t.Run("after Stop", func(t *testing.T) {
		deactivateCalls.Store(0)
		deactivateFail.Store(true)
		mgr := NewManager(ManagerConfig{
			StateFile:           filepath.Join(t.TempDir(), "license.json"),
			ServerURL:           srv.URL,
			PublicKey:           pubPEM,
			ExpectedProductCode: "corp-agent-platform",
			HeartbeatInterval:   time.Hour,
		})
		if err := mgr.ActivateOnline("LIC-STOP-001"); err != nil {
			t.Fatalf("ActivateOnline failed: %v", err)
		}
		mgr.Stop()
		err := mgr.Deactivate()
		if err == nil {
			t.Fatalf("expected remote deactivation failure propagated after Stop()")
		}
		if got := deactivateCalls.Load(); got != 1 {
			t.Fatalf("expected 1 remote deactivate call after Stop(), got %d", got)
		}
	})

	// 场景 2: 在线激活 -> 心跳连续失败超宽限期清空 lastResult -> 网络恢复后 Deactivate() 仍必须远程释放
	t.Run("after heartbeat grace expired", func(t *testing.T) {
		deactivateCalls.Store(0)
		deactivateFail.Store(false)
		heartbeatFail.Store(true)

		mgr := NewManager(ManagerConfig{
			StateFile:            filepath.Join(t.TempDir(), "license.json"),
			ServerURL:            srv.URL,
			PublicKey:            pubPEM,
			ExpectedProductCode:  "corp-agent-platform",
			HeartbeatInterval:    30 * time.Millisecond,
			HeartbeatGracePeriod: 80 * time.Millisecond,
		})
		defer mgr.Stop()

		if err := mgr.ActivateOnline("LIC-GRACE-001"); err != nil {
			t.Fatalf("ActivateOnline failed: %v", err)
		}
		// 等待心跳连续失败超过宽限期触发失效回调（清空 m.lastResult）
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if !mgr.IsActivated() {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if mgr.IsActivated() {
			t.Fatalf("expected Manager deactivated after heartbeat grace period expired")
		}

		// 网络恢复，调用 Deactivate 必须仍发起远程释放
		heartbeatFail.Store(false)
		if err := mgr.Deactivate(); err != nil {
			t.Fatalf("expected Deactivate to succeed after recovery: %v", err)
		}
		if got := deactivateCalls.Load(); got != 1 {
			t.Fatalf("expected 1 remote deactivate call after grace expiry, got %d", got)
		}
	})
}
