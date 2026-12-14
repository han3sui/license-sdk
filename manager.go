package license

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type persistedState struct {
	LicenseCode string `json:"license_code"`
	ServerURL   string `json:"server_url"`
	Mode        string `json:"mode"`
}

// Manager 通用授权生命周期管理器：
// 封装状态锁、代际防误杀、离线先验签再落盘、在线重启租约容灾、心跳热续租与实时过期校验。
type Manager struct {
	cfg               ManagerConfig
	mu                sync.RWMutex
	gen               uint64
	client            *Client
	activated         bool
	inLeaseFallback   bool
	lastResult        *VerifyResult
	licenseCode       string
	lastReason        string
	fingerprintMeta   FingerprintMeta
	hostname          string
}

// NewManager 创建并初始化授权管理器（自动执行本地持久化恢复）。
func NewManager(cfg ManagerConfig) *Manager {
	if cfg.StateFile == "" {
		cfg.StateFile = filepath.Join("storage", "license.json")
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 5 * time.Minute
	}
	if cfg.HeartbeatGracePeriod <= 0 {
		cfg.HeartbeatGracePeriod = 7 * 24 * time.Hour
	}
	if cfg.OfflineWatchdogInterval <= 0 {
		cfg.OfflineWatchdogInterval = 10 * time.Minute
	}
	hostname, _ := os.Hostname()
	m := &Manager{
		cfg:             cfg,
		hostname:        hostname,
		fingerprintMeta: CollectFingerprintWithMeta(cfg.fallbackIDFile()),
	}
	if m.fingerprintMeta.Source == "fallback_file" || m.fingerprintMeta.Source == "cpu_only" {
		m.log("warn", fmt.Sprintf("License fingerprint degraded to %s (mount /etc/machine-id in Docker for stable host binding)", m.fingerprintMeta.Source))
	}
	m.tryAutoRestore()
	return m
}

func (c ManagerConfig) licFile() string        { return c.StateFile + ".lic" }
func (c ManagerConfig) leaseFile() string      { return c.StateFile + ".lease.json" }
func (c ManagerConfig) fallbackIDFile() string { return filepath.Join(filepath.Dir(c.StateFile), ".machine_id") }

func (m *Manager) log(level, msg string) {
	if m.cfg.OnLog != nil {
		m.cfg.OnLog(level, msg)
	}
}

func (m *Manager) newClient(licenseCode, serverURL, licenseFile string) *Client {
	if serverURL == "" {
		serverURL = m.cfg.ServerURL
	}
	return NewClient(Config{
		LicenseCode:             licenseCode,
		ServerURL:               serverURL,
		LicenseFile:             licenseFile,
		LeaseFile:               m.cfg.leaseFile(),
		PublicKey:               m.cfg.PublicKey,
		ExpectedProductCode:     m.cfg.ExpectedProductCode,
		Fingerprint:             m.fingerprintMeta.Fingerprint,
		FingerprintFallbackFile: m.cfg.fallbackIDFile(),
		Hostname:                m.hostname,
	})
}

func (m *Manager) tryAutoRestore() {
	data, err := os.ReadFile(m.cfg.StateFile)
	if err != nil {
		return
	}
	var stored persistedState
	if err := json.Unmarshal(data, &stored); err != nil {
		m.tryRestoreOffline()
		return
	}

	switch stored.Mode {
	case "online":
		if stored.LicenseCode == "" {
			return
		}
		serverURL := stored.ServerURL
		if serverURL == "" {
			serverURL = m.cfg.ServerURL
		}
		client := m.newClient(stored.LicenseCode, serverURL, "")
		result, err := client.Heartbeat()
		if err == nil && result.Valid {
			m.activateOnlineState(client, result, stored.LicenseCode, false)
			m.log("info", "License auto-restored (online)")
			return
		}
		// 明确被服务端拒绝（吊销/注销/未激活/过期），清除租约并不容灾
		if err == nil && result != nil && !result.Valid {
			client.ClearLease()
			m.setInactiveReason(result.Reason)
			m.log("warn", "License auto-restore rejected: "+result.Reason)
			return
		}
		if IsDeactivatedError(err) {
			client.ClearLease()
			m.setInactiveReason(err.Error())
			m.log("warn", "License auto-restore deactivated: "+err.Error())
			return
		}
		// 授权中心网络/临时故障：尝试使用服务端签名的本地租约容灾，并继续启动心跳自动重连续租
		if leaseRes, leaseErr := client.VerifyLease(); leaseErr == nil && leaseRes.Valid {
			m.activateOnlineState(client, leaseRes, stored.LicenseCode, true)
			m.log("warn", fmt.Sprintf("License auto-restored from signed lease (online verify failed: %v)", err))
			return
		}
		m.setInactiveReason(fmt.Sprintf("在线验证失败且无有效本地租约: %v", err))
		m.log("warn", fmt.Sprintf("License auto-restore failed: %v", err))
	case "offline":
		m.tryRestoreOffline()
	}
}

func (m *Manager) tryRestoreOffline() {
	licFile := m.cfg.licFile()
	if _, err := os.Stat(licFile); err != nil {
		return
	}
	client := m.newClient("", m.cfg.ServerURL, licFile)
	result, err := client.VerifyOffline()
	if err == nil && result.Valid {
		m.activateOfflineState(client, result)
		m.log("info", "License auto-restored (offline)")
		return
	}
	if result != nil && result.Reason != "" {
		m.setInactiveReason(result.Reason)
	}
}

// ActivateOnline 在线激活（先校验通过，再停止旧协程并切换状态与落盘）
func (m *Manager) ActivateOnline(licenseCode string) error {
	licenseCode = strings.TrimSpace(licenseCode)
	if licenseCode == "" {
		return fmt.Errorf("授权码不能为空")
	}
	client := m.newClient(licenseCode, m.cfg.ServerURL, "")
	result, err := client.Activate()
	if err != nil {
		return fmt.Errorf("激活失败: %w", err)
	}
	if !result.Valid {
		return fmt.Errorf("授权无效: %s", result.Reason)
	}

	if err := m.persistState("online", licenseCode); err != nil {
		return fmt.Errorf("保存授权状态失败: %w", err)
	}
	_ = os.Remove(m.cfg.licFile())
	m.activateOnlineState(client, result, licenseCode, false)
	return nil
}

// ActivateOffline 离线激活（先写入临时文件完成完整验签，通过后再原子覆盖正式文件）
func (m *Manager) ActivateOffline(fileContent string) error {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(fileContent))
	if err != nil {
		return fmt.Errorf("License 文件解码失败，请确认粘贴的是完整的 License 文件内容: %w", err)
	}
	var check json.RawMessage
	if err := json.Unmarshal(decoded, &check); err != nil {
		return fmt.Errorf("License 文件格式错误: %w", err)
	}

	dir := filepath.Dir(m.cfg.StateFile)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("创建存储目录失败: %w", err)
	}
	tmpFile, err := os.CreateTemp(dir, ".lic-verify-*")
	if err != nil {
		return fmt.Errorf("创建临时校验文件失败: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := tmpFile.Write(decoded); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("写入临时校验文件失败: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("关闭临时校验文件失败: %w", err)
	}

	// 新证书先跳过旧 TimeGuard 进行签名、指纹、产品码和有效期校验
	verifyClient := m.newClient("", m.cfg.ServerURL, tmpPath)
	result, err := verifyClient.verifyOfflineSkipTimeGuard()
	if err != nil {
		return fmt.Errorf("离线验证失败: %w", err)
	}
	if !result.Valid {
		return fmt.Errorf("授权无效: %s", result.Reason)
	}

	// 校验完全通过后，才原子替换正式 .lic 文件并持久化状态、重置旧 TimeGuard
	licFile := m.cfg.licFile()
	if err := atomicWriteFile(licFile, decoded, 0644); err != nil {
		return fmt.Errorf("保存 License 文件失败: %w", err)
	}
	if err := m.persistState("offline", ""); err != nil {
		return fmt.Errorf("保存授权状态失败: %w", err)
	}

	finalClient := m.newClient("", m.cfg.ServerURL, licFile)
	finalClient.ClearLease()
	finalClient.ResetTimeGuard()
	finalClient.updateTimeGuard(time.Now().UTC())
	m.activateOfflineState(finalClient, result)
	return nil
}

// Deactivate 注销本地与远程授权
func (m *Manager) Deactivate() error {
	m.mu.Lock()
	m.gen++
	oldClient := m.client
	m.client = nil
	m.activated = false
	m.inLeaseFallback = false
	m.lastResult = nil
	m.licenseCode = ""
	m.lastReason = ""
	m.mu.Unlock()

	if oldClient != nil {
		oldClient.StopHeartbeat()
		oldClient.StopOfflineWatchdog()
		oldClient.ResetTimeGuard()
		oldClient.ClearLease()
		_ = oldClient.Deactivate()
	}

	_ = os.Remove(m.cfg.StateFile)
	_ = os.Remove(m.cfg.licFile())
	_ = os.Remove(m.cfg.leaseFile())
	return nil
}

// IsActivated 实时判断当前是否处于有效授权状态（同步校验过期时间与容灾租约截止时间）
func (m *Manager) IsActivated() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.isActivatedLocked(time.Now().UTC())
}

func (m *Manager) isActivatedLocked(now time.Time) bool {
	if !m.activated || m.lastResult == nil {
		return false
	}
	if m.lastResult.LicenseType != "permanent" && m.lastResult.ExpiresAt != nil && m.lastResult.ExpiresAt.Before(now) {
		return false
	}
	if m.inLeaseFallback && (m.lastResult.LeaseUntil == nil || m.lastResult.LeaseUntil.Before(now)) {
		return false
	}
	return true
}

// Status 获取当前授权状态快照
func (m *Manager) Status() StatusSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()

	now := time.Now().UTC()
	snap := StatusSnapshot{
		Activated:         m.isActivatedLocked(now),
		Fingerprint:       m.fingerprintMeta.Fingerprint,
		FingerprintSource: m.fingerprintMeta.Source,
		Hostname:          m.hostname,
		Reason:            m.lastReason,
	}
	if m.lastResult != nil {
		snap.LicenseCode = m.lastResult.LicenseCode
		snap.ProductCode = m.lastResult.ProductCode
		snap.LicenseType = m.lastResult.LicenseType
		snap.ExpiresAt = m.lastResult.ExpiresAt
		snap.LeaseUntil = m.lastResult.LeaseUntil
		snap.Features = m.lastResult.Features
		snap.Mode = m.lastResult.Mode
		if !snap.Activated && snap.Reason == "" {
			if m.lastResult.LicenseType != "permanent" && m.lastResult.ExpiresAt != nil && m.lastResult.ExpiresAt.Before(now) {
				snap.Reason = "授权已过期"
			} else if m.inLeaseFallback {
				snap.Reason = "本地容灾租约已过期，请恢复与授权中心连接"
			}
		}
	}
	return snap
}

// FeaturesJSON 返回当前激活授权的原始 Features JSON（未激活时返回空串）
func (m *Manager) FeaturesJSON() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.isActivatedLocked(time.Now().UTC()) || m.lastResult == nil {
		return ""
	}
	return m.lastResult.Features
}

// Stop 释放后台协程（服务优雅退出时可调用，不注销远程实例）
func (m *Manager) Stop() {
	m.mu.Lock()
	m.gen++
	oldClient := m.client
	m.mu.Unlock()
	if oldClient != nil {
		oldClient.StopHeartbeat()
		oldClient.StopOfflineWatchdog()
	}
}

func (m *Manager) activateOnlineState(client *Client, result *VerifyResult, licenseCode string, leaseFallback bool) {
	m.mu.Lock()
	oldClient := m.client
	m.gen++
	currentGen := m.gen
	m.client = client
	m.activated = true
	m.inLeaseFallback = leaseFallback
	m.lastResult = result
	m.licenseCode = licenseCode
	m.lastReason = ""
	m.mu.Unlock()

	if oldClient != nil {
		oldClient.StopHeartbeat()
		oldClient.StopOfflineWatchdog()
	}

	client.SetOnRenewed(func(renewed *VerifyResult) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.gen != currentGen || m.client != client {
			return
		}
		m.lastResult = renewed
		m.inLeaseFallback = false
		m.activated = true
		m.lastReason = ""
	})

	client.StartHeartbeat(m.cfg.HeartbeatInterval, m.cfg.HeartbeatGracePeriod, func(reason string) {
		m.mu.Lock()
		if m.gen != currentGen || m.client != client {
			m.mu.Unlock()
			return
		}
		m.activated = false
		m.inLeaseFallback = false
		m.lastResult = nil
		m.lastReason = reason
		m.mu.Unlock()
		m.log("warn", "License remote deactivation: "+reason)
	})
}

func (m *Manager) activateOfflineState(client *Client, result *VerifyResult) {
	m.mu.Lock()
	oldClient := m.client
	m.gen++
	currentGen := m.gen
	m.client = client
	m.activated = true
	m.inLeaseFallback = false
	m.lastResult = result
	m.licenseCode = result.LicenseCode
	m.lastReason = ""
	m.mu.Unlock()

	if oldClient != nil {
		oldClient.StopHeartbeat()
		oldClient.StopOfflineWatchdog()
	}

	client.StartOfflineWatchdog(m.cfg.OfflineWatchdogInterval, func() {
		m.mu.Lock()
		if m.gen != currentGen || m.client != client {
			m.mu.Unlock()
			return
		}
		m.activated = false
		m.lastResult = nil
		m.lastReason = "离线授权已过期或检测到系统时间异常"
		m.mu.Unlock()
		m.log("warn", "License offline watchdog: authorization expired or time anomaly detected")
	})
}

func (m *Manager) setInactiveReason(reason string) {
	m.mu.Lock()
	m.activated = false
	m.inLeaseFallback = false
	m.lastReason = reason
	m.mu.Unlock()
}

func (m *Manager) persistState(mode, licenseCode string) error {
	raw, err := json.MarshalIndent(persistedState{
		LicenseCode: licenseCode,
		ServerURL:   m.cfg.ServerURL,
		Mode:        mode,
	}, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(m.cfg.StateFile, raw, 0644)
}
