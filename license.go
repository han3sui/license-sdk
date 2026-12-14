package license

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

// transientError 标记可容灾的临时通信错误（网络 I/O 失败、超时或 HTTP 5xx/429）。
type transientError struct{ err error }

func (e transientError) Error() string { return e.err.Error() }
func (e transientError) Unwrap() error { return e.err }

func isTransientError(err error) bool {
	var te transientError
	return errors.As(err, &te)
}

// Client License SDK 客户端（纯 v2 防重放协议：activate / heartbeat / deactivate）
type Client struct {
	config            Config
	fingerprintSource string
	httpClient        *http.Client
	hbCancel          context.CancelFunc
	watchdogCh        chan struct{}
	mu                sync.Mutex
	running           bool
	watchdogOn        bool
	onRenewed         func(res *VerifyResult)
	onLeaseWriteErr   func(err error)
	lastHeartbeatOK   time.Time
}

// NewClient 创建 License 客户端
func NewClient(config Config) *Client {
	if config.HTTPTimeout == 0 {
		config.HTTPTimeout = 30 * time.Second
	}
	if config.MaxClockSkew == 0 {
		config.MaxClockSkew = 15 * time.Minute
	}
	fpSource := "configured"
	if config.Fingerprint == "" {
		meta := CollectFingerprintWithMeta(config.FingerprintFallbackFile)
		config.Fingerprint = meta.Fingerprint
		fpSource = meta.Source
	}
	if config.Hostname == "" {
		config.Hostname, _ = os.Hostname()
	}
	if config.TimeGuardFile == "" && config.LicenseFile != "" {
		config.TimeGuardFile = config.LicenseFile + ".tg"
	}

	return &Client{
		config:            config,
		fingerprintSource: fpSource,
		httpClient:        &http.Client{Timeout: config.HTTPTimeout},
		watchdogCh:        make(chan struct{}),
	}
}

// Activate 在线激活并返回完整验证结果（同步落盘服务端签名租约）
func (c *Client) Activate() (*VerifyResult, error) {
	if c.config.ServerURL == "" {
		return nil, fmt.Errorf("ServerURL is required for activation")
	}
	nonce, err := generateNonce()
	if err != nil {
		return nil, err
	}
	reqBody := map[string]string{
		"license_code":         c.config.LicenseCode,
		"hardware_fingerprint": c.config.Fingerprint,
		"hostname":             c.config.Hostname,
		"ip_address":           getLocalIP(),
		"os_info":              c.GetOSInfo(),
		"public_key":           c.config.PublicKey,
		"nonce":                nonce,
	}
	return c.callOnline(context.Background(), "/api/v1/license/activate", reqBody, nonce, "activation failed", true)
}

// Heartbeat 执行一次在线心跳校验与续租（同时用于启动恢复与定时保活）
func (c *Client) Heartbeat() (*VerifyResult, error) {
	return c.heartbeatContext(context.Background())
}

func (c *Client) heartbeatContext(ctx context.Context) (*VerifyResult, error) {
	if c.config.ServerURL == "" {
		return nil, fmt.Errorf("ServerURL is required for heartbeat")
	}
	nonce, err := generateNonce()
	if err != nil {
		return nil, err
	}
	reqBody := map[string]string{
		"license_code":         c.config.LicenseCode,
		"hardware_fingerprint": c.config.Fingerprint,
		"public_key":           c.config.PublicKey,
		"nonce":                nonce,
	}
	return c.callOnline(ctx, "/api/v1/license/heartbeat", reqBody, nonce, "heartbeat failed", true)
}

// Deactivate 注销实例（校验服务端签名响应中的 nonce 与绑定信息，并清除本地租约）
func (c *Client) Deactivate() error {
	c.ClearLease()
	if c.config.ServerURL == "" {
		return fmt.Errorf("ServerURL is required for deactivation")
	}
	nonce, err := generateNonce()
	if err != nil {
		return err
	}
	reqBody := map[string]string{
		"license_code":         c.config.LicenseCode,
		"hardware_fingerprint": c.config.Fingerprint,
		"public_key":           c.config.PublicKey,
		"nonce":                nonce,
	}
	_, err = c.callOnline(context.Background(), "/api/v1/license/deactivate", reqBody, nonce, "deactivation failed", false)
	return err
}

// GetFingerprint 获取当前客户端的机器指纹
func (c *Client) GetFingerprint() string { return c.config.Fingerprint }

// GetFingerprintSource 获取机器指纹采集来源
func (c *Client) GetFingerprintSource() string { return c.fingerprintSource }

// GetHostname 获取当前客户端的主机名
func (c *Client) GetHostname() string { return c.config.Hostname }

// GetOSInfo 获取操作系统信息
func (c *Client) GetOSInfo() string {
	if c.config.OSInfo != "" {
		return c.config.OSInfo
	}
	return runtime.GOOS + "/" + runtime.GOARCH
}

// SetOnRenewed 注册心跳续租成功回调（热更新配额与租约时间）
func (c *Client) SetOnRenewed(fn func(res *VerifyResult)) {
	c.mu.Lock()
	c.onRenewed = fn
	c.mu.Unlock()
}

// SetOnLeaseWriteError 注册租约持久化失败回调（用于日志告警）
func (c *Client) SetOnLeaseWriteError(fn func(err error)) {
	c.mu.Lock()
	c.onLeaseWriteErr = fn
	c.mu.Unlock()
}

// StartHeartbeat 启动后台心跳（绑定可取消 context，停止时立即取消在途请求，防止旧协程覆写/误删新租约）
func (c *Client) StartHeartbeat(interval, gracePeriod time.Duration, onDeactivated func(reason string)) {
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return
	}
	hbCtx, hbCancel := context.WithCancel(context.Background())
	c.running = true
	c.hbCancel = hbCancel
	c.lastHeartbeatOK = time.Now()
	c.mu.Unlock()

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				res, err := c.heartbeatContext(hbCtx)
				if hbCtx.Err() != nil {
					return
				}
				if err != nil {
					if IsDeactivatedError(err) {
						c.ClearLease()
						c.setHeartbeatRunning(false)
						if onDeactivated != nil {
							onDeactivated(err.Error())
						}
						return
					}
					if gracePeriod > 0 && time.Since(c.getLastHeartbeatOK()) > gracePeriod {
						c.setHeartbeatRunning(false)
						if onDeactivated != nil {
							onDeactivated("心跳连续失败超过宽限期，授权已失效")
						}
						return
					}
					continue
				}
				if res == nil || !res.Valid {
					reason := "授权已失效"
					if res != nil && res.Reason != "" {
						reason = res.Reason
					}
					c.ClearLease()
					c.setHeartbeatRunning(false)
					if onDeactivated != nil {
						onDeactivated(reason)
					}
					return
				}
				c.setLastHeartbeatOK(time.Now())
				c.mu.Lock()
				renewCb := c.onRenewed
				c.mu.Unlock()
				if renewCb != nil {
					renewCb(res)
				}
			case <-hbCtx.Done():
				return
			}
		}
	}()
}

// StopHeartbeat 停止心跳并取消在途请求
func (c *Client) StopHeartbeat() {
	c.mu.Lock()
	cancel := c.hbCancel
	c.hbCancel = nil
	c.running = false
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// StartOfflineWatchdog 启动离线授权定时检查
func (c *Client) StartOfflineWatchdog(interval time.Duration, onExpired func()) {
	c.mu.Lock()
	if c.watchdogOn {
		c.mu.Unlock()
		return
	}
	c.watchdogOn = true
	watchdogCh := make(chan struct{})
	c.watchdogCh = watchdogCh
	c.mu.Unlock()

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				result, err := c.VerifyOffline()
				if err != nil || !result.Valid {
					if onExpired != nil {
						onExpired()
					}
				}
			case <-watchdogCh:
				return
			}
		}
	}()
}

// StopOfflineWatchdog 停止离线定时检查
func (c *Client) StopOfflineWatchdog() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.watchdogOn {
		close(c.watchdogCh)
		c.watchdogOn = false
	}
}

// Shutdown 优雅关闭（停止心跳 + 停止 watchdog + 注销实例）
func (c *Client) Shutdown(ctx context.Context) error {
	c.StopHeartbeat()
	c.StopOfflineWatchdog()
	return c.Deactivate()
}

// IsDeactivatedError 判断错误是否为服务端明确吊销/注销/未激活
func IsDeactivatedError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "DEACTIVATED:")
}

func (c *Client) callOnline(ctx context.Context, path string, reqBody interface{}, expectedNonce, errPrefix string, persistLease bool) (*VerifyResult, error) {
	respBody, err := c.postJSON(ctx, path, reqBody, errPrefix)
	if err != nil {
		return nil, err
	}
	dataBytes, err := c.verifyOnlineResponse(respBody)
	if err != nil {
		return nil, err
	}
	var res VerifyResult
	if err := json.Unmarshal(dataBytes, &res); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}
	if err := c.validateOnlineClaims(&res, expectedNonce); err != nil {
		return nil, err
	}
	res.Mode = "online"
	if persistLease && res.Valid && c.config.LeaseFile != "" && ctx.Err() == nil {
		if writeErr := atomicWriteFile(c.config.LeaseFile, respBody, 0600); writeErr != nil {
			c.mu.Lock()
			cb := c.onLeaseWriteErr
			c.mu.Unlock()
			if cb != nil {
				cb(writeErr)
			}
		}
	}
	return &res, nil
}

func (c *Client) postJSON(ctx context.Context, path string, payload interface{}, errPrefix string) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	url := strings.TrimRight(c.config.ServerURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, transientError{err: fmt.Errorf("http request failed: %w", err)}
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, transientError{err: fmt.Errorf("read response: %w", err)}
	}
	if resp.StatusCode != http.StatusOK {
		apiErr := parseAPIError(errPrefix, respBody)
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return nil, transientError{err: apiErr}
		}
		return nil, apiErr
	}
	return respBody, nil
}

func (c *Client) validateOnlineClaims(res *VerifyResult, expectedNonce string) error {
	if res.LicenseCode != c.config.LicenseCode {
		return fmt.Errorf("响应授权码与当前配置不匹配")
	}
	if res.Nonce != expectedNonce {
		return fmt.Errorf("响应 nonce 校验失败，疑似重放攻击")
	}
	if res.HardwareFingerprint != c.config.Fingerprint {
		return fmt.Errorf("响应机器指纹与本机不匹配")
	}
	if c.config.ExpectedProductCode != "" && res.Valid && res.ProductCode != c.config.ExpectedProductCode {
		return fmt.Errorf("响应产品编码不匹配（期望 %s，实际 %s）", c.config.ExpectedProductCode, res.ProductCode)
	}
	if res.ServerTime == nil {
		return fmt.Errorf("响应缺少服务端签名时间戳")
	}
	skew := time.Since(*res.ServerTime)
	if skew < 0 {
		skew = -skew
	}
	if skew > c.config.MaxClockSkew {
		return fmt.Errorf("响应时间戳偏差过大（%v），疑似重放或本机时钟错误", skew.Round(time.Second))
	}
	if res.Valid && res.LicenseType != "permanent" && res.ExpiresAt != nil && res.ExpiresAt.Before(*res.ServerTime) {
		return fmt.Errorf("授权已过期")
	}
	return nil
}

func (c *Client) verifyOnlineResponse(respBody []byte) (json.RawMessage, error) {
	if c.config.PublicKey == "" {
		return nil, fmt.Errorf("PublicKey 未配置，无法验证服务端响应签名")
	}
	var signed signedResponse
	if err := json.Unmarshal(respBody, &signed); err != nil {
		return nil, fmt.Errorf("解析签名响应失败: %w", err)
	}
	if signed.Signature == "" {
		return nil, fmt.Errorf("服务端响应缺少签名，可能为伪造服务")
	}
	if err := verifySignature(SignDomainOnline, signed.Data, signed.Signature, c.config.PublicKey); err != nil {
		return nil, fmt.Errorf("响应签名验证失败，数据可能被篡改: %w", err)
	}
	return signed.Data, nil
}

func (c *Client) setHeartbeatRunning(v bool) {
	c.mu.Lock()
	c.running = v
	c.mu.Unlock()
}

func (c *Client) getLastHeartbeatOK() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastHeartbeatOK
}

func (c *Client) setLastHeartbeatOK(t time.Time) {
	c.mu.Lock()
	c.lastHeartbeatOK = t
	c.mu.Unlock()
}

func parseAPIError(prefix string, body []byte) error {
	var errResp apiResponse
	if err := json.Unmarshal(body, &errResp); err == nil && errResp.Message != "" {
		return fmt.Errorf("%s: %s", prefix, errResp.Message)
	}
	return fmt.Errorf("%s: %s", prefix, string(body))
}

func getLocalIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() && ipnet.IP.To4() != nil {
			return ipnet.IP.String()
		}
	}
	return ""
}
