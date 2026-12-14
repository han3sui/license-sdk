package license

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// VerifyLease 校验本地缓存的服务端签名租约（用于重启遇到授权中心短暂不可达时的容灾）
func (c *Client) VerifyLease() (*VerifyResult, error) {
	if c.config.LeaseFile == "" {
		return nil, fmt.Errorf("lease file not configured")
	}
	respBody, err := os.ReadFile(c.config.LeaseFile)
	if err != nil {
		return nil, err
	}
	dataBytes, err := c.verifyOnlineResponse(respBody)
	if err != nil {
		return nil, err
	}
	var result VerifyResult
	if err := json.Unmarshal(dataBytes, &result); err != nil {
		return nil, fmt.Errorf("unmarshal lease: %w", err)
	}
	if !result.Valid {
		return nil, fmt.Errorf("本地授权租约状态无效")
	}
	if result.LicenseCode != c.config.LicenseCode {
		return nil, fmt.Errorf("租约授权码不匹配")
	}
	if result.HardwareFingerprint != c.config.Fingerprint {
		return nil, fmt.Errorf("租约机器指纹不匹配")
	}
	if c.config.ExpectedProductCode != "" && result.ProductCode != c.config.ExpectedProductCode {
		return nil, fmt.Errorf("租约产品编码不匹配（期望 %s，实际 %s）", c.config.ExpectedProductCode, result.ProductCode)
	}
	now := time.Now().UTC()
	if result.LeaseUntil == nil || result.LeaseUntil.Before(now) {
		return nil, fmt.Errorf("本地授权租约已过期")
	}
	if result.LicenseType != "permanent" && result.ExpiresAt != nil && result.ExpiresAt.Before(now) {
		return nil, fmt.Errorf("授权已过期")
	}
	result.Mode = "online"
	return &result, nil
}

// ClearLease 清除本地签名租约缓存
func (c *Client) ClearLease() {
	if c.config.LeaseFile != "" {
		_ = os.Remove(c.config.LeaseFile)
	}
}

// VerifyOffline 离线验证（使用离线专用签名域，强制校验离线必填字段与全类型过期时间）
func (c *Client) VerifyOffline() (*VerifyResult, error) {
	return c.verifyOfflineInternal(true)
}

func (c *Client) verifyOfflineSkipTimeGuard() (*VerifyResult, error) {
	return c.verifyOfflineInternal(false)
}

func (c *Client) verifyOfflineInternal(enforceTimeGuard bool) (*VerifyResult, error) {
	now := time.Now().UTC()
	if enforceTimeGuard {
		if err := c.checkTimeGuard(now); err != nil {
			return &VerifyResult{Valid: false, Reason: err.Error(), Mode: "offline"}, nil
		}
	}

	data, err := os.ReadFile(c.config.LicenseFile)
	if err != nil {
		return nil, fmt.Errorf("read license file: %w", err)
	}

	var env LicenseFile
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("parse license file: %w", err)
	}
	if env.FormatVersion != 2 || env.PayloadB64 == "" || env.Signature == "" {
		return nil, fmt.Errorf("不支持的 License 文件格式，请使用新版授权中心重新签发")
	}
	payloadBytes, err := base64.StdEncoding.DecodeString(env.PayloadB64)
	if err != nil {
		return nil, fmt.Errorf("decode license payload: %w", err)
	}
	if err := verifySignature(SignDomainOffline, payloadBytes, env.Signature, c.config.PublicKey); err != nil {
		return &VerifyResult{Valid: false, Reason: "签名验证失败: " + err.Error(), Mode: "offline"}, nil
	}

	var payload LicensePayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, fmt.Errorf("parse license payload: %w", err)
	}
	if strings.TrimSpace(payload.Code) == "" || payload.IssuedAt.IsZero() {
		return &VerifyResult{Valid: false, Reason: "离线证书缺少必要字段（授权码或签发时间）", Mode: "offline"}, nil
	}

	result := &VerifyResult{
		LicenseCode:         payload.Code,
		ProductCode:         payload.ProductCode,
		LicenseType:         payload.LicenseType,
		ExpiresAt:           payload.ExpiresAt,
		MaxInstances:        payload.MaxInstances,
		Features:            payload.Features,
		HardwareFingerprint: payload.HardwareFingerprint,
		Mode:                "offline",
	}

	if c.config.ExpectedProductCode != "" && payload.ProductCode != c.config.ExpectedProductCode {
		result.Valid = false
		result.Reason = fmt.Sprintf("产品编码不匹配（期望 %s，实际 %s）", c.config.ExpectedProductCode, payload.ProductCode)
		return result, nil
	}
	if payload.LicenseType != "permanent" && payload.ExpiresAt != nil && payload.ExpiresAt.Before(now) {
		result.Valid = false
		result.Reason = "授权已过期"
		if enforceTimeGuard {
			c.updateTimeGuard(now)
		}
		return result, nil
	}
	if payload.HardwareFingerprint != "" && payload.HardwareFingerprint != c.config.Fingerprint {
		result.Valid = false
		result.Reason = "机器指纹不匹配"
		return result, nil
	}

	result.Valid = true
	if enforceTimeGuard {
		c.updateTimeGuard(now)
	}
	return result, nil
}
