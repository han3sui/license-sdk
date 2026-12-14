package license

import (
	"encoding/json"
	"time"
)

// apiResponse 服务端错误响应的通用结构
type apiResponse struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

// signedResponse 带签名的响应（对应服务端 SignedResponse）
type signedResponse struct {
	Data      json.RawMessage `json:"data"`
	Signature string          `json:"signature"`
}

// Config SDK 客户端配置
type Config struct {
	LicenseCode         string // 授权码
	ServerURL           string // 在线验证服务地址（如 https://license.example.com）
	LicenseFile         string // 离线 License 文件路径
	LeaseFile           string // 在线签名租约缓存路径（用于重启遇网络抖动容灾）
	PublicKey           string // RSA 公钥（PEM 格式），必须硬编码到产品二进制中
	ExpectedProductCode string // 期望的产品编码（非空时强校验 product_code 一致）

	TimeGuardFile           string // 时间守卫文件路径（默认与 LicenseFile 同目录）
	FingerprintFallbackFile string // 容器缺失系统 machine-id 时的持久化回退 ID 文件路径

	Fingerprint string // 机器指纹（为空时自动采集）
	Hostname    string // 主机名（为空时自动获取）
	OSInfo      string // 操作系统信息

	HTTPTimeout  time.Duration // HTTP 请求超时，默认 30s
	MaxClockSkew time.Duration // 在线响应 server_time 允许的最大时钟偏差，默认 15m
}

// VerifyResult 统一授权验证结果（覆盖在线激活、心跳续租、本地租约容灾与离线验签）
type VerifyResult struct {
	Valid               bool       `json:"valid"`
	LicenseCode         string     `json:"license_code"`
	ProductCode         string     `json:"product_code"`
	LicenseType         string     `json:"license_type"`
	ExpiresAt           *time.Time `json:"expires_at"`
	MaxInstances        int        `json:"max_instances"`
	Features            string     `json:"features"`
	Reason              string     `json:"reason"`
	Mode                string     `json:"mode"` // online / offline
	HardwareFingerprint string     `json:"hardware_fingerprint,omitempty"`
	Nonce               string     `json:"nonce,omitempty"`
	ServerTime          *time.Time `json:"server_time,omitempty"`
	LeaseUntil          *time.Time `json:"lease_until,omitempty"`
}

// LicenseFile 离线 License 文件结构（原始字节验签格式）
type LicenseFile struct {
	FormatVersion int    `json:"format_version"`
	PayloadB64    string `json:"payload_b64"`
	Signature     string `json:"signature"`
}

// LicensePayload License 文件中的授权数据
type LicensePayload struct {
	Code                string     `json:"code"`
	ProductCode         string     `json:"product_code"`
	CustomerName        string     `json:"customer_name"`
	LicenseType         string     `json:"license_type"`
	IssuedAt            time.Time  `json:"issued_at"`
	ExpiresAt           *time.Time `json:"expires_at"`
	MaxInstances        int        `json:"max_instances"`
	HardwareFingerprint string     `json:"hardware_fingerprint,omitempty"`
	Features            string     `json:"features,omitempty"`
}

// FingerprintMeta 指纹采集结果与来源
type FingerprintMeta struct {
	Fingerprint string
	Source      string // system / dmi / fallback_file / cpu_only
}

// ManagerConfig 通用授权管理器配置
type ManagerConfig struct {
	StateFile               string        // 状态文件路径，默认 storage/license.json
	ServerURL               string        // 默认授权中心地址
	PublicKey               string        // 硬编码可信 RSA 公钥
	ExpectedProductCode     string        // 期望的产品编码
	HeartbeatInterval       time.Duration // 默认 5m
	HeartbeatGracePeriod    time.Duration // 默认 7d
	OfflineWatchdogInterval time.Duration // 默认 10m
	OnLog                   func(level, msg string)
}

// StatusSnapshot 统一授权状态快照
type StatusSnapshot struct {
	Activated         bool
	LicenseCode       string
	ProductCode       string
	LicenseType       string
	ExpiresAt         *time.Time
	LeaseUntil        *time.Time
	Features          string
	Mode              string
	Fingerprint       string
	FingerprintSource string
	Hostname          string
	Reason            string
}
