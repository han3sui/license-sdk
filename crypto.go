package license

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	// SignDomainOnline / SignDomainOffline 与 license-core 保持一致的签名域隔离前缀，
	// 防止同一产品公钥下在线响应与离线证书互换冒用。
	SignDomainOnline  = "license:v2:online:"
	SignDomainOffline = "license:v2:offline:"
)

func generateNonce() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func verifySignature(domain string, data []byte, signatureBase64, publicKeyPEM string) error {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return fmt.Errorf("无法解析PEM格式公钥")
	}

	pubInterface, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("解析公钥失败: %w", err)
	}

	publicKey, ok := pubInterface.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("不是RSA公钥")
	}

	signature, err := base64.StdEncoding.DecodeString(signatureBase64)
	if err != nil {
		return fmt.Errorf("解码签名失败: %w", err)
	}

	h := sha256.New()
	if domain != "" {
		_, _ = h.Write([]byte(domain))
	}
	_, _ = h.Write(data)
	return rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, h.Sum(nil), signature)
}

// atomicWriteFile 先写同目录临时文件再原子重命名，避免写入中断损坏正式授权文件。
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-lic-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// ---------- TimeGuard: 离线时间回调检测 ----------

type timeGuardData struct {
	LastVerifyAt time.Time `json:"last_verify_at"`
}

func (c *Client) checkTimeGuard(now time.Time) error {
	if c.config.TimeGuardFile == "" {
		return nil
	}
	data, err := os.ReadFile(c.config.TimeGuardFile)
	if err != nil {
		return nil
	}
	var guard timeGuardData
	if err := json.Unmarshal(data, &guard); err != nil {
		return nil
	}
	if !guard.LastVerifyAt.IsZero() && now.Before(guard.LastVerifyAt.Add(-10*time.Minute)) {
		return fmt.Errorf("检测到系统时间异常（当前时间早于上次验证时间），请校正系统时钟")
	}
	return nil
}

func (c *Client) updateTimeGuard(now time.Time) {
	if c.config.TimeGuardFile == "" {
		return
	}
	guard := timeGuardData{LastVerifyAt: now.UTC()}
	data, err := json.Marshal(guard)
	if err != nil {
		return
	}
	_ = atomicWriteFile(c.config.TimeGuardFile, data, 0644)
}

// ResetTimeGuard 重置时间守卫（新离线激活验证通过或注销时调用）
func (c *Client) ResetTimeGuard() {
	if c.config.TimeGuardFile != "" {
		_ = os.Remove(c.config.TimeGuardFile)
	}
}
