package license

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

// CollectFingerprint 采集机器指纹，返回 64 字符的 hex 字符串。
func CollectFingerprint() string {
	return CollectFingerprintWithMeta("").Fingerprint
}

// CollectFingerprintWithMeta 采集机器指纹并返回来源标记。
// 优先使用宿主机稳定的系统 ID（/etc/machine-id、DMI product_uuid、Windows MachineGuid、macOS PlatformUUID）；
// 当运行在未挂载宿主机 machine-id 的容器环境时，若传入 fallbackFile，则生成并持久化一个安装唯一 ID，
// 防止同款 CPU 的所有容器退化为完全相同的指纹。
func CollectFingerprintWithMeta(fallbackFile string) FingerprintMeta {
	parts, source := collectFingerprintParts(fallbackFile)
	data := strings.Join(parts, "|")
	hash := sha256.Sum256([]byte(data))
	return FingerprintMeta{
		Fingerprint: fmt.Sprintf("%x", hash),
		Source:      source,
	}
}

func collectFingerprintParts(fallbackFile string) ([]string, string) {
	parts := []string{"os:" + runtime.GOOS, "arch:" + runtime.GOARCH}
	source := "cpu_only"

	machineID, idSource := getMachineIdentifier()
	if machineID != "" {
		parts = append(parts, "machine:"+machineID)
		source = idSource
	} else if fallbackFile != "" {
		if fbID := loadOrCreateFallbackID(fallbackFile); fbID != "" {
			parts = append(parts, "machine:"+fbID)
			source = "fallback_file"
		}
	}

	if cpuID := getCPUIdentifier(); cpuID != "" {
		parts = append(parts, "cpu:"+cpuID)
	}

	var normalized []string
	for _, p := range parts {
		v := strings.ToLower(strings.TrimSpace(p))
		v = strings.Join(strings.Fields(v), " ")
		if v != "" {
			normalized = append(normalized, v)
		}
	}
	sort.Strings(normalized)
	if len(normalized) == 0 {
		return []string{"fallback:unknown"}, "unknown"
	}
	return normalized, source
}

func loadOrCreateFallbackID(path string) string {
	raw, err := os.ReadFile(path)
	if err == nil {
		if id := strings.TrimSpace(string(raw)); id != "" {
			return id
		}
	} else if !os.IsNotExist(err) {
		// 非“文件不存在”的读取失败（如权限/I/O 错误）不再覆盖原文件，直接退化
		return ""
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	id := hex.EncodeToString(buf)
	if err := atomicWriteFile(path, []byte(id+"\n"), 0600); err != nil {
		return ""
	}
	return id
}

func getMachineIdentifier() (string, string) {
	switch runtime.GOOS {
	case "windows":
		if id := getWindowsMachineGUID(); id != "" {
			return id, "system"
		}
	case "linux":
		if id := getLinuxMachineID(); id != "" {
			return id, "system"
		}
		if id := getLinuxDMIProductUUID(); id != "" {
			return id, "dmi"
		}
	case "darwin":
		if id := getDarwinPlatformUUID(); id != "" {
			return id, "system"
		}
	}
	return "", ""
}

func getCPUIdentifier() string {
	switch runtime.GOOS {
	case "windows":
		return getWindowsCPUIdentifier()
	case "linux":
		return getLinuxCPUIdentifier()
	case "darwin":
		return getDarwinCPUIdentifier()
	default:
		return ""
	}
}

func getWindowsMachineGUID() string {
	out := runCommand(3*time.Second, "reg", "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid")
	for _, line := range splitNonEmptyLines(out) {
		if !strings.Contains(strings.ToLower(line), "machineguid") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 {
			return fields[len(fields)-1]
		}
	}
	return ""
}

func getLinuxMachineID() string {
	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(path); err == nil {
			if v := strings.TrimSpace(string(b)); v != "" {
				return v
			}
		}
	}
	return ""
}

func getLinuxDMIProductUUID() string {
	for _, path := range []string{"/sys/class/dmi/id/product_uuid", "/sys/devices/virtual/dmi/id/product_uuid"} {
		if b, err := os.ReadFile(path); err == nil {
			if v := strings.TrimSpace(string(b)); v != "" {
				return v
			}
		}
	}
	return ""
}

func getDarwinPlatformUUID() string {
	out := runCommand(3*time.Second, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	return regexFindFirst(out, `"IOPlatformUUID"\s*=\s*"([^"]+)"`)
}

func getWindowsCPUIdentifier() string {
	out := runCommand(3*time.Second, "wmic", "cpu", "get", "ProcessorId")
	id := firstUsefulLine(out, "processorid")
	if id != "" {
		return id
	}
	return runCommand(4*time.Second, "powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty ProcessorId)")
}

func getLinuxCPUIdentifier() string {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return ""
	}

	var values []string
	keys := []string{"serial", "vendor_id", "cpu family", "model", "stepping", "model name"}
	lowerData := strings.ToLower(string(b))
	for _, key := range keys {
		if val := extractKVByKey(lowerData, key); val != "" {
			values = append(values, key+"="+val)
		}
	}
	return strings.Join(values, "|")
}

func getDarwinCPUIdentifier() string {
	brand := runCommand(2*time.Second, "sysctl", "-n", "machdep.cpu.brand_string")
	signature := runCommand(2*time.Second, "sysctl", "-n", "machdep.cpu.signature")
	var values []string
	if brand != "" {
		values = append(values, "brand="+brand)
	}
	if signature != "" {
		values = append(values, "signature="+signature)
	}
	return strings.Join(values, "|")
}

func runCommand(timeout time.Duration, name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func splitNonEmptyLines(s string) []string {
	lines := strings.Split(s, "\n")
	var result []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			result = append(result, line)
		}
	}
	return result
}

func firstUsefulLine(output string, skipContains string) string {
	for _, line := range splitNonEmptyLines(output) {
		normalized := strings.ToLower(strings.TrimSpace(line))
		if skipContains != "" && strings.Contains(normalized, strings.ToLower(skipContains)) {
			continue
		}
		return line
	}
	return ""
}

func regexFindFirst(s string, pattern string) string {
	re := regexp.MustCompile(pattern)
	matches := re.FindStringSubmatch(s)
	if len(matches) < 2 {
		return ""
	}
	return strings.TrimSpace(matches[1])
}

func extractKVByKey(content string, key string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, key) || !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		return strings.TrimSpace(parts[1])
	}
	return ""
}
