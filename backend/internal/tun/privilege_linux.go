//go:build linux

// SPDX-License-Identifier: MPL-2.0

package tun

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// PrivilegeInfo reports whether TUN creation can run directly or requires elevation.
type PrivilegeInfo struct {
	OS                   string `json:"os"`
	SingBoxPath          string `json:"sing_box_path,omitempty"`
	HasCapAdmin          bool   `json:"has_cap_admin"`
	IsRoot               bool   `json:"is_root"`
	ReadyWithoutPassword bool   `json:"ready_without_password"`
	CanPkexec            bool   `json:"can_pkexec"`
	Detail               string `json:"detail,omitempty"`
}

func findAdminTool(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, candidate := range []string{
		filepath.Join("/sbin", name),
		filepath.Join("/usr/sbin", name),
		filepath.Join("/usr/bin", name),
	} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

// CheckPrivilege evaluates Linux CAP_NET_ADMIN, UID 0, and pkexec availability for sing-box TUN.
func CheckPrivilege(singBoxBinary string) PrivilegeInfo {
	info := PrivilegeInfo{
		OS:          "linux",
		SingBoxPath: singBoxBinary,
		IsRoot:      os.Geteuid() == 0,
		CanPkexec:   findAdminTool("pkexec") != "",
	}
	if singBoxBinary != "" {
		if resolved, err := filepath.EvalSymlinks(singBoxBinary); err == nil {
			info.SingBoxPath = resolved
		}
		if hasRequiredTUNCaps(info.SingBoxPath) {
			info.HasCapAdmin = true
		}
	}
	info.ReadyWithoutPassword = info.IsRoot || info.HasCapAdmin
	switch {
	case info.IsRoot:
		info.Detail = "running as root"
	case info.HasCapAdmin:
		info.Detail = "sing-box has CAP_NET_ADMIN and CAP_NET_RAW"
	case info.SingBoxPath == "":
		info.Detail = "sing-box binary not configured"
	default:
		info.Detail = "CAP_NET_ADMIN / CAP_NET_RAW capability missing on sing-box"
	}
	return info
}

func readFileCapsLower(binaryPath string) string {
	if binaryPath == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(binaryPath); err == nil {
		binaryPath = resolved
	}
	getcapBin := findAdminTool("getcap")
	if getcapBin == "" {
		return ""
	}
	out, err := exec.Command(getcapBin, binaryPath).CombinedOutput()
	if err != nil {
		return ""
	}
	return strings.ToLower(string(out))
}

func outputHasEffectiveCap(lowerOutput, capName string) bool {
	if lowerOutput == "" || capName == "" {
		return false
	}
	for _, tok := range strings.Fields(lowerOutput) {
		for _, sep := range []string{"=ep", "+ep"} {
			if idx := strings.Index(tok, sep); idx > 0 {
				caps := strings.Split(tok[:idx], ",")
				for _, c := range caps {
					if strings.TrimSpace(c) == capName {
						return true
					}
				}
			}
		}
	}
	return false
}

func hasRequiredTUNCaps(binaryPath string) bool {
	lower := readFileCapsLower(binaryPath)
	return outputHasEffectiveCap(lower, "cap_net_admin") && outputHasEffectiveCap(lower, "cap_net_raw")
}

// HasMarkCapability reports whether binaryPath (or current UID 0) can apply Linux SO_MARK without sudo.
func HasMarkCapability(binaryPath string) bool {
	if os.Geteuid() == 0 {
		return true
	}
	return outputHasEffectiveCap(readFileCapsLower(binaryPath), "cap_net_admin")
}

// AuthorizeWithPkexec invokes pkexec setcap to grant CAP_NET_ADMIN, CAP_NET_RAW, and CAP_NET_BIND_SERVICE
// cleanly via the desktop Polkit prompt without persisting plaintext credentials.
func AuthorizeWithPkexec(ctx context.Context, singBoxBinary string) error {
	if strings.TrimSpace(singBoxBinary) == "" {
		return fmt.Errorf("sing-box binary path is required")
	}
	abs, err := filepath.Abs(singBoxBinary)
	if err != nil {
		return err
	}
	realPath, err := filepath.EvalSymlinks(abs)
	if err != nil {
		realPath = abs
	}
	st, err := os.Stat(realPath)
	if err != nil || st.IsDir() {
		return fmt.Errorf("sing-box binary not found at %s", realPath)
	}
	baseName := filepath.Base(realPath)
	if baseName != "sing-box" && !strings.HasPrefix(baseName, "sing-box-") {
		return fmt.Errorf("refusing to grant network capabilities to unexpected binary %q", baseName)
	}
	if strings.HasPrefix(filepath.ToSlash(realPath), "/tmp/.mount_") {
		return fmt.Errorf("cannot set capabilities on read-only AppImage mount %s; stage sing-box into a persistent directory first", realPath)
	}
	pkexecBin := findAdminTool("pkexec")
	if pkexecBin == "" {
		return fmt.Errorf("pkexec is not available in this environment")
	}
	setcapBin := findAdminTool("setcap")
	if setcapBin == "" {
		setcapBin = "setcap"
	}
	cmd := exec.CommandContext(ctx, pkexecBin, setcapBin, "cap_net_admin,cap_net_raw,cap_net_bind_service+ep", realPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("pkexec authorization failed: %s", msg)
	}
	return nil
}

func runPrivilegedCmd(ctx context.Context, sudoPassword []byte, argv ...string) error {
	if len(argv) == 0 {
		return nil
	}
	if os.Geteuid() == 0 || len(sudoPassword) == 0 {
		return exec.CommandContext(ctx, argv[0], argv[1:]...).Run()
	}
	cmd := exec.CommandContext(ctx, "sudo", append([]string{"-S", "-k", "-p", "", "--"}, argv...)...)
	buf := make([]byte, len(sudoPassword)+1)
	copy(buf, sudoPassword)
	buf[len(sudoPassword)] = '\n'
	cmd.Stdin = bytes.NewReader(buf)
	err := cmd.Run()
	for i := range buf {
		buf[i] = 0
	}
	return err
}

// CleanupStaleRoutes idempotently tears down leftover prismray0 TUN interface,
// PrismRay-owned sing-box auto_redirect nftables/pref-1 artifacts, resolvectl state,
// and iproute2 table 2178 / rule artifacts (both IPv4 and IPv6) left behind by an unclean crash.
func CleanupStaleRoutes(ctx context.Context, sudoPassword []byte) error {
	ipBin := findAdminTool("ip")
	nftBin := findAdminTool("nft")
	resolvectlBin := findAdminTool("resolvectl")

	linkExists := ipBin != "" && exec.CommandContext(ctx, ipBin, "link", "show", "prismray0").Run() == nil
	rule4Out, _ := exec.CommandContext(ctx, ipBin, "-4", "rule", "show").Output()
	rule6Out, _ := exec.CommandContext(ctx, ipBin, "-6", "rule", "show").Output()
	route4Out, _ := exec.CommandContext(ctx, ipBin, "-4", "route", "show", "table", "2178").Output()
	route6Out, _ := exec.CommandContext(ctx, ipBin, "-6", "route", "show", "table", "2178").Output()
	hasPrismRayRule := func(out []byte) bool {
		return bytes.Contains(out, []byte("2178")) ||
			bytes.Contains(out, []byte("32778:")) ||
			bytes.Contains(out, []byte("5256:")) ||
			bytes.Contains(out, []byte("5257:")) ||
			bytes.Contains(out, []byte("5258:"))
	}
	rule4Exists := ipBin != "" && (hasPrismRayRule(rule4Out) || len(bytes.TrimSpace(route4Out)) > 0)
	rule6Exists := ipBin != "" && (hasPrismRayRule(rule6Out) || len(bytes.TrimSpace(route6Out)) > 0)

	prismrayNFTStale := false
	if nftBin != "" {
		if nftOut, err := exec.CommandContext(ctx, nftBin, "list", "table", "inet", "sing-box").Output(); err == nil {
			if bytes.Contains(nftOut, []byte("prismray0")) || bytes.Contains(nftOut, []byte("0x21781")) || bytes.Contains(nftOut, []byte("0x00021781")) {
				prismrayNFTStale = true
			}
		}
	}

	if !linkExists && !rule4Exists && !rule6Exists && !prismrayNFTStale {
		return nil
	}

	if prismrayNFTStale && nftBin != "" {
		_ = runPrivilegedCmd(ctx, sudoPassword, nftBin, "delete", "table", "inet", "sing-box")
	}
	if linkExists && ipBin != "" {
		_ = runPrivilegedCmd(ctx, sudoPassword, ipBin, "link", "del", "prismray0")
	}
	if resolvectlBin != "" && (linkExists || prismrayNFTStale) {
		_ = runPrivilegedCmd(ctx, sudoPassword, resolvectlBin, "revert", "prismray0")
	}

	cleanPref1Redirect := func(flag string, ruleOut []byte) {
		if !prismrayNFTStale && !linkExists {
			return
		}
		for _, line := range strings.Split(string(ruleOut), "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(trimmed, "1:") {
				continue
			}
			fields := strings.Fields(trimmed)
			tableName := ""
			for i := 0; i < len(fields)-1; i++ {
				if fields[i] == "lookup" {
					tableName = fields[i+1]
					break
				}
			}
			if tableName == "" || tableName == "local" || tableName == "main" || tableName == "default" || tableName == "52" {
				continue
			}
			rtOut, err := exec.CommandContext(ctx, ipBin, flag, "route", "show", "table", tableName).Output()
			if err != nil {
				continue
			}
			rtStr := strings.TrimSpace(string(rtOut))
			// Only remove pref-1 redirect table created by sing-tun (contains only local 127.0.0.1 / ::1 routes).
			if rtStr != "" && (strings.Contains(rtStr, "local 127.0.0.1") || strings.Contains(rtStr, "local ::1")) {
				_ = runPrivilegedCmd(ctx, sudoPassword, ipBin, flag, "rule", "del", "pref", "1", "table", tableName)
				_ = runPrivilegedCmd(ctx, sudoPassword, ipBin, flag, "route", "flush", "table", tableName)
			}
		}
	}

	cleanFamily := func(flag string, ruleOut []byte) {
		for i := 0; i < 16; i++ {
			if err := runPrivilegedCmd(ctx, sudoPassword, ipBin, flag, "rule", "del", "table", "2178"); err != nil {
				break
			}
		}
		for i := 0; i < 4; i++ {
			if err := runPrivilegedCmd(ctx, sudoPassword, ipBin, flag, "rule", "del", "fwmark", "0x21782"); err != nil {
				break
			}
		}
		for _, pref := range []string{"5256", "5257", "5258", "5260", "5261", "5262", "7002", "32778"} {
			_ = runPrivilegedCmd(ctx, sudoPassword, ipBin, flag, "rule", "del", "pref", pref)
		}
		_ = runPrivilegedCmd(ctx, sudoPassword, ipBin, flag, "route", "flush", "table", "2178")
		cleanPref1Redirect(flag, ruleOut)
	}
	if ipBin != "" {
		if rule4Exists || prismrayNFTStale || linkExists {
			cleanFamily("-4", rule4Out)
		}
		if rule6Exists || prismrayNFTStale || linkExists {
			cleanFamily("-6", rule6Out)
		}
	}
	return nil
}

// EnsureSystemdResolvedTUN verifies that when systemd-resolved manages /etc/resolv.conf (127.0.0.53)
// and non-root setcap sing-box failed D-Bus authorization for resolvectl, PrismRay configures
// prismray0 DNS via sudoPassword if available, or returns a warning string.
func EnsureSystemdResolvedTUN(ctx context.Context, sudoPassword []byte) string {
	resolvBytes, err := os.ReadFile("/etc/resolv.conf")
	if err != nil || !bytes.Contains(resolvBytes, []byte("127.0.0.53")) {
		return ""
	}
	resolvectlBin := findAdminTool("resolvectl")
	if resolvectlBin == "" {
		return ""
	}
	stOut, stErr := exec.CommandContext(ctx, resolvectlBin, "status", "prismray0").CombinedOutput()
	if stErr != nil {
		return ""
	}
	if bytes.Contains(stOut, []byte("172.19.0.2")) {
		return ""
	}
	if os.Geteuid() == 0 || len(sudoPassword) > 0 {
		_ = runPrivilegedCmd(ctx, sudoPassword, resolvectlBin, "domain", "prismray0", "~.")
		_ = runPrivilegedCmd(ctx, sudoPassword, resolvectlBin, "default-route", "prismray0", "true")
		_ = runPrivilegedCmd(ctx, sudoPassword, resolvectlBin, "dns", "prismray0", "172.19.0.2", "fdfe:dcba:9876::2")
		return ""
	}
	return "systemd-resolved 处于活动状态且非 root setcap 进程无法写入 resolvectl；若 DNS 解析失败，请在设置中缓存 sudo 密码或切换至 TPROXY 模式"
}

// EnsureDarwinTUNDNS is a no-op on Linux.
func EnsureDarwinTUNDNS(_ context.Context, _ []byte) string {
	return ""
}

// DetectDarwinUpstreamDNS is a no-op on Linux.
func DetectDarwinUpstreamDNS(_ context.Context) string {
	return ""
}
