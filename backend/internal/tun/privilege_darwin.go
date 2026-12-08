//go:build darwin

// SPDX-License-Identifier: MPL-2.0

package tun

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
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

func hasSetuidRoot(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		resolved = path
	}
	fi, err := os.Stat(resolved)
	if err != nil || fi.IsDir() {
		return false
	}
	if fi.Mode()&os.ModeSetuid == 0 {
		return false
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Uid == 0
	}
	return false
}

// CheckPrivilege reports macOS utun privilege readiness without relying on unsafe setuid-root binaries.
func CheckPrivilege(singBoxBinary string) PrivilegeInfo {
	info := PrivilegeInfo{
		OS:          runtime.GOOS,
		SingBoxPath: singBoxBinary,
		IsRoot:      os.Geteuid() == 0,
	}
	if info.IsRoot {
		info.HasCapAdmin = true
		info.ReadyWithoutPassword = true
		info.Detail = "macOS kernel utun transparent proxy ready (running as root; intentionally does not register a System Settings VPN profile)"
		return info
	}
	if hasSetuidRoot(singBoxBinary) {
		// Legacy setuid-root sing-box is unsafe (world-executable root config reader/writer).
		// Require clearing the legacy setuid bit or using cached sudo password per session.
		if _, err := exec.LookPath("osascript"); err == nil {
			info.CanPkexec = true
		}
		info.Detail = "Detected legacy setuid-root sing-box; click Authorize to safely revoke setuid and use sudo cache for macOS utun"
		return info
	}
	info.Detail = "macOS kernel utun transparent proxy requires caching your administrator sudo password in Security settings or running as root"
	return info
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

// AuthorizeWithPkexec on macOS no longer grants world-executable setuid-root (chmod 4755).
// If a legacy setuid-root sing-box binary is present, it revokes the setuid bit safely;
// otherwise it guides callers to use cached sudo credentials for TUN sessions.
func AuthorizeWithPkexec(ctx context.Context, singBoxBinary string) error {
	if strings.TrimSpace(singBoxBinary) == "" {
		return fmt.Errorf("sing-box binary path is empty")
	}
	resolved, err := filepath.EvalSymlinks(singBoxBinary)
	if err != nil {
		resolved = singBoxBinary
	}
	if filepath.Base(resolved) != "sing-box" {
		return fmt.Errorf("refusing privilege operation on non-sing-box binary %q", filepath.Base(resolved))
	}
	if _, err := os.Stat(resolved); err != nil {
		return fmt.Errorf("sing-box binary not found: %w", err)
	}
	if hasSetuidRoot(resolved) {
		if _, err := exec.LookPath("osascript"); err != nil {
			return fmt.Errorf("osascript not available to revoke legacy setuid-root bit")
		}
		quotedPath := shellSingleQuote(resolved)
		shellCmd := fmt.Sprintf("chmod 0755 %s", quotedPath)
		appleScript := fmt.Sprintf("do shell script %q with administrator privileges", shellCmd)
		cmd := exec.CommandContext(ctx, "osascript", "-e", appleScript)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to revoke legacy setuid bit: %s", strings.TrimSpace(string(out)))
		}
		return nil
	}
	return fmt.Errorf("为防止本地提权，macOS 已禁用对 sing-box 设置 setuid root；请在设置中缓存 sudo 密码后开启 TUN")
}

// HasMarkCapability reports false on macOS (no Linux SO_MARK).
func HasMarkCapability(_ string) bool {
	return false
}

func findAdminTool(name string) string {
	for _, candidate := range []string{
		filepath.Join("/usr/sbin", name),
		filepath.Join("/usr/bin", name),
		filepath.Join("/sbin", name),
		filepath.Join("/bin", name),
	} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

func runPrivilegedScript(ctx context.Context, sudoPassword []byte, script string) error {
	if strings.TrimSpace(script) == "" {
		return nil
	}
	if os.Geteuid() == 0 {
		return exec.CommandContext(ctx, "/bin/sh", "-c", script).Run()
	}
	if len(sudoPassword) == 0 {
		return fmt.Errorf("missing sudo credentials for macOS privileged network operation")
	}
	cmd := exec.CommandContext(ctx, "sudo", "-S", "-k", "-p", "", "--", "/bin/sh", "-c", script)
	buf := make([]byte, len(sudoPassword)+1)
	copy(buf, sudoPassword)
	buf[len(sudoPassword)] = '\n'
	cmd.Stdin = bytes.NewReader(buf)
	out, err := cmd.CombinedOutput()
	for i := range buf {
		buf[i] = 0
	}
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

// CleanupStaleRoutes removes PrismRay's ephemeral macOS TUN DNS resolver entry from configd
// if present and flushes mDNSResponder cache so stopping/crashing TUN never leaves broken DNS.
func CleanupStaleRoutes(ctx context.Context, sudoPassword []byte) error {
	scutilBin := findAdminTool("scutil")
	if scutilBin == "" {
		return nil
	}
	checkCmd := exec.CommandContext(ctx, scutilBin)
	checkCmd.Stdin = strings.NewReader("show " + darwinTUNDNSServiceKey + "\nquit\n")
	out, err := checkCmd.CombinedOutput()
	if err != nil || !scutilOutputHasPrismRayTUNDNS(string(out)) {
		return nil
	}
	script := buildDarwinTUNDNSCleanupScript(scutilBin, findAdminTool("dscacheutil"), findAdminTool("killall"))
	return runPrivilegedScript(ctx, sudoPassword, script)
}

// EnsureSystemdResolvedTUN is a no-op on macOS.
func EnsureSystemdResolvedTUN(_ context.Context, _ []byte) string {
	return ""
}

// EnsureDarwinTUNDNS registers an ephemeral high-priority supplemental catch-all resolver
// (State:/Network/Service/com.prismray.tun/DNS -> 172.19.0.2) in macOS configd so mDNSResponder
// routes system DNS queries through utunX without mutating persistent Wi-Fi/Ethernet preferences.
func EnsureDarwinTUNDNS(ctx context.Context, sudoPassword []byte) string {
	scutilBin := findAdminTool("scutil")
	if scutilBin == "" {
		return "macOS TUN DNS: 未找到 scutil，无法自动配置系统 DNS 接管"
	}
	script := buildDarwinTUNDNSApplyScript(scutilBin, findAdminTool("dscacheutil"), findAdminTool("killall"))
	if err := runPrivilegedScript(ctx, sudoPassword, script); err != nil {
		return fmt.Sprintf("macOS TUN DNS 配置失败（%v），域名解析可能无法走 TUN", err)
	}
	return ""
}

// DetectDarwinUpstreamDNS inspects `scutil --dns` for a usable non-TUN IPv4 upstream nameserver.
func DetectDarwinUpstreamDNS(ctx context.Context) string {
	scutilBin := findAdminTool("scutil")
	if scutilBin == "" {
		return ""
	}
	out, err := exec.CommandContext(ctx, scutilBin, "--dns").Output()
	if err != nil {
		return ""
	}
	return parseDarwinUpstreamDNSFromScutil(string(out))
}
