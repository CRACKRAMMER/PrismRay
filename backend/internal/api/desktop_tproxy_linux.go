// SPDX-License-Identifier: MPL-2.0

//go:build linux

package api

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	authservice "github.com/CRACKRAMMER/PrismRay/backend/internal/auth"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/tun"
)

const (
	desktopTProxySettingKey = "desktop.tproxy.config"
	desktopTProxyTableName  = "prismray_tproxy"
)

var (
	desktopTProxyToolsCheckFn = defaultDesktopTProxyToolsAvailable
	desktopTProxyRunPrivFn    = defaultDesktopTProxyRunPrivileged
)

func defaultDesktopTProxyToolsAvailable() bool {
	if _, err := exec.LookPath("nft"); err != nil {
		return false
	}
	if _, err := exec.LookPath("ip"); err != nil {
		return false
	}
	return true
}

func defaultDesktopTProxyConfig(tunStack string) RouterTProxyConfig {
	mode := "tun-mixed"
	switch strings.ToLower(strings.TrimSpace(tunStack)) {
	case "system":
		mode = "tun-system"
	case "gvisor":
		mode = "tun-gvisor"
	case "mixed":
		mode = "tun-mixed"
	}
	return RouterTProxyConfig{
		Enabled:        false,
		Mode:           mode,
		LanIface:       "",
		LanSubnet:      "",
		BypassStartIP:  "",
		BypassEndIP:    "",
		BypassSrcCIDRs: []string{},
		ExtraBypassSrc: []string{},
		ExtraBypassDst: []string{},
		TProxyListen:   "127.0.0.1",
		TProxyPort:     12345,
		DNSEnabled:     true,
		DNSListen:      "127.0.0.1",
		DNSPort:        0,
		FWMark:         "0x2178",
		OutboundMark:   255,
		RouteTable:     2179,
		RoutePref:      5255,
		DisableHWNAT:   false,
	}
}

func (s *Server) isLinuxDesktopTProxyMode() bool {
	if s.mode == authservice.ModeAndroid {
		return false
	}
	if isOpenWrtHostFn() || routerTProxyScriptOverride != "" {
		return false
	}
	return desktopTProxyToolsCheckFn()
}

func (s *Server) loadDesktopTProxyConfig() RouterTProxyConfig {
	rs := s.runtimeState()
	cfg := defaultDesktopTProxyConfig(rs.tunStack)
	if s.store != nil {
		var stored RouterTProxyConfig
		if found, err := s.store.GetSetting(desktopTProxySettingKey, &stored); err == nil && found {
			cfg = stored
		}
	}
	cfg.Mode = normalizeRouterTransparentMode(cfg.Mode)
	if cfg.TProxyListen == "" {
		cfg.TProxyListen = "127.0.0.1"
	}
	if cfg.TProxyPort < 1 || cfg.TProxyPort > 65535 {
		cfg.TProxyPort = 12345
	}
	if !fwmarkHexPattern.MatchString(strings.TrimSpace(cfg.FWMark)) {
		cfg.FWMark = "0x2178"
	}
	if cfg.OutboundMark == 0 || cfg.OutboundMark > 0x7fffffff {
		cfg.OutboundMark = 255
	}
	if cfg.RouteTable < 1 || cfg.RouteTable > 65000 {
		cfg.RouteTable = 2179
	}
	if cfg.RoutePref < 100 || cfg.RoutePref > 32760 {
		cfg.RoutePref = 5255
	}
	if cfg.ExtraBypassDst == nil {
		cfg.ExtraBypassDst = []string{}
	}
	if cfg.ExtraBypassSrc == nil {
		cfg.ExtraBypassSrc = []string{}
	}
	if cfg.BypassSrcCIDRs == nil {
		cfg.BypassSrcCIDRs = []string{}
	}
	// Keep Enabled/Mode synchronized with live TUN state if TUN was toggled directly via /api/tun.
	if rs.tunEnabled && !s.desktopTProxyMounted.Load() {
		cfg.Enabled = true
		cfg.Mode = "tun-" + normalizeDesktopTUNStack(rs.tunStack)
	} else if s.desktopTProxyMounted.Load() {
		cfg.Enabled = true
		cfg.Mode = "tproxy"
	}
	return cfg
}

func normalizeDesktopTUNStack(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "system":
		return "system"
	case "gvisor":
		return "gvisor"
	default:
		return "mixed"
	}
}

func (s *Server) validateDesktopTProxyConfig(cfg *RouterTProxyConfig) error {
	cfg.Mode = normalizeRouterTransparentMode(cfg.Mode)
	switch cfg.Mode {
	case "tproxy", "tun-system", "tun-gvisor", "tun-mixed":
	default:
		return fmt.Errorf("透明代理模式仅支持 tproxy、tun-system、tun-gvisor 或 tun-mixed")
	}
	if cfg.Mode != "tproxy" {
		if !routerTunDeviceCheckFn() {
			return fmt.Errorf("当前内核未就绪 /dev/net/tun 设备，无法启用 TUN 模式")
		}
		if cfg.Mode == "tun-gvisor" || cfg.Mode == "tun-mixed" {
			sbPath := strings.TrimSpace(s.SingBoxBinary())
			if executableFile(sbPath) {
				meta := detectCoreMeta(sbPath)
				if meta.TagsKnown && !meta.HasGvisor {
					return fmt.Errorf("当前 sing-box 核心未编入 gVisor 协议栈，请切换为 TPROXY 或 TUN (system)")
				}
			}
		}
	}
	cfg.TProxyListen = strings.TrimSpace(cfg.TProxyListen)
	if cfg.TProxyListen == "" {
		cfg.TProxyListen = "127.0.0.1"
	}
	if cfg.TProxyListen != "127.0.0.1" {
		return fmt.Errorf("桌面端本机 TPROXY 仅允许监听 127.0.0.1")
	}
	if cfg.TProxyPort == 0 {
		cfg.TProxyPort = 12345
	}
	if cfg.TProxyPort < 1024 || cfg.TProxyPort > 65535 {
		return fmt.Errorf("TPROXY 端口必须在 1024–65535 之间")
	}
	if live := s.configSnapshot(); live != nil {
		if cfg.TProxyPort == live.Server.Port || cfg.TProxyPort == live.SingBox.MixedPort || cfg.TProxyPort == live.SingBox.ClashAPIPort {
			return fmt.Errorf("TPROXY 端口 %d 与控制面/Mixed/Clash API 端口冲突", cfg.TProxyPort)
		}
	}
	dstCIDRs, err := normalizeIPv4CIDRList(cfg.ExtraBypassDst, "自定义绕过目标网段")
	if err != nil {
		return err
	}
	cfg.ExtraBypassDst = dstCIDRs
	cfg.ExtraBypassSrc = []string{}
	cfg.BypassSrcCIDRs = []string{}

	cfg.FWMark = strings.ToLower(strings.TrimSpace(cfg.FWMark))
	if cfg.FWMark == "" {
		cfg.FWMark = "0x2178"
	}
	if !fwmarkHexPattern.MatchString(cfg.FWMark) {
		return fmt.Errorf("无效的 fwmark 十六进制值：%q", cfg.FWMark)
	}
	if cfg.OutboundMark == 0 {
		cfg.OutboundMark = 255
	}
	if cfg.OutboundMark > 0x7fffffff {
		return fmt.Errorf("无效的出站防环路标记：%d", cfg.OutboundMark)
	}
	if cfg.RouteTable == 0 {
		cfg.RouteTable = 2179
	}
	if cfg.RouteTable < 10 || cfg.RouteTable > 65000 || cfg.RouteTable == 254 || cfg.RouteTable == 255 || cfg.RouteTable == 253 {
		return fmt.Errorf("策略路由表号必须在 10–65000 之间且不能与系统保留表冲突")
	}
	if cfg.RoutePref == 0 {
		cfg.RoutePref = 5255
	}
	if cfg.RoutePref < 100 || cfg.RoutePref > 32760 {
		return fmt.Errorf("策略路由优先级必须在 100–32760 之间")
	}
	return nil
}

// buildDesktopTProxyNftRuleset builds an atomic, validated nftables ruleset for local-host Linux TPROXY.
func buildDesktopTProxyNftRuleset(cfg RouterTProxyConfig) string {
	outMarkHex := fmt.Sprintf("0x%x", cfg.OutboundMark)
	privateCIDRs := []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"255.255.255.255/32",
	}
	privateCIDRs = append(privateCIDRs, cfg.ExtraBypassDst...)
	var b strings.Builder
	b.WriteString("table inet " + desktopTProxyTableName + " {\n")
	b.WriteString("  chain output {\n")
	b.WriteString("    type route hook output priority mangle; policy accept;\n")
	// 1. Never intercept sing-box's own marked outbound sockets or Tailscale's marked sockets.
	b.WriteString("    meta mark " + outMarkHex + " return\n")
	b.WriteString("    meta mark & 0xff0000 == 0x80000 return\n")
	// 2. Skip local host addresses & loopback so local IPC and tproxy-in replies never loop.
	b.WriteString("    fib daddr type local return\n")
	b.WriteString("    ip daddr 127.0.0.0/8 return\n")
	b.WriteString("    ip daddr 100.100.100.100 return\n")
	// 3. Optional DNS hijack before private-CIDR bypass (catches LAN router DNS such as 192.168.x.1:53).
	if cfg.DNSEnabled {
		b.WriteString("    meta l4proto { tcp, udp } th dport 53 meta mark set " + cfg.FWMark + " return\n")
	}
	// 4. Bypass private, CGNAT, multicast, broadcast, and user-configured destination CIDRs.
	b.WriteString("    ip daddr { " + strings.Join(privateCIDRs, ", ") + " } return\n")
	// 5. Bypass mesh VPN UDP hole-punching (Tailscale 41641, ZeroTier 9993) and DHCP.
	b.WriteString("    udp dport { 67, 68, 9993, 41641 } return\n")
	b.WriteString("    udp sport { 67, 68, 9993, 41641 } return\n")
	// 6. Mark remaining IPv4 TCP/UDP outbound traffic for loopback reroute into prerouting TPROXY.
	b.WriteString("    meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set " + cfg.FWMark + "\n")
	b.WriteString("  }\n")
	b.WriteString("  chain prerouting {\n")
	b.WriteString("    type filter hook prerouting priority mangle; policy accept;\n")
	b.WriteString("    iifname \"lo\" meta mark " + cfg.FWMark + " meta l4proto tcp tproxy ip to 127.0.0.1:" + strconv.Itoa(cfg.TProxyPort) + " accept\n")
	b.WriteString("    iifname \"lo\" meta mark " + cfg.FWMark + " meta l4proto udp tproxy ip to 127.0.0.1:" + strconv.Itoa(cfg.TProxyPort) + " accept\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}

func buildDesktopTProxyUpScript(cfg RouterTProxyConfig) string {
	nftRules := buildDesktopTProxyNftRuleset(cfg)
	var b strings.Builder
	b.WriteString("#!/bin/sh\nset -eu\n")
	b.WriteString("nft delete table inet " + desktopTProxyTableName + " 2>/dev/null || true\n")
	b.WriteString("while ip rule del fwmark " + cfg.FWMark + " lookup " + strconv.Itoa(cfg.RouteTable) + " 2>/dev/null; do :; done\n")
	b.WriteString("ip route flush table " + strconv.Itoa(cfg.RouteTable) + " 2>/dev/null || true\n")
	b.WriteString("ip route replace local 0.0.0.0/0 dev lo table " + strconv.Itoa(cfg.RouteTable) + "\n")
	b.WriteString("ip rule add fwmark " + cfg.FWMark + " lookup " + strconv.Itoa(cfg.RouteTable) + " pref " + strconv.Itoa(cfg.RoutePref) + "\n")
	b.WriteString("nft -f - <<'PRISMRAY_NFT_EOF'\n")
	b.WriteString(nftRules)
	b.WriteString("PRISMRAY_NFT_EOF\n")
	return b.String()
}

func buildDesktopTProxyDownScript(fwmark string, table int) string {
	if !fwmarkHexPattern.MatchString(strings.TrimSpace(fwmark)) {
		fwmark = "0x2178"
	}
	if table < 10 || table > 65000 {
		table = 2179
	}
	var b strings.Builder
	b.WriteString("#!/bin/sh\nset -eu\n")
	b.WriteString("nft delete table inet " + desktopTProxyTableName + " 2>/dev/null || true\n")
	b.WriteString("while ip rule del fwmark " + fwmark + " lookup " + strconv.Itoa(table) + " 2>/dev/null; do :; done\n")
	b.WriteString("ip route flush table " + strconv.Itoa(table) + " 2>/dev/null || true\n")
	return b.String()
}

func defaultDesktopTProxyRunPrivileged(ctx context.Context, script string, sudoPass []byte) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	tmpFile, err := os.CreateTemp("", "prismray-tproxy-*.sh")
	if err != nil {
		return nil, err
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	if _, err := tmpFile.WriteString(script); err != nil {
		_ = tmpFile.Close()
		return nil, err
	}
	if err := tmpFile.Chmod(0o700); err != nil {
		_ = tmpFile.Close()
		return nil, err
	}
	if err := tmpFile.Close(); err != nil {
		return nil, err
	}

	if os.Geteuid() == 0 {
		cmd := exec.CommandContext(cctx, "/bin/sh", tmpPath)
		return cmd.CombinedOutput()
	}
	if len(sudoPass) > 0 {
		cmd := exec.CommandContext(cctx, "sudo", "-S", "-k", "-p", "", "/bin/sh", tmpPath)
		cmd.Stdin = bytes.NewReader(append(append([]byte(nil), sudoPass...), '\n'))
		return cmd.CombinedOutput()
	}
	if pkexecPath, err := exec.LookPath("pkexec"); err == nil && pkexecPath != "" {
		cmd := exec.CommandContext(cctx, pkexecPath, "/bin/sh", tmpPath)
		return cmd.CombinedOutput()
	}
	return nil, fmt.Errorf("需要管理员权限挂载 nftables TPROXY 规则：请先在安全设置中缓存 sudo 密码或使用桌面 pkexec 授权")
}

func linuxTCPPortListening(port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	hexSuffix := fmt.Sprintf(":%04X", port)
	for _, procFile := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, err := os.ReadFile(procFile)
		if err != nil {
			continue
		}
		lines := strings.Split(string(raw), "\n")
		for i := 1; i < len(lines); i++ {
			fields := strings.Fields(lines[i])
			if len(fields) >= 4 && fields[3] == "0A" && strings.HasSuffix(fields[1], hexSuffix) {
				return true
			}
		}
	}
	return false
}

func linuxIPRulePresent(fwmark string, table int) bool {
	out, err := exec.Command("ip", "rule", "list").Output()
	if err != nil {
		return false
	}
	pat := regexp.MustCompile(`(?i)fwmark\s+` + regexp.QuoteMeta(fwmark) + `(?:[ /]|$).*lookup\s+` + strconv.Itoa(table) + `(?:\s|$)`)
	return pat.Match(out)
}

func (s *Server) queryDesktopTProxyStatus(ctx context.Context) RouterTProxyStatus {
	_ = ctx
	cfg := s.loadDesktopTProxyConfig()
	sbPath := strings.TrimSpace(s.SingBoxBinary())
	hasGvisor := true
	if executableFile(sbPath) {
		meta := detectCoreMeta(sbPath)
		if meta.TagsKnown {
			hasGvisor = meta.HasGvisor
		}
	}
	privReady := os.Geteuid() == 0 || tun.CheckPrivilege(sbPath).ReadyWithoutPassword || len(s.effectiveSudoPassword()) > 0
	sbListening := linuxTCPPortListening(cfg.TProxyPort)
	_, tunErr := net.InterfaceByName("prismray0")
	tunReady := tunErr == nil
	ipRuleOK := linuxIPRulePresent(cfg.FWMark, cfg.RouteTable)
	active := false
	rulesCnt := 0
	if cfg.Mode == "tproxy" {
		active = sbListening && ipRuleOK
		if active {
			rulesCnt = 10 + len(cfg.ExtraBypassDst)
		}
		s.desktopTProxyMounted.Store(ipRuleOK)
	} else {
		active = s.runtimeState().tunEnabled && tunReady
	}
	return RouterTProxyStatus{
		Supported:        true,
		BackendType:      "linux-desktop",
		PrivilegeReady:   privReady,
		Mode:             cfg.Mode,
		Active:           active,
		IPTablesRules:    rulesCnt,
		IPRulePresent:    ipRuleOK,
		DNSMasqActive:    false,
		HWNATEnabled:     false,
		HWNATPresent:     false,
		BackupPresent:    false,
		SingBoxListening: sbListening,
		TunReady:         tunReady,
		HasGvisor:        hasGvisor,
		HasTunDevice:     routerTunDeviceCheckFn(),
		DNSListening:     false,
		FakeIPDisabled:   false,
	}
}

func (s *Server) stopDesktopTProxyIfActive(ctx context.Context) {
	if !s.isLinuxDesktopTProxyMode() {
		return
	}
	cfg := s.loadDesktopTProxyConfig()
	if !s.desktopTProxyMounted.Load() && !linuxIPRulePresent(cfg.FWMark, cfg.RouteTable) {
		return
	}
	script := buildDesktopTProxyDownScript(cfg.FWMark, cfg.RouteTable)
	_, _ = desktopTProxyRunPrivFn(ctx, script, s.effectiveSudoPassword())
	s.desktopTProxyMounted.Store(false)
}

func (s *Server) syncDesktopTProxyAfterStart(ctx context.Context) {
	if !s.isLinuxDesktopTProxyMode() {
		return
	}
	cfg := s.loadDesktopTProxyConfig()
	if !cfg.Enabled || cfg.Mode != "tproxy" {
		return
	}
	if !linuxTCPPortListening(cfg.TProxyPort) {
		return
	}
	script := buildDesktopTProxyUpScript(cfg)
	if out, err := desktopTProxyRunPrivFn(ctx, script, s.effectiveSudoPassword()); err != nil {
		s.ensureOrchestrator().AppendLog("tproxy", "warn", "桌面 TPROXY nftables 挂载失败: "+strings.TrimSpace(string(out))+" ("+err.Error()+")")
		s.desktopTProxyMounted.Store(false)
	} else {
		s.desktopTProxyMounted.Store(true)
		s.ensureOrchestrator().AppendLog("tproxy", "info", fmt.Sprintf("桌面 TPROXY 透明代理已激活（nftables inet %s，端口 %d）", desktopTProxyTableName, cfg.TProxyPort))
	}
}

func (s *Server) applyDesktopTransparentConfig(ctx context.Context, next RouterTProxyConfig) (RouterTProxyConfig, RouterTProxyStatus, error) {
	if err := s.validateDesktopTProxyConfig(&next); err != nil {
		return next, RouterTProxyStatus{}, &httpError{Code: http.StatusBadRequest, Msg: err.Error()}
	}

	s.opMu.Lock()
	defer s.opMu.Unlock()

	prevCfg := s.loadDesktopTProxyConfig()
	prevAppCfg := s.configSnapshot()
	prevRS := s.runtimeState()

	restoreSettings := func() {
		if s.store != nil {
			_ = s.store.PutSetting(desktopTProxySettingKey, prevCfg)
		}
		if prevAppCfg != nil && s.cfg != nil {
			s.cfgMu.Lock()
			s.cfg.SingBox.TProxyListen = prevAppCfg.SingBox.TProxyListen
			s.cfg.SingBox.TProxyPort = prevAppCfg.SingBox.TProxyPort
			s.cfg.SingBox.RouterTUNStack = prevAppCfg.SingBox.RouterTUNStack
			s.cfg.SingBox.DefaultMark = prevAppCfg.SingBox.DefaultMark
			s.cfgMu.Unlock()
		}
		s.setTunStackState(prevRS.tunStack)
	}

	// Verify sing-box has CAP_NET_ADMIN & CAP_NET_RAW (or root/sudo) before enabling TPROXY.
	if next.Enabled && next.Mode == "tproxy" {
		sbPath := strings.TrimSpace(s.SingBoxBinary())
		if sbPath == "" {
			sbPath, _ = s.ensureOrchestrator().ResolveSingBoxBinary()
		}
		if os.Geteuid() != 0 && !tun.CheckPrivilege(sbPath).ReadyWithoutPassword {
			return next, RouterTProxyStatus{}, &httpError{
				Code: http.StatusPreconditionRequired,
				Msg:  "启用桌面 TPROXY 需要先为 sing-box 授予网络权限（cap_net_admin,cap_net_raw），请点击「一键授权」完成提权",
			}
		}
	}

	if s.store != nil {
		if err := s.store.PutSetting(desktopTProxySettingKey, next); err != nil {
			return next, RouterTProxyStatus{}, fmt.Errorf("保存桌面透明代理配置失败: %w", err)
		}
	}

	wantDesktopTUN := next.Enabled && next.Mode != "tproxy"
	wantDesktopTProxy := next.Enabled && next.Mode == "tproxy"

	// Tear down existing nftables TPROXY rules before changing mode or disabling (Fail-Open).
	if !wantDesktopTProxy {
		s.stopDesktopTProxyIfActive(ctx)
	}

	if s.cfg != nil {
		s.cfgMu.Lock()
		if wantDesktopTProxy {
			s.cfg.SingBox.TProxyListen = next.TProxyListen
			s.cfg.SingBox.TProxyPort = next.TProxyPort
			s.cfg.SingBox.RouterTUNStack = ""
			s.cfg.SingBox.DefaultMark = next.OutboundMark
		} else {
			s.cfg.SingBox.TProxyListen = ""
			s.cfg.SingBox.TProxyPort = 0
			s.cfg.SingBox.RouterTUNStack = ""
			s.cfg.SingBox.DefaultMark = 0
		}
		s.cfgMu.Unlock()
	}

	if wantDesktopTUN {
		stk := normalizeDesktopTUNStack(routerTUNStackForMode(next.Mode))
		s.setTunStackState(stk)
		if s.store != nil {
			_ = s.store.PutSetting("runtime.tun_stack", stk)
		}
	}

	orch := s.ensureOrchestrator()
	st := orch.Status()
	shouldReconcile := st.Running || (next.Enabled && s.store != nil && len(s.store.List()) > 0)
	if shouldReconcile {
		if _, recErr := s.reconcileRuntimeWithOptions(ctx, prevRS.activeNodeID, prevRS.activeGroupID, wantDesktopTUN, false); recErr != nil {
			restoreSettings()
			if st.Running {
				_, _ = s.reconcileRuntimeWithOptions(ctx, prevRS.activeNodeID, prevRS.activeGroupID, prevRS.tunEnabled, true)
			}
			return next, RouterTProxyStatus{}, &httpError{Code: http.StatusBadGateway, Msg: "切换桌面透明代理模式失败，已自动回滚：" + recErr.Error()}
		}
	} else {
		s.persistRuntimeSelection(prevRS.activeNodeID, prevRS.activeGroupID, wantDesktopTUN)
	}

	if wantDesktopTProxy && orch.Status().Running {
		// Wait briefly for sing-box tproxy-in TCP listener before attaching nftables rules.
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if linuxTCPPortListening(next.TProxyPort) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !linuxTCPPortListening(next.TProxyPort) {
			restoreSettings()
			if st.Running {
				_, _ = s.reconcileRuntimeWithOptions(ctx, prevRS.activeNodeID, prevRS.activeGroupID, prevRS.tunEnabled, true)
			}
			return next, RouterTProxyStatus{}, &httpError{Code: http.StatusBadGateway, Msg: fmt.Sprintf("sing-box TPROXY 端口 %d 未就绪，已保持直连（Fail-Open）", next.TProxyPort)}
		}
		script := buildDesktopTProxyUpScript(next)
		if out, err := desktopTProxyRunPrivFn(ctx, script, s.effectiveSudoPassword()); err != nil {
			downScript := buildDesktopTProxyDownScript(next.FWMark, next.RouteTable)
			_, _ = desktopTProxyRunPrivFn(ctx, downScript, s.effectiveSudoPassword())
			s.desktopTProxyMounted.Store(false)
			restoreSettings()
			if st.Running {
				_, _ = s.reconcileRuntimeWithOptions(ctx, prevRS.activeNodeID, prevRS.activeGroupID, prevRS.tunEnabled, true)
			}
			detail := strings.TrimSpace(string(out))
			if detail == "" {
				detail = err.Error()
			}
			return next, RouterTProxyStatus{}, &httpError{Code: http.StatusBadGateway, Msg: "挂载桌面 nftables TPROXY 规则失败，已自动回滚：" + detail}
		}
		s.desktopTProxyMounted.Store(true)
	}

	return next, s.queryDesktopTProxyStatus(ctx), nil
}
