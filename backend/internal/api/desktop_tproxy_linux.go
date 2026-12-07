// SPDX-License-Identifier: MPL-2.0

//go:build linux

package api

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	authservice "github.com/CRACKRAMMER/PrismRay/backend/internal/auth"
	sbcfg "github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/tun"
)

const (
	desktopTProxySettingKey     = "desktop.tproxy.config"
	desktopTProxyTableName      = "prismray_tproxy"
	desktopIPForwardBackupState = "/run/prismray-ip-forward.prev"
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
		Enabled:         false,
		Mode:            mode,
		LanRelayEnabled: false,
		LanIface:        "",
		LanSubnet:       "",
		BypassStartIP:   "",
		BypassEndIP:     "",
		BypassSrcCIDRs:  []string{},
		ExtraBypassSrc:  []string{},
		ExtraBypassDst:  []string{},
		TProxyListen:    "127.0.0.1",
		TProxyPort:      12345,
		DNSEnabled:      true,
		DNSListen:       "0.0.0.0",
		DNSPort:         1053,
		FWMark:          "0x2178",
		OutboundMark:    255,
		RouteTable:      2179,
		RoutePref:       5255,
		DisableHWNAT:    false,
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

func (s *Server) desktopTransparentNeedsNftables(cfg RouterTProxyConfig) bool {
	return cfg.Enabled && (cfg.Mode == "tproxy" || cfg.LanRelayEnabled)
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
	if cfg.DNSListen == "" {
		cfg.DNSListen = "0.0.0.0"
	}
	if cfg.DNSPort < 1 || cfg.DNSPort > 65535 {
		cfg.DNSPort = 1053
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
	// Keep Enabled/Mode synchronized with live TUN state if standard TUN was toggled directly via /api/tun.
	if rs.tunEnabled && !s.desktopTProxyMounted.Load() && !cfg.LanRelayEnabled {
		cfg.Enabled = true
		cfg.Mode = "tun-" + normalizeDesktopTUNStack(rs.tunStack)
	} else if s.desktopTProxyMounted.Load() {
		cfg.Enabled = true
	}
	return cfg
}

// hydrateDesktopTransparentConfig restores persisted Linux desktop TPROXY / LAN-relay policy-TUN settings
// into in-memory SingBox config before RestoreLastSession reconciles the runtime (B4).
func (s *Server) hydrateDesktopTransparentConfig() {
	if !s.isLinuxDesktopTProxyMode() || s.cfg == nil {
		return
	}
	cfg := s.loadDesktopTProxyConfig()
	if !cfg.Enabled {
		return
	}
	wantPolicyTProxy := cfg.Mode == "tproxy"
	wantPolicyTUN := cfg.Mode != "tproxy" && cfg.LanRelayEnabled
	s.cfgMu.Lock()
	if wantPolicyTProxy {
		s.cfg.SingBox.TProxyListen = cfg.TProxyListen
		s.cfg.SingBox.TProxyPort = cfg.TProxyPort
		s.cfg.SingBox.RouterTUNStack = ""
		s.cfg.SingBox.DefaultMark = cfg.OutboundMark
	} else if wantPolicyTUN {
		s.cfg.SingBox.TProxyListen = ""
		s.cfg.SingBox.TProxyPort = 0
		s.cfg.SingBox.RouterTUNStack = normalizeDesktopTUNStack(routerTUNStackForMode(cfg.Mode))
		s.cfg.SingBox.DefaultMark = cfg.OutboundMark
	} else {
		s.cfg.SingBox.TProxyListen = ""
		s.cfg.SingBox.TProxyPort = 0
		s.cfg.SingBox.RouterTUNStack = ""
		s.cfg.SingBox.DefaultMark = 0
	}
	if cfg.LanRelayEnabled && cfg.DNSEnabled && cfg.DNSPort > 0 {
		s.cfg.SingBox.DNSListen = "0.0.0.0"
		s.cfg.SingBox.DNSPort = cfg.DNSPort
	} else {
		s.cfg.SingBox.DNSListen = ""
		s.cfg.SingBox.DNSPort = 0
	}
	s.cfgMu.Unlock()

	if wantPolicyTProxy || wantPolicyTUN {
		s.setTunEnabledState(false)
	} else {
		stk := normalizeDesktopTUNStack(routerTUNStackForMode(cfg.Mode))
		s.setTunStackState(stk)
	}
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

func detectFirstLinuxLANInterface() (ifaceName, subnetCIDR string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", ""
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isDisallowedOutboundInterface(ifc.Name) || strings.HasPrefix(strings.ToLower(ifc.Name), "prismray") {
			continue
		}
		addrs, aErr := ifc.Addrs()
		if aErr != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits == 32 && ones > 0 && ones < 32 {
				addr, _ := netip.AddrFromSlice(v4)
				pfx := netip.PrefixFrom(addr, ones).Masked()
				return ifc.Name, pfx.String()
			}
		}
	}
	return "", ""
}

func detectSubnetForInterface(ifaceName string) string {
	ifc, err := net.InterfaceByName(strings.TrimSpace(ifaceName))
	if err != nil {
		return ""
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		v4 := ipNet.IP.To4()
		if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
			continue
		}
		ones, bits := ipNet.Mask.Size()
		if bits == 32 && ones > 0 && ones < 32 {
			addr, _ := netip.AddrFromSlice(v4)
			return netip.PrefixFrom(addr, ones).Masked().String()
		}
	}
	return ""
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

	if cfg.LanRelayEnabled {
		cfg.LanIface = strings.TrimSpace(cfg.LanIface)
		cfg.LanSubnet = strings.TrimSpace(cfg.LanSubnet)
		if cfg.LanIface == "" {
			autoIface, autoSubnet := detectFirstLinuxLANInterface()
			cfg.LanIface = autoIface
			if cfg.LanSubnet == "" {
				cfg.LanSubnet = autoSubnet
			}
		}
		if cfg.LanIface == "" {
			return fmt.Errorf("启用局域网透明中转需要指定 LAN 网卡名称（例如 eth0 / enp3s0 / br0）")
		}
		if !isValidInterfaceName(cfg.LanIface) || isDisallowedOutboundInterface(cfg.LanIface) || strings.HasPrefix(strings.ToLower(cfg.LanIface), "prismray") {
			return fmt.Errorf("无效的 LAN 网卡名称：%q", cfg.LanIface)
		}
		if cfg.LanSubnet == "" {
			cfg.LanSubnet = detectSubnetForInterface(cfg.LanIface)
		}
		if cfg.LanSubnet == "" {
			return fmt.Errorf("启用局域网透明中转需要指定有效的 LAN 网段 CIDR（例如 192.168.1.0/24）")
		}
		pfx, pErr := netip.ParsePrefix(cfg.LanSubnet)
		if pErr != nil || !pfx.Addr().Is4() {
			return fmt.Errorf("无效的 LAN 网段 IPv4 CIDR：%q", cfg.LanSubnet)
		}
		cfg.LanSubnet = pfx.Masked().String()

		cfg.BypassStartIP = strings.TrimSpace(cfg.BypassStartIP)
		cfg.BypassEndIP = strings.TrimSpace(cfg.BypassEndIP)
		srcCIDRs, rErr := ipv4RangeToCIDRs(cfg.BypassStartIP, cfg.BypassEndIP, cfg.LanSubnet)
		if rErr != nil {
			return rErr
		}
		cfg.BypassSrcCIDRs = srcCIDRs

		extraSrc, sErr := normalizeIPv4CIDRList(cfg.ExtraBypassSrc, "自定义绕过源地址")
		if sErr != nil {
			return sErr
		}
		cfg.ExtraBypassSrc = extraSrc

		cfg.DNSListen = "0.0.0.0"
		if cfg.DNSEnabled {
			if cfg.DNSPort == 0 {
				cfg.DNSPort = 1053
			}
			if cfg.DNSPort < 1024 || cfg.DNSPort > 65535 {
				return fmt.Errorf("LAN 透明中转 DNS 监听端口必须在 1024–65535 之间（默认 1053，避免与 systemd-resolved 53 冲突）")
			}
			if cfg.DNSPort == cfg.TProxyPort {
				return fmt.Errorf("LAN DNS 端口 (%d) 不能与 TPROXY 端口相同", cfg.DNSPort)
			}
			if live := s.configSnapshot(); live != nil {
				if cfg.DNSPort == live.Server.Port || cfg.DNSPort == live.SingBox.MixedPort || cfg.DNSPort == live.SingBox.ClashAPIPort {
					return fmt.Errorf("LAN DNS 端口 %d 与控制面/Mixed/Clash API 端口冲突", cfg.DNSPort)
				}
			}
		}
	} else {
		cfg.ExtraBypassSrc = []string{}
		cfg.BypassSrcCIDRs = []string{}
	}

	cfg.FWMark = strings.ToLower(strings.TrimSpace(cfg.FWMark))
	if cfg.FWMark == "" {
		cfg.FWMark = "0x2178"
	}
	if !fwmarkHexPattern.MatchString(cfg.FWMark) {
		return fmt.Errorf("无效的 fwmark 十六进制值：%q", cfg.FWMark)
	}
	fwVal, _ := strconv.ParseUint(cfg.FWMark, 0, 32)
	if cfg.OutboundMark == 0 {
		cfg.OutboundMark = 255
	}
	if cfg.OutboundMark > 0x7fffffff {
		return fmt.Errorf("无效的出站防环路标记：%d", cfg.OutboundMark)
	}
	if uint64(cfg.OutboundMark) == fwVal {
		return fmt.Errorf("出站防环路标记 (0x%x) 不能与策略路由标记 (%s) 相同", cfg.OutboundMark, cfg.FWMark)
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

func (s *Server) desktopTransparentRuntimeFlags(cfg RouterTProxyConfig) (builtInTailscale, blockIPv6 bool) {
	if tsCfg, err := s.tailscaleConfig(false); err == nil && tsCfg.Enabled {
		builtInTailscale = true
	}
	disableIPv6 := true
	if p, err := s.routingProfile(); err == nil {
		disableIPv6 = !p.IPv6Enabled()
	}
	blockIPv6 = cfg.EffectiveBlockIPv6(disableIPv6)
	return builtInTailscale, blockIPv6
}

// buildDesktopTProxyNftRuleset builds an atomic, validated nftables ruleset for local-host Linux TPROXY.
func buildDesktopTProxyNftRuleset(cfg RouterTProxyConfig) string {
	return buildDesktopTProxyNftRulesetWithOptions(cfg, false, false)
}

// buildDesktopTProxyNftRulesetWithOptions builds an atomic nftables ruleset supporting:
// - Local-host TPROXY (mode == "tproxy", LanRelayEnabled == false)
// - Unified 4-mode LAN Transparent Relay (TPROXY + TUN-mixed/system/gvisor when LanRelayEnabled == true)
// - Built-in Tailscale 100.64.0.0/10 & 100.100.100.100 routing adaptation
// - Global IPv6 leak blocking (2000::/3 reject) when IPv6 is disabled
// coalesceDisjointIPv4CIDRs removes duplicate and narrower overlapping IPv4 prefixes so
// nftables anonymous interval sets never fail with "conflicting intervals specified".
func coalesceDisjointIPv4CIDRs(raw []string) []string {
	var prefixes []netip.Prefix
	for _, s := range raw {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || !pfx.IsValid() || !pfx.Addr().Is4() {
			continue
		}
		prefixes = append(prefixes, pfx.Masked())
	}
	sort.Slice(prefixes, func(i, j int) bool {
		if prefixes[i].Bits() != prefixes[j].Bits() {
			return prefixes[i].Bits() < prefixes[j].Bits()
		}
		return prefixes[i].Addr().Compare(prefixes[j].Addr()) < 0
	})
	var kept []netip.Prefix
	for _, cand := range prefixes {
		covered := false
		for _, prev := range kept {
			if prev.Overlaps(cand) {
				covered = true
				break
			}
		}
		if !covered {
			kept = append(kept, cand)
		}
	}
	out := make([]string, 0, len(kept))
	for _, p := range kept {
		out = append(out, p.String())
	}
	return out
}

func buildDesktopTProxyNftRulesetWithOptions(cfg RouterTProxyConfig, builtInTailscale, blockIPv6 bool) string {
	outMarkHex := fmt.Sprintf("0x%x", cfg.OutboundMark)
	privateCIDRs := []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
	}
	if !builtInTailscale {
		// Only bypass CGNAT/Tailscale range when NOT using PrismRay's built-in Tailscale endpoint.
		privateCIDRs = append(privateCIDRs, "100.64.0.0/10")
	}
	privateCIDRs = append(privateCIDRs,
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"255.255.255.255/32",
	)
	var preDNSBypassV4 []string
	if !builtInTailscale {
		for _, sub := range sbcfg.DetectSystemTailscale().AdvertisedSubnets {
			preDNSBypassV4 = append(preDNSBypassV4, sub)
			privateCIDRs = append(privateCIDRs, sub)
		}
	}
	if zt := sbcfg.DetectSystemZeroTier(); zt.Detected {
		for _, sub := range zt.Subnets {
			preDNSBypassV4 = append(preDNSBypassV4, sub)
			privateCIDRs = append(privateCIDRs, sub)
		}
	}
	privateCIDRs = append(privateCIDRs, cfg.ExtraBypassDst...)
	preDNSBypassV4 = coalesceDisjointIPv4CIDRs(preDNSBypassV4)
	privateCIDRs = coalesceDisjointIPv4CIDRs(privateCIDRs)

	var b strings.Builder
	b.WriteString("table inet " + desktopTProxyTableName + " {\n")

	// Chain 1: output (local host outbound packets -> TPROXY loopback OR policy-routed TUN prismray0)
	b.WriteString("  chain output {\n")
	b.WriteString("    type route hook output priority mangle; policy accept;\n")
	// 1. Never intercept sing-box/xray marked outbound sockets or external Tailscale marked sockets.
	b.WriteString("    meta mark " + outMarkHex + " return\n")
	b.WriteString("    meta mark & 0xff0000 == 0x80000 return\n")
	if blockIPv6 {
		// Prevent global IPv6 leaks on host while allowing loopback ::1, link-local fe80::/10, and Tailscale ULA fc00::/7.
		b.WriteString("    meta nfproto ipv6 ip6 daddr 2000::/3 reject with icmpv6 admin-prohibited\n")
	}
	// 2. Skip local host addresses, loopback, MagicDNS, and external Tailscale/ZeroTier subnets before DNS hijack.
	b.WriteString("    fib daddr type local return\n")
	b.WriteString("    ip daddr 127.0.0.0/8 return\n")
	if !builtInTailscale {
		b.WriteString("    ip daddr 100.100.100.100 return\n")
	}
	if len(preDNSBypassV4) > 0 {
		b.WriteString("    ip daddr { " + strings.Join(preDNSBypassV4, ", ") + " } return\n")
	}
	// 3. Optional IPv4 DNS hijack before private-CIDR bypass (catches LAN router DNS such as 192.168.x.1:53).
	if cfg.DNSEnabled {
		b.WriteString("    meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 meta mark set " + cfg.FWMark + " return\n")
	}
	// 4. Bypass private, multicast, broadcast, and user-configured destination CIDRs.
	b.WriteString("    ip daddr { " + strings.Join(privateCIDRs, ", ") + " } return\n")
	// 5. Bypass mesh VPN UDP hole-punching (Tailscale 41641, ZeroTier 9993) and DHCP.
	b.WriteString("    udp dport { 67, 68, 9993, 41641 } return\n")
	b.WriteString("    udp sport { 67, 68, 9993, 41641 } return\n")
	// 6. Mark remaining IPv4 TCP/UDP outbound traffic for TPROXY loopback or prismray0 policy route.
	b.WriteString("    meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set " + cfg.FWMark + "\n")
	b.WriteString("  }\n")

	// Chain 2: prerouting (TPROXY loopback delivery + optional LAN client transparent relay)
	if cfg.Mode == "tproxy" || cfg.LanRelayEnabled {
		b.WriteString("  chain prerouting {\n")
		b.WriteString("    type filter hook prerouting priority mangle; policy accept;\n")
		if cfg.Mode == "tproxy" {
			b.WriteString("    iifname \"lo\" meta mark " + cfg.FWMark + " meta l4proto tcp tproxy ip to 127.0.0.1:" + strconv.Itoa(cfg.TProxyPort) + " accept\n")
			b.WriteString("    iifname \"lo\" meta mark " + cfg.FWMark + " meta l4proto udp tproxy ip to 127.0.0.1:" + strconv.Itoa(cfg.TProxyPort) + " accept\n")
		}
		if cfg.LanRelayEnabled && cfg.LanIface != "" {
			b.WriteString("    iifname \"" + cfg.LanIface + "\" jump lan_prerouting\n")
		}
		b.WriteString("  }\n")
	}

	if cfg.LanRelayEnabled && cfg.LanIface != "" {
		// Dedicated sub-chain for LAN client traffic (supports TPROXY & TUN-mixed/system/gvisor identically)
		b.WriteString("  chain lan_prerouting {\n")
		// [TOP PRIORITY 1] Source IP bypass range (.1-.99 CIDR split) + custom extra bypass sources
		var allSrcBypass []string
		allSrcBypass = append(allSrcBypass, cfg.BypassSrcCIDRs...)
		allSrcBypass = append(allSrcBypass, cfg.ExtraBypassSrc...)
		allSrcBypass = coalesceDisjointIPv4CIDRs(allSrcBypass)
		if len(allSrcBypass) > 0 {
			b.WriteString("    ip saddr { " + strings.Join(allSrcBypass, ", ") + " } return\n")
		}
		// [TOP PRIORITY 2] Bypass marked anti-loop packets & router-local services (Web UI, SSH, Mixed proxy)
		b.WriteString("    meta mark " + outMarkHex + " return\n")
		b.WriteString("    fib daddr type local return\n")
		// [TOP PRIORITY 3] Optional DNS hijack for LAN clients querying external/router DNS on port 53
		if cfg.DNSEnabled {
			if cfg.Mode == "tproxy" {
				b.WriteString("    meta nfproto ipv4 meta l4proto tcp th dport 53 tproxy ip to 127.0.0.1:" + strconv.Itoa(cfg.TProxyPort) + " meta mark set " + cfg.FWMark + " accept\n")
				b.WriteString("    meta nfproto ipv4 meta l4proto udp th dport 53 tproxy ip to 127.0.0.1:" + strconv.Itoa(cfg.TProxyPort) + " meta mark set " + cfg.FWMark + " accept\n")
			} else {
				b.WriteString("    meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 meta mark set " + cfg.FWMark + " return\n")
			}
		}
		// [TOP PRIORITY 4] Bypass private / reserved / multicast / broadcast + custom dst CIDRs
		b.WriteString("    ip daddr { " + strings.Join(privateCIDRs, ", ") + " } return\n")
		// [TOP PRIORITY 5] Bypass DHCP & mesh VPN hole-punching
		b.WriteString("    udp dport { 67, 68, 9993, 41641 } return\n")
		b.WriteString("    udp sport { 67, 68, 9993, 41641 } return\n")
		// [CAPTURE] TPROXY direct socket delivery OR fwmark steer to policy-routed prismray0 TUN
		if cfg.Mode == "tproxy" {
			b.WriteString("    meta nfproto ipv4 meta l4proto tcp socket transparent 1 meta mark set " + cfg.FWMark + " accept\n")
			b.WriteString("    meta nfproto ipv4 meta l4proto tcp tproxy ip to 127.0.0.1:" + strconv.Itoa(cfg.TProxyPort) + " meta mark set " + cfg.FWMark + " accept\n")
			b.WriteString("    meta nfproto ipv4 meta l4proto udp tproxy ip to 127.0.0.1:" + strconv.Itoa(cfg.TProxyPort) + " meta mark set " + cfg.FWMark + " accept\n")
		} else {
			b.WriteString("    meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set " + cfg.FWMark + "\n")
		}
		b.WriteString("  }\n")

		// Restrict LAN dns-in port strictly to loopback and the configured LAN interface
		if cfg.DNSEnabled && cfg.DNSPort > 0 {
			b.WriteString("  chain input {\n")
			b.WriteString("    type filter hook input priority filter; policy accept;\n")
			b.WriteString("    iifname != { \"lo\", \"" + cfg.LanIface + "\" } meta l4proto { tcp, udp } th dport " + strconv.Itoa(cfg.DNSPort) + " drop\n")
			b.WriteString("  }\n")

			// Redirect non-bypassed LAN clients that point their DNS directly to this Linux host's IP (:53) to sing-box dns-in (:1053)
			b.WriteString("  chain prerouting_dns_nat {\n")
			b.WriteString("    type nat hook prerouting priority dstnat; policy accept;\n")
			if len(allSrcBypass) > 0 {
				b.WriteString("    iifname \"" + cfg.LanIface + "\" ip saddr { " + strings.Join(allSrcBypass, ", ") + " } return\n")
			}
			b.WriteString("    iifname \"" + cfg.LanIface + "\" fib daddr type local meta l4proto { tcp, udp } th dport 53 redirect to :" + strconv.Itoa(cfg.DNSPort) + "\n")
			b.WriteString("  }\n")
		}

		// Forward chain: MSS clamp BEFORE accept rules + allow LAN relay & bypassed LAN forwarding + optional IPv6 leak block
		b.WriteString("  chain forward {\n")
		b.WriteString("    type filter hook forward priority filter; policy accept;\n")
		if blockIPv6 {
			b.WriteString("    iifname \"" + cfg.LanIface + "\" meta nfproto ipv6 ip6 daddr 2000::/3 reject with icmpv6 admin-prohibited\n")
		}
		b.WriteString("    tcp flags syn tcp option maxseg size set rt mtu\n")
		b.WriteString("    ct state established,related accept\n")
		b.WriteString("    iifname \"" + cfg.LanIface + "\" accept\n")
		if cfg.Mode != "tproxy" {
			b.WriteString("    iifname \"prismray0\" accept\n")
			b.WriteString("    oifname \"prismray0\" accept\n")
		}
		b.WriteString("  }\n")

		// Postrouting NAT masquerade so bypassed/direct LAN clients reach WAN without SNATing packets steered into prismray0
		if cfg.LanSubnet != "" {
			b.WriteString("  chain postrouting {\n")
			b.WriteString("    type nat hook postrouting priority srcnat; policy accept;\n")
			b.WriteString("    oifname != { \"lo\", \"prismray0\" } ip saddr " + cfg.LanSubnet + " ip daddr != " + cfg.LanSubnet + " masquerade\n")
			b.WriteString("  }\n")
		}
	}

	b.WriteString("}\n")
	return b.String()
}

func buildDesktopTProxyUpScript(cfg RouterTProxyConfig) string {
	return buildDesktopTProxyUpScriptWithOptions(cfg, false, false)
}

func buildDesktopTProxyUpScriptWithOptions(cfg RouterTProxyConfig, builtInTailscale, blockIPv6 bool) string {
	nftRules := buildDesktopTProxyNftRulesetWithOptions(cfg, builtInTailscale, blockIPv6)
	var b strings.Builder
	b.WriteString("#!/bin/sh\nset -eu\n")
	b.WriteString("nft delete table inet " + desktopTProxyTableName + " 2>/dev/null || true\n")
	b.WriteString("while ip rule del fwmark " + cfg.FWMark + " lookup " + strconv.Itoa(cfg.RouteTable) + " 2>/dev/null; do :; done\n")
	b.WriteString("ip route flush table " + strconv.Itoa(cfg.RouteTable) + " 2>/dev/null || true\n")
	if cfg.Mode == "tproxy" {
		b.WriteString("ip route replace local 0.0.0.0/0 dev lo table " + strconv.Itoa(cfg.RouteTable) + "\n")
	} else {
		b.WriteString("ip link set dev prismray0 up 2>/dev/null || true\n")
		b.WriteString("sysctl -w net.ipv4.conf.prismray0.rp_filter=0 >/dev/null 2>&1 || true\n")
		b.WriteString("ip route replace default dev prismray0 table " + strconv.Itoa(cfg.RouteTable) + "\n")
	}
	if cfg.LanRelayEnabled {
		b.WriteString("if [ ! -f \"" + desktopIPForwardBackupState + "\" ] && [ -r /proc/sys/net/ipv4/ip_forward ]; then cat /proc/sys/net/ipv4/ip_forward > \"" + desktopIPForwardBackupState + "\" 2>/dev/null || true; fi\n")
		b.WriteString("sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true\n")
		b.WriteString("sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true\n")
		b.WriteString("sysctl -w net.ipv4.conf.all.send_redirects=0 >/dev/null 2>&1 || true\n")
		if cfg.LanIface != "" {
			b.WriteString("sysctl -w net.ipv4.conf." + cfg.LanIface + ".rp_filter=0 >/dev/null 2>&1 || true\n")
			b.WriteString("sysctl -w net.ipv4.conf." + cfg.LanIface + ".send_redirects=0 >/dev/null 2>&1 || true\n")
		}
	}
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
	b.WriteString("if [ -f \"" + desktopIPForwardBackupState + "\" ]; then prev_fwd=\"$(cat \"" + desktopIPForwardBackupState + "\" 2>/dev/null || echo 0)\"; rm -f \"" + desktopIPForwardBackupState + "\"; [ \"$prev_fwd\" = \"0\" ] && sysctl -w net.ipv4.ip_forward=0 >/dev/null 2>&1 || true; fi\n")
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
		// Zero temporary sudo password buffer immediately after use (S3).
		passBuf := make([]byte, len(sudoPass)+1)
		copy(passBuf, sudoPass)
		passBuf[len(sudoPass)] = '\n'
		defer clear(passBuf)
		cmd := exec.CommandContext(cctx, "sudo", "-S", "-k", "-p", "", "/bin/sh", tmpPath)
		cmd.Stdin = bytes.NewReader(passBuf)
		return cmd.CombinedOutput()
	}
	if pkexecPath, err := exec.LookPath("pkexec"); err == nil && pkexecPath != "" {
		cmd := exec.CommandContext(cctx, pkexecPath, "/bin/sh", tmpPath)
		return cmd.CombinedOutput()
	}
	return nil, fmt.Errorf("需要管理员权限挂载 nftables 透明代理规则：请先在安全设置中缓存 sudo 密码或使用桌面 pkexec 授权")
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

func linuxIPForwardEnabled() bool {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(raw)) == "1"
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
	// Align PrivilegeReady with applyDesktopTransparentConfig (requires root or sing-box setcap, not sudo alone).
	privReady := os.Geteuid() == 0 || tun.CheckPrivilege(sbPath).ReadyWithoutPassword
	sbListening := linuxTCPPortListening(cfg.TProxyPort)
	_, tunErr := net.InterfaceByName("prismray0")
	tunReady := tunErr == nil
	ipRuleOK := linuxIPRulePresent(cfg.FWMark, cfg.RouteTable)
	ipFwd := linuxIPForwardEnabled()
	_, blockV6 := s.desktopTransparentRuntimeFlags(cfg)

	active := false
	lanRelayActive := false
	dnsListening := false
	fakeIPDisabled := false
	rulesCnt := 0
	if cfg.Mode == "tproxy" {
		active = sbListening && ipRuleOK
		if active {
			rulesCnt = 10 + len(cfg.ExtraBypassDst) + len(cfg.BypassSrcCIDRs) + len(cfg.ExtraBypassSrc)
			lanRelayActive = cfg.LanRelayEnabled && ipFwd
			fakeIPDisabled = true
		}
		if cfg.LanRelayEnabled && cfg.DNSEnabled && cfg.DNSPort > 0 {
			dnsListening = linuxTCPPortListening(cfg.DNSPort)
		}
		s.desktopTProxyMounted.Store(ipRuleOK)
	} else if cfg.LanRelayEnabled {
		active = tunReady && ipRuleOK
		if active {
			rulesCnt = 12 + len(cfg.ExtraBypassDst) + len(cfg.BypassSrcCIDRs) + len(cfg.ExtraBypassSrc)
			lanRelayActive = ipFwd
			fakeIPDisabled = true
		}
		if cfg.DNSEnabled && cfg.DNSPort > 0 {
			dnsListening = linuxTCPPortListening(cfg.DNSPort)
		}
		s.desktopTProxyMounted.Store(ipRuleOK)
	} else {
		active = s.runtimeState().tunEnabled && tunReady
		fakeIPDisabled = false
	}
	return RouterTProxyStatus{
		Supported:        true,
		BackendType:      "linux-desktop",
		PrivilegeReady:   privReady,
		Mode:             cfg.Mode,
		Active:           active,
		LanRelayActive:   lanRelayActive,
		IPForwardEnabled: ipFwd,
		BlockIPv6Active:  active && blockV6 && (cfg.Mode == "tproxy" || cfg.LanRelayEnabled),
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
		DNSListening:     dnsListening,
		FakeIPDisabled:   fakeIPDisabled,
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
	downCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		downCtx, cancel = context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
	}
	_, _ = desktopTProxyRunPrivFn(downCtx, script, s.effectiveSudoPassword())
	s.desktopTProxyMounted.Store(false)
}

func (s *Server) syncDesktopTProxyAfterStart(ctx context.Context) {
	if !s.isLinuxDesktopTProxyMode() {
		return
	}
	cfg := s.loadDesktopTProxyConfig()
	if !s.desktopTransparentNeedsNftables(cfg) {
		return
	}
	if cfg.Mode == "tproxy" {
		if !linuxTCPPortListening(cfg.TProxyPort) {
			return
		}
	} else {
		if _, err := net.InterfaceByName("prismray0"); err != nil {
			return
		}
	}
	builtInTS, blockV6 := s.desktopTransparentRuntimeFlags(cfg)
	script := buildDesktopTProxyUpScriptWithOptions(cfg, builtInTS, blockV6)
	if out, err := desktopTProxyRunPrivFn(ctx, script, s.effectiveSudoPassword()); err != nil {
		s.ensureOrchestrator().AppendLog("tproxy", "warn", "桌面 nftables 透明代理挂载失败: "+strings.TrimSpace(string(out))+" ("+err.Error()+")")
		s.desktopTProxyMounted.Store(false)
	} else {
		s.desktopTProxyMounted.Store(true)
		if cfg.LanRelayEnabled {
			s.ensureOrchestrator().AppendLog("tproxy", "info", fmt.Sprintf("桌面透明代理 + 局域网旁路由中转已激活（模式=%s，LAN=%s/%s）", cfg.Mode, cfg.LanIface, cfg.LanSubnet))
		} else {
			s.ensureOrchestrator().AppendLog("tproxy", "info", fmt.Sprintf("桌面 TPROXY 透明代理已激活（nftables inet %s，端口 %d）", desktopTProxyTableName, cfg.TProxyPort))
		}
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
			s.cfg.SingBox.DNSListen = prevAppCfg.SingBox.DNSListen
			s.cfg.SingBox.DNSPort = prevAppCfg.SingBox.DNSPort
			s.cfg.SingBox.DefaultMark = prevAppCfg.SingBox.DefaultMark
			s.cfgMu.Unlock()
		}
		s.setTunStackState(prevRS.tunStack)
	}

	wantStandardDesktopTUN := next.Enabled && next.Mode != "tproxy" && !next.LanRelayEnabled
	wantDesktopTProxy := next.Enabled && next.Mode == "tproxy"
	wantPolicyLANRelayTUN := next.Enabled && next.Mode != "tproxy" && next.LanRelayEnabled
	needsNftables := wantDesktopTProxy || wantPolicyLANRelayTUN

	// Verify sing-box has CAP_NET_ADMIN & CAP_NET_RAW (or root) before enabling TPROXY or LAN-relay policy-TUN.
	if needsNftables {
		sbPath := strings.TrimSpace(s.SingBoxBinary())
		if sbPath == "" {
			sbPath, _ = s.ensureOrchestrator().ResolveSingBoxBinary()
		}
		if os.Geteuid() != 0 && !tun.CheckPrivilege(sbPath).ReadyWithoutPassword {
			return next, RouterTProxyStatus{}, &httpError{
				Code: http.StatusPreconditionRequired,
				Msg:  "启用 TPROXY 或局域网透明中转需要先为 sing-box 授予网络权限（cap_net_admin,cap_net_raw），请点击「一键授权」完成提权",
			}
		}
	}

	if s.store != nil {
		if err := s.store.PutSetting(desktopTProxySettingKey, next); err != nil {
			return next, RouterTProxyStatus{}, fmt.Errorf("保存桌面透明代理配置失败: %w", err)
		}
	}

	// Tear down existing nftables rules before changing mode, fwmark/table, or disabling (Fail-Open).
	if !needsNftables || prevCfg.FWMark != next.FWMark || prevCfg.RouteTable != next.RouteTable {
		if s.desktopTProxyMounted.Load() || linuxIPRulePresent(prevCfg.FWMark, prevCfg.RouteTable) {
			downScript := buildDesktopTProxyDownScript(prevCfg.FWMark, prevCfg.RouteTable)
			_, _ = desktopTProxyRunPrivFn(ctx, downScript, s.effectiveSudoPassword())
			s.desktopTProxyMounted.Store(false)
		}
	}

	if s.cfg != nil {
		s.cfgMu.Lock()
		if wantDesktopTProxy {
			s.cfg.SingBox.TProxyListen = next.TProxyListen
			s.cfg.SingBox.TProxyPort = next.TProxyPort
			s.cfg.SingBox.RouterTUNStack = ""
			s.cfg.SingBox.DefaultMark = next.OutboundMark
		} else if wantPolicyLANRelayTUN {
			s.cfg.SingBox.TProxyListen = ""
			s.cfg.SingBox.TProxyPort = 0
			s.cfg.SingBox.RouterTUNStack = normalizeDesktopTUNStack(routerTUNStackForMode(next.Mode))
			s.cfg.SingBox.DefaultMark = next.OutboundMark
		} else {
			s.cfg.SingBox.TProxyListen = ""
			s.cfg.SingBox.TProxyPort = 0
			s.cfg.SingBox.RouterTUNStack = ""
			s.cfg.SingBox.DefaultMark = 0
		}
		if next.Enabled && next.LanRelayEnabled && next.DNSEnabled && next.DNSPort > 0 {
			s.cfg.SingBox.DNSListen = "0.0.0.0"
			s.cfg.SingBox.DNSPort = next.DNSPort
		} else {
			s.cfg.SingBox.DNSListen = ""
			s.cfg.SingBox.DNSPort = 0
		}
		s.cfgMu.Unlock()
	}

	if next.Enabled && next.Mode != "tproxy" {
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
		if _, recErr := s.reconcileRuntimeWithOptions(ctx, prevRS.activeNodeID, prevRS.activeGroupID, wantStandardDesktopTUN, false); recErr != nil {
			restoreSettings()
			if st.Running {
				_, _ = s.reconcileRuntimeWithOptions(ctx, prevRS.activeNodeID, prevRS.activeGroupID, prevRS.tunEnabled, true)
			}
			return next, RouterTProxyStatus{}, &httpError{Code: http.StatusBadGateway, Msg: "切换桌面透明代理模式失败，已自动回滚：" + recErr.Error()}
		}
	} else {
		s.persistRuntimeSelection(prevRS.activeNodeID, prevRS.activeGroupID, wantStandardDesktopTUN)
	}

	if needsNftables && orch.Status().Running {
		// Wait briefly for sing-box tproxy-in port or prismray0 TUN interface before attaching nftables rules.
		ready := false
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if wantDesktopTProxy {
				if linuxTCPPortListening(next.TProxyPort) {
					ready = true
					break
				}
			} else {
				if _, ifErr := net.InterfaceByName("prismray0"); ifErr == nil {
					ready = true
					break
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !ready {
			restoreSettings()
			if st.Running {
				_, _ = s.reconcileRuntimeWithOptions(ctx, prevRS.activeNodeID, prevRS.activeGroupID, prevRS.tunEnabled, true)
			}
			targetDesc := fmt.Sprintf("sing-box TPROXY 端口 %d", next.TProxyPort)
			if wantPolicyLANRelayTUN {
				targetDesc = "sing-box TUN 虚拟网卡 prismray0"
			}
			return next, RouterTProxyStatus{}, &httpError{Code: http.StatusBadGateway, Msg: targetDesc + " 未就绪，已保持直连（Fail-Open）"}
		}
		builtInTS, blockV6 := s.desktopTransparentRuntimeFlags(next)
		script := buildDesktopTProxyUpScriptWithOptions(next, builtInTS, blockV6)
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
			return next, RouterTProxyStatus{}, &httpError{Code: http.StatusBadGateway, Msg: "挂载桌面 nftables 透明代理规则失败，已自动回滚：" + detail}
		}
		s.desktopTProxyMounted.Store(true)
	}

	return next, s.queryDesktopTProxyStatus(ctx), nil
}
