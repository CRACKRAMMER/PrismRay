// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/bits"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	authservice "github.com/CRACKRAMMER/PrismRay/backend/internal/auth"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/fileutil"
)

// RouterTProxyConfig models /opt/prismray/tproxy.conf for direct editing from PrismRay UI/API.
type RouterTProxyConfig struct {
	Enabled          bool     `json:"enabled"`
	Mode             string   `json:"mode"` // "tproxy" | "tun-system" | "tun-gvisor" | "tun-mixed"
	LanRelayEnabled  bool     `json:"lan_relay_enabled,omitempty"`
	BlockIPv6        *bool    `json:"block_ipv6,omitempty"`
	LanIface         string   `json:"lan_iface"`
	LanSubnet        string   `json:"lan_subnet"`
	BypassStartIP    string   `json:"bypass_start_ip"`
	BypassEndIP      string   `json:"bypass_end_ip"`
	BypassSrcCIDRs   []string `json:"bypass_src_cidrs"`
	ExtraBypassSrc   []string `json:"extra_bypass_src"`
	ExtraBypassDst   []string `json:"extra_bypass_dst"`
	TProxyListen     string   `json:"tproxy_listen"`
	TProxyPort       int      `json:"tproxy_port"`
	DNSEnabled       bool     `json:"dns_enabled"`
	DNSListen        string   `json:"dns_listen"`
	DNSPort          int      `json:"dns_port"`
	FWMark           string   `json:"fwmark"`
	OutboundMark     uint32   `json:"outbound_mark"`
	RouteTable       int      `json:"route_table"`
	RoutePref        int      `json:"route_pref"`
	DisableHWNAT     bool     `json:"disable_hwnat"`
	MemProfile       string   `json:"mem_profile,omitempty"`       // "auto" | "low" | "balanced" | "performance" | "custom"
	ServerGOMEMLIMIT string   `json:"server_gomemlimit,omitempty"` // e.g. "32MiB"
	CoreGOMEMLIMIT   string   `json:"core_gomemlimit,omitempty"`   // e.g. "64MiB"
	GoGC             int      `json:"go_gc,omitempty"`             // 0 (auto) or 20..200
}

// EffectiveBlockIPv6 resolves whether firewall-level global IPv6 blocking should be enforced.
func (c RouterTProxyConfig) EffectiveBlockIPv6(disableIPv6 bool) bool {
	if c.BlockIPv6 != nil {
		return *c.BlockIPv6
	}
	return disableIPv6
}

// RouterTProxyStatus summarizes live transparent proxy (TPROXY / TUN), firewall, dnsmasq, and mtkhnat status.
type RouterTProxyStatus struct {
	Supported                 bool   `json:"supported"`
	BackendType               string `json:"backend_type,omitempty"` // "openwrt" | "linux-desktop"
	PrivilegeReady            bool   `json:"privilege_ready,omitempty"`
	UnsupportedReason         string `json:"unsupported_reason,omitempty"`
	Mode                      string `json:"mode,omitempty"`
	Active                    bool   `json:"active"`
	LanRelayActive            bool   `json:"lan_relay_active,omitempty"`
	IPForwardEnabled          bool   `json:"ip_forward_enabled,omitempty"`
	BlockIPv6Active           bool   `json:"block_ipv6_active,omitempty"`
	IPTablesRules             int    `json:"iptables_rules"`
	IPRulePresent             bool   `json:"ip_rule_present"`
	DNSMasqActive             bool   `json:"dnsmasq_active"`
	DNSNATActive              bool   `json:"dns_nat_active,omitempty"`
	HWNATEnabled              bool   `json:"hwnat_enabled"`
	HWNATPresent              bool   `json:"hwnat_present"`
	BackupPresent             bool   `json:"backup_present"`
	SingBoxListening          bool   `json:"singbox_listening"`
	TunReady                  bool   `json:"tun_ready"`
	HasGvisor                 bool   `json:"has_gvisor"`
	HasTunDevice              bool   `json:"has_tun_device"`
	DNSListening              bool   `json:"dns_listening"`
	FakeIPDisabled            bool   `json:"fakeip_disabled"`
	MemTotalMB                int    `json:"mem_total_mb,omitempty"`
	EffectiveMemProfile       string `json:"effective_mem_profile,omitempty"`
	EffectiveServerGOMEMLIMIT string `json:"effective_server_gomemlimit,omitempty"`
	EffectiveCoreGOMEMLIMIT   string `json:"effective_core_gomemlimit,omitempty"`
	EffectiveGoGC             int    `json:"effective_go_gc,omitempty"`
	LastError                 string `json:"last_error,omitempty"`
}

var routerTunDeviceCheckFn = func() bool {
	_, err := os.Stat("/dev/net/tun")
	return err == nil
}

func normalizeRouterTransparentMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "tproxy":
		return "tproxy"
	case "tun-system", "system":
		return "tun-system"
	case "tun-gvisor", "gvisor":
		return "tun-gvisor"
	case "tun-mixed", "mixed":
		return "tun-mixed"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func routerTUNStackForMode(mode string) string {
	switch normalizeRouterTransparentMode(mode) {
	case "tun-system":
		return "system"
	case "tun-gvisor":
		return "gvisor"
	case "tun-mixed":
		return "mixed"
	default:
		return ""
	}
}

var (
	routerTProxyScriptOverride string
	routerTProxyConfOverride   string
	routerTProxyExecFn         = defaultExecRouterTProxy
	routerMemTotalMBFn         = readHostMemTotalMB
	fwmarkHexPattern           = regexp.MustCompile(`^0x[1-9a-fA-F][0-9a-fA-F]{0,7}$`)
	goMemLimitPattern          = regexp.MustCompile(`^([1-9][0-9]*)(KiB|MiB|GiB|KB|MB|GB|B)$`)
)

func readHostMemTotalMB() int {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.Atoi(fields[1]); err == nil && kb > 0 {
					return kb / 1024
				}
			}
			break
		}
	}
	return 0
}

func normalizeRouterMemProfile(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return "auto"
	case "low", "balanced", "performance", "custom":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func parseGoMemLimitBytes(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	m := goMemLimitPattern.FindStringSubmatch(s)
	if len(m) != 3 {
		return 0, fmt.Errorf("无效的内存限制格式：%q（示例：32MiB、64MiB、128MiB）", raw)
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("无效的内存限制数值：%q", raw)
	}
	var mult int64
	switch m[2] {
	case "B":
		mult = 1
	case "KiB":
		mult = 1024
	case "KB":
		mult = 1000
	case "MiB":
		mult = 1024 * 1024
	case "MB":
		mult = 1000 * 1000
	case "GiB":
		mult = 1024 * 1024 * 1024
	case "GB":
		mult = 1000 * 1000 * 1000
	}
	if n > (1<<62)/mult {
		return 0, fmt.Errorf("内存限制过大：%q", raw)
	}
	total := n * mult
	const minBytes int64 = 16 * 1024 * 1024
	const maxBytes int64 = 2 * 1024 * 1024 * 1024
	if total < minBytes || total > maxBytes {
		return 0, fmt.Errorf("内存限制 %q 超出安全范围（16MiB–2GiB）", raw)
	}
	return total, nil
}

type resolvedRouterMemTuning struct {
	Profile          string
	MemTotalMB       int
	ServerGOMEMLIMIT string
	CoreGOMEMLIMIT   string
	GoGC             int
}

func resolveRouterMemTuning(cfg RouterTProxyConfig) resolvedRouterMemTuning {
	prof := normalizeRouterMemProfile(cfg.MemProfile)
	memMB := routerMemTotalMBFn()
	var srv, core string
	var gc int
	switch prof {
	case "low":
		srv, core, gc = "16MiB", "24MiB", 30
	case "balanced":
		srv, core, gc = "32MiB", "64MiB", 60
	case "performance":
		srv, core, gc = "48MiB", "96MiB", 80
	case "custom":
		srv, core, gc = "32MiB", "64MiB", 60
		if strings.TrimSpace(cfg.ServerGOMEMLIMIT) != "" {
			srv = strings.TrimSpace(cfg.ServerGOMEMLIMIT)
		}
		if strings.TrimSpace(cfg.CoreGOMEMLIMIT) != "" {
			core = strings.TrimSpace(cfg.CoreGOMEMLIMIT)
		}
		if cfg.GoGC >= 20 && cfg.GoGC <= 200 {
			gc = cfg.GoGC
		}
	default:
		prof = "auto"
		switch {
		case memMB > 0 && memMB < 192:
			srv, core, gc = "16MiB", "24MiB", 30
		case memMB > 0 && memMB < 384:
			srv, core, gc = "20MiB", "36MiB", 40
		case memMB > 0 && memMB < 640:
			srv, core, gc = "24MiB", "48MiB", 50
		case memMB > 0 && memMB < 1024:
			srv, core, gc = "32MiB", "64MiB", 60
		case memMB >= 1024:
			srv, core, gc = "48MiB", "96MiB", 80
		default:
			srv, core, gc = "24MiB", "48MiB", 50
		}
	}
	return resolvedRouterMemTuning{
		Profile:          prof,
		MemTotalMB:       memMB,
		ServerGOMEMLIMIT: srv,
		CoreGOMEMLIMIT:   core,
		GoGC:             gc,
	}
}

func (s *Server) applyRouterMemTuning(cfg RouterTProxyConfig) resolvedRouterMemTuning {
	tuned := resolveRouterMemTuning(cfg)
	s.ensureOrchestrator().SetCoreMemoryTuning(tuned.CoreGOMEMLIMIT, tuned.GoGC)
	// Apply live Go runtime memory/GC tuning only on real OpenWrt hosts (never mutate test process limits).
	if isOpenWrtHostFn() && routerTProxyScriptOverride == "" {
		if b, err := parseGoMemLimitBytes(tuned.ServerGOMEMLIMIT); err == nil && b > 0 {
			debug.SetMemoryLimit(b)
		}
		if tuned.GoGC >= 20 && tuned.GoGC <= 200 {
			debug.SetGCPercent(tuned.GoGC)
		}
	}
	return tuned
}

func (s *Server) isOpenWrtRouterMode() bool {
	if s.isLinuxDesktopTProxyMode() {
		return false
	}
	return s.routerTProxyCapability().Supported
}

func (s *Server) hydrateRouterTransparentConfig() {
	if !s.isOpenWrtRouterMode() {
		return
	}
	_, confPath := s.routerTProxyPaths()
	cfg, err := parseTProxyConfFile(confPath)
	if err != nil {
		return
	}
	s.applyRouterMemTuning(cfg)
	if cfg.Enabled && cfg.DNSEnabled && s.cfg != nil {
		s.cfgMu.Lock()
		// Upgrade legacy 127.0.0.1 binding to 0.0.0.0 so per-source iptables nat REDIRECT reaches dns-in.
		if strings.TrimSpace(s.cfg.SingBox.DNSListen) == "127.0.0.1" {
			s.cfg.SingBox.DNSListen = "0.0.0.0"
		}
		s.cfgMu.Unlock()
	}
}

func defaultExecRouterTProxy(ctx context.Context, scriptPath, action string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "/bin/sh", scriptPath, action)
	return cmd.CombinedOutput()
}

func defaultRouterTProxyConfig() RouterTProxyConfig {
	cidrs, _ := ipv4RangeToCIDRs("192.168.8.1", "192.168.8.99", "192.168.8.0/24")
	return RouterTProxyConfig{
		Enabled:        false,
		Mode:           "tproxy",
		LanIface:       "br-lan",
		LanSubnet:      "192.168.8.0/24",
		BypassStartIP:  "192.168.8.1",
		BypassEndIP:    "192.168.8.99",
		BypassSrcCIDRs: cidrs,
		ExtraBypassSrc: []string{},
		ExtraBypassDst: []string{},
		TProxyListen:   "127.0.0.1",
		TProxyPort:     12345,
		DNSEnabled:     true,
		DNSListen:      "0.0.0.0",
		DNSPort:        1053,
		FWMark:         "0x1",
		OutboundMark:   255,
		RouteTable:     100,
		RoutePref:      100,
		DisableHWNAT:   true,
		MemProfile:     "auto",
	}
}

func (s *Server) routerTProxyPaths() (scriptPath, confPath string) {
	if routerTProxyScriptOverride != "" {
		conf := routerTProxyConfOverride
		if conf == "" {
			conf = filepath.Join(filepath.Dir(routerTProxyScriptOverride), "tproxy.conf")
		}
		return routerTProxyScriptOverride, conf
	}
	candidates := []string{}
	if exe, err := os.Executable(); err == nil && exe != "" {
		if resolved, sErr := filepath.EvalSymlinks(exe); sErr == nil {
			exe = resolved
		}
		candidates = append(candidates, filepath.Dir(exe))
	}
	candidates = append(candidates, "/opt/prismray")
	for _, dir := range candidates {
		sc := filepath.Join(dir, "tproxy.sh")
		if executableFile(sc) {
			return sc, filepath.Join(dir, "tproxy.conf")
		}
	}
	return "/opt/prismray/tproxy.sh", "/opt/prismray/tproxy.conf"
}

func (s *Server) routerTProxyCapability() FeatureCapability {
	if s.isLinuxDesktopTProxyMode() {
		return FeatureCapability{Supported: true}
	}
	if s.mode != authservice.ModeWeb {
		return FeatureCapability{
			Supported: false,
			Reason:    "透明代理 (TPROXY) 仅在 Linux 桌面（需 nft + ip）或 OpenWrt 路由器模式下可用",
		}
	}
	scriptPath, _ := s.routerTProxyPaths()
	if !executableFile(scriptPath) {
		return FeatureCapability{
			Supported: false,
			Reason:    "未检测到路由器 TPROXY 管理脚本 (/opt/prismray/tproxy.sh)",
		}
	}
	if !isOpenWrtHostFn() && routerTProxyScriptOverride == "" {
		return FeatureCapability{
			Supported: false,
			Reason:    "当前主机不是 OpenWrt 路由器环境",
		}
	}
	return FeatureCapability{Supported: true}
}

// ipv4RangeToCIDRs decomposes an inclusive IPv4 range [startRaw, endRaw] into the minimal set of CIDRs.
// When startRaw is the .1 gateway of a /24 lanSubnet, .0 (unusable network address) is included so
// .1-.99 decomposes cleanly into just 3 exact CIDRs (.0/26, .64/27, .96/30) without touching .100.
func ipv4RangeToCIDRs(startRaw, endRaw, lanSubnet string) ([]string, error) {
	startRaw = strings.TrimSpace(startRaw)
	endRaw = strings.TrimSpace(endRaw)
	if startRaw == "" && endRaw == "" {
		return []string{}, nil
	}
	startIP, err := netip.ParseAddr(startRaw)
	if err != nil || !startIP.Is4() {
		return nil, fmt.Errorf("无效的绕过起始 IPv4 地址：%q", startRaw)
	}
	endIP, err := netip.ParseAddr(endRaw)
	if err != nil || !endIP.Is4() {
		return nil, fmt.Errorf("无效的绕过结束 IPv4 地址：%q", endRaw)
	}
	sBytes := startIP.As4()
	eBytes := endIP.As4()
	sVal := binary.BigEndian.Uint32(sBytes[:])
	eVal := binary.BigEndian.Uint32(eBytes[:])
	if sVal > eVal {
		return nil, fmt.Errorf("绕过起始 IP (%s) 不能大于结束 IP (%s)", startIP, endIP)
	}
	if strings.TrimSpace(lanSubnet) != "" {
		pfx, pErr := netip.ParsePrefix(strings.TrimSpace(lanSubnet))
		if pErr != nil || !pfx.Addr().Is4() {
			return nil, fmt.Errorf("无效的 LAN 网段 CIDR：%q", lanSubnet)
		}
		pfx = pfx.Masked()
		if !pfx.Contains(startIP) || !pfx.Contains(endIP) {
			return nil, fmt.Errorf("绕过 IP 范围 (%s–%s) 必须位于 LAN 网段 %s 内", startIP, endIP, pfx)
		}
		netBytes := pfx.Addr().As4()
		netVal := binary.BigEndian.Uint32(netBytes[:])
		// Include network .0 when starting at gateway .1 so .1-.99 packs into 3 minimal CIDRs (.0/26, .64/27, .96/30).
		if sVal == netVal+1 {
			sVal = netVal
		}
	}

	var out []string
	cur := uint64(sVal)
	end := uint64(eVal)
	for cur <= end {
		maxBlock := uint64(1) << uint(bits.TrailingZeros64(cur))
		if cur == 0 {
			maxBlock = uint64(1) << 32
		}
		remaining := end - cur + 1
		for maxBlock > remaining {
			maxBlock >>= 1
		}
		prefixLen := 32 - bits.TrailingZeros64(maxBlock)
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], uint32(cur))
		addr := netip.AddrFrom4(buf)
		out = append(out, netip.PrefixFrom(addr, prefixLen).String())
		cur += maxBlock
	}
	return out, nil
}

func normalizeIPv4CIDRList(items []string, label string) ([]string, error) {
	if len(items) > 64 {
		return nil, fmt.Errorf("%s 最多支持 64 条规则", label)
	}
	out := make([]string, 0, len(items))
	seen := map[string]bool{}
	for _, raw := range items {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			continue
		}
		var norm string
		if strings.Contains(tok, "/") {
			pfx, err := netip.ParsePrefix(tok)
			if err != nil || !pfx.Addr().Is4() {
				return nil, fmt.Errorf("%s 包含无效 IPv4 CIDR：%q", label, tok)
			}
			norm = pfx.Masked().String()
		} else {
			ip, err := netip.ParseAddr(tok)
			if err != nil || !ip.Is4() {
				return nil, fmt.Errorf("%s 包含无效 IPv4 地址：%q", label, tok)
			}
			norm = netip.PrefixFrom(ip, 32).String()
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

func parseTProxyConfFile(path string) (RouterTProxyConfig, error) {
	cfg := defaultRouterTProxyConfig()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, err
	}
	kv := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		kv[k] = v
	}
	if v, ok := kv["ENABLED"]; ok {
		cfg.Enabled = v == "1" || strings.EqualFold(v, "true")
	}
	if v := kv["MODE"]; v != "" {
		cfg.Mode = normalizeRouterTransparentMode(v)
	}
	if v := kv["LAN_IFACE"]; v != "" {
		cfg.LanIface = v
	}
	if v := kv["LAN_SUBNET"]; v != "" {
		cfg.LanSubnet = v
	}
	if v, ok := kv["BYPASS_START_IP"]; ok {
		cfg.BypassStartIP = v
	}
	if v, ok := kv["BYPASS_END_IP"]; ok {
		cfg.BypassEndIP = v
	}
	if v, ok := kv["BYPASS_SRC_CIDRS"]; ok {
		cfg.BypassSrcCIDRs = strings.Fields(v)
	}
	if v, ok := kv["EXTRA_BYPASS_SRC"]; ok {
		cfg.ExtraBypassSrc = strings.Fields(v)
	}
	if v, ok := kv["EXTRA_BYPASS_DST"]; ok {
		cfg.ExtraBypassDst = strings.Fields(v)
	}
	if v := kv["TPROXY_LISTEN"]; v != "" {
		cfg.TProxyListen = v
	}
	if v := kv["TPROXY_PORT"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.TProxyPort = n
		}
	}
	if v, ok := kv["DNS_ENABLED"]; ok {
		cfg.DNSEnabled = v == "1" || strings.EqualFold(v, "true")
	}
	if v := kv["DNS_LISTEN"]; v != "" {
		cfg.DNSListen = v
	}
	if v := kv["DNS_PORT"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.DNSPort = n
		}
	}
	if v := kv["FWMARK"]; v != "" {
		cfg.FWMark = v
	}
	if v := kv["OUTBOUND_MARK"]; v != "" {
		if n, err := strconv.ParseUint(v, 0, 32); err == nil && n > 0 {
			cfg.OutboundMark = uint32(n)
		}
	}
	if v := kv["ROUTE_TABLE"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.RouteTable = n
		}
	}
	if v := kv["ROUTE_PREF"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.RoutePref = n
		}
	}
	if v, ok := kv["DISABLE_HWNAT"]; ok {
		cfg.DisableHWNAT = v == "1" || strings.EqualFold(v, "true")
	}
	if v, ok := kv["BLOCK_IPV6"]; ok {
		b := v == "1" || strings.EqualFold(v, "true")
		cfg.BlockIPv6 = &b
	}
	if v := kv["MEM_PROFILE"]; v != "" {
		cfg.MemProfile = normalizeRouterMemProfile(v)
	}
	if v, ok := kv["SERVER_GOMEMLIMIT"]; ok {
		cfg.ServerGOMEMLIMIT = strings.TrimSpace(v)
	}
	if v, ok := kv["CORE_GOMEMLIMIT"]; ok {
		cfg.CoreGOMEMLIMIT = strings.TrimSpace(v)
	}
	if v := kv["GO_GC"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 20 && n <= 200 {
			cfg.GoGC = n
		}
	}
	if cfg.BypassStartIP == "" && cfg.BypassEndIP == "" {
		if _, hadStart := kv["BYPASS_START_IP"]; hadStart {
			if _, hadCIDRs := kv["BYPASS_SRC_CIDRS"]; !hadCIDRs {
				cfg.BypassSrcCIDRs = []string{}
			}
		}
	} else if cidrs, err := ipv4RangeToCIDRs(cfg.BypassStartIP, cfg.BypassEndIP, cfg.LanSubnet); err == nil {
		cfg.BypassSrcCIDRs = cidrs
	}
	return cfg, nil
}

func formatTProxyConfFile(cfg RouterTProxyConfig) string {
	return formatTProxyConfFileWithOptions(cfg, false, false)
}

func formatTProxyConfFileWithOptions(cfg RouterTProxyConfig, disableIPv6, builtInTailscale bool) string {
	btoi := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	return fmt.Sprintf(`# Managed by PrismRay Router TPROXY (safe key=value format)
ENABLED=%s
MODE="%s"
LAN_IFACE="%s"
LAN_SUBNET="%s"
BYPASS_START_IP="%s"
BYPASS_END_IP="%s"
BYPASS_SRC_CIDRS="%s"
EXTRA_BYPASS_SRC="%s"
EXTRA_BYPASS_DST="%s"
TPROXY_LISTEN="%s"
TPROXY_PORT=%d
DNS_ENABLED=%s
DNS_LISTEN="%s"
DNS_PORT=%d
FWMARK="%s"
OUTBOUND_MARK="0x%x"
ROUTE_TABLE=%d
ROUTE_PREF=%d
DISABLE_HWNAT=%s
BLOCK_IPV6=%s
BUILTIN_TAILSCALE=%s
MEM_PROFILE="%s"
SERVER_GOMEMLIMIT="%s"
CORE_GOMEMLIMIT="%s"
GO_GC="%s"
`,
		btoi(cfg.Enabled),
		normalizeRouterTransparentMode(cfg.Mode),
		cfg.LanIface,
		cfg.LanSubnet,
		cfg.BypassStartIP,
		cfg.BypassEndIP,
		strings.Join(cfg.BypassSrcCIDRs, " "),
		strings.Join(cfg.ExtraBypassSrc, " "),
		strings.Join(cfg.ExtraBypassDst, " "),
		cfg.TProxyListen,
		cfg.TProxyPort,
		btoi(cfg.DNSEnabled),
		cfg.DNSListen,
		cfg.DNSPort,
		cfg.FWMark,
		cfg.OutboundMark,
		cfg.RouteTable,
		cfg.RoutePref,
		btoi(cfg.DisableHWNAT),
		btoi(cfg.EffectiveBlockIPv6(disableIPv6)),
		btoi(builtInTailscale),
		normalizeRouterMemProfile(cfg.MemProfile),
		strings.TrimSpace(cfg.ServerGOMEMLIMIT),
		strings.TrimSpace(cfg.CoreGOMEMLIMIT),
		func() string {
			if cfg.GoGC >= 20 && cfg.GoGC <= 200 {
				return strconv.Itoa(cfg.GoGC)
			}
			return ""
		}(),
	)
}

func (s *Server) validateAndNormalizeTProxyConfig(cfg *RouterTProxyConfig) error {
	cfg.Mode = normalizeRouterTransparentMode(cfg.Mode)
	switch cfg.Mode {
	case "tproxy", "tun-system", "tun-gvisor", "tun-mixed":
	default:
		return fmt.Errorf("不支持的透明代理模式：%q（可选 tproxy / tun-system / tun-gvisor / tun-mixed）", cfg.Mode)
	}
	if cfg.Mode != "tproxy" && cfg.Enabled {
		if !routerTunDeviceCheckFn() {
			return fmt.Errorf("未检测到 /dev/net/tun 设备（缺少 kmod-tun 内核模块），请先安装 kmod-tun 或切换为 TPROXY 模式")
		}
		if cfg.Mode == "tun-gvisor" || cfg.Mode == "tun-mixed" {
			sbPath := strings.TrimSpace(s.SingBoxBinary())
			if executableFile(sbPath) {
				meta := detectCoreMeta(sbPath)
				if meta.TagsKnown && !meta.HasGvisor {
					return fmt.Errorf("当前 sing-box 核心未编入 with_gvisor，无法启用 %s；请切换为 TPROXY 或 TUN (system) 模式", cfg.Mode)
				}
			}
		}
	}
	cfg.LanIface = strings.TrimSpace(cfg.LanIface)
	if cfg.LanIface == "" {
		cfg.LanIface = "br-lan"
	}
	if !isValidInterfaceName(cfg.LanIface) || isDisallowedOutboundInterface(cfg.LanIface) {
		return fmt.Errorf("无效的 LAN 接口名称：%q", cfg.LanIface)
	}
	cfg.LanSubnet = strings.TrimSpace(cfg.LanSubnet)
	if cfg.LanSubnet == "" {
		cfg.LanSubnet = "192.168.8.0/24"
	}
	pfx, err := netip.ParsePrefix(cfg.LanSubnet)
	if err != nil || !pfx.Addr().Is4() {
		return fmt.Errorf("无效的 LAN 网段 IPv4 CIDR：%q", cfg.LanSubnet)
	}
	cfg.LanSubnet = pfx.Masked().String()

	cfg.BypassStartIP = strings.TrimSpace(cfg.BypassStartIP)
	cfg.BypassEndIP = strings.TrimSpace(cfg.BypassEndIP)
	cidrs, err := ipv4RangeToCIDRs(cfg.BypassStartIP, cfg.BypassEndIP, cfg.LanSubnet)
	if err != nil {
		return err
	}
	cfg.BypassSrcCIDRs = cidrs

	extraSrc, err := normalizeIPv4CIDRList(cfg.ExtraBypassSrc, "额外绕过源地址")
	if err != nil {
		return err
	}
	cfg.ExtraBypassSrc = extraSrc

	extraDst, err := normalizeIPv4CIDRList(cfg.ExtraBypassDst, "额外绕过目标网段")
	if err != nil {
		return err
	}
	cfg.ExtraBypassDst = extraDst

	cfg.TProxyListen = strings.Trim(strings.TrimSpace(cfg.TProxyListen), "[]")
	if cfg.TProxyListen == "" {
		cfg.TProxyListen = "127.0.0.1"
	}
	if tpAddr, parseErr := netip.ParseAddr(cfg.TProxyListen); parseErr != nil || !tpAddr.Is4() {
		return fmt.Errorf("无效的 TPROXY 监听 IPv4 地址：%q（建议使用 127.0.0.1）", cfg.TProxyListen)
	}
	if cfg.TProxyPort == 0 {
		cfg.TProxyPort = 12345
	}
	if cfg.TProxyPort < 1 || cfg.TProxyPort > 65535 {
		return fmt.Errorf("TPROXY 端口超出范围 (1-65535)")
	}

	cfg.DNSListen = strings.Trim(strings.TrimSpace(cfg.DNSListen), "[]")
	if cfg.DNSListen == "" {
		cfg.DNSListen = "0.0.0.0"
	}
	if dnsAddr, parseErr := netip.ParseAddr(cfg.DNSListen); parseErr != nil || !dnsAddr.Is4() {
		return fmt.Errorf("无效的 DNS 监听 IPv4 地址：%q（建议使用 0.0.0.0 或路由器 LAN IP）", cfg.DNSListen)
	}
	cfg.MemProfile = normalizeRouterMemProfile(cfg.MemProfile)
	switch cfg.MemProfile {
	case "auto", "low", "balanced", "performance", "custom":
	default:
		return fmt.Errorf("不支持的内存调优档位：%q（可选 auto / low / balanced / performance / custom）", cfg.MemProfile)
	}
	cfg.ServerGOMEMLIMIT = strings.TrimSpace(cfg.ServerGOMEMLIMIT)
	cfg.CoreGOMEMLIMIT = strings.TrimSpace(cfg.CoreGOMEMLIMIT)
	if cfg.ServerGOMEMLIMIT != "" {
		if _, err := parseGoMemLimitBytes(cfg.ServerGOMEMLIMIT); err != nil {
			return fmt.Errorf("控制面 %w", err)
		}
	}
	if cfg.CoreGOMEMLIMIT != "" {
		if _, err := parseGoMemLimitBytes(cfg.CoreGOMEMLIMIT); err != nil {
			return fmt.Errorf("核心 %w", err)
		}
	}
	if cfg.GoGC != 0 && (cfg.GoGC < 20 || cfg.GoGC > 200) {
		return fmt.Errorf("GOGC 需为 0（自动）或 20–200 之间的整数")
	}
	if cfg.DNSPort == 0 {
		cfg.DNSPort = 1053
	}
	if cfg.DNSPort < 1 || cfg.DNSPort > 65535 {
		return fmt.Errorf("DNS 端口超出范围 (1-65535)")
	}
	if cfg.DNSPort == 53 {
		return fmt.Errorf("sing-box 独立 DNS 不能抢占 dnsmasq 的 53 端口，请使用如 1053 的独立端口")
	}
	if cfg.DNSEnabled && cfg.DNSPort == cfg.TProxyPort {
		return fmt.Errorf("TPROXY 端口 (%d) 不能与 DNS 端口相同", cfg.TProxyPort)
	}

	cfg.FWMark = strings.TrimSpace(cfg.FWMark)
	if cfg.FWMark == "" {
		cfg.FWMark = "0x1"
	}
	if !fwmarkHexPattern.MatchString(cfg.FWMark) {
		return fmt.Errorf("无效的 fwmark 十六进制值：%q（例如 0x1）", cfg.FWMark)
	}
	fwVal, _ := strconv.ParseUint(cfg.FWMark, 0, 32)
	if cfg.OutboundMark == 0 {
		cfg.OutboundMark = 255
	}
	if cfg.OutboundMark > 0xffffff {
		return fmt.Errorf("出站防回环标记 outbound_mark 超出安全范围")
	}
	if uint64(cfg.OutboundMark) == fwVal {
		return fmt.Errorf("出站标记 (0x%x) 不能与 TPROXY 策略路由标记 (%s) 相同", cfg.OutboundMark, cfg.FWMark)
	}

	if cfg.RouteTable == 0 {
		cfg.RouteTable = 100
	}
	if cfg.RouteTable < 1 || cfg.RouteTable > 252 {
		return fmt.Errorf("策略路由表号必须在 1..252 之间（避开系统保留表）")
	}
	if cfg.RoutePref == 0 {
		cfg.RoutePref = 100
	}
	if cfg.RoutePref < 10 || cfg.RoutePref > 32000 {
		return fmt.Errorf("策略路由优先级必须在 10..32000 之间（避开 GL.iNet 表 16800）")
	}

	// Cross-check full port pool conflicts against live core & custom listeners.
	if live := s.configSnapshot(); live != nil {
		testCfg := *live
		if cfg.Mode == "tproxy" {
			testCfg.SingBox.TProxyPort = cfg.TProxyPort
		} else {
			testCfg.SingBox.TProxyPort = 0
		}
		if cfg.DNSEnabled {
			testCfg.SingBox.DNSPort = cfg.DNSPort
		} else {
			testCfg.SingBox.DNSPort = 0
		}
		if err := s.validateCorePortConflicts(&testCfg); err != nil {
			return err
		}
	}
	if cfg.Enabled {
		// Enforce conflict guardrail: closed-source mtkhnat must be disabled when TPROXY is enabled.
		cfg.DisableHWNAT = true
	}
	return nil
}

func (s *Server) queryRouterTProxyStatus(ctx context.Context) RouterTProxyStatus {
	if s.isLinuxDesktopTProxyMode() {
		return s.queryDesktopTProxyStatus(ctx)
	}
	capInfo := s.routerTProxyCapability()
	if !capInfo.Supported {
		return RouterTProxyStatus{
			Supported:         false,
			UnsupportedReason: capInfo.Reason,
		}
	}
	scriptPath, _ := s.routerTProxyPaths()
	hasGvisor := true
	if sbPath := strings.TrimSpace(s.SingBoxBinary()); executableFile(sbPath) {
		meta := detectCoreMeta(sbPath)
		if meta.TagsKnown {
			hasGvisor = meta.HasGvisor
		}
	}
	hasTunDev := routerTunDeviceCheckFn()
	st := RouterTProxyStatus{
		Supported:      true,
		BackendType:    "openwrt",
		PrivilegeReady: true,
		FakeIPDisabled: true,
		HasGvisor:      hasGvisor,
		HasTunDevice:   hasTunDev,
	}
	out, err := routerTProxyExecFn(ctx, scriptPath, "status")
	if err != nil {
		st.LastError = strings.TrimSpace(string(out))
		if st.LastError == "" {
			st.LastError = err.Error()
		}
		return st
	}
	raw := strings.TrimSpace(string(out))
	if idx := strings.LastIndex(raw, "{"); idx >= 0 {
		raw = raw[idx:]
	}
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		st.LastError = "failed to parse tproxy.sh status: " + err.Error()
	}
	st.Supported = true
	st.BackendType = "openwrt"
	st.PrivilegeReady = true
	st.FakeIPDisabled = true
	st.HasGvisor = hasGvisor
	st.HasTunDevice = hasTunDev
	_, confPath := s.routerTProxyPaths()
	if cfg, cErr := parseTProxyConfFile(confPath); cErr == nil {
		tuned := resolveRouterMemTuning(cfg)
		st.MemTotalMB = tuned.MemTotalMB
		st.EffectiveMemProfile = tuned.Profile
		st.EffectiveServerGOMEMLIMIT = tuned.ServerGOMEMLIMIT
		st.EffectiveCoreGOMEMLIMIT = tuned.CoreGOMEMLIMIT
		st.EffectiveGoGC = tuned.GoGC
	}
	return st
}

// syncRouterTProxyAfterStart is called right after sing-box starts successfully (Fail-Open lifecycle).
func (s *Server) syncRouterTProxyAfterStart(ctx context.Context) {
	if s.isLinuxDesktopTProxyMode() {
		s.syncDesktopTProxyAfterStart(ctx)
		return
	}
	if !s.routerTProxyCapability().Supported {
		return
	}
	scriptPath, confPath := s.routerTProxyPaths()
	cfg, err := parseTProxyConfFile(confPath)
	if err != nil || !cfg.Enabled {
		return
	}
	if out, runErr := routerTProxyExecFn(ctx, scriptPath, "start"); runErr != nil {
		s.ensureOrchestrator().AppendLog("tproxy", "warn", "TPROXY 透明代理规则自动挂载失败: "+strings.TrimSpace(string(out))+" ("+runErr.Error()+")")
	} else {
		s.routerTProxyMounted.Store(true)
		bypassNote := "全段代理"
		if cfg.BypassStartIP != "" && cfg.BypassEndIP != "" {
			bypassNote = fmt.Sprintf("绕过 %s–%s", cfg.BypassStartIP, cfg.BypassEndIP)
		}
		s.ensureOrchestrator().AppendLog("tproxy", "info", fmt.Sprintf("TPROXY 透明代理已激活（端口 %d，%s）", cfg.TProxyPort, bypassNote))
	}
}

// resyncTransparentFirewallOnRoutingChange re-writes tproxy.conf / nftables when DisableIPv6 or
// built-in Tailscale changes while transparent proxy is active. Caller holds s.opMu.
func (s *Server) resyncTransparentFirewallOnRoutingChange(ctx context.Context) {
	if s.isLinuxDesktopTProxyMode() {
		s.syncDesktopTProxyAfterStart(ctx)
		return
	}
	if !s.routerTProxyCapability().Supported {
		return
	}
	scriptPath, confPath := s.routerTProxyPaths()
	cfg, err := parseTProxyConfFile(confPath)
	if err != nil || !cfg.Enabled {
		return
	}
	disableIPv6, builtInTS := s.routerTransparentRuntimeFlags()
	if err := fileutil.WritePrivate(confPath, []byte(formatTProxyConfFileWithOptions(cfg, disableIPv6, builtInTS))); err != nil {
		return
	}
	_, _ = routerTProxyExecFn(ctx, scriptPath, "start")
}

func (s *Server) routerTransparentRuntimeFlags() (disableIPv6, builtInTailscale bool) {
	disableIPv6 = true
	if p, err := s.routingProfile(); err == nil {
		disableIPv6 = !p.IPv6Enabled()
	}
	if tsCfg, err := s.tailscaleConfig(false); err == nil && tsCfg.Enabled {
		builtInTailscale = true
	}
	return disableIPv6, builtInTailscale
}

// stopRouterTProxyIfActive tears down iptables/nftables TPROXY chains & NAT DNS rules (Fail-Open).
// Short-circuits without forking tproxy.sh when no transparent rules are mounted.
func (s *Server) stopRouterTProxyIfActive() {
	if s.isLinuxDesktopTProxyMode() {
		s.stopDesktopTProxyIfActive(context.Background())
		return
	}
	if !s.routerTProxyCapability().Supported {
		return
	}
	scriptPath, _ := s.routerTProxyPaths()
	stateFile := filepath.Join(filepath.Dir(scriptPath), "data", "tproxy.state")
	if !s.routerTProxyMounted.Load() {
		_, stateErr := os.Stat(stateFile)
		_, legacyDNSErr := os.Stat("/tmp/dnsmasq.d/99-prismray-dns.conf")
		if os.IsNotExist(stateErr) && os.IsNotExist(legacyDNSErr) {
			return
		}
	}
	if _, err := routerTProxyExecFn(context.Background(), scriptPath, "stop"); err == nil {
		s.routerTProxyMounted.Store(false)
	}
}

func (s *Server) applyRouterTProxyConfig(ctx context.Context, next RouterTProxyConfig) (RouterTProxyConfig, RouterTProxyStatus, error) {
	if err := s.validateAndNormalizeTProxyConfig(&next); err != nil {
		return next, RouterTProxyStatus{}, &httpError{Code: http.StatusBadRequest, Msg: err.Error()}
	}
	scriptPath, confPath := s.routerTProxyPaths()

	s.opMu.Lock()
	defer s.opMu.Unlock()

	prevConfRaw, hadPrevConf := []byte(nil), false
	if raw, err := os.ReadFile(confPath); err == nil {
		prevConfRaw = raw
		hadPrevConf = true
	}
	prevSettingsRaw, hadPrevSettings := []byte(nil), false
	if s.settingsPath != "" {
		if raw, err := os.ReadFile(s.settingsPath); err == nil {
			prevSettingsRaw = raw
			hadPrevSettings = true
		}
	}
	prevCfg := s.configSnapshot()

	rollbackAll := func() {
		if hadPrevConf {
			_ = fileutil.WritePrivate(confPath, prevConfRaw)
		} else {
			_ = os.Remove(confPath)
		}
		if prevCfg != nil {
			s.cfgMu.Lock()
			s.cfg.SingBox.TProxyListen = prevCfg.SingBox.TProxyListen
			s.cfg.SingBox.TProxyPort = prevCfg.SingBox.TProxyPort
			s.cfg.SingBox.RouterTUNStack = prevCfg.SingBox.RouterTUNStack
			s.cfg.SingBox.DNSListen = prevCfg.SingBox.DNSListen
			s.cfg.SingBox.DNSPort = prevCfg.SingBox.DNSPort
			s.cfg.SingBox.DefaultMark = prevCfg.SingBox.DefaultMark
			s.cfgMu.Unlock()
			if s.settingsPath != "" {
				if hadPrevSettings {
					_ = os.WriteFile(s.settingsPath, prevSettingsRaw, 0o600)
				} else {
					_ = prevCfg.Save(s.settingsPath)
				}
			}
			if s.store != nil {
				_ = s.store.PutSetting("app.settings", prevCfg)
			}
		}
	}

	disableIPv6, builtInTS := s.routerTransparentRuntimeFlags()
	if err := fileutil.WritePrivate(confPath, []byte(formatTProxyConfFileWithOptions(next, disableIPv6, builtInTS))); err != nil {
		return next, RouterTProxyStatus{}, fmt.Errorf("写入 %s 失败: %w", confPath, err)
	}
	s.applyRouterMemTuning(next)

	// Sync sing-box TPROXY / Router TUN / DNS / DefaultMark into live & persisted settings.json.
	if s.cfg != nil {
		s.cfgMu.Lock()
		if next.Enabled {
			if tunStack := routerTUNStackForMode(next.Mode); tunStack != "" {
				s.cfg.SingBox.TProxyListen = ""
				s.cfg.SingBox.TProxyPort = 0
				s.cfg.SingBox.RouterTUNStack = tunStack
			} else {
				s.cfg.SingBox.TProxyListen = next.TProxyListen
				s.cfg.SingBox.TProxyPort = next.TProxyPort
				s.cfg.SingBox.RouterTUNStack = ""
			}
			if next.DNSEnabled {
				dnsBind := next.DNSListen
				if dnsBind == "" || dnsBind == "127.0.0.1" {
					// iptables nat REDIRECT rewrites dst to br-lan IP; bind 0.0.0.0 so redirected LAN DNS succeeds.
					dnsBind = "0.0.0.0"
				}
				s.cfg.SingBox.DNSListen = dnsBind
				s.cfg.SingBox.DNSPort = next.DNSPort
			} else {
				s.cfg.SingBox.DNSListen = ""
				s.cfg.SingBox.DNSPort = 0
			}
			s.cfg.SingBox.DefaultMark = next.OutboundMark
		} else {
			s.cfg.SingBox.TProxyListen = ""
			s.cfg.SingBox.TProxyPort = 0
			s.cfg.SingBox.RouterTUNStack = ""
			s.cfg.SingBox.DNSListen = ""
			s.cfg.SingBox.DNSPort = 0
			s.cfg.SingBox.DefaultMark = 0
		}
		updatedCfg := *s.cfg
		s.cfgMu.Unlock()

		if s.settingsPath != "" {
			if err := updatedCfg.Save(s.settingsPath); err != nil {
				rollbackAll()
				return next, RouterTProxyStatus{}, fmt.Errorf("保存 settings.json 失败: %w", err)
			}
		}
		if s.store != nil {
			_ = s.store.PutSetting("app.settings", &updatedCfg)
		}
	}

	// Tear down iptables/dnsmasq BEFORE reloading sing-box when disabling or switching transparent engine mode (Fail-Open).
	prevMode := "tproxy"
	if prevCfg != nil && strings.TrimSpace(prevCfg.SingBox.RouterTUNStack) != "" {
		prevMode = "tun-" + strings.ToLower(strings.TrimSpace(prevCfg.SingBox.RouterTUNStack))
	}
	if !next.Enabled || prevMode != next.Mode {
		_, _ = routerTProxyExecFn(ctx, scriptPath, "stop")
		s.routerTProxyMounted.Store(false)
	}

	// Reconcile sing-box if running (or start sing-box if enabling TPROXY with available nodes).
	// Skip auto-sync inside reconcileRuntime so we mount tproxy.sh exactly once below (avoiding double dnsmasq restart).
	orch := s.ensureOrchestrator()
	st := orch.Status()
	rs := s.runtimeState()
	shouldStart := st.Running || (next.Enabled && s.store != nil && len(s.store.List()) > 0)
	if shouldStart {
		if _, recErr := s.reconcileRuntimeWithOptions(ctx, rs.activeNodeID, rs.activeGroupID, false, false); recErr != nil {
			rollbackAll()
			if st.Running {
				_, _ = s.reconcileRuntimeWithOptions(ctx, rs.activeNodeID, rs.activeGroupID, false, true)
			} else if orch.Status().Running {
				orch.Stop()
			}
			return next, RouterTProxyStatus{}, &httpError{Code: http.StatusBadGateway, Msg: "重载 sing-box 透明代理配置失败，已自动回滚：" + recErr.Error()}
		}
	}

	if next.Enabled {
		if !orch.Status().Running {
			// Proxy has no nodes yet; keep tproxy.conf saved with Fail-Open (rules will mount once proxy starts).
			return next, s.queryRouterTProxyStatus(ctx), nil
		}
		if out, runErr := routerTProxyExecFn(ctx, scriptPath, "start"); runErr != nil {
			_, _ = routerTProxyExecFn(ctx, scriptPath, "stop")
			s.routerTProxyMounted.Store(false)
			rollbackAll()
			if st.Running {
				_, _ = s.reconcileRuntimeWithOptions(ctx, rs.activeNodeID, rs.activeGroupID, false, true)
			} else if orch.Status().Running {
				orch.Stop()
			}
			detail := strings.TrimSpace(string(out))
			if detail == "" {
				detail = runErr.Error()
			}
			return next, RouterTProxyStatus{}, &httpError{Code: http.StatusBadGateway, Msg: "挂载 TPROXY 规则失败，已回滚为直连（Fail-Open）：" + detail}
		}
		s.routerTProxyMounted.Store(true)
	}

	return next, s.queryRouterTProxyStatus(ctx), nil
}

func (s *Server) handleRouterTProxy(w http.ResponseWriter, r *http.Request) {
	capInfo := s.routerTProxyCapability()
	if r.Method == http.MethodGet {
		if !capInfo.Supported {
			writeJSON(w, http.StatusOK, map[string]any{
				"config": defaultRouterTProxyConfig(),
				"status": RouterTProxyStatus{
					Supported:         false,
					UnsupportedReason: capInfo.Reason,
				},
			})
			return
		}
		if s.isLinuxDesktopTProxyMode() {
			writeJSON(w, http.StatusOK, map[string]any{
				"config": s.loadDesktopTProxyConfig(),
				"status": s.queryDesktopTProxyStatus(r.Context()),
			})
			return
		}
		_, confPath := s.routerTProxyPaths()
		cfg, err := parseTProxyConfFile(confPath)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"config": cfg,
			"status": s.queryRouterTProxyStatus(r.Context()),
		})
		return
	}
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !capInfo.Supported {
		http.Error(w, capInfo.Reason, http.StatusBadRequest)
		return
	}
	var req RouterTProxyConfig
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var (
		saved  RouterTProxyConfig
		status RouterTProxyStatus
		err    error
	)
	if s.isLinuxDesktopTProxyMode() {
		saved, status, err = s.applyDesktopTransparentConfig(r.Context(), req)
	} else {
		saved, status, err = s.applyRouterTProxyConfig(r.Context(), req)
	}
	if err != nil {
		respondError(w, err, http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config": saved,
		"status": status,
	})
}

func (s *Server) handleRouterTProxyToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	capInfo := s.routerTProxyCapability()
	if !capInfo.Supported {
		http.Error(w, capInfo.Reason, http.StatusBadRequest)
		return
	}
	if s.isLinuxDesktopTProxyMode() {
		http.Error(w, "桌面端不支持路由器硬件加速 (mtkhnat) 控制", http.StatusBadRequest)
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.isLinuxDesktopTProxyMode() {
		cfg := s.loadDesktopTProxyConfig()
		cfg.Enabled = req.Enabled
		saved, status, err := s.applyDesktopTransparentConfig(r.Context(), cfg)
		if err != nil {
			respondError(w, err, http.StatusBadGateway)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"config": saved,
			"status": status,
		})
		return
	}
	_, confPath := s.routerTProxyPaths()
	cfg, err := parseTProxyConfFile(confPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	cfg.Enabled = req.Enabled
	saved, status, err := s.applyRouterTProxyConfig(r.Context(), cfg)
	if err != nil {
		respondError(w, err, http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config": saved,
		"status": status,
	})
}

func (s *Server) handleRouterTProxyReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	capInfo := s.routerTProxyCapability()
	if !capInfo.Supported {
		http.Error(w, capInfo.Reason, http.StatusBadRequest)
		return
	}
	if s.isLinuxDesktopTProxyMode() {
		http.Error(w, "桌面端不支持路由器硬件加速 (mtkhnat) 控制", http.StatusBadRequest)
		return
	}
	if s.isLinuxDesktopTProxyMode() {
		cfg := s.loadDesktopTProxyConfig()
		_, status, err := s.applyDesktopTransparentConfig(r.Context(), cfg)
		if err != nil {
			respondError(w, err, http.StatusBadGateway)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"reloaded": true,
			"status":   status,
		})
		return
	}
	scriptPath, _ := s.routerTProxyPaths()
	s.opMu.Lock()
	out, err := routerTProxyExecFn(r.Context(), scriptPath, "reload")
	s.opMu.Unlock()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail == "" {
			detail = err.Error()
		}
		http.Error(w, "重载 TPROXY 规则失败："+detail, http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"reloaded": true,
		"status":   s.queryRouterTProxyStatus(r.Context()),
	})
}

func (s *Server) handleRouterTProxyHWNAT(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	capInfo := s.routerTProxyCapability()
	if !capInfo.Supported {
		http.Error(w, capInfo.Reason, http.StatusBadRequest)
		return
	}
	if s.isLinuxDesktopTProxyMode() {
		http.Error(w, "桌面端不支持路由器硬件加速 (mtkhnat) 控制", http.StatusBadRequest)
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	scriptPath, confPath := s.routerTProxyPaths()
	if req.Enabled {
		if cfg, err := parseTProxyConfFile(confPath); err == nil && cfg.Enabled {
			http.Error(w, "TPROXY 透明代理运行中禁止开启闭源 mtkhnat 硬件加速（会导致分流失效与断流），请先关闭 TPROXY", http.StatusConflict)
			return
		}
	}
	action := "hwnat-off"
	if req.Enabled {
		action = "hwnat-restore"
	}
	s.opMu.Lock()
	out, err := routerTProxyExecFn(r.Context(), scriptPath, action)
	s.opMu.Unlock()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail == "" {
			detail = err.Error()
		}
		http.Error(w, "切换硬件加速失败："+detail, http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": s.queryRouterTProxyStatus(r.Context()),
	})
}
