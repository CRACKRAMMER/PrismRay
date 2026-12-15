// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/CRACKRAMMER/PrismRay/backend/internal/appconfig"
	authservice "github.com/CRACKRAMMER/PrismRay/backend/internal/auth"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/config"
	sbcfg "github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/ruleset"
)

func (s *Server) SetSettingsPath(path string) { s.settingsPath = path }

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func isValidBindHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" {
		return false
	}
	if isLoopbackHost(h) || h == "0.0.0.0" || h == "::" {
		return true
	}
	return net.ParseIP(h) != nil
}

func isDisallowedOutboundInterface(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	return low == "lo" || strings.HasPrefix(low, "prismray")
}

func isValidInterfaceName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.' || r == ':' || r == '@') {
			return false
		}
	}
	return true
}

// NetworkInterfaceInfo summarizes an OS network interface for inbound IP / outbound NIC pickers.
type NetworkInterfaceInfo struct {
	Name               string   `json:"name"`
	Up                 bool     `json:"up"`
	Loopback           bool     `json:"loopback"`
	IPv4               []string `json:"ipv4,omitempty"`
	IPv4Subnets        []string `json:"ipv4_subnets,omitempty"`
	IPv6               []string `json:"ipv6,omitempty"`
	HasDefaultRoute    bool     `json:"has_default_route,omitempty"`
	DefaultRouteMetric int      `json:"default_route_metric,omitempty"`
	Gateway            string   `json:"gateway,omitempty"`
	IsVirtual          bool     `json:"is_virtual,omitempty"`
	IsPrimaryDefault   bool     `json:"is_primary_default,omitempty"`
}

type hostDefaultRoute struct {
	Gateway string
	Metric  int
}

func isVirtualInterfaceName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || low == "lo" {
		return true
	}
	// Match numbered loopback / Apple SoftAP interfaces (lo0, ap1, etc.)
	if (strings.HasPrefix(low, "lo") || strings.HasPrefix(low, "ap")) && len(low) >= 3 && low[2] >= '0' && low[2] <= '9' {
		return true
	}
	for _, pfx := range []string{
		"prismray", "tailscale", "zt", "docker", "virbr", "veth",
		"br-", "bridge", "tun", "tap", "wg", "utun", "podman", "cni",
		"flannel", "kube", "dummy", "awdl", "llw", "anpi", "gif",
		"stf", "ipsec", "feth", "vmenet", "vmnet", "vboxnet", "pktap", "xhc",
	} {
		if strings.HasPrefix(low, pfx) {
			return true
		}
	}
	return false
}

// parseLinuxDefaultRoutes parses /proc/net/route text and returns the lowest-metric IPv4 default route per interface.
func parseLinuxDefaultRoutes(raw string) map[string]hostDefaultRoute {
	routes := map[string]hostDefaultRoute{}
	lines := strings.Split(raw, "\n")
	for i := 1; i < len(lines); i++ {
		fields := strings.Fields(lines[i])
		if len(fields) < 8 {
			continue
		}
		iface := strings.TrimSpace(fields[0])
		destHex := fields[1]
		gwHex := fields[2]
		flagsVal, fErr := strconv.ParseUint(fields[3], 16, 32)
		metricVal, mErr := strconv.Atoi(fields[6])
		maskHex := fields[7]
		if fErr != nil || mErr != nil || (flagsVal&0x1) == 0 {
			continue
		}
		if destHex != "00000000" || maskHex != "00000000" {
			continue
		}
		gw := ""
		if gwU32, gErr := strconv.ParseUint(gwHex, 16, 32); gErr == nil && gwU32 != 0 {
			gw = fmt.Sprintf("%d.%d.%d.%d", byte(gwU32), byte(gwU32>>8), byte(gwU32>>16), byte(gwU32>>24))
		}
		if prev, exists := routes[iface]; !exists || metricVal < prev.Metric {
			routes[iface] = hostDefaultRoute{Gateway: gw, Metric: metricVal}
		}
	}
	return routes
}

// parseDarwinDefaultRoutes parses `netstat -rn -f inet` output on macOS and ranks default routes
// by service order (global unscoped default routes strictly outrank `I` ifscope secondary routes).
func parseDarwinDefaultRoutes(raw string) map[string]hostDefaultRoute {
	routes := map[string]hostDefaultRoute{}
	order := 0
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != "default" {
			continue
		}
		gwField := fields[1]
		flags := fields[2]
		iface := strings.TrimSpace(fields[3])
		if iface == "" || !strings.Contains(flags, "U") {
			continue
		}
		order++
		metric := order * 10
		if strings.Contains(flags, "I") {
			// Interface-scoped secondary default route on macOS (UGScIg)
			metric = 1000 + order*10
		}
		gw := ""
		if ip := net.ParseIP(gwField); ip != nil && ip.To4() != nil {
			gw = ip.To4().String()
		}
		if prev, exists := routes[iface]; !exists || metric < prev.Metric {
			routes[iface] = hostDefaultRoute{Gateway: gw, Metric: metric}
		}
	}
	return routes
}

var (
	darwinRouteCacheMu sync.Mutex
	darwinRouteCacheAt time.Time
	darwinRouteCache   map[string]hostDefaultRoute
)

func readHostDefaultRoutes() map[string]hostDefaultRoute {
	switch runtime.GOOS {
	case "linux":
		raw, err := os.ReadFile("/proc/net/route")
		if err != nil {
			return nil
		}
		return parseLinuxDefaultRoutes(string(raw))
	case "darwin":
		darwinRouteCacheMu.Lock()
		if time.Since(darwinRouteCacheAt) < 3*time.Second && darwinRouteCache != nil {
			cached := make(map[string]hostDefaultRoute, len(darwinRouteCache))
			for k, v := range darwinRouteCache {
				cached[k] = v
			}
			darwinRouteCacheMu.Unlock()
			return cached
		}
		darwinRouteCacheMu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		netstatBin := "/usr/sbin/netstat"
		if _, err := os.Stat(netstatBin); err != nil {
			netstatBin = "netstat"
		}
		out, err := exec.CommandContext(ctx, netstatBin, "-rn", "-f", "inet").Output()
		if err != nil {
			return nil
		}
		parsed := parseDarwinDefaultRoutes(string(out))
		darwinRouteCacheMu.Lock()
		darwinRouteCache = parsed
		darwinRouteCacheAt = time.Now()
		darwinRouteCacheMu.Unlock()
		return parsed
	default:
		return nil
	}
}

func inspectNetworkInterfaces() (list []NetworkInterfaceInfo, primaryDefault string, physicalIPv4Count int, err error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, "", 0, err
	}
	defRoutes := readHostDefaultRoutes()
	out := make([]NetworkInterfaceInfo, 0, len(ifaces))
	for _, iface := range ifaces {
		name := strings.TrimSpace(iface.Name)
		if name == "" || strings.HasPrefix(name, "prismray") {
			continue
		}
		isLoop := iface.Flags&net.FlagLoopback != 0
		isUp := iface.Flags&net.FlagUp != 0
		isVirt := isLoop || isVirtualInterfaceName(name)
		info := NetworkInterfaceInfo{
			Name:      name,
			Up:        isUp,
			Loopback:  isLoop,
			IsVirtual: isVirt,
		}
		if dr, ok := defRoutes[name]; ok {
			info.HasDefaultRoute = true
			info.DefaultRouteMetric = dr.Metric
			info.Gateway = dr.Gateway
		}
		if addrs, aErr := iface.Addrs(); aErr == nil {
			seenSubnet := map[string]bool{}
			for _, addr := range addrs {
				var ip net.IP
				var ipNet *net.IPNet
				switch v := addr.(type) {
				case *net.IPNet:
					ip = v.IP
					ipNet = v
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil {
					continue
				}
				if v4 := ip.To4(); v4 != nil {
					if v4.IsLinkLocalUnicast() {
						continue
					}
					info.IPv4 = append(info.IPv4, v4.String())
					if ipNet != nil && !v4.IsLoopback() {
						ones, bits := ipNet.Mask.Size()
						if bits == 32 && ones > 0 && ones < 32 {
							if a4, ok := netip.AddrFromSlice(v4); ok {
								cidr := netip.PrefixFrom(a4, ones).Masked().String()
								if !seenSubnet[cidr] {
									seenSubnet[cidr] = true
									info.IPv4Subnets = append(info.IPv4Subnets, cidr)
								}
							}
						}
					}
				} else if ip.To16() != nil && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() {
					info.IPv6 = append(info.IPv6, ip.String())
				}
			}
		}
		if isUp && !isVirt && len(info.IPv4) > 0 {
			physicalIPv4Count++
		}
		out = append(out, info)
	}

	bestIdx := -1
	for i := range out {
		it := out[i]
		if !it.Up || it.Loopback || it.IsVirtual || !it.HasDefaultRoute {
			continue
		}
		if bestIdx < 0 || it.DefaultRouteMetric < out[bestIdx].DefaultRouteMetric ||
			(it.DefaultRouteMetric == out[bestIdx].DefaultRouteMetric && it.Name < out[bestIdx].Name) {
			bestIdx = i
		}
	}
	if bestIdx >= 0 {
		out[bestIdx].IsPrimaryDefault = true
		primaryDefault = out[bestIdx].Name
	}

	rank := func(it NetworkInterfaceInfo) int {
		switch {
		case it.IsPrimaryDefault:
			return 0
		case it.Up && !it.IsVirtual && it.HasDefaultRoute:
			return 1
		case it.Up && !it.IsVirtual && len(it.IPv4) > 0:
			return 2
		case it.Up && !it.Loopback && len(it.IPv4) > 0:
			return 3
		case it.Up && !it.Loopback:
			return 4
		case it.Up && it.Loopback:
			return 5
		default:
			return 6
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := rank(out[i]), rank(out[j])
		if ri != rj {
			return ri < rj
		}
		if out[i].HasDefaultRoute && out[j].HasDefaultRoute && out[i].DefaultRouteMetric != out[j].DefaultRouteMetric {
			return out[i].DefaultRouteMetric < out[j].DefaultRouteMetric
		}
		return out[i].Name < out[j].Name
	})
	return out, primaryDefault, physicalIPv4Count, nil
}

type multiNICResolution struct {
	EffectiveDefault string
	MultiNIC         bool
	AutoPinned       bool
	FellBack         bool
	SecondarySubnets []sbcfg.InterfaceDirectSubnet
}

var tailscaleCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")

func shouldSkipSecondarySubnetInterface(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || low == "lo" {
		return true
	}
	for _, pfx := range []string{
		"prismray", "tailscale", "utun", "tun", "awdl", "llw", "anpi", "gif", "stf", "pktap", "xhc",
	} {
		if strings.HasPrefix(low, pfx) {
			return true
		}
	}
	return false
}

// resolveEffectiveMultiNICRouting resolves the active outbound interface on Linux/macOS hosts:
//  1. If the user explicitly pinned an interface, verify it is currently UP with an IP; if it
//     went offline (e.g. Ethernet unplugged), gracefully fail over to primaryDefault (or Auto).
//  2. If the user left default_interface empty on a multi-NIC host (2+ active physical IPv4 NICs),
//     auto-pin to primaryDefault so sing-box outbound dials never drift onto a secondary NIC.
//  3. Whenever an effective default interface is pinned, collect distinct connected IPv4 subnets
//     of every other UP interface (secondary physical LANs, ZeroTier, etc.) so compiler.go can
//     route those local subnets out their own bind_interface direct outbound under TUN mode.
func resolveEffectiveMultiNICRouting(configuredDefault string, ifaces []NetworkInterfaceInfo, primaryDefault string, physCount int) multiNICResolution {
	configured := strings.TrimSpace(configuredDefault)
	primary := strings.TrimSpace(primaryDefault)
	res := multiNICResolution{
		MultiNIC: physCount >= 2,
	}

	byName := make(map[string]NetworkInterfaceInfo, len(ifaces))
	for _, it := range ifaces {
		byName[it.Name] = it
	}

	if configured != "" {
		if it, ok := byName[configured]; ok && it.Up && !it.Loopback && (len(it.IPv4) > 0 || len(it.IPv6) > 0) {
			res.EffectiveDefault = configured
		} else {
			res.FellBack = true
			res.EffectiveDefault = primary
		}
	} else if res.MultiNIC && primary != "" {
		res.EffectiveDefault = primary
		res.AutoPinned = true
	}

	if res.EffectiveDefault == "" {
		return res
	}

	claimedSubnets := map[string]bool{}
	if primaryInfo, ok := byName[res.EffectiveDefault]; ok {
		for _, c := range primaryInfo.IPv4Subnets {
			claimedSubnets[c] = true
		}
	}
	for _, it := range ifaces {
		if !it.Up || it.Loopback || it.Name == res.EffectiveDefault || shouldSkipSecondarySubnetInterface(it.Name) {
			continue
		}
		var cidrs []string
		for _, raw := range it.IPv4Subnets {
			if claimedSubnets[raw] {
				continue
			}
			pfx, err := netip.ParsePrefix(raw)
			if err != nil || !pfx.Addr().Is4() || tailscaleCGNATPrefix.Overlaps(pfx) {
				continue
			}
			claimedSubnets[raw] = true
			cidrs = append(cidrs, raw)
		}
		if len(cidrs) > 0 {
			res.SecondarySubnets = append(res.SecondarySubnets, sbcfg.InterfaceDirectSubnet{
				Interface: it.Name,
				CIDRs:     cidrs,
			})
		}
	}
	return res
}

func (s *Server) handleNetworkInterfaces(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	out, primaryDefault, physCount, err := inspectNetworkInterfaces()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"interfaces":                out,
		"primary_default_interface": primaryDefault,
		"physical_ipv4_count":       physCount,
		"multi_nic_detected":        physCount >= 2,
	})
}

func sanitizeSettingsForResponse(in *appconfig.Config) appconfig.Config {
	if in == nil {
		return appconfig.Config{}
	}
	cp := *in
	cp.SingBox.ClashAPISecret = ""
	return cp
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	liveCfg := s.configSnapshot()
	if r.Method == http.MethodGet {
		if s.settingsPath != "" {
			if _, statErr := os.Stat(s.settingsPath); statErr == nil {
				if diskCfg, err := appconfig.Load(s.settingsPath); err == nil {
					writeJSON(w, http.StatusOK, sanitizeSettingsForResponse(diskCfg))
					return
				}
			}
		}
		if s.store != nil {
			var stored appconfig.Config
			if found, err := s.store.GetSetting("app.settings", &stored); err == nil && found {
				if liveCfg != nil {
					merged := appconfig.MergeStored(liveCfg, &stored)
					writeJSON(w, http.StatusOK, sanitizeSettingsForResponse(merged))
					return
				}
				writeJSON(w, http.StatusOK, sanitizeSettingsForResponse(&stored))
				return
			}
		}
		writeJSON(w, http.StatusOK, sanitizeSettingsForResponse(liveCfg))
		return
	}
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var cfg appconfig.Config
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Unconditionally preserve server-controlled binary, storage, secret, TPROXY/DNS bootstrap, and origin fields;
	// router TPROXY/DNS settings are validated and updated via dedicated /api/router/tproxy endpoints.
	if liveCfg != nil {
		cfg.SingBox.BinaryPath = liveCfg.SingBox.BinaryPath
		cfg.SingBox.ConfigPath = liveCfg.SingBox.ConfigPath
		cfg.SingBox.RuleSetDir = liveCfg.SingBox.RuleSetDir
		cfg.SingBox.ClashAPISecret = liveCfg.SingBox.ClashAPISecret
		cfg.SingBox.TProxyListen = liveCfg.SingBox.TProxyListen
		cfg.SingBox.TProxyPort = liveCfg.SingBox.TProxyPort
		cfg.SingBox.RouterTUNStack = liveCfg.SingBox.RouterTUNStack
		cfg.SingBox.DNSListen = liveCfg.SingBox.DNSListen
		cfg.SingBox.DNSPort = liveCfg.SingBox.DNSPort
		cfg.SingBox.DefaultMark = liveCfg.SingBox.DefaultMark
		cfg.Xray.BinaryPath = liveCfg.Xray.BinaryPath
		cfg.Xray.ConfigPath = liveCfg.Xray.ConfigPath
		cfg.Storage.DatabasePath = liveCfg.Storage.DatabasePath
		cfg.Storage.NodesFile = liveCfg.Storage.NodesFile
		cfg.Server.AllowedOrigins = append([]string(nil), liveCfg.Server.AllowedOrigins...)
	}
	cfg.Server.Host = strings.Trim(strings.TrimSpace(cfg.Server.Host), "[]")
	cfg.SingBox.MixedListen = strings.Trim(strings.TrimSpace(cfg.SingBox.MixedListen), "[]")
	cfg.SingBox.DefaultInterface = strings.TrimSpace(cfg.SingBox.DefaultInterface)
	if s.mode == authservice.ModeWeb {
		if !isValidBindHost(cfg.Server.Host) {
			http.Error(w, "无效的监听地址（请使用 0.0.0.0、127.0.0.1 或本机 IP）", http.StatusBadRequest)
			return
		}
	} else if !isLoopbackHost(cfg.Server.Host) {
		http.Error(w, "API 必须绑定本机回环地址", http.StatusBadRequest)
		return
	}
	if cfg.SingBox.MixedListen != "" && !isValidBindHost(cfg.SingBox.MixedListen) {
		http.Error(w, "无效的 Mixed 代理监听地址（请留空或使用 127.0.0.1、0.0.0.0 或本机 IP）", http.StatusBadRequest)
		return
	}
	if cfg.SingBox.DefaultInterface != "" {
		if !isValidInterfaceName(cfg.SingBox.DefaultInterface) {
			http.Error(w, "无效的出站网卡名称（仅允许字母、数字及 - _ . : @）", http.StatusBadRequest)
			return
		}
		if isDisallowedOutboundInterface(cfg.SingBox.DefaultInterface) {
			http.Error(w, "出站默认网卡不能选择回环 (lo) 或 PrismRay TUN (prismray*) 接口", http.StatusBadRequest)
			return
		}
	}
	if cfg.SingBox.MixedPort <= 0 && cfg.Xray.SocksPort > 0 {
		cfg.SingBox.MixedPort = cfg.Xray.SocksPort
	}
	if cfg.SingBox.MixedPort < 1 || cfg.SingBox.MixedPort > 65535 ||
		cfg.SingBox.ClashAPIPort < 1 || cfg.SingBox.ClashAPIPort > 65535 ||
		cfg.Server.Port < 1 || cfg.Server.Port > 65535 ||
		cfg.Xray.StatsPort < 1 || cfg.Xray.StatsPort > 65535 ||
		strings.TrimSpace(cfg.Storage.DatabasePath) == "" {
		http.Error(w, "端口超出范围或路径为空", http.StatusBadRequest)
		return
	}
	if err := s.validateCorePortConflicts(&cfg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.settingsPath == "" {
		http.Error(w, "settings path unavailable", http.StatusServiceUnavailable)
		return
	}
	prevDiskRaw, hadPrevDisk := []byte(nil), false
	if raw, rErr := os.ReadFile(s.settingsPath); rErr == nil {
		prevDiskRaw = raw
		hadPrevDisk = true
	}
	if err := cfg.Save(s.settingsPath); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if s.store != nil {
		if err := s.store.PutSetting("app.settings", &cfg); err != nil {
			if hadPrevDisk {
				_ = os.WriteFile(s.settingsPath, prevDiskRaw, 0o600)
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}

	restartRequired := true
	appliedLive := false
	if liveCfg != nil {
		portsOrServerChanged := cfg.Server.Host != liveCfg.Server.Host ||
			cfg.Server.Port != liveCfg.Server.Port ||
			cfg.SingBox.MixedPort != liveCfg.SingBox.MixedPort ||
			cfg.SingBox.ClashAPIPort != liveCfg.SingBox.ClashAPIPort ||
			cfg.Xray.SocksPort != liveCfg.Xray.SocksPort ||
			cfg.Xray.StatsPort != liveCfg.Xray.StatsPort
		bindOrIfaceChanged := cfg.SingBox.MixedListen != liveCfg.SingBox.MixedListen ||
			cfg.SingBox.DefaultInterface != liveCfg.SingBox.DefaultInterface
		if !portsOrServerChanged && bindOrIfaceChanged {
			restartRequired = false
			s.opMu.Lock()
			s.cfgMu.Lock()
			prevMixedListen := s.cfg.SingBox.MixedListen
			prevDefaultIface := s.cfg.SingBox.DefaultInterface
			s.cfg.SingBox.MixedListen = cfg.SingBox.MixedListen
			s.cfg.SingBox.DefaultInterface = cfg.SingBox.DefaultInterface
			s.cfgMu.Unlock()

			if s.ensureOrchestrator().Status().Running {
				rs := s.runtimeState()
				if _, recErr := s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled); recErr != nil {
					// Roll back memory, disk, SQLite, and restore previously running sing-box on failure.
					s.cfgMu.Lock()
					s.cfg.SingBox.MixedListen = prevMixedListen
					s.cfg.SingBox.DefaultInterface = prevDefaultIface
					s.cfgMu.Unlock()
					if hadPrevDisk {
						_ = os.WriteFile(s.settingsPath, prevDiskRaw, 0o600)
					} else {
						_ = liveCfg.Save(s.settingsPath)
					}
					if s.store != nil {
						_ = s.store.PutSetting("app.settings", liveCfg)
					}
					_, _ = s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
					s.opMu.Unlock()
					http.Error(w, "应用新监听地址/出站网卡失败，已自动回滚原配置："+recErr.Error(), http.StatusBadGateway)
					return
				}
				appliedLive = true
			} else {
				appliedLive = true
			}
			s.opMu.Unlock()
		} else if !portsOrServerChanged {
			restartRequired = false
		}
		if cfg.SingBox.MixedPort != liveCfg.SingBox.MixedPort && s.routerTProxyCapability().Supported {
			if scriptPath, _ := s.routerTProxyPaths(); scriptPath != "" {
				go func(sp string) {
					gctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					_, _ = routerTProxyExecFn(gctx, sp, "vpn-guard")
				}(scriptPath)
			}
		}
	}

	// Do not mutate live runtime s.cfg ports/server host until restart.
	writeJSON(w, http.StatusOK, map[string]any{
		"restart_required": restartRequired,
		"applied_live":     appliedLive,
		"saved":            sanitizeSettingsForResponse(&cfg),
	})
}

func (s *Server) validateCorePortConflicts(cfg *appconfig.Config) error {
	seen := map[int]string{}
	add := func(port int, label string) error {
		if port <= 0 {
			return nil
		}
		if prev, ok := seen[port]; ok {
			return fmt.Errorf("端口冲突：%s (%d) 与 %s 冲突", label, port, prev)
		}
		seen[port] = label
		return nil
	}
	if err := add(cfg.Server.Port, "Web 控制面端口"); err != nil {
		return err
	}
	if err := add(cfg.SingBox.MixedPort, "Mixed 代理端口"); err != nil {
		return err
	}
	if err := add(cfg.SingBox.ClashAPIPort, "Clash API 端口"); err != nil {
		return err
	}
	if err := add(cfg.Xray.StatsPort, "Xray 统计端口"); err != nil {
		return err
	}
	if err := add(cfg.SingBox.TProxyPort, "TPROXY 端口"); err != nil {
		return err
	}
	if err := add(cfg.SingBox.DNSPort, "DNS 端口"); err != nil {
		return err
	}
	if s.store != nil {
		for _, l := range s.store.ListListeners() {
			if l != nil && l.Enabled && l.Port > 0 {
				if prev, ok := seen[l.Port]; ok {
					return fmt.Errorf("端口冲突：自定义入站 %q (%d) 与 %s 冲突", l.Name, l.Port, prev)
				}
			}
		}
	}
	return nil
}

var redactedConfigKeys = map[string]bool{
	"password":            true,
	"uuid":                true,
	"private_key":         true,
	"auth_key":            true,
	"secret":              true,
	"token":               true,
	"pre_shared_key":      true,
	"obfs_password":       true,
	"short_id":            true,
	"credential":          true,
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
	"x-auth-token":        true,
	"api-key":             true,
}

func redactCompiledJSONValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for k, val := range typed {
			if redactedConfigKeys[strings.ToLower(k)] {
				switch vv := val.(type) {
				case string:
					if strings.TrimSpace(vv) != "" {
						out[k] = "***REDACTED***"
						continue
					}
				case []any:
					if len(vv) > 0 {
						redactedArr := make([]any, len(vv))
						for i, item := range vv {
							if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
								redactedArr[i] = "***REDACTED***"
							} else {
								redactedArr[i] = item
							}
						}
						out[k] = redactedArr
						continue
					}
				}
			}
			out[k] = redactCompiledJSONValue(val)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = redactCompiledJSONValue(item)
		}
		return out
	default:
		return v
	}
}

func (s *Server) handleCompiledConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	nodes := s.store.List()
	groups, _ := s.store.ListGroups()
	listeners := s.store.ListListeners()
	routing, err := s.routingProfile()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	ruleSets, _ := s.effectiveRuleSets()
	rs := s.runtimeState()
	androidMode, protectPath := s.androidRuntimeSettings()

	mixedListen := ""
	mixedPort := 10808
	defaultInterface := ""
	tproxyListen := ""
	tproxyPort := 0
	routerTUNStack := ""
	dnsListen := ""
	dnsPort := 0
	var defaultMark uint32
	clashPort := 9090
	if liveCfg := s.configSnapshot(); liveCfg != nil {
		mixedListen = strings.TrimSpace(liveCfg.SingBox.MixedListen)
		if liveCfg.SingBox.MixedPort > 0 {
			mixedPort = liveCfg.SingBox.MixedPort
		}
		defaultInterface = strings.TrimSpace(liveCfg.SingBox.DefaultInterface)
		tproxyListen = strings.TrimSpace(liveCfg.SingBox.TProxyListen)
		tproxyPort = liveCfg.SingBox.TProxyPort
		routerTUNStack = strings.TrimSpace(liveCfg.SingBox.RouterTUNStack)
		dnsListen = strings.TrimSpace(liveCfg.SingBox.DNSListen)
		dnsPort = liveCfg.SingBox.DNSPort
		defaultMark = liveCfg.SingBox.DefaultMark
		if liveCfg.SingBox.ClashAPIPort > 0 {
			clashPort = liveCfg.SingBox.ClashAPIPort
		}
	}
	hs, _ := s.healthSettings()
	xrayBridgePorts := map[string]int{}
	for _, n := range nodes {
		if n != nil && n.ID != "" && n.RequiresXray() {
			xrayBridgePorts[n.ID] = 41000 + len(xrayBridgePorts)
		}
	}
	var tsCfgPtr *ruleset.TailscaleConfig
	tsStateDir := ""
	if tsCfg, tsErr := s.tailscaleConfig(false); tsErr == nil && tsCfg.Enabled {
		tsCfgPtr = &tsCfg
		tsStateDir = s.tailscaleStateDir()
	}
	multiNIC := false
	effectiveDefaultInterface := defaultInterface
	var secondaryNICSubnets []sbcfg.InterfaceDirectSubnet
	if !androidMode && (runtime.GOOS == "linux" || runtime.GOOS == "darwin") {
		if ifaces, primaryDefault, physCount, nErr := inspectNetworkInterfaces(); nErr == nil {
			resolved := resolveEffectiveMultiNICRouting(defaultInterface, ifaces, primaryDefault, physCount)
			multiNIC = resolved.MultiNIC || resolved.EffectiveDefault != ""
			effectiveDefaultInterface = resolved.EffectiveDefault
			secondaryNICSubnets = resolved.SecondarySubnets
		}
	}
	var resolvedNodeIPs map[string][]string
	if routing.BypassProxyNodes && routing.Mode != "direct" {
		resolvedNodeIPs = s.resolveProxyNodeDomainIPs(r.Context(), nodes, routing.LocalDNS, false)
	}
	compiled, err := sbcfg.Compile(sbcfg.CompileInput{
		Nodes:                 nodes,
		Groups:                groups,
		Listeners:             listeners,
		Routing:               routing,
		RuleSets:              ruleSets,
		ActiveNodeID:          rs.activeNodeID,
		ActiveGroupID:         rs.activeGroupID,
		MixedListen:           mixedListen,
		MixedPort:             mixedPort,
		DefaultInterface:      effectiveDefaultInterface,
		SecondaryNICSubnets:   secondaryNICSubnets,
		TProxyListen:          tproxyListen,
		TProxyPort:            tproxyPort,
		RouterTUNStack:        routerTUNStack,
		DNSListen:             dnsListen,
		DNSPort:               dnsPort,
		DefaultMark:           defaultMark,
		ClashAPIPort:          clashPort,
		ClashAPISecret:        "***REDACTED***",
		EnableTUN:             rs.tunEnabled,
		TUNStack:              rs.tunStack,
		MultiNIC:              multiNIC,
		AndroidMode:           androidMode,
		ProtectPath:           protectPath,
		XrayBridgePorts:       xrayBridgePorts,
		IncludeNaive:          sbcfg.CronetAvailable(s.SingBoxBinary()),
		HighLatencyMS:         hs.HighLatencyMS,
		ProbeURL:              hs.URL,
		ConnectTimeoutSeconds: hs.ConnectTimeoutSeconds,
		ResolvedNodeIPs:       resolvedNodeIPs,
		Tailscale:             tsCfgPtr,
		TailscaleStateDir:     tsStateDir,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var parsed any
	if err := json.Unmarshal(compiled.Raw, &parsed); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	redacted := redactCompiledJSONValue(parsed)
	formatted, err := json.MarshalIndent(redacted, "", "  ")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"engine":     "sing-box",
		"active_tag": compiled.ActiveTag,
		"redacted":   true,
		"config":     string(formatted),
	})
}

func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var b struct {
		Version   int                    `json:"version"`
		Nodes     []*config.Node         `json:"nodes"`
		Listeners []*config.ListenConfig `json:"listeners"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil || (b.Version != 1 && b.Version != 4) {
		http.Error(w, "invalid backup format", http.StatusBadRequest)
		return
	}
	existingGroups, _ := s.store.ListGroups()
	if err := sbcfg.ValidateAllDetours(b.Nodes, existingGroups); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	seenListenerPorts := map[int]bool{}
	liveCfg := s.configSnapshot()
	for _, lis := range b.Listeners {
		if lis == nil {
			http.Error(w, "invalid null listener", http.StatusBadRequest)
			return
		}
		lis.Protocol = strings.ToLower(strings.TrimSpace(lis.Protocol))
		if lis.Protocol != "mixed" && lis.Protocol != "socks" && lis.Protocol != "http" {
			http.Error(w, "listener protocol must be mixed, socks, or http", http.StatusBadRequest)
			return
		}
		if lis.Port < 1 || lis.Port > 65535 {
			http.Error(w, "listener port must be 1..65535", http.StatusBadRequest)
			return
		}
		lis.Address = strings.Trim(strings.TrimSpace(lis.Address), "[]")
		if lis.Address == "" {
			if lis.AllowLAN {
				lis.Address = "0.0.0.0"
			} else {
				lis.Address = "127.0.0.1"
			}
		} else if !isValidBindHost(lis.Address) {
			http.Error(w, fmt.Sprintf("invalid listener address %q", lis.Address), http.StatusBadRequest)
			return
		}
		if lis.Enabled {
			if seenListenerPorts[lis.Port] {
				http.Error(w, fmt.Sprintf("duplicate listener port %d", lis.Port), http.StatusBadRequest)
				return
			}
			seenListenerPorts[lis.Port] = true
			if liveCfg != nil && (lis.Port == liveCfg.Server.Port ||
				lis.Port == liveCfg.SingBox.MixedPort ||
				lis.Port == liveCfg.SingBox.ClashAPIPort ||
				lis.Port == liveCfg.Xray.StatsPort ||
				(liveCfg.SingBox.TProxyPort > 0 && lis.Port == liveCfg.SingBox.TProxyPort) ||
				(liveCfg.SingBox.DNSPort > 0 && lis.Port == liveCfg.SingBox.DNSPort)) {
				http.Error(w, fmt.Sprintf("listener port %d conflicts with core port", lis.Port), http.StatusBadRequest)
				return
			}
		}
		if lis.RoutingPolicy != nil {
			if err := lis.RoutingPolicy.NormalizeAndValidate(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.ensureOrchestrator().Status().Running {
		http.Error(w, "请先断开连接再恢复备份", http.StatusConflict)
		return
	}
	if err := s.store.Restore(b.Nodes, b.Listeners); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"restored": len(b.Nodes)})
}

func (s *Server) handleDiagnostics(w http.ResponseWriter, _ *http.Request) {
	st := s.ensureOrchestrator().Status()
	sbPath, _ := s.ensureOrchestrator().ResolveSingBoxBinary()
	xrayPath, _ := s.ensureOrchestrator().ResolveXrayBinary()
	groups, _ := s.store.ListGroups()
	subs, _ := s.subscriptions()
	coreStatus := "stopped"
	if st.Running {
		coreStatus = "running"
	}
	mixedPort := st.MixedPort
	clashPort := st.ClashAPIPort
	if liveCfg := s.configSnapshot(); liveCfg != nil {
		if mixedPort == 0 {
			mixedPort = liveCfg.SingBox.MixedPort
		}
		if clashPort == 0 {
			clashPort = liveCfg.SingBox.ClashAPIPort
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":         AppVersion,
		"os":              runtime.GOOS,
		"arch":            runtime.GOARCH,
		"go":              runtime.Version(),
		"mode":            s.mode,
		"core_status":     coreStatus,
		"singbox_running": st.SingBoxRunning,
		"xray_running":    st.XrayRunning,
		"tun_enabled":     st.TUNEnabled,
		"android_mode":    st.AndroidMode,
		"singbox_binary":  sbPath,
		"xray_binary":     xrayPath,
		"nodes":           len(s.store.List()),
		"groups":          len(groups),
		"subscriptions":   len(subs),
		"listeners":       len(s.store.ListListeners()),
		"mixed_port":      mixedPort,
		"clash_api_port":  clashPort,
		"last_error":      st.LastError,
	})
}
