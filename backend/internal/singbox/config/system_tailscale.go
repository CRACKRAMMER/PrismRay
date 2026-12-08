// SPDX-License-Identifier: MPL-2.0

package config

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	tailscaleCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")
	tailscaleULAPrefix   = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// SystemTailscaleInfo describes an active host-level (external) Tailscale daemon/interface.
type SystemTailscaleInfo struct {
	Detected          bool     `json:"detected"`
	Interface         string   `json:"interface,omitempty"`
	IPv4              string   `json:"ipv4,omitempty"`
	IPv6              string   `json:"ipv6,omitempty"`
	MagicDNSActive    bool     `json:"magic_dns_active"`
	SearchDomains     []string `json:"search_domains,omitempty"`
	AdvertisedSubnets []string `json:"advertised_subnets,omitempty"`
}

// SystemZeroTierInfo describes active host-level ZeroTier (zt*) virtual interfaces and subnets/routes.
type SystemZeroTierInfo struct {
	Detected   bool     `json:"detected"`
	Interfaces []string `json:"interfaces,omitempty"`
	Subnets    []string `json:"subnets,omitempty"`
}

// EffectiveBypassSubnets returns Tailscale CGNAT/ULA prefixes plus any detected advertised subnet routes.
func (s SystemTailscaleInfo) EffectiveBypassSubnets() []string {
	seen := map[string]bool{
		"100.64.0.0/10":       true,
		"fd7a:115c:a1e0::/48": true,
	}
	out := []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}
	for _, raw := range s.AdvertisedSubnets {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		canon := pfx.Masked().String()
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	return out
}

// EffectiveSearchDomains returns deduplicated DNS suffixes (always including "ts.net") for system MagicDNS.
func (s SystemTailscaleInfo) EffectiveSearchDomains() []string {
	seen := map[string]bool{"ts.net": true}
	out := []string{"ts.net"}
	for _, raw := range s.SearchDomains {
		clean := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	sort.Strings(out)
	return out
}

// SystemTailscaleDetector allows tests to inject deterministic host Tailscale detection.
var SystemTailscaleDetector = detectSystemTailscaleHost

// SystemZeroTierDetector allows tests to inject deterministic host ZeroTier detection.
var SystemZeroTierDetector = detectSystemZeroTierHost

// TUNExcludeInterfaceDetector allows tests to inject deterministic Linux TUN exclude_interface detection.
var TUNExcludeInterfaceDetector = detectTUNExcludeInterfacesHost

// DetectSystemTailscale inspects the local host for an active system Tailscale interface and MagicDNS resolver.
func DetectSystemTailscale() SystemTailscaleInfo {
	if SystemTailscaleDetector != nil {
		return SystemTailscaleDetector()
	}
	return SystemTailscaleInfo{}
}

// DetectSystemZeroTier inspects the local host for active ZeroTier (zt*) interfaces, connected subnets, and managed routes.
func DetectSystemZeroTier() SystemZeroTierInfo {
	if SystemZeroTierDetector != nil {
		return SystemZeroTierDetector()
	}
	return SystemZeroTierInfo{}
}

// DetectTUNExcludeInterfaces returns active Linux mesh/container/VM interfaces whose ingress traffic
// should be excluded from auto_redirect prerouting interception.
func DetectTUNExcludeInterfaces() []string {
	if TUNExcludeInterfaceDetector != nil {
		return TUNExcludeInterfaceDetector()
	}
	return nil
}

type ifaceProbe struct {
	Name     string
	Up       bool
	Addrs    []netip.Addr
	Prefixes []netip.Prefix
}

func probeHostInterfaces() []ifaceProbe {
	netIfs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	probes := make([]ifaceProbe, 0, len(netIfs))
	for _, iface := range netIfs {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, aErr := iface.Addrs()
		if aErr != nil {
			continue
		}
		parsed := make([]netip.Addr, 0, len(addrs))
		prefixes := make([]netip.Prefix, 0, len(addrs))
		for _, a := range addrs {
			var ip net.IP
			var mask net.IPMask
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
				mask = v.Mask
			case *net.IPAddr:
				ip = v.IP
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				unmapped := addr.Unmap()
				parsed = append(parsed, unmapped)
				if mask != nil {
					ones, bits := mask.Size()
					if bits > 0 && ones > 0 && ones <= bits {
						if unmapped.Is4() && bits == 32 && ones < 32 {
							prefixes = append(prefixes, netip.PrefixFrom(unmapped, ones).Masked())
						} else if unmapped.Is6() && bits == 128 && ones < 128 {
							prefixes = append(prefixes, netip.PrefixFrom(unmapped, ones).Masked())
						}
					}
				}
			}
		}
		probes = append(probes, ifaceProbe{
			Name:     iface.Name,
			Up:       iface.Flags&net.FlagUp != 0,
			Addrs:    parsed,
			Prefixes: prefixes,
		})
	}
	return probes
}

func runQuickCmdOutput(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func detectSystemTailscaleHost() SystemTailscaleInfo {
	if runtime.GOOS == "android" {
		return SystemTailscaleInfo{}
	}
	probes := probeHostInterfaces()
	if len(probes) == 0 {
		return SystemTailscaleInfo{}
	}
	var resolvRaw string
	if runtime.GOOS != "windows" {
		if data, rErr := os.ReadFile("/etc/resolv.conf"); rErr == nil {
			resolvRaw = string(data)
		}
	}
	info := analyzeSystemTailscale(probes, resolvRaw, runtime.GOOS)
	if !info.Detected {
		return info
	}

	seenSubnets := map[string]bool{}
	addSubnet := func(raw string) {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !pfx.IsValid() || pfx.Bits() == 0 {
			return
		}
		pfx = pfx.Masked()
		addr := pfx.Addr()
		if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() ||
			tailscaleCGNATPrefix.Overlaps(pfx) || tailscaleULAPrefix.Overlaps(pfx) {
			return
		}
		canon := pfx.String()
		if !seenSubnets[canon] {
			seenSubnets[canon] = true
			info.AdvertisedSubnets = append(info.AdvertisedSubnets, canon)
		}
	}

	seenDomains := map[string]bool{}
	for _, d := range info.SearchDomains {
		seenDomains[d] = true
	}
	addDomain := func(raw string) {
		clean := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
		if clean == "" || seenDomains[clean] {
			return
		}
		seenDomains[clean] = true
		info.SearchDomains = append(info.SearchDomains, clean)
	}

	if runtime.GOOS == "linux" {
		// Query both IPv4 and IPv6 Tailscale table 52 routes.
		for _, family := range []string{"-4", "-6"} {
			if out, rErr := runQuickCmdOutput(1200*time.Millisecond, "ip", family, "route", "show", "table", "52"); rErr == nil {
				for _, s := range parseTailscaleTable52Subnets(out, info.Interface) {
					addSubnet(s)
				}
			}
		}
		// On systemd-resolved Linux hosts, /etc/resolv.conf only lists 127.0.0.53 while Tailscale
		// registers MagicDNS per-link on tailscale0 via D-Bus. Inspect `resolvectl status <iface>`.
		if !info.MagicDNSActive && info.Interface != "" {
			if out, rErr := runQuickCmdOutput(1200*time.Millisecond, "resolvectl", "status", info.Interface); rErr == nil {
				magic, doms := parseResolvectlTailscaleStatus(out)
				if magic {
					info.MagicDNSActive = true
				}
				for _, d := range doms {
					addDomain(d)
				}
			}
		}
	}

	// Cross-platform fallback via `tailscale status --json` (discovers MagicDNS suffix on systemd-resolved
	// and advertised IPv4/IPv6 subnet routes on macOS/Windows/Linux).
	if !info.MagicDNSActive || runtime.GOOS != "linux" {
		if tsBin, lookErr := exec.LookPath("tailscale"); lookErr == nil && tsBin != "" {
			if out, tErr := runQuickCmdOutput(1500*time.Millisecond, tsBin, "status", "--json"); tErr == nil {
				magic, doms, subnets := parseTailscaleStatusJSON(out)
				if magic {
					info.MagicDNSActive = true
				}
				for _, d := range doms {
					addDomain(d)
				}
				for _, s := range subnets {
					addSubnet(s)
				}
			}
		}
	}

	sort.Strings(info.SearchDomains)
	sort.Strings(info.AdvertisedSubnets)
	return info
}

func parseResolvectlTailscaleStatus(raw string) (magicActive bool, domains []string) {
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		low := strings.ToLower(trimmed)
		if strings.Contains(low, "100.100.100.100") || strings.Contains(low, "fd7a:115c:a1e0::53") {
			magicActive = true
		}
		if strings.HasPrefix(low, "dns domain:") || strings.HasPrefix(low, "current dns domain:") {
			if _, rhs, ok := strings.Cut(trimmed, ":"); ok {
				for _, tok := range strings.Fields(rhs) {
					clean := strings.ToLower(strings.Trim(strings.TrimPrefix(strings.TrimSpace(tok), "~"), "."))
					if clean == "" || seen[clean] {
						continue
					}
					if clean == "ts.net" || strings.HasSuffix(clean, ".ts.net") {
						magicActive = true
						seen[clean] = true
						domains = append(domains, clean)
					}
				}
			}
		}
	}
	sort.Strings(domains)
	return magicActive, domains
}

func parseTailscaleStatusJSON(raw string) (magicActive bool, domains []string, subnets []string) {
	var doc struct {
		MagicDNSSuffix string `json:"MagicDNSSuffix"`
		Peer           map[string]struct {
			Online        bool     `json:"Online"`
			PrimaryRoutes []string `json:"PrimaryRoutes"`
		} `json:"Peer"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return false, nil, nil
	}
	if suffix := strings.ToLower(strings.Trim(strings.TrimSpace(doc.MagicDNSSuffix), ".")); suffix != "" {
		magicActive = true
		domains = append(domains, suffix)
	}
	seenSub := map[string]bool{}
	for _, peer := range doc.Peer {
		for _, r := range peer.PrimaryRoutes {
			pfx, err := netip.ParsePrefix(strings.TrimSpace(r))
			if err != nil || !pfx.IsValid() || pfx.Bits() == 0 {
				continue
			}
			pfx = pfx.Masked()
			addr := pfx.Addr()
			if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() ||
				tailscaleCGNATPrefix.Overlaps(pfx) || tailscaleULAPrefix.Overlaps(pfx) {
				continue
			}
			canon := pfx.String()
			if !seenSub[canon] {
				seenSub[canon] = true
				subnets = append(subnets, canon)
			}
		}
	}
	sort.Strings(domains)
	sort.Strings(subnets)
	return magicActive, domains, subnets
}

func isZeroTierIfaceName(name string, goos string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if len(low) >= 3 && strings.HasPrefix(low, "zt") {
		return true
	}
	// Modern ZeroTier on macOS uses kernel Fake Ethernet (fethXXXX) interfaces instead of zt*.
	if goos == "darwin" && len(low) >= 5 && strings.HasPrefix(low, "feth") && low[4] >= '0' && low[4] <= '9' {
		return true
	}
	return false
}

func detectSystemZeroTierHost() SystemZeroTierInfo {
	if runtime.GOOS == "android" {
		return SystemZeroTierInfo{}
	}
	probes := probeHostInterfaces()
	if len(probes) == 0 {
		return SystemZeroTierInfo{}
	}
	info := analyzeSystemZeroTierForOS(probes, runtime.GOOS)
	if !info.Detected {
		return info
	}
	seen := map[string]bool{}
	for _, s := range info.Subnets {
		seen[s] = true
	}
	switch runtime.GOOS {
	case "linux":
		for _, iface := range info.Interfaces {
			for _, family := range []string{"-4", "-6"} {
				if out, err := runQuickCmdOutput(1000*time.Millisecond, "ip", family, "route", "show", "dev", iface); err == nil {
					for _, cidr := range parseInterfaceRouteSubnets(out) {
						if !seen[cidr] {
							seen[cidr] = true
							info.Subnets = append(info.Subnets, cidr)
						}
					}
				}
			}
		}
	case "darwin":
		netstatBin := "/usr/sbin/netstat"
		if _, err := os.Stat(netstatBin); err != nil {
			netstatBin = "netstat"
		}
		if out, err := runQuickCmdOutput(1500*time.Millisecond, netstatBin, "-rn", "-f", "inet"); err == nil {
			for _, cidr := range parseDarwinInterfaceRouteSubnets(out, info.Interfaces) {
				if !seen[cidr] {
					seen[cidr] = true
					info.Subnets = append(info.Subnets, cidr)
				}
			}
		}
	}
	sort.Strings(info.Subnets)
	return info
}

func analyzeSystemZeroTier(ifaces []ifaceProbe) SystemZeroTierInfo {
	return analyzeSystemZeroTierForOS(ifaces, runtime.GOOS)
}

func analyzeSystemZeroTierForOS(ifaces []ifaceProbe, goos string) SystemZeroTierInfo {
	var info SystemZeroTierInfo
	seenIf := map[string]bool{}
	seenSub := map[string]bool{}
	for _, iface := range ifaces {
		if !iface.Up || !isZeroTierIfaceName(iface.Name, goos) {
			continue
		}
		var validSubnets []string
		for _, pfx := range iface.Prefixes {
			if !pfx.IsValid() || pfx.Bits() == 0 {
				continue
			}
			addr := pfx.Addr()
			if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
				continue
			}
			validSubnets = append(validSubnets, pfx.Masked().String())
		}
		// Require at least one valid non-link-local subnet on macOS feth* interfaces so
		// unconfigured system/VM feth pairs do not trigger false ZeroTier detection.
		if goos == "darwin" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(iface.Name)), "feth") && len(validSubnets) == 0 {
			continue
		}
		if !seenIf[iface.Name] {
			seenIf[iface.Name] = true
			info.Interfaces = append(info.Interfaces, iface.Name)
		}
		for _, canon := range validSubnets {
			if !seenSub[canon] {
				seenSub[canon] = true
				info.Subnets = append(info.Subnets, canon)
			}
		}
	}
	if len(info.Interfaces) > 0 {
		info.Detected = true
		sort.Strings(info.Interfaces)
		sort.Strings(info.Subnets)
	}
	return info
}

func parseBSDIPv4Destination(dest string) (netip.Prefix, bool) {
	raw := strings.TrimSpace(dest)
	if raw == "" || raw == "default" {
		return netip.Prefix{}, false
	}
	ipPart := raw
	explicitBits := -1
	if slash := strings.IndexByte(raw, '/'); slash >= 0 {
		ipPart = raw[:slash]
		b, err := strconv.Atoi(raw[slash+1:])
		if err != nil || b <= 0 || b > 32 {
			return netip.Prefix{}, false
		}
		explicitBits = b
	}
	octets := strings.Split(ipPart, ".")
	if len(octets) < 1 || len(octets) > 4 {
		return netip.Prefix{}, false
	}
	defaultBits := len(octets) * 8
	for len(octets) < 4 {
		octets = append(octets, "0")
	}
	addr, err := netip.ParseAddr(strings.Join(octets, "."))
	if err != nil || !addr.Is4() {
		return netip.Prefix{}, false
	}
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() || addr.String() == "255.255.255.255" {
		return netip.Prefix{}, false
	}
	bits := defaultBits
	if explicitBits > 0 {
		bits = explicitBits
	}
	return netip.PrefixFrom(addr, bits).Masked(), true
}

func parseDarwinInterfaceRouteSubnets(raw string, targetIfaces []string) []string {
	if len(targetIfaces) == 0 {
		return nil
	}
	want := make(map[string]bool, len(targetIfaces))
	for _, iface := range targetIfaces {
		want[strings.TrimSpace(iface)] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 4 {
			continue
		}
		dest, flags, netif := fields[0], fields[2], fields[3]
		if !want[netif] || !strings.Contains(flags, "U") {
			continue
		}
		// Skip broadcast and ARP link-layer host entries.
		if strings.ContainsAny(flags, "BL") {
			continue
		}
		pfx, ok := parseBSDIPv4Destination(dest)
		if !ok {
			continue
		}
		canon := pfx.String()
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	sort.Strings(out)
	return out
}

func parseInterfaceRouteSubnets(raw string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		tok := fields[0]
		if tok == "default" || tok == "throw" || tok == "local" || tok == "broadcast" || tok == "unreachable" || tok == "blackhole" {
			continue
		}
		var pfx netip.Prefix
		var err error
		if strings.Contains(tok, "/") {
			pfx, err = netip.ParsePrefix(tok)
		} else if addr, aErr := netip.ParseAddr(tok); aErr == nil {
			if addr.Is4() {
				pfx = netip.PrefixFrom(addr, 32)
			} else {
				pfx = netip.PrefixFrom(addr, 128)
			}
		} else {
			err = aErr
		}
		if err != nil || !pfx.IsValid() || pfx.Bits() == 0 {
			continue
		}
		pfx = pfx.Masked()
		addr := pfx.Addr()
		if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
			continue
		}
		canon := pfx.String()
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	sort.Strings(out)
	return out
}

func isTUNExcludeVirtualIface(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || low == "lo" || strings.HasPrefix(low, "prismray") {
		return false
	}
	for _, pfx := range []string{
		"tailscale", "zt", "docker", "br-", "podman", "cni", "virbr", "wg", "veth",
	} {
		if strings.HasPrefix(low, pfx) {
			return true
		}
	}
	return false
}

func detectTUNExcludeInterfacesHost() []string {
	if runtime.GOOS != "linux" {
		return nil
	}
	netIfs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, iface := range netIfs {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isTUNExcludeVirtualIface(iface.Name) && !seen[iface.Name] {
			seen[iface.Name] = true
			out = append(out, iface.Name)
		}
	}
	sort.Strings(out)
	return out
}

func parseTailscaleTable52Subnets(raw, tsIface string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 3 {
			continue
		}
		if fields[0] == "default" || fields[0] == "throw" || fields[0] == "local" || fields[0] == "broadcast" {
			continue
		}
		// Only collect routes explicitly pointing out the Tailscale interface.
		if tsIface != "" {
			matchedDev := false
			for i := 0; i < len(fields)-1; i++ {
				if fields[i] == "dev" && fields[i+1] == tsIface {
					matchedDev = true
					break
				}
			}
			if !matchedDev {
				continue
			}
		}
		tok := fields[0]
		var pfx netip.Prefix
		var err error
		if strings.Contains(tok, "/") {
			pfx, err = netip.ParsePrefix(tok)
		} else if addr, aErr := netip.ParseAddr(tok); aErr == nil {
			if addr.Is4() {
				pfx = netip.PrefixFrom(addr, 32)
			} else {
				pfx = netip.PrefixFrom(addr, 128)
			}
		} else {
			err = aErr
		}
		if err != nil || !pfx.IsValid() || pfx.Bits() == 0 {
			continue
		}
		pfx = pfx.Masked()
		// Skip already-covered Tailscale CGNAT/ULA prefixes and loopback/link-local.
		addr := pfx.Addr()
		if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() ||
			tailscaleCGNATPrefix.Overlaps(pfx) || tailscaleULAPrefix.Overlaps(pfx) {
			continue
		}
		canon := pfx.String()
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	sort.Strings(out)
	return out
}

func isLikelySystemTailscaleIface(name string, goos string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || strings.HasPrefix(low, "prismray") {
		return false
	}
	if strings.Contains(low, "tailscale") {
		return true
	}
	// macOS Tailscale runs on a utunX interface; require a Tailscale ULA or CGNAT match on Addrs.
	if goos == "darwin" && strings.HasPrefix(low, "utun") {
		return true
	}
	return false
}

func analyzeSystemTailscale(ifaces []ifaceProbe, resolvConf string, goos string) SystemTailscaleInfo {
	var info SystemTailscaleInfo
	for _, iface := range ifaces {
		if !iface.Up || !isLikelySystemTailscaleIface(iface.Name, goos) {
			continue
		}
		var v4, v6 string
		for _, addr := range iface.Addrs {
			if addr.Is4() && tailscaleCGNATPrefix.Contains(addr) && v4 == "" {
				v4 = addr.String()
			} else if addr.Is6() && tailscaleULAPrefix.Contains(addr) && v6 == "" {
				v6 = addr.String()
			}
		}
		if v4 != "" || v6 != "" {
			info.Detected = true
			info.Interface = iface.Name
			info.IPv4 = v4
			info.IPv6 = v6
			break
		}
	}

	if !info.Detected {
		return info
	}

	seenDomains := map[string]bool{}
	for _, line := range strings.Split(resolvConf, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "nameserver":
			if strings.TrimSpace(fields[1]) == "100.100.100.100" {
				info.MagicDNSActive = true
			}
		case "search", "domain":
			for _, dom := range fields[1:] {
				clean := strings.ToLower(strings.Trim(strings.TrimSpace(dom), "."))
				if clean == "" {
					continue
				}
				if clean == "ts.net" || strings.HasSuffix(clean, ".ts.net") {
					info.MagicDNSActive = true
					if !seenDomains[clean] {
						seenDomains[clean] = true
						info.SearchDomains = append(info.SearchDomains, clean)
					}
				}
			}
		}
	}
	// On macOS/Windows resolv.conf may not list 100.100.100.100 even when Tailscale MagicDNS is active.
	if goos == "darwin" || goos == "windows" {
		info.MagicDNSActive = true
	}
	sort.Strings(info.SearchDomains)
	return info
}
