// SPDX-License-Identifier: MPL-2.0

package tun

import (
	"fmt"
	"net/netip"
	"strings"
)

const (
	darwinTUNDNSServiceKey = "State:/Network/Service/com.prismray.tun/DNS"
	darwinTUNDNSServerIPv4 = "172.19.0.2"
)

var (
	prismrayTUNIPv4Prefix = netip.MustParsePrefix("172.19.0.0/30")
	prismrayTUNIPv6Prefix = netip.MustParsePrefix("fdfe:dcba:9876::/126")
)

func quoteShellToken(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func buildDarwinTUNDNSApplyScript(scutilBin, dscacheutilBin, killallBin string) string {
	if strings.TrimSpace(scutilBin) == "" {
		scutilBin = "/usr/sbin/scutil"
	}
	if strings.TrimSpace(dscacheutilBin) == "" {
		dscacheutilBin = "/usr/bin/dscacheutil"
	}
	if strings.TrimSpace(killallBin) == "" {
		killallBin = "/usr/bin/killall"
	}
	return fmt.Sprintf(
		"%s <<'PRISMRAY_SCUTIL_EOF'\n"+
			"d.init\n"+
			"d.add ServerAddresses * %s\n"+
			"d.add SupplementalMatchDomains * \"\"\n"+
			"d.add SupplementalMatchDomainsNoSearch # 1\n"+
			"d.add SearchOrder # 1\n"+
			"set %s\n"+
			"quit\n"+
			"PRISMRAY_SCUTIL_EOF\n"+
			"rc=$?\n"+
			"%s -flushcache 2>/dev/null || true\n"+
			"%s -HUP mDNSResponder 2>/dev/null || true\n"+
			"exit $rc",
		quoteShellToken(scutilBin),
		darwinTUNDNSServerIPv4,
		darwinTUNDNSServiceKey,
		quoteShellToken(dscacheutilBin),
		quoteShellToken(killallBin),
	)
}

func buildDarwinTUNDNSCleanupScript(scutilBin, dscacheutilBin, killallBin string) string {
	if strings.TrimSpace(scutilBin) == "" {
		scutilBin = "/usr/sbin/scutil"
	}
	if strings.TrimSpace(dscacheutilBin) == "" {
		dscacheutilBin = "/usr/bin/dscacheutil"
	}
	if strings.TrimSpace(killallBin) == "" {
		killallBin = "/usr/bin/killall"
	}
	return fmt.Sprintf(
		"%s <<'PRISMRAY_SCUTIL_EOF'\n"+
			"remove %s\n"+
			"quit\n"+
			"PRISMRAY_SCUTIL_EOF\n"+
			"rc=$?\n"+
			"%s -flushcache 2>/dev/null || true\n"+
			"%s -HUP mDNSResponder 2>/dev/null || true\n"+
			"exit $rc",
		quoteShellToken(scutilBin),
		darwinTUNDNSServiceKey,
		quoteShellToken(dscacheutilBin),
		quoteShellToken(killallBin),
	)
}

func scutilOutputHasPrismRayTUNDNS(raw string) bool {
	if strings.Contains(raw, "No such key") {
		return false
	}
	return strings.Contains(raw, "ServerAddresses")
}

// parseDarwinUpstreamDNSFromScutil extracts the first usable non-loopback, non-TUN IPv4
// upstream nameserver from `scutil --dns` output so macOS TUN sessions never loop a
// `"local"` DNS setting back into 172.19.0.2 or fall back to 127.0.0.1:53.
func parseDarwinUpstreamDNSFromScutil(raw string) string {
	type resolverBlock struct {
		domain      string
		reachable   bool
		unreachable bool
		servers     []string
	}
	var blocks []resolverBlock
	var cur *resolverBlock
	flush := func() {
		if cur != nil {
			blocks = append(blocks, *cur)
			cur = nil
		}
	}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "resolver #") {
			flush()
			cur = &resolverBlock{}
			continue
		}
		if cur == nil {
			continue
		}
		if strings.HasPrefix(trimmed, "domain") {
			if _, val, ok := strings.Cut(trimmed, ":"); ok {
				cur.domain = strings.TrimSpace(val)
			}
			continue
		}
		if strings.HasPrefix(trimmed, "reach") {
			if strings.Contains(trimmed, "Not Reachable") {
				cur.unreachable = true
			} else if strings.Contains(trimmed, "Reachable") {
				cur.reachable = true
			}
			continue
		}
		if strings.HasPrefix(trimmed, "nameserver[") {
			_, val, ok := strings.Cut(trimmed, ":")
			if !ok {
				continue
			}
			rawIP := strings.TrimSpace(val)
			if zoneIdx := strings.IndexByte(rawIP, '%'); zoneIdx >= 0 {
				rawIP = rawIP[:zoneIdx]
			}
			addr, err := netip.ParseAddr(rawIP)
			if err != nil || !addr.IsValid() {
				continue
			}
			addr = addr.Unmap()
			if !addr.Is4() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
				continue
			}
			if prismrayTUNIPv4Prefix.Contains(addr) || prismrayTUNIPv6Prefix.Contains(addr) || addr.String() == "100.100.100.100" {
				continue
			}
			cur.servers = append(cur.servers, addr.String())
		}
	}
	flush()

	// Prefer global/scoped default (domain == "") reachable resolvers; never hijack split-domain resolvers (e.g. .ts.net).
	for _, b := range blocks {
		if b.domain == "" && b.reachable && !b.unreachable && len(b.servers) > 0 {
			return b.servers[0]
		}
	}
	for _, b := range blocks {
		if b.domain == "" && !b.unreachable && len(b.servers) > 0 {
			return b.servers[0]
		}
	}
	for _, b := range blocks {
		if b.domain == "" && len(b.servers) > 0 {
			return b.servers[0]
		}
	}
	return ""
}
