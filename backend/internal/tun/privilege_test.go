// SPDX-License-Identifier: MPL-2.0

package tun

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCheckPrivilegeAndCleanupIdempotent(t *testing.T) {
	infoEmpty := CheckPrivilege("")
	if infoEmpty.OS != runtime.GOOS {
		t.Fatalf("unexpected OS %q", infoEmpty.OS)
	}
	if runtime.GOOS == "linux" && os.Geteuid() != 0 && infoEmpty.ReadyWithoutPassword {
		t.Fatal("empty unprivileged Linux binary should not report ReadyWithoutPassword")
	}

	fakeBin := filepath.Join(t.TempDir(), "sing-box")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	infoFake := CheckPrivilege(fakeBin)
	if infoFake.SingBoxPath == "" {
		t.Fatal("expected resolved SingBoxPath")
	}

	if err := CleanupStaleRoutes(context.Background(), nil); err != nil {
		t.Fatalf("idempotent CleanupStaleRoutes returned error: %v", err)
	}
}

func TestDarwinTUNDNSHelpers(t *testing.T) {
	applyScript := buildDarwinTUNDNSApplyScript("/usr/sbin/scutil", "/usr/bin/dscacheutil", "/usr/bin/killall")
	for _, want := range []string{
		"d.add ServerAddresses * 172.19.0.2",
		`d.add SupplementalMatchDomains * ""`,
		"d.add SupplementalMatchDomainsNoSearch # 1",
		"d.add SearchOrder # 1",
		"set State:/Network/Service/com.prismray.tun/DNS",
		"-flushcache",
		"-HUP mDNSResponder",
	} {
		if !strings.Contains(applyScript, want) {
			t.Fatalf("apply script missing %q:\n%s", want, applyScript)
		}
	}

	cleanupScript := buildDarwinTUNDNSCleanupScript("/usr/sbin/scutil", "/usr/bin/dscacheutil", "/usr/bin/killall")
	if !strings.Contains(cleanupScript, "remove State:/Network/Service/com.prismray.tun/DNS") {
		t.Fatalf("cleanup script missing remove key:\n%s", cleanupScript)
	}

	if scutilOutputHasPrismRayTUNDNS("  No such key\n") {
		t.Fatal("expected No such key to report false")
	}
	if !scutilOutputHasPrismRayTUNDNS("<dictionary> {\n  ServerAddresses : <array> { 0 : 172.19.0.2 }\n}\n") {
		t.Fatal("expected ServerAddresses dictionary to report true")
	}

	// Empty/Not Reachable resolvers (macOS broken global DNS state) must yield "" so caller falls back cleanly.
	emptyScutil := `DNS configuration
resolver #1
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
resolver #2
  domain   : local
  options  : mdns
  reach    : 0x00000000 (Not Reachable)
`
	if got := parseDarwinUpstreamDNSFromScutil(emptyScutil); got != "" {
		t.Fatalf("expected empty upstream DNS for unreachable resolvers, got %q", got)
	}

	// Skip PrismRay TUN DNS (172.19.0.2), Tailscale MagicDNS (100.100.100.100), and split-domain resolvers; pick en0 scoped IPv4.
	mixedScutil := `DNS configuration
resolver #1
  nameserver[0] : 172.19.0.2
  flags    : Supplemental, Request A records
  reach    : 0x00000002 (Reachable)
  order    : 1
resolver #2
  domain   : ts.net
  nameserver[0] : 100.100.100.100
  reach    : 0x00000002 (Reachable)
DNS configuration (for scoped queries)
resolver #1
  nameserver[0] : 192.168.8.1
  if_index : 14 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)
`
	if got := parseDarwinUpstreamDNSFromScutil(mixedScutil); got != "192.168.8.1" {
		t.Fatalf("parseDarwinUpstreamDNSFromScutil = %q, want 192.168.8.1", got)
	}
}
