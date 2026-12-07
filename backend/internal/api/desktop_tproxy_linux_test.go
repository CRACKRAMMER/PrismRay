// SPDX-License-Identifier: MPL-2.0

//go:build linux

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	authservice "github.com/CRACKRAMMER/PrismRay/backend/internal/auth"
)

func TestDesktopLinuxTProxyNftRulesAndLifecycle(t *testing.T) {
	prevOpenWrt := isOpenWrtHostFn
	prevTools := desktopTProxyToolsCheckFn
	prevRun := desktopTProxyRunPrivFn
	isOpenWrtHostFn = func() bool { return false }
	desktopTProxyToolsCheckFn = func() bool { return true }
	var ranScripts []string
	desktopTProxyRunPrivFn = func(_ context.Context, script string, _ []byte) ([]byte, error) {
		ranScripts = append(ranScripts, script)
		return []byte("ok"), nil
	}
	defer func() {
		isOpenWrtHostFn = prevOpenWrt
		desktopTProxyToolsCheckFn = prevTools
		desktopTProxyRunPrivFn = prevRun
	}()

	s := newDesktopTestServer(t)
	s.mode = authservice.ModeDesktop

	if capInfo := s.routerTProxyCapability(); !capInfo.Supported {
		t.Fatalf("expected Linux desktop TPROXY capability supported, got %+v", capInfo)
	}

	// 1. Validate nftables ruleset structure (anti-loop, local bypass, lo-scoped prerouting, DNS hijack, extra CIDRs).
	cfg := defaultDesktopTProxyConfig("mixed")
	cfg.Mode = "tproxy"
	cfg.Enabled = true
	cfg.TProxyPort = 12345
	cfg.ExtraBypassDst = []string{"203.0.113.0/24"}
	if err := s.validateDesktopTProxyConfig(&cfg); err != nil {
		t.Fatalf("validateDesktopTProxyConfig failed: %v", err)
	}
	nft := buildDesktopTProxyNftRuleset(cfg)
	for _, want := range []string{
		"table inet prismray_tproxy",
		"meta mark 0xff return",
		"meta mark & 0xff0000 == 0x80000 return",
		"fib daddr type local return",
		"ip daddr 100.100.100.100 return",
		"th dport 53 meta mark set 0x2178 return",
		"203.0.113.0/24",
		"udp dport { 67, 68, 9993, 41641 } return",
		`iifname "lo" meta mark 0x2178 meta l4proto tcp tproxy ip to 127.0.0.1:12345 accept`,
		`iifname "lo" meta mark 0x2178 meta l4proto udp tproxy ip to 127.0.0.1:12345 accept`,
	} {
		if !strings.Contains(nft, want) {
			t.Fatalf("expected nftables ruleset to contain %q, got:\n%s", want, nft)
		}
	}

	// 2. GET /api/router/tproxy returns backend_type="linux-desktop".
	getRec := request(s, http.MethodGet, "/api/router/tproxy", "")
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/router/tproxy failed: %d %s", getRec.Code, getRec.Body.String())
	}
	var payload struct {
		Config RouterTProxyConfig `json:"config"`
		Status RouterTProxyStatus `json:"status"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.Status.Supported || payload.Status.BackendType != "linux-desktop" {
		t.Fatalf("expected linux-desktop backend status, got %+v", payload.Status)
	}

	// 3. Reject non-loopback TPROXY listen on desktop and port conflicts.
	badListen := cfg
	badListen.TProxyListen = "0.0.0.0"
	if err := s.validateDesktopTProxyConfig(&badListen); err == nil {
		t.Fatal("expected non-127.0.0.1 TPROXY listen rejected on desktop")
	}
	badPort := cfg
	badPort.TProxyPort = s.cfg.SingBox.MixedPort
	if err := s.validateDesktopTProxyConfig(&badPort); err == nil {
		t.Fatal("expected TPROXY port colliding with MixedPort rejected")
	}

	// 4. Fail-Open teardown script clears nft table & ip rule when mounted.
	s.desktopTProxyMounted.Store(true)
	s.stopDesktopTProxyIfActive(context.Background())
	if s.desktopTProxyMounted.Load() {
		t.Fatal("expected desktopTProxyMounted cleared after stop")
	}
	if len(ranScripts) != 1 || !strings.Contains(ranScripts[0], "nft delete table inet prismray_tproxy") {
		t.Fatalf("expected nft delete teardown script, got %v", ranScripts)
	}
}

func TestDesktopLinuxUnifiedLanRelay4ModesAndIPv6Guard(t *testing.T) {
	prevOpenWrt := isOpenWrtHostFn
	prevTools := desktopTProxyToolsCheckFn
	prevTunDev := routerTunDeviceCheckFn
	isOpenWrtHostFn = func() bool { return false }
	desktopTProxyToolsCheckFn = func() bool { return true }
	routerTunDeviceCheckFn = func() bool { return true }
	defer func() {
		isOpenWrtHostFn = prevOpenWrt
		desktopTProxyToolsCheckFn = prevTools
		routerTunDeviceCheckFn = prevTunDev
	}()

	s := newDesktopTestServer(t)
	s.mode = authservice.ModeDesktop

	for _, mode := range []string{"tproxy", "tun-mixed", "tun-system", "tun-gvisor"} {
		cfg := defaultDesktopTProxyConfig("mixed")
		cfg.Enabled = true
		cfg.Mode = mode
		cfg.LanRelayEnabled = true
		cfg.LanIface = "eth0"
		cfg.LanSubnet = "192.168.8.0/24"
		cfg.BypassStartIP = "192.168.8.1"
		cfg.BypassEndIP = "192.168.8.99"
		cfg.ExtraBypassSrc = []string{"192.168.8.150/32"}
		cfg.ExtraBypassDst = []string{"203.0.113.0/24"}
		cfg.DNSEnabled = true
		cfg.DNSPort = 1053
		if err := s.validateDesktopTProxyConfig(&cfg); err != nil {
			t.Fatalf("mode=%s validateDesktopTProxyConfig failed: %v", mode, err)
		}

		// Verify nftables ruleset with built-in Tailscale & IPv6 leak blocking enabled.
		nft := buildDesktopTProxyNftRulesetWithOptions(cfg, true, true)
		for _, want := range []string{
			"meta nfproto ipv6 ip6 daddr 2000::/3 reject with icmpv6 admin-prohibited",
			"meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 meta mark set 0x2178 return",
			`iifname "eth0" jump lan_prerouting`,
			"chain lan_prerouting {",
			"192.168.8.150/32",
			"192.168.8.0/26",
			`iifname != { "lo", "eth0" } meta l4proto { tcp, udp } th dport 1053 drop`,
			`iifname "eth0" ip saddr { 192.168.8.0/26, 192.168.8.64/27, 192.168.8.96/30, 192.168.8.150/32 } return`,
			`iifname "eth0" fib daddr type local meta l4proto { tcp, udp } th dport 53 redirect to :1053`,
			`iifname "eth0" meta nfproto ipv6 ip6 daddr 2000::/3 reject with icmpv6 admin-prohibited`,
			"tcp flags syn tcp option maxseg size set rt mtu",
			`oifname != { "lo", "prismray0" } ip saddr 192.168.8.0/24 ip daddr != 192.168.8.0/24 masquerade`,
		} {
			if !strings.Contains(nft, want) {
				t.Fatalf("mode=%s expected nftables ruleset to contain %q, got:\n%s", mode, want, nft)
			}
		}
		// Verify MSS clamping precedes accept rules inside chain forward.
		mssIdx := strings.Index(nft, "tcp flags syn tcp option maxseg size set rt mtu")
		accIdx := strings.Index(nft, "ct state established,related accept")
		if mssIdx < 0 || accIdx < 0 || mssIdx > accIdx {
			t.Fatalf("mode=%s expected TCP MSS clamping (%d) BEFORE accept (%d) in forward chain:\n%s", mode, mssIdx, accIdx, nft)
		}
		// Verify overlapping RFC1918 CIDRs (e.g. ZeroTier 10.x.x.0/24 inside 10.0.0.0/8) are coalesced cleanly.
		if got := coalesceDisjointIPv4CIDRs([]string{"10.0.0.0/8", "10.200.165.0/24", "192.168.0.0/16", "192.168.10.0/24", "203.0.113.0/24"}); len(got) != 3 {
			t.Fatalf("expected overlapping CIDRs coalesced to 3 disjoint entries, got %v", got)
		}
		// Built-in Tailscale must NOT bypass 100.64.0.0/10 or 100.100.100.100.
		if strings.Contains(nft, "100.64.0.0/10") || strings.Contains(nft, "100.100.100.100") {
			t.Fatalf("mode=%s built-in Tailscale should not bypass Tailnet CIDRs in nft:\n%s", mode, nft)
		}

		up := buildDesktopTProxyUpScriptWithOptions(cfg, true, true)
		if !strings.Contains(up, "sysctl -w net.ipv4.ip_forward=1") || !strings.Contains(up, desktopIPForwardBackupState) {
			t.Fatalf("mode=%s expected ip_forward backup & enable in up script:\n%s", mode, up)
		}
		if mode == "tproxy" {
			if !strings.Contains(up, "ip route replace local 0.0.0.0/0 dev lo table") {
				t.Fatalf("tproxy up script missing loopback route:\n%s", up)
			}
		} else {
			if !strings.Contains(up, "ip route replace default dev prismray0 table") {
				t.Fatalf("mode=%s up script missing prismray0 policy route:\n%s", mode, up)
			}
		}
		down := buildDesktopTProxyDownScript(cfg.FWMark, cfg.RouteTable)
		if !strings.Contains(down, desktopIPForwardBackupState) || !strings.Contains(down, "sysctl -w net.ipv4.ip_forward=0") {
			t.Fatalf("mode=%s expected ip_forward restore in down script:\n%s", mode, down)
		}
	}

	// Verify B4 startup hydration restores persisted LAN-relay policy-TUN into SingBox config.
	persisted := defaultDesktopTProxyConfig("gvisor")
	persisted.Enabled = true
	persisted.Mode = "tun-gvisor"
	persisted.LanRelayEnabled = true
	persisted.LanIface = "eth0"
	persisted.LanSubnet = "192.168.8.0/24"
	persisted.DNSEnabled = true
	persisted.DNSPort = 1053
	if err := s.store.PutSetting(desktopTProxySettingKey, persisted); err != nil {
		t.Fatal(err)
	}
	s.hydrateDesktopTransparentConfig()
	if s.cfg.SingBox.RouterTUNStack != "gvisor" || s.cfg.SingBox.DNSPort != 1053 || s.cfg.SingBox.DNSListen != "0.0.0.0" {
		t.Fatalf("expected hydrateDesktopTransparentConfig to restore gvisor+dns-in, got %+v", s.cfg.SingBox)
	}
}
