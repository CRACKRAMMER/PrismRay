// SPDX-License-Identifier: MPL-2.0

package ruleset

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestSimulateRoutingRules(t *testing.T) {
	p := DefaultRoutingProfile()
	p.CustomRules = []RoutingRule{
		{ID: "r1", Name: "Work SSH", Enabled: true, DomainSuffix: []string{"corp.internal"}, Port: []int{22}, Outbound: "direct"},
		{ID: "r2", Name: "Block Telemetry", Enabled: true, ProcessName: []string{"telemetryd"}, Outbound: "block"},
	}

	if res := Simulate(p, SimulationInput{IP: "192.168.1.50"}); res.Outbound != "direct" || res.MatchedRule != "builtin:ip_is_private" {
		t.Fatalf("expected private IP direct, got %+v", res)
	}
	if res := Simulate(p, SimulationInput{Domain: "ads.doubleclick.net"}); res.Outbound != "block" || res.Action != "reject" {
		t.Fatalf("expected ad domain blocked, got %+v", res)
	}
	if res := Simulate(p, SimulationInput{Domain: "git.corp.internal", Port: 22}); res.Outbound != "direct" || res.MatchedRule != "Work SSH" {
		t.Fatalf("expected custom rule direct, got %+v", res)
	}
	if res := Simulate(p, SimulationInput{ProcessName: "telemetryd", Domain: "example.com"}); res.Outbound != "block" || res.MatchedRule != "Block Telemetry" {
		t.Fatalf("expected process rule block, got %+v", res)
	}
	if res := Simulate(p, SimulationInput{Domain: "www.baidu.com"}); res.Outbound != "direct" {
		t.Fatalf("expected CN domain direct, got %+v", res)
	}
	if res := Simulate(p, SimulationInput{Domain: "openai.com"}); res.Outbound != "proxy" {
		t.Fatalf("expected foreign domain via proxy, got %+v", res)
	}
}

func TestSyncRuleSetDownloadsAndTracksSize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("SRS-BINARY-PAYLOAD"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	spec := BuiltinRuleSets(dir)[0]
	spec.URL = srv.URL + "/geosite-cn.srs"
	synced, err := SyncRuleSet(context.Background(), srv.Client(), spec)
	if err != nil {
		t.Fatalf("SyncRuleSet failed: %v", err)
	}
	if !synced.Synced || synced.SizeBytes != 18 || filepath.Dir(synced.LocalPath) != dir {
		t.Fatalf("unexpected synced metadata: %+v", synced)
	}
}

func TestAllowLANBroadcastDefaultsAndLinksWithBypassLAN(t *testing.T) {
	def := DefaultRoutingProfile()
	if !def.BypassLAN {
		t.Fatal("expected DefaultRoutingProfile BypassLAN to default to true")
	}
	if def.AllowLANBroadcast {
		t.Fatal("expected DefaultRoutingProfile AllowLANBroadcast to default to false")
	}

	p := RoutingProfile{BypassLAN: false, AllowLANBroadcast: true}
	p.Normalize()
	if p.AllowLANBroadcast {
		t.Fatal("expected Normalize to clear AllowLANBroadcast when BypassLAN is false")
	}

	p2 := RoutingProfile{BypassLAN: true, AllowLANBroadcast: true}
	p2.Normalize()
	if !p2.AllowLANBroadcast {
		t.Fatal("expected Normalize to keep AllowLANBroadcast when BypassLAN is true")
	}
}

func TestDefaultRemoteDNSAndMirrorURLs(t *testing.T) {
	def := DefaultRoutingProfile()
	if def.RemoteDNS != "https://1.1.1.1/dns-query" {
		t.Fatalf("expected default RemoteDNS to be https://1.1.1.1/dns-query, got %q", def.RemoteDNS)
	}
	mirrors := MirrorURLs("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs")
	if len(mirrors) != 1 || mirrors[0] != "https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs" {
		t.Fatalf("unexpected jsDelivr mirror URLs: %+v", mirrors)
	}
	if len(MirrorURLs("https://example.com/custom.srs")) != 0 {
		t.Fatal("expected no mirrors for non-GitHub custom URL")
	}
}

func TestRuleStrategyBlacklistAndLegacyMigration(t *testing.T) {
	// BuiltinRuleSets must include geosite-gfw pointing at the working MetaCubeX .srs endpoint.
	builtins := BuiltinRuleSets(t.TempDir())
	foundGFW := false
	for _, rs := range builtins {
		if rs.ID == "builtin-geosite-gfw" && rs.Tag == TagGeoSiteGFW {
			foundGFW = true
			if rs.URL != "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/gfw.srs" {
				t.Fatalf("expected working MetaCubeX geosite-gfw URL, got %q", rs.URL)
			}
			mirrors := MirrorURLs(rs.URL)
			if len(mirrors) != 1 || mirrors[0] != "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/gfw.srs" {
				t.Fatalf("unexpected geosite-gfw mirrors: %+v", mirrors)
			}
			break
		}
	}
	if !foundGFW {
		t.Fatalf("expected BuiltinRuleSets to include builtin-geosite-gfw (%s)", TagGeoSiteGFW)
	}
	if got := MigrateBuiltinRuleSetURL("builtin-geosite-gfw", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-gfw.srs"); got != "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/gfw.srs" {
		t.Fatalf("expected legacy 404 geosite-gfw URL to migrate, got %q", got)
	}
	if got := MigrateBuiltinRuleSetURL("builtin-geosite-gfw", "https://example.com/custom-gfw.srs"); got != "https://example.com/custom-gfw.srs" {
		t.Fatalf("expected custom URL to stay untouched, got %q", got)
	}

	// Legacy BypassCN=false with empty RuleStrategy migrates to "custom" + "proxy" final outbound.
	legacy := RoutingProfile{Mode: "rule", BypassCN: false}
	legacy.Normalize()
	if legacy.RuleStrategy != "custom" || legacy.CustomFinalOutbound != "proxy" {
		t.Fatalf("expected legacy BypassCN=false -> custom/proxy, got strategy=%q final=%q", legacy.RuleStrategy, legacy.CustomFinalOutbound)
	}

	// Blacklist mode normalizes BypassCN=false and maps gfw vs not_cn tags.
	bl := RoutingProfile{Mode: "rule", RuleStrategy: "blacklist", BlacklistRuleSet: "gfw", BypassCN: true}
	bl.Normalize()
	if bl.BypassCN {
		t.Fatal("expected blacklist Normalize to set BypassCN=false")
	}
	if bl.EffectiveBlacklistRuleSetTag() != TagGeoSiteGFW {
		t.Fatalf("expected TagGeoSiteGFW, got %q", bl.EffectiveBlacklistRuleSetTag())
	}
	bl.BlacklistRuleSet = ""
	bl.Normalize()
	if bl.EffectiveBlacklistRuleSetTag() != TagGeoSiteNotCN {
		t.Fatalf("expected default TagGeoSiteNotCN, got %q", bl.EffectiveBlacklistRuleSetTag())
	}
}

func TestOutagePolicyAndFakeIPValidation(t *testing.T) {
	// OutagePolicy syncs legacy KillSwitch pointer.
	p := RoutingProfile{OutagePolicy: "direct_fallback"}
	p.Normalize()
	if p.KillSwitchEnabled() || p.KillSwitch == nil || *p.KillSwitch {
		t.Fatalf("expected direct_fallback to disable KillSwitch, got %+v", p.KillSwitch)
	}
	p2 := RoutingProfile{KillSwitch: BoolPtr(false)}
	p2.Normalize()
	if p2.OutagePolicy != "keep_retrying" {
		t.Fatalf("expected legacy KillSwitch=false -> keep_retrying, got %q", p2.OutagePolicy)
	}

	// Disabling HijackDNS must force FakeIP=false.
	p3 := RoutingProfile{HijackDNS: BoolPtr(false), FakeIP: true}
	p3.Normalize()
	if p3.FakeIP {
		t.Fatal("expected Normalize to disable FakeIP when HijackDNS is false")
	}

	// FakeIP RFC1918 overlap must be rejected back to safe default 198.18.0.0/15 (S4).
	for _, badRange := range []string{"10.0.0.0/16", "172.16.0.0/16", "192.168.10.0/24", "100.64.0.0/16", "127.0.0.0/8"} {
		pf := RoutingProfile{FakeIP: true, FakeIPv4Range: badRange}
		pf.Normalize()
		if pf.FakeIPv4Range != "198.18.0.0/15" {
			t.Fatalf("expected overlapping FakeIP range %q rejected to 198.18.0.0/15, got %q", badRange, pf.FakeIPv4Range)
		}
	}
	okRange := RoutingProfile{FakeIP: true, FakeIPv4Range: "198.19.0.0/16"}
	okRange.Normalize()
	if okRange.FakeIPv4Range != "198.19.0.0/16" {
		t.Fatalf("expected valid benchmark range 198.19.0.0/16 preserved, got %q", okRange.FakeIPv4Range)
	}
}

func TestSimulateWithBypassTargetsAndBlacklist(t *testing.T) {
	targets := []ProxyNodeBypassTarget{
		{Domain: "node-a.example.com", IPs: []string{"198.51.100.10"}, Port: 443},
		{Domain: "", IPs: []string{"203.0.113.20"}, Port: 8443, PortRanges: []string{"20000:20099"}},
	}

	// 1. Blacklist mode routes GFW/foreign domains to proxy and CN/unmatched domains to direct.
	p := DefaultRoutingProfile()
	p.RuleStrategy = "blacklist"
	p.BlacklistRuleSet = "not_cn"
	p.BypassProxyNodes = true
	p.Normalize()

	if res := SimulateWithBypassTargets(p, SimulationInput{Domain: "www.google.com"}, targets); res.Outbound != "proxy" {
		t.Fatalf("expected google.com via proxy in blacklist mode, got %+v", res)
	}
	if res := SimulateWithBypassTargets(p, SimulationInput{Domain: "www.baidu.com"}, targets); res.Outbound != "direct" {
		t.Fatalf("expected baidu.com direct in blacklist mode, got %+v", res)
	}

	// 2. Saved proxy node address+port exact match bypasses in BOTH rule and global modes.
	for _, mode := range []string{"rule", "global"} {
		p.Mode = mode
		if res := SimulateWithBypassTargets(p, SimulationInput{IP: "198.51.100.10", Port: 443}, targets); res.Outbound != "direct" || res.MatchedRule != "builtin:bypass_proxy_nodes" {
			t.Fatalf("mode=%s: expected saved node IP+port direct, got %+v", mode, res)
		}
		if res := SimulateWithBypassTargets(p, SimulationInput{Domain: "node-a.example.com", Port: 443}, targets); res.Outbound != "direct" || res.MatchedRule != "builtin:bypass_proxy_nodes" {
			t.Fatalf("mode=%s: expected saved node domain+port direct, got %+v", mode, res)
		}
		if res := SimulateWithBypassTargets(p, SimulationInput{IP: "203.0.113.20", Port: 20050}, targets); res.Outbound != "direct" || res.MatchedRule != "builtin:bypass_proxy_nodes" {
			t.Fatalf("mode=%s: expected Hysteria2 hop port_range direct, got %+v", mode, res)
		}
		// Wrong port on the same IP must NOT match bypass_proxy_nodes!
		wrongPort := SimulateWithBypassTargets(p, SimulationInput{IP: "198.51.100.10", Port: 80}, targets)
		if wrongPort.MatchedRule == "builtin:bypass_proxy_nodes" {
			t.Fatalf("mode=%s: wrong port 80 should not match bypass_proxy_nodes, got %+v", mode, wrongPort)
		}
	}
}
