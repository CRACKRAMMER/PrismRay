// SPDX-License-Identifier: MPL-2.0

package config

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/CRACKRAMMER/PrismRay/backend/internal/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/ruleset"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/storage"
)

func TestCompileOutagePolicyOmitsBlockOutWhenNotKillSwitch(t *testing.T) {
	baseNodes := []*config.Node{
		{ID: "n1", Name: "Node1", Protocol: config.ProtocolSocks, Address: "1.1.1.1", Port: 1080, Security: "none"},
	}

	cases := []struct {
		name         string
		outagePolicy string
		killSwitch   *bool
		wantBlockOut bool
	}{
		{name: "kill_switch", outagePolicy: "kill_switch", wantBlockOut: true},
		{name: "keep_retrying", outagePolicy: "keep_retrying", wantBlockOut: false},
		{name: "direct_fallback", outagePolicy: "direct_fallback", wantBlockOut: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := Compile(CompileInput{
				Nodes:        baseNodes,
				ActiveNodeID: "n1",
				MixedPort:    10808,
				ClashAPIPort: 9090,
				Routing: ruleset.RoutingProfile{
					Mode:         "rule",
					OutagePolicy: tc.outagePolicy,
					KillSwitch:   tc.killSwitch,
				},
			})
			if err != nil {
				t.Fatalf("Compile(%s): %v", tc.name, err)
			}
			var doc struct {
				Outbounds []map[string]any `json:"outbounds"`
			}
			if err := json.Unmarshal(out.Raw, &doc); err != nil {
				t.Fatal(err)
			}
			foundProxy := false
			for _, ob := range doc.Outbounds {
				if ob["tag"] == "proxy" {
					foundProxy = true
					rawList, _ := ob["outbounds"].([]any)
					tags := make([]string, 0, len(rawList))
					for _, item := range rawList {
						if s, ok := item.(string); ok {
							tags = append(tags, s)
						}
					}
					hasBlock := slices.Contains(tags, BlockOutboundTag)
					if hasBlock != tc.wantBlockOut {
						t.Fatalf("policy=%s: proxy selector outbounds=%v, has block-out=%v want=%v", tc.outagePolicy, tags, hasBlock, tc.wantBlockOut)
					}
				}
			}
			if !foundProxy {
				t.Fatalf("missing top-level proxy selector")
			}
		})
	}
}

func TestCompileRouterTransparentOmitsProcessNameAndAddsLanDNS(t *testing.T) {
	baseNodes := []*config.Node{
		{ID: "n1", Name: "Node1", Protocol: config.ProtocolSocks, Address: "1.1.1.1", Port: 1080, Security: "none"},
	}

	// Router transparent mode: TProxyPort > 0, DNSPort > 0, SystemTailscale + SystemZeroTier present
	out, err := Compile(CompileInput{
		Nodes:        baseNodes,
		ActiveNodeID: "n1",
		MixedPort:    10808,
		ClashAPIPort: 9090,
		TProxyListen: "0.0.0.0",
		TProxyPort:   12345,
		DNSListen:    "0.0.0.0",
		DNSPort:      1053,
		Routing: ruleset.RoutingProfile{
			Mode:      "rule",
			BypassLAN: true,
			LocalDNS:  "223.5.5.5",
			RemoteDNS: "https://1.1.1.1/dns-query",
		},
		SystemTailscale: &SystemTailscaleInfo{
			Detected:          true,
			Interface:         "tailscale0",
			AdvertisedSubnets: []string{"100.64.0.0/10"},
			SearchDomains:     []string{"ts.net"},
		},
		SystemZeroTier: &SystemZeroTierInfo{
			Detected:   true,
			Interfaces: []string{"zt0"},
			Subnets:    []string{"10.240.0.0/16"},
		},
	})
	if err != nil {
		t.Fatalf("Compile router transparent: %v", err)
	}

	var doc struct {
		DNS struct {
			Servers []map[string]any `json:"servers"`
			Rules   []map[string]any `json:"rules"`
		} `json:"dns"`
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil {
		t.Fatal(err)
	}

	for _, r := range doc.Route.Rules {
		if pn, ok := r["process_name"]; ok {
			t.Fatalf("router transparent mode must NOT emit process_name rule (triggers SOCK_DIAG + /proc scan), found: %v", pn)
		}
	}

	hasLanDNSServer := false
	for _, srv := range doc.DNS.Servers {
		if srv["tag"] == "lan-dns" && srv["server"] == "127.0.0.1" {
			hasLanDNSServer = true
			break
		}
	}
	if !hasLanDNSServer {
		t.Fatalf("expected lan-dns (127.0.0.1:53) server when RouterDNSActive, got %+v", doc.DNS.Servers)
	}

	hasLanDNSRule := false
	for _, r := range doc.DNS.Rules {
		if r["server"] == "lan-dns" {
			hasLanDNSRule = true
			break
		}
	}
	if !hasLanDNSRule {
		t.Fatalf("expected DNS rule routing local suffixes to lan-dns, got %+v", doc.DNS.Rules)
	}
}

func TestCompileListenerIndependentRoutingPoliciesAndRealSingBoxCheck(t *testing.T) {
	nodes := []*config.Node{
		{ID: "n-main", Name: "Main", Protocol: config.ProtocolSocks, Address: "1.1.1.1", Port: 1080, Security: "none"},
		{ID: "n-us", Name: "US", Protocol: config.ProtocolSocks, Address: "8.8.8.8", Port: 1080, Security: "none"},
	}
	groups := []storage.Group{
		{ID: "g-us", Name: "US Group", Strategy: "selector", SelectedNodeID: "n-us", NodeIDs: []string{"n-us"}},
	}

	// Build built-in rule-sets (with ForceRemoteRules=true so no local .srs file is required for compilation).
	builtIns := []ruleset.RuleSetSpec{
		{ID: "builtin-geosite-cn", Tag: ruleset.TagGeoSiteCN, Format: "binary", SourceType: "remote", URL: "https://example.com/geosite-cn.srs", Enabled: true},
		{ID: "builtin-geoip-cn", Tag: ruleset.TagGeoIPCN, Format: "binary", SourceType: "remote", URL: "https://example.com/geoip-cn.srs", Enabled: true},
		{ID: "builtin-geosite-not-cn", Tag: ruleset.TagGeoSiteNotCN, Format: "binary", SourceType: "remote", URL: "https://example.com/geosite-geolocation-!cn.srs", Enabled: true},
		{ID: "builtin-geosite-gfw", Tag: ruleset.TagGeoSiteGFW, Format: "binary", SourceType: "remote", URL: "https://example.com/geosite-gfw.srs", Enabled: true},
		{ID: "builtin-geosite-ads", Tag: ruleset.TagGeoSiteAds, Format: "binary", SourceType: "remote", URL: "https://example.com/geosite-category-ads-all.srs", Enabled: true},
	}

	boolTrue := true
	listeners := []*config.ListenConfig{
		{
			ID: "lis-legacy", Name: "Legacy Hijack", Protocol: "mixed", Address: "127.0.0.1", Port: 21001,
			TargetGroupID: "g-us", Enabled: true,
		},
		{
			ID: "lis-inherit", Name: "Inherit Global", Protocol: "mixed", Address: "127.0.0.1", Port: 21002,
			Enabled: true, RoutingPolicy: &config.ListenerRoutingPolicy{Mode: "inherit"},
		},
		{
			ID: "lis-inherit-exit", Name: "Inherit Global w/ US Exit", Protocol: "mixed", Address: "127.0.0.1", Port: 21007,
			TargetGroupID: "g-us", Enabled: true, RoutingPolicy: &config.ListenerRoutingPolicy{Mode: "inherit"},
		},
		{
			ID: "lis-direct", Name: "Always Direct", Protocol: "http", Address: "127.0.0.1", Port: 21003,
			Enabled: true, RoutingPolicy: &config.ListenerRoutingPolicy{Mode: "direct"},
		},
		{
			ID: "lis-global", Name: "Global Proxy", Protocol: "socks", Address: "127.0.0.1", Port: 21004,
			NodeIDs: []string{"n-us"}, Enabled: true,
			RoutingPolicy: &config.ListenerRoutingPolicy{Mode: "global", BypassLAN: &boolTrue},
		},
		{
			ID: "lis-gfw", Name: "Blacklist GFW", Protocol: "mixed", Address: "127.0.0.1", Port: 21005,
			TargetGroupID: "g-us", Enabled: true,
			RoutingPolicy: &config.ListenerRoutingPolicy{
				Mode:             "rule",
				RuleStrategy:     "blacklist",
				BlacklistRuleSet: "gfw",
				BypassLAN:        &boolTrue,
				BlockAds:         true,
				CustomRulesMode:  "override",
				CustomRules: []ruleset.RoutingRule{
					{ID: "lr1", Enabled: true, Domains: []string{"custom-proxy.example.com"}, Outbound: "proxy"},
					{ID: "lr2", Enabled: true, Domains: []string{"custom-direct.example.com"}, Outbound: "direct"},
				},
			},
		},
		{
			ID: "lis-custom-only", Name: "Custom Only", Protocol: "mixed", Address: "127.0.0.1", Port: 21006,
			NodeIDs: []string{"n-us"}, Enabled: true,
			RoutingPolicy: &config.ListenerRoutingPolicy{
				Mode:                "rule",
				RuleStrategy:        "custom",
				CustomFinalOutbound: "direct",
				BypassLAN:           &boolTrue,
				CustomRulesMode:     "append",
				CustomRules: []ruleset.RoutingRule{
					{ID: "lr3", Enabled: true, DomainSuffix: []string{"only-this.example.org"}, Outbound: "proxy"},
				},
			},
		},
	}

	out, err := Compile(CompileInput{
		Nodes:            nodes,
		Groups:           groups,
		Listeners:        listeners,
		RuleSets:         builtIns,
		ForceRemoteRules: true,
		ActiveNodeID:     "n-main",
		MixedPort:        10808,
		ClashAPIPort:     9090,
		Routing: ruleset.RoutingProfile{
			Mode:               "rule",
			RuleStrategy:       "whitelist",
			BypassLAN:          true,
			BypassCN:           true,
			BlockAds:           false,
			CustomRulesEnabled: ruleset.BoolPtr(true),
			CustomRules: []ruleset.RoutingRule{
				{ID: "gr1", Enabled: true, Domains: []string{"global-rule.example.net"}, Outbound: "proxy"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile multi-listener policies: %v", err)
	}

	var doc struct {
		Route struct {
			Rules    []map[string]any `json:"rules"`
			RuleSets []map[string]any `json:"rule_set"`
		} `json:"route"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil {
		t.Fatal(err)
	}

	// Verify geosite-gfw and geosite-category-ads-all were retained by pruneUnreferencedRuleSets
	// even though global routing profile is whitelist with BlockAds=false!
	rsTags := map[string]bool{}
	for _, rs := range doc.Route.RuleSets {
		if tag, ok := rs["tag"].(string); ok {
			rsTags[tag] = true
		}
	}
	for _, wantRS := range []string{"geosite-gfw", "geosite-category-ads-all", "geosite-cn", "geoip-cn"} {
		if !rsTags[wantRS] {
			t.Fatalf("expected rule_set %q retained for listener independent policies, got %v", wantRS, rsTags)
		}
	}

	// Inspect per-listener emitted rules (matching both flat rules and logical AND wrapper rules).
	ruleMatchesInbound := func(r map[string]any, inbound string) bool {
		if ibs, ok := r["inbound"].([]any); ok {
			for _, ib := range ibs {
				if ib == inbound {
					return true
				}
			}
		}
		if r["type"] == "logical" {
			if subRules, ok := r["rules"].([]any); ok {
				for _, sr := range subRules {
					if m, ok := sr.(map[string]any); ok {
						if ibs, ok := m["inbound"].([]any); ok {
							for _, ib := range ibs {
								if ib == inbound {
									return true
								}
							}
						}
					}
				}
			}
		}
		return false
	}
	hasRule := func(inbound string, match func(map[string]any) bool) bool {
		for _, r := range doc.Route.Rules {
			if ruleMatchesInbound(r, inbound) && match(r) {
				return true
			}
		}
		return false
	}

	// lis-legacy: unconditional hijack to g-us
	if !hasRule("in-lis-legacy", func(r map[string]any) bool {
		return r["outbound"] == GroupTag("g-us") && len(r) == 2
	}) {
		t.Fatalf("expected legacy listener unconditional hijack to %s", GroupTag("g-us"))
	}

	// lis-inherit (default proxy): MUST NOT emit duplicate inbound-scoped rules (falls through to global rules)
	if hasRule("in-lis-inherit", func(r map[string]any) bool { return true }) {
		t.Fatalf("expected inherit listener with default proxy to emit zero inbound-scoped override rules")
	}
	// lis-inherit-exit (dedicated exit g-us): runs global split rules mapped into g-us
	if !hasRule("in-lis-inherit-exit", func(r map[string]any) bool {
		return r["outbound"] == GroupTag("g-us") && len(r) == 2
	}) {
		t.Fatalf("expected inherit listener with dedicated exit to route unmatched traffic to %s", GroupTag("g-us"))
	}

	// lis-direct: terminal direct rule
	if !hasRule("in-lis-direct", func(r map[string]any) bool {
		return r["outbound"] == "direct"
	}) {
		t.Fatalf("expected direct listener rule routing to direct")
	}

	// lis-global: bypass LAN + terminal route to node-n-us
	if !hasRule("in-lis-global", func(r map[string]any) bool {
		return r["ip_is_private"] == true && r["outbound"] == "direct"
	}) {
		t.Fatalf("expected global listener with bypass_lan=true to bypass private IPs")
	}
	if !hasRule("in-lis-global", func(r map[string]any) bool {
		return r["outbound"] == NodeTag("n-us") && len(r) == 2
	}) {
		t.Fatalf("expected global listener terminal rule routing to %s", NodeTag("n-us"))
	}

	// lis-gfw: ads rejected, custom override rule present, global rule NOT inherited, geosite-gfw -> g-us, final -> direct
	if !hasRule("in-lis-gfw", func(r map[string]any) bool {
		return r["action"] == "reject"
	}) {
		t.Fatalf("expected lis-gfw with block_ads=true to emit reject rule")
	}
	if !hasRule("in-lis-gfw", func(r map[string]any) bool {
		ds, _ := r["domain"].([]any)
		return len(ds) == 1 && ds[0] == "custom-proxy.example.com" && r["outbound"] == GroupTag("g-us")
	}) {
		t.Fatalf("expected lis-gfw custom rule routing custom-proxy.example.com to %s", GroupTag("g-us"))
	}
	if hasRule("in-lis-gfw", func(r map[string]any) bool {
		ds, _ := r["domain"].([]any)
		return len(ds) == 1 && ds[0] == "global-rule.example.net"
	}) {
		t.Fatalf("lis-gfw with custom_rules_mode=override must NOT inherit global custom rules")
	}
	if !hasRule("in-lis-gfw", func(r map[string]any) bool {
		rs, _ := r["rule_set"].([]any)
		return len(rs) == 1 && rs[0] == "geosite-gfw" && r["outbound"] == GroupTag("g-us")
	}) {
		t.Fatalf("expected lis-gfw geosite-gfw rule routing to %s", GroupTag("g-us"))
	}
	if !hasRule("in-lis-gfw", func(r map[string]any) bool {
		return r["outbound"] == "direct" && len(r) == 2
	}) {
		t.Fatalf("expected lis-gfw blacklist catch-all routing to direct")
	}

	// lis-custom-only (append): inherits global custom rule AND includes listener custom rule
	if !hasRule("in-lis-custom-only", func(r map[string]any) bool {
		ds, _ := r["domain"].([]any)
		return len(ds) == 1 && ds[0] == "global-rule.example.net" && r["outbound"] == NodeTag("n-us")
	}) {
		t.Fatalf("expected lis-custom-only (append) to include global custom rule mapped to listener default proxy %s", NodeTag("n-us"))
	}
	if !hasRule("in-lis-custom-only", func(r map[string]any) bool {
		ds, _ := r["domain_suffix"].([]any)
		return len(ds) == 1 && ds[0] == "only-this.example.org" && r["outbound"] == NodeTag("n-us")
	}) {
		t.Fatalf("expected lis-custom-only to include listener domain_suffix rule")
	}

	// Validate compiled JSON with real sing-box binary when available.
	binary := os.Getenv("SINGBOX_TEST_BINARY")
	if binary == "" {
		if p, lookErr := exec.LookPath("sing-box"); lookErr == nil {
			binary = p
		}
	}
	if binary != "" {
		cfgPath := filepath.Join(t.TempDir(), "sing-box-listener-policies.json")
		if err := os.WriteFile(cfgPath, out.Raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command(binary, "check", "-c", cfgPath).CombinedOutput(); err != nil {
			t.Fatalf("sing-box check failed for listener routing policies: %v\n%s", err, string(output))
		}
	}
}
