// SPDX-License-Identifier: MPL-2.0

package ruleset

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/CRACKRAMMER/PrismRay/backend/internal/fileutil"
)

// BuiltinTag enumerates default rule-set tags managed by PrismRay.
const (
	TagGeoSiteCN    = "geosite-cn"
	TagGeoIPCN      = "geoip-cn"
	TagGeoSiteNotCN = "geosite-geolocation-!cn"
	TagGeoSiteGFW   = "geosite-gfw"
	TagGeoSiteAds   = "geosite-category-ads-all"
)

// RuleSetSpec describes one built-in or custom .srs rule set.
type RuleSetSpec struct {
	ID             string `json:"id"`
	Tag            string `json:"tag"`
	Format         string `json:"format"`      // binary | source
	SourceType     string `json:"source_type"` // remote | local | inline
	URL            string `json:"url"`
	LocalPath      string `json:"local_path"`
	UpdateInterval string `json:"update_interval"`
	Enabled        bool   `json:"enabled"`
	Synced         bool   `json:"synced"`
	SizeBytes      int64  `json:"size_bytes"`
	LastSyncedAt   string `json:"last_synced_at,omitempty"`
}

// RoutingRule defines one ordered matching rule compiled to sing-box route.rules.
type RoutingRule struct {
	ID            string   `json:"id,omitempty"`
	Name          string   `json:"name,omitempty"`
	Enabled       bool     `json:"enabled"`
	Domains       []string `json:"domains,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainKeyword []string `json:"domain_keyword,omitempty"`
	DomainRegex   []string `json:"domain_regex,omitempty"`
	IPCIDR        []string `json:"ip_cidr,omitempty"`
	SourceIPCIDR  []string `json:"source_ip_cidr,omitempty"`
	IPIsPrivate   bool     `json:"ip_is_private,omitempty"`
	RuleSet       []string `json:"rule_set,omitempty"`
	Network       []string `json:"network,omitempty"` // tcp | udp
	Port          []int    `json:"port,omitempty"`
	PortRange     []string `json:"port_range,omitempty"` // start:end
	SourcePort    []int    `json:"source_port,omitempty"`
	ProcessName   []string `json:"process_name,omitempty"`
	ProcessPath   []string `json:"process_path,omitempty"`
	PackageName   []string `json:"package_name,omitempty"`
	Protocol      []string `json:"protocol,omitempty"`
	Inbound       []string `json:"inbound,omitempty"`
	Invert        bool     `json:"invert,omitempty"`
	Outbound      string   `json:"outbound"` // "proxy" | "direct" | "block" | node/group tag
}

const (
	defaultFakeIPv4Range = "198.18.0.0/15"
	defaultFakeIPv6Range = "fc00::/18"
)

// BoolPtr returns a pointer to v for optional boolean profile fields.
func BoolPtr(v bool) *bool { return &v }

// GooglePlayAllowlistDomains lists Google Play Store, Play Billing/Integrity, and APK download
// CDN domains exempted from ad blocking (geosite-category-ads-all) and China direct bypass
// (geosite-cn, which includes redirector.gvt1.com, dl.google.com, and xn--ngstr-lra8j.com)
// so Android Play downloads do not stall while still letting user custom rules override freely.
var GooglePlayAllowlistDomains = []string{
	"play.google.com",
	"play.googleapis.com",
	"play-fe.googleapis.com",
	"playatoms-pa.googleapis.com",
	"play-lh.googleusercontent.com",
	"android.clients.google.com",
	"android.googleapis.com",
	"payments.google.com",
	"pay.google.com",
	"firebaseinstallations.googleapis.com",
	"firebaselogging-pa.googleapis.com",
	"gvt1.com",
	"gvt2.com",
	"gvt3.com",
	"gvt1-cn.com",
	"gvt2-cn.com",
	"xn--ngstr-lra8j.com",
	"dl.google.com",
	"services.googleapis.cn",
}

// IsGooglePlayAllowlistDomain reports whether domain matches GooglePlayAllowlistDomains by exact or suffix match.
func IsGooglePlayAllowlistDomain(domain string) bool {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return false
	}
	for _, s := range GooglePlayAllowlistDomains {
		if d == s || strings.HasSuffix(d, "."+s) {
			return true
		}
	}
	return false
}

// RoutingProfile holds v1.0 routing, DNS preset, FakeIP, WebRTC, and Android per-app settings.
type RoutingProfile struct {
	Mode                       string        `json:"mode"`                            // "rule" | "global" | "direct"
	RuleStrategy               string        `json:"rule_strategy,omitempty"`         // "whitelist" | "blacklist" | "custom"
	BlacklistRuleSet           string        `json:"blacklist_rule_set,omitempty"`    // "not_cn" | "gfw"
	CustomFinalOutbound        string        `json:"custom_final_outbound,omitempty"` // "direct" | "proxy"
	BlockAds                   bool          `json:"block_ads"`
	BypassLAN                  bool          `json:"bypass_lan"`
	AllowLANBroadcast          bool          `json:"allow_lan_broadcast,omitempty"`
	BypassCN                   bool          `json:"bypass_cn"`
	BypassProxyNodes           bool          `json:"bypass_proxy_nodes,omitempty"`
	BypassProxyNodesAutoReload bool          `json:"bypass_proxy_nodes_auto_reload,omitempty"`
	BypassSystemTailscale      *bool         `json:"bypass_system_tailscale,omitempty"`
	DisableIPv6                *bool         `json:"disable_ipv6,omitempty"`
	PreResolveIPv4             *bool         `json:"pre_resolve_ipv4,omitempty"`
	LocalDNS                   string        `json:"local_dns"`
	RemoteDNS                  string        `json:"remote_dns"`
	DomainStrategy             string        `json:"domain_strategy,omitempty"` // prefer_ipv4 | prefer_ipv6 | ipv4_only | as_is
	HijackDNS                  *bool         `json:"hijack_dns,omitempty"`
	FakeIP                     bool          `json:"fake_ip"`
	FakeIPv4Range              string        `json:"fake_ip_v4_range,omitempty"`
	FakeIPv6Range              string        `json:"fake_ip_v6_range,omitempty"`
	FakeIPFilter               []string      `json:"fake_ip_filter,omitempty"`
	KillSwitch                 *bool         `json:"kill_switch,omitempty"`
	OutagePolicy               string        `json:"outage_policy,omitempty"` // "kill_switch" | "keep_retrying" | "direct_fallback"
	WebRTCMode                 string        `json:"webrtc_mode,omitempty"`   // block | proxy | direct
	WebRTCExemptP2P            bool          `json:"webrtc_exempt_p2p,omitempty"`
	LogLevel                   string        `json:"log_level,omitempty"`
	PerAppMode                 string        `json:"per_app_mode,omitempty"` // all | whitelist | blacklist
	PerAppPackages             []string      `json:"per_app_packages,omitempty"`
	CustomRulesEnabled         *bool         `json:"custom_rules_enabled,omitempty"`
	CustomRules                []RoutingRule `json:"custom_rules"`
}

// EffectiveRuleStrategy returns the canonical Rule-mode strategy ("whitelist", "blacklist", or "custom").
func (p RoutingProfile) EffectiveRuleStrategy() string {
	switch strings.ToLower(strings.TrimSpace(p.RuleStrategy)) {
	case "whitelist", "blacklist", "custom":
		return strings.ToLower(strings.TrimSpace(p.RuleStrategy))
	default:
		if p.BypassCN {
			return "whitelist"
		}
		return "custom"
	}
}

// EffectiveBlacklistRuleSetTag returns the sing-box rule_set tag used in blacklist mode.
func (p RoutingProfile) EffectiveBlacklistRuleSetTag() string {
	if strings.EqualFold(strings.TrimSpace(p.BlacklistRuleSet), "gfw") {
		return TagGeoSiteGFW
	}
	return TagGeoSiteNotCN
}

// EffectiveCustomFinalOutbound returns the fallback outbound ("direct" or "proxy") for custom-only strategy.
func (p RoutingProfile) EffectiveCustomFinalOutbound() string {
	if strings.EqualFold(strings.TrimSpace(p.CustomFinalOutbound), "direct") {
		return "direct"
	}
	return "proxy"
}

// PreResolveIPv4Enabled reports whether proxy-bound domains should be pre-resolved via remote-dns to IPv4.
// Defaults to false so normal connections do not incur an extra remote DNS round-trip before dialing.
func (p RoutingProfile) PreResolveIPv4Enabled() bool {
	return p.PreResolveIPv4 != nil && *p.PreResolveIPv4
}

// EffectiveOutagePolicy returns the canonical policy when 100% of nodes in the active target time out.
func (p RoutingProfile) EffectiveOutagePolicy() string {
	switch strings.ToLower(strings.TrimSpace(p.OutagePolicy)) {
	case "kill_switch", "keep_retrying", "direct_fallback":
		return strings.ToLower(strings.TrimSpace(p.OutagePolicy))
	default:
		if p.KillSwitch == nil || *p.KillSwitch {
			return "kill_switch"
		}
		return "keep_retrying"
	}
}

// HijackDNSEnabled reports whether DNS traffic interception is enabled (defaults to true).
func (p RoutingProfile) HijackDNSEnabled() bool {
	return p.HijackDNS == nil || *p.HijackDNS
}

// KillSwitchEnabled reports whether proxy fail-closed protection is active (defaults to true).
func (p RoutingProfile) KillSwitchEnabled() bool {
	return p.EffectiveOutagePolicy() == "kill_switch"
}

// CustomRulesEnabledOrDefault reports whether custom routing rules are evaluated (defaults to true).
func (p RoutingProfile) CustomRulesEnabledOrDefault() bool {
	return p.CustomRulesEnabled == nil || *p.CustomRulesEnabled
}

// BypassSystemTailscaleEnabled reports whether desktop hosts running an external system Tailscale
// daemon should automatically bypass proxy rules for Tailnet CIDRs and MagicDNS (defaults to true).
func (p RoutingProfile) BypassSystemTailscaleEnabled() bool {
	return p.BypassSystemTailscale == nil || *p.BypassSystemTailscale
}

// IPv6Enabled reports whether TUN IPv6 routing and AAAA/HTTPS IPv6 answers should be enabled.
// Respects the explicit DisableIPv6 switch when set; otherwise falls back to DomainStrategy.
func (p RoutingProfile) IPv6Enabled() bool {
	if p.DisableIPv6 != nil {
		return !*p.DisableIPv6
	}
	switch p.DomainStrategy {
	case "prefer_ipv6", "ipv6_only", "as_is":
		return true
	default:
		return false
	}
}

// DefaultRoutingProfile returns the recommended rule-based profile (FakeIP disabled, IPv6 disabled, WebRTC blocked by default).
func DefaultRoutingProfile() RoutingProfile {
	return RoutingProfile{
		Mode:                       "rule",
		RuleStrategy:               "whitelist",
		BlacklistRuleSet:           "not_cn",
		CustomFinalOutbound:        "direct",
		BlockAds:                   true,
		BypassLAN:                  true,
		AllowLANBroadcast:          false,
		BypassCN:                   true,
		BypassProxyNodes:           false,
		BypassProxyNodesAutoReload: false,
		BypassSystemTailscale:      BoolPtr(true),
		DisableIPv6:                BoolPtr(true),
		PreResolveIPv4:             BoolPtr(false),
		LocalDNS:                   "223.5.5.5",
		RemoteDNS:                  "https://1.1.1.1/dns-query",
		DomainStrategy:             "prefer_ipv4",
		HijackDNS:                  BoolPtr(true),
		FakeIP:                     false,
		FakeIPv4Range:              defaultFakeIPv4Range,
		FakeIPv6Range:              defaultFakeIPv6Range,
		FakeIPFilter:               []string{},
		KillSwitch:                 BoolPtr(true),
		OutagePolicy:               "kill_switch",
		WebRTCMode:                 "block",
		WebRTCExemptP2P:            false,
		LogLevel:                   "info",
		PerAppMode:                 "all",
		PerAppPackages:             []string{},
		CustomRulesEnabled:         BoolPtr(true),
		CustomRules:                []RoutingRule{},
	}
}

func overlapsUnsafeFakeIPv4(pfx netip.Prefix) bool {
	for _, reserved := range []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
	} {
		if netip.MustParsePrefix(reserved).Overlaps(pfx) {
			return true
		}
	}
	return false
}

// Normalize cleans defaults without mutating valid caller choices.
func (p *RoutingProfile) Normalize() {
	switch p.Mode {
	case "rule", "global", "direct":
	default:
		p.Mode = "rule"
	}
	rawStrat := strings.ToLower(strings.TrimSpace(p.RuleStrategy))
	switch rawStrat {
	case "whitelist", "blacklist", "custom":
		p.RuleStrategy = rawStrat
	case "":
		if p.BypassCN {
			p.RuleStrategy = "whitelist"
		} else {
			p.RuleStrategy = "custom"
			if strings.TrimSpace(p.CustomFinalOutbound) == "" {
				// Preserve legacy Rule + BypassCN=false behavior (final -> proxy).
				p.CustomFinalOutbound = "proxy"
			}
		}
	default:
		p.RuleStrategy = "whitelist"
	}
	p.BypassCN = p.RuleStrategy == "whitelist"

	switch strings.ToLower(strings.TrimSpace(p.BlacklistRuleSet)) {
	case "gfw":
		p.BlacklistRuleSet = "gfw"
	default:
		p.BlacklistRuleSet = "not_cn"
	}
	switch strings.ToLower(strings.TrimSpace(p.CustomFinalOutbound)) {
	case "direct":
		p.CustomFinalOutbound = "direct"
	case "proxy":
		p.CustomFinalOutbound = "proxy"
	default:
		p.CustomFinalOutbound = "direct"
	}
	if strings.TrimSpace(p.LocalDNS) == "" {
		p.LocalDNS = "223.5.5.5"
	}
	if strings.TrimSpace(p.RemoteDNS) == "" {
		p.RemoteDNS = "https://1.1.1.1/dns-query"
	}
	switch p.DomainStrategy {
	case "", "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only", "as_is":
	default:
		p.DomainStrategy = "prefer_ipv4"
	}
	if p.DomainStrategy == "" {
		p.DomainStrategy = "prefer_ipv4"
	}
	if p.DisableIPv6 == nil {
		switch p.DomainStrategy {
		case "prefer_ipv6", "ipv6_only", "as_is":
			p.DisableIPv6 = BoolPtr(false)
		default:
			p.DisableIPv6 = BoolPtr(true)
		}
	} else if *p.DisableIPv6 {
		if p.DomainStrategy == "prefer_ipv6" || p.DomainStrategy == "ipv6_only" || p.DomainStrategy == "as_is" {
			p.DomainStrategy = "prefer_ipv4"
		}
	} else if p.DomainStrategy == "ipv4_only" {
		p.DomainStrategy = "prefer_ipv4"
	}
	if p.PreResolveIPv4 == nil {
		p.PreResolveIPv4 = BoolPtr(false)
	}
	if p.BypassSystemTailscale == nil {
		p.BypassSystemTailscale = BoolPtr(true)
	}
	if p.HijackDNS == nil {
		p.HijackDNS = BoolPtr(true)
	}
	rawOutage := strings.ToLower(strings.TrimSpace(p.OutagePolicy))
	switch rawOutage {
	case "kill_switch":
		p.OutagePolicy = "kill_switch"
		p.KillSwitch = BoolPtr(true)
	case "keep_retrying", "direct_fallback":
		p.OutagePolicy = rawOutage
		p.KillSwitch = BoolPtr(false)
	default:
		if p.KillSwitch == nil || *p.KillSwitch {
			p.OutagePolicy = "kill_switch"
			p.KillSwitch = BoolPtr(true)
		} else {
			p.OutagePolicy = "keep_retrying"
			p.KillSwitch = BoolPtr(false)
		}
	}
	if p.CustomRulesEnabled == nil {
		p.CustomRulesEnabled = BoolPtr(true)
	}
	switch strings.ToLower(strings.TrimSpace(p.WebRTCMode)) {
	case "block", "proxy", "direct":
		p.WebRTCMode = strings.ToLower(strings.TrimSpace(p.WebRTCMode))
	default:
		p.WebRTCMode = "block"
	}
	for i := range p.CustomRules {
		if len(p.CustomRules[i].Network) > 0 {
			nets := make([]string, 0, len(p.CustomRules[i].Network))
			for _, net := range p.CustomRules[i].Network {
				n := strings.ToLower(strings.TrimSpace(net))
				if n == "tcp" || n == "udp" {
					nets = append(nets, n)
				}
			}
			p.CustomRules[i].Network = nets
		}
		if len(p.CustomRules[i].PortRange) > 0 {
			ranges := make([]string, 0, len(p.CustomRules[i].PortRange))
			for _, pr := range p.CustomRules[i].PortRange {
				clean := strings.ReplaceAll(strings.TrimSpace(pr), "-", ":")
				if clean != "" {
					ranges = append(ranges, clean)
				}
			}
			p.CustomRules[i].PortRange = ranges
		}
	}
	v4 := strings.TrimSpace(p.FakeIPv4Range)
	if pfx, err := netip.ParsePrefix(v4); err != nil || !pfx.Addr().Is4() || overlapsUnsafeFakeIPv4(pfx.Masked()) {
		p.FakeIPv4Range = defaultFakeIPv4Range
	} else {
		p.FakeIPv4Range = pfx.Masked().String()
	}
	v6 := strings.TrimSpace(p.FakeIPv6Range)
	if pfx, err := netip.ParsePrefix(v6); err != nil || !pfx.Addr().Is6() {
		p.FakeIPv6Range = defaultFakeIPv6Range
	} else {
		p.FakeIPv6Range = pfx.Masked().String()
	}
	if len(p.FakeIPFilter) > 0 {
		seen := make(map[string]bool, len(p.FakeIPFilter))
		cleaned := make([]string, 0, len(p.FakeIPFilter))
		for _, entry := range p.FakeIPFilter {
			val := strings.ToLower(strings.TrimSpace(entry))
			if val == "" || seen[val] {
				continue
			}
			seen[val] = true
			cleaned = append(cleaned, val)
		}
		p.FakeIPFilter = cleaned
	} else {
		p.FakeIPFilter = []string{}
	}
	switch p.LogLevel {
	case "trace", "debug", "info", "warn", "error":
	default:
		p.LogLevel = "info"
	}
	switch p.PerAppMode {
	case "all", "whitelist", "blacklist":
	default:
		p.PerAppMode = "all"
	}
	// FakeIP requires DNS interception to be active.
	if !p.HijackDNSEnabled() {
		p.FakeIP = false
	}
	// LAN broadcast / multicast bypass requires BypassLAN to be enabled.
	if !p.BypassLAN {
		p.AllowLANBroadcast = false
	}
}

const (
	legacyBrokenGeoSiteGFWURL = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-gfw.srs"
	canonicalGeoSiteGFWURL    = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/gfw.srs"
)

// MigrateBuiltinRuleSetURL upgrades known dead upstream built-in .srs URLs (such as the
// 404 SagerNet/sing-geosite/rule-set/geosite-gfw.srs path) to their verified canonical mirror.
func MigrateBuiltinRuleSetURL(id, rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if id == "builtin-geosite-gfw" && strings.EqualFold(trimmed, legacyBrokenGeoSiteGFWURL) {
		return canonicalGeoSiteGFWURL
	}
	return trimmed
}

// BuiltinRuleSets returns the canonical 2026 sing-box .srs rule sets.
func BuiltinRuleSets(dir string) []RuleSetSpec {
	specs := []RuleSetSpec{
		{
			ID:             "builtin-geosite-cn",
			Tag:            TagGeoSiteCN,
			Format:         "binary",
			SourceType:     "remote",
			URL:            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
			UpdateInterval: "24h",
			Enabled:        true,
		},
		{
			ID:             "builtin-geoip-cn",
			Tag:            TagGeoIPCN,
			Format:         "binary",
			SourceType:     "remote",
			URL:            "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
			UpdateInterval: "24h",
			Enabled:        true,
		},
		{
			ID:             "builtin-geosite-not-cn",
			Tag:            TagGeoSiteNotCN,
			Format:         "binary",
			SourceType:     "remote",
			URL:            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs",
			UpdateInterval: "24h",
			Enabled:        true,
		},
		{
			ID:             "builtin-geosite-gfw",
			Tag:            TagGeoSiteGFW,
			Format:         "binary",
			SourceType:     "remote",
			URL:            canonicalGeoSiteGFWURL,
			UpdateInterval: "24h",
			Enabled:        true,
		},
		{
			ID:             "builtin-geosite-ads",
			Tag:            TagGeoSiteAds,
			Format:         "binary",
			SourceType:     "remote",
			URL:            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
			UpdateInterval: "24h",
			Enabled:        true,
		},
	}
	for i := range specs {
		if dir != "" {
			specs[i].LocalPath = filepath.Join(dir, specs[i].Tag+".srs")
			if st, err := os.Stat(specs[i].LocalPath); err == nil && st.Size() > 0 {
				specs[i].Synced = true
				specs[i].SizeBytes = st.Size()
				specs[i].LastSyncedAt = st.ModTime().UTC().Format(time.RFC3339)
			}
		}
	}
	return specs
}

// MirrorURLs returns fallback CDN mirror URLs for known upstream GitHub raw rule-set endpoints.
func MirrorURLs(rawURL string) []string {
	trimmed := strings.TrimSpace(rawURL)
	const ghPrefix = "https://raw.githubusercontent.com/"
	if !strings.HasPrefix(trimmed, ghPrefix) {
		return nil
	}
	rest := strings.TrimPrefix(trimmed, ghPrefix)
	parts := strings.SplitN(rest, "/", 4)
	if len(parts) != 4 || parts[0] == "" || parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return nil
	}
	owner, repo, branch, filePath := parts[0], parts[1], parts[2], parts[3]
	return []string{
		fmt.Sprintf("https://cdn.jsdelivr.net/gh/%s/%s@%s/%s", owner, repo, branch, filePath),
	}
}

// SyncRuleSet downloads one .srs binary rule set to disk safely.
func SyncRuleSet(ctx context.Context, client *http.Client, spec RuleSetSpec) (RuleSetSpec, error) {
	if strings.TrimSpace(spec.URL) == "" || strings.TrimSpace(spec.LocalPath) == "" {
		return spec, fmt.Errorf("rule set URL and local path are required")
	}
	parsedURL, err := url.ParseRequestURI(strings.TrimSpace(spec.URL))
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || strings.TrimSpace(parsedURL.Host) == "" {
		return spec, fmt.Errorf("rule set URL must be http or https")
	}
	for _, seg := range strings.FieldsFunc(spec.LocalPath, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return spec, fmt.Errorf("rule set local path cannot contain '..'")
		}
	}
	if client == nil {
		client = &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return fmt.Errorf("too many redirects")
				}
				if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
					return fmt.Errorf("unsupported redirect scheme %q", req.URL.Scheme)
				}
				return nil
			},
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		return spec, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return spec, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return spec, fmt.Errorf("rule set download HTTP %d", resp.StatusCode)
	}
	const maxRuleSetBytes = 32 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRuleSetBytes+1))
	if err != nil {
		return spec, err
	}
	if len(body) == 0 || len(body) > maxRuleSetBytes {
		return spec, fmt.Errorf("invalid rule set size %d", len(body))
	}
	if err := os.MkdirAll(filepath.Dir(spec.LocalPath), 0700); err != nil {
		return spec, err
	}
	if err := fileutil.WritePrivate(spec.LocalPath, body); err != nil {
		return spec, err
	}
	spec.Synced = true
	spec.SizeBytes = int64(len(body))
	spec.LastSyncedAt = time.Now().UTC().Format(time.RFC3339)
	return spec, nil
}

// SimulationInput describes a connection tuple tested against a RoutingProfile.
type SimulationInput struct {
	Domain      string `json:"domain,omitempty"`
	IP          string `json:"ip,omitempty"`
	SourceIP    string `json:"source_ip,omitempty"`
	Network     string `json:"network,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
	ProcessPath string `json:"process_path,omitempty"`
	PackageName string `json:"package_name,omitempty"`
	Port        int    `json:"port,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	Inbound     string `json:"inbound,omitempty"`
}

// SimulationResult reports which rule matched and which outbound handles the traffic.
type SimulationResult struct {
	Outbound    string `json:"outbound"`
	MatchedRule string `json:"matched_rule"`
	Action      string `json:"action"` // route | reject
}

func isFakeIPAddr(profile RoutingProfile, ip netip.Addr) bool {
	if !profile.FakeIP {
		return false
	}
	for _, raw := range []string{profile.FakeIPv4Range, profile.FakeIPv6Range} {
		if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && p.Contains(ip) {
			return true
		}
	}
	return false
}

// ProxyNodeBypassTarget represents a saved proxy server endpoint (literal IP or domain + port / port ranges)
// matched by BypassProxyNodes to prevent nested double-proxying between a router and LAN clients.
type ProxyNodeBypassTarget struct {
	Domain     string
	IPs        []string
	Port       int
	PortRanges []string
}

func portMatchesTarget(port int, target ProxyNodeBypassTarget) bool {
	if port <= 0 {
		return false
	}
	if target.Port > 0 && port == target.Port {
		return true
	}
	for _, raw := range target.PortRanges {
		clean := strings.ReplaceAll(strings.TrimSpace(raw), "-", ":")
		loStr, hiStr, ok := strings.Cut(clean, ":")
		if ok {
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 == nil && err2 == nil && port >= lo && port <= hi {
				return true
			}
		} else if p, err := strconv.Atoi(clean); err == nil && p > 0 && port == p {
			return true
		}
	}
	return false
}

func matchesProxyNodeBypass(domain string, ip netip.Addr, hasIP bool, port int, targets []ProxyNodeBypassTarget) bool {
	if port <= 0 || len(targets) == 0 {
		return false
	}
	for _, t := range targets {
		if !portMatchesTarget(port, t) {
			continue
		}
		if domain != "" && t.Domain != "" && strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(t.Domain), "."), domain) {
			return true
		}
		if hasIP {
			for _, rawIP := range t.IPs {
				if tip, err := netip.ParseAddr(strings.TrimSpace(rawIP)); err == nil && tip.Unmap() == ip.Unmap() {
					return true
				}
			}
		}
	}
	return false
}

func isSTUNPort(port int, exemptP2P bool) bool {
	switch port {
	case 3478, 5349:
		return !exemptP2P
	case 19302, 19305, 19306, 19307:
		return true
	default:
		return false
	}
}

func isWebRTCTraffic(domain string, in SimulationInput, exemptP2P bool) bool {
	if strings.EqualFold(strings.TrimSpace(in.Protocol), "stun") {
		if exemptP2P && strings.EqualFold(strings.TrimSpace(in.Network), "udp") && (in.Port == 3478 || in.Port == 5349) {
			return false
		}
		return true
	}
	if strings.Contains(domain, "stun.") || strings.HasPrefix(domain, "turn.") || strings.Contains(domain, ".turn.") {
		return true
	}
	netLower := strings.TrimSpace(in.Network)
	if strings.EqualFold(netLower, "udp") && isSTUNPort(in.Port, exemptP2P) {
		return true
	}
	return strings.EqualFold(netLower, "tcp") && (in.Port == 3478 || in.Port == 5349)
}

func isKnownBlacklistDomain(domain string) bool {
	if domain == "" {
		return false
	}
	if IsGooglePlayAllowlistDomain(domain) {
		return true
	}
	for _, suffix := range []string{
		"google.com", "youtube.com", "googlevideo.com", "gstatic.com", "googleapis.com",
		"github.com", "githubusercontent.com", "openai.com", "chatgpt.com", "anthropic.com",
		"claude.ai", "x.com", "twitter.com", "t.me", "telegram.org", "facebook.com",
		"instagram.com", "wikipedia.org", "reddit.com", "discord.com", "netflix.com",
	} {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return true
		}
	}
	return false
}

// Simulate evaluates a sample connection against the profile in compilation order.
func Simulate(profile RoutingProfile, in SimulationInput) SimulationResult {
	return SimulateWithBypassTargets(profile, in, nil)
}

// SimulateWithBypassTargets evaluates a sample connection including optional proxy-node bypass targets.
func SimulateWithBypassTargets(profile RoutingProfile, in SimulationInput, bypassTargets []ProxyNodeBypassTarget) SimulationResult {
	profile.Normalize()
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Domain), "."))
	ipStr := strings.TrimSpace(in.IP)
	var parsedIP netip.Addr
	var hasIP bool
	if ipStr != "" {
		if addr, err := netip.ParseAddr(ipStr); err == nil {
			parsedIP = addr
			hasIP = true
		}
	}
	var sourceIP netip.Addr
	var hasSourceIP bool
	if srcStr := strings.TrimSpace(in.SourceIP); srcStr != "" {
		if addr, err := netip.ParseAddr(srcStr); err == nil {
			sourceIP = addr
			hasSourceIP = true
		}
	}

	if profile.BypassSystemTailscaleEnabled() {
		tsCGNAT := netip.MustParsePrefix("100.64.0.0/10")
		tsULA := netip.MustParsePrefix("fd7a:115c:a1e0::/48")
		if hasIP && (tsCGNAT.Contains(parsedIP) || tsULA.Contains(parsedIP)) {
			return SimulationResult{Outbound: "direct", MatchedRule: "builtin:system_tailscale", Action: "route"}
		}
		if domain == "ts.net" || strings.HasSuffix(domain, ".ts.net") {
			return SimulationResult{Outbound: "direct", MatchedRule: "builtin:system_tailscale", Action: "route"}
		}
	}

	if profile.Mode != "direct" && hasIP && (parsedIP == netip.MustParseAddr("169.254.169.254") || parsedIP == netip.MustParseAddr("100.100.100.200") || parsedIP == netip.MustParseAddr("fd00:ec2::254")) {
		return SimulationResult{Outbound: "block", MatchedRule: "builtin:cloud_metadata", Action: "reject"}
	}

	if profile.BypassProxyNodes && profile.Mode != "direct" && matchesProxyNodeBypass(domain, parsedIP, hasIP, in.Port, bypassTargets) {
		return SimulationResult{Outbound: "direct", MatchedRule: "builtin:bypass_proxy_nodes", Action: "route"}
	}

	if hasIP && profile.BypassLAN && !isFakeIPAddr(profile, parsedIP) && (parsedIP.IsPrivate() || parsedIP.IsLoopback() || parsedIP.IsLinkLocalUnicast()) {
		return SimulationResult{Outbound: "direct", MatchedRule: "builtin:ip_is_private", Action: "route"}
	}

	if !profile.IPv6Enabled() && profile.Mode != "direct" && hasIP && parsedIP.Is6() && netip.MustParsePrefix("2000::/3").Contains(parsedIP) {
		return SimulationResult{Outbound: "block", MatchedRule: "builtin:disable_ipv6", Action: "reject"}
	}

	exemptP2P := profile.WebRTCMode == "block" && profile.WebRTCExemptP2P
	if profile.Mode != "direct" && isWebRTCTraffic(domain, in, exemptP2P) {
		switch profile.WebRTCMode {
		case "block":
			return SimulationResult{Outbound: "block", MatchedRule: "webrtc:block", Action: "reject"}
		case "proxy":
			return SimulationResult{Outbound: "proxy", MatchedRule: "webrtc:proxy", Action: "route"}
		}
	}

	switch profile.Mode {
	case "direct":
		return SimulationResult{Outbound: "direct", MatchedRule: "mode:direct", Action: "route"}
	case "global":
		return SimulationResult{Outbound: "proxy", MatchedRule: "mode:global", Action: "route"}
	}

	if profile.BlockAds && isKnownAdDomain(domain) && !IsGooglePlayAllowlistDomain(domain) {
		return SimulationResult{Outbound: "block", MatchedRule: "builtin:geosite-category-ads-all", Action: "reject"}
	}

	if profile.CustomRulesEnabledOrDefault() {
		for i, rule := range profile.CustomRules {
			if !rule.Enabled {
				continue
			}
			if matchesRule(rule, domain, parsedIP, hasIP, sourceIP, hasSourceIP, in) {
				name := rule.Name
				if name == "" {
					name = fmt.Sprintf("custom_rule_%d", i+1)
				}
				action := "route"
				out := rule.Outbound
				if out == "" {
					out = "proxy"
				}
				if out == "block" || out == "reject" {
					out = "block"
					action = "reject"
				}
				return SimulationResult{Outbound: out, MatchedRule: name, Action: action}
			}
		}
	}

	switch profile.EffectiveRuleStrategy() {
	case "whitelist":
		if domain != "" && !IsGooglePlayAllowlistDomain(domain) && (strings.HasSuffix(domain, ".cn") || domain == "baidu.com" || strings.HasSuffix(domain, ".baidu.com") || strings.HasSuffix(domain, ".qq.com") || strings.HasSuffix(domain, ".taobao.com") || strings.HasSuffix(domain, ".jd.com") || strings.HasSuffix(domain, ".bilibili.com")) {
			return SimulationResult{Outbound: "direct", MatchedRule: "builtin:geosite-cn", Action: "route"}
		}
		if hasIP && isCNProbeHintIP(parsedIP) {
			return SimulationResult{Outbound: "direct", MatchedRule: "builtin:geoip-cn", Action: "route"}
		}
		return SimulationResult{Outbound: "proxy", MatchedRule: "route.final", Action: "route"}
	case "blacklist":
		tag := profile.EffectiveBlacklistRuleSetTag()
		if isKnownBlacklistDomain(domain) {
			return SimulationResult{Outbound: "proxy", MatchedRule: "builtin:" + tag, Action: "route"}
		}
		return SimulationResult{Outbound: "direct", MatchedRule: "route.final", Action: "route"}
	default:
		return SimulationResult{Outbound: profile.EffectiveCustomFinalOutbound(), MatchedRule: "route.final", Action: "route"}
	}
}

func matchesRule(rule RoutingRule, domain string, ip netip.Addr, hasIP bool, sourceIP netip.Addr, hasSourceIP bool, in SimulationInput) bool {
	matched, hasCondition := evalRuleConditions(rule, domain, ip, hasIP, sourceIP, hasSourceIP, in)
	if !hasCondition {
		return false
	}
	if rule.Invert {
		return !matched
	}
	return matched
}

func evalRuleConditions(rule RoutingRule, domain string, ip netip.Addr, hasIP bool, sourceIP netip.Addr, hasSourceIP bool, in SimulationInput) (bool, bool) {
	hasCondition := false
	if len(rule.Domains) > 0 {
		hasCondition = true
		matched := false
		for _, d := range rule.Domains {
			if strings.EqualFold(strings.TrimSpace(d), domain) && domain != "" {
				matched = true
				break
			}
		}
		if !matched {
			return false, hasCondition
		}
	}
	if len(rule.DomainSuffix) > 0 {
		hasCondition = true
		matched := false
		for _, s := range rule.DomainSuffix {
			s = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "."))
			if domain != "" && (domain == s || strings.HasSuffix(domain, "."+s)) {
				matched = true
				break
			}
		}
		if !matched {
			return false, hasCondition
		}
	}
	if len(rule.DomainKeyword) > 0 {
		hasCondition = true
		matched := false
		for _, kw := range rule.DomainKeyword {
			if domain != "" && strings.Contains(domain, strings.ToLower(strings.TrimSpace(kw))) {
				matched = true
				break
			}
		}
		if !matched {
			return false, hasCondition
		}
	}
	if len(rule.DomainRegex) > 0 {
		hasCondition = true
		matched := false
		for _, pat := range rule.DomainRegex {
			if re, err := regexp.Compile(strings.TrimSpace(pat)); err == nil && domain != "" && re.MatchString(domain) {
				matched = true
				break
			}
		}
		if !matched {
			return false, hasCondition
		}
	}
	if len(rule.IPCIDR) > 0 {
		hasCondition = true
		matched := false
		if hasIP {
			for _, raw := range rule.IPCIDR {
				if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && p.Contains(ip) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false, hasCondition
		}
	}
	if len(rule.SourceIPCIDR) > 0 {
		hasCondition = true
		matched := false
		if hasSourceIP {
			for _, raw := range rule.SourceIPCIDR {
				if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && p.Contains(sourceIP) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false, hasCondition
		}
	}
	if rule.IPIsPrivate {
		hasCondition = true
		if !hasIP || !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			return false, hasCondition
		}
	}
	if len(rule.Network) > 0 {
		hasCondition = true
		matched := false
		for _, netName := range rule.Network {
			if in.Network != "" && strings.EqualFold(strings.TrimSpace(netName), strings.TrimSpace(in.Network)) {
				matched = true
				break
			}
		}
		if !matched {
			return false, hasCondition
		}
	}
	if len(rule.ProcessName) > 0 {
		hasCondition = true
		matched := false
		for _, p := range rule.ProcessName {
			if in.ProcessName != "" && strings.EqualFold(strings.TrimSpace(p), strings.TrimSpace(in.ProcessName)) {
				matched = true
				break
			}
		}
		if !matched {
			return false, hasCondition
		}
	}
	if len(rule.ProcessPath) > 0 {
		hasCondition = true
		matched := false
		for _, p := range rule.ProcessPath {
			if in.ProcessPath != "" && strings.EqualFold(strings.TrimSpace(p), strings.TrimSpace(in.ProcessPath)) {
				matched = true
				break
			}
		}
		if !matched {
			return false, hasCondition
		}
	}
	if len(rule.PackageName) > 0 {
		hasCondition = true
		matched := false
		for _, p := range rule.PackageName {
			if in.PackageName != "" && strings.EqualFold(strings.TrimSpace(p), strings.TrimSpace(in.PackageName)) {
				matched = true
				break
			}
		}
		if !matched {
			return false, hasCondition
		}
	}
	if len(rule.Port) > 0 {
		hasCondition = true
		matched := false
		for _, port := range rule.Port {
			if in.Port != 0 && port == in.Port {
				matched = true
				break
			}
		}
		if !matched {
			return false, hasCondition
		}
	}
	if len(rule.PortRange) > 0 {
		hasCondition = true
		matched := false
		if in.Port > 0 {
			for _, pr := range rule.PortRange {
				loStr, hiStr, ok := strings.Cut(strings.ReplaceAll(strings.TrimSpace(pr), "-", ":"), ":")
				if !ok {
					continue
				}
				lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
				hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
				if err1 == nil && err2 == nil && in.Port >= lo && in.Port <= hi {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false, hasCondition
		}
	}
	if len(rule.Protocol) > 0 {
		hasCondition = true
		matched := false
		for _, proto := range rule.Protocol {
			if in.Protocol != "" && strings.EqualFold(strings.TrimSpace(proto), strings.TrimSpace(in.Protocol)) {
				matched = true
				break
			}
		}
		if !matched {
			return false, hasCondition
		}
	}
	if len(rule.Inbound) > 0 {
		hasCondition = true
		matched := false
		for _, ib := range rule.Inbound {
			if in.Inbound != "" && strings.EqualFold(strings.TrimSpace(ib), strings.TrimSpace(in.Inbound)) {
				matched = true
				break
			}
		}
		if !matched {
			return false, hasCondition
		}
	}
	return hasCondition, hasCondition
}

func isKnownAdDomain(domain string) bool {
	if domain == "" {
		return false
	}
	for _, suffix := range []string{"doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com", "pangolin-sdk-toutiao.com", "ads.youtube.com"} {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return true
		}
	}
	return false
}

func isCNProbeHintIP(ip netip.Addr) bool {
	for _, cidr := range []string{"223.5.5.0/24", "114.114.114.0/24", "119.29.29.0/24"} {
		if p, err := netip.ParsePrefix(cidr); err == nil && p.Contains(ip) {
			return true
		}
	}
	return false
}
