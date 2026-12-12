// SPDX-License-Identifier: MPL-2.0

package config

import (
	"fmt"
	"strings"

	"github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/ruleset"
)

// ProtocolEnum represents supported proxy protocols in v1.0.0.
type ProtocolEnum string

const (
	ProtocolVMess       ProtocolEnum = "vmess"
	ProtocolVLESS       ProtocolEnum = "vless"
	ProtocolTrojan      ProtocolEnum = "trojan"
	ProtocolShadowsocks ProtocolEnum = "shadowsocks"
	ProtocolHysteria2   ProtocolEnum = "hysteria2"
	ProtocolTUIC        ProtocolEnum = "tuic"
	ProtocolAnyTLS      ProtocolEnum = "anytls"
	ProtocolWireGuard   ProtocolEnum = "wireguard"
	ProtocolNaive       ProtocolEnum = "naive"
	ProtocolSocks       ProtocolEnum = "socks"
	ProtocolHTTP        ProtocolEnum = "http"
)

// Node represents a unified proxy server configuration across all 11 protocols.
type Node struct {
	ID              string       `json:"id"`
	SubID           string       `json:"sub_id,omitempty"`
	Group           string       `json:"group,omitempty"`
	Name            string       `json:"name"`
	UserAlias       string       `json:"user_alias,omitempty"`
	Favorite        bool         `json:"favorite,omitempty"`
	EnginePref      string       `json:"engine_pref,omitempty"` // auto | sing-box | xray
	Protocol        ProtocolEnum `json:"protocol"`
	Address         string       `json:"address"`
	Port            int          `json:"port"`
	UUID            string       `json:"uuid,omitempty"`     // VLESS / VMess / TUIC
	Password        string       `json:"password,omitempty"` // SS / Trojan / Hy2 / TUIC / AnyTLS / Naive / SOCKS / HTTP
	Username        string       `json:"username,omitempty"` // Naive / SOCKS / HTTP
	Method          string       `json:"method,omitempty"`   // Shadowsocks cipher (incl. 2022-blake3-*)
	Cipher          string       `json:"cipher,omitempty"`   // VMess encryption cipher
	AlterID         int          `json:"alter_id,omitempty"`
	Flow            string       `json:"flow,omitempty"` // xtls-rprx-vision
	UoT             bool         `json:"uot,omitempty"`  // Shadowsocks UDP-over-TCP
	Security        string       `json:"security"`       // none | tls | reality
	AllowInsecure   bool         `json:"allow_insecure,omitempty"`
	Sni             string       `json:"sni,omitempty"`
	Fingerprint     string       `json:"fingerprint,omitempty"`
	ALPN            []string     `json:"alpn,omitempty"`
	PublicKey       string       `json:"public_key,omitempty"` // REALITY public key (also fallback peer pk)
	ShortID         string       `json:"short_id,omitempty"`   // REALITY short ID
	SpiderX         string       `json:"spider_x,omitempty"`
	MLDSA65Verify   string       `json:"mldsa65_verify,omitempty"`   // Xray v26 REALITY post-quantum verifier
	VLESSEncryption string       `json:"vless_encryption,omitempty"` // Xray v26 vlessenc / mlkem768

	// Stream / Transport settings
	Network         string            `json:"network,omitempty"` // tcp | ws | grpc | xhttp | httpupgrade | h2 | quic
	Path            string            `json:"path,omitempty"`
	Host            string            `json:"host,omitempty"`
	ServiceName     string            `json:"service_name,omitempty"`
	WSHeaders       map[string]string `json:"ws_headers,omitempty"`
	EarlyData       int               `json:"early_data,omitempty"`
	EarlyDataHeader string            `json:"early_data_header,omitempty"`
	XHTTPMode       string            `json:"xhttp_mode,omitempty"`
	XHTTPExtra      map[string]any    `json:"xhttp_extra,omitempty"`
	MuxEnabled      bool              `json:"mux_enabled,omitempty"`

	// Hysteria2 settings
	UpMbps       int    `json:"up_mbps,omitempty"`
	DownMbps     int    `json:"down_mbps,omitempty"`
	ObfsType     string `json:"obfs_type,omitempty"`
	ObfsPassword string `json:"obfs_password,omitempty"`
	HopPorts     string `json:"hop_ports,omitempty"`
	HopInterval  string `json:"hop_interval,omitempty"`

	// TUIC v5 settings
	CongestionControl string `json:"congestion_control,omitempty"` // cubic | new_reno | bbr
	UDPRelayMode      string `json:"udp_relay_mode,omitempty"`     // native | quic
	ZeroRTTHandshake  bool   `json:"zero_rtt_handshake,omitempty"`
	Heartbeat         string `json:"heartbeat,omitempty"`

	// AnyTLS settings
	IdleSessionCheckInterval string `json:"idle_session_check_interval,omitempty"`
	IdleSessionTimeout       string `json:"idle_session_timeout,omitempty"`
	MinIdleSession           int    `json:"min_idle_session,omitempty"`

	// WireGuard endpoint settings
	PrivateKey     string   `json:"private_key,omitempty"`
	PeerPublicKey  string   `json:"peer_public_key,omitempty"`
	PreSharedKey   string   `json:"pre_shared_key,omitempty"`
	LocalAddresses []string `json:"local_addresses,omitempty"`
	Reserved       []uint8  `json:"reserved,omitempty"`
	MTU            int      `json:"mtu,omitempty"`
	Workers        int      `json:"workers,omitempty"`

	// NaiveProxy settings
	NaiveQuic    bool              `json:"naive_quic,omitempty"`
	ExtraHeaders map[string]string `json:"extra_headers,omitempty"`

	// Classification, Chained Relay & Probe Telemetry
	DetourID string   `json:"detour_id,omitempty"` // Optional relay node ID or policy group ID for chained proxy
	Tags     []string `json:"tags,omitempty"`
	// Latency from last real-connection probe (ms, 0 = untested, -1 = timeout/unreachable)
	Latency       int     `json:"latency,omitempty"`
	PingMS        int     `json:"ping_ms,omitempty"`
	DownSpeedMbps float64 `json:"down_speed_mbps,omitempty"`
	UpSpeedMbps   float64 `json:"up_speed_mbps,omitempty"`
}

// ListenerRoutingPolicy configures an independent per-inbound routing policy for a ListenConfig.
// When nil or Mode == "", the listener preserves legacy behavior (direct to bound exit, or fallthrough to global rules).
type ListenerRoutingPolicy struct {
	Mode                string                `json:"mode,omitempty"`                  // "" | "inherit" | "rule" | "global" | "direct"
	RuleStrategy        string                `json:"rule_strategy,omitempty"`         // "whitelist" | "blacklist" | "custom"
	BlacklistRuleSet    string                `json:"blacklist_rule_set,omitempty"`    // "not_cn" | "gfw"
	CustomFinalOutbound string                `json:"custom_final_outbound,omitempty"` // "direct" | "proxy"
	BypassLAN           *bool                 `json:"bypass_lan,omitempty"`            // default true
	BlockAds            bool                  `json:"block_ads,omitempty"`
	CustomRulesMode     string                `json:"custom_rules_mode,omitempty"` // "inherit" | "append" | "override" | "off"
	CustomRules         []ruleset.RoutingRule `json:"custom_rules,omitempty"`
}

// IsActive reports whether this listener declares an explicit routing policy overriding default pass-through.
func (p *ListenerRoutingPolicy) IsActive() bool {
	if p == nil {
		return false
	}
	return strings.TrimSpace(p.Mode) != ""
}

// BypassLANEnabled returns whether LAN / private IPs bypass proxy for this listener (default true).
func (p *ListenerRoutingPolicy) BypassLANEnabled() bool {
	if p == nil || p.BypassLAN == nil {
		return true
	}
	return *p.BypassLAN
}

// EffectiveRuleStrategy returns the canonical rule strategy ("whitelist" | "blacklist" | "custom").
func (p *ListenerRoutingPolicy) EffectiveRuleStrategy() string {
	if p == nil {
		return "whitelist"
	}
	switch strings.ToLower(strings.TrimSpace(p.RuleStrategy)) {
	case "blacklist":
		return "blacklist"
	case "custom":
		return "custom"
	default:
		return "whitelist"
	}
}

// EffectiveBlacklistRuleSetTag returns the canonical sing-box rule_set tag for blacklist mode.
func (p *ListenerRoutingPolicy) EffectiveBlacklistRuleSetTag() string {
	if p != nil && strings.EqualFold(strings.TrimSpace(p.BlacklistRuleSet), "gfw") {
		return ruleset.TagGeoSiteGFW
	}
	return ruleset.TagGeoSiteNotCN
}

// EffectiveCustomFinalOutbound returns the fallback outbound when RuleStrategy is "custom".
func (p *ListenerRoutingPolicy) EffectiveCustomFinalOutbound() string {
	if p != nil && strings.EqualFold(strings.TrimSpace(p.CustomFinalOutbound), "proxy") {
		return "proxy"
	}
	return "direct"
}

// EffectiveCustomRulesMode returns how custom rules are evaluated ("inherit" | "append" | "override" | "off").
func (p *ListenerRoutingPolicy) EffectiveCustomRulesMode() string {
	if p == nil {
		return "inherit"
	}
	switch strings.ToLower(strings.TrimSpace(p.CustomRulesMode)) {
	case "append", "override", "off":
		return strings.ToLower(strings.TrimSpace(p.CustomRulesMode))
	default:
		return "inherit"
	}
}

// NormalizeAndValidate sanitizes and validates a per-listener routing policy.
func (p *ListenerRoutingPolicy) NormalizeAndValidate() error {
	if p == nil {
		return nil
	}
	p.Mode = strings.ToLower(strings.TrimSpace(p.Mode))
	switch p.Mode {
	case "", "inherit", "rule", "global", "direct":
	default:
		return fmt.Errorf("监听路由模式无效：%q（仅支持空、inherit、rule、global 或 direct）", p.Mode)
	}
	p.RuleStrategy = strings.ToLower(strings.TrimSpace(p.RuleStrategy))
	switch p.RuleStrategy {
	case "", "whitelist", "blacklist", "custom":
	default:
		return fmt.Errorf("监听分流策略无效：%q（仅支持 whitelist、blacklist 或 custom）", p.RuleStrategy)
	}
	p.BlacklistRuleSet = strings.ToLower(strings.TrimSpace(p.BlacklistRuleSet))
	switch p.BlacklistRuleSet {
	case "", "not_cn", "gfw":
	default:
		return fmt.Errorf("监听黑名单规则集无效：%q（仅支持 not_cn 或 gfw）", p.BlacklistRuleSet)
	}
	p.CustomFinalOutbound = strings.ToLower(strings.TrimSpace(p.CustomFinalOutbound))
	switch p.CustomFinalOutbound {
	case "", "direct", "proxy":
	default:
		return fmt.Errorf("监听自定义模式默认兜底无效：%q（仅支持 direct 或 proxy）", p.CustomFinalOutbound)
	}
	p.CustomRulesMode = strings.ToLower(strings.TrimSpace(p.CustomRulesMode))
	switch p.CustomRulesMode {
	case "", "inherit", "append", "override", "off":
	default:
		return fmt.Errorf("监听自定义规则模式无效：%q（仅支持 inherit、append、override 或 off）", p.CustomRulesMode)
	}
	if len(p.CustomRules) > 256 {
		return fmt.Errorf("单条监听最多支持 256 条独立自定义规则")
	}
	for i := range p.CustomRules {
		if len(p.CustomRules[i].Network) > 0 {
			nets := make([]string, 0, len(p.CustomRules[i].Network))
			for _, netName := range p.CustomRules[i].Network {
				n := strings.ToLower(strings.TrimSpace(netName))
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
	return nil
}

// ListenConfig defines a local inbound listener (mixed/socks/http) mapped to targets.
type ListenConfig struct {
	ID             string                 `json:"id"`
	Name           string                 `json:"name"`
	Protocol       string                 `json:"protocol"` // "mixed" | "socks" | "http"
	Address        string                 `json:"address"`
	Port           int                    `json:"port"`
	AllowLAN       bool                   `json:"allow_lan,omitempty"`
	Username       string                 `json:"username,omitempty"`
	Password       string                 `json:"password,omitempty"`
	TargetOutbound string                 `json:"target_outbound,omitempty"` // "" | "proxy" | "direct"
	TargetGroupID  string                 `json:"target_group_id,omitempty"`
	NodeIDs        []string               `json:"node_ids"`
	RoutingPolicy  *ListenerRoutingPolicy `json:"routing_policy,omitempty"`
	Enabled        bool                   `json:"enabled"`
}

// DisplayName returns the user's custom alias if present, otherwise the node name.
func (n *Node) DisplayName() string {
	if strings.TrimSpace(n.UserAlias) != "" {
		return strings.TrimSpace(n.UserAlias)
	}
	if strings.TrimSpace(n.Name) != "" {
		return n.Name
	}
	return fmt.Sprintf("%s-%s", n.Protocol, n.Address)
}

// SupportsXray reports whether Xray v26 can natively execute this node's protocol.
func (n *Node) SupportsXray() bool {
	switch n.Protocol {
	case ProtocolVMess, ProtocolVLESS, ProtocolTrojan, ProtocolShadowsocks, ProtocolSocks, ProtocolHTTP:
		return true
	default:
		return false
	}
}

// RequiresXray reports whether executing this node requires the Xray v26 coprocessor.
func (n *Node) RequiresXray() bool {
	if !n.SupportsXray() {
		return false
	}
	if n.EnginePref == "xray" {
		return true
	}
	if n.EnginePref == "sing-box" {
		return false
	}
	net := strings.ToLower(strings.TrimSpace(n.Network))
	if net == "xhttp" || net == "splithttp" || net == "httpupgrade" {
		return true
	}
	enc := strings.TrimSpace(n.VLESSEncryption)
	if enc != "" && enc != "none" {
		return true
	}
	return strings.TrimSpace(n.MLDSA65Verify) != ""
}

// Validate checks fields required before persisting or launching a node.
func (n *Node) Validate() error {
	if n == nil || strings.TrimSpace(n.Address) == "" || n.Port < 1 || n.Port > 65535 {
		return fmt.Errorf("address and port (1-65535) are required")
	}
	if n.EnginePref != "" && n.EnginePref != "auto" && n.EnginePref != "sing-box" && n.EnginePref != "xray" {
		return fmt.Errorf("unsupported engine preference %q", n.EnginePref)
	}
	if n.EnginePref == "xray" && !n.SupportsXray() {
		return fmt.Errorf("protocol %s is not supported by xray engine", n.Protocol)
	}
	switch n.Protocol {
	case ProtocolVMess:
		if n.Security == "reality" {
			return fmt.Errorf("VMess Reality is not supported")
		}
		if n.UUID == "" || n.AlterID != 0 {
			return fmt.Errorf("VMess UUID required; only AEAD (alterId=0) is supported")
		}
		switch n.Cipher {
		case "", "auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero":
		default:
			return fmt.Errorf("unsupported VMess cipher")
		}
	case ProtocolVLESS:
		if n.UUID == "" {
			return fmt.Errorf("VLESS UUID is required")
		}
	case ProtocolTrojan:
		if n.Password == "" {
			return fmt.Errorf("Trojan password is required")
		}
	case ProtocolShadowsocks:
		if n.Password == "" || (n.Method == "" && n.Security == "") {
			return fmt.Errorf("Shadowsocks method and password are required")
		}
	case ProtocolHysteria2:
		if n.Password == "" {
			return fmt.Errorf("Hysteria2 password is required")
		}
	case ProtocolTUIC:
		if n.UUID == "" {
			return fmt.Errorf("TUIC UUID is required")
		}
	case ProtocolAnyTLS:
		if n.Password == "" {
			return fmt.Errorf("AnyTLS password is required")
		}
	case ProtocolWireGuard:
		if strings.TrimSpace(n.PrivateKey) == "" {
			return fmt.Errorf("WireGuard private key is required")
		}
		if strings.TrimSpace(n.PeerPublicKey) == "" && strings.TrimSpace(n.PublicKey) == "" {
			return fmt.Errorf("WireGuard peer public key is required")
		}
	case ProtocolNaive, ProtocolSocks, ProtocolHTTP:
		// Username/password are optional on HTTP/SOCKS; address/port verified above.
	default:
		return fmt.Errorf("unsupported protocol %q", n.Protocol)
	}
	return nil
}
