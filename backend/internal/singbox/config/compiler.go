// SPDX-License-Identifier: MPL-2.0

package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CRACKRAMMER/PrismRay/backend/internal/androiddns"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/ruleset"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/storage"
)

const (
	// LinuxAutoRedirectOutputMark matches tun.auto_redirect_output_mark used by sing-box on Linux.
	LinuxAutoRedirectOutputMark uint32 = 0x21782
	// BlockOutboundTag identifies the fail-closed block outbound used by Kill Switch.
	BlockOutboundTag = "block-out"
	// MaxLoadBalanceShards is the default concurrent exit shard count for domain-hash load-balance groups.
	MaxLoadBalanceShards = storage.DefaultLoadBalanceShards
	// MaxLoadBalanceShardsLimit is the hard upper bound matching the 36-char domain-hash alphabet [a-z0-9].
	MaxLoadBalanceShardsLimit = storage.MaxLoadBalanceShardsLimit
	// AndroidAppInboundTag identifies the authenticated loopback SOCKS5 inbound used for Android per-app rules.
	AndroidAppInboundTag = "android-app-in"
	// AndroidAppOtherUser is the fallback SOCKS5 username for Android apps not matching any watched package rule.
	AndroidAppOtherUser = "__other__"
)

// InterfaceDirectSubnet maps a non-primary local interface (e.g. secondary physical NIC or
// ZeroTier mesh adapter) to its directly connected IPv4/IPv6 CIDR subnets so that pinning
// route.default_interface never breaks local LAN/mesh reachability under TUN mode.
type InterfaceDirectSubnet struct {
	Interface string
	CIDRs     []string
}

// CompileInput holds the complete state required to compile a sing-box 1.14+ configuration.
type CompileInput struct {
	Nodes                 []*config.Node
	Groups                []storage.Group
	Listeners             []*config.ListenConfig
	Routing               ruleset.RoutingProfile
	RuleSets              []ruleset.RuleSetSpec
	ActiveNodeID          string
	ActiveGroupID         string
	MixedListen           string
	MixedPort             int
	DefaultInterface      string
	SecondaryNICSubnets   []InterfaceDirectSubnet
	TProxyListen          string
	TProxyPort            int
	RouterTUNStack        string // Router policy-routed TUN (auto_route: false): system | gvisor | mixed
	DNSListen             string
	DNSPort               int
	ClashAPIPort          int
	ClashAPISecret        string
	EnableTUN             bool
	TUNStack              string // mixed | system | gvisor
	MultiNIC              bool   // Multi-NIC desktop host (Linux/macOS): relax strict_route to avoid secondary NIC socket closure
	AndroidMode           bool
	ProtectPath           string
	AndroidAppSocksPort   int
	AndroidAppSocksSecret string
	AndroidAppPackages    []string
	DefaultMark           uint32
	XrayBridgePorts       map[string]int // node.ID -> loopback SOCKS5 port on 127.0.0.1
	IncludeNaive          bool
	ForceRemoteRules      bool
	CacheFilePath         string
	HighLatencyMS         int
	ProbeURL              string
	ConnectTimeoutSeconds int
	ResolvedNodeIPs       map[string][]string // node.ID -> resolved IPv4/IPv6 strings for BypassProxyNodes
	Tailscale             *ruleset.TailscaleConfig
	TailscaleStateDir     string
	SystemTailscale       *SystemTailscaleInfo
	SystemZeroTier        *SystemZeroTierInfo
	TUNExcludeInterfaces  []string
}

// CompileOutput holds the generated JSON bytes alongside structural diagnostics.
type CompileOutput struct {
	Raw            []byte
	ActiveTag      string
	IncludedTags   map[string]bool
	SkippedNaive   []string
	LBShardTargets map[string][]string
}

// CronetAvailable checks whether libcronet shared library exists alongside sing-box
// or in common system library locations so naive outbounds do not crash sing-box.
func CronetAvailable(singBoxBinary string) bool {
	if singBoxBinary != "" {
		dir := filepath.Dir(singBoxBinary)
		for _, candidate := range []string{"libcronet.so", "libcronet.dylib", "cronet.dll"} {
			if st, err := os.Stat(filepath.Join(dir, candidate)); err == nil && !st.IsDir() {
				return true
			}
		}
	}
	if _, err := exec.LookPath("libcronet.so"); err == nil {
		return true
	}
	for _, p := range []string{"/usr/lib/libcronet.so", "/usr/local/lib/libcronet.so"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

// NodeTag returns the deterministic sing-box outbound/endpoint tag for a node ID.
func NodeTag(id string) string { return "node-" + id }

// GroupTag returns the deterministic sing-box selector/urltest tag for a group ID.
func GroupTag(id string) string { return "group-" + id }

// GroupAutoTag returns the internal urltest/failover auto-selection outbound tag wrapped by GroupTag.
func GroupAutoTag(id string) string { return "group-" + id + "-auto" }

// LBShardSelectorTag returns the deterministic selector wrapper tag for load-balance shard i.
func LBShardSelectorTag(groupID string, idx int) string {
	return fmt.Sprintf("lb-shard-%s-%d", groupID, idx)
}

// GroupScopedNodeTag returns the scoped sing-box outbound tag used when a member node
// is dialed through a policy group that configures its own detour relay.
func GroupScopedNodeTag(nodeID, groupID string) string {
	return NodeTag(nodeID) + "--via-" + groupID
}

// ValidateGroupInterval ensures an optional group probe interval parses cleanly for sing-box.
func ValidateGroupInterval(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return fmt.Errorf("测速间隔格式无效 %q（请使用如 1m、5m、30s 的 Go 时间格式）", raw)
	}
	return nil
}

// normalizeGroupTiming sanitizes urltest/failover interval and tolerance values so sing-box
// never exits at startup (e.g. missing duration unit, tolerance > uint16, or interval > idle_timeout).
func normalizeGroupTiming(rawInterval, defaultInterval string, rawTol, defaultTol int, androidMode bool) (interval, idleTimeout string, tol int) {
	s := strings.TrimSpace(rawInterval)
	if s == "" {
		s = defaultInterval
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		// Gracefully recover legacy numeric-only minutes like "5" -> "5m".
		if mins, nErr := strconv.Atoi(s); nErr == nil && mins > 0 {
			d = time.Duration(mins) * time.Minute
			s = d.String()
		} else {
			d, _ = time.ParseDuration(defaultInterval)
			if d <= 0 {
				d = 5 * time.Minute
			}
			s = d.String()
		}
	}
	const defaultDesktopIdleTimeout = 30 * time.Minute
	const defaultAndroidIdleTimeout = 10 * time.Minute
	if androidMode {
		// On Android, stop periodic urltest probing quickly once the device is idle to let 4G/5G radio sleep.
		idle := defaultAndroidIdleTimeout
		if d*2 > idle {
			idle = d * 2
		}
		if idle < d {
			idle = d
		}
		idleTimeout = idle.String()
	} else if d > defaultDesktopIdleTimeout {
		idle := d * 2
		if idle < d {
			idle = d
		}
		idleTimeout = idle.String()
	}
	tol = rawTol
	if tol <= 0 {
		tol = defaultTol
	}
	if tol > 65535 {
		tol = 65535
	}
	return s, idleTimeout, tol
}

const maxDetourChainDepth = 8

func validateDetourGraph(
	startKind string, // "node" | "group"
	startID string,
	detourID string,
	nodes []*config.Node,
	groups []storage.Group,
) error {
	detourID = strings.TrimSpace(detourID)
	if detourID == "" {
		return nil
	}
	startID = strings.TrimSpace(startID)
	if startID != "" && detourID == startID {
		if startKind == "group" {
			return fmt.Errorf("策略分组前置中转不能指向分组自身")
		}
		return fmt.Errorf("前置中转不能指向节点自身")
	}

	nodeMap := make(map[string]*config.Node, len(nodes))
	for _, n := range nodes {
		if n != nil && n.ID != "" {
			nodeMap[n.ID] = n
		}
	}
	if startKind == "node" {
		if self := nodeMap[startID]; self != nil && self.RequiresXray() {
			return fmt.Errorf("Xray 专属协议暂不支持作为链式落地节点（可作为前置中转，或使用 sing-box 原生协议作为落地）")
		}
	}

	groupMap := make(map[string]storage.Group, len(groups))
	for _, g := range groups {
		if g.ID != "" {
			groupMap[g.ID] = g
		}
	}

	if g, ok := groupMap[detourID]; ok {
		if storage.CanonicalGroupStrategy(g.Strategy) == "loadbalance" {
			return fmt.Errorf("负载均衡分组 %q 不可作为前置中转，请选择自动测速 / 故障切换 / 手动选择分组或单节点", g.Name)
		}
	} else if _, ok := nodeMap[detourID]; !ok {
		return fmt.Errorf("前置中转目标 %q 不存在", detourID)
	}

	// Walk all reachable dependencies (including 3-hop group.DetourID -> member.DetourID -> member)
	// starting from the candidate target to ensure no cycle can return to startID or any ancestor.
	visNodes := map[string]bool{}
	visGroups := map[string]bool{}
	if startID != "" {
		if startKind == "node" {
			visNodes[startID] = true
		} else if startKind == "group" {
			visGroups[startID] = true
		}
	}

	var walkTarget func(targetID string, depth int) error
	walkTarget = func(targetID string, depth int) error {
		targetID = strings.TrimSpace(targetID)
		if targetID == "" {
			return nil
		}
		if depth > maxDetourChainDepth {
			return fmt.Errorf("链式代理层级过深（最多 %d 层）或存在环路", maxDetourChainDepth)
		}
		if g, isGroup := groupMap[targetID]; isGroup {
			if storage.CanonicalGroupStrategy(g.Strategy) == "loadbalance" {
				return fmt.Errorf("链式路径包含不支持的负载均衡分组 %q", g.Name)
			}
			if visGroups[g.ID] {
				return fmt.Errorf("链式代理存在策略分组循环依赖 (%s)", g.Name)
			}
			visGroups[g.ID] = true
			defer delete(visGroups, g.ID)
			if gDetour := strings.TrimSpace(g.DetourID); gDetour != "" {
				if err := walkTarget(gDetour, depth+1); err != nil {
					return err
				}
			}
			for _, mid := range g.NodeIDs {
				if startKind == "node" && startID != "" && mid == startID {
					return fmt.Errorf("前置策略分组 %q 包含当前落地节点自身，会形成循环代理", g.Name)
				}
				if err := walkTarget(mid, depth+1); err != nil {
					return err
				}
			}
			return nil
		}
		if visNodes[targetID] {
			return fmt.Errorf("前置中转链路存在循环依赖，禁止保存")
		}
		n := nodeMap[targetID]
		if n == nil {
			return nil
		}
		visNodes[targetID] = true
		defer delete(visNodes, targetID)
		if next := strings.TrimSpace(n.DetourID); next != "" {
			return walkTarget(next, depth+1)
		}
		return nil
	}

	// For a policy group G with G.DetourID, also verify that G.DetourID is not one of G's own
	// member nodes (or reachable from G.DetourID back into G's members creating a 3-hop loop).
	if startKind == "group" {
		if selfG, ok := groupMap[startID]; ok {
			memberSet := make(map[string]bool, len(selfG.NodeIDs))
			for _, mid := range selfG.NodeIDs {
				memberSet[mid] = true
			}
			if memberSet[detourID] {
				return fmt.Errorf("策略分组前置中转不能指向组内自身成员节点，会形成循环代理")
			}
			// Check each member's 3-hop chain: member -> member.DetourID -> group.DetourID.
			for _, mid := range selfG.NodeIDs {
				if m := nodeMap[mid]; m != nil {
					// Ensure neither detourID nor its descendants loop back to this member.
					visNodes[mid] = true
					err := walkTarget(detourID, 1)
					delete(visNodes, mid)
					if err != nil {
						return err
					}
					if mDetour := strings.TrimSpace(m.DetourID); mDetour != "" {
						// Combined chain depth = len(member detour chain) + len(group detour chain).
						if mDetour == detourID {
							return fmt.Errorf("组内成员 %q 的前置中转与策略组前置相同，会形成重复回环", m.DisplayName())
						}
						visNodes[mid] = true
						err = walkTarget(mDetour, 2)
						delete(visNodes, mid)
						if err != nil {
							return err
						}
					}
				}
			}
		}
	}

	return walkTarget(detourID, 1)
}

// ValidateDetourTarget checks whether assigning detourID as the chained relay for nodeID
// is well-formed, supported, and free of node/group cycles.
func ValidateDetourTarget(nodeID, detourID string, nodes []*config.Node, groups []storage.Group) error {
	return validateDetourGraph("node", nodeID, detourID, nodes, groups)
}

// ValidateGroupDetourTarget checks whether assigning detourID as the chained relay for groupID
// is well-formed, supported, and free of node/group cycles (including 3-hop combinations).
func ValidateGroupDetourTarget(groupID, detourID string, nodes []*config.Node, groups []storage.Group) error {
	return validateDetourGraph("group", groupID, detourID, nodes, groups)
}

// ValidateAllDetours validates every configured node and group detour across the full graph.
func ValidateAllDetours(nodes []*config.Node, groups []storage.Group) error {
	for _, n := range nodes {
		if n == nil || strings.TrimSpace(n.DetourID) == "" {
			continue
		}
		if err := ValidateDetourTarget(n.ID, n.DetourID, nodes, groups); err != nil {
			return err
		}
	}
	for _, g := range groups {
		if strings.TrimSpace(g.DetourID) == "" {
			continue
		}
		if err := ValidateGroupDetourTarget(g.ID, g.DetourID, nodes, groups); err != nil {
			return err
		}
	}
	return nil
}

// EffectiveLoadBalanceShards resolves a load-balance group's configured concurrent exit shard count (default 4, max 36).
func EffectiveLoadBalanceShards(g storage.Group) int {
	return storage.EffectiveGroupLoadBalanceShards(g.LoadBalanceShards)
}

// Compile builds a complete sing-box 1.14+ configuration document.
func Compile(in CompileInput) (*CompileOutput, error) {
	routing := in.Routing
	routing.Normalize()
	if (in.TProxyPort > 0 || strings.TrimSpace(in.RouterTUNStack) != "") && !in.EnableTUN && !in.AndroidMode {
		// Force real-IP DNS on router transparent proxy deployments (TPROXY or router-managed TUN)
		// to prevent FakeIP loops with LAN clients running local proxies.
		routing.FakeIP = false
	}
	in.Routing = routing
	if in.MixedPort <= 0 {
		in.MixedPort = 10808
	}
	if in.ClashAPIPort <= 0 {
		in.ClashAPIPort = 9090
	}
	if in.TUNStack == "" {
		if runtime.GOOS == "linux" {
			in.TUNStack = "mixed"
		} else {
			in.TUNStack = "gvisor"
		}
	}

	out := &CompileOutput{
		IncludedTags: map[string]bool{
			"direct":         true,
			BlockOutboundTag: true,
		},
		LBShardTargets: map[string][]string{},
	}

	nodeMap := make(map[string]*config.Node, len(in.Nodes))
	for _, n := range in.Nodes {
		if n != nil && n.ID != "" {
			nodeMap[n.ID] = n
		}
	}

	// Determine which nodes/endpoints can safely be materialized in sing-box.
	endpoints := []map[string]any{}
	outbounds := []map[string]any{
		buildDirectOutbound(in.ProtectPath),
		{
			"type": "block",
			"tag":  BlockOutboundTag,
		},
	}

	connectTimeoutSec := in.ConnectTimeoutSeconds
	if connectTimeoutSec < 2 || connectTimeoutSec > 30 {
		connectTimeoutSec = 5
	}
	connectTimeoutStr := fmt.Sprintf("%ds", connectTimeoutSec)
	probeURL := strings.TrimSpace(in.ProbeURL)
	if probeURL == "" {
		probeURL = "https://www.gstatic.com/generate_204"
	}

	var selectableTags []string
	for _, n := range in.Nodes {
		if n == nil || n.ID == "" {
			continue
		}
		if n.Protocol == config.ProtocolNaive && !in.IncludeNaive {
			out.SkippedNaive = append(out.SkippedNaive, n.ID)
			continue
		}
		tag := NodeTag(n.ID)
		if n.RequiresXray() {
			bridgePort := in.XrayBridgePorts[n.ID]
			if bridgePort <= 0 {
				return nil, fmt.Errorf("missing Xray coprocessor loopback port for node %q", n.ID)
			}
			outbounds = append(outbounds, map[string]any{
				"type":               "socks",
				"tag":                tag,
				"server":             "127.0.0.1",
				"server_port":        bridgePort,
				"version":            "5",
				"connect_timeout":    connectTimeoutStr,
				"inet4_bind_address": "127.0.0.1",
			})
			out.IncludedTags[tag] = true
			selectableTags = append(selectableTags, tag)
			continue
		}

		if n.Protocol == config.ProtocolWireGuard {
			ep, err := compileWireGuardEndpoint(n, tag, in.ProtectPath, connectTimeoutStr)
			if err != nil {
				return nil, err
			}
			endpoints = append(endpoints, ep)
			out.IncludedTags[tag] = true
			selectableTags = append(selectableTags, tag)
			continue
		}

		ob, err := compileOutbound(n, tag, in.ProtectPath, in.AndroidMode, connectTimeoutStr)
		if err != nil {
			return nil, err
		}
		outbounds = append(outbounds, ob)
		out.IncludedTags[tag] = true
		selectableTags = append(selectableTags, tag)
	}

	// Build configured user proxy groups before top-level "proxy" selector.
	groupMap := make(map[string]storage.Group, len(in.Groups))
	for _, g := range in.Groups {
		if g.ID != "" {
			groupMap[g.ID] = g
		}
	}
	defaultAutoInterval := "3m"
	if in.AndroidMode {
		defaultAutoInterval = "5m"
	}
	buildGroupOutbound := func(g storage.Group, tag string, members []string, defaultMemberTag string) map[string]any {
		strategy := storage.CanonicalGroupStrategy(g.Strategy)
		switch strategy {
		case "urltest":
			interval, idleTimeout, tol := normalizeGroupTiming(g.Interval, defaultAutoInterval, g.ToleranceMS, 50, in.AndroidMode)
			ob := map[string]any{
				"type":                        "urltest",
				"tag":                         tag,
				"outbounds":                   members,
				"url":                         probeURL,
				"interval":                    interval,
				"tolerance":                   tol,
				"interrupt_exist_connections": true,
			}
			if idleTimeout != "" {
				ob["idle_timeout"] = idleTimeout
			}
			return ob
		case "failover":
			trigger := storage.CanonicalFailoverTrigger(g.FailoverTrigger)
			// sing-box urltest.tolerance is a latency DELTA (current - best > tolerance), NOT an absolute
			// ceiling. Using HighLatencyMS (e.g. 800ms) or the legacy UI default (1000ms) here kept a
			// ~1000ms node pinned over a ~500ms peer. Use a modest delta tolerance (default 150ms, or
			// custom g.ToleranceMS when below the group's high-latency ceiling) for high_latency_or_unavailable.
			highLat := g.HighLatencyMS
			if highLat <= 0 {
				highLat = in.HighLatencyMS
			}
			if highLat <= 0 {
				highLat = 800
			}
			rawTol := g.ToleranceMS
			defaultTol := 150
			if rawTol >= highLat {
				// Guard legacy v1.2.1 failover groups that persisted tolerance_ms=1000 from the old UI default.
				rawTol = 0
			}
			if trigger == "unavailable_only" {
				// Stick firmly to the primary healthy node; only fail over when unreachable/timeout.
				rawTol = 65535
				defaultTol = 65535
			}
			interval, idleTimeout, tol := normalizeGroupTiming(g.Interval, defaultAutoInterval, rawTol, defaultTol, in.AndroidMode)
			ob := map[string]any{
				"type":                        "urltest",
				"tag":                         tag,
				"outbounds":                   members,
				"url":                         probeURL,
				"interval":                    interval,
				"tolerance":                   tol,
				"interrupt_exist_connections": true,
			}
			if idleTimeout != "" {
				ob["idle_timeout"] = idleTimeout
			}
			return ob
		case "loadbalance":
			interval, idleTimeout, tol := normalizeGroupTiming(g.Interval, "10m", g.ToleranceMS, 150, in.AndroidMode)
			ob := map[string]any{
				"type":                        "urltest",
				"tag":                         tag,
				"outbounds":                   members,
				"url":                         probeURL,
				"interval":                    interval,
				"tolerance":                   tol,
				"interrupt_exist_connections": true,
			}
			if idleTimeout != "" {
				ob["idle_timeout"] = idleTimeout
			}
			return ob
		default:
			sel := map[string]any{
				"type":                        "selector",
				"tag":                         tag,
				"outbounds":                   members,
				"interrupt_exist_connections": true,
			}
			if defaultMemberTag != "" {
				sel["default"] = defaultMemberTag
			}
			return sel
		}
	}

	groupTagMap := map[string]bool{}
	groupObByID := map[string]map[string]any{}
	groupAutoObByID := map[string]map[string]any{}
	lbShards := map[string][]string{}
	for _, g := range in.Groups {
		members := make([]string, 0, len(g.NodeIDs))
		for _, id := range g.NodeIDs {
			tag := NodeTag(id)
			if out.IncludedTags[tag] {
				members = append(members, tag)
			}
		}
		if len(members) == 0 {
			continue
		}
		gtag := GroupTag(g.ID)
		defTag := ""
		if g.SelectedNodeID != "" && out.IncludedTags[NodeTag(g.SelectedNodeID)] {
			defTag = NodeTag(g.SelectedNodeID)
		}
		strat := storage.CanonicalGroupStrategy(g.Strategy)
		if strat == "urltest" || strat == "failover" {
			// Two-layer hybrid outbound:
			// 1. Internal urltest/failover auto-selector ("group-<id>-auto")
			// 2. Public selector wrapper ("group-<id>") so manual pinning via Clash API works
			//    without restarting TUN and can auto-revert cleanly back to "group-<id>-auto".
			autoTag := GroupAutoTag(g.ID)
			autoOb := buildGroupOutbound(g, autoTag, members, "")
			outbounds = append(outbounds, autoOb)
			groupAutoObByID[g.ID] = autoOb
			out.IncludedTags[autoTag] = true

			selMembers := make([]string, 0, len(members)+1)
			selMembers = append(selMembers, autoTag)
			selMembers = append(selMembers, members...)
			selDef := autoTag
			if (g.ManualPin || strings.EqualFold(strings.TrimSpace(g.PriorityRule), "speed_first")) && defTag != "" {
				for _, m := range members {
					if m == defTag {
						selDef = defTag
						break
					}
				}
			}
			selOb := map[string]any{
				"type":                        "selector",
				"tag":                         gtag,
				"outbounds":                   selMembers,
				"default":                     selDef,
				"interrupt_exist_connections": true,
			}
			outbounds = append(outbounds, selOb)
			groupObByID[g.ID] = selOb
			out.IncludedTags[gtag] = true
			groupTagMap[gtag] = true
			continue
		}

		gob := buildGroupOutbound(g, gtag, members, defTag)
		outbounds = append(outbounds, gob)
		groupObByID[g.ID] = gob
		out.IncludedTags[gtag] = true
		groupTagMap[gtag] = true

		if strat == "loadbalance" {
			var healthy []string
			for _, id := range g.NodeIDs {
				tag := NodeTag(id)
				if !out.IncludedTags[tag] {
					continue
				}
				if n := nodeMap[id]; n != nil && n.Latency >= 0 {
					healthy = append(healthy, tag)
				}
			}
			if len(healthy) == 0 {
				healthy = append(healthy, members...)
			}
			shardLimit := EffectiveLoadBalanceShards(g)
			if len(healthy) > shardLimit {
				healthy = healthy[:shardLimit]
			}
			if len(healthy) > 1 {
				lbShards[gtag] = healthy
			}
		}
	}

	// Wire standalone chained proxy detour references on sing-box native outbounds & WireGuard endpoints.
	obByTag := make(map[string]map[string]any, len(outbounds)+len(endpoints))
	for _, ob := range outbounds {
		if t, ok := ob["tag"].(string); ok && t != "" {
			obByTag[t] = ob
		}
	}
	for _, ep := range endpoints {
		if t, ok := ep["tag"].(string); ok && t != "" {
			obByTag[t] = ep
		}
	}
	resolveRelayTag := func(detourID string) string {
		if gtag := GroupTag(detourID); out.IncludedTags[gtag] {
			return gtag
		}
		if ntag := NodeTag(detourID); out.IncludedTags[ntag] {
			return ntag
		}
		return ""
	}
	for _, n := range in.Nodes {
		if n == nil || n.ID == "" || n.RequiresXray() {
			continue
		}
		detourID := strings.TrimSpace(n.DetourID)
		if detourID == "" {
			continue
		}
		if err := ValidateDetourTarget(n.ID, detourID, in.Nodes, in.Groups); err != nil {
			continue
		}
		relayTag := resolveRelayTag(detourID)
		if relayTag == "" {
			continue
		}
		if ob := obByTag[NodeTag(n.ID)]; ob != nil {
			ob["detour"] = relayTag
			// sing-box forbids combining detour with direct socket dialer options such as protect_path.
			delete(ob, "protect_path")
		}
	}

	// Synthesize scoped chained clones for policy groups that define Group.DetourID.
	// Supports 2-hop (G.Detour -> Member) and 3-hop (G.Detour -> Member.Detour -> Member)
	// without mutating standalone node outbounds.
	scopedCache := map[string]string{}
	var ensureScopedTarget func(targetID, scope, terminalDetourTag string, depth int) string
	ensureScopedTarget = func(targetID, scope, terminalDetourTag string, depth int) string {
		targetID = strings.TrimSpace(targetID)
		if targetID == "" || depth > maxDetourChainDepth {
			return ""
		}
		cacheKey := targetID + "|" + scope + "|" + terminalDetourTag
		if existing, ok := scopedCache[cacheKey]; ok {
			return existing
		}

		// Case 1: targetID is a policy group used as an intermediate hop inside a group detour chain.
		if subG, isGroup := groupMap[targetID]; isGroup {
			scopedGroupTag := GroupTag(subG.ID) + scope
			// Guard recursion before expanding members.
			scopedCache[cacheKey] = scopedGroupTag
			effTerminal := terminalDetourTag
			if subDetour := strings.TrimSpace(subG.DetourID); subDetour != "" {
				if chained := ensureScopedTarget(subDetour, scope, terminalDetourTag, depth+1); chained != "" {
					effTerminal = chained
				}
			}
			var scopedMembers []string
			var scopedDefault string
			for _, mid := range subG.NodeIDs {
				if mtag := ensureScopedTarget(mid, scope, effTerminal, depth+1); mtag != "" {
					scopedMembers = append(scopedMembers, mtag)
					if subG.SelectedNodeID == mid {
						scopedDefault = mtag
					}
				}
			}
			if len(scopedMembers) == 0 {
				delete(scopedCache, cacheKey)
				return ""
			}
			subOb := buildGroupOutbound(subG, scopedGroupTag, scopedMembers, scopedDefault)
			outbounds = append(outbounds, subOb)
			out.IncludedTags[scopedGroupTag] = true
			return scopedGroupTag
		}

		// Case 2: targetID is a node.
		n := nodeMap[targetID]
		if n == nil || !out.IncludedTags[NodeTag(n.ID)] {
			return ""
		}
		if n.RequiresXray() {
			// Xray sidecar SOCKS bridge cannot chain via sing-box detour; leave uncloned.
			return NodeTag(n.ID)
		}
		scopedTag := NodeTag(n.ID) + scope
		scopedCache[cacheKey] = scopedTag

		detourForClone := terminalDetourTag
		if nDetour := strings.TrimSpace(n.DetourID); nDetour != "" {
			if chained := ensureScopedTarget(nDetour, scope, terminalDetourTag, depth+1); chained != "" {
				detourForClone = chained
			}
		}

		if n.Protocol == config.ProtocolWireGuard {
			ep, err := compileWireGuardEndpoint(n, scopedTag, "", connectTimeoutStr)
			if err != nil {
				delete(scopedCache, cacheKey)
				return NodeTag(n.ID)
			}
			ep["detour"] = detourForClone
			delete(ep, "protect_path")
			endpoints = append(endpoints, ep)
			out.IncludedTags[scopedTag] = true
			return scopedTag
		}

		ob, err := compileOutbound(n, scopedTag, "", in.AndroidMode, connectTimeoutStr)
		if err != nil {
			delete(scopedCache, cacheKey)
			return NodeTag(n.ID)
		}
		ob["detour"] = detourForClone
		delete(ob, "protect_path")
		outbounds = append(outbounds, ob)
		out.IncludedTags[scopedTag] = true
		return scopedTag
	}

	for _, g := range in.Groups {
		gDetour := strings.TrimSpace(g.DetourID)
		if gDetour == "" {
			continue
		}
		gob := groupObByID[g.ID]
		if gob == nil {
			continue
		}
		if err := ValidateGroupDetourTarget(g.ID, gDetour, in.Nodes, in.Groups); err != nil {
			continue
		}
		relayTag := resolveRelayTag(gDetour)
		if relayTag == "" {
			continue
		}
		scope := "--via-" + g.ID
		var scopedMembers []string
		scopedByMemberID := map[string]string{}
		for _, mid := range g.NodeIDs {
			if mtag := ensureScopedTarget(mid, scope, relayTag, 1); mtag != "" {
				scopedMembers = append(scopedMembers, mtag)
				scopedByMemberID[mid] = mtag
			}
		}
		if len(scopedMembers) == 0 {
			continue
		}
		if autoOb := groupAutoObByID[g.ID]; autoOb != nil {
			autoTag := GroupAutoTag(g.ID)
			autoOb["outbounds"] = scopedMembers
			selMembers := make([]string, 0, len(scopedMembers)+1)
			selMembers = append(selMembers, autoTag)
			selMembers = append(selMembers, scopedMembers...)
			gob["outbounds"] = selMembers
			if (g.ManualPin || strings.EqualFold(strings.TrimSpace(g.PriorityRule), "speed_first")) && g.SelectedNodeID != "" {
				if defScoped := scopedByMemberID[g.SelectedNodeID]; defScoped != "" {
					gob["default"] = defScoped
				} else {
					gob["default"] = autoTag
				}
			} else {
				gob["default"] = autoTag
			}
		} else {
			gob["outbounds"] = scopedMembers
			if g.SelectedNodeID != "" {
				if defScoped := scopedByMemberID[g.SelectedNodeID]; defScoped != "" {
					gob["default"] = defScoped
				}
			}
		}
		gtag := GroupTag(g.ID)
		if shards, ok := lbShards[gtag]; ok {
			remapped := make([]string, 0, len(shards))
			for _, id := range g.NodeIDs {
				if st := scopedByMemberID[id]; st != "" {
					if n := nodeMap[id]; n != nil && n.Latency >= 0 {
						remapped = append(remapped, st)
					}
				}
			}
			if len(remapped) == 0 {
				remapped = append(remapped, scopedMembers...)
			}
			shardLimit := EffectiveLoadBalanceShards(g)
			if len(remapped) > shardLimit {
				remapped = remapped[:shardLimit]
			}
			if len(remapped) > 1 {
				lbShards[gtag] = remapped
			}
		}
	}

	// Wrap every active load-balance shard in its own selector (<tag> -> [memberTag, block-out])
	// so Kill Switch can atomically sever sharded egress without restarting TUN.
	for _, g := range in.Groups {
		gtag := GroupTag(g.ID)
		shards := lbShards[gtag]
		if len(shards) <= 1 {
			continue
		}
		origMembers := append([]string(nil), shards...)
		wrapped := make([]string, len(origMembers))
		for i, memberTag := range origMembers {
			shardSelTag := LBShardSelectorTag(g.ID, i)
			outbounds = append(outbounds, map[string]any{
				"type":                        "selector",
				"tag":                         shardSelTag,
				"outbounds":                   []string{memberTag, BlockOutboundTag},
				"default":                     memberTag,
				"interrupt_exist_connections": true,
			})
			out.IncludedTags[shardSelTag] = true
			wrapped[i] = shardSelTag
		}
		lbShards[gtag] = wrapped
		out.LBShardTargets[g.ID] = origMembers
	}

	// Mount built-in parallel Tailscale / Headscale mesh endpoint when enabled.
	if in.Tailscale != nil && in.Tailscale.Enabled {
		tsCfg := *in.Tailscale
		tsCfg.Normalize()
		ep := map[string]any{
			"type":          "tailscale",
			"tag":           ruleset.TailscaleEndpointTag,
			"hostname":      tsCfg.Hostname,
			"accept_routes": tsCfg.AcceptRoutes,
			"udp_timeout":   tsCfg.UDPTimeout,
		}
		if dir := strings.TrimSpace(in.TailscaleStateDir); dir != "" {
			ep["state_directory"] = dir
		}
		if tsCfg.AuthKey != "" {
			ep["auth_key"] = tsCfg.AuthKey
		}
		if tsCfg.ControlURL != "" {
			ep["control_url"] = tsCfg.ControlURL
		}
		if tsCfg.Ephemeral {
			ep["ephemeral"] = true
		}
		if tsCfg.ExitNode != "" {
			ep["exit_node"] = tsCfg.ExitNode
			if tsCfg.ExitNodeAllowLAN {
				ep["exit_node_allow_lan_access"] = true
			}
		}
		if len(tsCfg.AdvertiseRoutes) > 0 {
			ep["advertise_routes"] = tsCfg.AdvertiseRoutes
		}
		if tsCfg.AdvertiseExitNode {
			ep["advertise_exit_node"] = true
		}
		detourTag := ""
		if tsCfg.DetourID != "" {
			if resolved := resolveRelayTag(tsCfg.DetourID); resolved != "" && resolved != "direct" {
				detourTag = resolved
			}
		}
		if detourTag != "" {
			ep["detour"] = detourTag
			// Avoid circular DNS deadlock when Tailscale detours through "proxy" while remote-dns also detours through "proxy".
			if routing.Mode != "direct" && detourTag != "proxy" {
				ep["domain_resolver"] = "remote-dns"
			} else {
				ep["domain_resolver"] = "local-dns"
			}
		} else if in.ProtectPath != "" {
			// Direct Tailscale control/DERP connections must omit "detour": "direct"
			// (sing-box rejects detouring to an empty direct outbound) and protect sockets on Android.
			ep["protect_path"] = in.ProtectPath
		}
		endpoints = append(endpoints, ep)
		out.IncludedTags[ruleset.TailscaleEndpointTag] = true
	}

	// Determine top-level "proxy" selector members and default.
	var proxyMembers []string
	for _, g := range in.Groups {
		gtag := GroupTag(g.ID)
		if groupTagMap[gtag] {
			proxyMembers = append(proxyMembers, gtag)
		}
	}
	proxyMembers = append(proxyMembers, selectableTags...)
	hasProxyTargets := len(proxyMembers) > 0
	outagePol := routing.EffectiveOutagePolicy()
	if outagePol == "kill_switch" {
		proxyMembers = append(proxyMembers, BlockOutboundTag)
	} else if !hasProxyTargets {
		proxyMembers = []string{"direct"}
	} else if outagePol == "direct_fallback" {
		proxyMembers = append(proxyMembers, "direct")
	}

	defaultProxy := proxyMembers[0]
	if in.ActiveGroupID != "" && out.IncludedTags[GroupTag(in.ActiveGroupID)] {
		defaultProxy = GroupTag(in.ActiveGroupID)
	} else if in.ActiveNodeID != "" && out.IncludedTags[NodeTag(in.ActiveNodeID)] {
		defaultProxy = NodeTag(in.ActiveNodeID)
	} else if !hasProxyTargets && outagePol == "kill_switch" {
		defaultProxy = BlockOutboundTag
	}
	out.ActiveTag = defaultProxy

	outbounds = append(outbounds, map[string]any{
		"type":                        "selector",
		"tag":                         "proxy",
		"outbounds":                   proxyMembers,
		"default":                     defaultProxy,
		"interrupt_exist_connections": true,
	})
	out.IncludedTags["proxy"] = true

	// Build listener-specific selectors when ListenConfig binds TargetOutbound, TargetGroupID, or NodeIDs.
	listenerTargets := map[string]string{}
	for _, l := range in.Listeners {
		if l == nil || !l.Enabled || l.Port < 1 || l.Port > 65535 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(l.TargetOutbound), "direct") {
			listenerTargets[l.ID] = "direct"
			continue
		}
		if l.TargetGroupID != "" && out.IncludedTags[GroupTag(l.TargetGroupID)] {
			listenerTargets[l.ID] = GroupTag(l.TargetGroupID)
			continue
		}
		var valid []string
		for _, id := range l.NodeIDs {
			if out.IncludedTags[NodeTag(id)] {
				valid = append(valid, NodeTag(id))
			}
		}
		if len(valid) == 1 {
			listenerTargets[l.ID] = valid[0]
		} else if len(valid) > 1 {
			ltag := "listener-" + l.ID
			outbounds = append(outbounds, map[string]any{
				"type":                        "urltest",
				"tag":                         ltag,
				"outbounds":                   valid,
				"url":                         probeURL,
				"interval":                    defaultAutoInterval,
				"tolerance":                   100,
				"interrupt_exist_connections": true,
			})
			listenerTargets[l.ID] = ltag
			out.IncludedTags[ltag] = true
		} else {
			listenerTargets[l.ID] = "proxy"
		}
	}

	nameToTag := map[string]string{}
	for _, n := range in.Nodes {
		if n == nil || n.ID == "" {
			continue
		}
		tag := NodeTag(n.ID)
		if !out.IncludedTags[tag] {
			continue
		}
		if key := strings.ToLower(strings.TrimSpace(n.Name)); key != "" {
			nameToTag[key] = tag
		}
		if key := strings.ToLower(strings.TrimSpace(n.DisplayName())); key != "" {
			nameToTag[key] = tag
		}
	}
	for _, g := range in.Groups {
		gtag := GroupTag(g.ID)
		if !out.IncludedTags[gtag] {
			continue
		}
		if key := strings.ToLower(strings.TrimSpace(g.Name)); key != "" {
			nameToTag[key] = gtag
		}
	}

	compiledRuleSets := buildRuleSets(in.RuleSets, in.ForceRemoteRules)
	ruleSetTags := map[string]bool{}
	for _, rs := range compiledRuleSets {
		if tag, _ := rs["tag"].(string); tag != "" {
			ruleSetTags[tag] = true
		}
	}

	var sysTS SystemTailscaleInfo
	if !in.AndroidMode && (in.Tailscale == nil || !in.Tailscale.Enabled) && routing.BypassSystemTailscaleEnabled() {
		if in.SystemTailscale != nil {
			sysTS = *in.SystemTailscale
		} else {
			sysTS = DetectSystemTailscale()
		}
		if sysTS.Detected && sysTS.Interface != "" {
			outbounds = append(outbounds, map[string]any{
				"type":           "direct",
				"tag":            "system-tailscale-direct",
				"bind_interface": sysTS.Interface,
			})
			out.IncludedTags["system-tailscale-direct"] = true
		}
	}

	var sysZT SystemZeroTierInfo
	if !in.AndroidMode {
		if in.SystemZeroTier != nil {
			sysZT = *in.SystemZeroTier
		} else {
			sysZT = DetectSystemZeroTier()
		}
	}

	var tunExcludeIfaces []string
	if in.EnableTUN && !in.AndroidMode && runtime.GOOS == "linux" {
		if in.TUNExcludeInterfaces != nil {
			tunExcludeIfaces = append([]string(nil), in.TUNExcludeInterfaces...)
		} else {
			tunExcludeIfaces = DetectTUNExcludeInterfaces()
		}
	}

	inbounds := buildInbounds(in, sysTS, sysZT, tunExcludeIfaces)

	secondaryDirectRules := buildSecondaryDirectOutbounds(in, sysTS.Interface, &outbounds, out.IncludedTags)

	routerDNSActive := !in.AndroidMode && in.DNSPort > 0 && in.DNSPort <= 65535
	dnsObj := buildDNS(routing, in.Nodes, ruleSetTags, in.ProtectPath, in.Tailscale, in.AndroidMode, routerDNSActive, sysTS)
	routeObj := buildRoute(routing, in, in.Listeners, listenerTargets, compiledRuleSets, ruleSetTags, out.IncludedTags, nameToTag, lbShards, out.ActiveTag, sysTS, sysZT, secondaryDirectRules)
	pruneUnreferencedRuleSets(dnsObj, routeObj)

	clashMode := "Rule"
	switch routing.Mode {
	case "global":
		clashMode = "Global"
	case "direct":
		clashMode = "Direct"
	}

	expObj := map[string]any{
		"clash_api": map[string]any{
			"external_controller":                  fmt.Sprintf("127.0.0.1:%d", in.ClashAPIPort),
			"secret":                               in.ClashAPISecret,
			"default_mode":                         clashMode,
			"access_control_allow_private_network": true,
		},
	}
	if routing.FakeIP && routing.Mode != "direct" {
		cacheCfg := map[string]any{
			"enabled":      true,
			"store_fakeip": true,
		}
		if cp := strings.TrimSpace(in.CacheFilePath); cp != "" {
			cacheCfg["path"] = cp
		}
		expObj["cache_file"] = cacheCfg
	}

	doc := map[string]any{
		"log": map[string]any{
			"level":     routing.LogLevel,
			"timestamp": true,
		},
		"dns":          dnsObj,
		"inbounds":     inbounds,
		"outbounds":    outbounds,
		"route":        routeObj,
		"experimental": expObj,
	}
	if len(endpoints) > 0 {
		doc["endpoints"] = endpoints
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	out.Raw = raw
	return out, nil
}

func buildDirectOutbound(protectPath string) map[string]any {
	d := map[string]any{
		"type": "direct",
		"tag":  "direct",
	}
	if protectPath != "" {
		d["protect_path"] = protectPath
	}
	return d
}

func sanitizeSecondaryInterfaceTag(iface string, used map[string]bool) string {
	var b strings.Builder
	b.WriteString("direct-if-")
	for _, r := range iface {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	base := b.String()
	tag := base
	for i := 2; used[tag]; i++ {
		tag = fmt.Sprintf("%s-%d", base, i)
	}
	return tag
}

func buildSecondaryDirectOutbounds(in CompileInput, sysTailscaleIface string, outbounds *[]map[string]any, includedTags map[string]bool) []map[string]any {
	primary := strings.TrimSpace(in.DefaultInterface)
	if in.AndroidMode || primary == "" || len(in.SecondaryNICSubnets) == 0 {
		return nil
	}
	var extraRules []map[string]any
	for _, entry := range in.SecondaryNICSubnets {
		iface := strings.TrimSpace(entry.Interface)
		if iface == "" || iface == primary || (sysTailscaleIface != "" && iface == sysTailscaleIface) {
			continue
		}
		cidrs := make([]string, 0, len(entry.CIDRs))
		seenCIDR := map[string]bool{}
		for _, raw := range entry.CIDRs {
			c := strings.TrimSpace(raw)
			if c == "" || seenCIDR[c] {
				continue
			}
			if _, err := netip.ParsePrefix(c); err != nil {
				continue
			}
			seenCIDR[c] = true
			cidrs = append(cidrs, c)
		}
		if len(cidrs) == 0 {
			continue
		}
		tag := sanitizeSecondaryInterfaceTag(iface, includedTags)
		*outbounds = append(*outbounds, map[string]any{
			"type":           "direct",
			"tag":            tag,
			"bind_interface": iface,
		})
		includedTags[tag] = true
		extraRules = append(extraRules, map[string]any{
			"ip_cidr":  cidrs,
			"outbound": tag,
		})
	}
	return extraRules
}

func buildInbounds(in CompileInput, sysTS SystemTailscaleInfo, sysZT SystemZeroTierInfo, tunExcludeIfaces []string) []map[string]any {
	var inbounds []map[string]any
	if in.EnableTUN && !in.AndroidMode {
		// Always bind dual-stack TUN addresses on Desktop so auto_route captures ::/0 even under
		// prefer_ipv4; when IPv6 is disabled, the 2000::/3 -> reject rule blocks real ISP IPv6 leaks
		// while still allowing Tailscale IPv6 ULA (fd7a:115c:a1e0::/48) to reach tailscale-ep.
		tunAddresses := []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"}
		tunExclude := []string{"127.0.0.0/8", "::1/128"}
		seenExclude := map[string]bool{
			"127.0.0.0/8": true,
			"::1/128":     true,
		}
		appendExclude := func(cidrs ...string) {
			for _, raw := range cidrs {
				pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
				if err != nil || !pfx.IsValid() || pfx.Bits() == 0 {
					continue
				}
				canon := pfx.Masked().String()
				if !seenExclude[canon] {
					seenExclude[canon] = true
					tunExclude = append(tunExclude, canon)
				}
			}
		}
		if in.Routing.BypassLAN && in.Routing.AllowLANBroadcast {
			// On Desktop TUN, exclude non-DNS link-local, multicast (mDNS/SSDP/DLNA), and
			// broadcast (255.255.255.255 for KDE Connect) ranges at the OS/nftables route layer.
			// Do NOT blindly exclude RFC1918 unicast ranges (10.0.0.0/8, 172.16.0.0/12,
			// 192.168.0.0/16): Desktop hosts send OS DNS queries to LAN routers (192.168.x.1:53),
			// which must enter TUN for hijack-dns; non-DNS LAN unicast routes direct via ip_is_private.
			appendExclude(
				"169.254.0.0/16",
				"224.0.0.0/4",
				"240.0.0.0/4",
				"fe80::/10",
				"ff00::/8",
			)
		}
		builtInTailscale := in.Tailscale != nil && in.Tailscale.Enabled
		if !builtInTailscale && in.Routing.BypassSystemTailscaleEnabled() {
			// Unconditionally exclude external Tailscale CGNAT/ULA (+ detected table-52 advertised subnets)
			// from Desktop TUN:
			// 1. Avoids Linux tailscaled's hardcoded iptables anti-spoofing rule
			//    `-A ts-input ! -i tailscale0 -s 100.64.0.0/10 -j DROP`, which otherwise drops
			//    100% of hijack-dns replies from prismray0 for MagicDNS (100.100.100.100 / fd7a:115c:a1e0::53).
			// 2. Survives boot-order races when prismray0 starts before tailscale0 finishes registering.
			// 3. tailscaled still forwards non-Tailnet queries to its upstream LAN DNS (e.g. 192.168.x.1:53),
			//    which enters prismray0 hijack-dns cleanly without hitting ts-input.
			appendExclude(sysTS.EffectiveBypassSubnets()...)
		}
		if sysZT.Detected && len(sysZT.Subnets) > 0 {
			// Exclude ZeroTier (zt*) connected subnets and managed routes so ZeroTier L2/L3 traffic
			// and zeronsd internal DNS queries bypass prismray0 cleanly on single- and multi-NIC hosts.
			appendExclude(sysZT.Subnets...)
		}
		strictRoute := true
		if (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && in.MultiNIC {
			strictRoute = false
		}
		tun := map[string]any{
			"type":                  "tun",
			"tag":                   "tun-in",
			"address":               tunAddresses,
			"mtu":                   1500,
			"auto_route":            true,
			"strict_route":          strictRoute,
			"stack":                 in.TUNStack,
			"route_exclude_address": tunExclude,
		}
		if !in.Routing.HijackDNSEnabled() {
			tun["dns_mode"] = "disabled"
		}
		// macOS kernel requires utun[0-9]* names; omitting interface_name lets sing-box allocate the next free utunX.
		if runtime.GOOS != "darwin" {
			tun["interface_name"] = "prismray0"
		}
		if runtime.GOOS == "linux" {
			tun["auto_redirect"] = true
			tun["iproute2_table_index"] = 2178
			// Place PrismRay's auto_redirect rules at 5256..5258 so sing-tun's unsetRules()
			// inclusive cleanup range [5256..5266] stays strictly disjoint from Tailscale's
			// 5210..5250 fwmark bypass, Desktop TPROXY's 5255, and Tailscale's 5270 lookup 52.
			tun["iproute2_rule_index"] = 5256
			tun["auto_redirect_iproute2_fallback_rule_index"] = 32778
			tun["auto_redirect_input_mark"] = "0x21781"
			tun["auto_redirect_output_mark"] = "0x21782"
			tun["auto_redirect_reset_mark"] = "0x21783"
			tun["auto_redirect_nfqueue"] = 2178
			if len(tunExcludeIfaces) > 0 {
				// Prevent auto_redirect prerouting from intercepting forwarded ingress packets
				// arriving from Tailscale, ZeroTier, Docker/Podman/Libvirt bridges, or WireGuard.
				tun["exclude_interface"] = tunExcludeIfaces
			}
		}
		inbounds = append(inbounds, tun)
	}

	usedPorts := map[int]bool{}
	for _, l := range in.Listeners {
		if l == nil || !l.Enabled || l.Port < 1 || l.Port > 65535 {
			continue
		}
		usedPorts[l.Port] = true
		listenAddr := strings.Trim(strings.TrimSpace(l.Address), "[]")
		if l.AllowLAN {
			if listenAddr == "" || listenAddr == "127.0.0.1" || listenAddr == "localhost" || listenAddr == "::1" {
				listenAddr = "0.0.0.0"
			}
		} else if listenAddr == "" {
			listenAddr = "127.0.0.1"
		}
		proto := l.Protocol
		if proto != "socks" && proto != "http" {
			proto = "mixed"
		}
		entry := map[string]any{
			"type":        proto,
			"tag":         "in-" + l.ID,
			"listen":      listenAddr,
			"listen_port": l.Port,
		}
		if l.Username != "" || l.Password != "" {
			entry["users"] = []map[string]string{
				{"username": l.Username, "password": l.Password},
			}
		}
		inbounds = append(inbounds, entry)
	}

	if in.MixedPort > 0 && !usedPorts[in.MixedPort] {
		mixedListen := strings.Trim(strings.TrimSpace(in.MixedListen), "[]")
		if mixedListen == "" {
			mixedListen = "127.0.0.1"
		}
		mixedInbound := map[string]any{
			"type":        "mixed",
			"tag":         "mixed-in",
			"listen":      mixedListen,
			"listen_port": in.MixedPort,
		}
		if in.AndroidMode {
			// Bound SOCKS5 UDP ASSOCIATE sessions (from hev-socks5-tunnel DNS/QUIC) so idle UDP NAT slots reclaim in 30s.
			mixedInbound["udp_timeout"] = "30s"
		}
		inbounds = append(inbounds, mixedInbound)
	}

	if !in.AndroidMode && !in.EnableTUN && strings.TrimSpace(in.RouterTUNStack) != "" {
		rStack := strings.ToLower(strings.TrimSpace(in.RouterTUNStack))
		if rStack != "system" && rStack != "gvisor" && rStack != "mixed" {
			rStack = "system"
		}
		tunAddrs := []string{"172.19.0.1/30"}
		if in.Routing.IPv6Enabled() {
			tunAddrs = append(tunAddrs, "fdfe:dcba:9876::1/126")
		}
		inbounds = append(inbounds, map[string]any{
			"type":           "tun",
			"tag":            "tun-in",
			"interface_name": "prismray0",
			"address":        tunAddrs,
			"mtu":            1500,
			"auto_route":     false,
			"strict_route":   false,
			"stack":          rStack,
		})
	} else if !in.AndroidMode && !in.EnableTUN && in.TProxyPort > 0 && in.TProxyPort <= 65535 {
		tproxyListen := strings.Trim(strings.TrimSpace(in.TProxyListen), "[]")
		if tproxyListen == "" {
			tproxyListen = "127.0.0.1"
		}
		inbounds = append(inbounds, map[string]any{
			"type":        "tproxy",
			"tag":         "tproxy-in",
			"listen":      tproxyListen,
			"listen_port": in.TProxyPort,
			"udp_timeout": "60s",
		})
	}

	if !in.AndroidMode && in.DNSPort > 0 && in.DNSPort <= 65535 {
		dnsListen := strings.Trim(strings.TrimSpace(in.DNSListen), "[]")
		if dnsListen == "" {
			dnsListen = "127.0.0.1"
		}
		inbounds = append(inbounds, map[string]any{
			"type":        "direct",
			"tag":         "dns-in",
			"listen":      dnsListen,
			"listen_port": in.DNSPort,
		})
	}

	if in.AndroidMode && in.AndroidAppSocksPort > 0 && strings.TrimSpace(in.AndroidAppSocksSecret) != "" && len(in.AndroidAppPackages) > 0 {
		seen := map[string]bool{AndroidAppOtherUser: true}
		users := []map[string]string{
			{"username": AndroidAppOtherUser, "password": in.AndroidAppSocksSecret},
		}
		for _, rawPkg := range in.AndroidAppPackages {
			pkg := strings.TrimSpace(rawPkg)
			if pkg == "" || seen[pkg] {
				continue
			}
			seen[pkg] = true
			users = append(users, map[string]string{"username": pkg, "password": in.AndroidAppSocksSecret})
		}
		inbounds = append(inbounds, map[string]any{
			"type":        "socks",
			"tag":         AndroidAppInboundTag,
			"listen":      "127.0.0.1",
			"listen_port": in.AndroidAppSocksPort,
			"udp_timeout": "30s",
			"users":       users,
		})
	}
	return inbounds
}

func buildRuleSets(specs []ruleset.RuleSetSpec, forceRemote bool) []map[string]any {
	var out []map[string]any
	for _, s := range specs {
		if !s.Enabled || s.Tag == "" {
			continue
		}
		if s.LocalPath != "" {
			if st, err := os.Stat(s.LocalPath); err == nil && !st.IsDir() && st.Size() > 0 {
				out = append(out, map[string]any{
					"tag":    s.Tag,
					"type":   "local",
					"format": "binary",
					"path":   s.LocalPath,
				})
				continue
			}
		}
		if forceRemote && s.URL != "" {
			out = append(out, map[string]any{
				"tag":             s.Tag,
				"type":            "remote",
				"format":          "binary",
				"url":             s.URL,
				"update_interval": "24h",
			})
			continue
		}
		// Do not synthesize misleading tiny inline rule sets when real .srs files are not loaded yet;
		// BlockAds and BypassCN stay inactive until real local .srs rule sets are synced.
	}
	return out
}

var dohBootstrapHosts = map[string][]string{
	"dns.google":         {"8.8.8.8", "8.8.4.4"},
	"cloudflare-dns.com": {"1.1.1.1", "1.0.0.1"},
	"one.one.one.one":    {"1.1.1.1", "1.0.0.1"},
	"dns.quad9.net":      {"9.9.9.9", "149.112.112.112"},
	"dns.alidns.com":     {"223.5.5.5", "223.6.6.6"},
	"doh.pub":            {"1.12.12.12", "120.53.53.53"},
}

func isLiteralIPHost(host string) bool {
	_, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(host), "[]"))
	return err == nil
}

func splitDNSHostPort(raw string, defaultPort int) (string, int) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return "", 0
	}
	if h, pStr, err := net.SplitHostPort(clean); err == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
			if p == defaultPort {
				return strings.ToLower(strings.TrimSpace(h)), 0
			}
			return strings.ToLower(strings.TrimSpace(h)), p
		}
		return strings.ToLower(strings.TrimSpace(h)), 0
	}
	return strings.ToLower(strings.Trim(clean, "[]")), 0
}

func parseDNSServer(tag, addr string, directServer bool, protectPath string) (map[string]any, string) {
	addr = strings.TrimSpace(addr)
	if strings.HasPrefix(addr, "https://") {
		if u, err := url.Parse(addr); err == nil && u.Hostname() != "" {
			port := 443
			if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 {
				port = p
			}
			path := u.EscapedPath()
			if path == "" {
				path = "/dns-query"
			}
			host := strings.ToLower(u.Hostname())
			srv := map[string]any{
				"tag":         tag,
				"type":        "https",
				"server":      host,
				"server_port": port,
				"path":        path,
			}
			bootstrapHost := ""
			if !directServer {
				srv["detour"] = "proxy"
				if !isLiteralIPHost(host) {
					if _, ok := dohBootstrapHosts[host]; ok {
						srv["domain_resolver"] = "doh-bootstrap-dns"
						bootstrapHost = host
					} else {
						srv["domain_resolver"] = "local-dns"
					}
				}
			} else {
				if !isLiteralIPHost(host) {
					if _, ok := dohBootstrapHosts[host]; ok {
						srv["domain_resolver"] = "doh-bootstrap-dns"
						bootstrapHost = host
					} else {
						srv["domain_resolver"] = "system-local-bootstrap"
					}
				}
				if protectPath != "" {
					srv["protect_path"] = protectPath
				}
			}
			return srv, bootstrapHost
		}
	}
	if strings.HasPrefix(addr, "tls://") {
		rawHost := strings.TrimPrefix(addr, "tls://")
		if idx := strings.IndexByte(rawHost, '/'); idx >= 0 {
			rawHost = rawHost[:idx]
		}
		host, port := splitDNSHostPort(rawHost, 853)
		srv := map[string]any{
			"tag":    tag,
			"type":   "tls",
			"server": host,
		}
		if port > 0 {
			srv["server_port"] = port
		}
		bootstrapHost := ""
		if !directServer {
			srv["detour"] = "proxy"
			if !isLiteralIPHost(host) {
				if _, ok := dohBootstrapHosts[host]; ok {
					srv["domain_resolver"] = "doh-bootstrap-dns"
					bootstrapHost = host
				} else {
					srv["domain_resolver"] = "local-dns"
				}
			}
		} else {
			if !isLiteralIPHost(host) {
				if _, ok := dohBootstrapHosts[host]; ok {
					srv["domain_resolver"] = "doh-bootstrap-dns"
					bootstrapHost = host
				} else {
					srv["domain_resolver"] = "system-local-bootstrap"
				}
			}
			if protectPath != "" {
				srv["protect_path"] = protectPath
			}
		}
		return srv, bootstrapHost
	}
	if strings.EqualFold(addr, "local") || strings.HasPrefix(strings.ToLower(addr), "dhcp://") {
		srv := map[string]any{
			"tag":  tag,
			"type": "local",
		}
		if protectPath != "" {
			srv["protect_path"] = protectPath
		}
		return srv, ""
	}
	rawHost := addr
	if strings.HasPrefix(rawHost, "udp://") {
		rawHost = strings.TrimPrefix(rawHost, "udp://")
	}
	host, port := splitDNSHostPort(rawHost, 53)
	if host == "" {
		host = "223.5.5.5"
	}
	srv := map[string]any{
		"tag":    tag,
		"type":   "udp",
		"server": host,
	}
	if port > 0 {
		srv["server_port"] = port
	}
	if !directServer {
		srv["detour"] = "proxy"
	} else if protectPath != "" {
		srv["protect_path"] = protectPath
	}
	return srv, ""
}

func collectFakeIPBypass(routing ruleset.RoutingProfile, nodes []*config.Node, tailscale *ruleset.TailscaleConfig) (
	alwaysExact, alwaysSuffix, customDirectExact, customDirectSuffix, customProxyExact, customProxySuffix []string,
) {
	exactSet := map[string]bool{
		"localhost": true,
	}
	suffixSet := map[string]bool{
		".lan":                          true,
		".local":                        true,
		".arpa":                         true,
		".home.arpa":                    true,
		".ts.net":                       true,
		"pool.ntp.org":                  true,
		"time.apple.com":                true,
		"time.windows.com":              true,
		"msftconnecttest.com":           true,
		"msftncsi.com":                  true,
		"ping.archlinux.org":            true,
		"nmcheck.gnome.org":             true,
		"networkcheck.kde.org":          true,
		"connectivity-check.ubuntu.com": true,
		"captive.apple.com":             true,
	}
	if tailscale != nil && tailscale.Enabled && tailscale.MagicDNS {
		// Let tailscale-dns resolve Tailnet domains instead of local-dns.
		for _, dom := range tailscale.EffectiveDomains() {
			delete(suffixSet, dom)
			delete(suffixSet, strings.TrimPrefix(dom, "."))
		}
	}
	for _, n := range nodes {
		if n == nil {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n.Address)), ".")
		if host == "" {
			continue
		}
		if _, err := netip.ParseAddr(host); err != nil {
			exactSet[host] = true
		}
	}
	directExactSet := map[string]bool{}
	directSuffixSet := map[string]bool{}
	proxyExactSet := map[string]bool{}
	proxySuffixSet := map[string]bool{}
	if routing.CustomRulesEnabledOrDefault() {
		for _, cr := range routing.CustomRules {
			if !cr.Enabled || cr.Invert {
				continue
			}
			out := strings.ToLower(strings.TrimSpace(cr.Outbound))
			if out == "direct" {
				for _, d := range cr.Domains {
					if clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), "."); clean != "" && !exactSet[clean] {
						directExactSet[clean] = true
					}
				}
				for _, s := range cr.DomainSuffix {
					if clean := strings.ToLower(strings.TrimSpace(s)); clean != "" && !suffixSet[clean] {
						directSuffixSet[clean] = true
					}
				}
			} else if out != "block" && out != "reject" {
				for _, d := range cr.Domains {
					if clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), "."); clean != "" {
						proxyExactSet[clean] = true
					}
				}
				for _, s := range cr.DomainSuffix {
					if clean := strings.ToLower(strings.TrimSpace(s)); clean != "" {
						proxySuffixSet[clean] = true
					}
				}
			}
		}
	}
	for _, f := range routing.FakeIPFilter {
		clean := strings.ToLower(strings.TrimSpace(f))
		clean = strings.TrimPrefix(clean, "*.")
		clean = strings.TrimPrefix(clean, "+.")
		if clean != "" {
			suffixSet[clean] = true
		}
	}
	sortedKeys := func(m map[string]bool) []string {
		if len(m) == 0 {
			return nil
		}
		res := make([]string, 0, len(m))
		for k := range m {
			res = append(res, k)
		}
		sort.Strings(res)
		return res
	}
	return sortedKeys(exactSet), sortedKeys(suffixSet),
		sortedKeys(directExactSet), sortedKeys(directSuffixSet),
		sortedKeys(proxyExactSet), sortedKeys(proxySuffixSet)
}

func isHostLocalInterfaceIP(target netip.Addr) bool {
	if !target.IsValid() {
		return false
	}
	target = target.Unmap()
	if target.IsLoopback() || target.IsUnspecified() {
		return true
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, ifc := range ifaces {
		addrs, aErr := ifc.Addrs()
		if aErr != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if addr, ok := netip.AddrFromSlice(ip); ok && addr.Unmap() == target {
				return true
			}
		}
	}
	return false
}

func customRuleHasNonDNSPredicates(cr ruleset.RoutingRule) bool {
	return len(cr.IPCIDR) > 0 ||
		len(cr.SourceIPCIDR) > 0 ||
		cr.IPIsPrivate ||
		len(cr.Network) > 0 ||
		len(cr.ProcessName) > 0 ||
		len(cr.ProcessPath) > 0 ||
		len(cr.PackageName) > 0 ||
		len(cr.Port) > 0 ||
		len(cr.PortRange) > 0 ||
		len(cr.SourcePort) > 0 ||
		len(cr.Protocol) > 0 ||
		len(cr.Inbound) > 0
}

func buildCustomRuleDNSCondition(cr ruleset.RoutingRule, ruleSetTags map[string]bool) map[string]any {
	if !cr.Enabled || cr.Invert || customRuleHasNonDNSPredicates(cr) {
		return nil
	}
	cond := map[string]any{}
	if len(cr.Domains) > 0 {
		var clean []string
		for _, d := range cr.Domains {
			if c := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), "."); c != "" {
				clean = append(clean, c)
			}
		}
		if len(clean) > 0 {
			cond["domain"] = clean
		}
	}
	if len(cr.DomainSuffix) > 0 {
		var clean []string
		for _, s := range cr.DomainSuffix {
			if c := strings.ToLower(strings.TrimSpace(s)); c != "" {
				clean = append(clean, c)
			}
		}
		if len(clean) > 0 {
			cond["domain_suffix"] = clean
		}
	}
	if len(cr.DomainKeyword) > 0 {
		var clean []string
		for _, kw := range cr.DomainKeyword {
			if c := strings.ToLower(strings.TrimSpace(kw)); c != "" {
				clean = append(clean, c)
			}
		}
		if len(clean) > 0 {
			cond["domain_keyword"] = clean
		}
	}
	if len(cr.DomainRegex) > 0 {
		var clean []string
		for _, rx := range cr.DomainRegex {
			if c := strings.TrimSpace(rx); c != "" {
				clean = append(clean, c)
			}
		}
		if len(clean) > 0 {
			cond["domain_regex"] = clean
		}
	}
	if len(cr.RuleSet) > 0 {
		var validRS []string
		for _, rsTag := range cr.RuleSet {
			if ruleSetTags[rsTag] && !strings.HasPrefix(strings.ToLower(rsTag), "geoip-") {
				validRS = append(validRS, rsTag)
			}
		}
		if len(validRS) > 0 {
			cond["rule_set"] = validRS
		}
	}
	if len(cond) == 0 {
		return nil
	}
	return cond
}

func androidFallbackUDPServer(tag, protectPath string) map[string]any {
	host := "223.5.5.5"
	port := 53
	for _, raw := range androiddns.ActiveServers() {
		h, p := splitDNSHostPort(raw, 53)
		if h != "" {
			host = h
			if p > 0 {
				port = p
			}
			break
		}
	}
	srv := map[string]any{
		"tag":         tag,
		"type":        "udp",
		"server":      host,
		"server_port": port,
	}
	if protectPath != "" {
		srv["protect_path"] = protectPath
	}
	return srv
}

func buildDNS(routing ruleset.RoutingProfile, nodes []*config.Node, ruleSetTags map[string]bool, protectPath string, tailscale *ruleset.TailscaleConfig, androidMode, routerDNSActive bool, sysTS SystemTailscaleInfo) map[string]any {
	localSrv, localBootstrap := parseDNSServer("local-dns", routing.LocalDNS, true, protectPath)
	if androidMode && (localSrv["type"] == "local" || localSrv["type"] == "dhcp") {
		// On Android with CGO_ENABLED=0, /etc/resolv.conf does not exist so sing-box type:"local"
		// cannot resolve domains; substitute the live ConnectivityManager/fallback UDP resolver.
		localSrv = androidFallbackUDPServer("local-dns", protectPath)
		localBootstrap = ""
	}
	if routerDNSActive {
		// Router split DNS receives dnsmasq queries (127.0.0.1:53 -> 127.0.0.1:1053).
		// Never resolve local-dns back through host /etc/resolv.conf (type:"local"), dhcp,
		// loopback, or the router's own LAN interface IP, which would create an infinite DNS loop.
		isLoopbackDNS := false
		if srvHost, ok := localSrv["server"].(string); ok {
			trimmedHost := strings.Trim(strings.TrimSpace(srvHost), "[]")
			if ip, err := netip.ParseAddr(trimmedHost); err == nil && isHostLocalInterfaceIP(ip) {
				isLoopbackDNS = true
			} else if strings.EqualFold(trimmedHost, "localhost") {
				isLoopbackDNS = true
			}
		}
		if localSrv["type"] == "local" || localSrv["type"] == "dhcp" || isLoopbackDNS {
			localSrv = map[string]any{
				"tag":         "local-dns",
				"type":        "udp",
				"server":      "223.5.5.5",
				"server_port": 53,
			}
			localBootstrap = ""
		}
	}
	servers := []map[string]any{localSrv}
	finalDNS := "local-dns"

	bootstrapPredefined := map[string][]string{}
	if localBootstrap != "" {
		if ips, ok := dohBootstrapHosts[localBootstrap]; ok {
			bootstrapPredefined[localBootstrap] = ips
		}
	}
	if localSrv["domain_resolver"] == "system-local-bootstrap" {
		var sysLocalBoot map[string]any
		if routerDNSActive {
			sysLocalBoot = map[string]any{
				"tag":         "system-local-bootstrap",
				"type":        "udp",
				"server":      "223.5.5.5",
				"server_port": 53,
			}
		} else if androidMode {
			sysLocalBoot = androidFallbackUDPServer("system-local-bootstrap", protectPath)
		} else {
			sysLocalBoot = map[string]any{
				"tag":  "system-local-bootstrap",
				"type": "local",
			}
			if protectPath != "" {
				sysLocalBoot["protect_path"] = protectPath
			}
		}
		servers = append(servers, sysLocalBoot)
	}

	var rules []map[string]any
	if tailscale != nil && tailscale.Enabled && tailscale.MagicDNS {
		servers = append(servers, map[string]any{
			"tag":                      ruleset.TailscaleDNSTag,
			"type":                     "tailscale",
			"endpoint":                 ruleset.TailscaleEndpointTag,
			"accept_default_resolvers": false,
		})
		rules = append(rules, map[string]any{
			"domain_suffix": tailscale.EffectiveDomains(),
			"server":        ruleset.TailscaleDNSTag,
		})
	} else if !androidMode && routing.BypassSystemTailscaleEnabled() && sysTS.Detected && sysTS.MagicDNSActive {
		// Forward *.ts.net and host Tailnet search domains to the external system Tailscale MagicDNS resolver
		// pinned to the system Tailscale interface so TUN hijack-dns never leaks Tailnet queries.
		sysDNS := map[string]any{
			"tag":         "system-tailscale-dns",
			"type":        "udp",
			"server":      "100.100.100.100",
			"server_port": 53,
		}
		if sysTS.Interface != "" {
			sysDNS["detour"] = "system-tailscale-direct"
		}
		servers = append(servers, sysDNS)
		rules = append(rules, map[string]any{
			"domain_suffix": sysTS.EffectiveSearchDomains(),
			"server":        "system-tailscale-dns",
		})
	}

	if routerDNSActive {
		// Per-source NAT DNS redirection leaves stock OpenWrt dnsmasq on 127.0.0.1:53 without
		// forwarding back to sing-box:1053, so .lan / .local / .arpa hostnames resolve locally
		// via dnsmasq with zero DNS loop.
		servers = append(servers, map[string]any{
			"tag":         "lan-dns",
			"type":        "udp",
			"server":      "127.0.0.1",
			"server_port": 53,
		})
		rules = append(rules, map[string]any{
			"domain_suffix": []string{".lan", ".local", ".arpa", ".home.arpa"},
			"server":        "lan-dns",
		})
	}

	// RFC 6761 §6.4: .invalid is reserved to never exist; answer locally in 0ms instead of
	// forwarding probes (e.g. disabled.invalid) upstream and logging spurious NXDOMAIN errors.
	rules = append(rules, map[string]any{
		"domain_suffix": []string{"invalid"},
		"action":        "predefined",
		"rcode":         "NXDOMAIN",
	})

	ipv6Enabled := routing.IPv6Enabled()
	if !ipv6Enabled {
		// Suppress AAAA & HTTPS (SVCB IPv6 hint) answers BEFORE Direct, Global, FakeIP bypass,
		// and geosite-cn rules so dual-stack CN mirrors (e.g. mirrors.tuna.tsinghua.edu.cn) never
		// hand back IPv6 addresses that TUN captures and rejects with TCP RST.
		rules = append(rules, map[string]any{
			"query_type": []string{"AAAA", "HTTPS"},
			"action":     "predefined",
			"rcode":      "NOERROR",
		})
	}

	if routing.Mode != "direct" {
		remoteSrv, bootstrapHost := parseDNSServer("remote-dns", routing.RemoteDNS, false, "")
		if bootstrapHost != "" {
			if ips, ok := dohBootstrapHosts[bootstrapHost]; ok {
				bootstrapPredefined[bootstrapHost] = ips
			}
		}
		servers = append(servers, remoteSrv)
		finalDNS = "remote-dns"
		rules = append(rules, map[string]any{"clash_mode": "Direct", "server": "local-dns"})
		switch routing.WebRTCMode {
		case "block":
			rules = append(rules,
				map[string]any{"domain_keyword": []string{"stun."}, "action": "predefined", "rcode": "NOERROR"},
				map[string]any{"domain_regex": []string{`(^|\.)turn\.`}, "action": "predefined", "rcode": "NOERROR"},
			)
		case "proxy":
			rules = append(rules,
				map[string]any{"domain_keyword": []string{"stun."}, "server": "remote-dns"},
				map[string]any{"domain_regex": []string{`(^|\.)turn\.`}, "server": "remote-dns"},
			)
		}

		// Always resolve proxy server hostnames and LAN/filter suffixes via local-dns (even when FakeIP is OFF)
		// so node domains never fall through to remote-dns -> proxy (prevents bootstrap loops & overseas CDN drift).
		alwaysExact, alwaysSuffix, _, _, _, _ := collectFakeIPBypass(routing, nodes, tailscale)
		if len(alwaysExact) > 0 {
			rules = append(rules, map[string]any{"domain": alwaysExact, "server": "local-dns"})
		}
		if len(alwaysSuffix) > 0 {
			rules = append(rules, map[string]any{"domain_suffix": alwaysSuffix, "server": "local-dns"})
		}

		fakeQueryTypes := []string{"A"}
		if ipv6Enabled {
			fakeQueryTypes = []string{"A", "AAAA"}
		}
		if routing.FakeIP {
			fakeSrv := map[string]any{
				"tag":         "fakeip-dns",
				"type":        "fakeip",
				"inet4_range": routing.FakeIPv4Range,
			}
			if ipv6Enabled {
				fakeSrv["inet6_range"] = routing.FakeIPv6Range
			}
			servers = append(servers, fakeSrv)
			// Global mode MUST precede custom direct DNS rules so hot-switching to Global never leaks custom direct domains to local-dns.
			rules = append(rules, map[string]any{
				"clash_mode":  "Global",
				"query_type":  fakeQueryTypes,
				"server":      "fakeip-dns",
				"rewrite_ttl": 1,
			})
			rules = append(rules, map[string]any{"clash_mode": "Global", "server": "remote-dns"})
		} else {
			rules = append(rules, map[string]any{"clash_mode": "Global", "server": "remote-dns"})
		}

		appendProxyDNSRule := func(cond map[string]any) {
			if routing.FakeIP {
				fr := cloneRuleMap(cond)
				fr["query_type"] = fakeQueryTypes
				fr["server"] = "fakeip-dns"
				fr["rewrite_ttl"] = 1
				rules = append(rules, fr)
			}
			rr := cloneRuleMap(cond)
			rr["server"] = "remote-dns"
			rules = append(rules, rr)
		}

		// Emit custom DNS rules in exact user priority order (after clash_mode: Global), supporting
		// domain, domain_suffix, domain_keyword, domain_regex, and domain-capable rule_set tags while
		// skipping rules constrained by non-DNS predicates (source_ip_cidr, process_name, port, etc.).
		if routing.CustomRulesEnabledOrDefault() {
			for _, cr := range routing.CustomRules {
				cond := buildCustomRuleDNSCondition(cr, ruleSetTags)
				if cond == nil {
					continue
				}
				out := strings.ToLower(strings.TrimSpace(cr.Outbound))
				if out == "direct" {
					dr := cloneRuleMap(cond)
					dr["server"] = "local-dns"
					rules = append(rules, dr)
				} else if out != "block" && out != "reject" {
					appendProxyDNSRule(cond)
				}
			}
		}

		ruleStrat := routing.EffectiveRuleStrategy()
		isDirectDefaultRule := routing.Mode == "rule" && (ruleStrat == "blacklist" || (ruleStrat == "custom" && routing.EffectiveCustomFinalOutbound() == "direct"))
		if isDirectDefaultRule {
			// Blacklist or Custom-direct-final mode: resolve unlisted/domestic domains fast via local-dns,
			// and route only proxy-listed domains to remote-dns / fakeip-dns.
			finalDNS = "local-dns"
			if ruleStrat == "blacklist" {
				blTag := routing.EffectiveBlacklistRuleSetTag()
				if ruleSetTags[blTag] {
					appendProxyDNSRule(map[string]any{"rule_set": blTag})
				}
				appendProxyDNSRule(map[string]any{"domain_suffix": ruleset.GooglePlayAllowlistDomains})
			}
		} else {
			if ruleStrat == "whitelist" && ruleSetTags[ruleset.TagGeoSiteCN] {
				rules = append(rules, map[string]any{
					"type": "logical",
					"mode": "and",
					"rules": []map[string]any{
						{"rule_set": ruleset.TagGeoSiteCN},
						{"domain_suffix": ruleset.GooglePlayAllowlistDomains, "invert": true},
					},
					"server": "local-dns",
				})
			}
			if routing.FakeIP {
				rules = append(rules, map[string]any{
					"query_type":  fakeQueryTypes,
					"server":      "fakeip-dns",
					"rewrite_ttl": 1,
				})
			}
		}
	}

	if len(bootstrapPredefined) > 0 {
		servers = append(servers, map[string]any{
			"tag":        "doh-bootstrap-dns",
			"type":       "hosts",
			"predefined": bootstrapPredefined,
		})
	}

	dnsStrategy := routing.DomainStrategy
	if !ipv6Enabled {
		dnsStrategy = "ipv4_only"
	}
	dnsDoc := map[string]any{
		"servers":  servers,
		"final":    finalDNS,
		"strategy": dnsStrategy,
	}
	if len(rules) > 0 {
		dnsDoc["rules"] = rules
	}
	return dnsDoc
}

func makeIPv4ResolveRule(match map[string]any) map[string]any {
	r := make(map[string]any, len(match)+3)
	for k, v := range match {
		r[k] = v
	}
	r["action"] = "resolve"
	r["server"] = "remote-dns"
	r["strategy"] = "ipv4_only"
	return r
}

const domainHashAlphabet = "scmpatbdflghrnoeuivkwyjqzx0123456789"

// loadBalanceAffinityDomains pins multi-domain ecosystems (Google Play / Auth & IP-check suites)
// to shard 0 under load-balance groups so linked requests never split across different exit IPs.
var loadBalanceAffinityDomains = []string{
	"google.com",
	"googleapis.com",
	"gstatic.com",
	"googleusercontent.com",
	"ggpht.com",
	"gvt1.com",
	"gvt2.com",
	"gvt3.com",
	"gvt1-cn.com",
	"gvt2-cn.com",
	"xn--ngstr-lra8j.com",
	"dl.google.com",
	"services.googleapis.cn",
	"youtube.com",
	"googlevideo.com",
	"ytimg.com",
	"ippure.com",
}

// BuildDomainHashBucketRegexes splits eTLD+1 root domains deterministically into K shards.
func BuildDomainHashBucketRegexes(shardCount int) []string {
	if shardCount <= 1 {
		return nil
	}
	if shardCount > len(domainHashAlphabet) {
		shardCount = len(domainHashAlphabet)
	}
	buckets := make([]strings.Builder, shardCount)
	for idx := 0; idx < len(domainHashAlphabet); idx++ {
		buckets[idx%shardCount].WriteByte(domainHashAlphabet[idx])
	}
	regexes := make([]string, shardCount)
	for i := 0; i < shardCount; i++ {
		regexes[i] = `(?:^|\.)[` + buckets[i].String() + `][a-z0-9-]*\.(?:(?:co|com|org|net|gov|edu|ac)\.[a-z]{2}|[a-z]{2,10})$`
	}
	return regexes
}

// DomainHashShardIndex returns the deterministic shard index a domain resolves to, or -1 if unsharded.
func DomainHashShardIndex(domain string, shardCount int) int {
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if clean == "" || shardCount <= 1 {
		return -1
	}
	regexes := BuildDomainHashBucketRegexes(shardCount)
	for i, pattern := range regexes {
		re, err := regexp.Compile(pattern)
		if err != nil {
			continue
		}
		if re.MatchString(clean) {
			return i
		}
	}
	return -1
}

func cloneRuleMap(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func wrapRuleWithInbound(inboundTag string, cond map[string]any) map[string]any {
	if len(cond) == 0 {
		return map[string]any{"inbound": []string{inboundTag}}
	}
	if cond["type"] == "logical" || cond["invert"] == true || cond["inbound"] != nil {
		return map[string]any{
			"type": "logical",
			"mode": "and",
			"rules": []map[string]any{
				{"inbound": []string{inboundTag}},
				cloneRuleMap(cond),
			},
		}
	}
	wrapped := cloneRuleMap(cond)
	wrapped["inbound"] = []string{inboundTag}
	return wrapped
}

func compileCustomRuleMatch(cr ruleset.RoutingRule, in CompileInput, ruleSetTags map[string]bool, includeInbound bool) map[string]any {
	rule := map[string]any{}
	if len(cr.Domains) > 0 {
		rule["domain"] = cr.Domains
	}
	if len(cr.DomainSuffix) > 0 {
		rule["domain_suffix"] = cr.DomainSuffix
	}
	if len(cr.DomainKeyword) > 0 {
		rule["domain_keyword"] = cr.DomainKeyword
	}
	if len(cr.DomainRegex) > 0 {
		rule["domain_regex"] = cr.DomainRegex
	}
	if len(cr.IPCIDR) > 0 {
		rule["ip_cidr"] = cr.IPCIDR
	}
	if len(cr.SourceIPCIDR) > 0 {
		rule["source_ip_cidr"] = cr.SourceIPCIDR
	}
	if cr.IPIsPrivate {
		rule["ip_is_private"] = true
	}
	if len(cr.Network) > 0 {
		rule["network"] = cr.Network
	}
	if len(cr.ProcessName) > 0 {
		rule["process_name"] = cr.ProcessName
	}
	if len(cr.ProcessPath) > 0 {
		rule["process_path"] = cr.ProcessPath
	}
	if len(cr.PackageName) > 0 {
		if in.AndroidMode && in.AndroidAppSocksPort > 0 {
			rule["auth_user"] = cr.PackageName
		} else {
			rule["package_name"] = cr.PackageName
		}
	}
	if len(cr.Port) > 0 {
		rule["port"] = cr.Port
	}
	if len(cr.PortRange) > 0 {
		rule["port_range"] = cr.PortRange
	}
	if len(cr.SourcePort) > 0 {
		rule["source_port"] = cr.SourcePort
	}
	if len(cr.Protocol) > 0 {
		rule["protocol"] = cr.Protocol
	}
	if includeInbound && len(cr.Inbound) > 0 {
		rule["inbound"] = cr.Inbound
	}
	var validRS []string
	for _, rsTag := range cr.RuleSet {
		if ruleSetTags[rsTag] {
			validRS = append(validRS, rsTag)
		}
	}
	if len(validRS) > 0 {
		rule["rule_set"] = validRS
	}
	if len(rule) == 0 {
		return nil
	}
	if cr.Invert {
		rule["invert"] = true
	}
	return rule
}

func resolveCustomRuleOutbound(rawOutbound, defaultProxyTag string, includedTags map[string]bool, nameToTag map[string]string) string {
	outTag := strings.TrimSpace(rawOutbound)
	if outTag == "" || strings.EqualFold(outTag, "proxy") {
		if defaultProxyTag != "" {
			return defaultProxyTag
		}
		return "proxy"
	}
	if strings.EqualFold(outTag, "direct") {
		return "direct"
	}
	if includedTags[outTag] {
		return outTag
	}
	if includedTags[NodeTag(outTag)] {
		return NodeTag(outTag)
	}
	if includedTags[GroupTag(outTag)] {
		return GroupTag(outTag)
	}
	if mapped, ok := nameToTag[strings.ToLower(outTag)]; ok && includedTags[mapped] {
		return mapped
	}
	if defaultProxyTag != "" {
		return defaultProxyTag
	}
	return "proxy"
}

func appendListenerScopedRoutes(
	rules *[]map[string]any,
	l *config.ListenConfig,
	target string,
	routing ruleset.RoutingProfile,
	in CompileInput,
	ruleSetTags map[string]bool,
	includedTags map[string]bool,
	nameToTag map[string]string,
	lbShards map[string][]string,
	activeTag string,
	preResolveIPv4 bool,
) {
	inTag := "in-" + l.ID
	if target == "" {
		target = "proxy"
	}
	shardTarget := target
	if target == "proxy" {
		shardTarget = activeTag
	}

	pol := l.RoutingPolicy
	if pol == nil || !pol.IsActive() {
		// Legacy behavior: dedicated exit listeners route directly to their bound exit;
		// default-proxy listeners fall through to the global routing table.
		if target != "proxy" {
			appendShardedOrDirectRoute(rules, map[string]any{
				"inbound": []string{inTag},
			}, target, target, lbShards, preResolveIPv4)
		}
		return
	}

	effMode := strings.ToLower(strings.TrimSpace(pol.Mode))
	effStrategy := pol.EffectiveRuleStrategy()
	effBLTag := pol.EffectiveBlacklistRuleSetTag()
	effCustomFinal := pol.EffectiveCustomFinalOutbound()
	effBypassLAN := pol.BypassLANEnabled()
	effBlockAds := pol.BlockAds
	effCustomRulesMode := pol.EffectiveCustomRulesMode()
	var effCustomRules []ruleset.RoutingRule

	if effMode == "inherit" {
		if target == "proxy" {
			// Default-proxy listener with "inherit" falls through directly to the global routing table
			// without duplicating global rules per inbound.
			return
		}
		effMode = strings.ToLower(strings.TrimSpace(routing.Mode))
		if effMode == "" {
			effMode = "rule"
		}
		effStrategy = routing.EffectiveRuleStrategy()
		effBLTag = routing.EffectiveBlacklistRuleSetTag()
		effCustomFinal = routing.EffectiveCustomFinalOutbound()
		effBypassLAN = routing.BypassLAN
		effBlockAds = routing.BlockAds
		if routing.CustomRulesEnabledOrDefault() {
			effCustomRules = append(effCustomRules, routing.CustomRules...)
		}
	} else if effMode == "rule" {
		switch effCustomRulesMode {
		case "inherit":
			if routing.CustomRulesEnabledOrDefault() {
				effCustomRules = append(effCustomRules, routing.CustomRules...)
			}
		case "append":
			effCustomRules = append(effCustomRules, pol.CustomRules...)
			if routing.CustomRulesEnabledOrDefault() {
				effCustomRules = append(effCustomRules, routing.CustomRules...)
			}
		case "override":
			effCustomRules = append(effCustomRules, pol.CustomRules...)
		case "off":
		}
	}

	if effMode == "direct" {
		*rules = append(*rules, map[string]any{
			"inbound":  []string{inTag},
			"outbound": "direct",
		})
		return
	}

	if effBypassLAN {
		if routing.FakeIP {
			if privCIDRs := buildFakeIPSafePrivateCIDRs(routing); len(privCIDRs) > 0 {
				*rules = append(*rules, map[string]any{
					"inbound":  []string{inTag},
					"ip_cidr":  privCIDRs,
					"outbound": "direct",
				})
			}
		} else {
			*rules = append(*rules, map[string]any{
				"inbound":       []string{inTag},
				"ip_is_private": true,
				"outbound":      "direct",
			})
		}
	}

	if effMode == "global" {
		appendShardedOrDirectRoute(rules, map[string]any{
			"inbound": []string{inTag},
		}, shardTarget, target, lbShards, preResolveIPv4)
		return
	}

	// Independent "rule" mode scoped strictly to inbound in-<l.ID>.
	if effBlockAds && ruleSetTags[ruleset.TagGeoSiteAds] {
		*rules = append(*rules, map[string]any{
			"type": "logical",
			"mode": "and",
			"rules": []map[string]any{
				{"inbound": []string{inTag}},
				{"rule_set": ruleset.TagGeoSiteAds},
				{"domain_suffix": ruleset.GooglePlayAllowlistDomains, "invert": true},
			},
			"action": "reject",
		})
	}

	for _, cr := range effCustomRules {
		if !cr.Enabled {
			continue
		}
		if len(cr.Inbound) > 0 {
			matched := false
			for _, ib := range cr.Inbound {
				if strings.TrimSpace(ib) == inTag {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		match := compileCustomRuleMatch(cr, in, ruleSetTags, false)
		if match == nil {
			continue
		}
		scoped := wrapRuleWithInbound(inTag, match)
		if cr.Outbound == "block" || cr.Outbound == "reject" {
			scoped["action"] = "reject"
			*rules = append(*rules, scoped)
			continue
		}
		outTag := resolveCustomRuleOutbound(cr.Outbound, target, includedTags, nameToTag)
		crShardTarget := outTag
		if outTag == "proxy" {
			crShardTarget = activeTag
		}
		appendShardedOrDirectRoute(rules, scoped, crShardTarget, outTag, lbShards, preResolveIPv4)
	}

	switch effStrategy {
	case "whitelist":
		var cnSets []string
		if ruleSetTags[ruleset.TagGeoSiteCN] {
			cnSets = append(cnSets, ruleset.TagGeoSiteCN)
		}
		if ruleSetTags[ruleset.TagGeoIPCN] {
			cnSets = append(cnSets, ruleset.TagGeoIPCN)
		}
		if len(cnSets) > 0 {
			*rules = append(*rules, map[string]any{
				"type": "logical",
				"mode": "and",
				"rules": []map[string]any{
					{"inbound": []string{inTag}},
					{"rule_set": cnSets},
					{"domain_suffix": ruleset.GooglePlayAllowlistDomains, "invert": true},
				},
				"outbound": "direct",
			})
		}
		appendShardedOrDirectRoute(rules, map[string]any{
			"inbound": []string{inTag},
		}, shardTarget, target, lbShards, preResolveIPv4)
	case "blacklist":
		if ruleSetTags[effBLTag] {
			appendShardedOrDirectRoute(rules, map[string]any{
				"inbound":  []string{inTag},
				"rule_set": []string{effBLTag},
			}, shardTarget, target, lbShards, preResolveIPv4)
		}
		appendShardedOrDirectRoute(rules, map[string]any{
			"inbound":       []string{inTag},
			"domain_suffix": ruleset.GooglePlayAllowlistDomains,
		}, shardTarget, target, lbShards, preResolveIPv4)
		*rules = append(*rules, map[string]any{
			"inbound":  []string{inTag},
			"outbound": "direct",
		})
	default: // "custom"
		if effCustomFinal == "direct" {
			*rules = append(*rules, map[string]any{
				"inbound":  []string{inTag},
				"outbound": "direct",
			})
		} else {
			appendShardedOrDirectRoute(rules, map[string]any{
				"inbound": []string{inTag},
			}, shardTarget, target, lbShards, preResolveIPv4)
		}
	}
}

func appendShardedOrDirectRoute(
	rules *[]map[string]any,
	baseCond map[string]any,
	shardGroupTag string,
	fallbackOutbound string,
	lbShards map[string][]string,
	preResolveIPv4 bool,
) {
	shards := lbShards[shardGroupTag]
	if len(shards) > 1 {
		if preResolveIPv4 {
			*rules = append(*rules, makeIPv4ResolveRule(baseCond))
		}
		// Keep Google ecosystem & IP-verification suites pinned to shard 0 so multi-domain
		// sessions (e.g. Google Play Points / Auth / ippure.com) never split across exit IPs.
		if len(baseCond) == 0 {
			*rules = append(*rules, map[string]any{
				"domain_suffix": loadBalanceAffinityDomains,
				"outbound":      shards[0],
			})
		} else {
			*rules = append(*rules, map[string]any{
				"type":     "logical",
				"mode":     "and",
				"rules":    []map[string]any{cloneRuleMap(baseCond), {"domain_suffix": loadBalanceAffinityDomains}},
				"outbound": shards[0],
			})
		}
		for i, rx := range BuildDomainHashBucketRegexes(len(shards)) {
			if len(baseCond) == 0 {
				*rules = append(*rules, map[string]any{
					"domain_regex": []string{rx},
					"outbound":     shards[i],
				})
			} else {
				*rules = append(*rules, map[string]any{
					"type":     "logical",
					"mode":     "and",
					"rules":    []map[string]any{cloneRuleMap(baseCond), {"domain_regex": []string{rx}}},
					"outbound": shards[i],
				})
			}
		}
		if len(baseCond) > 0 && fallbackOutbound != "" {
			fb := cloneRuleMap(baseCond)
			fb["outbound"] = fallbackOutbound
			*rules = append(*rules, fb)
		}
		return
	}

	if preResolveIPv4 && fallbackOutbound != "direct" && fallbackOutbound != BlockOutboundTag && fallbackOutbound != ruleset.TailscaleEndpointTag && fallbackOutbound != "system-tailscale-direct" {
		*rules = append(*rules, makeIPv4ResolveRule(baseCond))
	}
	if len(baseCond) > 0 && fallbackOutbound != "" {
		r := cloneRuleMap(baseCond)
		r["outbound"] = fallbackOutbound
		*rules = append(*rules, r)
	}
}

func isSafeProxyBypassIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if addr.Is4() && netip.MustParsePrefix("0.0.0.0/8").Contains(addr) {
		return false
	}
	if addr == netip.MustParseAddr("169.254.169.254") || addr == netip.MustParseAddr("100.100.100.200") || addr == netip.MustParseAddr("fd00:ec2::254") {
		return false
	}
	return true
}

func parseNodeHopPorts(hopPorts string) (ports []int, ranges []string) {
	if strings.TrimSpace(hopPorts) == "" {
		return nil, nil
	}
	seenPort := map[int]bool{}
	seenRange := map[string]bool{}
	for _, tok := range strings.Split(hopPorts, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		clean := strings.ReplaceAll(tok, "-", ":")
		if loStr, hiStr, ok := strings.Cut(clean, ":"); ok {
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 == nil && err2 == nil && lo >= 1 && hi <= 65535 && lo <= hi {
				r := fmt.Sprintf("%d:%d", lo, hi)
				if !seenRange[r] {
					seenRange[r] = true
					ranges = append(ranges, r)
				}
			}
			continue
		}
		if p, err := strconv.Atoi(clean); err == nil && p >= 1 && p <= 65535 && !seenPort[p] {
			seenPort[p] = true
			ports = append(ports, p)
		}
	}
	sort.Ints(ports)
	sort.Strings(ranges)
	return ports, ranges
}

func buildProxyNodeBypassRules(nodes []*config.Node, resolvedNodeIPs map[string][]string) (ipRules, domainRules []map[string]any) {
	ipByPort := map[int]map[string]bool{}
	domByPort := map[int]map[string]bool{}
	ipByRange := map[string]map[string]bool{}
	domByRange := map[string]map[string]bool{}

	addIPPort := func(p int, cidr string) {
		if ipByPort[p] == nil {
			ipByPort[p] = map[string]bool{}
		}
		ipByPort[p][cidr] = true
	}
	addDomPort := func(p int, dom string) {
		if domByPort[p] == nil {
			domByPort[p] = map[string]bool{}
		}
		domByPort[p][dom] = true
	}
	addIPRange := func(r, cidr string) {
		if ipByRange[r] == nil {
			ipByRange[r] = map[string]bool{}
		}
		ipByRange[r][cidr] = true
	}
	addDomRange := func(r, dom string) {
		if domByRange[r] == nil {
			domByRange[r] = map[string]bool{}
		}
		domByRange[r][dom] = true
	}

	for _, n := range nodes {
		if n == nil {
			continue
		}
		host := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n.Address)), "."), "[]")
		if host == "" {
			continue
		}
		ports := []int{}
		if n.Port >= 1 && n.Port <= 65535 {
			ports = append(ports, n.Port)
		}
		hopPorts, hopRanges := parseNodeHopPorts(n.HopPorts)
		ports = append(ports, hopPorts...)
		if len(ports) == 0 && len(hopRanges) == 0 {
			continue
		}

		var cidrs []string
		domain := ""
		if addr, err := netip.ParseAddr(host); err == nil {
			addr = addr.Unmap()
			if isSafeProxyBypassIP(addr) {
				bits := 32
				if addr.Is6() {
					bits = 128
				}
				cidrs = append(cidrs, netip.PrefixFrom(addr, bits).String())
			}
		} else {
			domain = host
			for _, rawIP := range resolvedNodeIPs[n.ID] {
				if addr, pErr := netip.ParseAddr(strings.TrimSpace(rawIP)); pErr == nil {
					addr = addr.Unmap()
					if isSafeProxyBypassIP(addr) {
						bits := 32
						if addr.Is6() {
							bits = 128
						}
						cidrs = append(cidrs, netip.PrefixFrom(addr, bits).String())
					}
				}
			}
		}

		for _, p := range ports {
			for _, c := range cidrs {
				addIPPort(p, c)
			}
			if domain != "" {
				addDomPort(p, domain)
			}
		}
		for _, r := range hopRanges {
			for _, c := range cidrs {
				addIPRange(r, c)
			}
			if domain != "" {
				addDomRange(r, domain)
			}
		}
	}

	// Coalesce ports sharing the exact same sorted ip_cidr set into one rule (cuts dozens of
	// CDN/multi-port subscription rules down to a handful of rules for faster router matching).
	type ipPortGroup struct {
		cidrs []string
		ports []int
	}
	ipGroupsByKey := map[string]*ipPortGroup{}
	var ipGroupKeys []string
	sortedPorts := make([]int, 0, len(ipByPort))
	for p := range ipByPort {
		sortedPorts = append(sortedPorts, p)
	}
	sort.Ints(sortedPorts)
	for _, p := range sortedPorts {
		cidrs := make([]string, 0, len(ipByPort[p]))
		for c := range ipByPort[p] {
			cidrs = append(cidrs, c)
		}
		sort.Strings(cidrs)
		key := strings.Join(cidrs, ",")
		grp, ok := ipGroupsByKey[key]
		if !ok {
			grp = &ipPortGroup{cidrs: cidrs}
			ipGroupsByKey[key] = grp
			ipGroupKeys = append(ipGroupKeys, key)
		}
		grp.ports = append(grp.ports, p)
	}
	sort.Strings(ipGroupKeys)
	for _, key := range ipGroupKeys {
		grp := ipGroupsByKey[key]
		sort.Ints(grp.ports)
		ipRules = append(ipRules, map[string]any{
			"ip_cidr":  grp.cidrs,
			"port":     grp.ports,
			"outbound": "direct",
		})
	}

	type ipRangeGroup struct {
		cidrs  []string
		ranges []string
	}
	ipRangeByKey := map[string]*ipRangeGroup{}
	var ipRangeKeys []string
	sortedIPRanges := make([]string, 0, len(ipByRange))
	for r := range ipByRange {
		sortedIPRanges = append(sortedIPRanges, r)
	}
	sort.Strings(sortedIPRanges)
	for _, r := range sortedIPRanges {
		cidrs := make([]string, 0, len(ipByRange[r]))
		for c := range ipByRange[r] {
			cidrs = append(cidrs, c)
		}
		sort.Strings(cidrs)
		key := strings.Join(cidrs, ",")
		grp, ok := ipRangeByKey[key]
		if !ok {
			grp = &ipRangeGroup{cidrs: cidrs}
			ipRangeByKey[key] = grp
			ipRangeKeys = append(ipRangeKeys, key)
		}
		grp.ranges = append(grp.ranges, r)
	}
	sort.Strings(ipRangeKeys)
	for _, key := range ipRangeKeys {
		grp := ipRangeByKey[key]
		sort.Strings(grp.ranges)
		ipRules = append(ipRules, map[string]any{
			"ip_cidr":    grp.cidrs,
			"port_range": grp.ranges,
			"outbound":   "direct",
		})
	}

	type domPortGroup struct {
		doms  []string
		ports []int
	}
	domGroupsByKey := map[string]*domPortGroup{}
	var domGroupKeys []string
	sortedDomPorts := make([]int, 0, len(domByPort))
	for p := range domByPort {
		sortedDomPorts = append(sortedDomPorts, p)
	}
	sort.Ints(sortedDomPorts)
	for _, p := range sortedDomPorts {
		doms := make([]string, 0, len(domByPort[p]))
		for d := range domByPort[p] {
			doms = append(doms, d)
		}
		sort.Strings(doms)
		key := strings.Join(doms, ",")
		grp, ok := domGroupsByKey[key]
		if !ok {
			grp = &domPortGroup{doms: doms}
			domGroupsByKey[key] = grp
			domGroupKeys = append(domGroupKeys, key)
		}
		grp.ports = append(grp.ports, p)
	}
	sort.Strings(domGroupKeys)
	for _, key := range domGroupKeys {
		grp := domGroupsByKey[key]
		sort.Ints(grp.ports)
		domainRules = append(domainRules, map[string]any{
			"domain":   grp.doms,
			"port":     grp.ports,
			"outbound": "direct",
		})
	}

	sortedDomRanges := make([]string, 0, len(domByRange))
	for r := range domByRange {
		sortedDomRanges = append(sortedDomRanges, r)
	}
	sort.Strings(sortedDomRanges)
	for _, r := range sortedDomRanges {
		doms := make([]string, 0, len(domByRange[r]))
		for d := range domByRange[r] {
			doms = append(doms, d)
		}
		sort.Strings(doms)
		domainRules = append(domainRules, map[string]any{
			"domain":     doms,
			"port_range": []string{r},
			"outbound":   "direct",
		})
	}
	return ipRules, domainRules
}

func collectRuleSetRefs(rules any, used map[string]bool) {
	list, ok := rules.([]map[string]any)
	if !ok {
		return
	}
	for _, r := range list {
		if rs, ok := r["rule_set"]; ok {
			switch v := rs.(type) {
			case string:
				if v != "" {
					used[v] = true
				}
			case []string:
				for _, tag := range v {
					if tag != "" {
						used[tag] = true
					}
				}
			}
		}
		if sub, ok := r["rules"]; ok {
			collectRuleSetRefs(sub, used)
		}
	}
}

// pruneUnreferencedRuleSets drops .srs entries from route.rule_set that are never referenced by
// any active dns.rules or route.rules entry, avoiding loading unused multi-MB domain tries into RAM
// on memory-constrained routers (e.g. geosite-geolocation-!cn in whitelist mode, or geosite-cn in blacklist mode).
func pruneUnreferencedRuleSets(dnsObj, routeObj map[string]any) {
	rawSets, ok := routeObj["rule_set"].([]map[string]any)
	if !ok || len(rawSets) == 0 {
		return
	}
	used := map[string]bool{}
	collectRuleSetRefs(dnsObj["rules"], used)
	collectRuleSetRefs(routeObj["rules"], used)
	if len(used) == 0 {
		delete(routeObj, "rule_set")
		return
	}
	filtered := make([]map[string]any, 0, len(rawSets))
	for _, rs := range rawSets {
		if tag, _ := rs["tag"].(string); used[tag] {
			filtered = append(filtered, rs)
		}
	}
	if len(filtered) == 0 {
		delete(routeObj, "rule_set")
		return
	}
	routeObj["rule_set"] = filtered
}

func buildFakeIPSafePrivateCIDRs(routing ruleset.RoutingProfile) []string {
	candidates := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10",
		"169.254.0.0/16",
		"127.0.0.0/8",
		"::1/128",
		"fe80::/10",
		"fd00::/8",
	}
	fakeV4, errV4 := netip.ParsePrefix(strings.TrimSpace(routing.FakeIPv4Range))
	fakeV6, errV6 := netip.ParsePrefix(strings.TrimSpace(routing.FakeIPv6Range))
	out := make([]string, 0, len(candidates))
	for _, raw := range candidates {
		pfx := netip.MustParsePrefix(raw)
		if errV4 == nil && pfx.Addr().Is4() && fakeV4.Overlaps(pfx) {
			continue
		}
		if errV6 == nil && pfx.Addr().Is6() && fakeV6.Overlaps(pfx) {
			continue
		}
		out = append(out, raw)
	}
	return out
}

func buildRoute(
	routing ruleset.RoutingProfile,
	in CompileInput,
	listeners []*config.ListenConfig,
	listenerTargets map[string]string,
	compiledRuleSets []map[string]any,
	ruleSetTags map[string]bool,
	includedTags map[string]bool,
	nameToTag map[string]string,
	lbShards map[string][]string,
	activeTag string,
	sysTS SystemTailscaleInfo,
	sysZT SystemZeroTierInfo,
	secondaryDirectRules []map[string]any,
) map[string]any {
	// Opt-in remote IPv4 pre-resolution for proxy-bound domains (default OFF so normal dials do not
	// pay an extra remote-dns round-trip before connecting).
	preResolveIPv4 := routing.PreResolveIPv4Enabled() && !routing.IPv6Enabled() && routing.Mode != "direct"
	var rules []map[string]any
	if !in.AndroidMode && in.DNSPort > 0 && in.DNSPort <= 65535 {
		rules = append(rules, map[string]any{
			"inbound": []string{"dns-in"},
			"action":  "hijack-dns",
		})
	}
	if routing.HijackDNSEnabled() {
		rules = append(rules, map[string]any{"port": 53, "action": "hijack-dns"})
	}
	// Always block cloud instance metadata service (IMDS) probes across all routing modes (including direct).
	rules = append(rules, map[string]any{
		"ip_cidr": []string{"169.254.169.254/32", "100.100.100.200/32", "fd00:ec2::254/128"},
		"action":  "reject",
	})
	// Prevent loopback / unspecified / link-local / IMDS SSRF pivoting via proxy inbounds
	// (including mixed-in, router tproxy-in/tun-in, and LAN multi-listeners).
	var proxyGuardInbounds []string
	isLoopbackListen := func(addr string) bool {
		h := strings.ToLower(strings.Trim(strings.TrimSpace(addr), "[]"))
		return h == "" || h == "127.0.0.1" || h == "localhost" || h == "::1"
	}
	if in.MixedPort > 0 {
		proxyGuardInbounds = append(proxyGuardInbounds, "mixed-in")
	}
	if !in.AndroidMode && !in.EnableTUN && strings.TrimSpace(in.RouterTUNStack) != "" {
		proxyGuardInbounds = append(proxyGuardInbounds, "tun-in")
	} else if !in.AndroidMode && in.TProxyPort > 0 && in.TProxyPort <= 65535 {
		proxyGuardInbounds = append(proxyGuardInbounds, "tproxy-in")
	}
	for _, l := range listeners {
		if l == nil || !l.Enabled || l.Port < 1 || l.Port > 65535 {
			continue
		}
		addr := strings.Trim(strings.TrimSpace(l.Address), "[]")
		if l.AllowLAN || !isLoopbackListen(addr) {
			proxyGuardInbounds = append(proxyGuardInbounds, "in-"+l.ID)
		}
	}
	if len(proxyGuardInbounds) > 0 {
		rules = append(rules, map[string]any{
			"inbound": proxyGuardInbounds,
			"ip_cidr": []string{
				"127.0.0.0/8",
				"::1/128",
				"0.0.0.0/8",
				"::/128",
				"169.254.0.0/16",
				"fe80::/10",
				"::ffff:127.0.0.0/104",
				"::ffff:0.0.0.0/104",
				"::ffff:169.254.0.0/112",
			},
			"action": "reject",
		})
	}
	// Anti-nesting proxy-node IP bypass runs BEFORE sniff (strictly after DNS hijack & IMDS/SSRF guards)
	// so LAN clients running local proxies never pay sniff latency or have REALITY fake SNIs misrouted.
	var proxyNodeDomainBypass []map[string]any
	if routing.BypassProxyNodes && routing.Mode != "direct" {
		ipBypass, domBypass := buildProxyNodeBypassRules(in.Nodes, in.ResolvedNodeIPs)
		if len(ipBypass) > 0 {
			rules = append(rules, ipBypass...)
		}
		proxyNodeDomainBypass = domBypass
	}
	// Cap sniff wait at 100ms (down from 300ms default) so opaque/server-speaks-first protocols
	// (SSH, Shadowsocks, games, databases) do not stall while TLS/HTTP/QUIC first packets sniff in <1ms.
	rules = append(rules, map[string]any{"action": "sniff", "timeout": "100ms"})
	if routing.HijackDNSEnabled() {
		rules = append(rules, map[string]any{"protocol": "dns", "action": "hijack-dns"})
	}
	// Dedicated multi-inbound listener bindings & independent per-listener routing policies
	// run BEFORE global rules (after security/sniff guards) so each listener port can isolate
	// its own target exit and whitelist/blacklist/adblock/custom-rule policy.
	for _, l := range listeners {
		if l == nil || !l.Enabled {
			continue
		}
		appendListenerScopedRoutes(
			&rules,
			l,
			listenerTargets[l.ID],
			routing,
			in,
			ruleSetTags,
			includedTags,
			nameToTag,
			lbShards,
			activeTag,
			preResolveIPv4,
		)
	}
	// Route Tailscale CGNAT/ULA subnets, user-declared Tailnet subnets, and MagicDNS domains
	// to tailscale-ep BEFORE Direct, Global, and BypassLAN so Tailscale stays reachable in all modes.
	if in.Tailscale != nil && in.Tailscale.Enabled {
		rules = append(rules, map[string]any{
			"ip_cidr":  in.Tailscale.EffectiveSubnets(),
			"outbound": ruleset.TailscaleEndpointTag,
		})
		if in.Tailscale.MagicDNS {
			rules = append(rules, map[string]any{
				"domain_suffix": in.Tailscale.EffectiveDomains(),
				"outbound":      ruleset.TailscaleEndpointTag,
			})
		}
	} else if !in.AndroidMode && routing.BypassSystemTailscaleEnabled() {
		// Bypass external host system Tailscale (tailscale0 / utun) networks & table-52 advertised subnets in all modes,
		// binding directly to the detected Tailscale interface when available.
		sysTSTarget := "direct"
		if includedTags["system-tailscale-direct"] {
			sysTSTarget = "system-tailscale-direct"
		}
		rules = append(rules, map[string]any{
			"ip_cidr":  sysTS.EffectiveBypassSubnets(),
			"outbound": sysTSTarget,
		})
		if sysTS.Detected && sysTS.MagicDNSActive {
			rules = append(rules, map[string]any{
				"domain_suffix": sysTS.EffectiveSearchDomains(),
				"outbound":      sysTSTarget,
			})
		}
	}

	if len(secondaryDirectRules) > 0 {
		// Pin directly connected subnets of secondary physical NICs and ZeroTier/mesh adapters
		// to their own bind_interface direct outbounds BEFORE clash_mode:Direct and BypassLAN
		// so pinning route.default_interface never breaks local secondary-LAN reachability.
		rules = append(rules, secondaryDirectRules...)
	}
	if !in.AndroidMode && sysZT.Detected && len(sysZT.Subnets) > 0 {
		// Ensure ZeroTier virtual subnets and managed routes (including non-RFC1918 and IPv6
		// 6PLANE/RFC4193 ranges) always bypass proxy even on single-NIC hosts or Global mode.
		rules = append(rules, map[string]any{
			"ip_cidr":  sysZT.Subnets,
			"outbound": "direct",
		})
	}

	// Anti-nesting proxy-node domain bypass (after sniff so domain metadata is available).
	if len(proxyNodeDomainBypass) > 0 {
		rules = append(rules, proxyNodeDomainBypass...)
	}

	rules = append(rules, map[string]any{"clash_mode": "Direct", "outbound": "direct"})

	if routing.BypassLAN {
		if routing.FakeIP {
			// Avoid sing-box ip_is_private overlapping configured FakeIP IPv4/IPv6 ranges.
			if privCIDRs := buildFakeIPSafePrivateCIDRs(routing); len(privCIDRs) > 0 {
				rules = append(rules, map[string]any{
					"ip_cidr":  privCIDRs,
					"outbound": "direct",
				})
			}
		} else {
			rules = append(rules, map[string]any{"ip_is_private": true, "outbound": "direct"})
		}
	}
	routerTransparentActive := !in.AndroidMode && (in.TProxyPort > 0 || strings.TrimSpace(in.RouterTUNStack) != "")
	if !routing.IPv6Enabled() && routing.Mode != "direct" && (in.AndroidMode || in.EnableTUN || routerTransparentActive) {
		// Reject global IPv6 destinations BEFORE WebRTC rules so IPv6 STUN/TURN never leaks or dials out
		// when IPv6 is disabled while Tailscale ULA remains reachable.
		rules = append(rules, map[string]any{
			"ip_cidr": []string{"2000::/3"},
			"action":  "reject",
		})
	}

	if routing.Mode != "direct" {
		if !in.AndroidMode {
			// Exempt external mesh VPN P2P/STUN/WireGuard/VL1 UDP transport directly BEFORE WebRTC and Global rules
			// so auto_redirect output_udp_icmp never proxies Tailscale (UDP 41641/STUN) or ZeroTier (UDP 9993/STUN).
			// Omit process_name rules on router transparent mode so sing-box does not activate Linux SOCK_DIAG + /proc
			// process scanning on every forwarded LAN connection and dns-in query.
			if (in.Tailscale == nil || !in.Tailscale.Enabled) && routing.BypassSystemTailscaleEnabled() {
				if !routerTransparentActive {
					rules = append(rules, map[string]any{
						"process_name": []string{"tailscaled", "tailscaled.exe", "IPNExtension"},
						"network":      []string{"udp"},
						"outbound":     "direct",
					})
				}
				rules = append(rules,
					map[string]any{
						"network":  []string{"udp"},
						"port":     []int{41641},
						"outbound": "direct",
					},
					map[string]any{
						"network":     []string{"udp"},
						"source_port": []int{41641},
						"outbound":    "direct",
					},
				)
			}
			if !routerTransparentActive {
				rules = append(rules, map[string]any{
					"process_name": []string{"zerotier-one", "zerotier-one_x64.exe"},
					"network":      []string{"udp"},
					"outbound":     "direct",
				})
			}
			rules = append(rules,
				map[string]any{
					"network":  []string{"udp"},
					"port":     []int{9993},
					"outbound": "direct",
				},
				map[string]any{
					"network":     []string{"udp"},
					"source_port": []int{9993},
					"outbound":    "direct",
				},
			)
		}
		switch routing.WebRTCMode {
		case "block":
			if routing.WebRTCExemptP2P {
				// Block browser WebRTC STUN/TURN while exempting UDP 3478/5349 for P2P mesh VPNs and native VoIP.
				rules = append(rules,
					map[string]any{
						"type": "logical",
						"mode": "and",
						"rules": []map[string]any{
							{"protocol": []string{"stun"}},
							{"network": []string{"udp"}, "port": []int{3478, 5349}, "invert": true},
						},
						"action": "reject",
					},
					map[string]any{"domain_keyword": []string{"stun."}, "action": "reject"},
					map[string]any{"domain_regex": []string{`(^|\.)turn\.`}, "action": "reject"},
					map[string]any{"network": []string{"udp"}, "port": []int{19302, 19305, 19306, 19307}, "action": "reject"},
					map[string]any{"network": []string{"tcp"}, "port": []int{3478, 5349}, "action": "reject"},
				)
			} else {
				rules = append(rules,
					map[string]any{"protocol": []string{"stun"}, "action": "reject"},
					map[string]any{"domain_keyword": []string{"stun."}, "action": "reject"},
					map[string]any{"domain_regex": []string{`(^|\.)turn\.`}, "action": "reject"},
					map[string]any{"network": []string{"udp"}, "port": []int{3478, 5349, 19302, 19305, 19306, 19307}, "action": "reject"},
					map[string]any{"network": []string{"tcp"}, "port": []int{3478, 5349}, "action": "reject"},
				)
			}
		case "proxy":
			webrtcOutbound := "proxy"
			if shards := lbShards[activeTag]; len(shards) > 1 {
				// Pin WebRTC STUN/TURN traffic to shard 0 so the reflexive UDP/TCP IP matches HTTP affinity checks.
				webrtcOutbound = shards[0]
			}
			if preResolveIPv4 {
				rules = append(rules,
					makeIPv4ResolveRule(map[string]any{"domain_keyword": []string{"stun."}}),
					makeIPv4ResolveRule(map[string]any{"domain_regex": []string{`(^|\.)turn\.`}}),
				)
			}
			rules = append(rules,
				map[string]any{"protocol": []string{"stun"}, "outbound": webrtcOutbound},
				map[string]any{"domain_keyword": []string{"stun."}, "outbound": webrtcOutbound},
				map[string]any{"domain_regex": []string{`(^|\.)turn\.`}, "outbound": webrtcOutbound},
				map[string]any{"network": []string{"udp"}, "port": []int{3478, 5349, 19302, 19305, 19306, 19307}, "outbound": webrtcOutbound},
				map[string]any{"network": []string{"tcp"}, "port": []int{3478, 5349}, "outbound": webrtcOutbound},
			)
		}
	}

	appendShardedOrDirectRoute(&rules, map[string]any{"clash_mode": "Global"}, activeTag, "proxy", lbShards, preResolveIPv4)
	if routing.BlockAds && routing.Mode != "direct" && ruleSetTags[ruleset.TagGeoSiteAds] {
		// Exclude Google Play Store / Play Points / Play Billing / APK CDN domains from ad rejection
		// without shadowing downstream user custom rules.
		rules = append(rules, map[string]any{
			"type": "logical",
			"mode": "and",
			"rules": []map[string]any{
				{"rule_set": ruleset.TagGeoSiteAds},
				{"domain_suffix": ruleset.GooglePlayAllowlistDomains, "invert": true},
			},
			"action": "reject",
		})
	}

	if routing.CustomRulesEnabledOrDefault() {
		for _, cr := range routing.CustomRules {
			if !cr.Enabled {
				continue
			}
			rule := map[string]any{}
			if len(cr.Domains) > 0 {
				rule["domain"] = cr.Domains
			}
			if len(cr.DomainSuffix) > 0 {
				rule["domain_suffix"] = cr.DomainSuffix
			}
			if len(cr.DomainKeyword) > 0 {
				rule["domain_keyword"] = cr.DomainKeyword
			}
			if len(cr.DomainRegex) > 0 {
				rule["domain_regex"] = cr.DomainRegex
			}
			if len(cr.IPCIDR) > 0 {
				rule["ip_cidr"] = cr.IPCIDR
			}
			if len(cr.SourceIPCIDR) > 0 {
				rule["source_ip_cidr"] = cr.SourceIPCIDR
			}
			if cr.IPIsPrivate {
				rule["ip_is_private"] = true
			}
			if len(cr.Network) > 0 {
				rule["network"] = cr.Network
			}
			if len(cr.ProcessName) > 0 {
				rule["process_name"] = cr.ProcessName
			}
			if len(cr.ProcessPath) > 0 {
				rule["process_path"] = cr.ProcessPath
			}
			if len(cr.PackageName) > 0 {
				if in.AndroidMode && in.AndroidAppSocksPort > 0 {
					// On unrooted Android, tun2socks resolves the real UID/package via ConnectivityManager
					// and authenticates into android-app-in using the package name as SOCKS5 auth_user.
					rule["auth_user"] = cr.PackageName
				} else {
					rule["package_name"] = cr.PackageName
				}
			}
			if len(cr.Port) > 0 {
				rule["port"] = cr.Port
			}
			if len(cr.PortRange) > 0 {
				rule["port_range"] = cr.PortRange
			}
			if len(cr.SourcePort) > 0 {
				rule["source_port"] = cr.SourcePort
			}
			if len(cr.Protocol) > 0 {
				rule["protocol"] = cr.Protocol
			}
			if len(cr.Inbound) > 0 {
				rule["inbound"] = cr.Inbound
			}
			var validRS []string
			for _, rsTag := range cr.RuleSet {
				if ruleSetTags[rsTag] {
					validRS = append(validRS, rsTag)
				}
			}
			if len(validRS) > 0 {
				rule["rule_set"] = validRS
			}
			if len(rule) == 0 {
				continue
			}
			if cr.Invert {
				rule["invert"] = true
			}
			if cr.Outbound == "block" || cr.Outbound == "reject" {
				rule["action"] = "reject"
				rules = append(rules, rule)
			} else {
				outTag := cr.Outbound
				if !includedTags[outTag] {
					if includedTags[NodeTag(outTag)] {
						outTag = NodeTag(outTag)
					} else if includedTags[GroupTag(outTag)] {
						outTag = GroupTag(outTag)
					} else if mapped, ok := nameToTag[strings.ToLower(strings.TrimSpace(outTag))]; ok && includedTags[mapped] {
						outTag = mapped
					} else {
						outTag = "proxy"
					}
				}
				shardTarget := outTag
				if outTag == "proxy" {
					shardTarget = activeTag
				}
				appendShardedOrDirectRoute(&rules, rule, shardTarget, outTag, lbShards, preResolveIPv4)
			}
		}
	}

	finalOutbound := "proxy"
	if in.Tailscale != nil && in.Tailscale.Enabled && strings.TrimSpace(in.Tailscale.ExitNode) != "" && in.Tailscale.ExitNodeRouteAll && includedTags[ruleset.TailscaleEndpointTag] {
		finalOutbound = ruleset.TailscaleEndpointTag
	}
	if routing.Mode == "direct" {
		finalOutbound = "direct"
	} else if routing.Mode == "rule" {
		switch routing.EffectiveRuleStrategy() {
		case "whitelist":
			var cnSets []string
			if ruleSetTags[ruleset.TagGeoSiteCN] {
				cnSets = append(cnSets, ruleset.TagGeoSiteCN)
			}
			if ruleSetTags[ruleset.TagGeoIPCN] {
				cnSets = append(cnSets, ruleset.TagGeoIPCN)
			}
			if len(cnSets) > 0 {
				// Exempt Google Play Store & APK download CDN domains (included in geosite-cn)
				// from China direct bypass so Android Play downloads do not stall on China CDN /
				// local DNS, while keeping user custom rules above free to override.
				rules = append(rules, map[string]any{
					"type": "logical",
					"mode": "and",
					"rules": []map[string]any{
						{"rule_set": cnSets},
						{"domain_suffix": ruleset.GooglePlayAllowlistDomains, "invert": true},
					},
					"outbound": "direct",
				})
			}
			if preResolveIPv4 && finalOutbound == "proxy" {
				rules = append(rules, makeIPv4ResolveRule(nil))
			}
			if finalOutbound == "proxy" && len(lbShards[activeTag]) > 1 {
				appendShardedOrDirectRoute(&rules, nil, activeTag, "", lbShards, false)
			}
		case "blacklist":
			blTag := routing.EffectiveBlacklistRuleSetTag()
			if ruleSetTags[blTag] {
				appendShardedOrDirectRoute(&rules, map[string]any{
					"rule_set": []string{blTag},
				}, activeTag, finalOutbound, lbShards, preResolveIPv4)
			}
			appendShardedOrDirectRoute(&rules, map[string]any{
				"domain_suffix": ruleset.GooglePlayAllowlistDomains,
			}, activeTag, finalOutbound, lbShards, preResolveIPv4)
			finalOutbound = "direct"
		default: // "custom"
			if routing.EffectiveCustomFinalOutbound() == "direct" {
				finalOutbound = "direct"
			} else {
				if preResolveIPv4 && finalOutbound == "proxy" {
					rules = append(rules, makeIPv4ResolveRule(nil))
				}
				if finalOutbound == "proxy" && len(lbShards[activeTag]) > 1 {
					appendShardedOrDirectRoute(&rules, nil, activeTag, "", lbShards, false)
				}
			}
		}
	} else {
		// Global mode
		if preResolveIPv4 && finalOutbound == "proxy" {
			rules = append(rules, makeIPv4ResolveRule(nil))
		}
		if finalOutbound == "proxy" && len(lbShards[activeTag]) > 1 {
			appendShardedOrDirectRoute(&rules, nil, activeTag, "", lbShards, false)
		}
	}

	var defaultDomainResolver any = "local-dns"
	if !routing.IPv6Enabled() {
		// Force ipv4_only on default_domain_resolver when IPv6 is disabled so sing-box itself never
		// resolves AAAA records directly against local-dns (bypassing dns.rules) and fails dialing
		// IPv6 over an IPv4-only primary interface when another host NIC advertises IPv6.
		defaultDomainResolver = map[string]any{
			"server":   "local-dns",
			"strategy": "ipv4_only",
		}
	}
	routeDoc := map[string]any{
		"rules":                   rules,
		"final":                   finalOutbound,
		"default_domain_resolver": defaultDomainResolver,
	}
	if !in.AndroidMode {
		if iface := strings.TrimSpace(in.DefaultInterface); iface != "" {
			routeDoc["default_interface"] = iface
		} else {
			routeDoc["auto_detect_interface"] = true
		}
	}
	// Do NOT set override_android_vpn on non-root Android VpnService: sing-box would
	// pick the VPN's own tun0 routing table as its default outbound interface and loop!
	pureDesktopLinuxTUN := in.EnableTUN && !in.AndroidMode && runtime.GOOS == "linux" && in.TProxyPort == 0 && strings.TrimSpace(in.RouterTUNStack) == ""
	if in.DefaultMark != 0 && !pureDesktopLinuxTUN {
		routeDoc["default_mark"] = fmt.Sprintf("0x%x", in.DefaultMark)
	}
	if len(compiledRuleSets) > 0 {
		routeDoc["rule_set"] = compiledRuleSets
	}
	return routeDoc
}

func compileWireGuardEndpoint(n *config.Node, tag, protectPath, connectTimeout string) (map[string]any, error) {
	pk := n.PeerPublicKey
	if pk == "" {
		pk = n.PublicKey
	}
	addrs := n.LocalAddresses
	if len(addrs) == 0 {
		addrs = []string{"10.0.0.2/32"}
	}
	mtu := n.MTU
	if mtu <= 0 {
		mtu = 1408
	}
	peer := map[string]any{
		"address":     n.Address,
		"port":        n.Port,
		"public_key":  pk,
		"allowed_ips": []string{"0.0.0.0/0", "::/0"},
	}
	if n.PreSharedKey != "" {
		peer["pre_shared_key"] = n.PreSharedKey
	}
	if len(n.Reserved) == 3 {
		peer["reserved"] = []int{int(n.Reserved[0]), int(n.Reserved[1]), int(n.Reserved[2])}
	}
	ep := map[string]any{
		"type":        "wireguard",
		"tag":         tag,
		"address":     addrs,
		"private_key": n.PrivateKey,
		"mtu":         mtu,
		"peers":       []map[string]any{peer},
	}
	if connectTimeout != "" {
		ep["connect_timeout"] = connectTimeout
	}
	if protectPath != "" {
		ep["protect_path"] = protectPath
	}
	return ep, nil
}

func buildTLSBlock(n *config.Node, forceTLS bool) map[string]any {
	sec := strings.ToLower(strings.TrimSpace(n.Security))
	if !forceTLS && sec != "tls" && sec != "reality" {
		return nil
	}
	tls := map[string]any{
		"enabled": true,
	}
	if strings.TrimSpace(n.Sni) != "" {
		tls["server_name"] = strings.TrimSpace(n.Sni)
	} else if strings.TrimSpace(n.Host) != "" {
		tls["server_name"] = strings.TrimSpace(n.Host)
	} else if strings.TrimSpace(n.Address) != "" {
		tls["server_name"] = strings.TrimSpace(n.Address)
	}
	if n.AllowInsecure {
		tls["insecure"] = true
	}
	if len(n.ALPN) > 0 {
		tls["alpn"] = n.ALPN
	}
	fp := strings.TrimSpace(n.Fingerprint)
	disableUTLS := strings.EqualFold(fp, "none") || strings.EqualFold(fp, "off")
	if fp == "" {
		fp = "chrome"
	}
	if sec == "reality" {
		if disableUTLS {
			fp = "chrome"
		}
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		tls["reality"] = map[string]any{
			"enabled":    true,
			"public_key": n.PublicKey,
			"short_id":   n.ShortID,
		}
	} else if !disableUTLS && n.Protocol != config.ProtocolHysteria2 && n.Protocol != config.ProtocolTUIC {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
	}
	return tls
}

func buildTransportBlock(n *config.Node) map[string]any {
	netType := strings.ToLower(strings.TrimSpace(n.Network))
	switch netType {
	case "ws":
		tr := map[string]any{
			"type": "ws",
		}
		if n.Path != "" {
			tr["path"] = n.Path
		}
		if len(n.WSHeaders) > 0 {
			tr["headers"] = n.WSHeaders
		} else if n.Host != "" {
			tr["headers"] = map[string]string{"Host": n.Host}
		}
		if n.EarlyData > 0 {
			tr["max_early_data"] = n.EarlyData
		}
		if n.EarlyDataHeader != "" {
			tr["early_data_header_name"] = n.EarlyDataHeader
		}
		return tr
	case "grpc":
		return map[string]any{
			"type":         "grpc",
			"service_name": n.ServiceName,
		}
	case "http", "h2":
		tr := map[string]any{
			"type": "http",
		}
		if n.Path != "" {
			tr["path"] = n.Path
		}
		if n.Host != "" {
			tr["host"] = []string{n.Host}
		}
		return tr
	case "httpupgrade":
		tr := map[string]any{
			"type": "httpupgrade",
		}
		if n.Path != "" {
			tr["path"] = n.Path
		}
		if n.Host != "" {
			tr["host"] = n.Host
		}
		return tr
	default:
		return nil
	}
}

func compileOutbound(n *config.Node, tag, protectPath string, androidMode bool, connectTimeout string) (map[string]any, error) {
	ob := map[string]any{
		"type":        string(n.Protocol),
		"tag":         tag,
		"server":      n.Address,
		"server_port": n.Port,
	}
	if connectTimeout != "" {
		ob["connect_timeout"] = connectTimeout
	}
	if protectPath != "" {
		ob["protect_path"] = protectPath
	}

	switch n.Protocol {
	case config.ProtocolVLESS:
		ob["uuid"] = n.UUID
		if n.Flow != "" {
			ob["flow"] = n.Flow
		}
		if tls := buildTLSBlock(n, false); tls != nil {
			ob["tls"] = tls
		}
		if tr := buildTransportBlock(n); tr != nil {
			ob["transport"] = tr
		}

	case config.ProtocolVMess:
		ob["uuid"] = n.UUID
		sec := n.Cipher
		if sec == "" {
			sec = "auto"
		}
		ob["security"] = sec
		ob["alter_id"] = n.AlterID
		if tls := buildTLSBlock(n, false); tls != nil {
			ob["tls"] = tls
		}
		if tr := buildTransportBlock(n); tr != nil {
			ob["transport"] = tr
		}

	case config.ProtocolTrojan:
		ob["password"] = n.Password
		if tls := buildTLSBlock(n, true); tls != nil {
			ob["tls"] = tls
		}
		if tr := buildTransportBlock(n); tr != nil {
			ob["transport"] = tr
		}

	case config.ProtocolShadowsocks:
		method := n.Method
		if method == "" {
			method = n.Security
		}
		ob["method"] = method
		ob["password"] = n.Password
		if n.UoT {
			ob["udp_over_tcp"] = true
		}

	case config.ProtocolHysteria2:
		ob["password"] = n.Password
		if n.UpMbps > 0 {
			ob["up_mbps"] = n.UpMbps
		}
		if n.DownMbps > 0 {
			ob["down_mbps"] = n.DownMbps
		}
		if n.ObfsType != "" && n.ObfsPassword != "" {
			ob["obfs"] = map[string]any{
				"type":     n.ObfsType,
				"password": n.ObfsPassword,
			}
		}
		if n.HopPorts != "" {
			hopPorts, hopRanges := parseNodeHopPorts(n.HopPorts)
			var serverPorts []string
			for _, p := range hopPorts {
				serverPorts = append(serverPorts, fmt.Sprintf("%d:%d", p, p))
			}
			serverPorts = append(serverPorts, hopRanges...)
			if len(serverPorts) > 0 {
				ob["server_ports"] = serverPorts
			}
		}
		if n.HopInterval != "" {
			ob["hop_interval"] = n.HopInterval
		}
		if tls := buildTLSBlock(n, true); tls != nil {
			ob["tls"] = tls
		}

	case config.ProtocolTUIC:
		ob["uuid"] = n.UUID
		ob["password"] = n.Password
		if n.CongestionControl != "" {
			ob["congestion_control"] = n.CongestionControl
		}
		if n.UDPRelayMode != "" {
			ob["udp_relay_mode"] = n.UDPRelayMode
		}
		if n.ZeroRTTHandshake {
			ob["zero_rtt_handshake"] = true
		}
		if androidMode {
			// Clamp TUIC heartbeat on Android to >= 30s to avoid waking cellular radios every 10s.
			hb := strings.TrimSpace(n.Heartbeat)
			if d, err := time.ParseDuration(hb); err != nil || d < 30*time.Second {
				ob["heartbeat"] = "30s"
			} else {
				ob["heartbeat"] = hb
			}
		} else if strings.TrimSpace(n.Heartbeat) != "" {
			ob["heartbeat"] = strings.TrimSpace(n.Heartbeat)
		}
		if tls := buildTLSBlock(n, true); tls != nil {
			ob["tls"] = tls
		}

	case config.ProtocolAnyTLS:
		ob["password"] = n.Password
		if androidMode {
			// Converge AnyTLS idle session pool on Android (cap at 1 idle tunnel, check >= 60s)
			// so battery-powered devices do not hold 5 persistent idle TLS connections.
			checkIv := strings.TrimSpace(n.IdleSessionCheckInterval)
			if d, err := time.ParseDuration(checkIv); err != nil || d < 60*time.Second {
				ob["idle_session_check_interval"] = "60s"
			} else {
				ob["idle_session_check_interval"] = checkIv
			}
			if n.IdleSessionTimeout != "" {
				ob["idle_session_timeout"] = n.IdleSessionTimeout
			}
			if n.MinIdleSession > 0 {
				minIdle := n.MinIdleSession
				if minIdle > 1 {
					minIdle = 1
				}
				ob["min_idle_session"] = minIdle
			}
		} else {
			if n.IdleSessionCheckInterval != "" {
				ob["idle_session_check_interval"] = n.IdleSessionCheckInterval
			}
			if n.IdleSessionTimeout != "" {
				ob["idle_session_timeout"] = n.IdleSessionTimeout
			}
			if n.MinIdleSession > 0 {
				ob["min_idle_session"] = n.MinIdleSession
			}
		}
		if tls := buildTLSBlock(n, true); tls != nil {
			ob["tls"] = tls
		}

	case config.ProtocolNaive:
		if n.Username != "" {
			ob["username"] = n.Username
		}
		if n.Password != "" {
			ob["password"] = n.Password
		}
		if n.NaiveQuic {
			ob["quic"] = true
		}
		if len(n.ExtraHeaders) > 0 {
			ob["extra_headers"] = n.ExtraHeaders
		}
		if tls := buildTLSBlock(n, true); tls != nil {
			ob["tls"] = tls
		}

	case config.ProtocolSocks:
		ob["version"] = "5"
		if n.Username != "" {
			ob["username"] = n.Username
		}
		if n.Password != "" {
			ob["password"] = n.Password
		}

	case config.ProtocolHTTP:
		if n.Username != "" {
			ob["username"] = n.Username
		}
		if n.Password != "" {
			ob["password"] = n.Password
		}
		if tls := buildTLSBlock(n, false); tls != nil {
			ob["tls"] = tls
		}

	default:
		return nil, fmt.Errorf("unsupported outbound protocol %q", n.Protocol)
	}
	return ob, nil
}
