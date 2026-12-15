// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/CRACKRAMMER/PrismRay/backend/internal/auth"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/orchestrator"
	sbcfg "github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/storage"
)

const (
	defaultSpeedDownURL      = "https://speed.cloudflare.com/__down?bytes=10000000"
	defaultSpeedUpURL        = "https://speed.cloudflare.com/__up"
	defaultHighLatencyMS     = 800
	defaultConnectTimeoutSec = 5
)

// HealthSettings configures background connectivity monitoring, probing URLs, and group priority failover.
type HealthSettings struct {
	URL                   string `json:"url"`
	SpeedDownURL          string `json:"speed_down_url"`
	SpeedUpURL            string `json:"speed_up_url"`
	IntervalSeconds       int    `json:"interval_seconds"`
	ConnectTimeoutSeconds int    `json:"connect_timeout_seconds"`
	ToleranceMS           int    `json:"tolerance_ms"`
	HighLatencyMS         int    `json:"high_latency_ms"`
	PriorityRule          string `json:"priority_rule"` // "latency_first" | "speed_first"
	Failover              bool   `json:"failover"`
	Recover               bool   `json:"recover"`
}

func normalizePriorityRule(raw string) string {
	switch stringsTrim(raw) {
	case "speed_first":
		return "speed_first"
	default:
		return "latency_first"
	}
}

func (s *Server) healthSettings() (HealthSettings, error) {
	v := HealthSettings{
		URL:                   defaultProbeURL,
		SpeedDownURL:          defaultSpeedDownURL,
		SpeedUpURL:            defaultSpeedUpURL,
		IntervalSeconds:       120,
		ConnectTimeoutSeconds: defaultConnectTimeoutSec,
		ToleranceMS:           50,
		HighLatencyMS:         defaultHighLatencyMS,
		PriorityRule:          "latency_first",
		Failover:              true,
		Recover:               true,
	}
	if s.store == nil {
		return v, nil
	}
	found, err := s.store.GetSetting("health.settings", &v)
	if err != nil {
		return v, err
	}
	if found && v.IntervalSeconds < 15 {
		v.IntervalSeconds = 120
	}
	if v.ConnectTimeoutSeconds < 2 || v.ConnectTimeoutSeconds > 15 {
		v.ConnectTimeoutSeconds = defaultConnectTimeoutSec
	}
	if stringsTrim(v.URL) == "" {
		v.URL = defaultProbeURL
	}
	if stringsTrim(v.SpeedDownURL) == "" {
		v.SpeedDownURL = defaultSpeedDownURL
	}
	if stringsTrim(v.SpeedUpURL) == "" {
		v.SpeedUpURL = defaultSpeedUpURL
	}
	if v.ToleranceMS <= 0 {
		v.ToleranceMS = 50
	}
	if v.HighLatencyMS < 100 || v.HighLatencyMS > 10000 {
		v.HighLatencyMS = defaultHighLatencyMS
	}
	v.PriorityRule = normalizePriorityRule(v.PriorityRule)
	return v, nil
}

func stringsTrim(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t' || s[0] == '\n') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t' || s[len(s)-1] == '\n') {
		s = s[:len(s)-1]
	}
	return s
}

func (s *Server) handleHealthSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		v, err := s.healthSettings()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, v)
		return
	}
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var v HealthSettings
	if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	cleanURL, err := validateHTTPSProbeURL(v.URL)
	if err != nil || v.IntervalSeconds < 15 {
		http.Error(w, "需要 HTTPS 测试地址，检测间隔至少 15 秒", http.StatusBadRequest)
		return
	}
	downURL, err := validateOptionalHTTPSURL(v.SpeedDownURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	upURL, err := validateOptionalHTTPSURL(v.SpeedUpURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	v.URL = cleanURL
	if downURL != "" {
		v.SpeedDownURL = downURL
	} else {
		v.SpeedDownURL = defaultSpeedDownURL
	}
	if upURL != "" {
		v.SpeedUpURL = upURL
	} else {
		v.SpeedUpURL = defaultSpeedUpURL
	}
	if v.ConnectTimeoutSeconds == 0 {
		v.ConnectTimeoutSeconds = defaultConnectTimeoutSec
	} else if v.ConnectTimeoutSeconds < 2 {
		v.ConnectTimeoutSeconds = 2
	} else if v.ConnectTimeoutSeconds > 15 {
		v.ConnectTimeoutSeconds = 15
	}
	if v.ToleranceMS < 0 {
		v.ToleranceMS = 50
	}
	if v.HighLatencyMS == 0 {
		v.HighLatencyMS = defaultHighLatencyMS
	} else if v.HighLatencyMS < 100 {
		v.HighLatencyMS = 100
	} else if v.HighLatencyMS > 10000 {
		v.HighLatencyMS = 10000
	}
	v.PriorityRule = normalizePriorityRule(v.PriorityRule)
	prev, _ := s.healthSettings()
	if err := s.store.PutSetting("health.settings", v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Reconcile running core when compiled outbound/urltest parameters changed.
	if s.ensureOrchestrator().Status().Running &&
		(prev.URL != v.URL || prev.ConnectTimeoutSeconds != v.ConnectTimeoutSeconds || prev.HighLatencyMS != v.HighLatencyMS) {
		s.opMu.Lock()
		if s.ensureOrchestrator().Status().Running {
			rs := s.runtimeState()
			_, _ = s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
		}
		s.opMu.Unlock()
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) activate(n *config.Node) error {
	if n == nil {
		return fmt.Errorf("node is nil")
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	_, err := s.reconcileRuntime(context.Background(), n.ID, "", s.runtimeState().tunEnabled)
	return err
}

func baseNodeIDFromTag(tag string) string {
	nodeID := strings.TrimPrefix(strings.TrimSpace(tag), "node-")
	if idx := strings.Index(nodeID, "--via-"); idx > 0 {
		nodeID = nodeID[:idx]
	}
	return nodeID
}

func (s *Server) persistGroupDelayResults(delays map[string]int) (bestTag string, bestDelay int) {
	if len(delays) == 0 {
		return "", 0
	}
	for tag, d := range delays {
		if d <= 0 {
			continue
		}
		if bestDelay == 0 || d < bestDelay {
			bestDelay = d
			bestTag = tag
		}
		if s.store != nil && strings.HasPrefix(tag, "node-") {
			if nid := baseNodeIDFromTag(tag); nid != "" {
				_ = s.store.UpdateLatency(nid, d)
			}
		}
	}
	return bestTag, bestDelay
}

func computeProbeTimeoutMS(connectTimeoutSec, detourHops int) int {
	if connectTimeoutSec < 2 || connectTimeoutSec > 15 {
		connectTimeoutSec = defaultConnectTimeoutSec
	}
	// Always exceed sing-box connect_timeout by at least 2s so sing-box's URLTestOutbounds
	// finishes deleting dead node history instead of bailing early on b.ctx.Err() != nil.
	ms := connectTimeoutSec*1000 + 2000
	if ms < 6500 {
		ms = 6500
	}
	if detourHops > 0 {
		ms += detourHops * 3500
	}
	if ms > 18000 {
		ms = 18000
	}
	return ms
}

func detourChainHopsForTarget(targetID string, nodeMap map[string]*config.Node, groupMap map[string]storage.Group, visited map[string]bool, depth int) int {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" || depth > 6 || visited[targetID] {
		return 0
	}
	visited[targetID] = true
	defer delete(visited, targetID)

	if g, ok := groupMap[targetID]; ok {
		gd := strings.TrimSpace(g.DetourID)
		groupHops := 0
		if gd != "" {
			groupHops = 1 + detourChainHopsForTarget(gd, nodeMap, groupMap, visited, depth+1)
		}
		maxSub := groupHops
		for _, mid := range g.NodeIDs {
			if n := nodeMap[mid]; n != nil {
				if nd := strings.TrimSpace(n.DetourID); nd != "" {
					memberHops := 1 + detourChainHopsForTarget(nd, nodeMap, groupMap, visited, depth+1)
					total := memberHops
					if gd != "" && nd != gd {
						total = groupHops + memberHops
					}
					if total > maxSub {
						maxSub = total
					}
				}
			}
		}
		return maxSub
	}
	if n := nodeMap[targetID]; n != nil {
		if nd := strings.TrimSpace(n.DetourID); nd != "" {
			return 1 + detourChainHopsForTarget(nd, nodeMap, groupMap, visited, depth+1)
		}
	}
	return 0
}

func detourChainHopsForNode(nodeID, groupID string, nodes []*config.Node, groups []storage.Group) int {
	nodeMap := make(map[string]*config.Node, len(nodes))
	for _, n := range nodes {
		if n != nil && n.ID != "" {
			nodeMap[n.ID] = n
		}
	}
	groupMap := make(map[string]storage.Group, len(groups))
	for _, g := range groups {
		if g.ID != "" {
			groupMap[g.ID] = g
		}
	}
	hops := detourChainHopsForTarget(nodeID, nodeMap, groupMap, map[string]bool{}, 0)
	if strings.TrimSpace(groupID) != "" {
		if g, ok := groupMap[strings.TrimSpace(groupID)]; ok {
			if gd := strings.TrimSpace(g.DetourID); gd != "" {
				hops += 1 + detourChainHopsForTarget(gd, nodeMap, groupMap, map[string]bool{}, 0)
			}
		}
	}
	if hops > 6 {
		hops = 6
	}
	return hops
}

func detourChainHopsForGroup(g storage.Group, nodes []*config.Node, groups []storage.Group) int {
	nodeMap := make(map[string]*config.Node, len(nodes))
	for _, n := range nodes {
		if n != nil && n.ID != "" {
			nodeMap[n.ID] = n
		}
	}
	groupMap := make(map[string]storage.Group, len(groups))
	for _, grp := range groups {
		if grp.ID != "" {
			groupMap[grp.ID] = grp
		}
	}
	if g.ID != "" {
		groupMap[g.ID] = g
	}
	hops := detourChainHopsForTarget(g.ID, nodeMap, groupMap, map[string]bool{}, 0)
	if hops > 6 {
		hops = 6
	}
	return hops
}

// collectUpstreamDetourGroups returns all upstream relay policy groups referenced via DetourID
// by the active node or active group (and its members), ordered bottom-up (outermost direct relay first)
// so dead relay members are evicted before probing dependent landing nodes/groups.
func collectUpstreamDetourGroups(activeNodeID, activeGroupID string, nodes []*config.Node, groups []storage.Group) []storage.Group {
	nodeMap := make(map[string]*config.Node, len(nodes))
	for _, n := range nodes {
		if n != nil && n.ID != "" {
			nodeMap[n.ID] = n
		}
	}
	groupMap := make(map[string]storage.Group, len(groups))
	for _, g := range groups {
		if g.ID != "" {
			groupMap[g.ID] = g
		}
	}

	var ordered []storage.Group
	added := map[string]bool{}
	visiting := map[string]bool{}
	var walkTarget func(id string, includeGroup bool, depth int)
	walkTarget = func(id string, includeGroup bool, depth int) {
		id = strings.TrimSpace(id)
		if id == "" || depth > 6 || visiting[id] {
			return
		}
		visiting[id] = true
		defer delete(visiting, id)

		if g, ok := groupMap[id]; ok {
			if gd := strings.TrimSpace(g.DetourID); gd != "" {
				walkTarget(gd, true, depth+1)
			}
			for _, mid := range g.NodeIDs {
				if m := nodeMap[mid]; m != nil && strings.TrimSpace(m.DetourID) != "" {
					walkTarget(m.DetourID, true, depth+1)
				}
			}
			if includeGroup && !added[g.ID] {
				added[g.ID] = true
				ordered = append(ordered, g)
			}
			return
		}
		if n := nodeMap[id]; n != nil {
			if nd := strings.TrimSpace(n.DetourID); nd != "" {
				walkTarget(nd, true, depth+1)
			}
		}
	}

	if strings.TrimSpace(activeGroupID) != "" {
		walkTarget(activeGroupID, false, 0)
	} else if strings.TrimSpace(activeNodeID) != "" {
		walkTarget(activeNodeID, false, 0)
	}
	return ordered
}

func (s *Server) maintainHealth(ctx context.Context) {
	v, err := s.healthSettings()
	if err != nil {
		return
	}
	if v.IntervalSeconds < 15 {
		v.IntervalSeconds = 120
	}
	s.lastHealthMu.Lock()
	if !s.lastHealth.IsZero() && time.Since(s.lastHealth) < time.Duration(v.IntervalSeconds)*time.Second {
		s.lastHealthMu.Unlock()
		return
	}
	s.lastHealth = time.Now()
	s.lastHealthMu.Unlock()
	if err := s.refreshListenerHealth(ctx, v); err != nil {
		s.setListenerHealthState(err.Error())
	} else {
		s.setListenerHealthState("")
	}

	rs := s.runtimeState()
	activeID := rs.activeNodeID
	activeGroupID := rs.activeGroupID
	running := s.ensureOrchestrator().Status().Running
	if !rs.wantRunning {
		return
	}

	if v.Recover && !running && (activeID != "" || activeGroupID != "") {
		// On Android, sing-box must never be resurrected headless after ProxyVpnService has exited
		// (protect.sock is gone, so a headless core would leak unprotected traffic or wedge dials).
		if s.mode == auth.ModeAndroid && s.effectiveProtectPath() == "" {
			s.setWantRunningState(false)
			return
		}
		if activeGroupID != "" {
			s.opMu.Lock()
			_, _ = s.reconcileRuntime(context.Background(), "", activeGroupID, s.runtimeState().tunEnabled)
			s.opMu.Unlock()
		} else if n := s.store.Get(activeID); n != nil {
			_ = s.activate(n)
		}
	}

	if activeGroupID != "" {
		if groups, err := s.store.ListGroups(); err == nil {
			for _, g := range groups {
				if g.ID != activeGroupID {
					continue
				}
				strat := storage.CanonicalGroupStrategy(g.Strategy)
				if strat == "urltest" || strat == "failover" {
					if strings.TrimSpace(g.SelectedNodeID) == "" {
						// When in auto mode, periodically sync urltest group health via Clash API
						// if any outage/failure state is present; otherwise let sing-box urltest + reactive handler manage it.
						if tripped, outageActive, _, _, _, _, _ := s.outageSnapshot(); tripped || outageActive {
							if clash := s.ensureOrchestrator().ClashClient(); clash != nil {
								s.evaluateOutageOnce(ctx, clash.ProbeDelay, clash.ProbeGroupDelay)
							}
						}
						return
					}
					// When manually pinned or speed_first-selected, probe the selected member and revert to auto on failure.
					pinned := s.store.Get(g.SelectedNodeID)
					if pinned == nil {
						_ = s.revertPinnedGroupToAuto(ctx, g.ID, "当前选定节点已不存在")
						return
					}
					trigger := effectiveGroupFailoverTrigger(g)
					highLatMS := effectiveGroupHighLatencyMS(g, v)
					lat, pErr := s.probeGroupMemberSmart(ctx, g, pinned, v.URL)
					if pErr == nil && lat > 0 {
						if trigger == "unavailable_only" || lat < highLatMS {
							return
						}
						_ = s.revertPinnedGroupToAuto(ctx, g.ID, fmt.Sprintf("延迟过高 (%dms ≥ %dms)", lat, highLatMS))
						return
					}
					_ = s.revertPinnedGroupToAuto(ctx, g.ID, "不可达")
					return
				}
				if !effectiveGroupAutoFailover(g, v.Failover) {
					return
				}
				_, _, _, _ = s.probeAndReorderGroup(ctx, activeGroupID, "urltest", "", v, false)
				return
			}
		}
		return
	}
	if !v.Failover {
		return
	}
	if activeID == "" {
		return
	}
	activeNode := s.store.Get(activeID)
	if activeNode == nil {
		return
	}
	if _, err := s.probe(ctx, activeNode, v.URL); err == nil {
		return
	}

	candidates := []*config.Node{}
	for _, n := range s.store.List() {
		if n.ID != activeID {
			candidates = append(candidates, n)
		}
	}
	if len(candidates) == 0 {
		return
	}
	allNodes := s.store.List()
	allGroups, _ := s.store.ListGroups()
	localDNS, androidMode, protectPath, androidNetIfPath, defaultMark := s.probeEnvOptions()
	results := s.ensureOrchestrator().ProbeNodesWithOptions(ctx, candidates, orchestrator.ProbeOptions{
		Mode:             "urltest",
		TestURL:          v.URL,
		LocalDNS:         localDNS,
		AndroidMode:      androidMode,
		ProtectPath:      protectPath,
		AndroidNetIfPath: androidNetIfPath,
		DefaultMark:      defaultMark,
		Timeout:          time.Duration(computeProbeTimeoutMS(v.ConnectTimeoutSeconds, 1)) * time.Millisecond,
		AllNodes:         allNodes,
		AllGroups:        allGroups,
	})
	var best *config.Node
	var bestMS int64 = 1<<62 - 1
	for _, c := range candidates {
		res, ok := results[c.ID]
		if ok && res.Error == "" && res.LatencyMS >= 0 {
			_ = s.store.UpdateLatency(c.ID, int(res.LatencyMS))
			if res.LatencyMS < bestMS {
				bestMS = res.LatencyMS
				best = c
			}
		}
	}
	if best != nil {
		_ = s.activate(best)
	}
}

func (s *Server) probeGroupMemberSmart(ctx context.Context, g storage.Group, node *config.Node, testURL string) (int64, error) {
	if node == nil {
		return 0, fmt.Errorf("nil node")
	}
	orch := s.ensureOrchestrator()
	tag := sbcfg.NodeTag(node.ID)
	if strings.TrimSpace(g.DetourID) != "" {
		scoped := sbcfg.GroupScopedNodeTag(node.ID, g.ID)
		if orch.HasLoadedTag(scoped) {
			tag = scoped
		}
	}
	if orch.HasLoadedTag(tag) {
		hs, _ := s.healthSettings()
		allNodes := s.store.List()
		allGroups, _ := s.store.ListGroups()
		hops := detourChainHopsForNode(node.ID, g.ID, allNodes, allGroups)
		timeoutMS := computeProbeTimeoutMS(hs.ConnectTimeoutSeconds, hops)
		d, err := orch.ProbeProxyDelay(ctx, tag, testURL, timeoutMS)
		if err == nil && d > 0 {
			_ = s.store.UpdateLatency(node.ID, d)
			return int64(d), nil
		}
		if err != nil {
			_ = s.store.UpdateLatency(node.ID, -1)
			return 0, err
		}
	}
	return s.probe(ctx, node, testURL)
}

func (s *Server) refreshListenerHealth(ctx context.Context, v HealthSettings) error {
	listeners := s.store.ListListeners()
	var needed []*config.Node
	seen := map[string]bool{}
	for _, l := range listeners {
		if !l.Enabled {
			continue
		}
		for _, id := range l.NodeIDs {
			if seen[id] {
				continue
			}
			seen[id] = true
			if n := s.store.Get(id); n != nil {
				needed = append(needed, n)
			}
		}
	}
	if len(needed) == 0 {
		return nil
	}
	allNodes := s.store.List()
	allGroups, _ := s.store.ListGroups()
	localDNS, androidMode, protectPath, androidNetIfPath, defaultMark := s.probeEnvOptions()
	results := s.ensureOrchestrator().ProbeNodesWithOptions(ctx, needed, orchestrator.ProbeOptions{
		Mode:             "urltest",
		TestURL:          v.URL,
		LocalDNS:         localDNS,
		AndroidMode:      androidMode,
		ProtectPath:      protectPath,
		AndroidNetIfPath: androidNetIfPath,
		DefaultMark:      defaultMark,
		Timeout:          time.Duration(computeProbeTimeoutMS(v.ConnectTimeoutSeconds, 1)) * time.Millisecond,
		AllNodes:         allNodes,
		AllGroups:        allGroups,
	})
	for _, n := range needed {
		if res, ok := results[n.ID]; ok && res.Error == "" && res.LatencyMS >= 0 {
			_ = s.store.UpdateLatency(n.ID, int(res.LatencyMS))
		}
	}
	return nil
}

func outageBackoffDuration(attempt int, androidMode bool) time.Duration {
	switch {
	case attempt <= 1:
		return 30 * time.Second
	case attempt == 2:
		return 60 * time.Second
	default:
		if androidMode {
			return 180 * time.Second
		}
		return 120 * time.Second
	}
}

func (s *Server) setKillSwitchBaseline(activeTag string) {
	s.ksMu.Lock()
	defer s.ksMu.Unlock()
	if activeTag != "" && activeTag != sbcfg.BlockOutboundTag && activeTag != "direct" {
		s.intendedActiveTag = activeTag
	}
	s.killSwitchTripped = false
	s.outageActive = false
	s.outageAllTimedOut = false
	s.killSwitchFailures = 0
	s.recoveryAttempt = 0
	s.nextRecoveryProbeAt = time.Time{}
	s.killSwitchReason = ""
}

func (s *Server) setKillSwitchTripped(intendedTag, reason string) {
	s.ksMu.Lock()
	defer s.ksMu.Unlock()
	if intendedTag != "" && intendedTag != sbcfg.BlockOutboundTag && intendedTag != "direct" {
		s.intendedActiveTag = intendedTag
	}
	s.killSwitchTripped = true
	s.outageActive = true
	s.killSwitchReason = reason
}

func (s *Server) recordOutageBackoff(intendedTag, reason string, tripped, allTimedOut bool) (attempt int, nextAt time.Time) {
	s.ksMu.Lock()
	defer s.ksMu.Unlock()
	if intendedTag != "" && intendedTag != sbcfg.BlockOutboundTag && intendedTag != "direct" {
		s.intendedActiveTag = intendedTag
	}
	s.outageActive = true
	s.outageAllTimedOut = allTimedOut
	s.killSwitchTripped = tripped
	s.killSwitchReason = reason
	s.recoveryAttempt++
	attempt = s.recoveryAttempt
	delay := outageBackoffDuration(attempt, s.isAndroidPowerMode())
	nextAt = time.Now().Add(delay)
	s.nextRecoveryProbeAt = nextAt
	return attempt, nextAt
}

func (s *Server) clearKillSwitch() {
	s.ksMu.Lock()
	defer s.ksMu.Unlock()
	s.intendedActiveTag = ""
	s.killSwitchTripped = false
	s.outageActive = false
	s.outageAllTimedOut = false
	s.killSwitchFailures = 0
	s.recoveryAttempt = 0
	s.nextRecoveryProbeAt = time.Time{}
	s.killSwitchReason = ""
}

func (s *Server) killSwitchSnapshot() (bool, string, string) {
	s.ksMu.RLock()
	defer s.ksMu.RUnlock()
	return s.killSwitchTripped, s.killSwitchReason, s.intendedActiveTag
}

func (s *Server) outageSnapshot() (tripped, outageActive, allTimedOut bool, reason, intendedTag string, attempt int, nextProbeAt time.Time) {
	s.ksMu.RLock()
	defer s.ksMu.RUnlock()
	return s.killSwitchTripped, s.outageActive, s.outageAllTimedOut, s.killSwitchReason, s.intendedActiveTag, s.recoveryAttempt, s.nextRecoveryProbeAt
}

func (s *Server) resetKillSwitchFailures() bool {
	s.ksMu.Lock()
	defer s.ksMu.Unlock()
	wasOutage := s.killSwitchTripped || s.outageActive
	s.killSwitchFailures = 0
	s.recoveryAttempt = 0
	s.nextRecoveryProbeAt = time.Time{}
	s.outageActive = false
	s.outageAllTimedOut = false
	if s.killSwitchTripped {
		s.killSwitchTripped = false
		s.killSwitchReason = ""
	} else if wasOutage {
		s.killSwitchReason = ""
	}
	return wasOutage
}

func (s *Server) incrementKillSwitchFailures() int {
	s.ksMu.Lock()
	defer s.ksMu.Unlock()
	s.killSwitchFailures++
	return s.killSwitchFailures
}

func (s *Server) maintainKillSwitch(ctx context.Context) {
	orch := s.ensureOrchestrator()
	st := orch.Status()
	androidPassive := s.isAndroidPowerMode()
	now := time.Now()

	// Adaptive battery-friendly probing with guaranteed all-timeout recovery:
	// - When in outage/tripped state (all nodes timed out): ALWAYS probe on the exponential backoff schedule
	//   (30s -> 60s -> 120s desktop / 180s Android), bypassing sing-box urltest idle_timeout sleep!
	// - When a first failure just occurred: fast 15s secondary confirmation.
	// - When healthy: Android stays passive (0 idle wakeups); Desktop probes every 60s.
	s.ksMu.Lock()
	inOutage := s.outageActive || s.killSwitchTripped
	failing := s.killSwitchFailures > 0
	if inOutage {
		if st.Running && !s.nextRecoveryProbeAt.IsZero() && now.Before(s.nextRecoveryProbeAt) {
			s.ksMu.Unlock()
			return
		}
	} else if failing {
		interval := 15 * time.Second
		if androidPassive {
			interval = 20 * time.Second
		}
		if st.Running && !s.lastKillSwitchCheck.IsZero() && now.Sub(s.lastKillSwitchCheck) < interval {
			s.ksMu.Unlock()
			return
		}
	} else {
		if androidPassive && st.Running {
			s.ksMu.Unlock()
			return
		}
		healthyInterval := 60 * time.Second
		if s.isOpenWrtRouterMode() {
			healthyInterval = 180 * time.Second
		}
		if st.Running && !s.lastKillSwitchCheck.IsZero() && now.Sub(s.lastKillSwitchCheck) < healthyInterval {
			s.ksMu.Unlock()
			return
		}
	}
	s.lastKillSwitchCheck = now
	s.ksMu.Unlock()

	clash := orch.ClashClient()
	var probeFn func(context.Context, string, string, int) (int, error)
	var groupProbeFn func(context.Context, string, string, int) (map[string]int, error)
	if clash != nil {
		probeFn = clash.ProbeDelay
		groupProbeFn = clash.ProbeGroupDelay
	}
	s.evaluateOutageOnce(ctx, probeFn, groupProbeFn)
}

func (s *Server) evaluateKillSwitchOnce(ctx context.Context, probeDelay func(context.Context, string, string, int) (int, error)) {
	var groupProbeFn func(context.Context, string, string, int) (map[string]int, error)
	if clash := s.ensureOrchestrator().ClashClient(); clash != nil && probeDelay != nil {
		// Keep tests that inject a custom stub probeDelay isolated from real Clash API calls.
		groupProbeFn = nil
	}
	s.evaluateOutageOnce(ctx, probeDelay, groupProbeFn)
}

func (s *Server) tryEvaluateOutageOnce(
	ctx context.Context,
	probeDelay func(context.Context, string, string, int) (int, error),
	probeGroupDelay func(context.Context, string, string, int) (map[string]int, error),
) {
	if !s.outageEvalMu.TryLock() {
		return
	}
	defer s.outageEvalMu.Unlock()

	// Respect backoff schedule when an outage is already active so rapid log bursts
	// cannot repeatedly escalate recoveryAttempt within seconds.
	s.ksMu.RLock()
	inOutage := s.outageActive || s.killSwitchTripped
	nextAt := s.nextRecoveryProbeAt
	s.ksMu.RUnlock()
	if inOutage && !nextAt.IsZero() && time.Now().Before(nextAt) {
		return
	}
	s.evaluateOutageOnceLocked(ctx, probeDelay, probeGroupDelay)
}

func (s *Server) evaluateOutageOnce(
	ctx context.Context,
	probeDelay func(context.Context, string, string, int) (int, error),
	probeGroupDelay func(context.Context, string, string, int) (map[string]int, error),
) {
	s.outageEvalMu.Lock()
	defer s.outageEvalMu.Unlock()
	s.evaluateOutageOnceLocked(ctx, probeDelay, probeGroupDelay)
}

func (s *Server) probeGroupWithFallback(
	ctx context.Context,
	g storage.Group,
	groupTag string,
	testURL string,
	timeoutMS int,
	probeDelay func(context.Context, string, string, int) (int, error),
	probeGroupDelay func(context.Context, string, string, int) (map[string]int, error),
) (bestTag string, bestDelay int) {
	if probeGroupDelay != nil && groupTag != "" && s.ensureOrchestrator().HasLoadedTag(groupTag) {
		groupCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS+2500)*time.Millisecond)
		delays, gErr := probeGroupDelay(groupCtx, groupTag, testURL, timeoutMS)
		cancel()
		if gErr == nil && len(delays) > 0 {
			if bt, bd := s.persistGroupDelayResults(delays); bd > 0 {
				return bt, bd
			}
		}
	}
	// Fallback to concurrent per-member /proxies/{tag}/delay probes whenever ProbeGroupDelay
	// returns an empty map (sing-box g.checking.Swap(true) busy race) or times out.
	// Per-member Clash probes bypass g.checking, honor the full timeoutMS, update urlTestHistory,
	// and trigger urlTestGroup.PerformUpdateCheck() to immediately unstick dead selectedOutboundTCP.
	if probeDelay != nil && len(g.NodeIDs) > 0 {
		memberCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS+2500)*time.Millisecond)
		_, bt, bd := s.findHealthySelectorPeerWithTimeout(memberCtx, g, testURL, timeoutMS, probeDelay)
		cancel()
		if bd > 0 {
			return bt, bd
		}
	}
	return "", 0
}

func (s *Server) probeUpstreamDetourGroups(
	ctx context.Context,
	activeNodeID, activeGroupID, testURL string,
	hs HealthSettings,
	probeDelay func(context.Context, string, string, int) (int, error),
	probeGroupDelay func(context.Context, string, string, int) (map[string]int, error),
) {
	if s.store == nil || (probeDelay == nil && probeGroupDelay == nil) {
		return
	}
	allNodes := s.store.List()
	allGroups, err := s.store.ListGroups()
	if err != nil {
		return
	}
	upstreamGroups := collectUpstreamDetourGroups(activeNodeID, activeGroupID, allNodes, allGroups)
	if len(upstreamGroups) == 0 {
		return
	}
	orch := s.ensureOrchestrator()
	for _, ug := range upstreamGroups {
		hops := detourChainHopsForGroup(ug, allNodes, allGroups)
		timeoutMS := computeProbeTimeoutMS(hs.ConnectTimeoutSeconds, hops)
		strat := storage.CanonicalGroupStrategy(ug.Strategy)
		switch strat {
		case "urltest", "failover":
			if ug.ManualPin && strings.TrimSpace(ug.SelectedNodeID) != "" && probeDelay != nil {
				pinTag := sbcfg.GroupTag(ug.ID)
				if d, pErr := probeDelay(ctx, pinTag, testURL, timeoutMS); pErr == nil && d > 0 {
					continue
				}
				_ = s.revertPinnedGroupToAuto(ctx, ug.ID, "前置中转手动锁定节点不可达")
			}
			_, _ = s.probeGroupWithFallback(ctx, ug, sbcfg.GroupAutoTag(ug.ID), testURL, timeoutMS, probeDelay, probeGroupDelay)
		case "selector":
			if probeDelay != nil && effectiveGroupAutoFailover(ug, hs.Failover) && len(ug.NodeIDs) > 1 {
				if d, pErr := probeDelay(ctx, sbcfg.GroupTag(ug.ID), testURL, timeoutMS); pErr == nil && d > 0 {
					continue
				}
				if bestNodeID, bestTag, bestDelay := s.findHealthySelectorPeerWithTimeout(ctx, ug, testURL, timeoutMS, probeDelay); bestDelay > 0 {
					_ = s.store.SetGroupSelection(ug.ID, bestNodeID, false)
					_ = orch.HotSwitch(ctx, sbcfg.GroupTag(ug.ID), bestTag)
					orch.AppendLog("system", "warn", fmt.Sprintf("前置中转组「%s」主节点不可达，已自动切换至 %s (%dms)", ug.Name, bestTag, bestDelay))
				}
			}
		}
	}
}

func (s *Server) maybeRecoverOutageFromManualProbe(ctx context.Context, results map[string]orchestrator.ProbeResult) {
	if len(results) == 0 || s.store == nil {
		return
	}
	tripped, outageActive, _, _, intended, _, _ := s.outageSnapshot()
	if !tripped && !outageActive {
		return
	}
	orch := s.ensureOrchestrator()
	st := orch.Status()
	if !st.Running {
		return
	}
	rs := s.runtimeState()
	targetTag := intended
	if targetTag == "" && st.ActiveTag != sbcfg.BlockOutboundTag && st.ActiveTag != "direct" {
		targetTag = st.ActiveTag
	}
	if targetTag == "" || targetTag == sbcfg.BlockOutboundTag || targetTag == "direct" {
		return
	}

	healthyActive := false
	healthyNodeID := ""
	var healthyDelay int64
	if rs.activeGroupID != "" {
		if groups, err := s.store.ListGroups(); err == nil {
			for _, g := range groups {
				if g.ID != rs.activeGroupID {
					continue
				}
				for _, nid := range g.NodeIDs {
					if res, ok := results[nid]; ok && res.Error == "" && res.LatencyMS > 0 {
						if !healthyActive || res.LatencyMS < healthyDelay {
							healthyActive = true
							healthyNodeID = nid
							healthyDelay = res.LatencyMS
						}
					}
				}
				break
			}
		}
	} else if rs.activeNodeID != "" {
		if res, ok := results[rs.activeNodeID]; ok && res.Error == "" && res.LatencyMS > 0 {
			healthyActive = true
			healthyNodeID = rs.activeNodeID
			healthyDelay = res.LatencyMS
		}
	}

	if healthyActive {
		wasOutage := s.resetKillSwitchFailures()
		needSwitch := wasOutage || st.ActiveTag == sbcfg.BlockOutboundTag || (st.ActiveTag == "direct" && targetTag != "direct")
		if needSwitch {
			if err := orch.HotSwitch(ctx, "proxy", targetTag); err == nil {
				orch.RestoreAllLBShards(ctx)
				s.setKillSwitchBaseline(targetTag)
				orch.AppendLog("system", "info", fmt.Sprintf("手动测速确认可用节点 %s (%dms)，已自动清除异常态并恢复 %s", sbcfg.NodeTag(healthyNodeID), healthyDelay, targetTag))
			}
		}
		return
	}

	// If manual probe recovered an upstream relay member, immediately re-verify the active target in background.
	allNodes := s.store.List()
	allGroups, _ := s.store.ListGroups()
	for _, ug := range collectUpstreamDetourGroups(rs.activeNodeID, rs.activeGroupID, allNodes, allGroups) {
		for _, nid := range ug.NodeIDs {
			if res, ok := results[nid]; ok && res.Error == "" && res.LatencyMS > 0 {
				if clash := orch.ClashClient(); clash != nil {
					go func() {
						recCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
						defer cancel()
						s.evaluateOutageOnce(recCtx, clash.ProbeDelay, clash.ProbeGroupDelay)
					}()
				}
				return
			}
		}
	}
}

func (s *Server) evaluateOutageOnceLocked(
	ctx context.Context,
	probeDelay func(context.Context, string, string, int) (int, error),
	probeGroupDelay func(context.Context, string, string, int) (map[string]int, error),
) {
	profile, err := s.routingProfile()
	if err != nil {
		return
	}

	rs := s.runtimeState()
	wantRunning := rs.wantRunning
	activeNodeID := rs.activeNodeID
	activeGroupID := rs.activeGroupID
	tunEnabled := rs.tunEnabled

	orch := s.ensureOrchestrator()
	st := orch.Status()
	outagePol := profile.EffectiveOutagePolicy()

	if !wantRunning || profile.Mode == "direct" {
		if tripped, outageActive, _, _, intended, _, _ := s.outageSnapshot(); tripped || outageActive {
			if wantRunning && st.Running && intended != "" {
				_ = orch.HotSwitch(ctx, "proxy", intended)
				orch.RestoreAllLBShards(ctx)
			}
			s.clearKillSwitch()
		}
		return
	}

	if !st.Running {
		if s.mode == auth.ModeAndroid && s.effectiveProtectPath() == "" {
			s.setWantRunningState(false)
			return
		}
		var recErr error
		s.opMu.Lock()
		if s.runtimeState().wantRunning && !orch.Status().Running {
			_, recErr = s.reconcileRuntime(ctx, activeNodeID, activeGroupID, tunEnabled)
		}
		s.opMu.Unlock()
		if recErr != nil && outagePol == "kill_switch" {
			s.recordOutageBackoff("", "代理核心异常退出，Kill Switch 已激活防直连保护", true, false)
			orch.AppendLog("system", "error", "Kill Switch active after unexpected core exit: "+recErr.Error())
		}
		return
	}

	_, _, intended := s.killSwitchSnapshot()
	probeTag := intended
	if probeTag == "" && st.ActiveTag != sbcfg.BlockOutboundTag && st.ActiveTag != "direct" {
		probeTag = st.ActiveTag
	}
	if probeTag == "" || probeTag == sbcfg.BlockOutboundTag || probeTag == "direct" {
		if st.ActiveTag == sbcfg.BlockOutboundTag && outagePol == "kill_switch" {
			s.recordOutageBackoff("", "无可用代理出站，Kill Switch 已阻断代理流量防止直连泄漏", true, true)
		}
		return
	}
	if probeDelay == nil && probeGroupDelay == nil {
		return
	}

	hs, _ := s.healthSettings()
	testURL := stringsTrim(hs.URL)
	if testURL == "" {
		testURL = defaultProbeURL
	}

	restoreHealthy := func(detailTag string, delay int) {
		wasOutage := s.resetKillSwitchFailures()
		needSwitch := wasOutage || st.ActiveTag == sbcfg.BlockOutboundTag || (st.ActiveTag == "direct" && probeTag != "direct")
		if needSwitch {
			if err := orch.HotSwitch(ctx, "proxy", probeTag); err == nil {
				orch.RestoreAllLBShards(ctx)
				s.setKillSwitchBaseline(probeTag)
				orch.AppendLog("system", "info", fmt.Sprintf("代理连接已自动恢复：主代理已切回 %s（可用节点 %s，%dms）", probeTag, detailTag, delay))
			}
		}
	}

	// Stage 1: Full-group & relay-chain aware probe BEFORE tripping any outage policy (eliminates urltest/Kill Switch deadlock).
	var allNodes []*config.Node
	var allGroups []storage.Group
	var activeGroup *storage.Group
	if s.store != nil {
		allNodes = s.store.List()
		if groups, gErr := s.store.ListGroups(); gErr == nil {
			allGroups = groups
			if activeGroupID != "" {
				for i := range groups {
					if groups[i].ID == activeGroupID {
						cp := groups[i]
						activeGroup = &cp
						break
					}
				}
			}
		}
	}

	// Refresh any upstream DetourID relay groups FIRST so a dead relay member is evicted
	// before measuring the dependent landing node or policy group.
	s.probeUpstreamDetourGroups(ctx, activeNodeID, activeGroupID, testURL, hs, probeDelay, probeGroupDelay)

	allGroupTimedOut := false
	if activeGroup != nil {
		groupHops := detourChainHopsForGroup(*activeGroup, allNodes, allGroups)
		timeoutMS := computeProbeTimeoutMS(hs.ConnectTimeoutSeconds, groupHops)
		strat := storage.CanonicalGroupStrategy(activeGroup.Strategy)
		switch strat {
		case "urltest", "failover":
			if (activeGroup.ManualPin || strings.TrimSpace(activeGroup.SelectedNodeID) != "") && probeDelay != nil {
				if delay, pErr := probeDelay(ctx, probeTag, testURL, timeoutMS); pErr == nil && delay > 0 {
					restoreHealthy(probeTag, delay)
					return
				}
				// Pinned or speed_first-selected node failed: immediately revert to auto group and test ALL peers.
				_ = s.revertPinnedGroupToAuto(ctx, activeGroup.ID, "探测到当前选定节点不可达")
			}
			autoTag := sbcfg.GroupAutoTag(activeGroup.ID)
			if bestTag, bestDelay := s.probeGroupWithFallback(ctx, *activeGroup, autoTag, testURL, timeoutMS, probeDelay, probeGroupDelay); bestDelay > 0 {
				restoreHealthy(bestTag, bestDelay)
				return
			}
			allGroupTimedOut = true
		case "selector":
			if probeDelay != nil {
				if delay, pErr := probeDelay(ctx, probeTag, testURL, timeoutMS); pErr == nil && delay > 0 {
					restoreHealthy(probeTag, delay)
					return
				}
				if effectiveGroupAutoFailover(*activeGroup, hs.Failover) && len(activeGroup.NodeIDs) > 1 {
					if bestNodeID, bestTag, bestDelay := s.findHealthySelectorPeerWithTimeout(ctx, *activeGroup, testURL, timeoutMS, probeDelay); bestDelay > 0 {
						_ = s.store.SetGroupSelection(activeGroup.ID, bestNodeID, false)
						_ = orch.HotSwitch(ctx, sbcfg.GroupTag(activeGroup.ID), bestTag)
						orch.AppendLog("system", "warn", fmt.Sprintf("策略组「%s」主节点不可达，已自动故障切换至 %s (%dms)", activeGroup.Name, bestTag, bestDelay))
						restoreHealthy(bestTag, bestDelay)
						return
					}
					allGroupTimedOut = true
				}
			}
		default: // loadbalance
			if bestTag, bestDelay := s.probeGroupWithFallback(ctx, *activeGroup, sbcfg.GroupTag(activeGroup.ID), testURL, timeoutMS, probeDelay, probeGroupDelay); bestDelay > 0 {
				restoreHealthy(bestTag, bestDelay)
				return
			}
			allGroupTimedOut = true
		}
	} else if probeDelay != nil {
		nodeHops := detourChainHopsForNode(activeNodeID, "", allNodes, allGroups)
		timeoutMS := computeProbeTimeoutMS(hs.ConnectTimeoutSeconds, nodeHops)
		if delay, pErr := probeDelay(ctx, probeTag, testURL, timeoutMS); pErr == nil && delay > 0 {
			restoreHealthy(probeTag, delay)
			return
		}
	}

	// Stage 2: Confirmed failure -> fast double-check on first miss, then apply OutagePolicy + exponential backoff auto-recovery.
	failures := s.incrementKillSwitchFailures()
	if failures < 2 {
		return
	}

	switch outagePol {
	case "kill_switch":
		wasTripped, _, _ := s.killSwitchSnapshot()
		reason := fmt.Sprintf("当前代理出站 (%s) 全部节点连续探测不可达，Kill Switch 已阻断代理流量并持续后台自动复测", probeTag)
		attempt, nextAt := s.recordOutageBackoff(probeTag, reason, true, allGroupTimedOut)
		if !wasTripped {
			orch.AppendLog("system", "error", fmt.Sprintf("%s（第 %d 次复测将于 %ds 后执行）", reason, attempt, int(time.Until(nextAt).Seconds())))
			_ = orch.HotSwitch(ctx, "proxy", sbcfg.BlockOutboundTag)
			if strings.HasPrefix(probeTag, "group-") {
				orch.SetLBShardsBlocked(ctx, strings.TrimPrefix(probeTag, "group-"), true)
			}
			if clash := orch.ClashClient(); clash != nil {
				_ = clash.CloseAllConnections(ctx)
			}
		} else {
			orch.AppendLog("system", "warn", fmt.Sprintf("全组自动复测第 %d 次仍全部超时，将在 %ds 后继续探测恢复", attempt, int(time.Until(nextAt).Seconds())))
		}
	case "direct_fallback":
		_, wasOutage, _, _, _, _, _ := s.outageSnapshot()
		reason := fmt.Sprintf("当前代理出站 (%s) 全部节点不可达，已按兜底策略临时回落直连，后台持续自动复测恢复中", probeTag)
		attempt, nextAt := s.recordOutageBackoff(probeTag, reason, false, allGroupTimedOut)
		if st.ActiveTag != "direct" {
			_ = orch.HotSwitch(ctx, "proxy", "direct")
			orch.RestoreAllLBShards(ctx)
		}
		if !wasOutage {
			orch.AppendLog("system", "warn", fmt.Sprintf("%s（下次复测：%ds 后）", reason, int(time.Until(nextAt).Seconds())))
		} else {
			orch.AppendLog("system", "warn", fmt.Sprintf("直连兜底中：第 %d 次全组自动复测仍超时，%ds 后重试", attempt, int(time.Until(nextAt).Seconds())))
		}
	default: // "keep_retrying"
		wasTripped, wasOutage, _, _, _, _, _ := s.outageSnapshot()
		reason := fmt.Sprintf("当前代理出站 (%s) 全部节点不可达，保持当前策略组重试并由后台持续自动复测", probeTag)
		attempt, nextAt := s.recordOutageBackoff(probeTag, reason, false, allGroupTimedOut)
		if wasTripped || st.ActiveTag == sbcfg.BlockOutboundTag {
			_ = orch.HotSwitch(ctx, "proxy", probeTag)
			orch.RestoreAllLBShards(ctx)
		}
		if !wasOutage {
			orch.AppendLog("system", "warn", fmt.Sprintf("%s（下次复测：%ds 后）", reason, int(time.Until(nextAt).Seconds())))
		} else {
			orch.AppendLog("system", "warn", fmt.Sprintf("持续重试中：第 %d 次全组自动复测仍超时，%ds 后重试", attempt, int(time.Until(nextAt).Seconds())))
		}
	}
}

func (s *Server) findHealthySelectorPeer(
	ctx context.Context,
	g storage.Group,
	testURL string,
	probeDelay func(context.Context, string, string, int) (int, error),
) (bestNodeID, bestTag string, bestDelay int) {
	hs, _ := s.healthSettings()
	var allNodes []*config.Node
	var allGroups []storage.Group
	if s.store != nil {
		allNodes = s.store.List()
		allGroups, _ = s.store.ListGroups()
	}
	timeoutMS := computeProbeTimeoutMS(hs.ConnectTimeoutSeconds, detourChainHopsForGroup(g, allNodes, allGroups))
	return s.findHealthySelectorPeerWithTimeout(ctx, g, testURL, timeoutMS, probeDelay)
}

func (s *Server) findHealthySelectorPeerWithTimeout(
	ctx context.Context,
	g storage.Group,
	testURL string,
	timeoutMS int,
	probeDelay func(context.Context, string, string, int) (int, error),
) (bestNodeID, bestTag string, bestDelay int) {
	if probeDelay == nil || len(g.NodeIDs) == 0 {
		return "", "", 0
	}
	if timeoutMS <= 0 {
		timeoutMS = computeProbeTimeoutMS(defaultConnectTimeoutSec, 0)
	}
	orch := s.ensureOrchestrator()
	type candidate struct {
		nodeID string
		tag    string
	}
	cands := make([]candidate, 0, len(g.NodeIDs))
	for _, nid := range g.NodeIDs {
		tag := sbcfg.NodeTag(nid)
		if strings.TrimSpace(g.DetourID) != "" {
			scoped := sbcfg.GroupScopedNodeTag(nid, g.ID)
			if orch.HasLoadedTag(scoped) {
				tag = scoped
			}
		}
		if !orch.HasLoadedTag(tag) {
			continue
		}
		cands = append(cands, candidate{nodeID: nid, tag: tag})
	}
	if len(cands) == 0 {
		return "", "", 0
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for _, c := range cands {
		wg.Add(1)
		go func(cand candidate) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			d, err := probeDelay(ctx, cand.tag, testURL, timeoutMS)
			if err == nil && d > 0 {
				if s.store != nil {
					_ = s.store.UpdateLatency(cand.nodeID, d)
				}
				mu.Lock()
				if bestDelay == 0 || d < bestDelay {
					bestDelay = d
					bestNodeID = cand.nodeID
					bestTag = cand.tag
				}
				mu.Unlock()
			} else if s.store != nil {
				_ = s.store.UpdateLatency(cand.nodeID, -1)
			}
		}(c)
	}
	wg.Wait()
	return bestNodeID, bestTag, bestDelay
}

func (s *Server) revertPinnedGroupToAuto(ctx context.Context, groupID, reason string) bool {
	if s.store == nil || strings.TrimSpace(groupID) == "" {
		return false
	}
	groups, err := s.store.ListGroups()
	if err != nil {
		return false
	}
	for _, g := range groups {
		if g.ID != groupID {
			continue
		}
		strat := storage.CanonicalGroupStrategy(g.Strategy)
		if (strat != "urltest" && strat != "failover") || (!g.ManualPin && strings.TrimSpace(g.SelectedNodeID) == "") {
			return false
		}
		if err := s.store.SetGroupSelection(g.ID, "", false); err != nil {
			return false
		}
		orch := s.ensureOrchestrator()
		if err := orch.HotSwitch(ctx, sbcfg.GroupTag(g.ID), sbcfg.GroupAutoTag(g.ID)); err == nil {
			orch.AppendLog("system", "warn", fmt.Sprintf("策略组「%s」%s，已自动切回自动优选模式", g.Name, reason))
			return true
		}
		return false
	}
	return false
}

func (s *Server) tryClaimGroupFastProbe(groupID string, cooldown time.Duration) bool {
	now := time.Now()
	s.failMu.Lock()
	defer s.failMu.Unlock()
	if s.groupFastProbeAt == nil {
		s.groupFastProbeAt = map[string]time.Time{}
	}
	if len(s.groupFastProbeAt) > 128 {
		cutoff := now.Add(-5 * time.Minute)
		for k, ts := range s.groupFastProbeAt {
			if ts.Before(cutoff) {
				delete(s.groupFastProbeAt, k)
			}
		}
	}
	if last, ok := s.groupFastProbeAt[groupID]; ok && now.Sub(last) < cooldown {
		return false
	}
	s.groupFastProbeAt[groupID] = now
	return true
}

// handleOutboundFailureEvent reacts to real-time sing-box outbound/endpoint/urltest dial/timeout log bursts.
// Supports unpinned urltest/failover groups (immediate Clash API /group/<autoTag>/delay full-group reprobe),
// pinned groups, selector failover groups, detour-scoped tags (--via-<groupID>), and single nodes.
func (s *Server) handleOutboundFailureEvent(outboundTag, errLine string) {
	if s.store == nil {
		return
	}
	rawTag := strings.TrimSpace(outboundTag)
	if rawTag == "" {
		return
	}
	hs, _ := s.healthSettings()
	testURL := stringsTrim(hs.URL)
	if testURL == "" {
		testURL = defaultProbeURL
	}
	orch := s.ensureOrchestrator()

	// Fast path 1: sing-box logged a direct urltest group failure (e.g. outbound/urltest[group-xxx-auto]: context deadline exceeded).
	if strings.HasPrefix(rawTag, "group-") && strings.HasSuffix(rawTag, "-auto") {
		groupID := strings.TrimSuffix(strings.TrimPrefix(rawTag, "group-"), "-auto")
		if groupID == "" || !s.tryClaimGroupFastProbe(groupID, 12*time.Second) {
			return
		}
		allNodes := s.store.List()
		allGroups, _ := s.store.ListGroups()
		var targetGrp *storage.Group
		for i := range allGroups {
			if allGroups[i].ID == groupID {
				cp := allGroups[i]
				targetGrp = &cp
				break
			}
		}
		hops := 0
		if targetGrp != nil {
			hops = detourChainHopsForGroup(*targetGrp, allNodes, allGroups)
		}
		timeoutMS := computeProbeTimeoutMS(hs.ConnectTimeoutSeconds, hops)
		clash := orch.ClashClient()
		var probeDelayFn func(context.Context, string, string, int) (int, error)
		var probeGroupDelayFn func(context.Context, string, string, int) (map[string]int, error)
		if clash != nil {
			probeDelayFn = clash.ProbeDelay
			probeGroupDelayFn = clash.ProbeGroupDelay
		}
		probeCtx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMS+5000)*time.Millisecond)
		if targetGrp != nil {
			s.probeUpstreamDetourGroups(probeCtx, "", targetGrp.ID, testURL, hs, probeDelayFn, probeGroupDelayFn)
			if bestTag, bestDelay := s.probeGroupWithFallback(probeCtx, *targetGrp, rawTag, testURL, timeoutMS, probeDelayFn, probeGroupDelayFn); bestDelay > 0 {
				cancel()
				orch.AppendLog("system", "info", fmt.Sprintf("检测到策略组超时，已立即并发快测切换至可用节点 %s (%dms)", bestTag, bestDelay))
				return
			}
		} else if delays, err := orch.ProbeGroupDelay(probeCtx, rawTag, testURL, timeoutMS); err == nil && len(delays) > 0 {
			if bestTag, bestDelay := s.persistGroupDelayResults(delays); bestDelay > 0 {
				cancel()
				orch.AppendLog("system", "info", fmt.Sprintf("检测到策略组超时，已立即并发快测切换至可用节点 %s (%dms)", bestTag, bestDelay))
				return
			}
		}
		cancel()
		// Always pass a fresh context to tryEvaluateOutageOnce (never reuse an exhausted probeCtx).
		if clash != nil {
			outageCtx, outageCancel := context.WithTimeout(context.Background(), time.Duration(timeoutMS+6000)*time.Millisecond)
			s.tryEvaluateOutageOnce(outageCtx, clash.ProbeDelay, clash.ProbeGroupDelay)
			outageCancel()
		}
		return
	}

	nodeID := baseNodeIDFromTag(rawTag)
	if nodeID == "" {
		return
	}
	isDeadlineTimeout := strings.Contains(strings.ToLower(errLine), "context deadline exceeded")

	now := time.Now()
	s.failMu.Lock()
	if s.nodeFailTimes == nil {
		s.nodeFailTimes = map[string][]time.Time{}
	}
	if s.nodeFastProbeAt == nil {
		s.nodeFastProbeAt = map[string]time.Time{}
	}
	if len(s.nodeFailTimes) > 256 {
		cutoff := now.Add(-5 * time.Minute)
		for k, times := range s.nodeFailTimes {
			if len(times) == 0 || times[len(times)-1].Before(cutoff) {
				delete(s.nodeFailTimes, k)
			}
		}
	}
	if len(s.nodeFastProbeAt) > 256 {
		cutoff := now.Add(-5 * time.Minute)
		for k, ts := range s.nodeFastProbeAt {
			if ts.Before(cutoff) {
				delete(s.nodeFastProbeAt, k)
			}
		}
	}
	windowStart := now.Add(-15 * time.Second)
	var recent []time.Time
	for _, ts := range s.nodeFailTimes[rawTag] {
		if ts.After(windowStart) {
			recent = append(recent, ts)
		}
	}
	recent = append(recent, now)
	s.nodeFailTimes[rawTag] = recent
	threshold := 2
	if isDeadlineTimeout {
		// With bounded 5s connect_timeout, a single context deadline exceeded already confirms a stalled dial.
		threshold = 1
	}
	if len(recent) < threshold {
		s.failMu.Unlock()
		return
	}
	if lastProbe, ok := s.nodeFastProbeAt[rawTag]; ok && now.Sub(lastProbe) < 12*time.Second {
		s.failMu.Unlock()
		return
	}
	s.nodeFastProbeAt[rawTag] = now
	s.nodeFailTimes[rawTag] = nil
	s.failMu.Unlock()

	groups, err := s.store.ListGroups()
	if err != nil {
		return
	}
	rs := s.runtimeState()

	var unpinnedAutoGroups []storage.Group
	var pinnedAutoGroups []storage.Group
	var failoverSelectorGroups []storage.Group
	var loadBalanceGroups []storage.Group
	for _, g := range groups {
		strat := storage.CanonicalGroupStrategy(g.Strategy)
		if (strat == "urltest" || strat == "failover") && (g.ManualPin || strings.TrimSpace(g.SelectedNodeID) != "") && g.SelectedNodeID == nodeID {
			pinnedAutoGroups = append(pinnedAutoGroups, g)
		} else if (strat == "urltest" || strat == "failover") && !g.ManualPin && strings.TrimSpace(g.SelectedNodeID) == "" {
			for _, mid := range g.NodeIDs {
				if mid == nodeID {
					unpinnedAutoGroups = append(unpinnedAutoGroups, g)
					break
				}
			}
		} else if strat == "selector" && g.SelectedNodeID == nodeID && effectiveGroupAutoFailover(g, hs.Failover) {
			failoverSelectorGroups = append(failoverSelectorGroups, g)
		} else if strat == "loadbalance" {
			for _, mid := range g.NodeIDs {
				if mid == nodeID {
					loadBalanceGroups = append(loadBalanceGroups, g)
					break
				}
			}
		}
	}

	isActiveSingleNode := rs.wantRunning && rs.activeGroupID == "" && rs.activeNodeID == nodeID
	if len(unpinnedAutoGroups) == 0 && len(pinnedAutoGroups) == 0 && len(failoverSelectorGroups) == 0 && len(loadBalanceGroups) == 0 && !isActiveSingleNode {
		return
	}

	allNodes := s.store.List()
	clash := orch.ClashClient()
	var probeDelayFn func(context.Context, string, string, int) (int, error)
	var probeGroupDelayFn func(context.Context, string, string, int) (map[string]int, error)
	if clash != nil {
		probeDelayFn = clash.ProbeDelay
		probeGroupDelayFn = clash.ProbeGroupDelay
	}

	// Fast path 2: unpinned urltest/failover groups probe upstream detour relays first, then re-probe ALL peers with fallback.
	allTimedOutTriggered := false
	for _, g := range unpinnedAutoGroups {
		if !s.tryClaimGroupFastProbe(g.ID, 12*time.Second) {
			continue
		}
		autoTag := sbcfg.GroupAutoTag(g.ID)
		if orch.HasLoadedTag(autoTag) {
			hops := detourChainHopsForGroup(g, allNodes, groups)
			timeoutMS := computeProbeTimeoutMS(hs.ConnectTimeoutSeconds, hops)
			groupCtx, groupCancel := context.WithTimeout(context.Background(), time.Duration(timeoutMS+5000)*time.Millisecond)
			s.probeUpstreamDetourGroups(groupCtx, "", g.ID, testURL, hs, probeDelayFn, probeGroupDelayFn)
			bestTag, bestDelay := s.probeGroupWithFallback(groupCtx, g, autoTag, testURL, timeoutMS, probeDelayFn, probeGroupDelayFn)
			groupCancel()
			if bestDelay > 0 {
				if bestTag == rawTag {
					orch.AppendLog("system", "info", fmt.Sprintf("节点 %s 拨号超时，策略组「%s」复测确认其已恢复可用 (%dms)", rawTag, g.Name, bestDelay))
				} else {
					orch.AppendLog("system", "info", fmt.Sprintf("节点 %s 拨号超时，策略组「%s」已自动快测切换至 %s (%dms)", rawTag, g.Name, bestTag, bestDelay))
				}
				continue
			}
			_ = s.store.UpdateLatency(nodeID, -1)
			if g.ID == rs.activeGroupID {
				allTimedOutTriggered = true
			}
		}
	}
	if allTimedOutTriggered {
		if clash != nil {
			outageCtx, outageCancel := context.WithTimeout(context.Background(), 22*time.Second)
			s.tryEvaluateOutageOnce(outageCtx, clash.ProbeDelay, clash.ProbeGroupDelay)
			outageCancel()
		}
		return
	}

	if len(pinnedAutoGroups) == 0 && len(failoverSelectorGroups) == 0 && len(loadBalanceGroups) == 0 && !isActiveSingleNode {
		return
	}

	// Probe upstream detour groups before testing the failing node tag itself (breaks relay urltest deadlock).
	nodeHops := detourChainHopsForNode(nodeID, rs.activeGroupID, allNodes, groups)
	nodeTimeoutMS := computeProbeTimeoutMS(hs.ConnectTimeoutSeconds, nodeHops)
	if clash != nil && nodeHops > 0 {
		upCtx, upCancel := context.WithTimeout(context.Background(), time.Duration(nodeTimeoutMS+4000)*time.Millisecond)
		s.probeUpstreamDetourGroups(upCtx, nodeID, "", testURL, hs, clash.ProbeDelay, clash.ProbeGroupDelay)
		upCancel()
	}

	// Probe the exact failing outbound tag via live Clash API first (preserves --via-<groupID> detour chains!);
	// fall back to ephemeral ProbeNodesWithOptions when core is not running or tag isn't loaded.
	probeCtx, cancel := context.WithTimeout(context.Background(), time.Duration(nodeTimeoutMS+3000)*time.Millisecond)
	unreachable := true
	var measuredMS int64
	if orch.HasLoadedTag(rawTag) {
		if d, pErr := orch.ProbeProxyDelay(probeCtx, rawTag, testURL, nodeTimeoutMS); pErr == nil && d > 0 {
			unreachable = false
			measuredMS = int64(d)
			_ = s.store.UpdateLatency(nodeID, d)
		} else {
			_ = s.store.UpdateLatency(nodeID, -1)
		}
	} else if node := s.store.Get(nodeID); node != nil {
		localDNS, androidMode, protectPath, androidNetIfPath, defaultMark := s.probeEnvOptions()
		results := orch.ProbeNodesWithOptions(probeCtx, []*config.Node{node}, orchestrator.ProbeOptions{
			Mode:             "urltest",
			TestURL:          testURL,
			LocalDNS:         localDNS,
			AndroidMode:      androidMode,
			ProtectPath:      protectPath,
			AndroidNetIfPath: androidNetIfPath,
			DefaultMark:      defaultMark,
			Timeout:          time.Duration(nodeTimeoutMS) * time.Millisecond,
			AllNodes:         allNodes,
			AllGroups:        groups,
		})
		if res, ok := results[nodeID]; ok && res.Error == "" && res.LatencyMS > 0 {
			unreachable = false
			measuredMS = res.LatencyMS
			_ = s.store.UpdateLatency(nodeID, int(res.LatencyMS))
		} else {
			_ = s.store.UpdateLatency(nodeID, -1)
		}
	}
	cancel()

	reverted := false
	for _, g := range pinnedAutoGroups {
		trigger := effectiveGroupFailoverTrigger(g)
		highLatMS := effectiveGroupHighLatencyMS(g, hs)
		if !unreachable && (trigger == "unavailable_only" || measuredMS < highLatMS) {
			continue
		}
		reason := "连续报错且快速复测不可达"
		if !unreachable {
			reason = fmt.Sprintf("连续报错且延迟过高 (%dms ≥ %dms)", measuredMS, highLatMS)
		}
		gTimeoutMS := computeProbeTimeoutMS(hs.ConnectTimeoutSeconds, detourChainHopsForGroup(g, allNodes, groups))
		stepCtx, stepCancel := context.WithTimeout(context.Background(), time.Duration(gTimeoutMS+5000)*time.Millisecond)
		if s.revertPinnedGroupToAuto(stepCtx, g.ID, reason) {
			reverted = true
			_, _ = s.probeGroupWithFallback(stepCtx, g, sbcfg.GroupAutoTag(g.ID), testURL, gTimeoutMS, probeDelayFn, probeGroupDelayFn)
		}
		stepCancel()
	}
	for _, g := range failoverSelectorGroups {
		trigger := effectiveGroupFailoverTrigger(g)
		highLatMS := effectiveGroupHighLatencyMS(g, hs)
		if !unreachable && (trigger == "unavailable_only" || measuredMS < highLatMS) {
			continue
		}
		gTimeoutMS := computeProbeTimeoutMS(hs.ConnectTimeoutSeconds, detourChainHopsForGroup(g, allNodes, groups))
		stepCtx, stepCancel := context.WithTimeout(context.Background(), time.Duration(gTimeoutMS+6000)*time.Millisecond)
		_, _, sw, _ := s.probeAndReorderGroup(stepCtx, g.ID, "urltest", "", hs, false)
		stepCancel()
		if sw {
			reverted = true
		}
	}
	if unreachable && len(loadBalanceGroups) > 0 {
		for _, g := range loadBalanceGroups {
			if !s.tryClaimGroupFastProbe(g.ID, 15*time.Second) {
				continue
			}
			// Re-probe and re-shard loadbalance group so dead lb-shard-<groupID>-<idx> members are replaced.
			gTimeoutMS := computeProbeTimeoutMS(hs.ConnectTimeoutSeconds, detourChainHopsForGroup(g, allNodes, groups))
			lbCtx, lbCancel := context.WithTimeout(context.Background(), time.Duration(gTimeoutMS+6000)*time.Millisecond)
			_, lbResults, _, lbErr := s.probeAndReorderGroup(lbCtx, g.ID, "urltest", "", hs, false)
			lbCancel()
			if lbErr == nil {
				for _, res := range lbResults {
					if res.Error == "" && res.LatencyMS > 0 {
						reverted = true
						break
					}
				}
			}
		}
	}
	if unreachable && !reverted {
		if clash != nil {
			outageCtx, outageCancel := context.WithTimeout(context.Background(), 22*time.Second)
			s.tryEvaluateOutageOnce(outageCtx, clash.ProbeDelay, clash.ProbeGroupDelay)
			outageCancel()
		}
	}
}
