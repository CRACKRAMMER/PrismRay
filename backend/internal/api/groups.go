// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/CRACKRAMMER/PrismRay/backend/internal/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/orchestrator"
	sbcfg "github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/storage"
)

func (s *Server) handleGroups(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		groups, err := s.store.ListGroups()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, groups)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var group storage.Group
	if err := json.NewDecoder(r.Body).Decode(&group); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(group.ID) == "" {
		group.ID = newRandomID("grp-")
	}
	group.DetourID = strings.TrimSpace(group.DetourID)
	strat := storage.CanonicalGroupStrategy(group.Strategy)
	if strat != "selector" {
		// AutoFailover toggle only governs selector groups; non-selector strategies manage failover natively.
		group.AutoFailover = nil
	}
	rawTrigger := strings.TrimSpace(group.FailoverTrigger)
	group.FailoverTrigger = storage.CanonicalFailoverTrigger(rawTrigger)
	if rawTrigger != "" && group.FailoverTrigger == "" {
		http.Error(w, "无效的故障切换条件，仅支持 high_latency_or_unavailable 或 unavailable_only", http.StatusBadRequest)
		return
	}
	if group.HighLatencyMS != 0 && (group.HighLatencyMS < 100 || group.HighLatencyMS > 10000) {
		http.Error(w, "高延迟阈值需为 0（继承全局）或 100~10000 毫秒", http.StatusBadRequest)
		return
	}
	if strat == "loadbalance" {
		if group.LoadBalanceShards < 0 || group.LoadBalanceShards > storage.MaxLoadBalanceShardsLimit {
			http.Error(w, fmt.Sprintf("负载均衡并发节点数需为 0（默认 %d）或 1~%d", storage.DefaultLoadBalanceShards, storage.MaxLoadBalanceShardsLimit), http.StatusBadRequest)
			return
		}
		group.SelectedNodeID = ""
		group.ManualPin = false
	} else {
		group.LoadBalanceShards = 0
		if strings.TrimSpace(group.SelectedNodeID) == "" {
			group.ManualPin = false
		}
	}
	if err := sbcfg.ValidateGroupInterval(group.Interval); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if existingGroups, err := s.store.ListGroups(); err == nil {
		candidateGroups := append(existingGroups, group)
		if vErr := sbcfg.ValidateAllDetours(s.store.List(), candidateGroups); vErr != nil {
			http.Error(w, vErr.Error(), http.StatusBadRequest)
			return
		}
	}
	if group.SortOrder <= 0 {
		if existing, listErr := s.store.ListGroups(); listErr == nil {
			group.SortOrder = len(existing) + 1
		}
	}
	if err := s.store.SaveGroup(group); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.ensureOrchestrator().Status().Running {
		s.opMu.Lock()
		rs := s.runtimeState()
		_, _ = s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
		s.opMu.Unlock()
	}
	writeJSON(w, http.StatusOK, group)
}

func (s *Server) handleReorderGroups(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		GroupIDs []string `json:"group_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.store.ReorderGroups(req.GroupIDs); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.ensureOrchestrator().Status().Running {
		s.opMu.Lock()
		rs := s.runtimeState()
		_, _ = s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
		s.opMu.Unlock()
	}
	groups, err := s.store.ListGroups()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, groups)
}

func (s *Server) handleGroup(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "group id required", http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodDelete {
		err := s.store.DeleteGroup(id)
		if errors.Is(err, os.ErrNotExist) {
			http.Error(w, "group not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.clearDetourReferences(id)
		wasActive := s.runtimeState().activeGroupID == id
		if wasActive {
			s.setActiveGroupID("")
		}
		// Reconcile running core when a group is deleted so stale tags/active selection never linger (B9).
		if s.ensureOrchestrator().Status().Running {
			s.opMu.Lock()
			rs := s.runtimeState()
			if len(s.store.List()) == 0 {
				_ = s.stopCoreAndCleanupRoutes(r.Context(), true)
				s.persistWantRunning(false)
			} else {
				_, _ = s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
			}
			s.opMu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var group storage.Group
	if err := json.NewDecoder(r.Body).Decode(&group); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	group.ID = id
	group.DetourID = strings.TrimSpace(group.DetourID)
	strat := storage.CanonicalGroupStrategy(group.Strategy)
	if strat != "selector" {
		// AutoFailover toggle only governs selector groups; non-selector strategies manage failover natively.
		group.AutoFailover = nil
	}
	rawTrigger := strings.TrimSpace(group.FailoverTrigger)
	group.FailoverTrigger = storage.CanonicalFailoverTrigger(rawTrigger)
	if rawTrigger != "" && group.FailoverTrigger == "" {
		http.Error(w, "无效的故障切换条件，仅支持 high_latency_or_unavailable 或 unavailable_only", http.StatusBadRequest)
		return
	}
	if group.HighLatencyMS != 0 && (group.HighLatencyMS < 100 || group.HighLatencyMS > 10000) {
		http.Error(w, "高延迟阈值需为 0（继承全局）或 100~10000 毫秒", http.StatusBadRequest)
		return
	}
	if strat == "loadbalance" {
		if group.LoadBalanceShards < 0 || group.LoadBalanceShards > storage.MaxLoadBalanceShardsLimit {
			http.Error(w, fmt.Sprintf("负载均衡并发节点数需为 0（默认 %d）或 1~%d", storage.DefaultLoadBalanceShards, storage.MaxLoadBalanceShardsLimit), http.StatusBadRequest)
			return
		}
		group.SelectedNodeID = ""
		group.ManualPin = false
	} else {
		group.LoadBalanceShards = 0
		if strings.TrimSpace(group.SelectedNodeID) == "" {
			group.ManualPin = false
		}
	}
	if err := sbcfg.ValidateGroupInterval(group.Interval); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Ensure updating this group cannot introduce any node/group detour cycle (including 3-hop chains)
	// or turn an active detour group into loadbalance.
	if existingGroups, err := s.store.ListGroups(); err == nil {
		candidateGroups := make([]storage.Group, 0, len(existingGroups)+1)
		replaced := false
		for _, eg := range existingGroups {
			if eg.ID == group.ID {
				candidateGroups = append(candidateGroups, group)
				replaced = true
			} else {
				candidateGroups = append(candidateGroups, eg)
			}
		}
		if !replaced {
			candidateGroups = append(candidateGroups, group)
		}
		if vErr := sbcfg.ValidateAllDetours(s.store.List(), candidateGroups); vErr != nil {
			http.Error(w, vErr.Error(), http.StatusBadRequest)
			return
		}
	}
	if err := s.store.SaveGroup(group); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.ensureOrchestrator().Status().Running {
		s.opMu.Lock()
		rs := s.runtimeState()
		_, _ = s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
		s.opMu.Unlock()
	}
	writeJSON(w, http.StatusOK, group)
}

func (s *Server) handleGroupSelect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	groupID := strings.TrimSpace(r.PathValue("id"))
	if groupID == "" {
		http.Error(w, "group id required", http.StatusBadRequest)
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
		Auto   bool   `json:"auto,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)

	groups, err := s.store.ListGroups()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var foundGroup *storage.Group
	for i := range groups {
		if groups[i].ID == groupID {
			foundGroup = &groups[i]
			break
		}
	}
	if foundGroup == nil {
		http.Error(w, "group not found", http.StatusNotFound)
		return
	}

	strat := storage.CanonicalGroupStrategy(foundGroup.Strategy)
	if strat == "loadbalance" {
		http.Error(w, "负载均衡策略组按主域名自动分片，不支持手动选择单个节点", http.StatusBadRequest)
		return
	}

	// Restore automatic urltest / failover mode when node_id is empty or auto=true.
	restoreAuto := req.Auto || req.NodeID == ""
	if restoreAuto {
		if strat != "urltest" && strat != "failover" {
			http.Error(w, "node_id is required for selector groups", http.StatusBadRequest)
			return
		}
		if err := s.store.SetGroupSelection(groupID, "", false); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.opMu.Lock()
		defer s.opMu.Unlock()
		orch := s.ensureOrchestrator()
		if orch.Status().Running {
			if err := orch.HotSwitch(r.Context(), sbcfg.GroupTag(groupID), sbcfg.GroupAutoTag(groupID)); err != nil {
				rs := s.runtimeState()
				if _, applyErr := s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled); applyErr != nil {
					respondError(w, applyErr, http.StatusBadGateway)
					return
				}
			}
			orch.AppendLog("system", "info", fmt.Sprintf("策略组「%s」已恢复自动优选模式", foundGroup.Name))
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"group_id":   groupID,
			"node_id":    "",
			"manual_pin": false,
		})
		return
	}

	if s.store.Get(req.NodeID) == nil {
		http.Error(w, "node not found", http.StatusBadRequest)
		return
	}

	isManualPin := strat == "urltest" || strat == "failover"
	if err := s.store.SetGroupSelection(groupID, req.NodeID, isManualPin); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	s.opMu.Lock()
	defer s.opMu.Unlock()
	orch := s.ensureOrchestrator()
	if orch.Status().Running {
		memberTag := sbcfg.NodeTag(req.NodeID)
		if strings.TrimSpace(foundGroup.DetourID) != "" {
			if selNode := s.store.Get(req.NodeID); selNode != nil && !selNode.RequiresXray() {
				memberTag = sbcfg.GroupScopedNodeTag(req.NodeID, groupID)
			}
		}
		rs := s.runtimeState()
		if err := orch.HotSwitch(r.Context(), sbcfg.GroupTag(groupID), memberTag); err != nil {
			if _, applyErr := s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled); applyErr != nil {
				respondError(w, applyErr, http.StatusBadGateway)
				return
			}
		} else if rs.activeGroupID == groupID {
			// Also steer top-level "proxy" selector to this group only when it is already active.
			if err := orch.HotSwitch(r.Context(), "proxy", sbcfg.GroupTag(groupID)); err == nil {
				s.setKillSwitchBaseline(sbcfg.GroupTag(groupID))
			}
		}
		if isManualPin {
			nodeName := req.NodeID
			if n := s.store.Get(req.NodeID); n != nil {
				nodeName = n.DisplayName()
			}
			orch.AppendLog("system", "info", fmt.Sprintf("策略组「%s」已手动临时锁定至节点「%s」（超时或高延迟时将自动切回优选）", foundGroup.Name, nodeName))
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"group_id":   groupID,
		"node_id":    req.NodeID,
		"manual_pin": isManualPin,
	})
}

func effectiveProbeLatency(n *config.Node, res orchestrator.ProbeResult, hasRes bool) int64 {
	if hasRes {
		if res.Error != "" {
			return -1
		}
		if res.LatencyMS > 0 {
			return res.LatencyMS
		}
		if res.PingMS > 0 {
			return res.PingMS
		}
	}
	if n != nil {
		if n.Latency > 0 {
			return int64(n.Latency)
		}
		if n.PingMS > 0 {
			return int64(n.PingMS)
		}
		if n.Latency < 0 {
			return -1
		}
	}
	return 0
}

func isProbeReachable(mode string, n *config.Node, res orchestrator.ProbeResult, hasRes bool) bool {
	if hasRes {
		if res.Error != "" {
			return false
		}
		switch normalizeProbeMode(mode) {
		case "ping":
			return res.PingMS > 0
		case "speed_down":
			return res.LatencyMS > 0 || res.DownSpeedMbps > 0
		case "speed":
			return res.DownSpeedMbps > 0 || res.UpSpeedMbps > 0 || res.LatencyMS > 0
		case "full":
			return res.LatencyMS > 0 || res.DownSpeedMbps > 0 || res.PingMS > 0
		default:
			return res.LatencyMS > 0
		}
	}
	if n == nil {
		return false
	}
	return n.Latency > 0 || n.PingMS > 0 || n.DownSpeedMbps > 0
}

func groupPriorityBetter(aNode, bNode *config.Node, aRes, bRes orchestrator.ProbeResult, aHas, bHas bool, mode, rule string) bool {
	aOK := isProbeReachable(mode, aNode, aRes, aHas)
	bOK := isProbeReachable(mode, bNode, bRes, bHas)
	if aOK != bOK {
		return aOK
	}
	aLat := effectiveProbeLatency(aNode, aRes, aHas)
	bLat := effectiveProbeLatency(bNode, bRes, bHas)
	normMode := normalizeProbeMode(mode)
	var aDown, bDown float64
	if aNode != nil {
		aDown = aNode.DownSpeedMbps
	}
	if bNode != nil {
		bDown = bNode.DownSpeedMbps
	}
	if aHas && (aRes.DownSpeedMbps > 0 || normMode == "speed_down" || normMode == "speed" || normMode == "full") {
		aDown = aRes.DownSpeedMbps
	}
	if bHas && (bRes.DownSpeedMbps > 0 || normMode == "speed_down" || normMode == "speed" || normMode == "full") {
		bDown = bRes.DownSpeedMbps
	}

	switch normalizePriorityRule(rule) {
	case "speed_first":
		if aDown != bDown {
			return aDown > bDown
		}
	}

	aRank := aLat
	if aRank <= 0 {
		aRank = 1 << 30
	}
	bRank := bLat
	if bRank <= 0 {
		bRank = 1 << 30
	}
	if aRank != bRank {
		return aRank < bRank
	}
	return aDown > bDown
}

func resolveEffectiveGroupProbeMode(rawMode, effectiveRule string, forceSwitch bool) string {
	trimmed := strings.ToLower(strings.TrimSpace(rawMode))
	if trimmed == "" || trimmed == "auto" {
		if forceSwitch && normalizePriorityRule(effectiveRule) == "speed_first" {
			return "speed_down"
		}
		return "urltest"
	}
	return normalizeProbeMode(trimmed)
}

// probeUpstreamDetourGroupsFull recursively probes and applies strategy switches for every
// upstream detour policy group (bottom-up, outermost relay first) and waits for each upstream
// group's selection/runtime update to settle before probing the dependent group or node.
// When lightweightOnly is true (e.g. single-node probe), upstream groups only run lightweight
// urltest delay probes without triggering heavy speed_down downloads or overwriting healthy
// speed_first selections.
func (s *Server) probeUpstreamDetourGroupsFull(
	ctx context.Context,
	activeNodeID, activeGroupID string,
	hs HealthSettings,
	forceSwitch bool,
	lightweightOnly bool,
	visited map[string]bool,
) {
	if s.store == nil {
		return
	}
	allNodes := s.store.List()
	allGroups, err := s.store.ListGroups()
	if err != nil {
		return
	}
	upstreamGroups := collectUpstreamDetourGroups(activeNodeID, activeGroupID, allNodes, allGroups)
	for _, ug := range upstreamGroups {
		if visited[ug.ID] {
			continue
		}
		ugRule := normalizePriorityRule(hs.PriorityRule)
		if strings.TrimSpace(ug.PriorityRule) != "" {
			ugRule = normalizePriorityRule(ug.PriorityRule)
		}
		ugMode := "urltest"
		ugForce := forceSwitch
		if lightweightOnly {
			ugForce = false
		} else {
			ugMode = resolveEffectiveGroupProbeMode("auto", ugRule, forceSwitch)
		}
		_, _, _, _ = s.probeAndReorderGroupWithVisited(ctx, ug.ID, ugMode, ugRule, hs, ugForce, visited)
	}
}

func (s *Server) probeAndReorderGroup(
	ctx context.Context,
	groupID string,
	mode string,
	priorityRule string,
	hs HealthSettings,
	forceSwitch bool,
) (*storage.Group, []orchestrator.ProbeResult, bool, error) {
	return s.probeAndReorderGroupWithVisited(ctx, groupID, mode, priorityRule, hs, forceSwitch, map[string]bool{})
}

func (s *Server) probeAndReorderGroupWithVisited(
	ctx context.Context,
	groupID string,
	mode string,
	priorityRule string,
	hs HealthSettings,
	forceSwitch bool,
	visited map[string]bool,
) (*storage.Group, []orchestrator.ProbeResult, bool, error) {
	if visited == nil {
		visited = map[string]bool{}
	}
	if visited[groupID] {
		return nil, nil, false, nil
	}
	visited[groupID] = true

	groups, err := s.store.ListGroups()
	if err != nil {
		return nil, nil, false, err
	}
	var target *storage.Group
	for i := range groups {
		if groups[i].ID == groupID {
			cp := groups[i]
			target = &cp
			break
		}
	}
	if target == nil {
		return nil, nil, false, os.ErrNotExist
	}

	rule := normalizePriorityRule(hs.PriorityRule)
	if strings.TrimSpace(target.PriorityRule) != "" {
		rule = normalizePriorityRule(target.PriorityRule)
	}
	if strings.TrimSpace(priorityRule) != "" {
		rule = normalizePriorityRule(priorityRule)
	}
	normMode := resolveEffectiveGroupProbeMode(mode, rule, forceSwitch)
	testURL := hs.URL
	if strings.TrimSpace(testURL) == "" {
		testURL = defaultProbeURL
	}

	// Pre-probe all upstream detour relay groups first (bottom-up), waiting for each upstream
	// group's strategy selection / HotSwitch / runtime update to finish before probing this group.
	if normMode != "ping" {
		s.probeUpstreamDetourGroupsFull(ctx, "", target.ID, hs, forceSwitch, false, visited)
		// Reload groups & target after upstream detour groups finish updating store/runtime.
		if refreshedGroups, gErr := s.store.ListGroups(); gErr == nil {
			groups = refreshedGroups
			for i := range groups {
				if groups[i].ID == groupID {
					cp := groups[i]
					target = &cp
					break
				}
			}
		}
	}

	memberNodes := make([]*config.Node, 0, len(target.NodeIDs))
	nodeByID := make(map[string]*config.Node, len(target.NodeIDs))
	for _, nid := range target.NodeIDs {
		if n := s.store.Get(nid); n != nil {
			memberNodes = append(memberNodes, n)
			nodeByID[nid] = n
		}
	}
	if len(memberNodes) == 0 {
		return target, []orchestrator.ProbeResult{}, false, nil
	}

	computeLBShards := func(ids []string) []string {
		var healthy []string
		for _, id := range ids {
			if n := s.store.Get(id); n != nil && n.Latency >= 0 {
				healthy = append(healthy, id)
			}
		}
		if len(healthy) == 0 {
			healthy = append([]string(nil), ids...)
		}
		shardLimit := sbcfg.EffectiveLoadBalanceShards(*target)
		if len(healthy) > shardLimit {
			healthy = healthy[:shardLimit]
		}
		return healthy
	}
	var prevLBShards []string
	if storage.CanonicalGroupStrategy(target.Strategy) == "loadbalance" {
		prevLBShards = computeLBShards(target.NodeIDs)
	}

	var ordered []orchestrator.ProbeResult
	var rawResults map[string]orchestrator.ProbeResult
	orch := s.ensureOrchestrator()
	allNodes := s.store.List()
	groupHops := detourChainHopsForGroup(*target, allNodes, groups)
	probeTimeoutMS := computeProbeTimeoutMS(hs.ConnectTimeoutSeconds, groupHops)
	probeTimeout := time.Duration(probeTimeoutMS) * time.Millisecond
	if probeTimeout < 10*time.Second {
		probeTimeout = 10 * time.Second
	}

	if strings.TrimSpace(target.DetourID) != "" && normMode == "urltest" && orch.Status().Running {
		// Resolve detour-scoped tags per member so a single Xray/unloaded member never forces
		// the remaining sing-box members to lose the group's relay detour chain.
		rawResults = make(map[string]orchestrator.ProbeResult, len(memberNodes))
		ordered = make([]orchestrator.ProbeResult, len(memberNodes))
		var fallbackNodes []*config.Node
		fallbackIdx := map[string]int{}
		var wg sync.WaitGroup
		var mu sync.Mutex
		sem := make(chan struct{}, 6)
		for idx, n := range memberNodes {
			scopedTag := sbcfg.GroupScopedNodeTag(n.ID, target.ID)
			if !orch.HasLoadedTag(scopedTag) {
				fallbackNodes = append(fallbackNodes, n)
				fallbackIdx[n.ID] = idx
				continue
			}
			wg.Add(1)
			go func(i int, node *config.Node, tag string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				nodeHops := detourChainHopsForNode(node.ID, target.ID, allNodes, groups)
				memberTimeoutMS := computeProbeTimeoutMS(hs.ConnectTimeoutSeconds, nodeHops)
				d, pErr := orch.ProbeProxyDelay(ctx, tag, testURL, memberTimeoutMS)
				res := orchestrator.ProbeResult{NodeID: node.ID, Mode: "urltest"}
				if pErr == nil && d > 0 {
					res.LatencyMS = int64(d)
					_ = s.store.UpdateLatency(node.ID, d)
				} else {
					if pErr != nil {
						res.Error = pErr.Error()
					} else {
						res.Error = "timeout"
					}
					_ = s.store.UpdateLatency(node.ID, -1)
				}
				mu.Lock()
				ordered[i] = res
				rawResults[node.ID] = res
				mu.Unlock()
			}(idx, n, scopedTag)
		}
		wg.Wait()
		if len(fallbackNodes) > 0 {
			_, fbRaw := s.probeNodesAndPersistWithGroupDetour(ctx, fallbackNodes, normMode, testURL, hs.SpeedDownURL, hs.SpeedUpURL, probeTimeout, target.DetourID)
			for _, fn := range fallbackNodes {
				res, ok := fbRaw[fn.ID]
				if !ok {
					res = orchestrator.ProbeResult{NodeID: fn.ID, LatencyMS: -1, Mode: normMode, Error: "no probe result"}
				}
				ordered[fallbackIdx[fn.ID]] = res
				rawResults[fn.ID] = res
			}
		}
	} else {
		ordered, rawResults = s.probeNodesAndPersistWithGroupDetour(ctx, memberNodes, normMode, testURL, hs.SpeedDownURL, hs.SpeedUpURL, probeTimeout, target.DetourID)
	}

	rankedIDs := append([]string(nil), target.NodeIDs...)
	sort.SliceStable(rankedIDs, func(i, j int) bool {
		idA, idB := rankedIDs[i], rankedIDs[j]
		rA, okA := rawResults[idA]
		rB, okB := rawResults[idB]
		return groupPriorityBetter(nodeByID[idA], nodeByID[idB], rA, rB, okA, okB, normMode, rule)
	})
	target.NodeIDs = rankedIDs

	switched := false
	revertedToAuto := false
	speedSelected := false
	bestID := rankedIDs[0]
	bestRes, hasBestRes := rawResults[bestID]
	bestReachable := isProbeReachable(normMode, nodeByID[bestID], bestRes, hasBestRes)
	bestLat := effectiveProbeLatency(nodeByID[bestID], bestRes, hasBestRes)
	isSpeedMode := normMode == "speed_down" || normMode == "speed" || normMode == "full"

	strat := storage.CanonicalGroupStrategy(target.Strategy)
	trigger := effectiveGroupFailoverTrigger(*target)
	highLatMS := effectiveGroupHighLatencyMS(*target, hs)

	switch strat {
	case "loadbalance":
		// Loadbalance shards automatically across healthy members; never retain a single selected node.
		target.SelectedNodeID = ""
		target.ManualPin = false

	case "urltest", "failover":
		// When user manually pinned a node inside urltest/failover, keep it pinned until either:
		// 1. Pinned node becomes unreachable (timeout/error), OR
		// 2. trigger is high_latency_or_unavailable AND pinned node exceeds effective highLatMS while a faster healthy member exists.
		prevSelected := target.SelectedNodeID
		if target.ManualPin && prevSelected != "" {
			prevRes, hasPrevRes := rawResults[prevSelected]
			prevReachable := isProbeReachable(normMode, nodeByID[prevSelected], prevRes, hasPrevRes)
			prevLat := effectiveProbeLatency(nodeByID[prevSelected], prevRes, hasPrevRes)
			highLatencyExceeded := trigger != "unavailable_only" && prevLat >= highLatMS && bestReachable && bestID != prevSelected && bestLat > 0 && bestLat < highLatMS
			if !prevReachable || highLatencyExceeded {
				reason := "不可达"
				if prevReachable {
					reason = fmt.Sprintf("延迟过高 (%dms ≥ %dms)", prevLat, highLatMS)
				}
				target.ManualPin = false
				if isSpeedMode && bestReachable && bestID != "" {
					target.SelectedNodeID = bestID
					speedSelected = true
				} else {
					target.SelectedNodeID = ""
					revertedToAuto = true
				}
				switched = true
				s.ensureOrchestrator().AppendLog("system", "warn", fmt.Sprintf("策略组「%s」手动锁定节点%s，已自动切回优选模式", target.Name, reason))
			}
		} else if isSpeedMode && bestReachable && bestID != "" {
			// Speed-prioritized probe on urltest/failover selects and hot-switches the bandwidth winner
			// directly (keeping ManualPin=false so failure recovery still reverts to auto urltest).
			target.ManualPin = false
			target.SelectedNodeID = bestID
			speedSelected = true
			switched = target.SelectedNodeID != prevSelected
		} else if !forceSwitch && rule == "speed_first" && prevSelected != "" {
			// Lightweight urltest check (e.g. upstream detour health verify): keep an existing
			// speed_first selection if it is still reachable; revert to auto only if unreachable.
			prevRes, hasPrevRes := rawResults[prevSelected]
			if isProbeReachable(normMode, nodeByID[prevSelected], prevRes, hasPrevRes) {
				target.ManualPin = false
				speedSelected = true
			} else {
				target.ManualPin = false
				target.SelectedNodeID = ""
				revertedToAuto = true
				switched = true
			}
		} else {
			target.ManualPin = false
			target.SelectedNodeID = ""
			if prevSelected != "" {
				revertedToAuto = true
				switched = true
			}
		}

	default:
		allowAutoFailover := effectiveGroupAutoFailover(*target, hs.Failover)
		manualPinnedNoSwitch := target.AutoFailover != nil && !*target.AutoFailover && target.SelectedNodeID != ""
		canSwitchSelected := (forceSwitch && !manualPinnedNoSwitch) || (!forceSwitch && allowAutoFailover)

		if bestReachable && canSwitchSelected {
			prevSelected := target.SelectedNodeID
			if (forceSwitch && !manualPinnedNoSwitch) || prevSelected == "" {
				target.SelectedNodeID = bestID
			} else if prevSelected != bestID {
				prevRes, hasPrevRes := rawResults[prevSelected]
				prevReachable := isProbeReachable(normMode, nodeByID[prevSelected], prevRes, hasPrevRes)
				prevLat := effectiveProbeLatency(nodeByID[prevSelected], prevRes, hasPrevRes)
				tol := int64(target.ToleranceMS)
				if tol <= 0 {
					tol = int64(hs.ToleranceMS)
				}
				if tol <= 0 {
					tol = 50
				}
				highLatencyTriggered := trigger != "unavailable_only" && prevLat >= highLatMS && bestLat > 0 && bestLat < highLatMS && prevLat-bestLat >= tol
				if !prevReachable || highLatencyTriggered {
					target.SelectedNodeID = bestID
				}
			}
			switched = target.SelectedNodeID != "" && target.SelectedNodeID != prevSelected
		}
	}

	if err := s.store.SaveGroup(*target); err != nil {
		return nil, ordered, false, err
	}

	if s.ensureOrchestrator().Status().Running {
		s.opMu.Lock()
		orch := s.ensureOrchestrator()
		if (strat == "selector" || ((strat == "urltest" || strat == "failover") && speedSelected)) && target.SelectedNodeID != "" {
			memberTag := sbcfg.NodeTag(target.SelectedNodeID)
			if strings.TrimSpace(target.DetourID) != "" {
				if n := nodeByID[target.SelectedNodeID]; n != nil && !n.RequiresXray() {
					memberTag = sbcfg.GroupScopedNodeTag(target.SelectedNodeID, target.ID)
				}
			}
			_ = orch.HotSwitch(ctx, sbcfg.GroupTag(target.ID), memberTag)
		} else if (strat == "urltest" || strat == "failover") && revertedToAuto {
			_ = orch.HotSwitch(ctx, sbcfg.GroupTag(target.ID), sbcfg.GroupAutoTag(target.ID))
		} else if strat == "loadbalance" {
			newLBShards := computeLBShards(target.NodeIDs)
			shardsChanged := len(newLBShards) != len(prevLBShards)
			if !shardsChanged {
				for i := range newLBShards {
					if newLBShards[i] != prevLBShards[i] {
						shardsChanged = true
						break
					}
				}
			}
			if shardsChanged {
				rs := s.runtimeState()
				_, _ = s.reconcileRuntime(ctx, rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
			}
		}
		s.opMu.Unlock()

		// For running unpinned urltest/failover groups without a speed_first winner, ensure sing-box's
		// live URLTestGroup evicts any failed member or reflects sandbox probe changes before returning.
		// Never overwrite a speed_first bandwidth winner with a latency-only urltest selection.
		if (strat == "urltest" || strat == "failover") && !target.ManualPin && !speedSelected && normMode != "ping" {
			anyFailed := false
			for _, res := range rawResults {
				if res.Error != "" || res.LatencyMS < 0 {
					anyFailed = true
					break
				}
			}
			if revertedToAuto || anyFailed || normMode != "urltest" {
				if clash := s.ensureOrchestrator().ClashClient(); clash != nil {
					_, _ = s.probeGroupWithFallback(ctx, *target, sbcfg.GroupAutoTag(target.ID), testURL, probeTimeoutMS, clash.ProbeDelay, clash.ProbeGroupDelay)
				}
			}
		}
	}

	s.maybeRecoverOutageFromManualProbe(ctx, rawResults)
	return target, ordered, switched, nil
}

func effectiveGroupAutoFailover(g storage.Group, globalDefault bool) bool {
	if storage.CanonicalGroupStrategy(g.Strategy) != "selector" {
		return true
	}
	if g.AutoFailover != nil {
		return *g.AutoFailover
	}
	return globalDefault
}

func effectiveGroupFailoverTrigger(g storage.Group) string {
	if t := storage.CanonicalFailoverTrigger(g.FailoverTrigger); t != "" {
		return t
	}
	return "high_latency_or_unavailable"
}

func effectiveGroupHighLatencyMS(g storage.Group, hs HealthSettings) int64 {
	if g.HighLatencyMS >= 100 && g.HighLatencyMS <= 10000 {
		return int64(g.HighLatencyMS)
	}
	if hs.HighLatencyMS >= 100 && hs.HighLatencyMS <= 10000 {
		return int64(hs.HighLatencyMS)
	}
	return defaultHighLatencyMS
}

func (s *Server) handleGroupProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	groupID := strings.TrimSpace(r.PathValue("id"))
	if groupID == "" {
		http.Error(w, "group id required", http.StatusBadRequest)
		return
	}
	var req struct {
		Mode         string `json:"mode,omitempty"`
		PriorityRule string `json:"priority_rule,omitempty"`
		URL          string `json:"url,omitempty"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	hs, _ := s.healthSettings()
	if strings.TrimSpace(req.URL) != "" {
		clean, err := validateHTTPSProbeURL(req.URL)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		hs.URL = clean
	}
	group, results, switched, err := s.probeAndReorderGroup(r.Context(), groupID, req.Mode, req.PriorityRule, hs, true)
	if errors.Is(err, os.ErrNotExist) {
		http.Error(w, "group not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	rule := normalizePriorityRule(hs.PriorityRule)
	if group != nil && strings.TrimSpace(group.PriorityRule) != "" {
		rule = normalizePriorityRule(group.PriorityRule)
	}
	if strings.TrimSpace(req.PriorityRule) != "" {
		rule = normalizePriorityRule(req.PriorityRule)
	}
	usedMode := resolveEffectiveGroupProbeMode(req.Mode, rule, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"group":         group,
		"results":       results,
		"switched":      switched,
		"priority_rule": rule,
		"mode":          usedMode,
	})
}

func matchesNodeSearch(values []string, query string) bool {
	for _, value := range values {
		if strings.Contains(strings.ToLower(value), query) {
			return true
		}
	}
	return false
}
