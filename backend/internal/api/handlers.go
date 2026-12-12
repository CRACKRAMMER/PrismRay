// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	authservice "github.com/CRACKRAMMER/PrismRay/backend/internal/auth"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/orchestrator"
	sbcfg "github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/ruleset"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/tun"
	"github.com/gorilla/websocket"
)

func newRandomID(prefix string) string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err == nil {
		return prefix + hex.EncodeToString(b)
	}
	return fmt.Sprintf("%s%d", prefix, time.Now().UnixNano())
}

func (s *Server) buildStatusPayload() map[string]any {
	st := s.ensureOrchestrator().Status()
	profile, err := s.routingProfile()
	mode := "rule"
	if err == nil && profile.Mode != "" {
		mode = profile.Mode
	}
	ksTripped, outageActive, allTimedOut, ksReason, _, recoveryAttempt, nextRecoveryAt := s.outageSnapshot()
	nextRecoveryStr := ""
	if !nextRecoveryAt.IsZero() && (outageActive || ksTripped) {
		nextRecoveryStr = nextRecoveryAt.UTC().Format(time.RFC3339)
	}
	outagePolicy := profile.EffectiveOutagePolicy()
	statusStr := "stopped"
	if st.Running {
		statusStr = "running"
	}
	rs := s.runtimeState()
	activeNodeID := rs.activeNodeID
	activeGroupID := rs.activeGroupID
	if activeNodeID == "" && activeGroupID == "" {
		activeNodeID = st.ActiveNodeID
		activeGroupID = st.ActiveGroupID
	}
	activeNodeName := ""
	if activeNodeID != "" {
		if n := s.store.Get(activeNodeID); n != nil {
			activeNodeName = strings.TrimSpace(n.DisplayName())
		}
	}
	activeGroupName := ""
	activeResolvedNodeName := ""
	var liveGroupNodes map[string]string
	if st.Running {
		liveGroupNodes = s.ensureOrchestrator().ResolveAllGroupSelections(context.Background())
	}
	if activeGroupID != "" {
		var selectedNodeID string
		if groups, gErr := s.store.ListGroups(); gErr == nil {
			for _, g := range groups {
				if g.ID == activeGroupID {
					activeGroupName = strings.TrimSpace(g.Name)
					selectedNodeID = strings.TrimSpace(g.SelectedNodeID)
					break
				}
			}
		}
		if liveID := liveGroupNodes[activeGroupID]; liveID != "" {
			if n := s.store.Get(liveID); n != nil {
				activeResolvedNodeName = strings.TrimSpace(n.DisplayName())
			}
		}
		if activeResolvedNodeName == "" && selectedNodeID != "" {
			if n := s.store.Get(selectedNodeID); n != nil {
				activeResolvedNodeName = strings.TrimSpace(n.DisplayName())
			}
		}
	}
	mixedListen := "127.0.0.1"
	defaultInterface := ""
	tproxyPort := 0
	tproxyMode := "tproxy"
	routerTUNStack := ""
	if cfg := s.configSnapshot(); cfg != nil {
		if strings.TrimSpace(cfg.SingBox.MixedListen) != "" {
			mixedListen = strings.Trim(strings.TrimSpace(cfg.SingBox.MixedListen), "[]")
		}
		defaultInterface = strings.TrimSpace(cfg.SingBox.DefaultInterface)
		tproxyPort = cfg.SingBox.TProxyPort
		routerTUNStack = strings.TrimSpace(cfg.SingBox.RouterTUNStack)
		if routerTUNStack != "" {
			tproxyMode = "tun-" + strings.ToLower(routerTUNStack)
		}
	}
	tproxyActive := st.Running && (tproxyPort > 0 || routerTUNStack != "") && s.routerTProxyCapability().Supported
	lanRelayActive := tproxyActive
	fakeIPDisabled := tproxyActive
	if s.isLinuxDesktopTProxyMode() {
		dcfg := s.loadDesktopTProxyConfig()
		tproxyMode = dcfg.Mode
		if dcfg.Mode == "tproxy" || dcfg.LanRelayEnabled {
			tproxyActive = st.Running && s.desktopTProxyMounted.Load()
			lanRelayActive = tproxyActive && dcfg.LanRelayEnabled
			fakeIPDisabled = tproxyActive
			if dcfg.Mode == "tproxy" && tproxyPort == 0 {
				tproxyPort = dcfg.TProxyPort
			}
		} else {
			// Standard Linux Desktop TUN (auto_route, no LAN relay) is NOT router TPROXY and supports FakeIP (B3).
			tproxyActive = false
			lanRelayActive = false
			fakeIPDisabled = false
		}
	}
	ifaces, primaryDefaultIface, physIPv4Count, _ := inspectNetworkInterfaces()
	nicRes := resolveEffectiveMultiNICRouting(defaultInterface, ifaces, primaryDefaultIface, physIPv4Count)
	return map[string]any{
		"status":                        statusStr,
		"app_version":                   AppVersion,
		"capabilities":                  s.runtimeCapabilities(),
		"running":                       st.Running,
		"singbox_running":               st.SingBoxRunning,
		"xray_running":                  st.XrayRunning,
		"singbox_pid":                   st.SingBoxPID,
		"xray_pid":                      st.XrayPID,
		"active_node_id":                activeNodeID,
		"active_group_id":               activeGroupID,
		"active_node_name":              activeNodeName,
		"active_group_name":             activeGroupName,
		"active_resolved_node_name":     activeResolvedNodeName,
		"live_group_nodes":              liveGroupNodes,
		"active_tag":                    st.ActiveTag,
		"tun_enabled":                   st.TUNEnabled,
		"tproxy_enabled":                tproxyActive,
		"lan_relay_active":              lanRelayActive,
		"fakeip_disabled":               fakeIPDisabled,
		"tproxy_mode":                   tproxyMode,
		"tproxy_port":                   tproxyPort,
		"default_interface":             defaultInterface,
		"effective_default_interface":   nicRes.EffectiveDefault,
		"default_interface_auto_pinned": nicRes.AutoPinned,
		"default_interface_fallback":    nicRes.FellBack,
		"primary_default_interface":     primaryDefaultIface,
		"physical_ipv4_count":           physIPv4Count,
		"multi_nic_detected":            physIPv4Count >= 2,
		"android_mode":                  st.AndroidMode,
		"android_vpn_active":            s.ensureAndroidVPN().Status().Active,
		"mixed_listen":                  mixedListen,
		"mixed_port":                    st.MixedPort,
		"clash_api_port":                st.ClashAPIPort,
		"uptime_seconds":                st.UptimeSeconds,
		"last_error":                    st.LastError,
		"skipped_naive":                 st.SkippedNaive,
		"resolved_singbox":              st.ResolvedSingBox,
		"resolved_xray":                 st.ResolvedXray,
		"listener_health":               rs.listenerHealth,
		"mode":                          mode,
		"system_proxy_enabled":          s.proxyManager().Active(),
		"system_proxy_wanted":           rs.systemProxyWanted,
		"kill_switch_enabled":           profile.KillSwitchEnabled(),
		"kill_switch_tripped":           ksTripped,
		"kill_switch_reason":            ksReason,
		"outage_policy":                 outagePolicy,
		"outage_active":                 outageActive,
		"all_nodes_timed_out":           allTimedOut,
		"recovery_attempt":              recoveryAttempt,
		"next_recovery_probe_at":        nextRecoveryStr,
	}
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	s.opMu.Lock()
	rs := s.runtimeState()
	st, err := s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
	s.opMu.Unlock()
	if err != nil {
		respondError(w, err, http.StatusBadGateway)
		return
	}
	if s.runtimeState().systemProxyWanted && st.Running && st.MixedPort > 0 && !s.proxyManager().Active() {
		_ = s.proxyManager().Enable(st.MixedPort)
	}
	writeJSON(w, http.StatusOK, s.buildStatusPayload())
}

// stopCoreAndCleanupRoutes stops transparent firewall rules, terminates cores,
// idempotently cleans stale Linux TUN routes/nftables, and optionally restores system proxy.
// Caller must hold s.opMu.
func (s *Server) stopCoreAndCleanupRoutes(ctx context.Context, restoreProxy bool) error {
	s.stopRouterTProxyIfActive()
	err := s.ensureOrchestrator().Stop()
	if (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && s.mode != authservice.ModeAndroid {
		_ = tun.CleanupStaleRoutes(ctx, s.effectiveSudoPassword())
	}
	if restoreProxy && s.proxyManager().Active() {
		_ = s.RestoreSystemProxy()
	}
	return err
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.persistWantRunning(false)
	s.clearKillSwitch()
	if err := s.stopCoreAndCleanupRoutes(r.Context(), true); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, s.buildStatusPayload())
}

func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.stopRouterTProxyIfActive()
	_ = s.ensureOrchestrator().Stop()
	rs := s.runtimeState()
	st, err := s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
	if err != nil {
		if (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && s.mode != authservice.ModeAndroid {
			_ = tun.CleanupStaleRoutes(r.Context(), s.effectiveSudoPassword())
		}
		respondError(w, err, http.StatusBadGateway)
		return
	}
	if rs.systemProxyWanted && st.Running && st.MixedPort > 0 && s.mode != authservice.ModeAndroid && !s.proxyManager().Active() {
		_ = s.proxyManager().Enable(st.MixedPort)
	}
	writeJSON(w, http.StatusOK, s.buildStatusPayload())
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.buildStatusPayload())
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if !websocket.IsWebSocketUpgrade(r) {
		writeJSON(w, http.StatusOK, s.ensureOrchestrator().LogHistory(200))
		return
	}
	upgrader := websocket.Upgrader{
		CheckOrigin: func(req *http.Request) bool { return s.originAllowed(req) },
	}
	c, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer c.Close()

	orch := s.ensureOrchestrator()
	ch, unsub := orch.SubscribeLogs()
	defer unsub()

	disconnected := watchDisconnect(c)
	authTicker := time.NewTicker(2 * time.Second)
	defer authTicker.Stop()
	revokedCh := s.wsRevocationSignal()

	var lastSeq uint64
	for _, entry := range orch.LogHistory(200) {
		if !s.wsAuthActive(r) {
			closeWebSocketUnauthorized(c)
			return
		}
		lastSeq = entry.Seq
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := c.WriteJSON(entry); err != nil {
			return
		}
	}
	for {
		select {
		case <-revokedCh:
			if !s.wsAuthActive(r) {
				closeWebSocketUnauthorized(c)
				return
			}
			revokedCh = s.wsRevocationSignal()
		case <-authTicker.C:
			if !s.wsAuthActive(r) {
				closeWebSocketUnauthorized(c)
				return
			}
		case entry, ok := <-ch:
			if !ok {
				return
			}
			if !s.wsAuthActive(r) {
				closeWebSocketUnauthorized(c)
				return
			}
			if entry.Seq <= lastSeq {
				continue
			}
			lastSeq = entry.Seq
			_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.WriteJSON(entry); err != nil {
				return
			}
		case <-disconnected:
			return
		case <-r.Context().Done():
			return
		}
	}
}

func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	if !websocket.IsWebSocketUpgrade(r) {
		client := s.ensureOrchestrator().ClashClient()
		if client == nil {
			writeJSON(w, http.StatusOK, map[string]int64{
				"up":          0,
				"down":        0,
				"proxy_up":    0,
				"proxy_down":  0,
				"direct_up":   0,
				"direct_down": 0,
			})
			return
		}
		snap, err := client.GetConnections(r.Context())
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]int64{
				"up":          0,
				"down":        0,
				"proxy_up":    0,
				"proxy_down":  0,
				"direct_up":   0,
				"direct_down": 0,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]int64{
			"up":             0,
			"down":           0,
			"proxy_up":       0,
			"proxy_down":     0,
			"direct_up":      0,
			"direct_down":    0,
			"upload_total":   snap.UploadTotal,
			"download_total": snap.DownloadTotal,
		})
		return
	}

	upgrader := websocket.Upgrader{
		CheckOrigin: func(req *http.Request) bool { return s.originAllowed(req) },
	}
	c, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer c.Close()

	disconnected := watchDisconnect(c)
	hub := s.ensureConnectionsHub()
	ratesCh, unsub := hub.SubscribeTraffic()
	defer unsub()

	authTicker := time.NewTicker(2 * time.Second)
	defer authTicker.Stop()
	revokedCh := s.wsRevocationSignal()

	for {
		select {
		case <-revokedCh:
			if !s.wsAuthActive(r) {
				closeWebSocketUnauthorized(c)
				return
			}
			revokedCh = s.wsRevocationSignal()
		case <-authTicker.C:
			if !s.wsAuthActive(r) {
				closeWebSocketUnauthorized(c)
				return
			}
		case rates := <-ratesCh:
			if !s.wsAuthActive(r) {
				closeWebSocketUnauthorized(c)
				return
			}
			_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.WriteJSON(rates); err != nil {
				return
			}
		case <-disconnected:
			return
		case <-r.Context().Done():
			return
		}
	}
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request)     { s.applyNode(w, r, true) }
func (s *Server) handleApplyConfig(w http.ResponseWriter, r *http.Request) { s.applyNode(w, r, false) }

func (s *Server) applyNode(w http.ResponseWriter, r *http.Request, connect bool) {
	var req struct {
		NodeID  string       `json:"node_id"`
		GroupID string       `json:"group_id"`
		Node    *config.Node `json:"node"`
	}
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
	}

	s.opMu.Lock()
	defer s.opMu.Unlock()

	targetNodeID := strings.TrimSpace(req.NodeID)
	targetGroupID := strings.TrimSpace(req.GroupID)

	if req.Node != nil {
		if err := s.validateCandidateNode(req.Node); err != nil {
			respondError(w, err, http.StatusBadRequest)
			return
		}
		node := req.Node
		if strings.TrimSpace(node.ID) == "" {
			node.ID = newRandomID("node-")
		}
		existing := s.store.Get(node.ID)
		if existing != nil {
			if err := s.store.Update(node); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		} else {
			if err := s.store.Add(node); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		targetNodeID = node.ID
		targetGroupID = ""
	}

	if targetGroupID != "" && targetNodeID != "" && req.Node == nil {
		// Defensive mutual exclusion: if a legacy caller submits both a saved group_id and a
		// fallback node_id, preserve the active policy group rather than overwriting it.
		if s.runtimeState().activeGroupID == targetGroupID {
			targetNodeID = ""
		}
	}

	if targetNodeID != "" {
		if s.store.Get(targetNodeID) == nil {
			http.Error(w, "node not found", http.StatusBadRequest)
			return
		}
		targetGroupID = ""
	} else if targetGroupID != "" {
		groups, err := s.store.ListGroups()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		found := false
		for _, g := range groups {
			if g.ID == targetGroupID {
				found = true
				break
			}
		}
		if !found {
			http.Error(w, "group not found", http.StatusBadRequest)
			return
		}
	} else {
		rs := s.runtimeState()
		targetNodeID = rs.activeNodeID
		targetGroupID = rs.activeGroupID
		if targetNodeID == "" && targetGroupID == "" {
			nodes := s.store.List()
			if len(nodes) > 0 {
				targetNodeID = nodes[0].ID
			}
		}
	}

	// Preserve existing behavior: connect always ensures running; apply also starts/reloads runtime
	// so config changes take effect atomically and invalid configs fail before replacing running state.
	_ = connect
	rs := s.runtimeState()
	st, err := s.reconcileRuntime(r.Context(), targetNodeID, targetGroupID, rs.tunEnabled)
	if err != nil {
		respondError(w, err, http.StatusBadGateway)
		return
	}
	if rs.systemProxyWanted && st.Running && st.MixedPort > 0 && !s.proxyManager().Active() {
		_ = s.proxyManager().Enable(st.MixedPort)
	}
	writeJSON(w, http.StatusOK, s.buildStatusPayload())
}

func (s *Server) handleGetServerConfig(w http.ResponseWriter, _ *http.Request) {
	liveCfg := s.configSnapshot()
	if liveCfg == nil {
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"server": liveCfg.Server,
		"sing_box": map[string]any{
			"mixed_port":     liveCfg.SingBox.MixedPort,
			"clash_api_port": liveCfg.SingBox.ClashAPIPort,
			"rule_set_dir":   liveCfg.SingBox.RuleSetDir,
			"auto_update":    liveCfg.SingBox.AutoUpdate,
		},
		"xray": map[string]any{
			"socks_port":  liveCfg.Xray.SocksPort,
			"stats_port":  liveCfg.Xray.StatsPort,
			"auto_update": liveCfg.Xray.AutoUpdate,
		},
		"storage": liveCfg.Storage,
	})
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	groupID := strings.TrimSpace(r.URL.Query().Get("group"))
	search := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("search")))
	if search == "" {
		search = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	}
	var allowedIDs map[string]bool
	if groupID != "" {
		groups, err := s.store.ListGroups()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for _, g := range groups {
			if g.ID == groupID {
				allowedIDs = make(map[string]bool, len(g.NodeIDs))
				for _, id := range g.NodeIDs {
					allowedIDs[id] = true
				}
				break
			}
		}
		if allowedIDs == nil {
			writeJSON(w, http.StatusOK, []*config.Node{})
			return
		}
	}

	nodes := s.store.List()
	filtered := make([]*config.Node, 0, len(nodes))
	for _, n := range nodes {
		if allowedIDs != nil && !allowedIDs[n.ID] {
			continue
		}
		if search != "" && !matchesNodeSearch([]string{n.DisplayName(), n.Name, n.UserAlias, n.Address, string(n.Protocol), n.SubID}, search) {
			continue
		}
		filtered = append(filtered, n)
	}
	writeJSON(w, http.StatusOK, filtered)
}

func (s *Server) clearDetourReferences(deletedID string) {
	deletedID = strings.TrimSpace(deletedID)
	if deletedID == "" || s.store == nil {
		return
	}
	for _, n := range s.store.List() {
		if n != nil && strings.TrimSpace(n.DetourID) == deletedID {
			copyNode := *n
			copyNode.DetourID = ""
			_ = s.store.Update(&copyNode)
		}
	}
	if groups, err := s.store.ListGroups(); err == nil {
		for _, g := range groups {
			if strings.TrimSpace(g.DetourID) == deletedID {
				g.DetourID = ""
				_ = s.store.SaveGroup(g)
			}
		}
	}
	if tsCfg, err := s.tailscaleConfig(false); err == nil && strings.TrimSpace(tsCfg.DetourID) == deletedID {
		tsCfg.DetourID = ""
		tsCfg.AuthKey = ""
		tsCfg.HasAuthKey = false
		tsCfg.ClearAuthKey = false
		_ = s.store.PutSetting(tailscaleSettingKey, tsCfg)
	}
}

func (s *Server) validateNodeDetour(candidate *config.Node) error {
	if candidate == nil || s.store == nil {
		return nil
	}
	nodes := s.store.List()
	replaced := false
	for i, existing := range nodes {
		if existing != nil && existing.ID == candidate.ID && candidate.ID != "" {
			nodes[i] = candidate
			replaced = true
			break
		}
	}
	if !replaced {
		nodes = append(nodes, candidate)
	}
	groups, err := s.store.ListGroups()
	if err != nil {
		return err
	}
	if strings.TrimSpace(candidate.DetourID) != "" {
		if err := sbcfg.ValidateDetourTarget(candidate.ID, candidate.DetourID, nodes, groups); err != nil {
			return err
		}
	}
	return sbcfg.ValidateAllDetours(nodes, groups)
}

func (s *Server) handleAddNode(w http.ResponseWriter, r *http.Request) {
	var node config.Node
	if err := json.NewDecoder(r.Body).Decode(&node); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := node.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(node.ID) == "" {
		node.ID = newRandomID("node-")
	}
	node.DetourID = strings.TrimSpace(node.DetourID)
	if err := s.validateNodeDetour(&node); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.store.Add(&node); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, &node)
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var node config.Node
	if err := json.NewDecoder(r.Body).Decode(&node); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	node.ID = id
	node.DetourID = strings.TrimSpace(node.DetourID)
	if existing := s.store.Get(id); existing != nil && strings.TrimSpace(existing.SubID) != "" {
		// Subscription-sourced nodes cannot have their origin subscription tab removed via node edits.
		node.SubID = existing.SubID
	}
	if err := node.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.validateNodeDetour(&node); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	err := s.store.Update(&node)
	if errors.Is(err, os.ErrNotExist) {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if s.ensureOrchestrator().Status().Running {
		s.opMu.Lock()
		rs := s.runtimeState()
		_, _ = s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
		s.opMu.Unlock()
	}
	writeJSON(w, http.StatusOK, &node)
}

func (s *Server) handleBatchNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPatch && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Action    string   `json:"action"` // "update" (default) | "delete"
		IDs       []string `json:"ids"`
		Group     *string  `json:"group,omitempty"`
		Tags      []string `json:"tags,omitempty"`
		SetTags   bool     `json:"set_tags,omitempty"`
		AddTag    string   `json:"add_tag,omitempty"`
		RemoveTag string   `json:"remove_tag,omitempty"`
		Favorite  *bool    `json:"favorite,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(req.IDs) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"updated": 0, "deleted": 0})
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "update"
	}
	if action != "update" && action != "delete" {
		http.Error(w, "invalid batch action", http.StatusBadRequest)
		return
	}

	s.opMu.Lock()
	defer s.opMu.Unlock()

	seen := make(map[string]bool, len(req.IDs))
	updated := 0
	deleted := 0
	deletedActive := false
	for _, rawID := range req.IDs {
		id := strings.TrimSpace(rawID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		if action == "delete" {
			if err := s.store.Delete(id); err == nil {
				s.clearDetourReferences(id)
				if s.runtimeState().activeNodeID == id {
					deletedActive = true
					s.setActiveNodeID("")
				}
				deleted++
			}
			continue
		}
		existing := s.store.Get(id)
		if existing == nil {
			continue
		}
		cp := *existing
		cp.Tags = append([]string(nil), existing.Tags...)
		if req.Group != nil {
			cp.Group = strings.TrimSpace(*req.Group)
		}
		if req.Favorite != nil {
			cp.Favorite = *req.Favorite
		}
		if req.SetTags {
			cleaned := make([]string, 0, len(req.Tags))
			tagSeen := map[string]bool{}
			for _, t := range req.Tags {
				v := strings.TrimSpace(t)
				if v != "" && !tagSeen[v] {
					tagSeen[v] = true
					cleaned = append(cleaned, v)
				}
			}
			cp.Tags = cleaned
		}
		add := strings.TrimSpace(req.AddTag)
		if add != "" {
			if !slices.Contains(cp.Tags, add) {
				cp.Tags = append(cp.Tags, add)
			}
		}
		if rem := strings.TrimSpace(req.RemoveTag); rem != "" {
			next := make([]string, 0, len(cp.Tags))
			for _, t := range cp.Tags {
				if t != rem {
					next = append(next, t)
				}
			}
			cp.Tags = next
			if strings.TrimSpace(cp.Group) == rem {
				cp.Group = add
			}
		}
		if err := s.store.Update(&cp); err == nil {
			updated++
		}
	}

	if deletedActive {
		rs := s.runtimeState()
		s.persistRuntimeSelection("", rs.activeGroupID, rs.tunEnabled)
	}
	if (updated > 0 || deleted > 0) && s.ensureOrchestrator().Status().Running {
		if deleted > 0 && len(s.store.List()) == 0 {
			_ = s.stopCoreAndCleanupRoutes(r.Context(), true)
			s.persistWantRunning(false)
		} else {
			rs := s.runtimeState()
			_, _ = s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"updated": updated,
		"deleted": deleted,
	})
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.store.Delete(id); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			http.Error(w, "node not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.clearDetourReferences(id)
	rs := s.runtimeState()
	if rs.activeNodeID == id {
		s.persistRuntimeSelection("", rs.activeGroupID, rs.tunEnabled)
		rs.activeNodeID = ""
	}
	// Reconcile running core whenever any node is deleted (even if inside a group/listener) so stale outbounds never linger (B9).
	if s.ensureOrchestrator().Status().Running {
		if len(s.store.List()) == 0 {
			_ = s.stopCoreAndCleanupRoutes(r.Context(), true)
			s.persistWantRunning(false)
		} else {
			_, _ = s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	n := s.store.Get(id)
	if n == nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	ms, err := s.probe(r.Context(), n, "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "latency_ms": ms})
}

func (s *Server) handleImportSubscription(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL     string `json:"url"`
		Content string `json:"content"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	rawContent := req.Content
	var meta config.SubscriptionTrafficMeta
	if strings.TrimSpace(rawContent) == "" && strings.TrimSpace(req.URL) != "" {
		parsedURL, err := url.ParseRequestURI(strings.TrimSpace(req.URL))
		if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
			http.Error(w, "subscription url must be http or https", http.StatusBadRequest)
			return
		}
		allowLAN := s.allowLANSubscriptionFetch()
		client, viaProxy := s.subscriptionHTTPClient(20 * time.Second)
		defer closeClientIdleConnections(client)
		if err := validateFetchTargetURLWithOptions(r.Context(), parsedURL.String(), allowLAN, viaProxy); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		request, err := http.NewRequestWithContext(r.Context(), http.MethodGet, parsedURL.String(), nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		request.Header.Set("User-Agent", "PrismRay/"+AppVersion)
		resp, err := client.Do(request)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			http.Error(w, fmt.Sprintf("subscription returned HTTP %d", resp.StatusCode), http.StatusBadGateway)
			return
		}
		if info := resp.Header.Get("Subscription-Userinfo"); info != "" {
			meta = config.ParseUserinfoHeader(info)
		}
		bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		rawContent = string(bodyBytes)
	}

	res, err := config.ParseSubscriptionResilient(rawContent)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(res.Nodes) == 0 {
		msg := "no supported nodes found"
		if len(res.Skipped) > 0 {
			msg = res.Skipped[0].Reason
		}
		http.Error(w, msg, http.StatusBadRequest)
		return
	}

	for _, n := range res.Nodes {
		if strings.TrimSpace(n.ID) == "" {
			n.ID = newRandomID("node-")
		}
	}
	if err := s.store.AddMultiple(res.Nodes); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if meta.TotalBytes > 0 || meta.UploadBytes > 0 || meta.DownloadBytes > 0 || meta.ExpireUnix > 0 {
		res.Meta = meta
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"imported": len(res.Nodes),
		"nodes":    res.Nodes,
		"skipped":  res.Skipped,
		"warnings": res.Warnings,
		"meta":     res.Meta,
	})
}

func (s *Server) handleDownloadXray(w http.ResponseWriter, r *http.Request) {
	s.coreMu.Lock()
	defer s.coreMu.Unlock()
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.ensureOrchestrator().Status().Running {
		http.Error(w, "请先停止代理和 TUN 再更换核心", http.StatusConflict)
		return
	}
	version, binary, err := s.installCore(r.Context(), "xray", "latest", true)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	s.SetXrayPath(binary)
	writeJSON(w, http.StatusOK, map[string]any{
		"version": version,
		"path":    binary,
	})
}

func (s *Server) handleListListeners(w http.ResponseWriter, _ *http.Request) {
	listeners := s.store.ListListeners()
	if listeners == nil {
		listeners = []*config.ListenConfig{}
	}
	writeJSON(w, http.StatusOK, listeners)
}

func (s *Server) validateListener(lis *config.ListenConfig, replacing string) error {
	lis.Protocol = strings.ToLower(strings.TrimSpace(lis.Protocol))
	if lis.Protocol != "mixed" && lis.Protocol != "socks" && lis.Protocol != "http" {
		return fmt.Errorf("protocol must be mixed, socks, or http")
	}
	if lis.Port < 1 || lis.Port > 65535 {
		return fmt.Errorf("port must be 1..65535")
	}
	if cfg := s.configSnapshot(); cfg != nil {
		switch lis.Port {
		case cfg.Server.Port:
			return fmt.Errorf("端口 %d 与 Web 控制面端口冲突", lis.Port)
		case cfg.SingBox.MixedPort:
			return fmt.Errorf("端口 %d 与主 Mixed 代理端口冲突", lis.Port)
		case cfg.SingBox.ClashAPIPort:
			return fmt.Errorf("端口 %d 与 Clash API 端口冲突", lis.Port)
		case cfg.Xray.StatsPort:
			return fmt.Errorf("端口 %d 与 Xray 统计端口冲突", lis.Port)
		}
		if cfg.Xray.SocksPort > 0 && cfg.Xray.SocksPort != cfg.SingBox.MixedPort && lis.Port == cfg.Xray.SocksPort {
			return fmt.Errorf("端口 %d 与 Xray 本地代理端口冲突", lis.Port)
		}
		if cfg.SingBox.TProxyPort > 0 && lis.Port == cfg.SingBox.TProxyPort {
			return fmt.Errorf("端口 %d 与路由器 TPROXY 端口冲突", lis.Port)
		}
		if cfg.SingBox.DNSPort > 0 && lis.Port == cfg.SingBox.DNSPort {
			return fmt.Errorf("端口 %d 与路由器 DNS 端口冲突", lis.Port)
		}
	}
	lis.Address = strings.Trim(strings.TrimSpace(lis.Address), "[]")
	if lis.Address == "" {
		if lis.AllowLAN {
			lis.Address = "0.0.0.0"
		} else {
			lis.Address = "127.0.0.1"
		}
	} else if !isValidBindHost(lis.Address) {
		return fmt.Errorf("无效的监听地址 %q（请使用 127.0.0.1、0.0.0.0 或本机 IP）", lis.Address)
	}
	for _, existing := range s.store.ListListeners() {
		if existing.ID != replacing && existing.Enabled && lis.Enabled && existing.Port == lis.Port {
			return fmt.Errorf("port already in use by another listener")
		}
	}
	lis.TargetOutbound = strings.ToLower(strings.TrimSpace(lis.TargetOutbound))
	if lis.TargetOutbound != "" && lis.TargetOutbound != "proxy" && lis.TargetOutbound != "direct" {
		return fmt.Errorf("target_outbound must be empty, proxy, or direct")
	}
	if targetGroup := strings.TrimSpace(lis.TargetGroupID); targetGroup != "" {
		groups, err := s.store.ListGroups()
		if err != nil {
			return err
		}
		found := false
		for _, g := range groups {
			if g.ID == targetGroup {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("target group %q does not exist", targetGroup)
		}
	}
	for _, nid := range lis.NodeIDs {
		if s.store.Get(nid) == nil {
			return fmt.Errorf("node %q does not exist", nid)
		}
	}
	if lis.RoutingPolicy != nil {
		if err := lis.RoutingPolicy.NormalizeAndValidate(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) syncMissingRuleSetsForListener(lis *config.ListenConfig) {
	if lis == nil || !lis.Enabled || lis.RoutingPolicy == nil || !lis.RoutingPolicy.IsActive() {
		return
	}
	pol := lis.RoutingPolicy
	if pol.Mode != "rule" {
		return
	}
	if pol.BlockAds {
		s.syncMissingRuleSetByTagAsync(ruleset.TagGeoSiteAds)
	}
	switch pol.EffectiveRuleStrategy() {
	case "whitelist":
		s.syncMissingRuleSetByTagAsync(ruleset.TagGeoSiteCN)
		s.syncMissingRuleSetByTagAsync(ruleset.TagGeoIPCN)
	case "blacklist":
		s.syncMissingRuleSetByTagAsync(pol.EffectiveBlacklistRuleSetTag())
	}
}

func (s *Server) handleAddListener(w http.ResponseWriter, r *http.Request) {
	var lis config.ListenConfig
	if err := json.NewDecoder(r.Body).Decode(&lis); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.validateListener(&lis, ""); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(lis.ID) == "" {
		lis.ID = newRandomID("lis-")
	}
	if err := s.store.AddListener(&lis); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.syncMissingRuleSetsForListener(&lis)
	writeJSON(w, http.StatusOK, &lis)
}

func (s *Server) handleUpdateListener(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var lis config.ListenConfig
	if err := json.NewDecoder(r.Body).Decode(&lis); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	lis.ID = id
	if err := s.validateListener(&lis, id); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	err := s.store.UpdateListener(&lis)
	if errors.Is(err, os.ErrNotExist) {
		http.Error(w, "listener not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if s.ensureOrchestrator().Status().Running {
		s.opMu.Lock()
		rs := s.runtimeState()
		_, _ = s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
		s.opMu.Unlock()
	}
	s.syncMissingRuleSetsForListener(&lis)
	writeJSON(w, http.StatusOK, &lis)
}

func (s *Server) handleDeleteListener(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.opMu.Lock()
	defer s.opMu.Unlock()
	err := s.store.DeleteListener(id)
	if errors.Is(err, os.ErrNotExist) {
		http.Error(w, "listener not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if s.ensureOrchestrator().Status().Running {
		rs := s.runtimeState()
		_, _ = s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleApplyListeners(w http.ResponseWriter, r *http.Request) {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	listeners := s.store.ListListeners()
	if len(listeners) == 0 {
		http.Error(w, "no listeners configured", http.StatusBadRequest)
		return
	}
	rs := s.runtimeState()
	if _, err := s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled); err != nil {
		respondError(w, err, http.StatusBadGateway)
		return
	}
	s.setListenerHealthState("")
	writeJSON(w, http.StatusOK, s.buildStatusPayload())
}

func (s *Server) validateCandidate(data []byte) error {
	orch := s.ensureOrchestrator()
	sbBin, err := orch.ResolveSingBoxBinary()
	if err != nil {
		return err
	}
	dir := ""
	if s.cfg != nil {
		dir = strings.TrimSpace(s.cfg.RuntimeDir())
	}
	if dir == "" || dir == "." {
		dir = os.TempDir()
	} else {
		_ = os.MkdirAll(dir, 0o700)
	}
	tmpFile, err := os.CreateTemp(dir, "prismray-check-*.json")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	defer os.Remove(tmp)
	_ = tmpFile.Chmod(0o600)
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if out, checkErr := exec.CommandContext(ctx, sbBin, "check", "-c", tmp).CombinedOutput(); checkErr != nil {
		return fmt.Errorf("sing-box check failed: %w (%s)", checkErr, strings.TrimSpace(string(out)))
	}
	return nil
}

func watchDisconnect(c *websocket.Conn) <-chan struct{} {
	ch := make(chan struct{})
	go func() {
		defer close(ch)
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}()
	return ch
}

// Keep unused slice import satisfied if needed in helpers.
var _ = slices.Contains[[]string, string]
var _ = orchestrator.Status{}
