// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/CRACKRAMMER/PrismRay/backend/internal/androidvpn"
	authservice "github.com/CRACKRAMMER/PrismRay/backend/internal/auth"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/orchestrator"
	sbcfg "github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/ruleset"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/tun"
)

type httpError struct {
	Code int
	Msg  string
}

func (e *httpError) Error() string { return e.Msg }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func respondError(w http.ResponseWriter, err error, defaultStatus int) {
	if err == nil {
		return
	}
	var he *httpError
	if errors.As(err, &he) && he.Code >= 400 {
		http.Error(w, he.Msg, he.Code)
		return
	}
	if defaultStatus < 400 {
		defaultStatus = http.StatusInternalServerError
	}
	http.Error(w, err.Error(), defaultStatus)
}

func (s *Server) ensureOrchestrator() *orchestrator.Orchestrator {
	s.orchMu.Lock()
	defer s.orchMu.Unlock()
	if s.orch != nil {
		return s.orch
	}
	workDir := ""
	sbBin := s.SingBoxBinary()
	xrayBin := s.XrayBinary()
	if s.cfg != nil {
		workDir = s.cfg.RuntimeDir()
		if sbBin == "" {
			sbBin = s.cfg.SingBox.BinaryPath
		}
		if xrayBin == "" {
			xrayBin = s.cfg.Xray.BinaryPath
		}
	}
	if workDir == "" && s.store != nil {
		workDir = filepath.Dir(s.store.Path())
	}
	if workDir == "" {
		workDir = os.TempDir()
	}
	logCap := 0
	if authservice.IsLowMemoryHost() {
		logCap = 400
	}
	s.orch = orchestrator.New(orchestrator.Options{
		WorkDir:       workDir,
		SingBoxBinary: sbBin,
		XrayBinary:    xrayBin,
		LogCapacity:   logCap,
	})
	s.orch.SetOutboundFailureHandler(s.handleOutboundFailureEvent)
	s.orch.SetUnexpectedExitHandler(func(core string) {
		if core == "sing-box" {
			// Immediate Fail-Open on unexpected sing-box crash or OOM kill so LAN traffic, DNS,
			// and Desktop Linux TUN routes/nftables never blackhole.
			go func() {
				s.stopRouterTProxyIfActive()
				if (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && s.mode != authservice.ModeAndroid {
					_ = tun.CleanupStaleRoutes(context.Background(), s.effectiveSudoPassword())
				}
			}()
		}
	})
	return s.orch
}

// SingBoxBinary returns the configured sing-box binary path safely.
func (s *Server) SingBoxBinary() string {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.singBoxBinary
}

// XrayBinary returns the configured Xray binary path safely.
func (s *Server) XrayBinary() string {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.xrayBinary
}

// SetSingBoxPath configures the managed sing-box binary path on both Server and Orchestrator.
func (s *Server) SetSingBoxPath(path string) {
	s.stateMu.Lock()
	s.singBoxBinary = path
	s.stateMu.Unlock()
	s.cfgMu.Lock()
	if s.cfg != nil {
		s.cfg.SingBox.BinaryPath = path
	}
	s.cfgMu.Unlock()
	s.ensureOrchestrator().SetBinaries(path, "")
}

// SetXrayPath configures the managed Xray coprocessor binary path on Server, legacy PM, and Orchestrator.
func (s *Server) SetXrayPath(path string) {
	s.stateMu.Lock()
	s.xrayBinary = path
	s.stateMu.Unlock()
	s.cfgMu.Lock()
	if s.cfg != nil {
		s.cfg.Xray.BinaryPath = path
	}
	s.cfgMu.Unlock()
	if s.pm != nil {
		s.pm.SetBinaryPath(path)
	}
	s.ensureOrchestrator().SetBinaries("", path)
}

func (s *Server) ruleSetDir() string {
	dataDir := ""
	if s.cfg != nil {
		dataDir = s.cfg.RuntimeDir()
		if raw := strings.TrimSpace(s.cfg.SingBox.RuleSetDir); raw != "" {
			if filepath.IsAbs(raw) {
				return raw
			}
			if dataDir != "" {
				return filepath.Join(dataDir, raw)
			}
			return raw
		}
	}
	if dataDir == "" && s.store != nil {
		dataDir = filepath.Dir(s.store.Path())
	}
	if dataDir == "" {
		dataDir = os.TempDir()
	}
	return filepath.Join(dataDir, "rulesets")
}

func (s *Server) isAndroidPowerMode() bool {
	return s.mode == authservice.ModeAndroid || runtime.GOOS == "android"
}

func (s *Server) routingProfile() (ruleset.RoutingProfile, error) {
	profile := ruleset.DefaultRoutingProfile()
	if s.isAndroidPowerMode() {
		// Suppress per-connection info log storms on Android by default while keeping warn/error
		// outbound dial failures visible for passive fast failover and diagnostics.
		profile.LogLevel = "warn"
	}
	if s.store == nil {
		return profile, nil
	}
	profileID := s.activeRoutingProfileID()
	rec, found, err := s.store.GetRoutingProfile(profileID)
	if err != nil {
		return profile, err
	}
	if !found || len(rec.Document) == 0 {
		s.setCachedRoutingMode(profile.Mode)
		return profile, nil
	}
	if err := json.Unmarshal(rec.Document, &profile); err != nil {
		fallback := ruleset.DefaultRoutingProfile()
		if s.isAndroidPowerMode() {
			fallback.LogLevel = "warn"
		}
		return fallback, err
	}
	profile.Normalize()
	// One-time migration: replace legacy untouched default https://dns.google/dns-query with
	// literal-IP https://1.1.1.1/dns-query so Chrome proxy pre-resolution never stalls on blocked dns.google.
	var migrated bool
	if foundFlag, flagErr := s.store.GetSetting("migrations.remote_dns_cf_v1", &migrated); flagErr == nil && (!foundFlag || !migrated) {
		if strings.EqualFold(strings.TrimSpace(profile.RemoteDNS), "https://dns.google/dns-query") {
			profile.RemoteDNS = "https://1.1.1.1/dns-query"
			_ = s.saveRoutingProfile(profile)
		}
		_ = s.store.PutSetting("migrations.remote_dns_cf_v1", true)
	}
	// One-time Android battery migration: shift legacy default info log level to warn once
	// without overriding subsequent user changes back to info/debug.
	if s.isAndroidPowerMode() {
		var powerMigrated bool
		if foundFlag, flagErr := s.store.GetSetting("migrations.android_power_v1", &powerMigrated); flagErr == nil && (!foundFlag || !powerMigrated) {
			if strings.EqualFold(strings.TrimSpace(profile.LogLevel), "info") {
				profile.LogLevel = "warn"
				_ = s.saveRoutingProfile(profile)
			}
			_ = s.store.PutSetting("migrations.android_power_v1", true)
		}
	}
	s.setCachedRoutingMode(profile.Mode)
	return profile, nil
}

func (s *Server) saveRoutingProfile(profile ruleset.RoutingProfile) error {
	return s.saveRoutingProfileByID(s.activeRoutingProfileID(), profile)
}

const deletedBuiltinRuleSetsSettingKey = "rulesets.deleted_builtins"

func (s *Server) deletedBuiltinRuleSetIDs() map[string]bool {
	out := map[string]bool{}
	if s.store == nil {
		return out
	}
	var ids []string
	if found, err := s.store.GetSetting(deletedBuiltinRuleSetsSettingKey, &ids); err == nil && found {
		for _, id := range ids {
			if clean := strings.TrimSpace(id); clean != "" {
				out[clean] = true
			}
		}
	}
	return out
}

func (s *Server) setDeletedBuiltinRuleSetIDs(ids map[string]bool) error {
	if s.store == nil {
		return nil
	}
	list := make([]string, 0, len(ids))
	for id, deleted := range ids {
		if deleted && strings.TrimSpace(id) != "" {
			list = append(list, strings.TrimSpace(id))
		}
	}
	return s.store.PutSetting(deletedBuiltinRuleSetsSettingKey, list)
}

func (s *Server) effectiveRuleSets() ([]ruleset.RuleSetSpec, error) {
	deletedBuiltins := s.deletedBuiltinRuleSetIDs()
	builtins := ruleset.BuiltinRuleSets(s.ruleSetDir())
	byID := make(map[string]int, len(builtins))
	out := make([]ruleset.RuleSetSpec, 0, len(builtins))
	for _, spec := range builtins {
		if deletedBuiltins[spec.ID] {
			continue
		}
		if info, err := os.Stat(spec.LocalPath); err == nil && !info.IsDir() && info.Size() > 0 {
			spec.Synced = true
			spec.SizeBytes = info.Size()
		}
		byID[spec.ID] = len(out)
		out = append(out, spec)
	}
	if s.store == nil {
		return out, nil
	}
	stored, err := s.store.ListRuleSets()
	if err != nil {
		return nil, err
	}
	for _, r := range stored {
		if deletedBuiltins[r.ID] {
			continue
		}
		migratedURL := ruleset.MigrateBuiltinRuleSetURL(r.ID, r.URL)
		if migratedURL != r.URL {
			r.URL = migratedURL
			_ = s.store.SaveRuleSet(r)
		}
		spec := ruleset.RuleSetSpec{
			ID:             r.ID,
			Tag:            r.Tag,
			Format:         r.Format,
			SourceType:     r.SourceType,
			URL:            r.URL,
			LocalPath:      r.LocalPath,
			UpdateInterval: r.UpdateInterval,
			Enabled:        r.Enabled,
			SizeBytes:      r.SizeBytes,
			LastSyncedAt:   r.LastSyncedAt,
		}
		if spec.LocalPath == "" && spec.SourceType == "remote" {
			spec.LocalPath = filepath.Join(s.ruleSetDir(), spec.Tag+".srs")
		}
		if spec.LocalPath != "" {
			// Defensively enforce that every ruleset path remains confined to s.ruleSetDir().
			if safePath, pErr := sanitizeRuleSetPath(s.ruleSetDir(), spec.Tag, spec.LocalPath); pErr == nil {
				spec.LocalPath = safePath
				if info, statErr := os.Stat(spec.LocalPath); statErr == nil && !info.IsDir() && info.Size() > 0 {
					spec.Synced = true
					spec.SizeBytes = info.Size()
				}
			} else {
				spec.LocalPath = ""
				spec.Synced = false
				spec.Enabled = false
			}
		}
		if idx, ok := byID[spec.ID]; ok {
			out[idx] = spec
		} else {
			byID[spec.ID] = len(out)
			out = append(out, spec)
		}
	}
	return out, nil
}

func (s *Server) effectiveSudoPassword() []byte {
	if s.store == nil {
		return nil
	}
	pass, ok, err := s.store.GetSecret("security.sudo_password")
	if err != nil || !ok || len(pass) == 0 {
		return nil
	}
	return pass
}

func (s *Server) persistRuntimeSelection(nodeID, groupID string, tunEnabled bool) {
	s.stateMu.Lock()
	s.activeNodeID = nodeID
	s.activeGroupID = groupID
	s.tunEnabled = tunEnabled
	s.stateMu.Unlock()
	if s.store == nil {
		return
	}
	_ = s.store.PutSetting("runtime.active_node_id", nodeID)
	_ = s.store.PutSetting("runtime.active_group_id", groupID)
	_ = s.store.PutSetting("runtime.tun_enabled", tunEnabled)
}

func (s *Server) persistWantRunning(want bool) {
	s.setWantRunningState(want)
	if s.store != nil {
		_ = s.store.PutSetting("runtime.want_running", want)
	}
}

func (s *Server) persistSystemProxyWanted(want bool) {
	s.setSystemProxyWantedState(want)
	if s.store != nil {
		_ = s.store.PutSetting("runtime.system_proxy_enabled", want)
	}
}

// RestoreLastSession reconnects runtime, TUN, and system proxy if they were active before the last shutdown.
func (s *Server) RestoreLastSession(ctx context.Context) {
	if s.store == nil {
		return
	}
	if s.isAndroidPowerMode() {
		// On Android, traffic only routes through PrismRay when ProxyVpnService establishes the
		// OS VpnService TUN interface and invokes /api/vpn/android/start. Never start a headless
		// sing-box core on cold app launch without an active VpnService, which otherwise makes
		// the UI falsely report an active global VPN. Boot/Always-on auto-connect is handled
		// natively by BootCompletedReceiver and Android Always-on VPN starting ProxyVpnService.
		return
	}
	if s.auth != nil {
		initialized, unlocked := s.auth.Status()
		if !initialized || !unlocked {
			return
		}
	}
	s.opMu.Lock()
	rs := s.runtimeState()
	want := rs.wantRunning
	wantTUN := rs.tunEnabled
	wantSys := rs.systemProxyWanted
	nodeID := rs.activeNodeID
	groupID := rs.activeGroupID
	orch := s.ensureOrchestrator()
	alreadyRunning := orch.Status().Running
	s.opMu.Unlock()

	if !want || alreadyRunning {
		s.maybeSeedCommonRules()
		return
	}
	if len(s.store.List()) == 0 {
		s.maybeSeedCommonRules()
		return
	}
	s.maybeSeedCommonRules()
	// Hydrate persisted Linux desktop TPROXY / LAN-relay TUN configuration before reconciling (B4).
	s.hydrateDesktopTransparentConfig()
	s.hydrateRouterTransparentConfig()

	effectiveTUN := wantTUN
	if effectiveTUN && !s.runtimeCapabilities().TUN.Supported {
		// Silently skip unsupported Desktop TUN when restoring cross-platform backups on headless routers.
		effectiveTUN = false
		s.persistRuntimeSelection(nodeID, groupID, false)
	} else if effectiveTUN && (runtime.GOOS == "linux" || runtime.GOOS == "darwin" || runtime.GOOS == "windows") && s.mode != authservice.ModeAndroid {
		sbBin, _ := s.resolvePersistentSingBoxBinary()
		if !tun.CheckPrivilege(sbBin).ReadyWithoutPassword && len(s.effectiveSudoPassword()) == 0 {
			effectiveTUN = false
			orch.AppendLog("system", "warn", "启动恢复：TUN 缺少免密权限，保留 TUN 偏好并先以普通模式恢复连接")
		}
	}

	s.opMu.Lock()
	st, err := s.reconcileRuntime(ctx, nodeID, groupID, effectiveTUN)
	if err == nil && wantTUN && !effectiveTUN && s.runtimeCapabilities().TUN.Supported {
		rsAfter := s.runtimeState()
		s.persistRuntimeSelection(rsAfter.activeNodeID, rsAfter.activeGroupID, true)
	}
	s.opMu.Unlock()

	if err != nil {
		orch.AppendLog("system", "warn", "启动恢复上次连接失败: "+err.Error())
		return
	}
	if wantSys && st.Running && st.MixedPort > 0 && s.mode != authservice.ModeAndroid {
		if !s.runtimeCapabilities().SystemProxy.Supported {
			// Silently skip & clear stale desktop system-proxy flag on headless/router hosts (e.g. after cross-device backup restore).
			s.persistSystemProxyWanted(false)
		} else {
			m := s.proxyManager()
			if !m.Active() {
				if spErr := m.Enable(st.MixedPort); spErr != nil {
					orch.AppendLog("system", "warn", "启动恢复系统代理失败: "+spErr.Error())
				}
			}
		}
	}
}

// maybeSeedCommonRules checks for a one-shot marker file (<dataDir>/.seed-common-rules)
// and seeds the curated common visual custom rules once when the active routing profile has no custom rules yet.
func (s *Server) maybeSeedCommonRules() {
	if s.store == nil {
		return
	}
	dataDir := filepath.Dir(s.store.Path())
	if dataDir == "" || dataDir == "." {
		return
	}
	marker := filepath.Join(dataDir, ".seed-common-rules")
	if _, err := os.Stat(marker); err != nil {
		return
	}
	profile, err := s.routingProfile()
	if err != nil {
		return
	}
	if len(profile.CustomRules) == 0 {
		profile.CustomRules = ruleset.DefaultCommonCustomRules()
		enabled := true
		profile.CustomRulesEnabled = &enabled
		if saveErr := s.saveRoutingProfile(profile); saveErr == nil {
			s.ensureOrchestrator().AppendLog("system", "info", fmt.Sprintf("已自动初始化 %d 条常用可视化分流规则", len(profile.CustomRules)))
		}
	}
	_ = os.Remove(marker)
}

func (s *Server) setAndroidSocketPaths(protectPath, ownerPath string) {
	s.stateMu.Lock()
	s.protectPath = strings.TrimSpace(protectPath)
	s.ownerPath = strings.TrimSpace(ownerPath)
	s.stateMu.Unlock()
}

func isUnixSocketListening(p string) bool {
	if p == "" {
		return false
	}
	if _, err := os.Stat(p); err != nil {
		return false
	}
	conn, err := net.DialTimeout("unix", p, 150*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (s *Server) effectiveProtectPath() string {
	s.stateMu.RLock()
	p := strings.TrimSpace(s.protectPath)
	s.stateMu.RUnlock()
	if !isUnixSocketListening(p) {
		return ""
	}
	return p
}

func (s *Server) effectiveOwnerPath() string {
	s.stateMu.RLock()
	p := strings.TrimSpace(s.ownerPath)
	s.stateMu.RUnlock()
	if !isUnixSocketListening(p) {
		return ""
	}
	return p
}

func (s *Server) syncAndroidAppRouting(st orchestrator.Status) {
	if !st.AndroidMode {
		return
	}
	s.ensureAndroidTun().ConfigureAppRouting(androidvpn.AppRoutingConfig{
		MixedPort:       st.MixedPort,
		AppSocksPort:    st.AppSocksPort,
		AppSocksSecret:  st.AppSocksSecret,
		OwnerSockPath:   s.effectiveOwnerPath(),
		WatchedPackages: st.AppPackages,
	})
}

func (s *Server) androidRuntimeSettings() (bool, string) {
	p := s.effectiveProtectPath()
	if s.mode == authservice.ModeAndroid {
		return true, p
	}
	return p != "", p
}

// reconcileRuntime compiles the desired v1.0 runtime snapshot and delegates lifecycle
// orchestration to Orchestrator. Caller must hold s.opMu.
func (s *Server) reconcileRuntime(ctx context.Context, activeNodeID, activeGroupID string, enableTUN bool) (orchestrator.Status, error) {
	return s.reconcileRuntimeWithOptions(ctx, activeNodeID, activeGroupID, enableTUN, true)
}

func (s *Server) reconcileRuntimeWithOptions(ctx context.Context, activeNodeID, activeGroupID string, enableTUN, syncTProxy bool) (orchestrator.Status, error) {
	s.reconciling.Add(1)
	defer s.reconciling.Add(-1)
	orch := s.ensureOrchestrator()
	androidMode, protectPath := s.androidRuntimeSettings()

	if enableTUN && runtime.GOOS == "linux" && !androidMode {
		sbBin, _ := orch.ResolveSingBoxBinary()
		priv := tun.CheckPrivilege(sbBin)
		sudoPass := s.effectiveSudoPassword()
		if !priv.ReadyWithoutPassword && len(sudoPass) == 0 {
			return orch.Status(), &httpError{
				Code: http.StatusPreconditionRequired,
				Msg:  "启用 TUN 前，请先在设置中授予 cap_net_admin 权限或验证保存 sudo 密码",
			}
		}
	}

	nodes := s.store.List()
	if len(nodes) == 0 {
		return orch.Status(), &httpError{Code: http.StatusBadRequest, Msg: "请先添加至少一个代理节点"}
	}
	groups, err := s.store.ListGroups()
	if err != nil {
		return orch.Status(), err
	}

	if activeNodeID != "" {
		found := false
		for _, n := range nodes {
			if n.ID == activeNodeID {
				found = true
				break
			}
		}
		if !found {
			return orch.Status(), &httpError{Code: http.StatusBadRequest, Msg: "node not found"}
		}
	}
	if activeGroupID != "" {
		found := false
		for _, g := range groups {
			if g.ID == activeGroupID {
				found = true
				break
			}
		}
		if !found {
			return orch.Status(), &httpError{Code: http.StatusBadRequest, Msg: "group not found"}
		}
	}
	if activeNodeID != "" && activeGroupID != "" {
		activeNodeID = ""
	}
	if activeNodeID == "" && activeGroupID == "" {
		if len(groups) > 0 {
			activeGroupID = groups[0].ID
		} else {
			activeNodeID = nodes[0].ID
		}
	}

	listeners := s.store.ListListeners()
	routing, err := s.routingProfile()
	if err != nil {
		return orch.Status(), err
	}
	ruleSets, err := s.effectiveRuleSets()
	if err != nil {
		return orch.Status(), err
	}

	var sudoPass []byte
	if enableTUN && (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && !androidMode {
		sbBin, _ := orch.ResolveSingBoxBinary()
		if !tun.CheckPrivilege(sbBin).ReadyWithoutPassword {
			sudoPass = s.effectiveSudoPassword()
		}
	}

	mixedListen := ""
	mixedPort := 10808
	defaultInterface := ""
	tproxyListen := ""
	tproxyPort := 0
	routerTUNStack := ""
	dnsListen := ""
	dnsPort := 0
	var defaultMark uint32
	clashPort := 0
	clashSecret := ""
	if cfg := s.configSnapshot(); cfg != nil {
		mixedListen = strings.TrimSpace(cfg.SingBox.MixedListen)
		if cfg.SingBox.MixedPort > 0 {
			mixedPort = cfg.SingBox.MixedPort
		} else {
			mixedPort = 0
		}
		defaultInterface = strings.TrimSpace(cfg.SingBox.DefaultInterface)
		tproxyListen = strings.TrimSpace(cfg.SingBox.TProxyListen)
		tproxyPort = cfg.SingBox.TProxyPort
		routerTUNStack = strings.TrimSpace(cfg.SingBox.RouterTUNStack)
		dnsListen = strings.TrimSpace(cfg.SingBox.DNSListen)
		dnsPort = cfg.SingBox.DNSPort
		defaultMark = cfg.SingBox.DefaultMark
		clashPort = cfg.SingBox.ClashAPIPort
		clashSecret = cfg.SingBox.ClashAPISecret
	}

	hs, _ := s.healthSettings()
	var tsCfgPtr *ruleset.TailscaleConfig
	tsStateDir := ""
	if tsCfg, tsErr := s.tailscaleConfig(true); tsErr == nil && tsCfg.Enabled {
		tsCfgPtr = &tsCfg
		tsStateDir = s.tailscaleStateDir()
		_ = os.MkdirAll(tsStateDir, 0o700)
	}
	if runtime.GOOS == "darwin" && enableTUN && !androidMode && routing.HijackDNSEnabled() {
		localLow := strings.ToLower(strings.TrimSpace(routing.LocalDNS))
		if localLow == "" || localLow == "local" || strings.HasPrefix(localLow, "dhcp://") {
			upstream := tun.DetectDarwinUpstreamDNS(ctx)
			if upstream == "" {
				upstream = "223.5.5.5"
			}
			routing.LocalDNS = upstream
			orch.AppendLog("tun", "info", fmt.Sprintf("macOS TUN: local-dns pinned to %s to avoid hijack loop", upstream))
		}
	}
	var resolvedNodeIPs map[string][]string
	if routing.BypassProxyNodes && routing.Mode != "direct" {
		resolvedNodeIPs = s.resolveProxyNodeDomainIPs(ctx, nodes, routing.LocalDNS, false)
	}
	multiNIC := false
	effectiveDefaultInterface := defaultInterface
	var secondaryNICSubnets []sbcfg.InterfaceDirectSubnet
	var sysTSPtr *sbcfg.SystemTailscaleInfo
	var sysZTPtr *sbcfg.SystemZeroTierInfo
	var tunExcludeIfaces []string
	if !androidMode && (runtime.GOOS == "linux" || runtime.GOOS == "darwin") {
		if ifaces, primaryDefault, physCount, nErr := inspectNetworkInterfaces(); nErr == nil {
			resolved := resolveEffectiveMultiNICRouting(defaultInterface, ifaces, primaryDefault, physCount)
			multiNIC = resolved.MultiNIC || resolved.EffectiveDefault != ""
			effectiveDefaultInterface = resolved.EffectiveDefault
			secondaryNICSubnets = resolved.SecondarySubnets
			if resolved.FellBack {
				if resolved.EffectiveDefault != "" {
					orch.AppendLog("system", "warn", fmt.Sprintf("configured default_interface %q is offline; automatically failing over to active primary interface %q", defaultInterface, resolved.EffectiveDefault))
				} else {
					orch.AppendLog("system", "warn", fmt.Sprintf("configured default_interface %q is offline; falling back to auto_detect_interface", defaultInterface))
				}
			} else if resolved.AutoPinned {
				orch.AppendLog("system", "info", fmt.Sprintf("multi-NIC detected (%d active physical IPv4 interfaces); auto-pinning outbound default_interface to primary route %q", physCount, resolved.EffectiveDefault))
			}
		}
	}
	if !androidMode {
		if tsCfgPtr == nil && routing.BypassSystemTailscaleEnabled() {
			tsInfo := sbcfg.DetectSystemTailscale()
			sysTSPtr = &tsInfo
		}
		ztInfo := sbcfg.DetectSystemZeroTier()
		sysZTPtr = &ztInfo
		if enableTUN && runtime.GOOS == "linux" {
			tunExcludeIfaces = sbcfg.DetectTUNExcludeInterfaces()
		}
	}
	netTopologyFP := buildHostNetTopologyFingerprint(effectiveDefaultInterface, secondaryNICSubnets, sysTSPtr, sysZTPtr, tunExcludeIfaces)
	in := orchestrator.ApplyInput{
		Nodes:                 nodes,
		Groups:                groups,
		Listeners:             listeners,
		Routing:               routing,
		RuleSets:              ruleSets,
		ActiveNodeID:          activeNodeID,
		ActiveGroupID:         activeGroupID,
		MixedListen:           mixedListen,
		MixedPort:             mixedPort,
		DefaultInterface:      effectiveDefaultInterface,
		SecondaryNICSubnets:   secondaryNICSubnets,
		TProxyListen:          tproxyListen,
		TProxyPort:            tproxyPort,
		RouterTUNStack:        routerTUNStack,
		DNSListen:             dnsListen,
		DNSPort:               dnsPort,
		DefaultMark:           defaultMark,
		ClashAPIPort:          clashPort,
		ClashAPISecret:        clashSecret,
		EnableTUN:             enableTUN,
		TUNStack:              s.runtimeState().tunStack,
		MultiNIC:              multiNIC,
		AndroidMode:           androidMode,
		ProtectPath:           protectPath,
		AndroidNetIfPath:      s.androidNetIfPath(),
		SudoPassword:          sudoPass,
		HighLatencyMS:         hs.HighLatencyMS,
		ProbeURL:              hs.URL,
		ConnectTimeoutSeconds: hs.ConnectTimeoutSeconds,
		ResolvedNodeIPs:       resolvedNodeIPs,
		Tailscale:             tsCfgPtr,
		TailscaleStateDir:     tsStateDir,
		TailscaleStatusPath:   s.tailscaleStatusPath(),
		SystemTailscale:       sysTSPtr,
		SystemZeroTier:        sysZTPtr,
		TUNExcludeInterfaces:  tunExcludeIfaces,
	}

	st, err := orch.Apply(ctx, in)
	if err != nil {
		return st, &httpError{Code: http.StatusBadGateway, Msg: err.Error()}
	}
	s.stateMu.Lock()
	s.activePinnedNIC = effectiveDefaultInterface
	s.activeNetTopologyFP = netTopologyFP
	s.stateMu.Unlock()
	if routing.BypassProxyNodes {
		s.recordCompiledProxyNodeIPs(resolvedNodeIPs)
	}
	if enableTUN && st.Running && st.TUNEnabled && !androidMode && routing.HijackDNSEnabled() {
		switch runtime.GOOS {
		case "linux":
			if warnMsg := tun.EnsureSystemdResolvedTUN(ctx, s.effectiveSudoPassword()); warnMsg != "" {
				orch.AppendLog("tun", "warn", warnMsg)
			}
		case "darwin":
			if warnMsg := tun.EnsureDarwinTUNDNS(ctx, s.effectiveSudoPassword()); warnMsg != "" {
				orch.AppendLog("tun", "warn", warnMsg)
			}
		}
	}
	s.persistRuntimeSelection(activeNodeID, activeGroupID, enableTUN)
	s.persistWantRunning(true)
	if androidMode {
		s.syncAndroidAppRouting(st)
	}
	if st.ActiveTag != "" && st.ActiveTag != sbcfg.BlockOutboundTag {
		s.setKillSwitchBaseline(st.ActiveTag)
	} else if routing.KillSwitchEnabled() && routing.Mode != "direct" && st.ActiveTag == sbcfg.BlockOutboundTag {
		s.setKillSwitchTripped("", "无可用代理节点，Kill Switch 已阻断代理流量防止直连泄漏")
	} else {
		s.clearKillSwitch()
	}
	if st.Running {
		s.maybeAutoSyncRuleSetsAsync()
		if !androidMode && syncTProxy {
			s.syncRouterTProxyAfterStart(ctx)
		}
	}
	return st, nil
}

func (s *Server) validateCandidateNode(n *config.Node) error {
	if n == nil {
		return &httpError{Code: http.StatusBadRequest, Msg: "node is required"}
	}
	if err := n.Validate(); err != nil {
		return &httpError{Code: http.StatusBadRequest, Msg: err.Error()}
	}
	return nil
}
