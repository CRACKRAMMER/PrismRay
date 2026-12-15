// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/CRACKRAMMER/PrismRay/backend/internal/config"
	sbcfg "github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/ruleset"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/storage"
)

func sanitizeRuleSetPath(baseDir, tagOrID, rawPath string) (string, error) {
	absBase, err := filepath.Abs(strings.TrimSpace(baseDir))
	if err != nil {
		return "", fmt.Errorf("invalid rule set directory: %w", err)
	}
	absBase = filepath.Clean(absBase)

	candidate := strings.TrimSpace(rawPath)
	if candidate == "" {
		safeName := strings.TrimSpace(tagOrID)
		safeName = strings.NewReplacer("/", "_", "\\", "_", "..", "_").Replace(safeName)
		if safeName == "" || safeName == "." {
			return "", fmt.Errorf("invalid rule set tag/id")
		}
		if !strings.HasSuffix(safeName, ".srs") && !strings.HasSuffix(safeName, ".json") {
			safeName += ".srs"
		}
		candidate = filepath.Join(absBase, safeName)
	} else if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(absBase, candidate)
	}

	absCandidate, err := filepath.Abs(candidate)
	if err != nil {
		return "", fmt.Errorf("invalid rule set path: %w", err)
	}
	absCandidate = filepath.Clean(absCandidate)
	rel, err := filepath.Rel(absBase, absCandidate)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("rule set local_path must stay inside %s", absBase)
	}
	return absCandidate, nil
}

func validateRuleSetURL(rawURL string) (string, error) {
	u, err := url.ParseRequestURI(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
		return "", fmt.Errorf("rule set URL must be a valid http(s) URL")
	}
	return u.String(), nil
}

func (s *Server) handleRouting(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		profile, err := s.routingProfile()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, profile)
		return
	}
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var profile ruleset.RoutingProfile
	if err := json.NewDecoder(r.Body).Decode(&profile); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	switch strings.TrimSpace(profile.Mode) {
	case "", "rule", "global", "direct":
	default:
		http.Error(w, "routing mode must be rule, global, or direct", http.StatusBadRequest)
		return
	}
	if strat := strings.ToLower(strings.TrimSpace(profile.RuleStrategy)); strat != "" && strat != "whitelist" && strat != "blacklist" && strat != "custom" {
		http.Error(w, "rule_strategy must be whitelist, blacklist, or custom", http.StatusBadRequest)
		return
	}
	if bl := strings.ToLower(strings.TrimSpace(profile.BlacklistRuleSet)); bl != "" && bl != "not_cn" && bl != "gfw" {
		http.Error(w, "blacklist_rule_set must be not_cn or gfw", http.StatusBadRequest)
		return
	}
	if cf := strings.ToLower(strings.TrimSpace(profile.CustomFinalOutbound)); cf != "" && cf != "direct" && cf != "proxy" {
		http.Error(w, "custom_final_outbound must be direct or proxy", http.StatusBadRequest)
		return
	}
	if op := strings.ToLower(strings.TrimSpace(profile.OutagePolicy)); op != "" && op != "kill_switch" && op != "keep_retrying" && op != "direct_fallback" {
		http.Error(w, "outage_policy must be kill_switch, keep_retrying, or direct_fallback", http.StatusBadRequest)
		return
	}
	if profile.PerAppMode != "" && profile.PerAppMode != "all" && profile.PerAppMode != "whitelist" && profile.PerAppMode != "blacklist" {
		http.Error(w, "per_app_mode must be all, whitelist, or blacklist", http.StatusBadRequest)
		return
	}
	s.opMu.Lock()
	prev, _ := s.routingProfile()
	if err := s.saveRoutingProfile(profile); err != nil {
		s.opMu.Unlock()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	profile, _ = s.routingProfile()

	running := s.ensureOrchestrator().Status().Running
	var applyErr error
	if running {
		rs := s.runtimeState()
		_, applyErr = s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
		if applyErr != nil {
			_ = s.saveRoutingProfile(prev)
		} else if prev.IPv6Enabled() != profile.IPv6Enabled() {
			// Re-sync OpenWrt / Linux Desktop transparent firewall IPv6 guard when DisableIPv6 toggles.
			s.resyncTransparentFirewallOnRoutingChange(r.Context())
		}
	}
	s.opMu.Unlock()

	if applyErr != nil {
		respondError(w, applyErr, http.StatusBadGateway)
		return
	}
	if profile.Mode == "rule" && profile.EffectiveRuleStrategy() == "blacklist" {
		// Trigger background sync if the selected blacklist .srs binary is not yet cached on disk.
		s.syncMissingRuleSetByTagAsync(profile.EffectiveBlacklistRuleSetTag())
	}
	if profile.EffectiveOutagePolicy() != "kill_switch" || profile.Mode == "direct" {
		if tripped, _, intended := s.killSwitchSnapshot(); tripped {
			if intended != "" {
				_ = s.ensureOrchestrator().HotSwitch(r.Context(), "proxy", intended)
			}
			s.clearKillSwitch()
		}
	}
	writeJSON(w, http.StatusOK, profile)
}

func (s *Server) handleRoutingSimulate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var in ruleset.SimulationInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	profile, err := s.routingProfile()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var bypassTargets []ruleset.ProxyNodeBypassTarget
	if profile.BypassProxyNodes && s.store != nil {
		nodes := s.store.List()
		resolved := s.resolveProxyNodeDomainIPs(r.Context(), nodes, profile.LocalDNS, false)
		bypassTargets = buildProxyNodeBypassTargets(nodes, resolved)
	}
	simProfile := profile
	var matchedListener *config.ListenConfig
	if strings.HasPrefix(strings.TrimSpace(in.Inbound), "in-") && s.store != nil {
		lisID := strings.TrimPrefix(strings.TrimSpace(in.Inbound), "in-")
		if lis := s.store.GetListener(lisID); lis != nil && lis.Enabled {
			matchedListener = lis
			if pol := lis.RoutingPolicy; pol != nil && pol.IsActive() {
				switch pol.Mode {
				case "direct":
					simProfile.Mode = "direct"
				case "global":
					simProfile.Mode = "global"
					simProfile.BypassLAN = pol.BypassLANEnabled()
				case "rule":
					simProfile.Mode = "rule"
					simProfile.RuleStrategy = pol.EffectiveRuleStrategy()
					simProfile.BlacklistRuleSet = pol.BlacklistRuleSet
					simProfile.CustomFinalOutbound = pol.EffectiveCustomFinalOutbound()
					simProfile.BypassLAN = pol.BypassLANEnabled()
					simProfile.BlockAds = pol.BlockAds
					switch pol.EffectiveCustomRulesMode() {
					case "inherit":
					case "append":
						combined := append([]ruleset.RoutingRule{}, pol.CustomRules...)
						if profile.CustomRulesEnabledOrDefault() {
							combined = append(combined, profile.CustomRules...)
						}
						simProfile.CustomRules = combined
						simProfile.CustomRulesEnabled = ruleset.BoolPtr(true)
					case "override":
						simProfile.CustomRules = append([]ruleset.RoutingRule{}, pol.CustomRules...)
						simProfile.CustomRulesEnabled = ruleset.BoolPtr(true)
					case "off":
						simProfile.CustomRules = nil
						simProfile.CustomRulesEnabled = ruleset.BoolPtr(false)
					}
				}
				simProfile.Normalize()
			}
		}
	}
	res := ruleset.SimulateWithBypassTargets(simProfile, in, bypassTargets)
	if matchedListener != nil {
		if matchedListener.RoutingPolicy == nil || !matchedListener.RoutingPolicy.IsActive() {
			if strings.EqualFold(strings.TrimSpace(matchedListener.TargetOutbound), "direct") {
				res = ruleset.SimulationResult{Action: "route", Outbound: "direct", MatchedRule: fmt.Sprintf("listener:%s (direct)", matchedListener.Name)}
			} else if strings.TrimSpace(matchedListener.TargetGroupID) != "" {
				res = ruleset.SimulationResult{Action: "route", Outbound: matchedListener.TargetGroupID, MatchedRule: fmt.Sprintf("listener:%s (group)", matchedListener.Name)}
			} else if len(matchedListener.NodeIDs) > 0 {
				res = ruleset.SimulationResult{Action: "route", Outbound: matchedListener.NodeIDs[0], MatchedRule: fmt.Sprintf("listener:%s (node)", matchedListener.Name)}
			}
		} else if res.Action == "route" && res.Outbound == "proxy" {
			if strings.EqualFold(strings.TrimSpace(matchedListener.TargetOutbound), "direct") {
				res.Outbound = "direct"
			} else if strings.TrimSpace(matchedListener.TargetGroupID) != "" {
				res.Outbound = matchedListener.TargetGroupID
			} else if len(matchedListener.NodeIDs) == 1 {
				res.Outbound = matchedListener.NodeIDs[0]
			}
			res.MatchedRule = fmt.Sprintf("listener:%s · %s", matchedListener.Name, res.MatchedRule)
		} else {
			res.MatchedRule = fmt.Sprintf("listener:%s · %s", matchedListener.Name, res.MatchedRule)
		}
	}
	if strings.TrimSpace(in.Domain) != "" && res.Action == "route" && res.Outbound != "direct" {
		if groups, gErr := s.store.ListGroups(); gErr == nil {
			targetGroupID := res.Outbound
			if targetGroupID == "proxy" {
				targetGroupID = s.runtimeState().activeGroupID
			}
			for _, g := range groups {
				if g.ID == targetGroupID && storage.CanonicalGroupStrategy(g.Strategy) == "loadbalance" {
					var healthyIDs []string
					for _, nid := range g.NodeIDs {
						if n := s.store.Get(nid); n != nil && n.Latency >= 0 {
							healthyIDs = append(healthyIDs, nid)
						}
					}
					if len(healthyIDs) == 0 {
						healthyIDs = append(healthyIDs, g.NodeIDs...)
					}
					shardLimit := sbcfg.EffectiveLoadBalanceShards(g)
					if len(healthyIDs) > shardLimit {
						healthyIDs = healthyIDs[:shardLimit]
					}
					if idx := sbcfg.DomainHashShardIndex(in.Domain, len(healthyIDs)); idx >= 0 && idx < len(healthyIDs) {
						label := healthyIDs[idx]
						if n := s.store.Get(healthyIDs[idx]); n != nil {
							label = n.Name
							if strings.TrimSpace(n.UserAlias) != "" {
								label = n.UserAlias
							}
						}
						res.MatchedRule = fmt.Sprintf("%s -> shard#%d (%s)", res.MatchedRule, idx+1, label)
					}
					break
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRuleSets(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		specs, err := s.effectiveRuleSets()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, specs)
	case http.MethodPost:
		var spec ruleset.RuleSetSpec
		if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(spec.ID) == "" {
			spec.ID = strings.TrimSpace(spec.Tag)
		}
		spec.ID = strings.TrimSpace(spec.ID)
		spec.Tag = strings.TrimSpace(spec.Tag)
		if spec.Tag == "" || spec.ID == "" {
			http.Error(w, "id and tag are required", http.StatusBadRequest)
			return
		}
		if strings.ContainsAny(spec.Tag, "/\\") || strings.Contains(spec.Tag, "..") || strings.ContainsAny(spec.ID, "/\\") || strings.Contains(spec.ID, "..") {
			http.Error(w, "id and tag cannot contain path separators or '..'", http.StatusBadRequest)
			return
		}
		spec.SourceType = strings.TrimSpace(spec.SourceType)
		if spec.SourceType == "" {
			spec.SourceType = "remote"
		}
		switch spec.SourceType {
		case "remote":
			cleanURL, uErr := validateRuleSetURL(spec.URL)
			if uErr != nil {
				http.Error(w, uErr.Error(), http.StatusBadRequest)
				return
			}
			spec.URL = cleanURL
			cleanPath, pErr := sanitizeRuleSetPath(s.ruleSetDir(), spec.Tag, spec.LocalPath)
			if pErr != nil {
				http.Error(w, pErr.Error(), http.StatusBadRequest)
				return
			}
			spec.LocalPath = cleanPath
		case "local":
			cleanPath, pErr := sanitizeRuleSetPath(s.ruleSetDir(), spec.Tag, spec.LocalPath)
			if pErr != nil {
				http.Error(w, pErr.Error(), http.StatusBadRequest)
				return
			}
			spec.LocalPath = cleanPath
		case "inline":
			spec.LocalPath = ""
		default:
			http.Error(w, "source_type must be remote, local, or inline", http.StatusBadRequest)
			return
		}
		if err := s.store.SaveRuleSet(storage.RuleSetRecord{
			ID:             spec.ID,
			Tag:            spec.Tag,
			Format:         spec.Format,
			SourceType:     spec.SourceType,
			URL:            spec.URL,
			LocalPath:      spec.LocalPath,
			UpdateInterval: spec.UpdateInterval,
			Enabled:        spec.Enabled,
			LastSyncedAt:   spec.LastSyncedAt,
			SizeBytes:      spec.SizeBytes,
		}); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if deleted := s.deletedBuiltinRuleSetIDs(); deleted[spec.ID] {
			delete(deleted, spec.ID)
			_ = s.setDeletedBuiltinRuleSetIDs(deleted)
		}
		specs, err := s.effectiveRuleSets()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, specs)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func safeProxyHTTPClient(timeout time.Duration, proxyPort int) *http.Client {
	return safeProxyHTTPClientWithPolicy(timeout, proxyPort, false)
}

func (s *Server) syncRuleSetsInternal(ctx context.Context, wantIDs map[string]bool) ([]ruleset.RuleSetSpec, map[string]string, int, bool, error) {
	s.ruleSetSyncMu.Lock()
	defer s.ruleSetSyncMu.Unlock()

	specs, err := s.effectiveRuleSets()
	if err != nil {
		return nil, nil, 0, false, err
	}

	// Build resilient sync pipeline:
	// 1. Local proxy (if core is currently running) — bypasses GitHub Raw throttling/blocking on mobile/CN networks.
	// 2. Direct connection — works when proxy is stopped or local network reaches GitHub directly.
	// 3. Built-in CDN mirrors (e.g. jsDelivr for raw.githubusercontent.com) via direct/proxy.
	allowLAN := s.allowLANSubscriptionFetch()
	orchStatus := s.ensureOrchestrator().Status()
	var proxyClient *http.Client
	if orchStatus.Running && orchStatus.MixedPort > 0 {
		proxyClient = s.safeProxyHTTPClient(15*time.Second, orchStatus.MixedPort)
		defer closeClientIdleConnections(proxyClient)
	}
	directClient := s.safeHTTPClient(15 * time.Second)
	defer closeClientIdleConnections(directClient)

	syncWithFallback := func(spec ruleset.RuleSetSpec) (ruleset.RuleSetSpec, error) {
		canonicalURL := spec.URL
		// Skip local OS DNS lookup when routing through local proxy to prevent DNS leaks and GFW-poisoned false rejects (S2).
		if err := validateFetchTargetURLWithOptions(ctx, canonicalURL, allowLAN, proxyClient != nil); err != nil {
			return spec, err
		}
		type attempt struct {
			client *http.Client
			url    string
		}
		var attempts []attempt
		if proxyClient != nil {
			attempts = append(attempts, attempt{client: proxyClient, url: canonicalURL})
		}
		if validateFetchTargetURLWithOptions(ctx, canonicalURL, allowLAN, false) == nil {
			attempts = append(attempts, attempt{client: directClient, url: canonicalURL})
		}
		for _, mirror := range ruleset.MirrorURLs(canonicalURL) {
			if validateFetchTargetURLWithOptions(ctx, mirror, allowLAN, proxyClient != nil) != nil {
				continue
			}
			if validateFetchTargetURLWithOptions(ctx, mirror, allowLAN, false) == nil {
				attempts = append(attempts, attempt{client: directClient, url: mirror})
			}
			if proxyClient != nil {
				attempts = append(attempts, attempt{client: proxyClient, url: mirror})
			}
		}

		var lastErr error
		for _, a := range attempts {
			trySpec := spec
			trySpec.URL = a.url
			synced, syncErr := ruleset.SyncRuleSet(ctx, a.client, trySpec)
			if syncErr == nil {
				// Preserve canonical source URL in persisted metadata.
				synced.URL = canonicalURL
				return synced, nil
			}
			if errors.Is(syncErr, errSSRFBlocked) {
				return spec, syncErr
			}
			lastErr = syncErr
		}
		return spec, lastErr
	}

	results := make([]ruleset.RuleSetSpec, 0, len(specs))
	errs := map[string]string{}
	syncedCount := 0
	for _, spec := range specs {
		if !spec.Enabled && !wantIDs[spec.ID] {
			results = append(results, spec)
			continue
		}
		if len(wantIDs) > 0 && !wantIDs[spec.ID] {
			results = append(results, spec)
			continue
		}
		if spec.SourceType != "remote" {
			results = append(results, spec)
			continue
		}
		cleanURL, uErr := validateRuleSetURL(spec.URL)
		if uErr != nil {
			errs[spec.ID] = uErr.Error()
			results = append(results, spec)
			continue
		}
		cleanPath, pErr := sanitizeRuleSetPath(s.ruleSetDir(), spec.Tag, spec.LocalPath)
		if pErr != nil {
			errs[spec.ID] = pErr.Error()
			results = append(results, spec)
			continue
		}
		spec.URL = cleanURL
		spec.LocalPath = cleanPath
		synced, syncErr := syncWithFallback(spec)
		if syncErr != nil {
			errs[spec.ID] = syncErr.Error()
			results = append(results, spec)
			continue
		}
		syncedCount++
		if s.store != nil {
			_ = s.store.SaveRuleSet(storage.RuleSetRecord{
				ID:             synced.ID,
				Tag:            synced.Tag,
				Format:         synced.Format,
				SourceType:     synced.SourceType,
				URL:            synced.URL,
				LocalPath:      synced.LocalPath,
				UpdateInterval: synced.UpdateInterval,
				Enabled:        synced.Enabled,
				LastSyncedAt:   synced.LastSyncedAt,
				SizeBytes:      synced.SizeBytes,
			})
		}
		results = append(results, synced)
	}

	// Automatically hot-reload sing-box when any .srs rule set was synced while running,
	// so newly downloaded local .srs binaries take effect immediately without manual restart.
	reloaded := false
	if syncedCount > 0 {
		s.opMu.Lock()
		if s.ensureOrchestrator().Status().Running {
			rs := s.runtimeState()
			if _, recErr := s.reconcileRuntime(ctx, rs.activeNodeID, rs.activeGroupID, rs.tunEnabled); recErr == nil {
				reloaded = true
			} else {
				s.ensureOrchestrator().AppendLog("system", "warn", "规则集同步后热重载失败: "+recErr.Error())
			}
		}
		s.opMu.Unlock()
	}
	return results, errs, syncedCount, reloaded, nil
}

// maybeAutoSyncRuleSetsAsync silently downloads missing built-in .srs files once after the first
// successful proxy connection so BlockAds / BypassCN switches unlock automatically without blocking connect.
func (s *Server) maybeAutoSyncRuleSetsAsync() {
	if s.store == nil || !s.autoSyncedRuleSets.CompareAndSwap(false, true) {
		return
	}
	specs, err := s.effectiveRuleSets()
	if err != nil {
		return
	}
	missing := map[string]bool{}
	for _, spec := range specs {
		if spec.Enabled && spec.SourceType == "remote" && !spec.Synced {
			missing[spec.ID] = true
		}
	}
	if len(missing) == 0 {
		return
	}
	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		// Brief delay so newly started sing-box finishes settling before fetching via local mixed port.
		select {
		case <-time.After(1500 * time.Millisecond):
		case <-bgCtx.Done():
			return
		}
		_, errs, syncedCount, reloaded, syncErr := s.syncRuleSetsInternal(bgCtx, missing)
		if syncErr != nil {
			s.ensureOrchestrator().AppendLog("system", "warn", "首次连接后台自动同步 .srs 规则集失败: "+syncErr.Error())
			return
		}
		if syncedCount > 0 {
			s.ensureOrchestrator().AppendLog("system", "info", fmt.Sprintf("首次连接已自动同步 %d 个 .srs 规则集 (热重载=%v)", syncedCount, reloaded))
		} else if len(errs) > 0 {
			s.ensureOrchestrator().AppendLog("system", "warn", fmt.Sprintf("后台自动同步 .srs 未完成 (%d 项失败)，可在路由页手动同步", len(errs)))
		}
	}()
}

func (s *Server) handleSyncRuleSets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		IDs []string `json:"ids,omitempty"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	wantIDs := map[string]bool{}
	for _, id := range req.IDs {
		wantIDs[id] = true
	}

	results, errs, syncedCount, reloaded, err := s.syncRuleSetsInternal(r.Context(), wantIDs)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"rule_sets":    results,
		"errors":       errs,
		"synced_count": syncedCount,
		"reloaded":     reloaded,
	})
}

func (s *Server) handleDeleteRuleSet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "rule set id is required", http.StatusBadRequest)
		return
	}
	specs, err := s.effectiveRuleSets()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var target *ruleset.RuleSetSpec
	for i := range specs {
		if specs[i].ID == id {
			cp := specs[i]
			target = &cp
			break
		}
	}
	if target == nil {
		http.Error(w, "rule set not found", http.StatusNotFound)
		return
	}
	if strings.HasPrefix(id, "builtin-") {
		deleted := s.deletedBuiltinRuleSetIDs()
		deleted[id] = true
		if err := s.setDeletedBuiltinRuleSetIDs(deleted); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := s.store.DeleteRuleSet(id); err != nil && !errors.Is(err, os.ErrNotExist) {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	} else {
		if err := s.store.DeleteRuleSet(id); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				http.Error(w, "rule set not found", http.StatusNotFound)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if target.LocalPath != "" {
		if safePath, pErr := sanitizeRuleSetPath(s.ruleSetDir(), target.Tag, target.LocalPath); pErr == nil {
			_ = os.Remove(safePath)
		}
	}
	s.opMu.Lock()
	if s.ensureOrchestrator().Status().Running {
		rs := s.runtimeState()
		_, _ = s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
	}
	s.opMu.Unlock()

	updated, err := s.effectiveRuleSets()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleRestoreBuiltinRuleSets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := s.setDeletedBuiltinRuleSetIDs(nil); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.opMu.Lock()
	if s.ensureOrchestrator().Status().Running {
		rs := s.runtimeState()
		_, _ = s.reconcileRuntime(r.Context(), rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
	}
	s.opMu.Unlock()

	updated, err := s.effectiveRuleSets()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func parseRuleSetUpdateInterval(raw string) time.Duration {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil || d <= 0 {
		return 24 * time.Hour
	}
	if d < time.Hour {
		return time.Hour
	}
	if d > 30*24*time.Hour {
		return 30 * 24 * time.Hour
	}
	return d
}

// maintainRuleSets periodically refreshes stale enabled remote .srs rule sets according to their update_interval.
func (s *Server) maintainRuleSets(ctx context.Context) {
	if s.store == nil {
		return
	}
	s.stateMu.Lock()
	if !s.lastRuleSetCheck.IsZero() && time.Since(s.lastRuleSetCheck) < 10*time.Minute {
		s.stateMu.Unlock()
		return
	}
	s.lastRuleSetCheck = time.Now()
	s.stateMu.Unlock()

	specs, err := s.effectiveRuleSets()
	if err != nil {
		return
	}
	now := time.Now().UTC()
	dueIDs := map[string]bool{}
	for _, spec := range specs {
		if !spec.Enabled || spec.SourceType != "remote" {
			continue
		}
		interval := parseRuleSetUpdateInterval(spec.UpdateInterval)
		if !spec.Synced || strings.TrimSpace(spec.LastSyncedAt) == "" {
			if s.ensureOrchestrator().Status().Running {
				dueIDs[spec.ID] = true
			}
			continue
		}
		lastSynced, pErr := time.Parse(time.RFC3339, spec.LastSyncedAt)
		if pErr != nil || now.Sub(lastSynced) >= interval {
			dueIDs[spec.ID] = true
		}
	}
	if len(dueIDs) == 0 {
		return
	}
	syncCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	_, _, syncedCount, reloaded, syncErr := s.syncRuleSetsInternal(syncCtx, dueIDs)
	if syncErr == nil && syncedCount > 0 {
		s.ensureOrchestrator().AppendLog("system", "info", fmt.Sprintf("后台定时更新了 %d 个 .srs 规则集 (热重载=%v)", syncedCount, reloaded))
	}
}

func (s *Server) syncMissingRuleSetByTagAsync(tag string) {
	if s.store == nil || strings.TrimSpace(tag) == "" {
		return
	}
	specs, err := s.effectiveRuleSets()
	if err != nil {
		return
	}
	missing := map[string]bool{}
	for _, spec := range specs {
		if spec.Tag == tag && spec.Enabled && spec.SourceType == "remote" && !spec.Synced {
			missing[spec.ID] = true
		}
	}
	if len(missing) == 0 {
		return
	}
	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, _, syncedCount, reloaded, syncErr := s.syncRuleSetsInternal(bgCtx, missing)
		if syncErr == nil && syncedCount > 0 {
			s.ensureOrchestrator().AppendLog("system", "info", fmt.Sprintf("黑名单模式已自动同步规则集 %s (热重载=%v)", tag, reloaded))
		}
	}()
}

type resolvedNodeIPEntry struct {
	ips       []string
	seenAt    map[string]time.Time
	updatedAt time.Time
}

func (s *Server) lookupProxyBypassHost(ctx context.Context, localDNS, host string, udpResolver *net.Resolver) []netip.Addr {
	raw := strings.TrimSpace(localDNS)
	low := strings.ToLower(raw)
	if strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "h3://") {
		endpoint := raw
		if strings.HasPrefix(low, "h3://") {
			endpoint = "https://" + raw[len("h3://"):]
		}
		var out []netip.Addr
		for _, qt := range []uint16{1, 28} {
			if ips, err := s.queryDoHWithType(ctx, endpoint, host, qt, 0); err == nil {
				for _, ipStr := range ips {
					if a, pErr := netip.ParseAddr(strings.TrimSpace(ipStr)); pErr == nil {
						out = append(out, a)
					}
				}
			}
		}
		if len(out) > 0 {
			return out
		}
	} else if strings.HasPrefix(low, "tls://") {
		var out []netip.Addr
		for _, qt := range []uint16{1, 28} {
			if ips, err := s.queryDoTWithType(ctx, raw, host, qt, 0); err == nil {
				for _, ipStr := range ips {
					if a, pErr := netip.ParseAddr(strings.TrimSpace(ipStr)); pErr == nil {
						out = append(out, a)
					}
				}
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if udpResolver == nil {
		udpResolver = net.DefaultResolver
	}
	addrs, err := udpResolver.LookupNetIP(ctx, "ip", host)
	if err != nil && udpResolver != net.DefaultResolver {
		addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	if err != nil {
		return nil
	}
	return addrs
}

func mergeObservedNodeIPs(prev resolvedNodeIPEntry, fresh []string, now time.Time) resolvedNodeIPEntry {
	const rollingWindow = 6 * time.Hour
	const maxIPsPerDomain = 24
	seenAt := make(map[string]time.Time, len(prev.seenAt)+len(fresh))
	for ip, ts := range prev.seenAt {
		if now.Sub(ts) <= rollingWindow {
			seenAt[ip] = ts
		}
	}
	if len(prev.seenAt) == 0 && len(prev.ips) > 0 && now.Sub(prev.updatedAt) <= rollingWindow {
		for _, ip := range prev.ips {
			seenAt[ip] = prev.updatedAt
		}
	}
	for _, ip := range fresh {
		seenAt[ip] = now
	}
	type ipRec struct {
		ip string
		ts time.Time
	}
	recs := make([]ipRec, 0, len(seenAt))
	for ip, ts := range seenAt {
		recs = append(recs, ipRec{ip: ip, ts: ts})
	}
	if len(recs) > maxIPsPerDomain {
		sort.Slice(recs, func(i, j int) bool {
			if !recs[i].ts.Equal(recs[j].ts) {
				return recs[i].ts.After(recs[j].ts)
			}
			return recs[i].ip < recs[j].ip
		})
		recs = recs[:maxIPsPerDomain]
		trimmed := make(map[string]time.Time, len(recs))
		for _, r := range recs {
			trimmed[r.ip] = r.ts
		}
		seenAt = trimmed
	}
	ips := make([]string, 0, len(seenAt))
	for ip := range seenAt {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return resolvedNodeIPEntry{
		ips:       ips,
		seenAt:    seenAt,
		updatedAt: now,
	}
}

func localResolverForNodeBypass(localDNS string) *net.Resolver {
	raw := strings.TrimSpace(localDNS)
	raw = strings.TrimPrefix(raw, "udp://")
	if raw == "" || strings.Contains(raw, "://") || strings.EqualFold(raw, "local") {
		return net.DefaultResolver
	}
	host, port := raw, "53"
	if h, p, err := net.SplitHostPort(raw); err == nil && h != "" && p != "" {
		host, port = h, p
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil || ip.IsLoopback() || ip.IsUnspecified() {
		return net.DefaultResolver
	}
	addr := net.JoinHostPort(ip.Unmap().String(), port)
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 1500 * time.Millisecond}
			return d.DialContext(ctx, "udp", addr)
		},
	}
}

// resolveProxyNodeDomainIPs resolves domain-based saved nodes to IPv4/IPv6 addresses with a rolling
// cache so BypassProxyNodes catches REALITY/Shadowsocks/WireGuard/Hysteria2 traffic without
// triggering cold-restart churn on CDN/Anycast DNS round-robin rotations.
func (s *Server) resolveProxyNodeDomainIPs(ctx context.Context, nodes []*config.Node, localDNS string, forceRefresh bool) map[string][]string {
	if len(nodes) == 0 {
		return nil
	}
	const ttl = 30 * time.Minute
	now := time.Now()
	domainToNodeIDs := map[string][]string{}
	for _, n := range nodes {
		if n == nil || n.ID == "" {
			continue
		}
		host := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n.Address)), "."), "[]")
		if host == "" {
			continue
		}
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}
		domainToNodeIDs[host] = append(domainToNodeIDs[host], n.ID)
	}
	if len(domainToNodeIDs) == 0 {
		return nil
	}

	resolvedByDomain := map[string][]string{}
	var needLookup []string
	s.nodeIPCacheMu.RLock()
	for dom := range domainToNodeIDs {
		if !forceRefresh {
			if entry, ok := s.nodeIPCache[dom]; ok && now.Sub(entry.updatedAt) < ttl {
				if len(entry.ips) > 0 {
					resolvedByDomain[dom] = append([]string(nil), entry.ips...)
				}
				continue
			}
		}
		needLookup = append(needLookup, dom)
	}
	s.nodeIPCacheMu.RUnlock()

	if len(needLookup) > 0 {
		resolver := localResolverForNodeBypass(localDNS)
		sem := make(chan struct{}, 8)
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, dom := range needLookup {
			wg.Add(1)
			go func(host string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				lctx, cancel := context.WithTimeout(ctx, 2200*time.Millisecond)
				defer cancel()
				addrs := s.lookupProxyBypassHost(lctx, localDNS, host, resolver)
				if len(addrs) == 0 {
					return
				}
				seen := map[string]bool{}
				var ips []string
				for _, a := range addrs {
					u := a.Unmap()
					if !u.IsValid() || u.IsLoopback() || u.IsLinkLocalUnicast() || u.IsUnspecified() || u.IsMulticast() {
						continue
					}
					if s.isFakeIPAddrRuntime(u) {
						continue
					}
					ipStr := u.String()
					if !seen[ipStr] {
						seen[ipStr] = true
						ips = append(ips, ipStr)
					}
				}
				sort.Strings(ips)
				mu.Lock()
				resolvedByDomain[host] = ips
				mu.Unlock()
			}(dom)
		}
		wg.Wait()

		s.nodeIPCacheMu.Lock()
		if s.nodeIPCache == nil {
			s.nodeIPCache = map[string]resolvedNodeIPEntry{}
		}
		for _, dom := range needLookup {
			freshIPs := resolvedByDomain[dom]
			prev := s.nodeIPCache[dom]
			if len(freshIPs) > 0 {
				merged := mergeObservedNodeIPs(prev, freshIPs, now)
				s.nodeIPCache[dom] = merged
				resolvedByDomain[dom] = append([]string(nil), merged.ips...)
			} else if len(prev.ips) > 0 {
				// Keep stale IPs on transient DNS failure rather than dropping anti-nesting rules.
				resolvedByDomain[dom] = append([]string(nil), prev.ips...)
			}
		}
		s.nodeIPCacheMu.Unlock()
	}

	out := make(map[string][]string, len(nodes))
	for dom, ids := range domainToNodeIDs {
		ips := resolvedByDomain[dom]
		if len(ips) == 0 {
			continue
		}
		for _, id := range ids {
			out[id] = append([]string(nil), ips...)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Server) isFakeIPAddrRuntime(addr netip.Addr) bool {
	if p, err := s.routingProfile(); err == nil {
		if v4, e4 := netip.ParsePrefix(strings.TrimSpace(p.FakeIPv4Range)); e4 == nil && v4.Contains(addr) {
			return true
		}
		if v6, e6 := netip.ParsePrefix(strings.TrimSpace(p.FakeIPv6Range)); e6 == nil && v6.Contains(addr) {
			return true
		}
		return false
	}
	return fakeIPv4Prefix.Contains(addr) || fakeIPv6Prefix.Contains(addr)
}

func buildProxyNodeBypassTargets(nodes []*config.Node, resolved map[string][]string) []ruleset.ProxyNodeBypassTarget {
	out := make([]ruleset.ProxyNodeBypassTarget, 0, len(nodes))
	for _, n := range nodes {
		if n == nil {
			continue
		}
		host := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n.Address)), "."), "[]")
		if host == "" {
			continue
		}
		t := ruleset.ProxyNodeBypassTarget{
			Port: n.Port,
		}
		if strings.TrimSpace(n.HopPorts) != "" {
			for _, tok := range strings.Split(n.HopPorts, ",") {
				if clean := strings.TrimSpace(tok); clean != "" {
					t.PortRanges = append(t.PortRanges, clean)
				}
			}
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			t.IPs = []string{ip.Unmap().String()}
		} else {
			t.Domain = host
			t.IPs = append([]string(nil), resolved[n.ID]...)
		}
		out = append(out, t)
	}
	return out
}

// recordCompiledProxyNodeIPs records the exact resolved IP set per node ID currently compiled
// into the running sing-box config and marks lastNodeIPRefresh so background maintenance
// waits a full refresh interval before polling DNS again.
func (s *Server) recordCompiledProxyNodeIPs(resolved map[string][]string) {
	snap := make(map[string]map[string]bool, len(resolved))
	for id, ips := range resolved {
		if len(ips) == 0 {
			continue
		}
		set := make(map[string]bool, len(ips))
		for _, ip := range ips {
			set[ip] = true
		}
		snap[id] = set
	}
	s.nodeIPCacheMu.Lock()
	s.compiledNodeIPs = snap
	s.lastNodeIPRefresh = time.Now()
	s.nodeIPCacheMu.Unlock()
}

// shouldReloadForProxyNodeBypassChange returns true only when a self-hosted (non-subscription)
// low-cardinality DDNS domain node resolves to a genuinely new IP not yet covered by compiledNodeIPs.
// It explicitly ignores:
//  1. Subscription nodes (SubID != ""), which commonly use rotating CDN/Anycast entry domains.
//  2. Old IPs aging out of the rolling cache (never cold-restart just to prune expired IPs).
//  3. High-cardinality CDN/Anycast rotating pools (>= 6 distinct IPs), which are already matched
//     via SNI domain rules and would otherwise trigger endless cold-restart churn.
func shouldReloadForProxyNodeBypassChange(compiled map[string]map[string]bool, after map[string][]string, nodes []*config.Node) bool {
	const maxAutoRestartIPsPerNode = 6
	subNodes := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		if n != nil && strings.TrimSpace(n.SubID) != "" {
			subNodes[n.ID] = true
		}
	}
	for id, ips := range after {
		if subNodes[id] || len(ips) == 0 || len(ips) >= maxAutoRestartIPsPerNode {
			continue
		}
		prev := compiled[id]
		if len(prev) >= maxAutoRestartIPsPerNode {
			continue
		}
		for _, ip := range ips {
			if !prev[ip] {
				return true
			}
		}
	}
	return false
}

// maintainProxyNodeBypassIPs periodically refreshes the in-memory DNS cache for domain-based nodes
// when BypassProxyNodes is enabled. By default (BypassProxyNodesAutoReload == false), it NEVER
// cold-restarts sing-box in the background; refreshed IPs take effect on the next user-initiated
// reload or reconnect. When BypassProxyNodesAutoReload is explicitly opted in, it reloads only
// when a self-hosted low-cardinality DDNS node gains a genuinely new IP.
func (s *Server) maintainProxyNodeBypassIPs(ctx context.Context) {
	if s.store == nil || !s.ensureOrchestrator().Status().Running {
		return
	}
	profile, err := s.routingProfile()
	if err != nil || !profile.BypassProxyNodes || profile.Mode == "direct" {
		return
	}
	refreshInterval := 30 * time.Minute
	if s.isOpenWrtRouterMode() {
		refreshInterval = 60 * time.Minute
	}
	s.nodeIPCacheMu.RLock()
	lastRefresh := s.lastNodeIPRefresh
	compiledSnap := s.compiledNodeIPs
	s.nodeIPCacheMu.RUnlock()
	if !lastRefresh.IsZero() && time.Since(lastRefresh) < refreshInterval {
		return
	}
	s.nodeIPCacheMu.Lock()
	s.lastNodeIPRefresh = time.Now()
	s.nodeIPCacheMu.Unlock()

	nodes := s.store.List()
	after := s.resolveProxyNodeDomainIPs(ctx, nodes, profile.LocalDNS, true)
	if !profile.BypassProxyNodesAutoReload {
		return
	}
	if len(compiledSnap) == 0 {
		// No baseline recorded yet (e.g. first check after startup); record baseline without restarting.
		s.recordCompiledProxyNodeIPs(after)
		return
	}
	if !shouldReloadForProxyNodeBypassChange(compiledSnap, after, nodes) {
		return
	}
	if !s.opMu.TryLock() {
		return
	}
	defer s.opMu.Unlock()
	if s.ensureOrchestrator().Status().Running {
		rs := s.runtimeState()
		_, _ = s.reconcileRuntime(ctx, rs.activeNodeID, rs.activeGroupID, rs.tunEnabled)
	}
}
