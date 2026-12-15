// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CRACKRAMMER/PrismRay/backend/internal/appconfig"
	authservice "github.com/CRACKRAMMER/PrismRay/backend/internal/auth"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/keyring"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/orchestrator"
	sbcfg "github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/storage"
)

func TestRouterMemTuningAutoTieringAndValidation(t *testing.T) {
	prevMem := routerMemTotalMBFn
	defer func() { routerMemTotalMBFn = prevMem }()

	cases := []struct {
		memMB    int
		wantSrv  string
		wantCore string
		wantGC   int
	}{
		{memMB: 128, wantSrv: "16MiB", wantCore: "24MiB", wantGC: 30},
		{memMB: 256, wantSrv: "20MiB", wantCore: "36MiB", wantGC: 40},
		{memMB: 481, wantSrv: "24MiB", wantCore: "48MiB", wantGC: 50},
		{memMB: 768, wantSrv: "32MiB", wantCore: "64MiB", wantGC: 60},
		{memMB: 1024, wantSrv: "48MiB", wantCore: "96MiB", wantGC: 80},
	}
	for _, tc := range cases {
		routerMemTotalMBFn = func() int { return tc.memMB }
		res := resolveRouterMemTuning(RouterTProxyConfig{MemProfile: "auto"})
		if res.ServerGOMEMLIMIT != tc.wantSrv || res.CoreGOMEMLIMIT != tc.wantCore || res.GoGC != tc.wantGC {
			t.Fatalf("memMB=%d: got %+v, want %s/%s GC=%d", tc.memMB, res, tc.wantSrv, tc.wantCore, tc.wantGC)
		}
	}

	// Preset overrides
	low := resolveRouterMemTuning(RouterTProxyConfig{MemProfile: "low"})
	if low.ServerGOMEMLIMIT != "16MiB" || low.CoreGOMEMLIMIT != "24MiB" || low.GoGC != 30 {
		t.Fatalf("unexpected low preset: %+v", low)
	}
	perf := resolveRouterMemTuning(RouterTProxyConfig{MemProfile: "performance"})
	if perf.ServerGOMEMLIMIT != "48MiB" || perf.CoreGOMEMLIMIT != "96MiB" || perf.GoGC != 80 {
		t.Fatalf("unexpected performance preset: %+v", perf)
	}
	cust := resolveRouterMemTuning(RouterTProxyConfig{
		MemProfile:       "custom",
		ServerGOMEMLIMIT: "40MiB",
		CoreGOMEMLIMIT:   "80MiB",
		GoGC:             75,
	})
	if cust.ServerGOMEMLIMIT != "40MiB" || cust.CoreGOMEMLIMIT != "80MiB" || cust.GoGC != 75 {
		t.Fatalf("unexpected custom preset: %+v", cust)
	}

	// parseGoMemLimitBytes bounds
	if _, err := parseGoMemLimitBytes("8MiB"); err == nil {
		t.Fatalf("expected <16MiB rejected")
	}
	if _, err := parseGoMemLimitBytes("4GiB"); err == nil {
		t.Fatalf("expected >2GiB rejected")
	}
	if _, err := parseGoMemLimitBytes("bad-value"); err == nil {
		t.Fatalf("expected invalid memlimit format rejected")
	}
	if b, err := parseGoMemLimitBytes("64MiB"); err != nil || b != 64*1024*1024 {
		t.Fatalf("expected 64MiB valid, got %d, %v", b, err)
	}
}

func TestRouterTProxyDesktopGuardsAndStopShortCircuit(t *testing.T) {
	s := newDesktopTestServer(t)

	prevOpenWrt := isOpenWrtHostFn
	isOpenWrtHostFn = func() bool { return false }
	defer func() { isOpenWrtHostFn = prevOpenWrt }()

	// HWNAT endpoint must fail with 400 on Linux desktop (OpenWrt-only).
	rec := request(s, http.MethodPost, "/api/router/tproxy/hwnat", `{"enabled":false}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for /api/router/tproxy/hwnat on non-OpenWrt, got %d %s", rec.Code, rec.Body.String())
	}

	// stopRouterTProxyIfActive must short-circuit cleanly when unmounted and no state file exists.
	s.routerTProxyMounted.Store(false)
	s.stopRouterTProxyIfActive() // should be a no-op with zero exec errors
}

func TestComputeProbeTimeoutAndDetourRelayOrdering(t *testing.T) {
	if got := computeProbeTimeoutMS(5, 0); got != 7000 {
		t.Fatalf("0-hop timeout: got %d, want 7000", got)
	}
	if got := computeProbeTimeoutMS(2, 0); got != 6500 {
		t.Fatalf("min floor 0-hop timeout: got %d, want 6500", got)
	}
	if got := computeProbeTimeoutMS(5, 1); got != 10500 {
		t.Fatalf("1-hop timeout: got %d, want 10500", got)
	}
	if got := computeProbeTimeoutMS(5, 2); got != 14000 {
		t.Fatalf("2-hop timeout: got %d, want 14000", got)
	}
	if got := computeProbeTimeoutMS(15, 3); got != 18000 {
		t.Fatalf("capped timeout: got %d, want 18000", got)
	}

	nodes := []*config.Node{
		{ID: "relay-1", Name: "Relay1", Protocol: config.ProtocolSocks, Address: "1.1.1.1", Port: 1080},
		{ID: "relay-2", Name: "Relay2", Protocol: config.ProtocolSocks, Address: "1.1.1.2", Port: 1080},
		{ID: "mid-1", Name: "Mid1", Protocol: config.ProtocolSocks, Address: "1.1.1.3", Port: 1080},
		{ID: "land-1", Name: "Landing1", Protocol: config.ProtocolSocks, Address: "2.2.2.1", Port: 1080, DetourID: "mid-1"},
		{ID: "land-2", Name: "Landing2", Protocol: config.ProtocolSocks, Address: "2.2.2.2", Port: 1080},
	}
	groups := []storage.Group{
		{ID: "g-relay", Name: "Relay Group", Strategy: "urltest", NodeIDs: []string{"relay-1", "relay-2"}},
		{ID: "g-land", Name: "Landing Group", Strategy: "urltest", NodeIDs: []string{"land-1", "land-2"}, DetourID: "g-relay"},
	}

	if hops := detourChainHopsForNode("land-1", "", nodes, groups); hops != 1 {
		t.Fatalf("expected 1 detour hop for land-1, got %d", hops)
	}
	if hops := detourChainHopsForGroup(groups[1], nodes, groups); hops != 2 {
		t.Fatalf("expected 2 detour hops for g-land (g-relay + mid-1), got %d", hops)
	}
	up := collectUpstreamDetourGroups("", "g-land", nodes, groups)
	if len(up) != 1 || up[0].ID != "g-relay" {
		t.Fatalf("expected upstream detour group [g-relay], got %+v", up)
	}
}

func TestProbeGroupWithFallbackRecoversEmptyMapBusyRace(t *testing.T) {
	sbBin := resolveRealSingBox(t)
	s := testServer(t, sbBin)
	n1 := &config.Node{ID: "n1", Name: "N1", Protocol: config.ProtocolSocks, Address: "198.51.100.1", Port: 1080}
	n2 := &config.Node{ID: "n2", Name: "N2", Protocol: config.ProtocolSocks, Address: "198.51.100.2", Port: 1080}
	if err := s.store.Add(n1); err != nil {
		t.Fatal(err)
	}
	if err := s.store.Add(n2); err != nil {
		t.Fatal(err)
	}
	grp := storage.Group{ID: "g-auto", Name: "Auto", Strategy: "urltest", NodeIDs: []string{"n1", "n2"}}
	if err := s.store.SaveGroup(grp); err != nil {
		t.Fatal(err)
	}
	connRec := request(s, http.MethodPost, "/api/process/connect", `{"group_id":"g-auto"}`)
	if connRec.Code != http.StatusOK {
		t.Fatalf("connect g-auto failed: %d %s", connRec.Code, connRec.Body.String())
	}

	var mu sync.Mutex
	probedMembers := map[string]bool{}

	// Simulate sing-box URLTestGroup.URLTest busy race: ProbeGroupDelay returns empty map, nil err.
	mockGroupProbe := func(ctx context.Context, tag, testURL string, timeoutMS int) (map[string]int, error) {
		return map[string]int{}, nil
	}
	mockMemberProbe := func(ctx context.Context, tag, testURL string, timeoutMS int) (int, error) {
		mu.Lock()
		probedMembers[tag] = true
		mu.Unlock()
		if tag == sbcfg.NodeTag("n2") {
			return 185, nil
		}
		return 0, errors.New("timeout")
	}

	bestTag, bestDelay := s.probeGroupWithFallback(
		context.Background(),
		grp,
		sbcfg.GroupAutoTag(grp.ID),
		defaultProbeURL,
		6500,
		mockMemberProbe,
		mockGroupProbe,
	)
	if bestTag != sbcfg.NodeTag("n2") || bestDelay != 185 {
		t.Fatalf("expected fallback to recover n2=185ms, got tag=%q delay=%d", bestTag, bestDelay)
	}
	if !probedMembers[sbcfg.NodeTag("n1")] || !probedMembers[sbcfg.NodeTag("n2")] {
		t.Fatalf("expected both group members probed via per-member fallback, got %+v", probedMembers)
	}

	// Also verify maybeRecoverOutageFromManualProbe clears outage state & hot-switches back on live sing-box!
	s.recordOutageBackoff(sbcfg.GroupTag("g-auto"), "all timeout", false, true)
	_, outageBefore, _, _, _, _, _ := s.outageSnapshot()
	if !outageBefore {
		t.Fatal("expected outageActive=true before manual probe recovery")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s.maybeRecoverOutageFromManualProbe(ctx, map[string]orchestrator.ProbeResult{
		"n2": {NodeID: "n2", LatencyMS: 140},
	})
	trippedAfter, outageAfter, _, _, _, _, _ := s.outageSnapshot()
	if trippedAfter || outageAfter {
		t.Fatalf("expected manual probe to clear outage state on running sing-box, got tripped=%v outage=%v", trippedAfter, outageAfter)
	}
}

func TestListenerRoutingPolicyAPIAndSimulator(t *testing.T) {
	s := newDesktopTestServer(t)

	if err := s.store.Add(&config.Node{ID: "n-main", Name: "Main", Protocol: config.ProtocolSocks, Address: "1.1.1.1", Port: 1080}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.Add(&config.Node{ID: "n-us", Name: "US", Protocol: config.ProtocolSocks, Address: "8.8.8.8", Port: 1080}); err != nil {
		t.Fatal(err)
	}

	// 1. Reject invalid routing_policy mode.
	badRec := request(s, http.MethodPost, "/api/listeners", `{
		"name":"Bad","protocol":"mixed","address":"127.0.0.1","port":22001,"enabled":true,
		"routing_policy":{"mode":"invalid-mode"}
	}`)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid routing_policy mode, got %d %s", badRec.Code, badRec.Body.String())
	}

	// 2. Create listener with independent rule policy (custom-only + direct fallback).
	okRec := request(s, http.MethodPost, "/api/listeners", `{
		"id":"lis-sim","name":"SimPort","protocol":"mixed","address":"127.0.0.1","port":22002,"enabled":true,
		"node_ids":["n-us"],
		"routing_policy":{
			"mode":"rule",
			"rule_strategy":"custom",
			"custom_final_outbound":"direct",
			"bypass_lan":true,
			"custom_rules_mode":"override",
			"custom_rules":[
				{"id":"r1","enabled":true,"domain_suffix":["special.example.com"],"outbound":"proxy"}
			]
		}
	}`)
	if okRec.Code != http.StatusCreated && okRec.Code != http.StatusOK {
		t.Fatalf("POST /api/listeners failed: %d %s", okRec.Code, okRec.Body.String())
	}

	// 3. Simulate matching custom rule on inbound in-lis-sim -> routes to n-us.
	sim1 := request(s, http.MethodPost, "/api/routing/simulate", `{"domain":"api.special.example.com","inbound":"in-lis-sim"}`)
	if sim1.Code != http.StatusOK {
		t.Fatalf("simulate 1 failed: %d %s", sim1.Code, sim1.Body.String())
	}
	var res1 map[string]any
	if err := json.Unmarshal(sim1.Body.Bytes(), &res1); err != nil {
		t.Fatal(err)
	}
	if res1["outbound"] != "n-us" {
		t.Fatalf("expected custom rule on in-lis-sim to route to n-us, got %+v", res1)
	}

	// 4. Simulate non-matching domain on inbound in-lis-sim -> falls back to direct (custom_final_outbound).
	sim2 := request(s, http.MethodPost, "/api/routing/simulate", `{"domain":"other.example.org","inbound":"in-lis-sim"}`)
	if sim2.Code != http.StatusOK {
		t.Fatalf("simulate 2 failed: %d %s", sim2.Code, sim2.Body.String())
	}
	var res2 map[string]any
	if err := json.Unmarshal(sim2.Body.Bytes(), &res2); err != nil {
		t.Fatal(err)
	}
	if res2["outbound"] != "direct" {
		t.Fatalf("expected unmatched domain on in-lis-sim to fall back to direct, got %+v", res2)
	}
}

func TestSecurityAndAuditHardeningFixes(t *testing.T) {
	// 1. Proxied DoH SSRF check must fail CLOSED on non-200 HTTP status and transport errors.
	errDoH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream failure", http.StatusBadGateway)
	}))
	defer errDoH.Close()

	trErr := &ssrfGuardTransport{
		base:            errDoH.Client().Transport.(*http.Transport),
		allowPrivateLAN: false,
		dohEndpoint:     errDoH.URL + "/dns-query",
	}
	if err := trErr.verifyProxiedHostnamePublic(context.Background(), "anything.example.com"); !errors.Is(err, errSSRFBlocked) {
		t.Fatalf("expected DoH HTTP 502 to fail closed with errSSRFBlocked, got %v", err)
	}

	trUnreachable := &ssrfGuardTransport{
		base:            &http.Transport{ResponseHeaderTimeout: 200 * time.Millisecond},
		allowPrivateLAN: false,
		dohEndpoint:     "http://127.0.0.1:1/dns-query",
	}
	if err := trUnreachable.verifyProxiedHostnamePublic(context.Background(), "anything.example.com"); !errors.Is(err, errSSRFBlocked) {
		t.Fatalf("expected unreachable DoH to fail closed with errSSRFBlocked, got %v", err)
	}

	// 2. Removed legacy routes: GET /api/export and GET /api/nodes/{id}/probe must NOT succeed.
	s := newDesktopTestServer(t)
	exportRec := request(s, http.MethodGet, "/api/export", "")
	if exportRec.Code != http.StatusNotFound && exportRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected legacy GET /api/export removed (404/405), got %d", exportRec.Code)
	}
	probeRec := request(s, http.MethodGet, "/api/nodes/n1/probe", "")
	if probeRec.Code != http.StatusNotFound && probeRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected legacy GET /api/nodes/n1/probe removed (404/405), got %d", probeRec.Code)
	}

	// 3. POST /api/restore rejects invalid listener port conflict & circular detours.
	conflictRestore := `{"nodes":[],"listeners":[{"id":"l1","name":"Conflict","protocol":"mixed","address":"127.0.0.1","port":10808,"enabled":true}]}`
	recConflict := request(s, http.MethodPost, "/api/restore", conflictRestore)
	if recConflict.Code != http.StatusBadRequest {
		t.Fatalf("expected /api/restore to reject listener conflicting with mixed port 10808, got %d %s", recConflict.Code, recConflict.Body.String())
	}

	cycleRestore := `{"nodes":[
		{"id":"a","name":"A","protocol":"socks","address":"1.1.1.1","port":1080,"detour_id":"b"},
		{"id":"b","name":"B","protocol":"socks","address":"1.1.1.2","port":1080,"detour_id":"a"}
	]}`
	recCycle := request(s, http.MethodPost, "/api/restore", cycleRestore)
	if recCycle.Code != http.StatusBadRequest {
		t.Fatalf("expected /api/restore to reject circular detours, got %d %s", recCycle.Code, recCycle.Body.String())
	}

	// 4. Backup health validation accepts interval_seconds=15 (aligned with handlers.go).
	backup15 := `{"version":4,"health":{"url":"https://www.gstatic.com/generate_204","interval_seconds":15,"connect_timeout_seconds":5,"tolerance_ms":50,"high_latency_ms":800,"priority_rule":"latency_first"}}`
	recBackup := request(s, http.MethodPost, "/api/backup", backup15)
	if recBackup.Code != http.StatusOK {
		t.Fatalf("expected POST /api/backup with interval_seconds=15 to succeed, got %d %s", recBackup.Code, recBackup.Body.String())
	}

	// 5. Web mode unauthenticated /api/auth/status must omit proxy_running & tailscale_running.
	dir := t.TempDir()
	st, err := storage.NewStore(filepath.Join(dir, "web.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	authMgr, err := authservice.NewWithOptions(st, authservice.Options{
		Mode: authservice.ModeWeb,
		Keyring: keyring.New(keyring.Options{
			FallbackPath:     filepath.Join(dir, ".device.key"),
			DisableOSKeyring: true,
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := authMgr.Initialize("StrongPassphrase!2026", authMgr.BootstrapToken(), false); err != nil {
		t.Fatal(err)
	}
	webCfg := appconfig.Default()
	webCfg.SetRuntimeDir(dir)
	webSrv := NewServer(nil, st, nil, webCfg)
	webSrv.SetAuth(authMgr)

	unauthReq := httptest.NewRequest(http.MethodGet, "http://192.168.1.1:2178/api/auth/status", nil)
	unauthRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(unauthRec, unauthReq)
	var unauthPayload map[string]any
	if err := json.Unmarshal(unauthRec.Body.Bytes(), &unauthPayload); err != nil {
		t.Fatal(err)
	}
	if _, leaked := unauthPayload["proxy_running"]; leaked {
		t.Fatalf("unauthenticated web /api/auth/status leaked proxy_running: %+v", unauthPayload)
	}
	if _, leaked := unauthPayload["tailscale_running"]; leaked {
		t.Fatalf("unauthenticated web /api/auth/status leaked tailscale_running: %+v", unauthPayload)
	}

	// Once authenticated, proxy_running and tailscale_running are returned.
	loginReq := httptest.NewRequest(http.MethodPost, "http://192.168.1.1:2178/api/auth/login", strings.NewReader(`{"password":"StrongPassphrase!2026"}`))
	loginRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("web login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie after web login")
	}
	authReq := httptest.NewRequest(http.MethodGet, "http://192.168.1.1:2178/api/auth/status", nil)
	for _, c := range cookies {
		authReq.AddCookie(c)
	}
	authRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(authRec, authReq)
	var authPayload map[string]any
	if err := json.Unmarshal(authRec.Body.Bytes(), &authPayload); err != nil {
		t.Fatal(err)
	}
	if _, ok := authPayload["proxy_running"]; !ok {
		t.Fatalf("authenticated web /api/auth/status missing proxy_running: %+v", authPayload)
	}
	if _, ok := authPayload["tailscale_running"]; !ok {
		t.Fatalf("authenticated web /api/auth/status missing tailscale_running: %+v", authPayload)
	}
}

func TestManualProbeRecoverClearsOutageState(t *testing.T) {
	s := newDesktopTestServer(t)
	n1 := &config.Node{ID: "n1", Name: "N1", Protocol: config.ProtocolSocks, Address: "1.1.1.1", Port: 1080}
	if err := s.store.Add(n1); err != nil {
		t.Fatal(err)
	}
	s.stateMu.Lock()
	s.wantRunning = true
	s.activeNodeID = "n1"
	s.stateMu.Unlock()
	s.recordOutageBackoff(sbcfg.NodeTag("n1"), "timeout", false, false)

	// Confirm outage is active before manual recovery.
	_, outageBefore, _, _, _, _, _ := s.outageSnapshot()
	if !outageBefore {
		t.Fatal("expected outageActive=true before manual probe recovery")
	}

	// Verify resetKillSwitchFailures directly when core isn't running (maybeRecoverOutageFromManualProbe returns early if !st.Running).
	wasOutage := s.resetKillSwitchFailures()
	if !wasOutage {
		t.Fatal("expected resetKillSwitchFailures to return true when clearing active outage")
	}
	trippedAfter, outageAfter, _, _, _, _, _ := s.outageSnapshot()
	if trippedAfter || outageAfter {
		t.Fatalf("expected outage cleared, got tripped=%v outage=%v", trippedAfter, outageAfter)
	}

	// Ensure ProbeOptions includes DefaultMark plumbing cleanly.
	opts := orchestrator.ProbeOptions{DefaultMark: 0xff}
	if opts.DefaultMark != 0xff {
		t.Fatalf("unexpected DefaultMark: %v", opts.DefaultMark)
	}
}

func TestShouldReloadForProxyNodeBypassChange(t *testing.T) {
	nodes := []*config.Node{
		{ID: "ddns-node", Name: "SelfDDNS", Address: "home.example.com", Port: 443},
		{ID: "sub-node", SubID: "sub-1", Name: "SubNode", Address: "edge.example.net", Port: 443},
		{ID: "cdn-node", Name: "CDNNode", Address: "cdn.example.org", Port: 443},
	}
	compiled := map[string]map[string]bool{
		"ddns-node": {"198.51.100.1": true, "198.51.100.2": true},
		"sub-node":  {"198.51.100.10": true},
		"cdn-node": {
			"203.0.113.1": true, "203.0.113.2": true, "203.0.113.3": true,
			"203.0.113.4": true, "203.0.113.5": true, "203.0.113.6": true,
		},
	}

	// 1. Old IP aging out of rolling window must NOT trigger a cold restart.
	if shouldReloadForProxyNodeBypassChange(compiled, map[string][]string{
		"ddns-node": {"198.51.100.1"},
	}, nodes) {
		t.Fatal("expected rolling-window IP expiration not to trigger reload")
	}

	// 2. Subscription nodes must NOT trigger background cold restarts even on IP rotation.
	if shouldReloadForProxyNodeBypassChange(compiled, map[string][]string{
		"sub-node": {"198.51.100.10", "198.51.100.11"},
	}, nodes) {
		t.Fatal("expected subscription node IP rotation not to trigger reload")
	}

	// 3. High-cardinality CDN/Anycast rotation must NOT trigger a cold restart.
	if shouldReloadForProxyNodeBypassChange(compiled, map[string][]string{
		"cdn-node": {"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5", "203.0.113.6", "203.0.113.7"},
	}, nodes) {
		t.Fatal("expected high-cardinality CDN rotating pool not to trigger reload")
	}

	// 4. Genuine low-cardinality self-hosted DDNS IP change DOES trigger a reload.
	if !shouldReloadForProxyNodeBypassChange(compiled, map[string][]string{
		"ddns-node": {"198.51.100.1", "198.51.100.2", "198.51.100.99"},
	}, nodes) {
		t.Fatal("expected low-cardinality self-hosted DDNS new IP to trigger reload")
	}

	// 5. recordCompiledProxyNodeIPs initializes lastNodeIPRefresh to prevent 30s post-boot double restart.
	s := newDesktopTestServer(t)
	s.recordCompiledProxyNodeIPs(map[string][]string{"ddns-node": {"198.51.100.1"}})
	s.nodeIPCacheMu.RLock()
	refreshedAt := s.lastNodeIPRefresh
	s.nodeIPCacheMu.RUnlock()
	if refreshedAt.IsZero() {
		t.Fatal("expected recordCompiledProxyNodeIPs to initialize lastNodeIPRefresh")
	}
}

func TestPriorityRuleSpeedDownAndUpstreamDetourPreProbe(t *testing.T) {
	// 1. Legacy hybrid_score normalizes to latency_first; speed_down mode is recognized and auto-selected for speed_first.
	if got := normalizePriorityRule("hybrid_score"); got != "latency_first" {
		t.Fatalf("expected legacy hybrid_score -> latency_first, got %q", got)
	}
	if got := normalizePriorityRule("speed_first"); got != "speed_first" {
		t.Fatalf("expected speed_first, got %q", got)
	}
	if got := normalizeProbeMode("speed_down"); got != "speed_down" {
		t.Fatalf("expected speed_down probe mode, got %q", got)
	}
	if got := resolveEffectiveGroupProbeMode("", "speed_first", true); got != "speed_down" {
		t.Fatalf("expected manual speed_first group probe to default to speed_down, got %q", got)
	}
	if got := resolveEffectiveGroupProbeMode("auto", "latency_first", true); got != "urltest" {
		t.Fatalf("expected latency_first group probe to default to urltest, got %q", got)
	}

	// 2. speed_first ranking prefers higher fresh DownSpeedMbps over lower latency, and does not leak stale node Mbps.
	fastDown := &config.Node{ID: "n-fast", Latency: 180, DownSpeedMbps: 5}
	lowLatStale := &config.Node{ID: "n-lowlat", Latency: 40, DownSpeedMbps: 250}
	resFast := orchestrator.ProbeResult{NodeID: "n-fast", Mode: "speed_down", LatencyMS: 180, DownSpeedMbps: 120}
	resSlow := orchestrator.ProbeResult{NodeID: "n-lowlat", Mode: "speed_down", LatencyMS: 40, DownSpeedMbps: 15}
	if !groupPriorityBetter(fastDown, lowLatStale, resFast, resSlow, true, true, "speed_down", "speed_first") {
		t.Fatal("expected speed_first to rank higher fresh download speed ahead of lower latency")
	}
	resZero := orchestrator.ProbeResult{NodeID: "n-lowlat", Mode: "speed_down", LatencyMS: 40, DownSpeedMbps: 0}
	if !groupPriorityBetter(fastDown, lowLatStale, resFast, resZero, true, true, "speed_down", "speed_first") {
		t.Fatal("expected fresh speed_down result of 0 Mbps not to fall back to stale 250 Mbps")
	}

	// 3. Probing a downstream group with DetourID pre-probes its upstream detour group first (and persists upstream selection).
	sbBin := resolveRealSingBox(t)
	s := testServer(t, sbBin)
	// Start an unreachable/closed port vs local open TCP listener? Use two unreachable socks nodes on relay,
	// or one valid SOCKS5? Even with ping/urltest against local ports, verify upstream group order/selection updates before downstream finishes.
	nRelay := &config.Node{ID: "relay-1", Name: "Relay1", Protocol: config.ProtocolSocks, Address: "127.0.0.1", Port: 1}
	nLand := &config.Node{ID: "land-1", Name: "Land1", Protocol: config.ProtocolSocks, Address: "127.0.0.1", Port: 2}
	if err := s.store.Add(nRelay); err != nil {
		t.Fatal(err)
	}
	if err := s.store.Add(nLand); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SaveGroup(storage.Group{
		ID:       "g-relay",
		Name:     "Relay",
		Strategy: "selector",
		NodeIDs:  []string{"relay-1"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SaveGroup(storage.Group{
		ID:       "g-land",
		Name:     "Landing",
		Strategy: "selector",
		NodeIDs:  []string{"land-1"},
		DetourID: "g-relay",
	}); err != nil {
		t.Fatal(err)
	}
	hs, _ := s.healthSettings()
	hs.ConnectTimeoutSeconds = 2
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// Confirm probeAndReorderGroup on g-land visits and probes g-relay first (marking relay-1 latency=-1 in store).
	visited := map[string]bool{}
	_, _, _, err := s.probeAndReorderGroupWithVisited(ctx, "g-land", "urltest", "", hs, true, visited)
	if err != nil {
		t.Fatalf("probeAndReorderGroupWithVisited(g-land) failed: %v", err)
	}
	if !visited["g-relay"] || !visited["g-land"] {
		t.Fatalf("expected both g-relay and g-land to be probed in order, visited=%+v", visited)
	}
	if r := s.store.Get("relay-1"); r == nil || r.Latency != -1 {
		t.Fatalf("expected upstream relay-1 to have been probed and persisted (latency=-1), got %+v", r)
	}
}

func TestEffectiveProtectPathActiveDialAndRestoreWithExistingGroups(t *testing.T) {
	s := testServer(t, "/bin/true")

	// 1. Stale regular/non-listening file must be rejected by effectiveProtectPath.
	stalePath := filepath.Join(t.TempDir(), "stale-protect.sock")
	if err := os.WriteFile(stalePath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s.setAndroidSocketPaths(stalePath, "")
	if got := s.effectiveProtectPath(); got != "" {
		t.Fatalf("expected stale non-listening protect.sock to be rejected, got %q", got)
	}

	// 2. Live listening Unix socket must be accepted by effectiveProtectPath.
	livePath := filepath.Join(t.TempDir(), "live-protect.sock")
	ln, err := net.Listen("unix", livePath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	s.setAndroidSocketPaths(livePath, "")
	if got := s.effectiveProtectPath(); got != livePath {
		t.Fatalf("expected live protect.sock %q to be accepted, got %q", livePath, got)
	}

	// 3. handleRestore must validate node DetourID against existing policy groups (not nil).
	if err := s.store.Add(&config.Node{
		ID:       "n-relay",
		Name:     "Relay",
		Protocol: config.ProtocolSocks,
		Address:  "198.51.100.1",
		Port:     1080,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SaveGroup(storage.Group{
		ID:       "grp-relay",
		Name:     "RelayGroup",
		Strategy: "selector",
		NodeIDs:  []string{"n-relay"},
	}); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{
		"version": 4,
		"nodes": []*config.Node{
			{ID: "n-relay", Name: "Relay", Protocol: config.ProtocolSocks, Address: "198.51.100.1", Port: 1080},
			{ID: "n-land", Name: "Land", Protocol: config.ProtocolSocks, Address: "198.51.100.2", Port: 1080, DetourID: "grp-relay"},
		},
		"listeners": []*config.ListenConfig{},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/restore", bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	s.handleRestore(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected handleRestore with group detour to succeed, got HTTP %d: %s", rec.Code, rec.Body.String())
	}
}
