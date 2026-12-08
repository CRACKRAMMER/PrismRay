// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/CRACKRAMMER/PrismRay/backend/internal/appconfig"
	authservice "github.com/CRACKRAMMER/PrismRay/backend/internal/auth"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/keyring"
)

func TestParseCoreVersionOutputAndCapabilities(t *testing.T) {
	liteOut := "sing-box version 1.14.4 (prismray-core)\nEnvironment: go1.27.4 linux/arm64\nTags: with_quic,with_wireguard,with_utls,with_clash_api\n"
	lite := parseCoreVersionOutput(liteOut)
	if lite.Version != "1.14.4" || !lite.Unified || !lite.TagsKnown {
		t.Fatalf("unexpected lite core meta: %+v", lite)
	}
	if lite.HasGvisor || lite.HasTailscale {
		t.Fatalf("expected lite core without gvisor/tailscale, got %+v", lite)
	}
	if len(lite.Tags) != 4 {
		t.Fatalf("expected 4 tags, got %v", lite.Tags)
	}

	fullOut := "sing-box version 1.14.4 (prismray-core)\nTags: with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_tailscale\n"
	full := parseCoreVersionOutput(fullOut)
	if !full.HasGvisor || !full.HasTailscale {
		t.Fatalf("expected full core with gvisor & tailscale, got %+v", full)
	}

	mockOut := "sing-box version 1.14.0\n"
	mock := parseCoreVersionOutput(mockOut)
	if mock.TagsKnown || !mock.HasGvisor || !mock.HasTailscale {
		t.Fatalf("expected legacy mock output without Tags line to preserve backwards-compatible defaults, got %+v", mock)
	}
}

func TestRouterLiteCoreCapabilitiesAndGuards(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stub")
	}
	s := newDesktopTestServer(t)
	s.mode = authservice.ModeWeb

	tmpDir := t.TempDir()
	// Ensure ResolveXrayBinary does not pick up host /usr/bin/xray on dev machines.
	t.Setenv("PATH", tmpDir)
	fakeSB := filepath.Join(tmpDir, "sing-box")
	script := "#!/bin/sh\necho 'sing-box version 1.14.4 (prismray-core)'\necho 'Environment: go1.27.4 linux/arm64'\necho 'Tags: with_quic,with_wireguard,with_utls,with_clash_api'\n"
	if err := os.WriteFile(fakeSB, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s.SetSingBoxPath(fakeSB)
	s.cfg.SingBox.BinaryPath = fakeSB
	s.cfg.Xray.BinaryPath = filepath.Join(tmpDir, "nonexistent-xray")
	s.cfg.Xray.AutoUpdate = false

	prevOpenWrt := isOpenWrtHostFn
	isOpenWrtHostFn = func() bool { return true }
	defer func() { isOpenWrtHostFn = prevOpenWrt }()

	// 1. GET /api/process/status exposes app_version and disabled TUN + Tailscale capabilities.
	stRec := request(s, http.MethodGet, "/api/process/status", "")
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET /api/process/status failed: %d %s", stRec.Code, stRec.Body.String())
	}
	var stBody struct {
		AppVersion   string              `json:"app_version"`
		Capabilities RuntimeCapabilities `json:"capabilities"`
	}
	if err := json.Unmarshal(stRec.Body.Bytes(), &stBody); err != nil {
		t.Fatal(err)
	}
	if stBody.AppVersion != AppVersion {
		t.Fatalf("expected app_version=%s, got %q", AppVersion, stBody.AppVersion)
	}
	if stBody.Capabilities.TUN.Supported || stBody.Capabilities.TUN.Reason == "" {
		t.Fatalf("expected TUN unsupported with reason on OpenWrt lite core, got %+v", stBody.Capabilities.TUN)
	}
	if stBody.Capabilities.Tailscale.Supported || stBody.Capabilities.Tailscale.Reason == "" {
		t.Fatalf("expected Tailscale unsupported with reason on lite core, got %+v", stBody.Capabilities.Tailscale)
	}
	if !stBody.Capabilities.SingleCoreMode || !stBody.Capabilities.OpenWrt {
		t.Fatalf("expected single_core_mode=true & openwrt=true, got %+v", stBody.Capabilities)
	}

	// 2. PUT /api/tun and PUT /api/tailscale reject enabling cleanly with 400.
	tunRec := request(s, http.MethodPut, "/api/tun", `{"enabled":true}`)
	if tunRec.Code != http.StatusBadRequest || !strings.Contains(tunRec.Body.String(), "TPROXY") {
		t.Fatalf("expected 400 with TPROXY hint from PUT /api/tun, got %d: %s", tunRec.Code, tunRec.Body.String())
	}
	tsRec := request(s, http.MethodPut, "/api/tailscale", `{"enabled":true}`)
	if tsRec.Code != http.StatusBadRequest || !strings.Contains(tsRec.Body.String(), "Tailscale") {
		t.Fatalf("expected 400 with Tailscale hint from PUT /api/tailscale, got %d: %s", tsRec.Code, tsRec.Body.String())
	}

	// 3. POST /api/cores/ensure skips xray download in single-core web mode.
	ensRec := request(s, http.MethodPost, "/api/cores/ensure", `{}`)
	if ensRec.Code != http.StatusOK {
		t.Fatalf("POST /api/cores/ensure failed: %d %s", ensRec.Code, ensRec.Body.String())
	}
	var ensBody map[string]any
	if err := json.Unmarshal(ensRec.Body.Bytes(), &ensBody); err != nil {
		t.Fatal(err)
	}
	if ensBody["xray_skipped"] != true {
		t.Fatalf("expected xray_skipped=true in single-core web mode, got %+v", ensBody)
	}
}

func TestMixedProxyHostAndBindSettings(t *testing.T) {
	s := newDesktopTestServer(t)
	s.mode = authservice.ModeWeb

	// 1. mixedProxyHost resolves explicit LAN bind IP vs wildcard/empty -> 127.0.0.1.
	s.cfg.SingBox.MixedListen = ""
	if got := s.mixedProxyHost(); got != "127.0.0.1" {
		t.Fatalf("empty mixed_listen should dial 127.0.0.1, got %q", got)
	}
	s.cfg.SingBox.MixedListen = "0.0.0.0"
	if got := s.mixedProxyHost(); got != "127.0.0.1" {
		t.Fatalf("0.0.0.0 mixed_listen should dial 127.0.0.1, got %q", got)
	}
	s.cfg.SingBox.MixedListen = "192.168.8.1"
	if got := s.mixedProxyHost(); got != "192.168.8.1" {
		t.Fatalf("explicit LAN mixed_listen should dial 192.168.8.1, got %q", got)
	}
	client := s.safeProxyHTTPClient(5, 10808)
	guard, ok := client.Transport.(*ssrfGuardTransport)
	if !ok {
		t.Fatalf("expected ssrfGuardTransport")
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	proxyURL, err := guard.base.Proxy(req)
	if err != nil || proxyURL == nil || proxyURL.Host != "192.168.8.1:10808" {
		t.Fatalf("expected proxy URL 192.168.8.1:10808, got %v (err=%v)", proxyURL, err)
	}

	// 2. GET /api/network/interfaces succeeds and returns an interfaces array.
	nicRec := request(s, http.MethodGet, "/api/network/interfaces", "")
	if nicRec.Code != http.StatusOK {
		t.Fatalf("GET /api/network/interfaces failed: %d %s", nicRec.Code, nicRec.Body.String())
	}
	var nicBody struct {
		Interfaces []NetworkInterfaceInfo `json:"interfaces"`
	}
	if err := json.Unmarshal(nicRec.Body.Bytes(), &nicBody); err != nil {
		t.Fatal(err)
	}
	if len(nicBody.Interfaces) == 0 {
		t.Fatalf("expected at least one OS network interface")
	}

	// 3. PUT /api/settings accepts valid mixed_listen + default_interface, preserves TPROXY fields, and applies live.
	s.cfg.SingBox.TProxyPort = 12345
	s.cfg.SingBox.DefaultMark = 255
	next := *s.cfg
	next.SingBox.MixedListen = "192.168.8.1"
	next.SingBox.DefaultInterface = "eth0"
	next.SingBox.TProxyPort = 0
	next.SingBox.DefaultMark = 0
	raw, _ := json.Marshal(next)
	putRec := request(s, http.MethodPut, "/api/settings", string(raw))
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings failed: %d %s", putRec.Code, putRec.Body.String())
	}
	var putResp struct {
		RestartRequired bool             `json:"restart_required"`
		AppliedLive     bool             `json:"applied_live"`
		Saved           appconfig.Config `json:"saved"`
	}
	if err := json.Unmarshal(putRec.Body.Bytes(), &putResp); err != nil {
		t.Fatal(err)
	}
	if putResp.RestartRequired || !putResp.AppliedLive {
		t.Fatalf("expected bind/interface-only save to apply live without restart, got %+v", putResp)
	}
	if putResp.Saved.SingBox.DefaultInterface != "eth0" || putResp.Saved.SingBox.TProxyPort != 12345 || putResp.Saved.SingBox.DefaultMark != 255 {
		t.Fatalf("unexpected saved settings: %+v", putResp.Saved.SingBox)
	}

	// 4. Reject invalid interface name and invalid mixed_listen.
	badIface := next
	badIface.SingBox.DefaultInterface = "eth0; rm -rf /"
	bRaw, _ := json.Marshal(badIface)
	if rec := request(s, http.MethodPut, "/api/settings", string(bRaw)); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected invalid interface name rejected with 400, got %d", rec.Code)
	}
	badBind := next
	badBind.SingBox.MixedListen = "not-an-ip-host"
	bRaw, _ = json.Marshal(badBind)
	if rec := request(s, http.MethodPut, "/api/settings", string(bRaw)); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected invalid mixed_listen rejected with 400, got %d", rec.Code)
	}

	// 5. Reject disallowed default_interface (lo / prismray0) and duplicate core ports.
	for _, badIf := range []string{"lo", "prismray0"} {
		cfgBadIf := next
		cfgBadIf.SingBox.DefaultInterface = badIf
		rawIf, _ := json.Marshal(cfgBadIf)
		if rec := request(s, http.MethodPut, "/api/settings", string(rawIf)); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected disallowed default_interface %q rejected with 400, got %d", badIf, rec.Code)
		}
	}
	dupPort := next
	dupPort.SingBox.ClashAPIPort = dupPort.SingBox.MixedPort
	rawDup, _ := json.Marshal(dupPort)
	if rec := request(s, http.MethodPut, "/api/settings", string(rawDup)); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected duplicate core ports rejected with 400, got %d", rec.Code)
	}
}

func TestRouterTProxyCIDRsAPIConflictsAndWebSecurity(t *testing.T) {
	// 1. Exact CIDR decomposition for .1-.99 leaving .100+ untouched.
	cidrs, err := ipv4RangeToCIDRs("192.168.8.1", "192.168.8.99", "192.168.8.0/24")
	if err != nil {
		t.Fatalf("ipv4RangeToCIDRs failed: %v", err)
	}
	wantCIDRs := []string{"192.168.8.0/26", "192.168.8.64/27", "192.168.8.96/30"}
	if !reflect.DeepEqual(cidrs, wantCIDRs) {
		t.Fatalf("expected %v, got %v", wantCIDRs, cidrs)
	}
	if _, err := ipv4RangeToCIDRs("192.168.9.1", "192.168.9.10", "192.168.8.0/24"); err == nil {
		t.Fatal("expected out-of-subnet bypass range rejected")
	}

	// 2. Router TPROXY API CRUD, mtkhnat 409 conflict guard, and rollback on failure.
	s := newDesktopTestServer(t)
	s.mode = authservice.ModeWeb
	tmpDir := t.TempDir()
	fakeScript := filepath.Join(tmpDir, "tproxy.sh")
	fakeConf := filepath.Join(tmpDir, "tproxy.conf")
	if err := os.WriteFile(fakeScript, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	prevScript, prevConf, prevExec, prevOpenWrt := routerTProxyScriptOverride, routerTProxyConfOverride, routerTProxyExecFn, isOpenWrtHostFn
	routerTProxyScriptOverride = fakeScript
	routerTProxyConfOverride = fakeConf
	isOpenWrtHostFn = func() bool { return true }
	var execActions []string
	failReload := false
	routerTProxyExecFn = func(_ context.Context, _ string, action string) ([]byte, error) {
		execActions = append(execActions, action)
		if action == "status" {
			return []byte(`{"active":false,"iptables_rules":0,"ip_rule_present":false,"dnsmasq_active":false,"hwnat_enabled":false,"hwnat_present":true,"backup_present":true,"singbox_listening":false,"dns_listening":false}`), nil
		}
		if action == "reload" && failReload {
			return []byte("simulated iptables error"), fmt.Errorf("exit 1")
		}
		return []byte("ok"), nil
	}
	defer func() {
		routerTProxyScriptOverride = prevScript
		routerTProxyConfOverride = prevConf
		routerTProxyExecFn = prevExec
		isOpenWrtHostFn = prevOpenWrt
	}()

	getRec := request(s, http.MethodGet, "/api/router/tproxy", "")
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/router/tproxy failed: %d %s", getRec.Code, getRec.Body.String())
	}

	// Save enabled TPROXY config (no nodes -> Fail-Open saved cleanly, syncs settings.json TPROXY/DNS/DefaultMark).
	cfgReq := defaultRouterTProxyConfig()
	cfgReq.Enabled = true
	rawReq, _ := json.Marshal(cfgReq)
	putRec := request(s, http.MethodPut, "/api/router/tproxy", string(rawReq))
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/router/tproxy failed: %d %s", putRec.Code, putRec.Body.String())
	}
	if s.cfg.SingBox.TProxyPort != 12345 || s.cfg.SingBox.DNSPort != 1053 || s.cfg.SingBox.DefaultMark != 255 {
		t.Fatalf("expected settings synced with TPROXY/DNS/DefaultMark, got %+v", s.cfg.SingBox)
	}

	// Enabling mtkhnat while TPROXY is enabled must be rejected with 409 Conflict.
	hwRec := request(s, http.MethodPost, "/api/router/tproxy/hwnat", `{"enabled":true}`)
	if hwRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict enabling mtkhnat while TPROXY active, got %d: %s", hwRec.Code, hwRec.Body.String())
	}

	// Reject port 53 conflict and shell injection in lan_iface.
	badDNS := cfgReq
	badDNS.DNSPort = 53
	rawBadDNS, _ := json.Marshal(badDNS)
	if rec := request(s, http.MethodPut, "/api/router/tproxy", string(rawBadDNS)); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected dns_port=53 rejected with 400, got %d", rec.Code)
	}
	badIf := cfgReq
	badIf.LanIface = "br-lan;reboot"
	rawBadIf, _ := json.Marshal(badIf)
	if rec := request(s, http.MethodPut, "/api/router/tproxy", string(rawBadIf)); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected shell metacharacters in lan_iface rejected with 400, got %d", rec.Code)
	}

	// 3. Web mode security: Cookie Path="/api", CSRF check on browser mutations, and biometric endpoints 403.
	authMgr, err := authservice.NewWithOptions(s.store, authservice.Options{Mode: authservice.ModeWeb})
	if err != nil {
		t.Fatal(err)
	}
	s.auth = authMgr
	s.token = ""
	s.cfg.Server.AllowedOrigins = append(s.cfg.Server.AllowedOrigins, "http://192.168.8.1:2178")
	if err := authMgr.Initialize("WebSecret123!", authMgr.BootstrapToken(), false); err != nil {
		t.Fatal(err)
	}

	// Browser POST without X-PrismRay-CSRF must be rejected with 403.
	csrfReq := httptest.NewRequest(http.MethodPost, "http://192.168.8.1:2178/api/auth/login", strings.NewReader(`{"password":"WebSecret123!"}`))
	csrfReq.Header.Set("Content-Type", "application/json")
	csrfReq.Header.Set("Origin", "http://192.168.8.1:2178")
	csrfRec := httptest.NewRecorder()
	s.Handler().ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("expected missing X-PrismRay-CSRF browser POST to fail with 403, got %d", csrfRec.Code)
	}

	// Browser POST WITH X-PrismRay-CSRF succeeds and sets Cookie Path=/api.
	loginReq := httptest.NewRequest(http.MethodPost, "http://192.168.8.1:2178/api/auth/login", strings.NewReader(`{"password":"WebSecret123!"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("Origin", "http://192.168.8.1:2178")
	loginReq.Header.Set("X-PrismRay-CSRF", "1")
	loginRec := httptest.NewRecorder()
	s.Handler().ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected Web login with CSRF header to succeed, got %d: %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Path != "/api" {
		t.Fatalf("expected session cookie with Path=/api, got %+v", cookies)
	}

	// Biometric endpoint must return 403 in Web mode even when authenticated.
	bioReq := httptest.NewRequest(http.MethodPost, "http://192.168.8.1:2178/api/auth/biometric-challenge", strings.NewReader(`{}`))
	bioReq.Header.Set("X-PrismRay-CSRF", "1")
	bioReq.AddCookie(cookies[0])
	bioRec := httptest.NewRecorder()
	s.Handler().ServeHTTP(bioRec, bioReq)
	if bioRec.Code != http.StatusForbidden {
		t.Fatalf("expected /api/auth/biometric-challenge in Web mode to return 403, got %d", bioRec.Code)
	}
}

func TestRouterModeSwitchingSilentRestoreAndCommonRulesSeed(t *testing.T) {
	s := newDesktopTestServer(t)
	s.mode = authservice.ModeWeb
	tmpDir := t.TempDir()
	fakeScript := filepath.Join(tmpDir, "tproxy.sh")
	fakeConf := filepath.Join(tmpDir, "tproxy.conf")
	if err := os.WriteFile(fakeScript, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	prevScript, prevConf, prevExec, prevOpenWrt, prevTunDev := routerTProxyScriptOverride, routerTProxyConfOverride, routerTProxyExecFn, isOpenWrtHostFn, routerTunDeviceCheckFn
	routerTProxyScriptOverride = fakeScript
	routerTProxyConfOverride = fakeConf
	isOpenWrtHostFn = func() bool { return true }
	routerTunDeviceCheckFn = func() bool { return true }
	routerTProxyExecFn = func(_ context.Context, _ string, action string) ([]byte, error) {
		if action == "status" {
			return []byte(`{"active":false,"mode":"tun-system","iptables_rules":0,"ip_rule_present":false,"tun_ready":false,"dnsmasq_active":false,"hwnat_enabled":false,"hwnat_present":true,"backup_present":true,"singbox_listening":false,"dns_listening":false}`), nil
		}
		return []byte("ok"), nil
	}
	defer func() {
		routerTProxyScriptOverride = prevScript
		routerTProxyConfOverride = prevConf
		routerTProxyExecFn = prevExec
		isOpenWrtHostFn = prevOpenWrt
		routerTunDeviceCheckFn = prevTunDev
	}()

	// 1. Switch router transparent engine: tproxy -> tun-system -> tproxy, verifying mutually exclusive settings.json fields.
	cfg := defaultRouterTProxyConfig()
	cfg.Enabled = true
	cfg.Mode = "tun-system"
	raw, _ := json.Marshal(cfg)
	rec := request(s, http.MethodPut, "/api/router/tproxy", string(raw))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT tun-system failed: %d %s", rec.Code, rec.Body.String())
	}
	if s.cfg.SingBox.RouterTUNStack != "system" || s.cfg.SingBox.TProxyPort != 0 {
		t.Fatalf("expected RouterTUNStack=system & TProxyPort=0, got stack=%q port=%d", s.cfg.SingBox.RouterTUNStack, s.cfg.SingBox.TProxyPort)
	}

	cfg.Mode = "tproxy"
	raw, _ = json.Marshal(cfg)
	rec = request(s, http.MethodPut, "/api/router/tproxy", string(raw))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT tproxy failed: %d %s", rec.Code, rec.Body.String())
	}
	if s.cfg.SingBox.RouterTUNStack != "" || s.cfg.SingBox.TProxyPort != 12345 {
		t.Fatalf("expected RouterTUNStack=\"\" & TProxyPort=12345, got stack=%q port=%d", s.cfg.SingBox.RouterTUNStack, s.cfg.SingBox.TProxyPort)
	}

	// 2. RestoreLastSession on OpenWrt silently clears stale desktop system_proxy_enabled without warning logs.
	s.persistSystemProxyWanted(true)
	s.RestoreLastSession(context.Background())
	for _, entry := range s.ensureOrchestrator().LogHistory(200) {
		if strings.Contains(entry.Message, "启动恢复系统代理失败") {
			t.Fatalf("expected unsupported desktop system_proxy to be skipped silently, got log: %+v", entry)
		}
	}

	// 3. One-shot .seed-common-rules seeds all 9 common visual rules when custom_rules is empty and deletes marker.
	seedMarker := filepath.Join(filepath.Dir(s.store.Path()), ".seed-common-rules")
	if err := os.WriteFile(seedMarker, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.maybeSeedCommonRules()
	if _, err := os.Stat(seedMarker); !os.IsNotExist(err) {
		t.Fatalf("expected .seed-common-rules marker removed after seeding")
	}
	seeded, err := s.routingProfile()
	if err != nil {
		t.Fatal(err)
	}
	if len(seeded.CustomRules) != 9 {
		t.Fatalf("expected 9 seeded common rules, got %d", len(seeded.CustomRules))
	}

	// 4. Subscription HTTP client strictly uses proxy when running in rule/global mode, and direct only when stopped or in direct mode.
	if _, viaProxy := s.subscriptionHTTPClientForState(5*time.Second, false, 10808, "rule"); viaProxy {
		t.Fatalf("expected direct subscription client when proxy core is stopped")
	}
	if _, viaProxy := s.subscriptionHTTPClientForState(5*time.Second, true, 10808, "direct"); viaProxy {
		t.Fatalf("expected direct subscription client in direct routing mode")
	}
	if c, viaProxy := s.subscriptionHTTPClientForState(5*time.Second, true, 10808, "rule"); !viaProxy || c == nil {
		t.Fatalf("expected strict proxy subscription client when running in rule mode")
	}
	if c, viaProxy := s.subscriptionHTTPClientForState(5*time.Second, true, 10808, "global"); !viaProxy || c == nil {
		t.Fatalf("expected strict proxy subscription client when running in global mode")
	}

	// 5. Desktop/Android ?token= WebSocket auth works when unlocked, rejects when UILocked, and rejects non-WS paths.
	sDesk := newDesktopTestServer(t)
	sDesk.token = "ipc-test-token-123"
	deskKR := keyring.New(keyring.Options{
		Service:          "prismray-test-ws",
		Account:          "master",
		FallbackPath:     filepath.Join(t.TempDir(), ".device.key"),
		DisableOSKeyring: true,
	})
	deskAuth, err := authservice.NewWithOptions(sDesk.store, authservice.Options{
		Mode:    authservice.ModeDesktop,
		Keyring: deskKR,
	})
	if err != nil {
		t.Fatal(err)
	}
	sDesk.SetAuth(deskAuth)
	wsLogReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:2178/api/logs?token=ipc-test-token-123", nil)
	wsLogRec := httptest.NewRecorder()
	sDesk.Handler().ServeHTTP(wsLogRec, wsLogReq)
	if wsLogRec.Code != http.StatusOK {
		t.Fatalf("expected Desktop ?token= on /api/logs to succeed, got %d: %s", wsLogRec.Code, wsLogRec.Body.String())
	}
	nonWsReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:2178/api/nodes?token=ipc-test-token-123", nil)
	nonWsRec := httptest.NewRecorder()
	sDesk.Handler().ServeHTTP(nonWsRec, nonWsReq)
	if nonWsRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected ?token= on non-WS /api/nodes to be rejected with 401, got %d", nonWsRec.Code)
	}
	// Verify LockSession signals RevocationSignal immediately and invalidates wsAuthActive.
	if err := sDesk.auth.EnablePasswordLock("DesktopSecret123!"); err != nil {
		t.Fatal(err)
	}
	revCh := sDesk.wsRevocationSignal()
	if err := sDesk.auth.LockSession(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-revCh:
	default:
		t.Fatal("expected LockSession to close RevocationSignal immediately for active WebSockets")
	}
	if sDesk.wsAuthActive(wsLogReq) {
		t.Fatal("expected wsAuthActive to become false immediately after LockSession")
	}
	lockedWsRec := httptest.NewRecorder()
	sDesk.Handler().ServeHTTP(lockedWsRec, wsLogReq)
	if lockedWsRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected ?token= on /api/logs to return 401 while UILocked, got %d", lockedWsRec.Code)
	}

	// 6. Proxied SSRF validation skips local DNS lookup while still blocking literal loopback/IMDS/internal hosts.
	if err := validateFetchTargetURLWithOptions(context.Background(), "http://127.0.0.1:9090/sub", false, true); err == nil {
		t.Fatal("expected literal loopback rejected even when skipLocalDNS=true")
	}
	if err := validateFetchTargetURLWithOptions(context.Background(), "http://169.254.169.254/latest/meta-data", true, true); err == nil {
		t.Fatal("expected IMDS rejected even when skipLocalDNS=true")
	}
	if err := validateFetchTargetURLWithOptions(context.Background(), "http://internal.local/sub", false, true); err == nil {
		t.Fatal("expected .local internal host rejected even when skipLocalDNS=true")
	}
	if err := validateFetchTargetURLWithOptions(context.Background(), "https://sub.nonexistent-external-example.invalid/feed", false, true); err != nil {
		t.Fatalf("expected external FQDN allowed when skipLocalDNS=true, got %v", err)
	}

	// 7. parseLinuxDefaultRoutes selects lowest-metric UP IPv4 default route and decodes little-endian gateway.
	sampleRoute := strings.Join([]string{
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT",
		"enp4s0\t00000000\t0108A8C0\t0003\t0\t0\t101\t00000000\t0\t0\t0",
		"eno1\t00000000\t010AA8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0",
		"enp4s0\t0008A8C0\t00000000\t0001\t0\t0\t101\t00FFFFFF\t0\t0\t0",
		"wlp3s0\t00000000\t0101A8C0\t0000\t0\t0\t50\t00000000\t0\t0\t0",
	}, "\n")
	parsedRoutes := parseLinuxDefaultRoutes(sampleRoute)
	if r, ok := parsedRoutes["enp4s0"]; !ok || r.Gateway != "192.168.8.1" || r.Metric != 101 {
		t.Fatalf("unexpected enp4s0 default route: %+v", parsedRoutes)
	}
	if r, ok := parsedRoutes["eno1"]; !ok || r.Gateway != "192.168.10.1" || r.Metric != 200 {
		t.Fatalf("unexpected eno1 default route: %+v", parsedRoutes)
	}
	if _, ok := parsedRoutes["wlp3s0"]; ok {
		t.Fatalf("expected down default route (Flags=0) ignored, got %+v", parsedRoutes)
	}

	// 8. Desktop POST /api/auth/logout with password lock enabled locks UI immediately (blocking /api/nodes)
	// while keeping vault unlocked and reporting proxy_running cleanly.
	if _, err := sDesk.auth.Login("DesktopSecret123!"); err != nil {
		t.Fatalf("re-login failed: %v", err)
	}
	logoutReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:2178/api/auth/logout", nil)
	logoutReq.Header.Set("Authorization", "Bearer ipc-test-token-123")
	logoutRec := httptest.NewRecorder()
	sDesk.Handler().ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 from desktop logout, got %d: %s", logoutRec.Code, logoutRec.Body.String())
	}
	if !sDesk.auth.UILocked() {
		t.Fatal("expected desktop logout to set UILocked=true")
	}
	if _, unlocked := sDesk.auth.Status(); !unlocked {
		t.Fatal("expected desktop logout to keep vault unlocked so active proxy stays running")
	}
	nodesAfterLogout := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:2178/api/nodes", nil)
	nodesAfterLogout.Header.Set("Authorization", "Bearer ipc-test-token-123")
	nodesRec := httptest.NewRecorder()
	sDesk.Handler().ServeHTTP(nodesRec, nodesAfterLogout)
	if nodesRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected /api/nodes blocked with 401 after desktop logout, got %d", nodesRec.Code)
	}
	statusAfterLogout := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:2178/api/auth/status", nil)
	statusAfterLogout.Header.Set("Authorization", "Bearer ipc-test-token-123")
	statusRec := httptest.NewRecorder()
	sDesk.Handler().ServeHTTP(statusRec, statusAfterLogout)
	var authSt map[string]any
	if err := json.Unmarshal(statusRec.Body.Bytes(), &authSt); err != nil {
		t.Fatal(err)
	}
	if _, hasProxyRunning := authSt["proxy_running"]; !hasProxyRunning {
		t.Fatalf("expected proxy_running boolean in /api/auth/status, got %+v", authSt)
	}
	if _, leakedVersion := authSt["app_version"]; leakedVersion {
		t.Fatalf("expected locked /api/auth/status not to leak app_version, got %+v", authSt)
	}

	// 9. Cross-platform multi-NIC detection: macOS netstat default-route parsing, virtual interface
	// filtering (awdl/anpi/llw/bridge/lo0), smart auto-pinning, offline fallback, and distinct
	// secondary LAN + ZeroTier subnet preservation.
	darwinNetstat := strings.Join([]string{
		"Routing tables",
		"",
		"Internet:",
		"Destination        Gateway            Flags               Netif Expire",
		"default            192.168.1.1        UGScg                 en7",
		"default            192.168.10.1       UGScIg                en0",
		"127                127.0.0.1          UCS                   lo0",
	}, "\n")
	darwinRoutes := parseDarwinDefaultRoutes(darwinNetstat)
	if r, ok := darwinRoutes["en7"]; !ok || r.Gateway != "192.168.1.1" || r.Metric >= 1000 {
		t.Fatalf("expected en7 as global primary darwin default route, got %+v", darwinRoutes)
	}
	if r, ok := darwinRoutes["en0"]; !ok || r.Gateway != "192.168.10.1" || r.Metric < 1000 {
		t.Fatalf("expected en0 as ifscope secondary darwin default route, got %+v", darwinRoutes)
	}
	for _, virt := range []string{"awdl0", "llw0", "anpi0", "ap1", "bridge0", "lo0", "utun4", "tailscale0", "ztdiyvnw5v"} {
		if !isVirtualInterfaceName(virt) {
			t.Fatalf("expected %q classified as virtual interface", virt)
		}
	}
	for _, phys := range []string{"en0", "en7", "enp4s0", "eno1", "wlp3s0", "eth0"} {
		if isVirtualInterfaceName(phys) {
			t.Fatalf("expected %q classified as physical interface", phys)
		}
	}

	mockIfaces := []NetworkInterfaceInfo{
		{Name: "enp4s0", Up: true, IPv4: []string{"192.168.8.10"}, IPv4Subnets: []string{"192.168.8.0/24"}, HasDefaultRoute: true, DefaultRouteMetric: 101, IsPrimaryDefault: true},
		{Name: "eno1", Up: true, IPv4: []string{"192.168.10.10"}, IPv4Subnets: []string{"192.168.10.0/24"}, HasDefaultRoute: true, DefaultRouteMetric: 200},
		{Name: "wlp3s0", Up: true, IPv4: []string{"192.168.8.20"}, IPv4Subnets: []string{"192.168.8.0/24"}},
		{Name: "ztdiyvnw5v", Up: true, IsVirtual: true, IPv4: []string{"10.240.165.237"}, IPv4Subnets: []string{"10.240.165.0/24"}},
		{Name: "tailscale0", Up: true, IsVirtual: true, IPv4: []string{"100.67.60.126"}, IPv4Subnets: []string{"100.64.0.0/10"}},
	}

	autoRes := resolveEffectiveMultiNICRouting("", mockIfaces, "enp4s0", 2)
	if !autoRes.MultiNIC || !autoRes.AutoPinned || autoRes.FellBack || autoRes.EffectiveDefault != "enp4s0" {
		t.Fatalf("unexpected auto-pin multi-NIC resolution: %+v", autoRes)
	}
	if len(autoRes.SecondarySubnets) != 2 {
		t.Fatalf("expected 2 distinct secondary subnets (eno1 + ztdiyvnw5v, excluding same-subnet wlp3s0 and tailscale0), got %+v", autoRes.SecondarySubnets)
	}
	if autoRes.SecondarySubnets[0].Interface != "eno1" || autoRes.SecondarySubnets[0].CIDRs[0] != "192.168.10.0/24" {
		t.Fatalf("unexpected first secondary subnet: %+v", autoRes.SecondarySubnets[0])
	}
	if autoRes.SecondarySubnets[1].Interface != "ztdiyvnw5v" || autoRes.SecondarySubnets[1].CIDRs[0] != "10.240.165.0/24" {
		t.Fatalf("unexpected second secondary subnet: %+v", autoRes.SecondarySubnets[1])
	}

	// Offline pinned NIC gracefully fails over to active primary default route.
	fbRes := resolveEffectiveMultiNICRouting("eth-unplugged", mockIfaces, "enp4s0", 2)
	if !fbRes.FellBack || fbRes.EffectiveDefault != "enp4s0" {
		t.Fatalf("expected offline pinned NIC to fail over to enp4s0, got %+v", fbRes)
	}

	// Single-NIC host with empty default_interface stays unpinned (dynamic roaming).
	singleRes := resolveEffectiveMultiNICRouting("", mockIfaces[:1], "enp4s0", 1)
	if singleRes.MultiNIC || singleRes.AutoPinned || singleRes.EffectiveDefault != "" {
		t.Fatalf("expected single-NIC host to remain auto_detect_interface, got %+v", singleRes)
	}
}

func TestRouterTProxyEmptyBypassBlockIPv6AndNodeIPRollingMerge(t *testing.T) {
	// 1. Empty BYPASS_START_IP / BYPASS_END_IP clears default BypassSrcCIDRs even if BYPASS_SRC_CIDRS is omitted.
	tmpConf := filepath.Join(t.TempDir(), "tproxy.conf")
	rawConf := "ENABLED=1\nMODE=\"tproxy\"\nLAN_IFACE=\"br-lan\"\nLAN_SUBNET=\"192.168.8.0/24\"\nBYPASS_START_IP=\"\"\nBYPASS_END_IP=\"\"\n"
	if err := os.WriteFile(tmpConf, []byte(rawConf), 0o600); err != nil {
		t.Fatal(err)
	}
	parsed, err := parseTProxyConfFile(tmpConf)
	if err != nil {
		t.Fatalf("parseTProxyConfFile failed: %v", err)
	}
	if len(parsed.BypassSrcCIDRs) != 0 {
		t.Fatalf("expected empty BypassSrcCIDRs when start/end IPs are explicitly blank, got %v", parsed.BypassSrcCIDRs)
	}

	// 2. formatTProxyConfFileWithOptions honors disableIPv6 when BlockIPv6==nil and emits BUILTIN_TAILSCALE.
	formatted := formatTProxyConfFileWithOptions(parsed, true, true)
	if !strings.Contains(formatted, "BLOCK_IPV6=1") || !strings.Contains(formatted, "BUILTIN_TAILSCALE=1") {
		t.Fatalf("expected BLOCK_IPV6=1 and BUILTIN_TAILSCALE=1 in formatted tproxy.conf, got:\n%s", formatted)
	}

	// 3. mergeObservedNodeIPs retains Anycast/CDN IPs across rotating responses within rolling window.
	t0 := time.Now()
	e1 := mergeObservedNodeIPs(resolvedNodeIPEntry{}, []string{"1.1.1.1", "1.1.1.2"}, t0)
	e2 := mergeObservedNodeIPs(e1, []string{"1.1.1.2", "1.1.1.3"}, t0.Add(5*time.Minute))
	if len(e2.ips) != 3 || e2.ips[0] != "1.1.1.1" || e2.ips[2] != "1.1.1.3" {
		t.Fatalf("expected merged rolling IP set [1.1.1.1 1.1.1.2 1.1.1.3], got %v", e2.ips)
	}
	e3 := mergeObservedNodeIPs(e2, []string{"1.1.1.1", "1.1.1.3"}, t0.Add(10*time.Minute))
	if strings.Join(e3.ips, ",") != strings.Join(e2.ips, ",") {
		t.Fatalf("expected rotating subset to preserve stable IP set without cold-restart churn: %v vs %v", e3.ips, e2.ips)
	}
}

func TestSystemProxyEnableWhenStoppedDoesNotStartTUN(t *testing.T) {
	s := newDesktopTestServer(t)
	if !s.runtimeCapabilities().SystemProxy.Supported {
		t.Skip("system proxy unsupported in headless test environment")
	}
	if err := s.store.Add(&config.Node{
		ID:       "n1",
		Name:     "Socks Node",
		Protocol: config.ProtocolSocks,
		Address:  "198.51.100.1",
		Port:     1080,
	}); err != nil {
		t.Fatal(err)
	}
	// Remember TUN=true from an earlier session, while the core is currently stopped and no sudo password is cached.
	s.setTunEnabledState(true)
	// Point to an unprivileged fake sing-box binary that fails preflight cleanly so we can verify
	// handleSystemProxy attempts non-TUN startup (502 preflight error) rather than requesting TUN elevation (428).
	fakeSB := filepath.Join(t.TempDir(), "sing-box")
	if err := os.WriteFile(fakeSB, []byte("#!/bin/sh\necho fake-preflight-stop >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.SetSingBoxPath(fakeSB)

	rec := request(s, http.MethodPut, "/api/system-proxy", `{"enabled":true}`)
	if rec.Code == http.StatusPreconditionRequired {
		t.Fatalf("expected PUT /api/system-proxy from stopped state to start non-TUN without requiring TUN privilege, got 428: %s", rec.Body.String())
	}
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "fake-preflight-stop") {
		t.Fatalf("expected real non-TUN startup error surfaced (502 fake-preflight-stop), got %d: %s", rec.Code, rec.Body.String())
	}
}
