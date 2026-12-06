// SPDX-License-Identifier: MPL-2.0

//go:build linux

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	authservice "github.com/CRACKRAMMER/PrismRay/backend/internal/auth"
)

func TestDesktopLinuxTProxyNftRulesAndLifecycle(t *testing.T) {
	prevOpenWrt := isOpenWrtHostFn
	prevTools := desktopTProxyToolsCheckFn
	prevRun := desktopTProxyRunPrivFn
	isOpenWrtHostFn = func() bool { return false }
	desktopTProxyToolsCheckFn = func() bool { return true }
	var ranScripts []string
	desktopTProxyRunPrivFn = func(_ context.Context, script string, _ []byte) ([]byte, error) {
		ranScripts = append(ranScripts, script)
		return []byte("ok"), nil
	}
	defer func() {
		isOpenWrtHostFn = prevOpenWrt
		desktopTProxyToolsCheckFn = prevTools
		desktopTProxyRunPrivFn = prevRun
	}()

	s := newDesktopTestServer(t)
	s.mode = authservice.ModeDesktop

	if capInfo := s.routerTProxyCapability(); !capInfo.Supported {
		t.Fatalf("expected Linux desktop TPROXY capability supported, got %+v", capInfo)
	}

	// 1. Validate nftables ruleset structure (anti-loop, local bypass, lo-scoped prerouting, DNS hijack, extra CIDRs).
	cfg := defaultDesktopTProxyConfig("mixed")
	cfg.Mode = "tproxy"
	cfg.Enabled = true
	cfg.TProxyPort = 12345
	cfg.ExtraBypassDst = []string{"203.0.113.0/24"}
	if err := s.validateDesktopTProxyConfig(&cfg); err != nil {
		t.Fatalf("validateDesktopTProxyConfig failed: %v", err)
	}
	nft := buildDesktopTProxyNftRuleset(cfg)
	for _, want := range []string{
		"table inet prismray_tproxy",
		"meta mark 0xff return",
		"meta mark & 0xff0000 == 0x80000 return",
		"fib daddr type local return",
		"ip daddr 100.100.100.100 return",
		"th dport 53 meta mark set 0x2178 return",
		"203.0.113.0/24",
		"udp dport { 67, 68, 9993, 41641 } return",
		`iifname "lo" meta mark 0x2178 meta l4proto tcp tproxy ip to 127.0.0.1:12345 accept`,
		`iifname "lo" meta mark 0x2178 meta l4proto udp tproxy ip to 127.0.0.1:12345 accept`,
	} {
		if !strings.Contains(nft, want) {
			t.Fatalf("expected nftables ruleset to contain %q, got:\n%s", want, nft)
		}
	}

	// 2. GET /api/router/tproxy returns backend_type="linux-desktop".
	getRec := request(s, http.MethodGet, "/api/router/tproxy", "")
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/router/tproxy failed: %d %s", getRec.Code, getRec.Body.String())
	}
	var payload struct {
		Config RouterTProxyConfig `json:"config"`
		Status RouterTProxyStatus `json:"status"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.Status.Supported || payload.Status.BackendType != "linux-desktop" {
		t.Fatalf("expected linux-desktop backend status, got %+v", payload.Status)
	}

	// 3. Reject non-loopback TPROXY listen on desktop and port conflicts.
	badListen := cfg
	badListen.TProxyListen = "0.0.0.0"
	if err := s.validateDesktopTProxyConfig(&badListen); err == nil {
		t.Fatal("expected non-127.0.0.1 TPROXY listen rejected on desktop")
	}
	badPort := cfg
	badPort.TProxyPort = s.cfg.SingBox.MixedPort
	if err := s.validateDesktopTProxyConfig(&badPort); err == nil {
		t.Fatal("expected TPROXY port colliding with MixedPort rejected")
	}

	// 4. Fail-Open teardown script clears nft table & ip rule when mounted.
	s.desktopTProxyMounted.Store(true)
	s.stopDesktopTProxyIfActive(context.Background())
	if s.desktopTProxyMounted.Load() {
		t.Fatal("expected desktopTProxyMounted cleared after stop")
	}
	if len(ranScripts) != 1 || !strings.Contains(ranScripts[0], "nft delete table inet prismray_tproxy") {
		t.Fatalf("expected nft delete teardown script, got %v", ranScripts)
	}
}
