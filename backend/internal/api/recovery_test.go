// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CRACKRAMMER/PrismRay/backend/internal/appconfig"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/config"
	sbcfg "github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/config"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/singbox/ruleset"
	"github.com/CRACKRAMMER/PrismRay/backend/internal/storage"
)

func TestHealthSettingsDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.NewStore(filepath.Join(dir, "prismray.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cfg := appconfig.Default()
	cfg.SetRuntimeDir(dir)
	s := NewServer(nil, store, nil, cfg)
	h := s.Handler()

	// Defaults: Failover=true, Recover=true, ConnectTimeoutSeconds=5.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health-settings", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/health-settings failed: %d %s", rec.Code, rec.Body.String())
	}
	var got HealthSettings
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Failover || !got.Recover || got.ConnectTimeoutSeconds != 5 {
		t.Fatalf("unexpected default HealthSettings: %+v", got)
	}

	// Reject interval_seconds < 15.
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, httptest.NewRequest(http.MethodPut, "/api/health-settings",
		strings.NewReader(`{"url":"https://www.gstatic.com/generate_204","interval_seconds":10,"connect_timeout_seconds":5}`)))
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for interval_seconds < 15, got %d", badRec.Code)
	}

	// Clamp connect_timeout_seconds to 2..15.
	clampRec := httptest.NewRecorder()
	h.ServeHTTP(clampRec, httptest.NewRequest(http.MethodPut, "/api/health-settings",
		strings.NewReader(`{"url":"https://www.gstatic.com/generate_204","interval_seconds":30,"connect_timeout_seconds":99,"failover":true,"recover":true}`)))
	if clampRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/health-settings failed: %d %s", clampRec.Code, clampRec.Body.String())
	}
	var clamped HealthSettings
	if err := json.Unmarshal(clampRec.Body.Bytes(), &clamped); err != nil {
		t.Fatal(err)
	}
	if clamped.ConnectTimeoutSeconds != 15 {
		t.Fatalf("expected connect_timeout_seconds clamped to 15, got %d", clamped.ConnectTimeoutSeconds)
	}
}

func TestOutageBackoffSchedule(t *testing.T) {
	if d := outageBackoffDuration(1, false); d != 30*time.Second {
		t.Fatalf("desktop attempt 1 backoff = %v, want 30s", d)
	}
	if d := outageBackoffDuration(2, false); d != 60*time.Second {
		t.Fatalf("desktop attempt 2 backoff = %v, want 60s", d)
	}
	if d := outageBackoffDuration(3, false); d != 120*time.Second {
		t.Fatalf("desktop attempt 3 backoff = %v, want 120s", d)
	}
	if d := outageBackoffDuration(10, false); d != 120*time.Second {
		t.Fatalf("desktop attempt 10 backoff = %v, want 120s cap", d)
	}
	if d := outageBackoffDuration(1, true); d != 30*time.Second {
		t.Fatalf("android attempt 1 backoff = %v, want 30s", d)
	}
	if d := outageBackoffDuration(2, true); d != 60*time.Second {
		t.Fatalf("android attempt 2 backoff = %v, want 60s", d)
	}
	if d := outageBackoffDuration(3, true); d != 180*time.Second {
		t.Fatalf("android attempt 3 backoff = %v, want 180s cap", d)
	}
}

func TestOutageStage1RescueAndThreeWayPoliciesEndToEnd(t *testing.T) {
	sbBin := resolveRealSingBox(t)
	s := testServer(t, sbBin)

	n1 := &config.Node{
		ID:       "n1",
		Name:     "Node1",
		Protocol: config.ProtocolVLESS,
		Address:  "198.51.100.1",
		Port:     443,
		UUID:     "11111111-1111-1111-1111-111111111111",
		Security: "tls",
		Sni:      "n1.example.com",
	}
	n2 := &config.Node{
		ID:       "n2",
		Name:     "Node2",
		Protocol: config.ProtocolVLESS,
		Address:  "198.51.100.2",
		Port:     443,
		UUID:     "22222222-2222-2222-2222-222222222222",
		Security: "tls",
		Sni:      "n2.example.com",
	}
	if err := s.store.Add(n1); err != nil {
		t.Fatal(err)
	}
	if err := s.store.Add(n2); err != nil {
		t.Fatal(err)
	}
	grp := storage.Group{ID: "g1", Name: "AutoGroup", Strategy: "urltest", NodeIDs: []string{"n1", "n2"}}
	if err := s.store.SaveGroup(grp); err != nil {
		t.Fatal(err)
	}

	c := request(s, http.MethodPost, "/api/process/connect", `{"group_id":"g1"}`)
	if c.Code != http.StatusOK {
		t.Fatalf("connect group g1 failed: %d %s", c.Code, c.Body.String())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Stage-1 rescue: even if single-tag probe fails, ProbeGroupDelay finding healthy node-n2 prevents Kill Switch deadlock!
	s.evaluateOutageOnce(ctx,
		func(context.Context, string, string, int) (int, error) { return 0, errors.New("timeout") },
		func(context.Context, string, string, int) (map[string]int, error) {
			return map[string]int{"node-n2": 120}, nil
		},
	)
	if tripped, outageActive, _, _, _, _, _ := s.outageSnapshot(); tripped || outageActive {
		t.Fatalf("expected Stage-1 ProbeGroupDelay healthy peer to prevent outage/kill-switch, got tripped=%v outage=%v", tripped, outageActive)
	}
	if updatedN2 := s.store.Get("n2"); updatedN2 == nil || updatedN2.Latency != 120 {
		t.Fatalf("expected healthy peer delay persisted to store, got %+v", updatedN2)
	}

	// Stage-2: Test all 3 outage policies when ALL group peers time out twice consecutively, followed by automatic recovery.
	for _, pol := range []string{"kill_switch", "keep_retrying", "direct_fallback"} {
		prof := ruleset.DefaultRoutingProfile()
		prof.OutagePolicy = pol
		prof.Normalize()
		rawProf, _ := json.Marshal(prof)
		if putRec := request(s, http.MethodPut, "/api/routing", string(rawProf)); putRec.Code != http.StatusOK {
			t.Fatalf("PUT /api/routing (policy=%s) failed: %d %s", pol, putRec.Code, putRec.Body.String())
		}
		s.clearKillSwitch()
		s.setKillSwitchBaseline("group-g1")
		_ = s.ensureOrchestrator().HotSwitch(ctx, "proxy", "group-g1")

		allFailGroup := func(context.Context, string, string, int) (map[string]int, error) {
			return nil, errors.New("all timed out")
		}
		allFailNode := func(context.Context, string, string, int) (int, error) {
			return 0, errors.New("timeout")
		}
		// 1st miss -> soft double-check (not yet tripped).
		s.evaluateOutageOnce(ctx, allFailNode, allFailGroup)
		if _, outageActive, _, _, _, _, _ := s.outageSnapshot(); outageActive {
			t.Fatalf("policy=%s: expected first miss not to immediately trigger outage", pol)
		}
		// 2nd miss -> confirmed outage according to OutagePolicy.
		s.evaluateOutageOnce(ctx, allFailNode, allFailGroup)
		tripped, outageActive, allTimedOut, _, _, attempt, nextAt := s.outageSnapshot()
		if !outageActive || !allTimedOut || attempt != 1 || nextAt.IsZero() {
			t.Fatalf("policy=%s: expected confirmed outage backoff state, got tripped=%v outage=%v allTimedOut=%v attempt=%d next=%v",
				pol, tripped, outageActive, allTimedOut, attempt, nextAt)
		}
		gotActive := s.ensureOrchestrator().Status().ActiveTag
		switch pol {
		case "kill_switch":
			if !tripped || gotActive != sbcfg.BlockOutboundTag {
				t.Fatalf("kill_switch: expected tripped=true and active_tag=%s, got tripped=%v active_tag=%s", sbcfg.BlockOutboundTag, tripped, gotActive)
			}
		case "direct_fallback":
			if tripped || gotActive != "direct" {
				t.Fatalf("direct_fallback: expected tripped=false and active_tag=direct, got tripped=%v active_tag=%s", tripped, gotActive)
			}
		case "keep_retrying":
			if tripped || gotActive != "group-g1" {
				t.Fatalf("keep_retrying: expected tripped=false and active_tag=group-g1, got tripped=%v active_tag=%s", tripped, gotActive)
			}
		}

		// Recovery pass: node-n1 comes back online -> outage clears and proxy switches back to group-g1!
		s.evaluateOutageOnce(ctx, allFailNode, func(context.Context, string, string, int) (map[string]int, error) {
			return map[string]int{"node-n1": 85}, nil
		})
		trippedAfter, outageAfter, _, _, _, attemptAfter, _ := s.outageSnapshot()
		if trippedAfter || outageAfter || attemptAfter != 0 {
			t.Fatalf("policy=%s: expected automatic recovery to clear outage state, got tripped=%v outage=%v attempt=%d",
				pol, trippedAfter, outageAfter, attemptAfter)
		}
		if gotAfter := s.ensureOrchestrator().Status().ActiveTag; gotAfter != "group-g1" {
			t.Fatalf("policy=%s: expected active_tag restored to group-g1 after recovery, got %s", pol, gotAfter)
		}
	}
}
