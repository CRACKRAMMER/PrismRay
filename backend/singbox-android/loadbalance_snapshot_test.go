// SPDX-License-Identifier: MPL-2.0
package main

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter/outbound"
	M "github.com/sagernet/sing/common/metadata"
)

func TestMixedTransportBackfillSnapshot(t *testing.T) {
	nodes := []*fakeLBOutbound{newFakeLBOutbound("A"), newFakeLBOutbound("B"), newFakeLBOutbound("C"), newFakeLBOutbound("D")}
	nodes[1].Adapter = outbound.NewAdapter("fake", "B", []string{"tcp"}, nil)
	lb := makeTestLBWithOpts(t, loadBalanceOutboundOptions{Strategy: lbStrategyRoundRobin, MaxNodes: 2}, nodes)
	for i, m := range lb.members {
		m.markProbeSuccess(uint16(10 + i))
	}
	lb.rebuildActivePool()
	lb.members[0].markDialFailure(time.Minute, false)
	snap := lb.StatusSnapshot()
	if !slices.Equal(snap.Active, []string{"B", "C", "D"}) || len(snap.Reserve) != 0 || !slices.Equal(snap.Cooled, []string{"A"}) {
		t.Fatalf("unexpected mixed-transport snapshot: %+v", snap)
	}
	for _, network := range []string{"tcp", "udp"} {
		var buf [8]*lbMember
		for range 4 {
			candidates := lb.pickCandidates(context.Background(), network, M.ParseSocksaddr("www.example.test:443"), &buf)
			if len(candidates) == 0 || !slices.Contains(snap.Active, candidates[0].tag) {
				t.Fatalf("%s pick outside active set %v", network, snap.Active)
			}
		}
	}
}

func TestManualObservationsMatchLiveRoute(t *testing.T) {
	lb := makeTestLBWithOpts(t, loadBalanceOutboundOptions{Strategy: lbStrategyRoundRobin, MaxNodes: 1}, []*fakeLBOutbound{newFakeLBOutbound("node-a"), newFakeLBOutbound("node-a--via-g")})
	a, scoped := lb.members[0], lb.members[1]
	a.markProbeFailure()
	scoped.markProbeSuccess(300)
	lb.rebuildActivePool()
	observations := map[string]int64{"node-a": 1}
	lb.applyObservations(3, "https://another.example.test/", observations)
	if !a.probeFailed.Load() {
		t.Fatal("unrelated URL changed health")
	}
	started := time.Now().Add(-time.Second)
	lb.applyObservations(2, lb.effectiveProbeURL(), observations)
	lb.finishProbe(a, started, -1)
	lb.applyObservations(1, lb.effectiveProbeURL(), map[string]int64{"node-a": -1})
	if snap := lb.StatusSnapshot(); !slices.Equal(snap.Active, []string{"node-a"}) || scoped.delayMs.Load() != 300 {
		t.Fatalf("recovery lost or applied to scoped clone: %+v", snap)
	}
	lb.applyObservations(3, lb.effectiveProbeURL(), map[string]int64{"node-a": -1})
	if snap := lb.StatusSnapshot(); !slices.Equal(snap.Active, []string{"node-a--via-g"}) || !slices.Equal(snap.Failed, []string{"node-a"}) {
		t.Fatalf("failed probe not reflected: %+v", snap)
	}
}
