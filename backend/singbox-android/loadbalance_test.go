// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/option"
	sbjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type fakeLBOutbound struct {
	outbound.Adapter
	fail  atomic.Bool
	delay atomic.Int64
	calls atomic.Int64
}

func newFakeLBOutbound(tag string) *fakeLBOutbound {
	return &fakeLBOutbound{
		Adapter: outbound.NewAdapter("fake", tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
	}
}

func (f *fakeLBOutbound) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	f.calls.Add(1)
	if d := time.Duration(f.delay.Load()); d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if f.fail.Load() {
		return nil, errors.New("simulated dial failure")
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (f *fakeLBOutbound) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	f.calls.Add(1)
	if f.fail.Load() {
		return nil, errors.New("simulated udp failure")
	}
	return net.ListenPacket("udp", "127.0.0.1:0")
}

func makeTestLB(t *testing.T, strategy string, members []*fakeLBOutbound, cooldown time.Duration) *loadBalanceOutbound {
	return makeTestLBWithOpts(t, loadBalanceOutboundOptions{
		Strategy:        strategy,
		ConnectTimeout:  badoption.Duration(250 * time.Millisecond),
		FailureCooldown: badoption.Duration(cooldown),
	}, members)
}

func makeTestLBWithOpts(t *testing.T, opts loadBalanceOutboundOptions, members []*fakeLBOutbound) *loadBalanceOutbound {
	t.Helper()
	tags := make([]string, len(members))
	lbMembers := make([]*lbMember, len(members))
	for i, m := range members {
		tags[i] = m.Tag()
		lbMembers[i] = &lbMember{index: i, tag: m.Tag(), detour: m}
	}
	opts.Outbounds = tags
	if opts.MaxRetries == nil {
		retries := 2
		opts.MaxRetries = &retries
	}
	if opts.ConnectTimeout == 0 {
		opts.ConnectTimeout = badoption.Duration(250 * time.Millisecond)
	}
	raw, err := newLoadBalanceOutbound(context.Background(), nil, nil, "group-lb", opts)
	if err != nil {
		t.Fatalf("newLoadBalanceOutbound: %v", err)
	}
	lb := raw.(*loadBalanceOutbound)
	lb.members = lbMembers
	lb.rebuildActivePool()
	return lb
}

func TestLoadBalanceRoundRobinOrderAndExclusion(t *testing.T) {
	m1 := newFakeLBOutbound("node-1")
	m2 := newFakeLBOutbound("node-2")
	m3 := newFakeLBOutbound("node-3")
	lb := makeTestLB(t, lbStrategyRoundRobin, []*fakeLBOutbound{m1, m2, m3}, 5*time.Second)

	dest := M.ParseSocksaddr("example.com:443")
	for range 9 {
		conn, err := lb.DialContext(context.Background(), N.NetworkTCP, dest)
		if err != nil {
			t.Fatalf("unexpected dial error: %v", err)
		}
		_ = conn.Close()
	}
	if m1.calls.Load() != 3 || m2.calls.Load() != 3 || m3.calls.Load() != 3 {
		t.Fatalf("expected even 3/3/3 distribution, got %d/%d/%d", m1.calls.Load(), m2.calls.Load(), m3.calls.Load())
	}

	// Mark node-2 failing: next dials must retry transparently onto healthy peers and exclude node-2.
	m2.fail.Store(true)
	before2 := m2.calls.Load()
	for range 6 {
		conn, err := lb.DialContext(context.Background(), N.NetworkTCP, dest)
		if err != nil {
			t.Fatalf("expected transparent retry after node-2 failure, got: %v", err)
		}
		_ = conn.Close()
	}
	if m2.calls.Load() > before2+1 {
		t.Fatalf("expected failed node-2 to be cooled down after 1 failure, extra calls=%d", m2.calls.Load()-before2)
	}
}

func TestLoadBalanceRoundRobinNoStarvationWithCooledPeers(t *testing.T) {
	// Regression test for +2 rrCounter bug when len(healthy) is even and >=2 peers are cooled.
	nodes := []*fakeLBOutbound{
		newFakeLBOutbound("h1"),
		newFakeLBOutbound("h2"),
		newFakeLBOutbound("h3"),
		newFakeLBOutbound("h4"),
		newFakeLBOutbound("c1"),
		newFakeLBOutbound("c2"),
	}
	lb := makeTestLB(t, lbStrategyRoundRobin, nodes, 30*time.Second)
	lb.members[4].markDialFailure(30*time.Second, false)
	lb.members[5].markDialFailure(30*time.Second, false)

	dest := M.ParseSocksaddr("cdn.example.org:443")
	for range 12 {
		conn, err := lb.DialContext(context.Background(), N.NetworkTCP, dest)
		if err != nil {
			t.Fatalf("dial failed: %v", err)
		}
		_ = conn.Close()
	}
	for i := range 4 {
		if got := nodes[i].calls.Load(); got != 3 {
			t.Fatalf("expected healthy node %s to receive 3 dials (no starvation), got %d", nodes[i].Tag(), got)
		}
	}
	if nodes[4].calls.Load() != 0 || nodes[5].calls.Load() != 0 {
		t.Fatalf("expected cooled nodes unused, got %d/%d", nodes[4].calls.Load(), nodes[5].calls.Load())
	}
}

func TestLoadBalanceRandomSpreadAndConcurrentRetry(t *testing.T) {
	m1 := newFakeLBOutbound("node-1")
	m2 := newFakeLBOutbound("node-2")
	m3 := newFakeLBOutbound("node-3")
	lb := makeTestLB(t, lbStrategyRandom, []*fakeLBOutbound{m1, m2, m3}, 5*time.Second)

	dest := M.ParseSocksaddr("download.example.com:443")
	var wg sync.WaitGroup
	for range 60 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := lb.DialContext(context.Background(), N.NetworkTCP, dest)
			if err != nil {
				t.Errorf("concurrent dial failed: %v", err)
				return
			}
			_ = conn.Close()
		}()
	}
	wg.Wait()

	if m1.calls.Load() == 0 || m2.calls.Load() == 0 || m3.calls.Load() == 0 {
		t.Fatalf("expected random spread across all 3 nodes, got %d/%d/%d", m1.calls.Load(), m2.calls.Load(), m3.calls.Load())
	}

	// Timeout on node-1 must trigger fast retry onto healthy node-2/node-3.
	m1.delay.Store(int64(2 * time.Second))
	start := time.Now()
	for range 12 {
		conn, err := lb.DialContext(context.Background(), N.NetworkTCP, dest)
		if err != nil {
			t.Fatalf("expected retry around timed-out node-1, got: %v", err)
		}
		_ = conn.Close()
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("timed-out node-1 was not cooled down quickly: took %v", time.Since(start))
	}
}

func TestLoadBalanceTopNAndReserveSpillover(t *testing.T) {
	nodes := []*fakeLBOutbound{
		newFakeLBOutbound("slow-1"),
		newFakeLBOutbound("fast-1"),
		newFakeLBOutbound("fast-2"),
		newFakeLBOutbound("reserve-3"),
		newFakeLBOutbound("dead-4"),
	}
	lb := makeTestLBWithOpts(t, loadBalanceOutboundOptions{
		Strategy:        lbStrategyRoundRobin,
		MaxNodes:        2,
		FailureCooldown: badoption.Duration(30 * time.Second),
	}, nodes)

	lb.members[0].markProbeSuccess(400)
	lb.members[1].markProbeSuccess(30)
	lb.members[2].markProbeSuccess(45)
	lb.members[3].markProbeSuccess(90)
	lb.members[4].markProbeFailure()
	lb.rebuildActivePool()

	// References() must include ONLY the active Top-2 nodes.
	refs := lb.References()
	if len(refs) != 2 || refs[0] != "fast-1" || refs[1] != "fast-2" {
		t.Fatalf("expected References=[fast-1 fast-2], got %v", refs)
	}

	dest := M.ParseSocksaddr("dl.example.net:443")
	for range 6 {
		conn, err := lb.DialContext(context.Background(), N.NetworkTCP, dest)
		if err != nil {
			t.Fatalf("top-2 dial failed: %v", err)
		}
		_ = conn.Close()
	}
	if nodes[1].calls.Load() != 3 || nodes[2].calls.Load() != 3 {
		t.Fatalf("expected fast-1/fast-2 = 3/3, got %d/%d", nodes[1].calls.Load(), nodes[2].calls.Load())
	}
	if nodes[0].calls.Load() != 0 || nodes[3].calls.Load() != 0 || nodes[4].calls.Load() != 0 {
		t.Fatalf("expected slow/reserve/dead untouched while top-2 healthy, got slow=%d res=%d dead=%d",
			nodes[0].calls.Load(), nodes[3].calls.Load(), nodes[4].calls.Load())
	}

	// Knock out BOTH fast-1 and fast-2 -> must immediately backfill Top-2 with reserve-3 (90ms) and slow-0 (400ms) without restart.
	nodes[1].fail.Store(true)
	nodes[2].fail.Store(true)
	for range 4 {
		conn, err := lb.DialContext(context.Background(), N.NetworkTCP, dest)
		if err != nil {
			t.Fatalf("reserve spillover dial failed: %v", err)
		}
		_ = conn.Close()
	}
	resCalls := nodes[3].calls.Load()
	slowCalls := nodes[0].calls.Load()
	if resCalls+slowCalls != 4 || resCalls < 2 || slowCalls < 1 {
		t.Fatalf("expected Top-2 reserve backfill across reserve-3 and slow-0 (total 4), got reserve-3=%d slow-0=%d", resCalls, slowCalls)
	}
}

func TestLoadBalanceDomainHashRendezvousConsistency(t *testing.T) {
	nodes := []*fakeLBOutbound{
		newFakeLBOutbound("n1"),
		newFakeLBOutbound("n2"),
		newFakeLBOutbound("n3"),
		newFakeLBOutbound("n4"),
	}
	lb := makeTestLBWithOpts(t, loadBalanceOutboundOptions{
		Strategy:        lbStrategyDomainHash,
		MaxNodes:        0, // all healthy
		FailureCooldown: badoption.Duration(30 * time.Second),
	}, nodes)

	// Subdomains sharing the same eTLD+1 must pick the exact same node.
	var buf [8]*lbMember
	c1 := lb.pickCandidates(context.Background(), N.NetworkTCP, M.ParseSocksaddr("api.shop.co.uk:443"), &buf)
	tag1 := c1[0].tag
	c2 := lb.pickCandidates(context.Background(), N.NetworkTCP, M.ParseSocksaddr("static.shop.co.uk:443"), &buf)
	if c2[0].tag != tag1 {
		t.Fatalf("expected same eTLD+1 to hash identically: %s vs %s", tag1, c2[0].tag)
	}

	// Across 64 distinct domains, all 4 nodes should receive traffic, and removing 1 node
	// must remap only ~1/4 of domains (not all of them).
	before := make(map[string]string, 64)
	counts := make(map[string]int, 4)
	for i := range 64 {
		dom := fmt.Sprintf("site-%d.org:443", i)
		picked := lb.pickCandidates(context.Background(), N.NetworkTCP, M.ParseSocksaddr(dom), &buf)[0].tag
		before[dom] = picked
		counts[picked]++
	}
	for _, n := range nodes {
		if counts[n.Tag()] == 0 {
			t.Fatalf("expected node %s to receive some domains, counts=%v", n.Tag(), counts)
		}
	}

	// Mark n4 probe-failed and rebuild pool -> domains previously on n1/n2/n3 must stay put!
	lb.members[3].markProbeFailure()
	lb.rebuildActivePool()
	movedNonDead := 0
	for dom, prevTag := range before {
		if prevTag == "n4" {
			continue
		}
		afterTag := lb.pickCandidates(context.Background(), N.NetworkTCP, M.ParseSocksaddr(dom), &buf)[0].tag
		if afterTag != prevTag {
			movedNonDead++
		}
	}
	if movedNonDead != 0 {
		t.Fatalf("Rendezvous HRW must keep 0 non-failed domains remapped when n4 dies, got %d moved", movedNonDead)
	}
}

func TestLoadBalanceDNSAndAffinityFastPath(t *testing.T) {
	slow := newFakeLBOutbound("slow-node")
	fast := newFakeLBOutbound("fast-node")
	mid := newFakeLBOutbound("mid-node")
	lb := makeTestLBWithOpts(t, loadBalanceOutboundOptions{
		Strategy:        lbStrategyRoundRobin,
		AffinityDomains: []string{"youtube.com", "googlevideo.com"},
		FailureCooldown: badoption.Duration(30 * time.Second),
	}, []*fakeLBOutbound{slow, fast, mid})

	lb.members[0].markProbeSuccess(300)
	lb.members[1].markProbeSuccess(25)
	lb.members[2].markProbeSuccess(100)
	lb.rebuildActivePool()

	// DNS-tagged context must always hit fastest healthy pool[0] ("fast-node").
	dnsCtx := adapter.ContextWithDNSTransportTag(context.Background(), "remote-dns")
	for range 5 {
		conn, err := lb.DialContext(dnsCtx, N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
		if err != nil {
			t.Fatalf("dns dial failed: %v", err)
		}
		_ = conn.Close()
	}
	if fast.calls.Load() != 5 || slow.calls.Load() != 0 || mid.calls.Load() != 0 {
		t.Fatalf("expected all 5 DNS dials on fast-node, got fast=%d mid=%d slow=%d",
			fast.calls.Load(), mid.calls.Load(), slow.calls.Load())
	}

	// Affinity domain must also pin to fast-node even in round_robin mode.
	for range 4 {
		conn, err := lb.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("rr1.googlevideo.com:443"))
		if err != nil {
			t.Fatalf("affinity dial failed: %v", err)
		}
		_ = conn.Close()
	}
	if fast.calls.Load() != 9 || slow.calls.Load() != 0 || mid.calls.Load() != 0 {
		t.Fatalf("expected affinity traffic pinned to fast-node, got fast=%d mid=%d slow=%d",
			fast.calls.Load(), mid.calls.Load(), slow.calls.Load())
	}
}

func TestLoadBalanceUDPListenPacketDoesNotResurrectProbeFailedNode(t *testing.T) {
	dead := newFakeLBOutbound("dead-ss")
	good := newFakeLBOutbound("good-ss")
	lb := makeTestLB(t, lbStrategyRoundRobin, []*fakeLBOutbound{dead, good}, 30*time.Second)

	lb.members[0].markProbeFailure()
	lb.members[1].markProbeSuccess(40)
	lb.rebuildActivePool()

	// Even if UDP ListenPacket succeeds locally on a fallback member, probeFailed must stay true.
	lb.members[1].markProbeFailure()
	lb.rebuildActivePool() // both failed -> last-resort fallback hits dead-ss ListenPacket (returns err == nil)
	pc, err := lb.ListenPacket(context.Background(), M.ParseSocksaddr("8.8.8.8:53"))
	if err != nil {
		t.Fatalf("ListenPacket failed: %v", err)
	}
	_ = pc.Close()
	if !lb.members[0].probeFailed.Load() || !lb.members[1].probeFailed.Load() {
		t.Fatalf("stateless UDP ListenPacket must never clear probeFailed state")
	}
}

func TestLoadBalanceRegistersInSingBoxConfigCheck(t *testing.T) {
	rawConfig := `{
		"log": {"level": "error"},
		"outbounds": [
			{"type": "direct", "tag": "node-a"},
			{"type": "direct", "tag": "node-b"},
			{
				"type": "load-balance",
				"tag": "group-lb",
				"outbounds": ["node-a", "node-b"],
				"strategy": "domain_hash",
				"max_nodes": 2,
				"tolerance": 50,
				"interval": "3m",
				"idle_timeout": "30m",
				"connect_timeout": "5s",
				"failure_cooldown": "30s",
				"max_retries": 2,
				"affinity_domains": ["youtube.com", "googlevideo.com"]
			}
		],
		"route": {"final": "group-lb"}
	}`
	ctx, cancel := context.WithCancel(service.ExtendContext(baseContext(nil)))
	defer cancel()
	opts, err := sbjson.UnmarshalExtendedContext[option.Options](ctx, []byte(rawConfig))
	if err != nil {
		t.Fatalf("unmarshal load-balance config: %v", err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("box.New with load-balance outbound: %v", err)
	}
	defer func() { _ = instance.Close() }()
	if err := instance.Start(); err != nil {
		t.Fatalf("instance.Start with load-balance outbound: %v", err)
	}
}

func TestLoadBalanceTopNInstantReserveBackfillOnCooldown(t *testing.T) {
	fast1 := newFakeLBOutbound("fast-1")
	fast2 := newFakeLBOutbound("fast-2")
	reserve3 := newFakeLBOutbound("reserve-3")
	lb := makeTestLBWithOpts(t, loadBalanceOutboundOptions{
		Strategy:        lbStrategyRoundRobin,
		MaxNodes:        2,
		FailureCooldown: badoption.Duration(30 * time.Second),
	}, []*fakeLBOutbound{fast1, fast2, reserve3})

	lb.members[0].markProbeSuccess(20)
	lb.members[1].markProbeSuccess(25)
	lb.members[2].markProbeSuccess(180)
	lb.rebuildActivePool()

	// Two-strike cooldown on fast-1 -> reserve-3 must immediately backfill slot #2 for round-robin balancing.
	lb.members[0].markDialFailure(30*time.Second, true)
	lb.members[0].markDialFailure(30*time.Second, true)
	for range 6 {
		conn, err := lb.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("example.org:443"))
		if err != nil {
			t.Fatalf("dial failed: %v", err)
		}
		_ = conn.Close()
	}
	if fast1.calls.Load() != 0 || fast2.calls.Load() != 3 || reserve3.calls.Load() != 3 {
		t.Fatalf("expected instant Top-2 backfill [fast1=0, fast2=3, reserve3=3], got [%d, %d, %d]",
			fast1.calls.Load(), fast2.calls.Load(), reserve3.calls.Load())
	}
}

func TestLoadBalanceSocksRemoteRefusalDoesNotCooldownHealthyNode(t *testing.T) {
	if !isRemoteTargetRejection(errors.New("socks5: request rejected, code=5")) {
		t.Fatalf("expected SOCKS5 code=5 to be classified as remote target rejection")
	}
	if !isRemoteTargetRejection(errors.New("socks5: request rejected, code=2")) {
		t.Fatalf("expected SOCKS5 code=2 to be classified as remote target rejection")
	}
	if isRemoteTargetRejection(errors.New("context deadline exceeded")) {
		t.Fatalf("timeout must not be classified as remote target rejection")
	}
	if isRemoteTargetRejection(errors.New("socks5: request rejected, code=1")) {
		t.Fatalf("SOCKS5 general server failure code=1 must still penalize proxy")
	}
}

func TestParseSubcommandSkipsValueFlags(t *testing.T) {
	sub, rest := parseSubcommand([]string{"-D", "/tmp/work", "-c", "/tmp/cfg.json", "check"})
	if sub != "check" {
		t.Fatalf("expected subcommand 'check', got %q", sub)
	}
	if len(rest) != 4 || rest[0] != "-D" || rest[3] != "/tmp/cfg.json" {
		t.Fatalf("unexpected rest args: %v", rest)
	}
}

func TestLoadBalanceRoundRobinMixedCapabilitiesNoStarvation(t *testing.T) {
	// R3: A & C support TCP+UDP; B & D support TCP only. Alternating TCP/UDP dials must
	// distribute TCP evenly across all 4 nodes (25 each) and UDP evenly across A & C (50 each).
	a := newFakeLBOutbound("A")
	b := &fakeLBOutbound{Adapter: outbound.NewAdapter("fake", "B", []string{N.NetworkTCP}, nil)}
	c := newFakeLBOutbound("C")
	d := &fakeLBOutbound{Adapter: outbound.NewAdapter("fake", "D", []string{N.NetworkTCP}, nil)}
	lb := makeTestLB(t, lbStrategyRoundRobin, []*fakeLBOutbound{a, b, c, d}, 30*time.Second)

	var buf [8]*lbMember
	dest := M.ParseSocksaddr("example.test:443")
	tcpCounts := map[string]int{}
	udpCounts := map[string]int{}
	for range 100 {
		tcpCounts[lb.pickCandidates(context.Background(), N.NetworkTCP, dest, &buf)[0].tag]++
		udpCounts[lb.pickCandidates(context.Background(), N.NetworkUDP, dest, &buf)[0].tag]++
	}
	for _, tag := range []string{"A", "B", "C", "D"} {
		if tcpCounts[tag] != 25 {
			t.Fatalf("expected TCP count 25 for %s, got %v", tag, tcpCounts)
		}
	}
	if udpCounts["A"] != 50 || udpCounts["C"] != 50 || udpCounts["B"] != 0 || udpCounts["D"] != 0 {
		t.Fatalf("expected UDP count A=50 C=50 B=0 D=0, got %v", udpCounts)
	}

	// Single dial with retry across buckets must still advance rrTCPCounter exactly once.
	before := lb.rrTCPCounter.Load()
	lb.members[0].markDialFailure(30*time.Second, false)
	lb.members[2].markDialFailure(30*time.Second, false)
	cands := lb.pickCandidates(context.Background(), N.NetworkTCP, dest, &buf)
	if len(cands) != 3 {
		t.Fatalf("expected 3 candidates (2 healthy + 1 cooled fallback), got %d", len(cands))
	}
	if got := lb.rrTCPCounter.Load() - before; got != 1 {
		t.Fatalf("expected single pickCandidates call to increment rrTCPCounter by 1, got %d", got)
	}

	// Concurrent TCP + UDP dials under -race with Top-2 cooldown backfill.
	lb2 := makeTestLBWithOpts(t, loadBalanceOutboundOptions{
		Strategy:        lbStrategyRoundRobin,
		MaxNodes:        2,
		FailureCooldown: badoption.Duration(30 * time.Second),
	}, []*fakeLBOutbound{
		newFakeLBOutbound("N1"),
		{Adapter: outbound.NewAdapter("fake", "N2", []string{N.NetworkTCP}, nil)},
		newFakeLBOutbound("N3"),
		{Adapter: outbound.NewAdapter("fake", "N4", []string{N.NetworkTCP}, nil)},
	})
	lb2.members[0].markDialFailure(30*time.Second, false)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			conn, err := lb2.DialContext(context.Background(), N.NetworkTCP, dest)
			if err == nil {
				_ = conn.Close()
			}
		}()
		go func() {
			defer wg.Done()
			pc, err := lb2.ListenPacket(context.Background(), dest)
			if err == nil {
				_ = pc.Close()
			}
		}()
	}
	wg.Wait()
}

func TestLoadBalanceExtractHashKeyPublicSuffixList(t *testing.T) {
	// R4: Full Mozilla PSL eTLD+1 grouping (ICANN + private suffixes) with affinity precedence.
	dest := M.ParseSocksaddr("198.51.100.1:443")
	cases := []struct {
		domain string
		want   string
	}{
		{"a.co.uk", "a.co.uk"},
		{"sub.a.co.uk", "a.co.uk"},
		{"b.co.uk", "b.co.uk"},
		{"a.com.ar", "a.com.ar"},
		{"b.com.ar", "b.com.ar"},
		{"a.co.il", "a.co.il"},
		{"b.co.il", "b.co.il"},
		{"a.com.tw", "a.com.tw"},
		{"b.com.tw", "b.com.tw"},
		// Private PSL suffixes keep independent tenant sites separate while grouping subdomains.
		{"a.github.io", "a.github.io"},
		{"www.a.github.io", "a.github.io"},
		{"b.github.io", "b.github.io"},
		{"site1.pages.dev", "site1.pages.dev"},
		{"site2.pages.dev", "site2.pages.dev"},
		// Edge cases: trailing dot, uppercase, bare suffix, single-label, IP literals.
		{"API.Example.COM.", "example.com"},
		{"co.uk", "co.uk"},
		{"localhost", "localhost"},
		{"203.0.113.10", "203.0.113.10"},
		{"", "198.51.100.1"},
	}
	for _, tc := range cases {
		if got := extractLBHashKey(tc.domain, dest); got != tc.want {
			t.Errorf("extractLBHashKey(%q) = %q, want %q", tc.domain, got, tc.want)
		}
	}
}

type httpProbeFakeOutbound struct {
	outbound.Adapter
	fail       atomic.Bool
	targetAddr string
	dials      atomic.Int64
}

func (f *httpProbeFakeOutbound) DialContext(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
	f.dials.Add(1)
	if f.fail.Load() {
		return nil, errors.New("simulated probe/dial reset")
	}
	var d net.Dialer
	return d.DialContext(ctx, network, f.targetAddr)
}

func (f *httpProbeFakeOutbound) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("udp unsupported")
}

func TestLoadBalanceR2RecoveryViaTriggerRefreshAndEmergencyExhaustion(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probeSrv.Close()
	probeAddr := probeSrv.Listener.Addr().String()

	for _, top := range []int{1, 0} {
		for _, mode := range []string{lbStrategyRoundRobin, lbStrategyRandom, lbStrategyDomainHash} {
			t.Run(fmt.Sprintf("%s-top%d", mode, top), func(t *testing.T) {
				alpha := &httpProbeFakeOutbound{
					Adapter:    outbound.NewAdapter("fake", "alpha", []string{N.NetworkTCP}, nil),
					targetAddr: probeAddr,
				}
				beta := &httpProbeFakeOutbound{
					Adapter:    outbound.NewAdapter("fake", "beta", []string{N.NetworkTCP}, nil),
					targetAddr: probeAddr,
				}
				beta.fail.Store(true)

				retries := 2
				raw, err := newLoadBalanceOutbound(context.Background(), nil, nil, "prismray-lb-r2", loadBalanceOutboundOptions{
					Outbounds:       []string{"alpha", "beta"},
					Strategy:        mode,
					URL:             probeSrv.URL,
					Interval:        badoption.Duration(5 * time.Minute),
					MaxNodes:        top,
					ConnectTimeout:  badoption.Duration(1 * time.Second),
					FailureCooldown: badoption.Duration(30 * time.Second),
					MaxRetries:      &retries,
				})
				if err != nil {
					t.Fatalf("newLoadBalanceOutbound: %v", err)
				}
				lb := raw.(*loadBalanceOutbound)
				lb.members = []*lbMember{
					{index: 0, tag: "alpha", detour: alpha},
					{index: 1, tag: "beta", detour: beta},
				}
				lb.probeCtx, lb.probeCancel = context.WithCancel(context.Background())
				defer func() { _ = lb.Close() }()

				// Initial probe: alpha healthy, beta probe-failed & excluded.
				lb.probeAllMembers(lb.probeCtx)
				snap0 := lb.StatusSnapshot()
				if len(snap0.Active) != 1 || snap0.Active[0] != "alpha" || len(snap0.Failed) != 1 || snap0.Failed[0] != "beta" {
					t.Fatalf("unexpected initial snapshot: %+v", snap0)
				}

				// Swap: beta becomes healthy, alpha starts failing.
				beta.fail.Store(false)
				alpha.fail.Store(true)

				// Concurrent manual TriggerRefresh calls must coalesce and recover beta promptly.
				var wg sync.WaitGroup
				for range 4 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						lb.TriggerRefresh(context.Background(), true)
					}()
				}
				wg.Wait()

				snap1 := lb.StatusSnapshot()
				if len(snap1.Active) != 1 || snap1.Active[0] != "beta" {
					t.Fatalf("expected beta active after TriggerRefresh, got %+v", snap1)
				}
				conn, err := lb.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("target.example:80"))
				if err != nil {
					t.Fatalf("expected dial to succeed via recovered beta, got: %v", err)
				}
				_ = conn.Close()

				// Now test automatic emergency refresh on exhaustion without TriggerRefresh:
				// swap back (alpha healthy, beta failing) and expire emergency cooldown.
				alpha.fail.Store(false)
				beta.fail.Store(true)
				lb.refreshMu.Lock()
				lb.lastRefreshAt = time.Time{}
				lb.lastEmergencyAt = time.Time{}
				lb.refreshMu.Unlock()

				_, err = lb.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("target.example:80"))
				if err == nil {
					t.Fatalf("expected first dial on failed beta to fail and schedule emergency refresh")
				}
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					s := lb.StatusSnapshot()
					if len(s.Active) == 1 && s.Active[0] == "alpha" {
						break
					}
					time.Sleep(20 * time.Millisecond)
				}
				conn2, err := lb.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("target.example:80"))
				if err != nil {
					t.Fatalf("expected emergency refresh to recover alpha automatically, got: %v (snap=%+v)", err, lb.StatusSnapshot())
				}
				_ = conn2.Close()
			})
		}
	}
}

func TestLoadBalancePickCandidatesTop2ZeroAllocs(t *testing.T) {
	for _, strategy := range []string{lbStrategyRoundRobin, lbStrategyRandom} {
		t.Run(strategy, func(t *testing.T) {
			nodes := make([]*fakeLBOutbound, 256)
			for i := range nodes {
				nodes[i] = newFakeLBOutbound(fmt.Sprintf("node-%03d", i))
			}
			lb := makeTestLBWithOpts(t, loadBalanceOutboundOptions{
				Strategy: strategy,
				MaxNodes: 2,
			}, nodes)
			for i, m := range lb.members {
				m.markProbeSuccess(uint16(10 + i))
			}
			lb.rebuildActivePool()

			ctx := context.Background()
			dest := M.ParseSocksaddr("www.example.test:443")
			var buf [8]*lbMember
			allocs := testing.AllocsPerRun(200, func() {
				cands := lb.pickCandidates(ctx, N.NetworkTCP, dest, &buf)
				if len(cands) != 3 {
					t.Fatalf("expected 3 candidates (2 active + 1 reserve retry), got %d", len(cands))
				}
			})
			if allocs != 0 {
				t.Fatalf("expected 0 heap allocs/op for %s Top-2 N=256 pickCandidates, got %.2f", strategy, allocs)
			}
		})
	}
}

func TestCoreControlServerLoadBalanceEndpoints(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probeSrv.Close()

	rawConfig := fmt.Sprintf(`{
		"log": {"level": "error"},
		"outbounds": [
			{"type": "direct", "tag": "node-a"},
			{"type": "direct", "tag": "node-b"},
			{
				"type": "load-balance",
				"tag": "prismray-lb-ctrl",
				"outbounds": ["node-a", "node-b"],
				"strategy": "round_robin",
				"url": %q,
				"interval": "10m",
				"max_nodes": 1
			}
		],
		"route": {"final": "prismray-lb-ctrl"}
	}`, probeSrv.URL)
	ctx, cancel := context.WithCancel(service.ExtendContext(baseContext(nil)))
	defer cancel()
	opts, err := sbjson.UnmarshalExtendedContext[option.Options](ctx, []byte(rawConfig))
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("box.New: %v", err)
	}
	defer func() { _ = instance.Close() }()
	if err := instance.Start(); err != nil {
		t.Fatalf("instance.Start: %v", err)
	}

	ctrl, err := newCoreControlServer("127.0.0.1:0", "test-secret-token", nil, instance.Outbound())
	if err != nil {
		t.Fatalf("newCoreControlServer: %v", err)
	}
	defer ctrl.Close()

	baseURL := "http://" + ctrl.Addr()

	// Unauthenticated request must return 401.
	resp, err := http.Get(baseURL + "/load-balance/status")
	if err != nil {
		t.Fatalf("GET status unauth: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// Authenticated POST /load-balance/refresh must succeed and return snapshot.
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/load-balance/refresh", bytes.NewBufferString(`{"tag":"prismray-lb-ctrl"}`))
	req.Header.Set("Authorization", "Bearer test-secret-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST refresh: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on refresh, got %d", resp.StatusCode)
	}
	var payload struct {
		Groups map[string]lbPoolStatusSnapshot `json:"groups"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode refresh payload: %v", err)
	}
	snap, ok := payload.Groups["prismray-lb-ctrl"]
	if !ok || len(snap.Active) != 1 || len(snap.Reserve) != 1 {
		t.Fatalf("unexpected control server refresh snapshot: %+v", payload.Groups)
	}

	// Unknown tag must return 404.
	req404, _ := http.NewRequest(http.MethodPost, baseURL+"/load-balance/refresh", bytes.NewBufferString(`{"tag":"missing"}`))
	req404.Header.Set("Authorization", "Bearer test-secret-token")
	resp404, err := http.DefaultClient.Do(req404)
	if err != nil {
		t.Fatalf("POST refresh missing: %v", err)
	}
	_ = resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown tag, got %d", resp404.StatusCode)
	}
}
