// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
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
	t.Helper()
	tags := make([]string, len(members))
	lbMembers := make([]*lbMember, len(members))
	for i, m := range members {
		tags[i] = m.Tag()
		lbMembers[i] = &lbMember{tag: m.Tag(), detour: m}
	}
	retries := 2
	raw, err := newLoadBalanceOutbound(context.Background(), nil, nil, "group-lb", loadBalanceOutboundOptions{
		Outbounds:       tags,
		Strategy:        strategy,
		ConnectTimeout:  badoption.Duration(250 * time.Millisecond),
		FailureCooldown: badoption.Duration(cooldown),
		MaxRetries:      &retries,
	})
	if err != nil {
		t.Fatalf("newLoadBalanceOutbound: %v", err)
	}
	lb := raw.(*loadBalanceOutbound)
	lb.members = lbMembers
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
				"strategy": "random",
				"interval": "3m",
				"connect_timeout": "5s",
				"failure_cooldown": "30s",
				"max_retries": 2
			}
		],
		"route": {"final": "group-lb"}
	}`
	ctx, cancel := context.WithCancel(service.ExtendContext(baseContext(nil)))
	defer cancel()
	opts, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(rawConfig))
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

func TestParseSubcommandSkipsValueFlags(t *testing.T) {
	sub, rest := parseSubcommand([]string{"-D", "/tmp/work", "-c", "/tmp/cfg.json", "check"})
	if sub != "check" {
		t.Fatalf("expected subcommand 'check', got %q", sub)
	}
	if len(rest) != 4 || rest[0] != "-D" || rest[3] != "/tmp/cfg.json" {
		t.Fatalf("unexpected rest args: %v", rest)
	}
}
