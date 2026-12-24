// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const (
	typeLoadBalance          = "load-balance"
	lbStrategyRandom         = "random"
	lbStrategyRoundRobin     = "round_robin"
	defaultLBProbeURL        = "https://www.gstatic.com/generate_204"
	defaultLBInterval        = 3 * time.Minute
	minLBInterval            = 15 * time.Second
	defaultLBConnectTimeout  = 5 * time.Second
	defaultLBFailureCooldown = 30 * time.Second
	defaultLBMaxRetries      = 2
	maxLBRetriesCap          = 8
)

type loadBalanceOutboundOptions struct {
	Outbounds       []string           `json:"outbounds"`
	Strategy        string             `json:"strategy,omitempty"`
	URL             string             `json:"url,omitempty"`
	Interval        badoption.Duration `json:"interval,omitempty"`
	ConnectTimeout  badoption.Duration `json:"connect_timeout,omitempty"`
	FailureCooldown badoption.Duration `json:"failure_cooldown,omitempty"`
	MaxRetries      *int               `json:"max_retries,omitempty"`
}

func registerLoadBalanceOutbound(registry *outbound.Registry) {
	outbound.Register[loadBalanceOutboundOptions](registry, typeLoadBalance, newLoadBalanceOutbound)
}

type lbMember struct {
	tag            string
	detour         adapter.Outbound
	unhealthyUntil atomic.Int64
}

func (m *lbMember) isHealthy(nowUnixNano int64) bool {
	until := m.unhealthyUntil.Load()
	return until == 0 || until <= nowUnixNano
}

func (m *lbMember) markHealthy() {
	m.unhealthyUntil.Store(0)
}

func (m *lbMember) markUnhealthy(cooldown time.Duration) {
	if cooldown <= 0 {
		cooldown = defaultLBFailureCooldown
	}
	m.unhealthyUntil.Store(time.Now().Add(cooldown).UnixNano())
}

// loadBalanceOutbound distributes connections per dial across healthy member outbounds
// using random or round-robin selection with passive failure cooldown, in-connection retry,
// and optional background active URLTest probing.
//
// It intentionally does NOT implement adapter.OutboundGroup so sing-box routes every
// connection directly through DialContext/ListenPacket and Clash API polling never
// advances selection state.
type loadBalanceOutbound struct {
	outbound.Adapter
	ctx             context.Context
	outboundManager adapter.OutboundManager
	history         *urltest.HistoryStorage
	logger          log.ContextLogger
	tags            []string
	strategy        string
	probeURL        string
	interval        time.Duration
	connectTimeout  time.Duration
	failureCooldown time.Duration
	maxRetries      int

	members   []*lbMember
	rrCounter atomic.Uint64

	probeCancel context.CancelFunc
	probeWG     sync.WaitGroup
	closeOnce   sync.Once
}

var (
	_ adapter.Outbound  = (*loadBalanceOutbound)(nil)
	_ adapter.Lifecycle = (*loadBalanceOutbound)(nil)
	_ adapter.Referrer  = (*loadBalanceOutbound)(nil)
)

func newLoadBalanceOutbound(
	ctx context.Context,
	_ adapter.Router,
	logger log.ContextLogger,
	tag string,
	options loadBalanceOutboundOptions,
) (adapter.Outbound, error) {
	if len(options.Outbounds) == 0 {
		return nil, E.New("load-balance missing outbounds")
	}
	for i, memberTag := range options.Outbounds {
		if strings.TrimSpace(memberTag) == "" {
			return nil, E.New("load-balance contains empty outbound tag")
		}
		if slices.Contains(options.Outbounds[:i], memberTag) {
			return nil, E.New("load-balance duplicate outbound tag: ", memberTag)
		}
	}

	strategy := strings.ToLower(strings.TrimSpace(options.Strategy))
	switch strategy {
	case "", lbStrategyRandom:
		strategy = lbStrategyRandom
	case lbStrategyRoundRobin, "round-robin", "rr":
		strategy = lbStrategyRoundRobin
	default:
		return nil, E.New("unsupported load-balance strategy: ", options.Strategy)
	}

	interval := options.Interval.Build()
	if interval < 0 {
		interval = 0
	} else if interval > 0 && interval < minLBInterval {
		interval = minLBInterval
	}

	connectTimeout := options.ConnectTimeout.Build()
	if connectTimeout <= 0 {
		connectTimeout = defaultLBConnectTimeout
	}

	failureCooldown := options.FailureCooldown.Build()
	if failureCooldown <= 0 {
		failureCooldown = defaultLBFailureCooldown
	}

	maxRetries := defaultLBMaxRetries
	if options.MaxRetries != nil {
		maxRetries = *options.MaxRetries
		if maxRetries < 0 {
			maxRetries = 0
		} else if maxRetries > maxLBRetriesCap {
			maxRetries = maxLBRetriesCap
		}
	}

	probeURL := strings.TrimSpace(options.URL)
	if probeURL == "" && interval > 0 {
		probeURL = defaultLBProbeURL
	}

	return &loadBalanceOutbound{
		Adapter:         outbound.NewAdapter(typeLoadBalance, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.Outbounds),
		ctx:             ctx,
		outboundManager: service.FromContext[adapter.OutboundManager](ctx),
		history:         service.PtrFromContext[urltest.HistoryStorage](ctx),
		logger:          logger,
		tags:            slices.Clone(options.Outbounds),
		strategy:        strategy,
		probeURL:        probeURL,
		interval:        interval,
		connectTimeout:  connectTimeout,
		failureCooldown: failureCooldown,
		maxRetries:      maxRetries,
	}, nil
}

func (lb *loadBalanceOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateStart:
		if lb.outboundManager == nil {
			return E.New("load-balance missing outbound manager")
		}
		members := make([]*lbMember, 0, len(lb.tags))
		for i, memberTag := range lb.tags {
			detour, loaded := lb.outboundManager.Outbound(memberTag)
			if !loaded {
				return E.New("load-balance outbound ", i, " not found: ", memberTag)
			}
			members = append(members, &lbMember{
				tag:    memberTag,
				detour: detour,
			})
		}
		lb.members = members
	case adapter.StartStateStarted:
		if lb.interval > 0 && lb.probeURL != "" {
			probeCtx, cancel := context.WithCancel(lb.ctx)
			lb.probeCancel = cancel
			lb.probeWG.Add(1)
			go lb.probeLoop(probeCtx)
		}
		if scope != nil {
			scope.Add(lb.Close)
		}
	}
	return nil
}

func (lb *loadBalanceOutbound) Close() error {
	lb.closeOnce.Do(func() {
		if lb.probeCancel != nil {
			lb.probeCancel()
		}
		lb.probeWG.Wait()
	})
	return nil
}

func (lb *loadBalanceOutbound) References() []string {
	return slices.Clone(lb.tags)
}

func (lb *loadBalanceOutbound) probeLoop(ctx context.Context) {
	defer lb.probeWG.Done()
	ticker := time.NewTicker(lb.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			lb.probeAllMembers(ctx)
		}
	}
}

func (lb *loadBalanceOutbound) probeAllMembers(ctx context.Context) {
	if len(lb.members) == 0 {
		return
	}
	probeTimeout := lb.connectTimeout + 2*time.Second
	if probeTimeout < 4*time.Second {
		probeTimeout = 4 * time.Second
	}
	if probeTimeout > 15*time.Second {
		probeTimeout = 15 * time.Second
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for _, member := range lb.members {
		if ctx.Err() != nil {
			break
		}
		m := member
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			target := resolveLBDialTarget(m.detour, N.NetworkTCP)
			if target == nil {
				return
			}
			pCtx, cancel := context.WithTimeout(ctx, probeTimeout)
			delay, err := urltest.URLTest(pCtx, lb.probeURL, target)
			cancel()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				m.markUnhealthy(lb.failureCooldown)
				if lb.history != nil {
					lb.history.DeleteURLTestHistory(m.tag)
				}
				return
			}
			m.markHealthy()
			if lb.history != nil {
				lb.history.StoreURLTestHistory(m.tag, &adapter.URLTestHistory{
					Time:  time.Now(),
					Delay: delay,
				})
			}
		}()
	}
	wg.Wait()
}

func resolveLBDialTarget(ob adapter.Outbound, network string) adapter.Outbound {
	curr := ob
	for range 6 {
		grp, isGroup := curr.(adapter.OutboundGroup)
		if !isGroup {
			return curr
		}
		next := grp.Selected(network)
		if next == nil {
			return nil
		}
		curr = next
	}
	return curr
}

func (lb *loadBalanceOutbound) pickCandidates(network string) []*lbMember {
	now := time.Now().UnixNano()
	healthy := make([]*lbMember, 0, len(lb.members))
	cooled := make([]*lbMember, 0, len(lb.members))
	for _, m := range lb.members {
		if !common.Contains(m.detour.Network(), network) {
			continue
		}
		if m.isHealthy(now) {
			healthy = append(healthy, m)
		} else {
			cooled = append(cooled, m)
		}
	}

	orderSlice := func(items []*lbMember) []*lbMember {
		n := len(items)
		if n <= 1 {
			return items
		}
		ordered := make([]*lbMember, n)
		if lb.strategy == lbStrategyRoundRobin {
			start := int((lb.rrCounter.Add(1) - 1) % uint64(n))
			for i := range n {
				ordered[i] = items[(start+i)%n]
			}
			return ordered
		}
		copy(ordered, items)
		rand.Shuffle(n, func(i, j int) {
			ordered[i], ordered[j] = ordered[j], ordered[i]
		})
		return ordered
	}

	if len(healthy) > 0 {
		out := orderSlice(healthy)
		if len(cooled) > 0 {
			out = append(out, orderSlice(cooled)...)
		}
		return out
	}
	return orderSlice(cooled)
}

func (lb *loadBalanceOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	candidates := lb.pickCandidates(network)
	if len(candidates) == 0 {
		return nil, E.New("load-balance[", lb.Tag(), "]: no member supports ", network)
	}
	maxAttempts := 1 + lb.maxRetries
	if maxAttempts > len(candidates) {
		maxAttempts = len(candidates)
	}

	var lastErr error
	for attempt := range maxAttempts {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		member := candidates[attempt]
		target := resolveLBDialTarget(member.detour, network)
		if target == nil {
			member.markUnhealthy(lb.failureCooldown)
			lastErr = E.New("member ", member.tag, " unavailable for ", network)
			continue
		}

		attemptCtx := ctx
		var cancel context.CancelFunc
		if lb.connectTimeout > 0 {
			if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > lb.connectTimeout {
				attemptCtx, cancel = context.WithTimeout(ctx, lb.connectTimeout)
			}
		}
		conn, err := target.DialContext(attemptCtx, network, destination)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			member.markHealthy()
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		member.markUnhealthy(lb.failureCooldown)
		lastErr = E.Cause(err, "outbound/", target.Type(), "[", member.tag, "]")
		if lb.logger != nil && attempt+1 < maxAttempts {
			lb.logger.WarnContext(ctx, "outbound/load-balance[", lb.Tag(), "] ", member.tag, " failed (", err, "), retrying ", candidates[attempt+1].tag)
		}
	}
	return nil, E.Cause(lastErr, "outbound/load-balance[", lb.Tag(), "] all ", maxAttempts, " attempts failed")
}

func (lb *loadBalanceOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	candidates := lb.pickCandidates(N.NetworkUDP)
	if len(candidates) == 0 {
		return nil, E.New("load-balance[", lb.Tag(), "]: no member supports udp")
	}
	maxAttempts := 1 + lb.maxRetries
	if maxAttempts > len(candidates) {
		maxAttempts = len(candidates)
	}

	var lastErr error
	for attempt := range maxAttempts {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		member := candidates[attempt]
		target := resolveLBDialTarget(member.detour, N.NetworkUDP)
		if target == nil {
			member.markUnhealthy(lb.failureCooldown)
			lastErr = E.New("member ", member.tag, " unavailable for udp")
			continue
		}

		attemptCtx := ctx
		var cancel context.CancelFunc
		if lb.connectTimeout > 0 {
			if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > lb.connectTimeout {
				attemptCtx, cancel = context.WithTimeout(ctx, lb.connectTimeout)
			}
		}
		pc, err := target.ListenPacket(attemptCtx, destination)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			member.markHealthy()
			return pc, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		member.markUnhealthy(lb.failureCooldown)
		lastErr = E.Cause(err, "outbound/", target.Type(), "[", member.tag, "]")
		if lb.logger != nil && attempt+1 < maxAttempts {
			lb.logger.WarnContext(ctx, "outbound/load-balance[", lb.Tag(), "] ", member.tag, " udp failed (", err, "), retrying ", candidates[attempt+1].tag)
		}
	}
	return nil, E.Cause(lastErr, "outbound/load-balance[", lb.Tag(), "] all ", maxAttempts, " udp attempts failed")
}
