// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"golang.org/x/net/publicsuffix"
)

const (
	typeLoadBalance          = "load-balance"
	lbStrategyRandom         = "random"
	lbStrategyRoundRobin     = "round_robin"
	lbStrategyDomainHash     = "domain_hash"
	defaultLBProbeURL        = "https://www.gstatic.com/generate_204"
	defaultLBInterval        = 3 * time.Minute
	minLBInterval            = 15 * time.Second
	defaultLBIdleTimeout     = 30 * time.Minute
	defaultLBToleranceMs     = 50
	defaultLBConnectTimeout  = 5 * time.Second
	defaultLBFailureCooldown = 30 * time.Second
	maxLBPassiveCooldown     = 2 * time.Minute
	defaultLBMaxRetries      = 2
	maxLBRetriesCap          = 7 // 1 initial attempt + 7 retries = 8 stack-allocated slots
	lbProbeWorkers           = 6
	lbManualRefreshMinGap    = 500 * time.Millisecond
	lbEmergencyRefreshMinGap = 2 * time.Second
)

type loadBalanceOutboundOptions struct {
	Outbounds       []string           `json:"outbounds"`
	Strategy        string             `json:"strategy,omitempty"`
	URL             string             `json:"url,omitempty"`
	Interval        badoption.Duration `json:"interval,omitempty"`
	ConnectTimeout  badoption.Duration `json:"connect_timeout,omitempty"`
	FailureCooldown badoption.Duration `json:"failure_cooldown,omitempty"`
	MaxRetries      *int               `json:"max_retries,omitempty"`
	MaxNodes        int                `json:"max_nodes,omitempty"`
	Tolerance       uint16             `json:"tolerance,omitempty"`
	IdleTimeout     badoption.Duration `json:"idle_timeout,omitempty"`
	AffinityDomains []string           `json:"affinity_domains,omitempty"`
}

func registerLoadBalanceOutbound(registry *outbound.Registry) {
	outbound.Register[loadBalanceOutboundOptions](registry, typeLoadBalance, newLoadBalanceOutbound)
}

type lbMember struct {
	index          int
	tag            string
	detour         adapter.Outbound
	delayMs        atomic.Uint32 // 0 = untested, 1..65534 = measured ms, math.MaxUint32 = probe failed
	probeFailed    atomic.Bool
	unhealthyUntil atomic.Int64
	failStreak     atomic.Int32
	manualSequence uint64
	lastManual     time.Time // guarded by resultMu
}

func (m *lbMember) isPassivelyHealthy(nowUnixNano int64) bool {
	until := m.unhealthyUntil.Load()
	return until == 0 || until <= nowUnixNano
}

func (m *lbMember) isHealthy(nowUnixNano int64) bool {
	return !m.probeFailed.Load() && m.isPassivelyHealthy(nowUnixNano)
}

func (m *lbMember) markDialSuccess() {
	m.failStreak.Store(0)
	m.unhealthyUntil.Store(0)
}

func (m *lbMember) markDialFailure(baseCooldown time.Duration, twoStrike bool) {
	if baseCooldown <= 0 {
		baseCooldown = defaultLBFailureCooldown
	}
	streak := m.failStreak.Add(1)
	if twoStrike && streak < 2 {
		return
	}
	effectiveStreak := streak
	if twoStrike {
		effectiveStreak = streak - 1
	}
	shift := effectiveStreak - 1
	if shift < 0 {
		shift = 0
	} else if shift > 3 {
		shift = 3
	}
	cooldown := baseCooldown << shift
	if cooldown > maxLBPassiveCooldown {
		cooldown = maxLBPassiveCooldown
	}
	m.unhealthyUntil.Store(time.Now().Add(cooldown).UnixNano())
}

func (m *lbMember) markProbeSuccess(delay uint16) {
	if delay == 0 {
		delay = 1
	}
	m.delayMs.Store(uint32(delay))
	m.probeFailed.Store(false)
	m.failStreak.Store(0)
	m.unhealthyUntil.Store(0)
}

func (m *lbMember) markProbeFailure() {
	m.probeFailed.Store(true)
	m.delayMs.Store(math.MaxUint32)
}

func (m *lbMember) resetPassiveCooldown() {
	m.failStreak.Store(0)
	m.unhealthyUntil.Store(0)
}

type lbActivePool struct {
	tcp        []*lbMember
	reserveTCP []*lbMember
	udp        []*lbMember
	reserveUDP []*lbMember
	activeSet  map[string]struct{}
	refTags    []string
}

type lbPoolStatusSnapshot struct {
	Tag      string   `json:"tag"`
	Strategy string   `json:"strategy"`
	MaxNodes int      `json:"max_nodes"`
	Active   []string `json:"active"`
	Reserve  []string `json:"reserve"`
	Cooled   []string `json:"cooled"`
	Failed   []string `json:"failed"`
}

// loadBalanceOutbound distributes connections per dial across a dynamically maintained
// Top-N fastest healthy pool using round_robin, random, or Rendezvous (HRW) domain_hash
// selection with DNS & affinity fast-paths, active URLTest probing, passive backoff,
// and in-connection failover.
//
// It intentionally does NOT implement adapter.OutboundGroup so sing-box routes every
// connection directly through DialContext/ListenPacket and Clash API polling never
// advances selection state.
type loadBalanceOutbound struct {
	outbound.Adapter
	ctx             context.Context
	outboundManager adapter.OutboundManager
	history         *urltest.HistoryStorage
	pauseManager    pause.Manager
	logger          log.ContextLogger
	tags            []string
	strategy        string
	probeURL        string
	interval        time.Duration
	idleTimeout     time.Duration
	tolerance       uint16
	maxNodes        int
	connectTimeout  time.Duration
	failureCooldown time.Duration
	maxRetries      int
	affinityDomains []string

	members      []*lbMember
	activePool   atomic.Pointer[lbActivePool]
	rrTCPCounter atomic.Uint64
	rrUDPCounter atomic.Uint64

	started    atomic.Bool
	lastActive atomic.Int64

	probeMu  sync.Mutex
	resultMu sync.Mutex // serializes probe commits and pool rebuilds, never network I/O

	refreshMu       sync.Mutex
	refreshInFlight bool
	refreshPending  bool
	refreshDoneCh   chan struct{}
	lastRefreshAt   time.Time
	lastEmergencyAt time.Time

	loopMu        sync.Mutex
	probeCtx      context.Context
	probeCancel   context.CancelFunc
	ticker        *time.Ticker
	pauseCallback *list.Element[pause.Callback]
	loopRunning   atomic.Bool
	closed        bool
	probeWG       sync.WaitGroup
	closeOnce     sync.Once
}

var (
	_ adapter.Outbound                = (*loadBalanceOutbound)(nil)
	_ adapter.Lifecycle               = (*loadBalanceOutbound)(nil)
	_ adapter.Referrer                = (*loadBalanceOutbound)(nil)
	_ adapter.InterfaceUpdateListener = (*loadBalanceOutbound)(nil)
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
	case "", lbStrategyRoundRobin, "round-robin", "rr":
		if strategy == "" {
			strategy = lbStrategyRandom
		} else {
			strategy = lbStrategyRoundRobin
		}
	case lbStrategyRandom:
		strategy = lbStrategyRandom
	case lbStrategyDomainHash, "domain-hash", "hash":
		strategy = lbStrategyDomainHash
	default:
		return nil, E.New("unsupported load-balance strategy: ", options.Strategy)
	}

	interval := options.Interval.Build()
	if interval < 0 {
		interval = 0
	} else if interval > 0 && interval < minLBInterval {
		interval = minLBInterval
	}

	idleTimeout := options.IdleTimeout.Build()
	if idleTimeout <= 0 {
		idleTimeout = defaultLBIdleTimeout
	}
	if interval > 0 && idleTimeout < interval {
		idleTimeout = interval
	}

	tolerance := options.Tolerance
	if tolerance == 0 {
		tolerance = defaultLBToleranceMs
	}

	maxNodes := options.MaxNodes
	if maxNodes < 0 {
		maxNodes = 0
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

	var affinity []string
	for _, raw := range options.AffinityDomains {
		clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if clean != "" {
			affinity = append(affinity, clean)
		}
	}

	return &loadBalanceOutbound{
		Adapter:         outbound.NewAdapter(typeLoadBalance, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.Outbounds),
		ctx:             ctx,
		outboundManager: service.FromContext[adapter.OutboundManager](ctx),
		history:         service.PtrFromContext[urltest.HistoryStorage](ctx),
		pauseManager:    service.FromContext[pause.Manager](ctx),
		logger:          logger,
		tags:            slices.Clone(options.Outbounds),
		strategy:        strategy,
		probeURL:        probeURL,
		interval:        interval,
		idleTimeout:     idleTimeout,
		tolerance:       tolerance,
		maxNodes:        maxNodes,
		connectTimeout:  connectTimeout,
		failureCooldown: failureCooldown,
		maxRetries:      maxRetries,
		affinityDomains: affinity,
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
				index:  i,
				tag:    memberTag,
				detour: detour,
			})
		}
		lb.members = members
		lb.rebuildActivePool()
	case adapter.StartStateStarted:
		lb.started.Store(true)
		lb.lastActive.Store(time.Now().UnixNano())
		lb.loopMu.Lock()
		if !lb.closed {
			probeCtx, cancel := context.WithCancel(lb.ctx)
			lb.probeCtx = probeCtx
			lb.probeCancel = cancel
			if lb.interval > 0 && lb.probeURL != "" {
				lb.probeWG.Add(1)
				go func() {
					defer lb.probeWG.Done()
					lb.TriggerRefresh(probeCtx, false)
				}()
			}
		}
		lb.loopMu.Unlock()
		if lb.interval > 0 && lb.probeURL != "" {
			lb.Touch()
		}
		if scope != nil {
			scope.Add(lb.Close)
		}
	}
	return nil
}

func (lb *loadBalanceOutbound) Touch() {
	if !lb.started.Load() || lb.interval <= 0 || lb.probeURL == "" {
		return
	}
	lb.lastActive.Store(time.Now().UnixNano())
	if lb.loopRunning.Load() {
		return
	}
	lb.loopMu.Lock()
	defer lb.loopMu.Unlock()
	if lb.closed || lb.ticker != nil {
		return
	}
	if lb.probeCtx == nil {
		probeCtx, cancel := context.WithCancel(lb.ctx)
		lb.probeCtx = probeCtx
		lb.probeCancel = cancel
	}
	ticker := time.NewTicker(lb.interval)
	lb.ticker = ticker
	if lb.pauseManager != nil {
		lb.pauseCallback = pause.RegisterTicker(lb.pauseManager, ticker, lb.interval, nil)
	}
	lb.loopRunning.Store(true)
	probeCtx := lb.probeCtx
	lb.probeWG.Add(1)
	go lb.probeLoop(probeCtx, ticker)
}

func (lb *loadBalanceOutbound) Close() error {
	lb.closeOnce.Do(func() {
		lb.loopMu.Lock()
		lb.closed = true
		if lb.ticker != nil {
			lb.ticker.Stop()
			lb.ticker = nil
		}
		if lb.pauseManager != nil && lb.pauseCallback != nil {
			lb.pauseManager.UnregisterCallback(lb.pauseCallback)
			lb.pauseCallback = nil
		}
		lb.loopRunning.Store(false)
		if lb.probeCancel != nil {
			lb.probeCancel()
		}
		lb.loopMu.Unlock()
		lb.probeWG.Wait()
	})
	return nil
}

func (lb *loadBalanceOutbound) References() []string {
	if pool := lb.activePool.Load(); pool != nil && len(pool.refTags) > 0 {
		return slices.Clone(pool.refTags)
	}
	if lb.maxNodes > 0 && lb.maxNodes < len(lb.tags) {
		return slices.Clone(lb.tags[:lb.maxNodes])
	}
	return slices.Clone(lb.tags)
}

func (lb *loadBalanceOutbound) InterfaceUpdated(ctx context.Context) {
	if !lb.started.Load() {
		return
	}
	if lb.pauseManager != nil && (lb.pauseManager.IsDevicePaused() || lb.pauseManager.IsNetworkPaused()) {
		return
	}
	lb.resultMu.Lock()
	for _, m := range lb.members {
		m.resetPassiveCooldown()
	}
	lb.rebuildActivePool()
	lb.resultMu.Unlock()
	if lb.interval <= 0 || lb.probeURL == "" {
		return
	}
	lb.loopMu.Lock()
	if lb.closed || lb.probeCtx == nil {
		lb.loopMu.Unlock()
		return
	}
	probeCtx := lb.probeCtx
	lb.probeWG.Add(1)
	lb.loopMu.Unlock()
	go func() {
		defer lb.probeWG.Done()
		if ctx != nil && ctx.Err() != nil {
			return
		}
		lb.TriggerRefresh(probeCtx, true)
	}()
}

func (lb *loadBalanceOutbound) probeLoop(ctx context.Context, ticker *time.Ticker) {
	defer lb.probeWG.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			last := time.Unix(0, lb.lastActive.Load())
			if lb.idleTimeout > 0 && time.Since(last) > lb.idleTimeout {
				lb.loopMu.Lock()
				if lb.ticker == ticker {
					ticker.Stop()
					lb.ticker = nil
					if lb.pauseManager != nil && lb.pauseCallback != nil {
						lb.pauseManager.UnregisterCallback(lb.pauseCallback)
						lb.pauseCallback = nil
					}
					lb.loopRunning.Store(false)
					lb.loopMu.Unlock()
					return
				}
				lb.loopMu.Unlock()
				return
			}
			lb.TriggerRefresh(ctx, false)
		}
	}
}

func (lb *loadBalanceOutbound) recordProbeLocked(m *lbMember, delay int64) {
	if delay < 0 {
		m.markProbeFailure()
		if lb.history != nil {
			lb.history.DeleteURLTestHistory(m.tag)
		}
		return
	}
	ms := uint16(max(1, min(delay, 65534)))
	m.markProbeSuccess(ms)
	if lb.history != nil {
		lb.history.StoreURLTestHistory(m.tag, &adapter.URLTestHistory{Time: time.Now(), Delay: ms})
	}
}

// Reuse a live Clash URL test only for the exact same target and outbound.
// In particular, a direct node test says nothing about a scoped detour clone.
func (lb *loadBalanceOutbound) applyObservations(sequence uint64, url string, delays map[string]int64) {
	if url != lb.effectiveProbeURL() || len(delays) == 0 {
		return
	}
	lb.resultMu.Lock()
	defer lb.resultMu.Unlock()
	changed := false
	for _, m := range lb.members {
		if delay, ok := delays[m.tag]; ok && sequence > m.manualSequence {
			m.manualSequence = sequence
			m.lastManual = time.Now()
			lb.recordProbeLocked(m, delay)
			changed = true
		}
	}
	if changed {
		lb.rebuildActivePool()
	}
}

func (lb *loadBalanceOutbound) finishProbe(m *lbMember, started time.Time, delay int64) {
	lb.resultMu.Lock()
	defer lb.resultMu.Unlock()
	if !m.lastManual.After(started) {
		lb.recordProbeLocked(m, delay)
	}
}

func (lb *loadBalanceOutbound) probeAllMembers(ctx context.Context) {
	if len(lb.members) == 0 {
		return
	}
	lb.probeMu.Lock()
	defer lb.probeMu.Unlock()

	probeURL := lb.effectiveProbeURL()
	probeTimeout := lb.connectTimeout + 2*time.Second
	if probeTimeout < 4*time.Second {
		probeTimeout = 4 * time.Second
	}
	if probeTimeout > 15*time.Second {
		probeTimeout = 15 * time.Second
	}

	workers := lbProbeWorkers
	if len(lb.members) < workers {
		workers = len(lb.members)
	}
	jobs := make(chan *lbMember, len(lb.members))
	for _, m := range lb.members {
		jobs <- m
	}
	close(jobs)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for m := range jobs {
				if ctx.Err() != nil {
					return
				}
				started := time.Now()
				target := resolveLBDialTarget(m.detour, N.NetworkTCP)
				if target == nil {
					lb.finishProbe(m, started, -1)
					continue
				}
				delay, err := runBoundedURLTest(ctx, probeTimeout, probeURL, target)
				if ctx.Err() != nil {
					return
				}
				if err != nil {
					lb.finishProbe(m, started, -1)
				} else {
					lb.finishProbe(m, started, int64(delay))
				}
			}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}
	lb.resultMu.Lock()
	lb.rebuildActivePool()
	lb.resultMu.Unlock()
	lb.refreshMu.Lock()
	lb.lastRefreshAt = time.Now()
	lb.refreshMu.Unlock()
	if lb.history != nil {
		lb.history.NotifyUpdated()
	}
}

func (lb *loadBalanceOutbound) StatusSnapshot() lbPoolStatusSnapshot {
	pool := lb.activePool.Load()
	if pool == nil {
		pool = lb.rebuildActivePool()
	}
	now := time.Now().UnixNano()
	snap := lbPoolStatusSnapshot{
		Tag:      lb.Tag(),
		Strategy: lb.strategy,
		MaxNodes: lb.maxNodes,
		Active:   make([]string, 0, len(pool.tcp)),
		Reserve:  make([]string, 0, len(pool.reserveTCP)),
		Cooled:   make([]string, 0),
		Failed:   make([]string, 0),
	}
	seenActive := make(map[string]struct{}, len(pool.tcp)+len(pool.udp))
	seenReserve := make(map[string]struct{}, len(pool.reserveTCP)+len(pool.reserveUDP))
	seenCooled := make(map[string]struct{})
	seenFailed := make(map[string]struct{})

	for _, m := range lb.members {
		if m.probeFailed.Load() {
			if _, ok := seenFailed[m.tag]; !ok {
				seenFailed[m.tag] = struct{}{}
				snap.Failed = append(snap.Failed, m.tag)
			}
		} else if !m.isPassivelyHealthy(now) {
			if _, ok := seenCooled[m.tag]; !ok {
				seenCooled[m.tag] = struct{}{}
				snap.Cooled = append(snap.Cooled, m.tag)
			}
		}
	}

	// Backfill each transport independently, just as pickCandidates does.
	// A member supporting both transports occupies one slot in each pool but is displayed once.
	addActive := func(primary, reserve []*lbMember) {
		count := 0
		for _, list := range [][]*lbMember{primary, reserve} {
			for _, m := range list {
				if lb.maxNodes > 0 && count >= lb.maxNodes {
					return
				}
				if m.probeFailed.Load() || !m.isPassivelyHealthy(now) {
					continue
				}
				count++
				if _, ok := seenActive[m.tag]; !ok {
					seenActive[m.tag] = struct{}{}
					snap.Active = append(snap.Active, m.tag)
				}
			}
		}
	}
	addReserve := func(list []*lbMember) {
		for _, m := range list {
			if m.probeFailed.Load() || !m.isPassivelyHealthy(now) {
				continue
			}
			if _, ok := seenActive[m.tag]; ok {
				continue
			}
			if _, ok := seenReserve[m.tag]; !ok {
				seenReserve[m.tag] = struct{}{}
				snap.Reserve = append(snap.Reserve, m.tag)
			}
		}
	}

	addActive(pool.tcp, pool.reserveTCP)
	addActive(pool.udp, pool.reserveUDP)
	addReserve(pool.reserveTCP)
	addReserve(pool.reserveUDP)
	return snap
}

func (lb *loadBalanceOutbound) effectiveProbeURL() string {
	if lb.probeURL != "" {
		return lb.probeURL
	}
	return defaultLBProbeURL
}

// TriggerRefresh performs a rate-limited, coalesced active probe of all members without
// restarting sing-box. Concurrent callers coalesce onto the in-flight pass plus at most one
// trailing pass so state transitions occurring mid-probe are never missed.
func (lb *loadBalanceOutbound) TriggerRefresh(ctx context.Context, force bool) lbPoolStatusSnapshot {
	if len(lb.members) == 0 {
		return lb.StatusSnapshot()
	}
	if ctx == nil {
		ctx = context.Background()
	}

	minGap := lbEmergencyRefreshMinGap
	if force {
		minGap = lbManualRefreshMinGap
	}

	for {
		lb.loopMu.Lock()
		closed := lb.closed
		if !closed && lb.probeCtx == nil {
			base := lb.ctx
			if base == nil {
				base = context.Background()
			}
			probeCtx, cancel := context.WithCancel(base)
			lb.probeCtx = probeCtx
			lb.probeCancel = cancel
		}
		baseCtx := lb.probeCtx
		lb.loopMu.Unlock()
		if closed {
			return lb.StatusSnapshot()
		}

		lb.refreshMu.Lock()
		if lb.refreshInFlight {
			if force {
				lb.refreshPending = true
			}
			doneCh := lb.refreshDoneCh
			lb.refreshMu.Unlock()
			select {
			case <-doneCh:
				if !force {
					return lb.StatusSnapshot()
				}
				// Re-check whether a trailing coalesced pass is still running for our request.
				lb.refreshMu.Lock()
				nextCh := lb.refreshDoneCh
				stillRunning := lb.refreshInFlight
				lb.refreshMu.Unlock()
				if stillRunning && nextCh != nil {
					select {
					case <-nextCh:
					case <-ctx.Done():
					}
				}
				return lb.StatusSnapshot()
			case <-ctx.Done():
				return lb.StatusSnapshot()
			}
		}

		if !lb.lastRefreshAt.IsZero() {
			elapsed := time.Since(lb.lastRefreshAt)
			if elapsed < minGap {
				if !force {
					lb.refreshMu.Unlock()
					return lb.StatusSnapshot()
				}
				waitDur := minGap - elapsed
				lb.refreshMu.Unlock()
				timer := time.NewTimer(waitDur)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					return lb.StatusSnapshot()
				case <-baseCtx.Done():
					timer.Stop()
					return lb.StatusSnapshot()
				}
				continue
			}
		}

		lb.refreshInFlight = true
		lb.refreshPending = false
		doneCh := make(chan struct{})
		lb.refreshDoneCh = doneCh
		lb.refreshMu.Unlock()

		// Execute the shared coalesced probe loop on a tracked goroutine bound to baseCtx so
		// Close() cleanly drains it and a short caller timeout does not abort an in-flight probe.
		lb.loopMu.Lock()
		if lb.closed {
			lb.loopMu.Unlock()
			lb.refreshMu.Lock()
			close(doneCh)
			lb.refreshInFlight = false
			lb.refreshDoneCh = nil
			lb.refreshMu.Unlock()
			return lb.StatusSnapshot()
		}
		lb.probeWG.Add(1)
		lb.loopMu.Unlock()

		go func(firstDone chan struct{}) {
			defer lb.probeWG.Done()
			curDone := firstDone
			for {
				lb.probeAllMembers(baseCtx)
				lb.refreshMu.Lock()
				close(curDone)
				lb.loopMu.Lock()
				isClosed := lb.closed
				lb.loopMu.Unlock()
				if lb.refreshPending && !isClosed && baseCtx.Err() == nil {
					lb.refreshPending = false
					curDone = make(chan struct{})
					lb.refreshDoneCh = curDone
					lb.refreshMu.Unlock()
					continue
				}
				lb.refreshInFlight = false
				lb.refreshDoneCh = nil
				lb.refreshMu.Unlock()
				return
			}
		}(doneCh)

		select {
		case <-doneCh:
		case <-ctx.Done():
		}
		return lb.StatusSnapshot()
	}
}

func (lb *loadBalanceOutbound) scheduleEmergencyRefresh() {
	if len(lb.members) == 0 {
		return
	}
	lb.refreshMu.Lock()
	if lb.refreshInFlight {
		lb.refreshPending = true
		lb.refreshMu.Unlock()
		return
	}
	if !lb.lastEmergencyAt.IsZero() && time.Since(lb.lastEmergencyAt) < lbEmergencyRefreshMinGap {
		lb.refreshMu.Unlock()
		return
	}
	if !lb.lastRefreshAt.IsZero() && time.Since(lb.lastRefreshAt) < lbEmergencyRefreshMinGap {
		lb.refreshMu.Unlock()
		return
	}
	lb.lastEmergencyAt = time.Now()
	lb.refreshMu.Unlock()

	lb.loopMu.Lock()
	if lb.closed {
		lb.loopMu.Unlock()
		return
	}
	if lb.probeCtx == nil {
		base := lb.ctx
		if base == nil {
			base = context.Background()
		}
		probeCtx, cancel := context.WithCancel(base)
		lb.probeCtx = probeCtx
		lb.probeCancel = cancel
	}
	probeCtx := lb.probeCtx
	lb.probeWG.Add(1)
	lb.loopMu.Unlock()

	go func() {
		defer lb.probeWG.Done()
		lb.TriggerRefresh(probeCtx, false)
	}()
}

func (lb *loadBalanceOutbound) hasExcludedFailedMembers() bool {
	for _, m := range lb.members {
		if m.probeFailed.Load() {
			return true
		}
	}
	return false
}

type urlTestResult struct {
	delay uint16
	err   error
}

// runBoundedURLTest isolates urltest.URLTest so a transport that ignores context cancellation
// can never block loadBalanceOutbound.Close() past FatalStopTimeout.
func runBoundedURLTest(ctx context.Context, timeout time.Duration, link string, target adapter.Outbound) (uint16, error) {
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	done := make(chan urlTestResult, 1)
	go func() {
		delay, err := urltest.URLTest(pCtx, link, target)
		done <- urlTestResult{delay: delay, err: err}
	}()
	select {
	case res := <-done:
		return res.delay, res.err
	case <-pCtx.Done():
		return 0, pCtx.Err()
	}
}

func (lb *loadBalanceOutbound) rebuildActivePool() *lbActivePool {
	if len(lb.members) == 0 {
		empty := &lbActivePool{}
		lb.activePool.Store(empty)
		return empty
	}
	prev := lb.activePool.Load()
	var prevActive map[string]struct{}
	if prev != nil {
		prevActive = prev.activeSet
	}

	measured := make([]*lbMember, 0, len(lb.members))
	untested := make([]*lbMember, 0, len(lb.members))
	failed := make([]*lbMember, 0)

	for _, m := range lb.members {
		if m.probeFailed.Load() {
			failed = append(failed, m)
			continue
		}
		d := m.delayMs.Load()
		if d > 0 && d < math.MaxUint32 {
			measured = append(measured, m)
		} else {
			untested = append(untested, m)
		}
	}

	tol := uint32(lb.tolerance)
	effectiveDelay := func(m *lbMember) uint32 {
		d := m.delayMs.Load()
		if prevActive != nil {
			if _, ok := prevActive[m.tag]; ok {
				if d > tol {
					return d - tol
				}
				return 1
			}
		}
		return d
	}

	sort.SliceStable(measured, func(i, j int) bool {
		di := effectiveDelay(measured[i])
		dj := effectiveDelay(measured[j])
		if di != dj {
			return di < dj
		}
		ri := measured[i].delayMs.Load()
		rj := measured[j].delayMs.Load()
		if ri != rj {
			return ri < rj
		}
		return measured[i].index < measured[j].index
	})

	ordered := make([]*lbMember, 0, len(lb.members))
	ordered = append(ordered, measured...)
	ordered = append(ordered, untested...)
	if len(ordered) == 0 {
		// All members probe-failed: keep them as last-resort pool so traffic can still recover.
		ordered = append(ordered, failed...)
	}

	splitNet := func(network string) (active []*lbMember, reserve []*lbMember) {
		netMembers := make([]*lbMember, 0, len(ordered))
		for _, m := range ordered {
			if common.Contains(m.detour.Network(), network) {
				netMembers = append(netMembers, m)
			}
		}
		if lb.maxNodes > 0 && lb.maxNodes < len(netMembers) {
			return netMembers[:lb.maxNodes], netMembers[lb.maxNodes:]
		}
		return netMembers, nil
	}

	tcpActive, tcpReserve := splitNet(N.NetworkTCP)
	udpActive, udpReserve := splitNet(N.NetworkUDP)

	activeSet := make(map[string]struct{}, len(tcpActive)+len(udpActive))
	refTags := make([]string, 0, len(tcpActive)+len(udpActive))
	for _, m := range tcpActive {
		if _, exists := activeSet[m.tag]; !exists {
			activeSet[m.tag] = struct{}{}
			refTags = append(refTags, m.tag)
		}
	}
	for _, m := range udpActive {
		if _, exists := activeSet[m.tag]; !exists {
			activeSet[m.tag] = struct{}{}
			refTags = append(refTags, m.tag)
		}
	}

	pool := &lbActivePool{
		tcp:        tcpActive,
		reserveTCP: tcpReserve,
		udp:        udpActive,
		reserveUDP: udpReserve,
		activeSet:  activeSet,
		refTags:    refTags,
	}
	lb.activePool.Store(pool)
	return pool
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

func (lb *loadBalanceOutbound) matchesAffinity(domain string) bool {
	if domain == "" || len(lb.affinityDomains) == 0 {
		return false
	}
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return false
	}
	for _, suffix := range lb.affinityDomains {
		if d == suffix || (len(d) > len(suffix) && d[len(d)-len(suffix)-1] == '.' && strings.HasSuffix(d, suffix)) {
			return true
		}
	}
	return false
}

func extractDomainFromContext(ctx context.Context, destination M.Socksaddr) string {
	if destination.IsFqdn() && destination.Fqdn != "" {
		return destination.Fqdn
	}
	if ctx != nil {
		if meta := adapter.ContextFrom(ctx); meta != nil && meta.Domain != "" {
			return meta.Domain
		}
	}
	return ""
}

// extractLBHashKey normalizes a destination domain to its registrable domain (eTLD+1)
// using the full Mozilla Public Suffix List (golang.org/x/net/publicsuffix).
//
// Private-suffix policy: both ICANN suffixes (e.g. co.uk, com.ar, co.il, com.tw) and
// PSL private suffixes (e.g. github.io, pages.dev, cloudfront.net) are honored via
// EffectiveTLDPlusOne so unrelated tenant sites under shared hosting domains receive
// independent hash keys (a.github.io != b.github.io), while subdomains of the same site
// stay pinned together (www.a.github.io == api.a.github.io == a.github.io). Explicit
// affinity_domains are evaluated before this function and always take precedence.
func extractLBHashKey(domain string, destination M.Socksaddr) string {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d != "" {
		if ip, err := netip.ParseAddr(d); err == nil {
			return ip.Unmap().String()
		}
		if etld1, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil && etld1 != "" {
			return etld1
		}
		return d
	}
	if destination.Addr.IsValid() {
		return destination.Addr.Unmap().String()
	}
	return destination.AddrString()
}

func fnv1a64Rendezvous(key, tag string) uint64 {
	const (
		offset64 uint64 = 14695981039346656037
		prime64  uint64 = 1099511628211
	)
	h := offset64
	for i := 0; i < len(key); i++ {
		h ^= uint64(key[i])
		h *= prime64
	}
	h ^= 0xff
	h *= prime64
	for i := 0; i < len(tag); i++ {
		h ^= uint64(tag[i])
		h *= prime64
	}
	// Final avalanche mix (SplitMix64) so closely named tags ("node-1", "node-2") distribute uniformly.
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	return h
}

func appendOrderedCandidates(
	dst []*lbMember,
	items []*lbMember,
	limit int,
	strategy string,
	rrStart *uint64,
	rrInit *bool,
	rrCounter *atomic.Uint64,
	hashKey string,
	preferFastest bool,
) []*lbMember {
	need := limit - len(dst)
	n := len(items)
	if need <= 0 || n == 0 {
		return dst
	}
	if need > n {
		need = n
	}

	if preferFastest || n == 1 {
		return append(dst, items[:need]...)
	}

	switch strategy {
	case lbStrategyRoundRobin:
		// Increment rrCounter at most once per dial across all buckets (prevents +2 starvation).
		// Keep rrStart unsigned to avoid negative modulo panic on 32-bit targets after 2^31 dials.
		if !*rrInit {
			*rrStart = rrCounter.Add(1) - 1
			*rrInit = true
		}
		start := int(*rrStart % uint64(n))
		for i := range need {
			dst = append(dst, items[(start+i)%n])
		}
		return dst

	case lbStrategyDomainHash:
		// Top-K Rendezvous (HRW) selection with zero heap allocation.
		type scored struct {
			m     *lbMember
			score uint64
		}
		var top [8]scored
		topLen := 0
		for _, m := range items {
			sc := fnv1a64Rendezvous(hashKey, m.tag)
			if topLen < need {
				pos := topLen
				for pos > 0 && sc > top[pos-1].score {
					top[pos] = top[pos-1]
					pos--
				}
				top[pos] = scored{m: m, score: sc}
				topLen++
			} else if sc > top[need-1].score {
				pos := need - 1
				for pos > 0 && sc > top[pos-1].score {
					top[pos] = top[pos-1]
					pos--
				}
				top[pos] = scored{m: m, score: sc}
			}
		}
		for i := range topLen {
			dst = append(dst, top[i].m)
		}
		return dst

	default: // lbStrategyRandom: partial Fisher-Yates for only `need` elements
		var idxBuf [32]int
		var indices []int
		if n <= len(idxBuf) {
			indices = idxBuf[:n]
		} else {
			indices = make([]int, n)
		}
		for i := range n {
			indices[i] = i
		}
		for i := range need {
			j := i + rand.IntN(n-i)
			indices[i], indices[j] = indices[j], indices[i]
			dst = append(dst, items[indices[i]])
		}
		return dst
	}
}

func (lb *loadBalanceOutbound) pickCandidates(
	ctx context.Context,
	network string,
	destination M.Socksaddr,
	buf *[8]*lbMember,
) []*lbMember {
	pool := lb.activePool.Load()
	if pool == nil {
		pool = lb.rebuildActivePool()
	}
	isUDP := N.NetworkName(network) == N.NetworkUDP
	var primary, reserve []*lbMember
	if isUDP {
		primary = pool.udp
		reserve = pool.reserveUDP
	} else {
		primary = pool.tcp
		reserve = pool.reserveTCP
	}
	if len(primary) == 0 && len(reserve) == 0 {
		return nil
	}

	limit := 1 + lb.maxRetries
	if limit > len(buf) {
		limit = len(buf)
	}

	isDNS := false
	if ctx != nil {
		if dnsTag, ok := adapter.DNSTransportTagFromContext(ctx); ok && dnsTag != "" {
			isDNS = true
		}
	}
	domain := extractDomainFromContext(ctx, destination)
	preferFastest := isDNS || lb.matchesAffinity(domain)
	var hashKey string
	if !preferFastest && lb.strategy == lbStrategyDomainHash {
		hashKey = extractLBHashKey(domain, destination)
	}

	now := time.Now().UnixNano()
	var healthyBuf [32]*lbMember
	var cooledBuf [32]*lbMember
	healthy := healthyBuf[:0]
	cooled := cooledBuf[:0]
	for _, m := range primary {
		if m.isPassivelyHealthy(now) {
			healthy = append(healthy, m)
		} else {
			cooled = append(cooled, m)
		}
	}

	var resHealthyBuf [32]*lbMember
	resHealthy := resHealthyBuf[:0]
	reserveNeed := max(lb.maxNodes, limit) - len(healthy)
	if len(reserve) > 0 && reserveNeed > 0 {
		for _, m := range reserve {
			if m.isPassivelyHealthy(now) {
				resHealthy = append(resHealthy, m)
				if len(resHealthy) >= reserveNeed {
					break
				}
			}
		}
	}

	// Instant Top-N slot backfill: if primary members are in passive cooldown, promote the fastest
	// healthy reserve nodes into the active pool immediately (up to maxNodes) so LB concurrency
	// stays full without waiting for the next periodic probe tick.
	if lb.maxNodes > 0 && len(healthy) < lb.maxNodes && len(resHealthy) > 0 {
		need := lb.maxNodes - len(healthy)
		if need > len(resHealthy) {
			need = len(resHealthy)
		}
		healthy = append(healthy, resHealthy[:need]...)
		resHealthy = resHealthy[need:]
	}

	rrCounter := &lb.rrTCPCounter
	if isUDP {
		rrCounter = &lb.rrUDPCounter
	}

	out := buf[:0]
	var rrStart uint64
	var rrInit bool
	out = appendOrderedCandidates(out, healthy, limit, lb.strategy, &rrStart, &rrInit, rrCounter, hashKey, preferFastest)

	if len(out) < limit && len(resHealthy) > 0 {
		// Spillover retries to remaining reserve fastest-healthy nodes before touching cooled primary nodes.
		out = appendOrderedCandidates(out, resHealthy, limit, lb.strategy, &rrStart, &rrInit, rrCounter, hashKey, true)
	}

	if len(out) < limit && len(cooled) > 0 {
		// All active and reserve members are currently in passive cooldown; if previously
		// probe-failed members exist, kick off a rate-limited background refresh in parallel.
		if len(healthy) == 0 && len(resHealthy) == 0 && lb.hasExcludedFailedMembers() {
			lb.scheduleEmergencyRefresh()
		}
		out = appendOrderedCandidates(out, cooled, limit, lb.strategy, &rrStart, &rrInit, rrCounter, hashKey, true)
	}
	return out
}

func isSyncConnectOutbound(ob adapter.Outbound) bool {
	if ob == nil {
		return false
	}
	t := ob.Type()
	return t == C.TypeSOCKS || t == C.TypeHTTP
}

// isRemoteTargetRejection returns true when a SOCKS5 proxy itself responded cleanly with a
// destination-level rejection (0x02 ruleset / 0x05 connection refused). The connection may still
// retry another candidate, but the healthy proxy node must not be placed into passive cooldown.
func isRemoteTargetRejection(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "socks5: request rejected, code=2") ||
		strings.Contains(msg, "socks5: request rejected, code=5")
}

func (lb *loadBalanceOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	lb.Touch()
	var candBuf [8]*lbMember
	candidates := lb.pickCandidates(ctx, network, destination, &candBuf)
	if len(candidates) == 0 {
		return nil, E.New("load-balance[", lb.Tag(), "]: no member supports ", network)
	}

	var lastErr error
	for attempt, member := range candidates {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		target := resolveLBDialTarget(member.detour, network)
		if target == nil {
			member.markDialFailure(lb.failureCooldown, false)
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
			member.markDialSuccess()
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !isRemoteTargetRejection(err) {
			member.markDialFailure(lb.failureCooldown, isSyncConnectOutbound(target))
		}
		lastErr = E.Cause(err, "outbound/", target.Type(), "[", member.tag, "]")
		if lb.logger != nil && attempt+1 < len(candidates) {
			lb.logger.WarnContext(ctx, "outbound/load-balance[", lb.Tag(), "] ", member.tag, " failed (", err, "), retrying ", candidates[attempt+1].tag)
		}
	}
	lb.scheduleEmergencyRefresh()
	return nil, E.Cause(lastErr, "outbound/load-balance[", lb.Tag(), "] all ", len(candidates), " attempts failed")
}

func (lb *loadBalanceOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	lb.Touch()
	var candBuf [8]*lbMember
	candidates := lb.pickCandidates(ctx, N.NetworkUDP, destination, &candBuf)
	if len(candidates) == 0 {
		return nil, E.New("load-balance[", lb.Tag(), "]: no member supports udp")
	}

	var lastErr error
	for attempt, member := range candidates {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		target := resolveLBDialTarget(member.detour, N.NetworkUDP)
		if target == nil {
			member.markDialFailure(lb.failureCooldown, false)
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
			// Intentionally do NOT clear probeFailed or passive TCP cooldown here:
			// stateless UDP outbounds (e.g. Shadowsocks) return err == nil locally even when dead.
			return pc, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		member.markDialFailure(lb.failureCooldown, isSyncConnectOutbound(target))
		lastErr = E.Cause(err, "outbound/", target.Type(), "[", member.tag, "]")
		if lb.logger != nil && attempt+1 < len(candidates) {
			lb.logger.WarnContext(ctx, "outbound/load-balance[", lb.Tag(), "] ", member.tag, " udp failed (", err, "), retrying ", candidates[attempt+1].tag)
		}
	}
	lb.scheduleEmergencyRefresh()
	return nil, E.Cause(lastErr, "outbound/load-balance[", lb.Tag(), "] all ", len(candidates), " udp attempts failed")
}
