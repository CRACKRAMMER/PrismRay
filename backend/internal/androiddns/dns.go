// SPDX-License-Identifier: MPL-2.0

package androiddns

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultServerCooldown = 30 * time.Second
	defaultPerServerWait  = 1200 * time.Millisecond
)

var defaultFallbackServers = []string{
	"223.5.5.5:53",
	"119.29.29.29:53",
	"8.8.8.8:53",
	"1.1.1.1:53",
}

var (
	mu            sync.RWMutex
	systemServers []string
	failedUntil   = map[string]time.Time{}
	installed     bool
)

// ParseServerList normalizes comma/whitespace separated IP or host:port DNS addresses.
func ParseServerList(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	return NormalizeServers(fields)
}

// NormalizeServers deduplicates and formats DNS addresses as host:port (skipping loopback).
func NormalizeServers(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			host = strings.Trim(s, "[]")
			port = "53"
		}
		ip := net.ParseIP(host)
		if ip == nil {
			continue
		}
		if ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		addr := net.JoinHostPort(ip.String(), port)
		if seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
	}
	return out
}

// SetSystemServers updates the live Android network DNS servers reported by ConnectivityManager
// and clears stale failure cooldowns so freshly switched Wi-Fi/cellular DNS is tried immediately.
func SetSystemServers(servers []string) []string {
	clean := NormalizeServers(servers)
	mu.Lock()
	systemServers = clean
	failedUntil = map[string]time.Time{}
	mu.Unlock()
	return clean
}

// ActiveServers returns the ordered DNS upstream list (live Android DNS first, then public fallbacks).
func ActiveServers() []string {
	mu.RLock()
	sys := append([]string(nil), systemServers...)
	mu.RUnlock()

	combined := make([]string, 0, len(sys)+len(defaultFallbackServers))
	seen := make(map[string]bool, len(sys)+len(defaultFallbackServers))
	for _, s := range sys {
		if !seen[s] {
			seen[s] = true
			combined = append(combined, s)
		}
	}
	for _, s := range defaultFallbackServers {
		if !seen[s] {
			seen[s] = true
			combined = append(combined, s)
		}
	}
	return combined
}

func markServerFailed(addr string, now time.Time) {
	if addr == "" {
		return
	}
	mu.Lock()
	failedUntil[addr] = now.Add(defaultServerCooldown)
	mu.Unlock()
}

func markServerHealthy(addr string) {
	if addr == "" {
		return
	}
	mu.Lock()
	delete(failedUntil, addr)
	mu.Unlock()
}

func prioritizeHealthyServers(servers []string, now time.Time) []string {
	if len(servers) <= 1 {
		return append([]string(nil), servers...)
	}
	mu.RLock()
	healthy := make([]string, 0, len(servers))
	degraded := make([]string, 0, len(servers))
	for _, addr := range servers {
		if until, bad := failedUntil[addr]; bad && now.Before(until) {
			degraded = append(degraded, addr)
		} else {
			healthy = append(healthy, addr)
		}
	}
	mu.RUnlock()
	return append(healthy, degraded...)
}

type failoverUDPConn struct {
	ctx             context.Context
	network         string
	servers         []string
	perServerBudget time.Duration

	mu            sync.Mutex
	idx           int
	conn          net.Conn
	lastQuery     []byte
	deadline      time.Time
	readDeadline  time.Time
	writeDeadline time.Time
	closed        bool
}

var (
	_ net.Conn       = (*failoverUDPConn)(nil)
	_ net.PacketConn = (*failoverUDPConn)(nil)
)

func newFailoverUDPConn(ctx context.Context, network string, servers []string, perServerBudget time.Duration) (*failoverUDPConn, error) {
	if perServerBudget <= 0 {
		perServerBudget = defaultPerServerWait
	}
	fc := &failoverUDPConn{
		ctx:             ctx,
		network:         network,
		servers:         servers,
		perServerBudget: perServerBudget,
	}
	if err := fc.dialCurrentLocked(); err != nil {
		return nil, err
	}
	return fc, nil
}

func (c *failoverUDPConn) dialCurrentLocked() error {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	var lastErr error
	for c.idx < len(c.servers) {
		addr := c.servers[c.idx]
		dialCtx, cancel := context.WithTimeout(c.ctx, 2*time.Second)
		d := &net.Dialer{Timeout: 2 * time.Second}
		conn, err := d.DialContext(dialCtx, c.network, addr)
		cancel()
		if err == nil {
			c.conn = conn
			return nil
		}
		markServerFailed(addr, time.Now())
		lastErr = err
		c.idx++
		if c.ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	return lastErr
}

func (c *failoverUDPConn) effectiveDeadlineLocked(specific time.Time) time.Time {
	var best time.Time
	if !specific.IsZero() {
		best = specific
	} else if !c.deadline.IsZero() {
		best = c.deadline
	}
	if ctxDL, ok := c.ctx.Deadline(); ok {
		if best.IsZero() || ctxDL.Before(best) {
			best = ctxDL
		}
	}
	return best
}

func (c *failoverUDPConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	c.lastQuery = append(c.lastQuery[:0], b...)
	var lastErr error
	for c.idx < len(c.servers) {
		if c.conn == nil {
			if err := c.dialCurrentLocked(); err != nil {
				return 0, err
			}
		}
		if dl := c.effectiveDeadlineLocked(c.writeDeadline); !dl.IsZero() {
			_ = c.conn.SetWriteDeadline(dl)
		}
		n, err := c.conn.Write(b)
		if err == nil {
			return n, nil
		}
		markServerFailed(c.servers[c.idx], time.Now())
		lastErr = err
		_ = c.conn.Close()
		c.conn = nil
		c.idx++
		if c.ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	return 0, lastErr
}

func (c *failoverUDPConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	overallDL := c.effectiveDeadlineLocked(c.readDeadline)
	var lastErr error
	for c.idx < len(c.servers) {
		if c.conn == nil {
			if err := c.dialCurrentLocked(); err != nil {
				return 0, err
			}
			if len(c.lastQuery) > 0 {
				if !overallDL.IsZero() {
					_ = c.conn.SetWriteDeadline(overallDL)
				}
				if _, wErr := c.conn.Write(c.lastQuery); wErr != nil {
					markServerFailed(c.servers[c.idx], time.Now())
					lastErr = wErr
					_ = c.conn.Close()
					c.conn = nil
					c.idx++
					continue
				}
			}
		}

		now := time.Now()
		readDL := overallDL
		if c.idx < len(c.servers)-1 {
			budgetDL := now.Add(c.perServerBudget)
			if readDL.IsZero() || budgetDL.Before(readDL) {
				readDL = budgetDL
			}
		} else if readDL.IsZero() {
			readDL = now.Add(2 * c.perServerBudget)
		}
		_ = c.conn.SetReadDeadline(readDL)

		n, err := c.conn.Read(b)
		if err == nil {
			markServerHealthy(c.servers[c.idx])
			return n, nil
		}

		markServerFailed(c.servers[c.idx], time.Now())
		lastErr = err
		_ = c.conn.Close()
		c.conn = nil
		c.idx++

		if c.ctx.Err() != nil {
			break
		}
		if !overallDL.IsZero() && !time.Now().Before(overallDL) {
			break
		}
		if c.idx >= len(c.servers) || len(c.lastQuery) == 0 {
			break
		}
	}
	if lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	return 0, lastErr
}

func (c *failoverUDPConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.conn != nil {
		err := c.conn.Close()
		c.conn = nil
		return err
	}
	return nil
}

func (c *failoverUDPConn) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn.LocalAddr()
	}
	return &net.UDPAddr{}
}

func (c *failoverUDPConn) RemoteAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn.RemoteAddr()
	}
	return &net.UDPAddr{}
}

func (c *failoverUDPConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	c.readDeadline = t
	c.writeDeadline = t
	return nil
}

func (c *failoverUDPConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = t
	return nil
}

func (c *failoverUDPConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeDeadline = t
	return nil
}

// ReadFrom satisfies net.PacketConn so Go's stdlib net.Resolver uses UDP packet framing
// (dnsPacketRoundTrip) rather than 2-byte length-prefixed TCP framing (dnsStreamRoundTrip).
func (c *failoverUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, c.RemoteAddr(), err
}

// WriteTo satisfies net.PacketConn by delegating to connected UDP Write with automatic failover.
func (c *failoverUDPConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.Write(p)
}

// NewResolver creates a pure-Go DNS resolver that avoids /etc/resolv.conf (absent on Android)
// and transparently fails over across DNS servers when UDP replies time out (e.g. stale Wi-Fi/5G DNS).
func NewResolver(serversFn func() []string) *net.Resolver {
	return newResolverWithBudget(serversFn, defaultPerServerWait)
}

func newResolverWithBudget(serversFn func() []string, perServerBudget time.Duration) *net.Resolver {
	if serversFn == nil {
		serversFn = ActiveServers
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			servers := serversFn()
			if len(servers) == 0 {
				servers = defaultFallbackServers
			}
			ordered := prioritizeHealthyServers(servers, time.Now())
			if strings.HasPrefix(network, "udp") {
				return newFailoverUDPConn(ctx, network, ordered, perServerBudget)
			}
			var lastErr error
			for _, addr := range ordered {
				dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				d := &net.Dialer{Timeout: 2 * time.Second}
				conn, err := d.DialContext(dialCtx, network, addr)
				cancel()
				if err == nil {
					markServerHealthy(addr)
					return conn, nil
				}
				markServerFailed(addr, time.Now())
				lastErr = err
				if ctx.Err() != nil {
					break
				}
			}
			if lastErr == nil {
				lastErr = context.DeadlineExceeded
			}
			return nil, lastErr
		},
	}
}

// InstallDefaultResolver replaces net.DefaultResolver for Android pure-Go builds where /etc/resolv.conf does not exist.
func InstallDefaultResolver() []string {
	if envDNS := strings.TrimSpace(os.Getenv("PRISMRAY_ANDROID_DNS")); envDNS != "" {
		SetSystemServers(ParseServerList(envDNS))
	}
	mu.Lock()
	defer mu.Unlock()
	if !installed {
		net.DefaultResolver = NewResolver(ActiveServers)
		installed = true
	}
	return append([]string(nil), systemServers...)
}
