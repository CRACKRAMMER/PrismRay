// SPDX-License-Identifier: MPL-2.0
//go:build unix

package main

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	ownerSockMaxIdleConns   = 4
	ownerCacheMaxEntries    = 1024
	ownerCachePositiveTTL   = 3 * time.Second
	ownerCacheNegativeTTL   = 250 * time.Millisecond
)

type ownerFlowKey struct {
	proto   int
	srcIP   netip.Addr
	srcPort uint16
	dstIP   netip.Addr
	dstPort uint16
}

type ownerFlowEntry struct {
	pkg     string
	expires time.Time
}

type ownerPooledConn struct {
	conn net.Conn
	rdr  *bufio.Reader
}

type ownerInflightCall struct {
	done chan struct{}
	pkg  string
}

// ownerSockClient queries Kotlin ProxyVpnService's owner.sock for the Android package owning a flow,
// reusing a small pool of persistent Unix domain socket connections with singleflight deduplication
// and a bounded TTL flow cache.
type ownerSockClient struct {
	sockPath string

	poolMu    sync.Mutex
	idleConns []*ownerPooledConn
	closed    bool

	cacheMu  sync.Mutex
	cache    map[ownerFlowKey]ownerFlowEntry
	inflight map[ownerFlowKey]*ownerInflightCall
}

func newOwnerSockClient(sockPath string) *ownerSockClient {
	clean := strings.TrimSpace(sockPath)
	if clean == "" {
		return nil
	}
	return &ownerSockClient{
		sockPath: clean,
		cache:    make(map[ownerFlowKey]ownerFlowEntry),
		inflight: make(map[ownerFlowKey]*ownerInflightCall),
	}
}

func (c *ownerSockClient) Close() {
	if c == nil {
		return
	}
	c.poolMu.Lock()
	c.closed = true
	conns := c.idleConns
	c.idleConns = nil
	c.poolMu.Unlock()
	for _, pc := range conns {
		if pc != nil && pc.conn != nil {
			_ = pc.conn.Close()
		}
	}
}

func (c *ownerSockClient) borrowConn() (*ownerPooledConn, bool) {
	c.poolMu.Lock()
	defer c.poolMu.Unlock()
	if c.closed {
		return nil, false
	}
	n := len(c.idleConns)
	if n == 0 {
		return nil, true
	}
	pc := c.idleConns[n-1]
	c.idleConns[n-1] = nil
	c.idleConns = c.idleConns[:n-1]
	return pc, true
}

func (c *ownerSockClient) releaseConn(pc *ownerPooledConn) {
	if pc == nil || pc.conn == nil {
		return
	}
	c.poolMu.Lock()
	if c.closed || len(c.idleConns) >= ownerSockMaxIdleConns {
		c.poolMu.Unlock()
		_ = pc.conn.Close()
		return
	}
	c.idleConns = append(c.idleConns, pc)
	c.poolMu.Unlock()
}

func (c *ownerSockClient) query(proto int, srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16) string {
	line := fmt.Sprintf("%d,%s,%d,%s,%d\n", proto, srcIP.String(), srcPort, dstIP.String(), dstPort)

	for attempt := 0; attempt < 2; attempt++ {
		var pc *ownerPooledConn
		if attempt == 0 {
			var open bool
			pc, open = c.borrowConn()
			if !open {
				return ""
			}
		} else {
			c.poolMu.Lock()
			closed := c.closed
			c.poolMu.Unlock()
			if closed {
				return ""
			}
		}
		if pc == nil {
			conn, err := net.DialTimeout("unix", c.sockPath, 120*time.Millisecond)
			if err != nil {
				return ""
			}
			pc = &ownerPooledConn{
				conn: conn,
				rdr:  bufio.NewReader(conn),
			}
		}
		_ = pc.conn.SetDeadline(time.Now().Add(150 * time.Millisecond))
		if _, err := pc.conn.Write([]byte(line)); err != nil {
			_ = pc.conn.Close()
			continue
		}
		resp, err := pc.rdr.ReadString('\n')
		if err != nil {
			_ = pc.conn.Close()
			if len(resp) == 0 {
				continue
			}
			return strings.TrimSpace(resp)
		}
		c.releaseConn(pc)
		return strings.TrimSpace(resp)
	}
	return ""
}

func (c *ownerSockClient) LookupCached(proto int, srcAddr string, srcPort uint16, dstAddr string, dstPort uint16) string {
	if c == nil {
		return ""
	}
	srcIP, err := netip.ParseAddr(strings.TrimSpace(srcAddr))
	if err != nil {
		return ""
	}
	dstIP, err := netip.ParseAddr(strings.TrimSpace(dstAddr))
	if err != nil {
		return ""
	}
	key := ownerFlowKey{
		proto:   proto,
		srcIP:   srcIP.Unmap(),
		srcPort: srcPort,
		dstIP:   dstIP.Unmap(),
		dstPort: dstPort,
	}
	now := time.Now()

	c.cacheMu.Lock()
	if entry, ok := c.cache[key]; ok && now.Before(entry.expires) {
		c.cacheMu.Unlock()
		return entry.pkg
	}
	if call, inProgress := c.inflight[key]; inProgress {
		c.cacheMu.Unlock()
		<-call.done
		return call.pkg
	}
	call := &ownerInflightCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.cacheMu.Unlock()

	pkg := c.query(proto, key.srcIP, srcPort, key.dstIP, dstPort)
	call.pkg = pkg
	close(call.done)

	doneAt := time.Now()
	ttl := ownerCachePositiveTTL
	if pkg == "" {
		ttl = ownerCacheNegativeTTL
	}

	c.cacheMu.Lock()
	delete(c.inflight, key)
	if len(c.cache) >= ownerCacheMaxEntries {
		for k, v := range c.cache {
			if doneAt.After(v.expires) {
				delete(c.cache, k)
			}
		}
		// Partial eviction instead of wiping the entire hot cache.
		if len(c.cache) >= ownerCacheMaxEntries {
			target := ownerCacheMaxEntries / 2
			for k := range c.cache {
				delete(c.cache, k)
				if len(c.cache) <= target {
					break
				}
			}
		}
	}
	c.cache[key] = ownerFlowEntry{pkg: pkg, expires: doneAt.Add(ttl)}
	c.cacheMu.Unlock()
	return pkg
}

// dupCloexecFD duplicates rawFD and atomically marks the copy close-on-exec under ForkLock
// so NativeTun.Close() never closes the inherited PRISMRAY_TUN_FD across SIGHUP reloads.
func dupCloexecFD(rawFD int) (int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	dupFD, err := syscall.Dup(rawFD)
	if err != nil {
		return -1, err
	}
	syscall.CloseOnExec(dupFD)
	return dupFD, nil
}
