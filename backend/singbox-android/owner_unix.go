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

// ownerSockClient queries Kotlin ProxyVpnService's owner.sock for the Android package owning a flow,
// reusing a persistent Unix domain socket connection with a short-lived bounded flow cache.
type ownerSockClient struct {
	sockPath string

	connMu sync.Mutex
	conn   net.Conn
	rdr    *bufio.Reader

	cacheMu sync.Mutex
	cache   map[ownerFlowKey]ownerFlowEntry
}

func newOwnerSockClient(sockPath string) *ownerSockClient {
	clean := strings.TrimSpace(sockPath)
	if clean == "" {
		return nil
	}
	return &ownerSockClient{
		sockPath: clean,
		cache:    make(map[ownerFlowKey]ownerFlowEntry),
	}
}

func (c *ownerSockClient) closeConnLocked() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.rdr = nil
	}
}

func (c *ownerSockClient) Close() {
	if c == nil {
		return
	}
	c.connMu.Lock()
	c.closeConnLocked()
	c.connMu.Unlock()
}

func (c *ownerSockClient) query(proto int, srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16) string {
	line := fmt.Sprintf("%d,%s,%d,%s,%d\n", proto, srcIP.String(), srcPort, dstIP.String(), dstPort)

	c.connMu.Lock()
	defer c.connMu.Unlock()

	for attempt := 0; attempt < 2; attempt++ {
		if c.conn == nil {
			conn, err := net.DialTimeout("unix", c.sockPath, 120*time.Millisecond)
			if err != nil {
				return ""
			}
			c.conn = conn
			c.rdr = bufio.NewReader(conn)
		}
		_ = c.conn.SetDeadline(time.Now().Add(150 * time.Millisecond))
		if _, err := c.conn.Write([]byte(line)); err != nil {
			c.closeConnLocked()
			continue
		}
		resp, err := c.rdr.ReadString('\n')
		if err != nil {
			c.closeConnLocked()
			if len(resp) == 0 {
				continue
			}
		}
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
	c.cacheMu.Unlock()

	pkg := c.query(proto, key.srcIP, srcPort, key.dstIP, dstPort)

	c.cacheMu.Lock()
	if len(c.cache) >= 1024 {
		for k, v := range c.cache {
			if now.After(v.expires) {
				delete(c.cache, k)
			}
		}
		if len(c.cache) >= 1024 {
			c.cache = make(map[ownerFlowKey]ownerFlowEntry)
		}
	}
	c.cache[key] = ownerFlowEntry{pkg: pkg, expires: now.Add(3 * time.Second)}
	c.cacheMu.Unlock()
	return pkg
}

// dupCloexecFD duplicates rawFD and marks the copy close-on-exec so NativeTun.Close()
// never closes the inherited PRISMRAY_TUN_FD across SIGHUP reloads.
func dupCloexecFD(rawFD int) (int, error) {
	dupFD, err := syscall.Dup(rawFD)
	if err != nil {
		return -1, err
	}
	syscall.CloseOnExec(dupFD)
	return dupFD, nil
}
