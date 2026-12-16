// SPDX-License-Identifier: MPL-2.0
//go:build unix

package main

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
)

func TestAndroidPlatformFindConnectionOwnerAndCache(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "owner.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix owner.sock: %v", err)
	}
	defer ln.Close()

	var queries atomic.Int32
	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					queries.Add(1)
					if strings.HasPrefix(line, "6,172.19.0.1,43210,1.1.1.1,443") {
						_, _ = c.Write([]byte("com.example.browser\n"))
					} else {
						_, _ = c.Write([]byte("\n"))
					}
				}
			}(conn)
		}
	}()

	p := newAndroidPlatformWithTun("", "", sockPath, -1)
	if !p.UsePlatformConnectionOwnerFinder() {
		t.Fatalf("expected UsePlatformConnectionOwnerFinder() == true when ownerPath is set")
	}
	if p.UsePlatformInterface() {
		t.Fatalf("expected UsePlatformInterface() == false when tunFD < 0")
	}

	req := &adapter.FindConnectionOwnerRequest{
		IpProtocol:         syscall.IPPROTO_TCP,
		SourceAddress:      "172.19.0.1",
		SourcePort:         43210,
		DestinationAddress: "1.1.1.1",
		DestinationPort:    443,
	}
	owner, err := p.FindConnectionOwner(req)
	if err != nil {
		t.Fatalf("FindConnectionOwner failed: %v", err)
	}
	if len(owner.AndroidPackageNames) != 1 || owner.AndroidPackageNames[0] != "com.example.browser" {
		t.Fatalf("unexpected ConnectionOwner: %+v", owner)
	}

	// Second lookup within cache TTL must be served without hitting owner.sock again.
	owner2, err := p.FindConnectionOwner(req)
	if err != nil {
		t.Fatalf("cached FindConnectionOwner failed: %v", err)
	}
	if len(owner2.AndroidPackageNames) != 1 || owner2.AndroidPackageNames[0] != "com.example.browser" {
		t.Fatalf("unexpected cached ConnectionOwner: %+v", owner2)
	}
	if got := queries.Load(); got != 1 {
		t.Fatalf("expected exactly 1 socket query due to flow cache, got %d", got)
	}

	// UDP port 53 DNS lookups are bypassed to avoid DNS latency.
	dnsOwner, err := p.FindConnectionOwner(&adapter.FindConnectionOwnerRequest{
		IpProtocol:         syscall.IPPROTO_UDP,
		SourceAddress:      "172.19.0.1",
		SourcePort:         53000,
		DestinationAddress: "172.19.0.2",
		DestinationPort:    53,
	})
	if err != nil || len(dnsOwner.AndroidPackageNames) != 0 {
		t.Fatalf("expected empty owner for UDP:53, got owner=%+v err=%v", dnsOwner, err)
	}
	if got := queries.Load(); got != 1 {
		t.Fatalf("expected UDP:53 to skip owner.sock, got %d queries", got)
	}
}

func TestAndroidPlatformOpenInterfaceDupsTunFD(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()

	p := newAndroidPlatformWithTun("", "", "", int(r.Fd()))
	if !p.UsePlatformInterface() {
		t.Fatalf("expected UsePlatformInterface() == true when tunFD >= 0")
	}

	opts := &tun.Options{
		MTU: 8500,
	}
	iface, err := p.OpenInterface(opts, option.TunPlatformOptions{})
	if err != nil {
		t.Fatalf("OpenInterface failed: %v", err)
	}
	if opts.Name != "tun0" {
		t.Fatalf("expected default name tun0, got %q", opts.Name)
	}
	if err := iface.Close(); err != nil {
		t.Fatalf("iface.Close failed: %v", err)
	}

	// Original FD must remain open after iface.Close() so SIGHUP reloads keep working.
	if _, statErr := r.Stat(); statErr != nil {
		t.Fatalf("original FD was closed by iface.Close(): %v", statErr)
	}
}
