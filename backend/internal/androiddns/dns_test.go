// SPDX-License-Identifier: MPL-2.0

package androiddns

import (
	"context"
	"net"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseAndNormalizeServers(t *testing.T) {
	got := ParseServerList("192.168.1.1, 127.0.0.1, ::1, 223.5.5.5:53, [2001:4860:4860::8888]:53, 192.168.1.1, invalid")
	want := []string{
		"192.168.1.1:53",
		"223.5.5.5:53",
		"[2001:4860:4860::8888]:53",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseServerList mismatch:\ngot:  %v\nwant: %v", got, want)
	}
}

func TestActiveServersPrefersSystemThenFallbacks(t *testing.T) {
	defer SetSystemServers(nil)
	SetSystemServers([]string{"10.0.0.1", "223.5.5.5"})
	got := ActiveServers()
	if len(got) < 4 {
		t.Fatalf("expected system + fallback servers, got %v", got)
	}
	if got[0] != "10.0.0.1:53" || got[1] != "223.5.5.5:53" {
		t.Fatalf("expected system DNS first, got %v", got)
	}
	seen := map[string]bool{}
	for _, s := range got {
		if seen[s] {
			t.Fatalf("duplicate DNS server %s in %v", s, got)
		}
		seen[s] = true
	}
}

// buildMinimalDNSAReply constructs a minimal valid DNS A response (93.184.216.34) echoing the query ID and question.
func buildMinimalDNSAReply(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	// Walk question section (QNAME + QTYPE + QCLASS).
	pos := 12
	for pos < len(query) {
		l := int(query[pos])
		pos++
		if l == 0 {
			break
		}
		pos += l
	}
	if pos+4 > len(query) {
		return nil
	}
	qEnd := pos + 4
	resp := make([]byte, 0, qEnd+16)
	resp = append(resp, query[0], query[1]) // Transaction ID
	resp = append(resp, 0x81, 0x80)         // Standard response, recursion available, no error
	resp = append(resp, 0x00, 0x01)         // QDCOUNT = 1
	resp = append(resp, 0x00, 0x01)         // ANCOUNT = 1
	resp = append(resp, 0x00, 0x00)         // NSCOUNT = 0
	resp = append(resp, 0x00, 0x00)         // ARCOUNT = 0
	resp = append(resp, query[12:qEnd]...)  // Echo question
	// Answer: pointer to offset 12 (0xc00c), TYPE A (1), CLASS IN (1), TTL 60, RDLENGTH 4, 93.184.216.34
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216, 34)
	return resp
}

func TestNewResolverFailsOverFromBlackholeUDPAndCoolsDown(t *testing.T) {
	defer SetSystemServers(nil)

	// Blackhole UDP socket: accepts packets and never responds (simulates stale Wi-Fi/5G DNS).
	deadPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead udp: %v", err)
	}
	defer deadPC.Close()
	var deadHits atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, err := deadPC.ReadFrom(buf); err != nil {
				return
			}
			deadHits.Add(1)
		}
	}()

	// Healthy UDP DNS responder.
	livePC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen live udp: %v", err)
	}
	defer livePC.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := livePC.ReadFrom(buf)
			if err != nil {
				return
			}
			if reply := buildMinimalDNSAReply(buf[:n]); len(reply) > 0 {
				_, _ = livePC.WriteTo(reply, addr)
			}
		}
	}()

	servers := []string{deadPC.LocalAddr().String(), livePC.LocalAddr().String()}
	SetSystemServers(nil) // Clear any previous cooldowns.
	res := newResolverWithBudget(func() []string { return servers }, 150*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := res.LookupIP(ctx, "ip4", "example.test.")
	if err != nil {
		t.Fatalf("expected failover lookup to succeed, got error: %v", err)
	}
	if len(ips) == 0 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("unexpected resolved IPs: %v", ips)
	}
	hitsAfterFirst := deadHits.Load()
	if hitsAfterFirst == 0 {
		t.Fatalf("expected dead primary server to be attempted first")
	}

	// Second lookup should bypass the cooled-down dead server immediately.
	start := time.Now()
	ips2, err := res.LookupIP(ctx, "ip4", "example2.test.")
	if err != nil {
		t.Fatalf("second lookup failed: %v", err)
	}
	if len(ips2) == 0 || ips2[0].String() != "93.184.216.34" {
		t.Fatalf("unexpected second lookup IPs: %v", ips2)
	}
	if deadHits.Load() != hitsAfterFirst {
		t.Fatalf("expected cooled-down dead server to be skipped on second lookup (hits %d -> %d)", hitsAfterFirst, deadHits.Load())
	}
	if elapsed := time.Since(start); elapsed > 120*time.Millisecond {
		t.Fatalf("expected fast cached-healthy lookup, took %v", elapsed)
	}

	// SetSystemServers must reset cooldowns so fresh network DNS is tried again.
	SetSystemServers([]string{"10.1.2.3"})
	mu.RLock()
	remainingCooldowns := len(failedUntil)
	mu.RUnlock()
	if remainingCooldowns != 0 {
		t.Fatalf("expected SetSystemServers to clear cooldown map, got %d entries", remainingCooldowns)
	}
}
