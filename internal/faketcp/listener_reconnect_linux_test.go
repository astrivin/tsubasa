// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package faketcp

import (
	"net/netip"
	"testing"
	"time"
)

// A port reserved without listen has no TIME_WAIT after Close. The kernel (or
// a NAT) can reuse it while the listener still remembers the reset old flow.
func TestListenerReopensResetPeer(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		name := "IPv4"
		if ipv6 {
			name = "IPv6"
		}
		t.Run(name, func(t *testing.T) {
			l, first, from, local := listenerPeer(t, ipv6)
			old := l.peers[from].ep
			l.onPacket(from, local, first.Reset())
			if old.st != stateClosed {
				t.Fatal("first flow did not reset")
			}
			next := newEndpoint(from.Addr(), from.Port(), local, 443, 2000, false)
			l.onPacket(from, local, next.Open())
			current := l.peers[from].ep
			if current == old || current.st != stateSynRcvd {
				t.Fatalf("new SYN left reused port on old peer: same=%v state=%v", current == old, current.st)
			}
			synack, _ := current.OnPacket(next.Open())
			ack, _ := next.OnPacket(synack[0])
			l.onPacket(from, local, ack[0])
			l.onPacket(from, local, next.Seal([]byte("reconnected")))
			select {
			case item := <-l.s.recvCh:
				if string(item.data) != "reconnected" {
					t.Fatalf("new flow payload = %q", item.data)
				}
			default:
				t.Fatal("new flow did not deliver data")
			}
		})
	}
}

func TestListenerKeepsPeerOnInvalidReset(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		l, first, from, local := listenerPeer(t, ipv6)
		old := l.peers[from]
		bad := buildPacket(segment{
			srcIP: from.Addr(), dstIP: local, srcPort: from.Port(), dstPort: 443,
			seq: first.sndSeq + 1<<30, flags: flagRST,
		})
		l.onPacket(from, local, bad)
		// Nor should a stray SYN replace a flow that is still established.
		l.onPacket(from, local, newEndpoint(from.Addr(), from.Port(), local, 443, 2000, false).Open())
		if l.peers[from] != old || !old.ep.Established() {
			t.Fatalf("IPv6=%v: invalid reset or stray SYN evicted the established flow", ipv6)
		}
	}
}

func TestListenerReusedPortRechecksAdmission(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		l, first, from, local := listenerPeer(t, ipv6)
		l.onPacket(from, local, first.Reset())
		checked, refused := 0, 0
		l.Admit(func(uint32, netip.AddrPort) bool { checked++; return false }, func([]byte) { refused++ })
		l.onPacket(from, local, newEndpoint(from.Addr(), from.Port(), local, 443, 2000, false).Open())
		if checked != 1 || refused != 1 || l.peers[from] != nil {
			t.Fatalf("IPv6=%v: reused port bypassed admission: checked=%d refused=%d peer=%v", ipv6, checked, refused, l.peers[from])
		}
	}
}

func listenerPeer(t *testing.T, ipv6 bool) (*Listener, *Endpoint, netip.AddrPort, netip.Addr) {
	t.Helper()
	local, remote := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	if ipv6 {
		local, remote = netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	}
	from := netip.AddrPortFrom(remote, 40000)
	l := &Listener{
		// Replies are irrelevant here: send on -1 fails without needing a raw
		// socket, and the state machine still produces its normal reply.
		s:         &rawSock{fd: -1, closed: make(chan struct{}), recvCh: make(chan recvItem, 1)},
		peers:     make(map[netip.AddrPort]*trackedPeer),
		strangers: make(map[netip.AddrPort]time.Time),
	}
	first := newEndpoint(remote, from.Port(), local, 443, 1000, false)
	l.onPacket(from, local, first.Open())
	old := l.peers[from].ep
	synack, _ := old.OnPacket(first.Open())
	ack, _ := first.OnPacket(synack[0])
	l.onPacket(from, local, ack[0])
	if !old.Established() {
		t.Fatal("first flow did not establish")
	}
	return l, first, from, local
}

func TestListenerNormalCloseAndReuse(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		l, first, from, local := listenerPeer(t, ipv6)
		fin := first.finish()
		l.onPacket(from, local, fin)
		if l.peers[from] != nil || first.Established() || first.finish() != nil {
			t.Fatal("normal close did not release the flow exactly once")
		}
	}
}

func TestListenerReusesPortAfterLostClose(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		l, first, from, local := listenerPeer(t, ipv6)
		old := l.peers[from]
		newClient := newEndpoint(from.Addr(), from.Port(), local, 443, 2000, false)
		l.onPacket(from, local, newClient.Open())
		next := old.pending
		l.onPacket(from, local, newClient.Open())
		if next == nil || old.pending != next || l.peers[from] != old {
			t.Fatal("pending handshake must leave the old flow in place")
		}
		l.onPacket(from, local, first.Seal([]byte("still live")))
		if len(l.s.recvCh) != 1 || l.peers[from] != old {
			t.Fatal("old flow interrupted")
		}
		synack, _ := next.ep.OnPacket(newClient.Open())
		ack, _ := newClient.OnPacket(synack[0])
		l.onPacket(from, local, ack[0])
		l.onPacket(from, local, first.finish())
		if l.peers[from] != next || !next.ep.Established() {
			t.Fatal("replacement failed or stale close evicted it")
		}
	}
}

func TestListenerExpiresReusedPortBeforeSweep(t *testing.T) {
	l, _, from, local := listenerPeer(t, false)
	old := l.peers[from]
	l.lastSweep = time.Now()
	old.lastSeen = l.lastSweep.Add(-peerTTL)
	next := newEndpoint(from.Addr(), from.Port(), local, 443, 2000, false)
	l.onPacket(from, local, next.Open())
	if l.peers[from] == old || l.peers[from] == nil {
		t.Fatal("expired entry kept the port")
	}
}
