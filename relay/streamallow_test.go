// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"net/netip"
	"testing"
)

func TestParseStreamAllow(t *testing.T) {
	got, err := ParseStreamAllow("127.0.0.1:8080, [::1]:2222, [::ffff:127.0.0.1]:80")
	if err != nil || len(got) != 3 || got[0].String() != "127.0.0.1:8080" || got[1].String() != "[::1]:2222" || got[2].String() != "127.0.0.1:80" {
		t.Fatalf("parsed %v, %v", got, err)
	}
	for _, raw := range []string{"localhost:80", "127.0.0.1", "127.0.0.1:0", "0.0.0.0:80", "[::]:80", "224.0.0.1:80", "[fe80::1%eth0]:80", "127.0.0.1:80,"} {
		if _, err := ParseStreamAllow(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestStreamAllowOnlyExactTCPTargets(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ap := netip.MustParseAddrPort(ln.Addr().String())
	s := &Server{cfg: Config{StreamAllow: []netip.AddrPort{ap}}}
	for _, network := range []string{"tcp", "tcp4"} {
		c, err := s.dialTarget(network)(context.Background(), ap.String())
		if err != nil {
			t.Fatalf("explicit %s target %s refused: %v", network, ap, err)
		}
		c.Close()
	}
	for _, tc := range []struct{ network, address string }{
		{"tcp", netip.AddrPortFrom(ap.Addr(), ap.Port()%65535+1).String()},
		{"tcp", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), ap.Port()).String()},
		{"udp", ap.String()},
		{"udp4", ap.String()},
	} {
		if c, err := s.dialTarget(tc.network)(context.Background(), tc.address); err == nil {
			c.Close()
			t.Fatalf("allowed unlisted %s %s", tc.network, tc.address)
		}
	}
	mapped := netip.AddrPortFrom(netip.MustParseAddr("::ffff:127.0.0.1"), ap.Port())
	if !s.allowedStreamTarget("tcp6", mapped.String()) {
		t.Fatal("IPv4-mapped address did not match its IPv4 endpoint")
	}
}
