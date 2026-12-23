// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func TestFakeTCPDeclaresBudgetWithoutCalibration(t *testing.T) {
	for _, tc := range []struct{ conf, mtu, replay, want int }{
		{1360, 1432, 0, 1348},    // the configured ceiling wins
		{1452, 1432, 0, 1372},    // the route wins
		{1452, 1280, 1440, 1220}, // an older calibration cannot lift the new ceiling
		{1452, 1500, 1300, 1300},
		{1452, 1500, 0, 1440},
	} {
		a, b := streamLinks(t, crypto.CapStream)
		wire := streamTestWire{packets: make(chan []byte, 8)}
		peer := &net.UDPAddr{IP: net.IPv6loopback, Port: 3333}
		cfg := Config{Transport: "faketcp", MaxWire: tc.conf, wayOutOf: func(*net.UDPAddr) (net.IP, error) { return net.IPv6loopback, nil }}
		limit, _ := fakeTCPBudget(cfg.linkConfig().MaxWire, tc.mtu, true)
		if err := a.SetWindow(sizing.Window{}, limit); err != nil {
			t.Fatal(err)
		}
		a.CapWireSize()
		c := &Client{cfg: cfg, servers: []*net.UDPAddr{peer}, haveCalib: tc.replay != 0, calMaxW: tc.replay, calFakeTCP: true}
		c.install(dialed{link: a, tun: wire, addr: peer, fakeTCP: true})
		ev := wire.next(t, b, link.EventShapeCfg)
		if ev.MaxWire != tc.want || a.MaxWire() != tc.want {
			t.Fatalf("%+v: local=%d declared=%d", tc, a.MaxWire(), ev.MaxWire)
		}
	}
}

type sizeLimitedWire struct {
	streamTestWire
	limit int
}

func (w sizeLimitedWire) Write(b []byte) (int, error) {
	if len(b) > w.limit {
		return 0, fmt.Errorf("send: %w", syscall.EMSGSIZE)
	}
	return w.streamTestWire.Write(b)
}
func (w sizeLimitedWire) WriteToUDP(b []byte, _ *net.UDPAddr) (int, error) { return w.Write(b) }

func TestFakeTCPStreamMTURecovery(t *testing.T) {
	for _, tc := range []struct {
		ip        net.IP
		mtu, want int
	}{
		{net.IPv6loopback, 1432, 1372}, {net.IPv4(127, 0, 0, 1), 1400, 1360},
		{net.IPv6loopback, 0, 1220}, {net.IPv6loopback, 1500, 1220},
	} {
		for _, server := range []bool{false, true} {
			l, other := streamLinks(t, crypto.CapStream)
			peer := &net.UDPAddr{IP: tc.ip, Port: 3333}
			checks := 0
			cfg := Config{Transport: "faketcp", mtuOf: func(addr *net.UDPAddr) int {
				if !addr.IP.Equal(peer.IP) {
					t.Fatal("wrong route")
				}
				checks++
				return tc.mtu
			}}
			wire := sizeLimitedWire{streamTestWire{packets: make(chan []byte, 8)}, tc.want}
			var send func([]byte) error
			if server {
				s := &Server{cfg: cfg, conn: wire}
				ss := &serverSession{link: l, peer: peer}
				send = func(p []byte) error { return s.sendStream(ss, 5, p, false) }
			} else {
				c := &Client{cfg: cfg, link: l, tun: plainWire{c: wire}, servers: []*net.UDPAddr{peer}}
				cs := &clientStreams{token: 5, origin: l.ID()}
				send = func(p []byte) error { return c.sendStream(cs, p, false) }
			}
			if err := send([]byte{1}); err != nil || checks != 0 {
				t.Fatalf("small write: %v, checks %d", err, checks)
			}
			_ = wire.next(t, other, link.EventStream)
			if err := send(make([]byte, l.MaxStreamPayload())); !errors.Is(err, syscall.EMSGSIZE) {
				t.Fatalf("size error=%v", err)
			}
			if checks != 1 || l.MaxWire() != tc.want {
				t.Fatalf("server=%v mtu=%d checks=%d limit=%d", server, tc.mtu, checks, l.MaxWire())
			}
			for _, p := range l.Tell() {
				if _, err := wire.Write(p); err != nil {
					t.Fatal(err)
				}
			}
			if got := wire.next(t, other, link.EventShapeCfg).MaxWire; got != tc.want {
				t.Fatalf("announced %d", got)
			}
			if err := l.SetWindow(sizing.Window{}, 1440); err != nil || l.MaxWire() != tc.want {
				t.Fatal("calibration raised the route ceiling")
			}
			if err := send(make([]byte, l.MaxStreamPayload())); err != nil || checks != 1 {
				t.Fatalf("next send: %v checks=%d", err, checks)
			}
		}
	}
}

func TestFakeTCPMTURefreshBounded(t *testing.T) {
	l, _ := streamLinks(t, crypto.CapStream)
	calls := 0
	cfg := Config{mtuOf: func(*net.UDPAddr) int { calls++; return 1432 }}
	var r mtuRefresh
	for range 64 {
		r.shrink(&cfg, l, &net.UDPAddr{IP: net.IPv6loopback}, 1440)
	}
	if calls != 1 || l.MaxWire() != 1372 {
		t.Fatalf("lookups=%d size=%d", calls, l.MaxWire())
	}
	if l.LowerWireLimit(1452) || l.LowerWireLimit(1) || l.MaxWire() != 1372 {
		t.Fatal("invalid update changed ceiling")
	}
	fresh, _ := streamLinks(t, crypto.CapStream)
	if fresh.MaxWire() != 1440 {
		t.Fatal("a new session inherited the old ceiling")
	}
}
