// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net"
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
