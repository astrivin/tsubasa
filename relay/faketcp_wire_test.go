// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

type watchedFakeTCPWire struct {
	wireConn
	closed atomic.Bool
}

func (w *watchedFakeTCPWire) Close() error {
	w.closed.Store(true)
	return w.wireConn.Close()
}

type countedFirewallRule struct{ closed *atomic.Int32 }

func (r countedFirewallRule) Close() error { r.closed.Add(1); return nil }

func TestFakeTCPShutdownClosesDrainingWiresAndDestinationRule(t *testing.T) {
	overUDP(t)
	dial := dialFakeTCPWire
	var wires []*watchedFakeTCPWire
	dialFakeTCPWire = func(addr *net.UDPAddr, wait time.Duration, isn uint32) (wireConn, error) {
		w, err := dial(addr, wait, isn)
		if err != nil {
			return nil, err
		}
		tracked := &watchedFakeTCPWire{wireConn: w}
		wires = append(wires, tracked)
		return tracked, nil
	}
	var opened, closed atomic.Int32
	holdFakeTCPFirewall = func(netip.AddrPort) (io.Closer, error) {
		opened.Add(1)
		return countedFirewallRule{closed: &closed}, nil
	}
	sctx, stopServer := context.WithCancel(context.Background())
	defer stopServer()
	cfg := probeCfg()
	cfg.Transport = "faketcp"
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, startEcho(sctx, t), cfg).Run(sctx)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	local := udpListen(t)
	defer local.Close()
	cli := NewClient(local, srvConn.LocalAddr().(*net.UDPAddr), cfg, 0)
	startWithin(t, ctx, cli)
	stoppedBeforeCleanup(t, cancel, cli)
	cli.hsMu.Lock()
	err := cli.handshake()
	cli.hsMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if opened.Load() != 1 || closed.Load() != 0 {
		t.Fatalf("reconnection changed the destination rule: %d acquired, %d released", opened.Load(), closed.Load())
	}
	cancel()
	<-cli.WireClosed()
	for i, w := range wires {
		if !w.closed.Load() {
			t.Errorf("wire %d remained open after WireClosed", i)
		}
	}
	if closed.Load() != 1 {
		t.Fatalf("the destination rule was released %d times at shutdown, want one", closed.Load())
	}
	cli.hsMu.Lock()
	err = cli.handshake()
	cli.hsMu.Unlock()
	if !errors.Is(err, net.ErrClosed) || len(wires) != 2 {
		t.Fatalf("a late reconnect reopened a stopped client: %v, %d wires", err, len(wires))
	}
}

func TestCalibratedMaxWire(t *testing.T) {
	const ov = fakeTCPWireOverhead
	cases := []struct {
		name       string
		cal        int
		calF, curF bool
		want       int
	}{
		{"udp->udp", 1400, false, false, 1400},
		{"udp-calibrated->faketcp", 1400, false, true, 1400 - ov}, // the dual-server auto-switch case
		{"faketcp->faketcp", 1388, true, true, 1388},              // no double trim
		{"faketcp-calibrated->udp", 1388, true, false, 1388 + ov}, // regain the headroom
	}
	for _, c := range cases {
		if got := calibratedMaxWire(c.cal, c.calF, c.curF); got != c.want {
			t.Errorf("%s: calibratedMaxWire(%d,%v,%v)=%d, want %d", c.name, c.cal, c.calF, c.curF, got, c.want)
		}
	}
}

func TestLinkConfigTrimsFakeTCPWireBudget(t *testing.T) {
	const base = 1452
	cases := []struct {
		transport string
		want      int
	}{
		{"", base},
		{"udp", base},
		{"auto", base},
		{"faketcp", base - fakeTCPWireOverhead},
	}
	for _, c := range cases {
		cfg := Config{Transport: c.transport, MaxWire: base}
		if got := cfg.linkConfig().MaxWire; got != c.want {
			t.Errorf("transport %q MaxWire = %d, want %d", c.transport, got, c.want)
		}
	}
}

func TestParseFakeTCPListenAddr(t *testing.T) {
	ap, err := parseFakeTCPListenAddr(":4500")
	if err != nil {
		t.Fatal(err)
	}
	if ap.String() != "0.0.0.0:4500" {
		t.Fatalf(":4500 parsed as %v", ap)
	}
	if ap, err := parseFakeTCPListenAddr("[::]:4500"); err != nil || !ap.Addr().Is6() {
		t.Fatalf("IPv6 listener: %v, %v", ap, err)
	}
	for _, addr := range []string{":0", "not-an-addr"} {
		if _, err := parseFakeTCPListenAddr(addr); err == nil {
			t.Fatalf("parseFakeTCPListenAddr(%q) should fail", addr)
		}
	}
}

func TestFakeTCPFurtherPathsOpenWithSNI(t *testing.T) {
	for _, mtu := range []int{1452, 1232} {
		t.Run(fmt.Sprint(mtu), func(t *testing.T) { fakeTCPFurtherPathsWithSNI(t, mtu) })
	}
}

func fakeTCPFurtherPathsWithSNI(t *testing.T, mtu int) {
	overUDP(t)
	cfg := lookCfg()
	cfg.Transport, cfg.Look, cfg.Paths = "faketcp", "tls", 3
	cfg.MaxWire = mtu
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvConn := udpListen(t)
	defer srvConn.Close()
	srvCfg := cfg
	srvCfg.Paths = 0
	srv := NewServer(srvConn, startEcho(ctx, t), srvCfg)
	go srv.Run(ctx)
	tap := newSocketTap(t, srvConn.LocalAddr().(*net.UDPAddr))
	local := udpListen(t)
	defer local.Close()
	cli := NewClient(local, tap.conn.LocalAddr().(*net.UDPAddr), cfg, 0)
	startWithin(t, ctx, cli)
	stoppedBeforeCleanup(t, cancel, cli)
	app, err := net.DialUDP("udp", nil, local.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	rig := &lookRig{client: cli, app: app}
	for i := 0; i < 10; i++ {
		if !rig.echo(t, bytes.Repeat([]byte{byte(i)}, 200+i*20)) {
			t.Fatal("no echo over the TLS-shaped paths")
		}
	}
	if n := len(cli.Paths()); n != 3 {
		t.Fatalf("%d paths, want 3", n)
	}
	if n := sessionCount(srv); n != 1 {
		t.Fatalf("the further path handshakes created %d sessions, want 1", n)
	}
	tap.mu.Lock()
	defer tap.mu.Unlock()
	if len(tap.flows) != 3 {
		t.Fatalf("%d flows, want 3", len(tap.flows))
	}
	for from, flow := range tap.flows {
		for _, flight := range [][][]byte{flow.up, flow.down} {
			for _, seg := range flight {
				if len(seg) > mtu-fakeTCPWireOverhead {
					t.Fatalf("flow %s has a %d-byte segment, payload budget is %d", from, len(seg), mtu-fakeTCPWireOverhead)
				}
			}
		}
		if len(flow.up) < 3 || len(flow.down) == 0 {
			t.Fatalf("flow %s did not complete its TLS handshake", from)
		}
		hello := append(append([]byte(nil), flow.up[0]...), flow.up[1]...)
		if !oneRecord(hello, 22) {
			t.Fatalf("flow %s did not start with a TLS ClientHello", from)
		}
		ch, _, err := mimic.ParseClientHello(hello[5:])
		if err != nil || ch.ServerName() != cfg.LookName {
			t.Fatalf("flow %s SNI: %v, %v", from, ch, err)
		}
		if flow.down[0][0] != 22 || flow.down[0][5] != 2 {
			t.Fatalf("flow %s did not receive a TLS ServerHello", from)
		}
	}
}

func TestFakeTCPFailedCandidateKeepsTheSession(t *testing.T) {
	overUDP(t)
	dial := dialFakeTCPWire
	var calls atomic.Int32
	dialFakeTCPWire = func(addr *net.UDPAddr, wait time.Duration, isn uint32) (wireConn, error) {
		if calls.Add(1) == 2 {
			return nil, errors.New("candidate path unavailable")
		}
		return dial(addr, wait, isn)
	}
	cfg := probeCfg()
	cfg.Transport, cfg.Paths = "faketcp", 3
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvConn := udpListen(t)
	defer srvConn.Close()
	srv := NewServer(srvConn, startEcho(ctx, t), cfg)
	go srv.Run(ctx)
	w, l, err := dialHandshake(srvConn.LocalAddr().(*net.UDPAddr), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if n := len(l.Paths()); n != 2 {
		t.Fatalf("%d paths remain after one candidate failed, want 2", n)
	}
	if sessionCount(srv) != 1 {
		t.Fatal("candidate failure lost the established session")
	}
}

func TestFakeTCPManualWindowUsesIPTotalLengths(t *testing.T) {
	win, err := ParseWindowIPTotal("340-560")
	if err != nil {
		t.Fatal(err)
	}
	for _, peer := range []*net.UDPAddr{{IP: net.ParseIP("192.0.2.1")}, {IP: net.ParseIP("2001:db8::1")}} {
		cfg := (Config{Transport: "faketcp", Win: win, MaxWire: 1452}).linkConfigFor(peer)
		p := sizing.Params{Overhead: 28, DataHdr: 3, FragHdr: 9, Win: cfg.Win, MaxWire: cfg.MaxWire, Policy: sizing.Auto}
		headers := 40
		if peer.IP.To4() == nil {
			headers = 60
		}
		for app := 1; app <= 2000; app++ {
			chunks, err := p.Plan(app)
			if err != nil {
				t.Fatal(err)
			}
			for _, chunk := range chunks {
				total := p.Wire(chunk.PadTo) + headers
				if total >= 340 && total <= 560 {
					t.Fatalf("application payload %d to %s emits IP total length %d inside the configured drop window", app, peer.IP, total)
				}
			}
		}
	}
}

func TestApplyCalibrationRecordsCurrentWireTransport(t *testing.T) {
	win := sizing.Window{Lo: 312, Hi: 532}

	explicit := &Client{cfg: Config{Transport: "faketcp"}}
	explicit.applyCalibration(win, 1388)
	if !explicit.calFakeTCP {
		t.Fatal("explicit transport=faketcp calibration should be recorded as fake-TCP")
	}

	autoUDP := &Client{cfg: Config{Transport: "auto"}}
	autoUDP.applyCalibration(win, 1400)
	if autoUDP.calFakeTCP {
		t.Fatal("transport=auto before switching should record calibration as UDP")
	}

	autoFake := &Client{cfg: Config{Transport: "auto"}}
	autoFake.useFakeTCP.Store(true)
	autoFake.applyCalibration(win, 1388)
	if !autoFake.calFakeTCP {
		t.Fatal("transport=auto after switching should record calibration as fake-TCP")
	}
}
