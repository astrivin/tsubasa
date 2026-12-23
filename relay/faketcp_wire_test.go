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
	"syscall"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/frame"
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
	dialFakeTCPWire = func(ctx context.Context, addr *net.UDPAddr, wait time.Duration, isn uint32) (wireConn, int, error) {
		w, mtu, err := dial(ctx, addr, wait, isn)
		if err != nil {
			return nil, 0, err
		}
		tracked := &watchedFakeTCPWire{wireConn: w}
		wires = append(wires, tracked)
		return tracked, mtu, nil
	}
	var opened, closed atomic.Int32
	holdFakeTCPFirewall = func(netip.AddrPort) (io.Closer, error) {
		opened.Add(1)
		return countedFirewallRule{closed: &closed}, nil
	}
	sctx, stopServer := context.WithCancel(context.Background())
	defer stopServer()
	cfg := probeCfg()
	cfg.Transport, cfg.Streams = "faketcp", true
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
	if !cli.StreamsAvailable() || !cli.DatagramsAvailable() {
		t.Fatal("live client did not negotiate streams and datagrams")
	}
	cancel()
	<-cli.WireClosed()
	if cli.StreamsAvailable() || cli.DatagramsAvailable() {
		t.Fatal("stopped client still advertises streams")
	}
	if _, err := cli.OpenStream("example.org:443"); !errors.Is(err, ErrNoStreams) {
		t.Fatalf("stream after shutdown: %v", err)
	}
	if _, err := cli.OpenUDP("example.org:443"); !errors.Is(err, ErrNoStreams) {
		t.Fatalf("datagram after shutdown: %v", err)
	}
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
	waitFor(t, func() bool { return len(cli.Paths()) == 3 })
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
	dialFakeTCPWire = func(ctx context.Context, addr *net.UDPAddr, wait time.Duration, isn uint32) (wireConn, int, error) {
		switch calls.Add(1) {
		case 2:
			return nil, 0, errors.New("candidate path unavailable")
		case 3:
			w, _, err := dial(ctx, addr, wait, isn)
			return w, 1280, err // connected but too small for this session
		}
		return dial(ctx, addr, wait, isn)
	}
	cfg := probeCfg()
	cfg.Transport, cfg.Paths = "faketcp", 4
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvConn := udpListen(t)
	defer srvConn.Close()
	srv := NewServer(srvConn, startEcho(ctx, t), cfg)
	go srv.Run(ctx)
	app := udpListen(t)
	defer app.Close()
	cli := NewClient(app, srvConn.LocalAddr().(*net.UDPAddr), cfg, 0)
	startWithin(t, ctx, cli)
	stoppedBeforeCleanup(t, cancel, cli)
	waitFor(t, func() bool { return calls.Load() == 4 && len(cli.Paths()) == 2 })
	if n := len(cli.Paths()); n != 2 {
		t.Fatalf("%d paths remain after two candidates failed, want 2", n)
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

// The new exit receives the handshake but never answers. Cancellation
// must unblock the switch holding hsMu before WireClosed can be signaled.
func TestFakeTCPShutdownDuringSwitch(t *testing.T) {
	overUDP(t)
	var closed atomic.Int32
	holdFakeTCPFirewall = func(netip.AddrPort) (io.Closer, error) {
		return countedFirewallRule{closed: &closed}, nil
	}
	cfg := probeCfg()
	cfg.Transport, cfg.Look, cfg.LookName = "faketcp", "tls", "example.org"
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv, silent, app := udpListen(t), udpListen(t), udpListen(t)
	defer srv.Close()
	defer silent.Close()
	defer app.Close()
	go NewServer(srv, startEcho(ctx, t), cfg).Run(ctx)
	cli := NewMultiClient(app, []*net.UDPAddr{srv.LocalAddr().(*net.UDPAddr), silent.LocalAddr().(*net.UDPAddr)}, cfg, 0)
	startWithin(t, ctx, cli)
	stoppedBeforeCleanup(t, cancel, cli)
	switched := make(chan error, 1)
	go func() { switched <- cli.SwitchTo(1) }()
	_ = silent.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := silent.ReadFromUDP(make([]byte, 2048)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-cli.WireClosed():
	case <-time.After(time.Second):
		t.Fatal("shutdown stuck behind the unanswered reconnect")
	}
	if err := <-switched; err == nil || closed.Load() != 2 {
		t.Fatalf("switch error %v, released %d of 2 rules", err, closed.Load())
	}
}

func TestFakeTCPShutdownDuringCandidateDials(t *testing.T) {
	overUDP(t)
	cfg := probeCfg()
	cfg.Transport, cfg.Paths = "faketcp", 4
	srvCfg := cfg
	srvCfg.Paths = 0
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv, app := udpListen(t), udpListen(t)
	defer srv.Close()
	defer app.Close()
	go NewServer(srv, startEcho(ctx, t), srvCfg).Run(ctx)
	dial := dialFakeTCPWire
	var calls, closed atomic.Int32
	holdFakeTCPFirewall = func(netip.AddrPort) (io.Closer, error) {
		return countedFirewallRule{closed: &closed}, nil
	}
	ready := make(chan struct{})
	var stopped atomic.Int32
	dialFakeTCPWire = func(ctx context.Context, addr *net.UDPAddr, wait time.Duration, isn uint32) (wireConn, int, error) {
		switch calls.Add(1) {
		case 1:
			return dial(ctx, addr, wait, isn)
		case 4:
			close(ready)
		}
		defer stopped.Add(1)
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-time.After(wait):
			return nil, 0, errors.New("candidate timed out")
		}
	}
	cli := NewClient(app, srv.LocalAddr().(*net.UDPAddr), cfg, 0)
	done := make(chan error, 1)
	go func() { done <- cli.Start(ctx) }()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatalf("candidates did not all start: %v", <-done)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		cancel()
		<-done
		t.Fatal("startup waited for candidate paths")
	}
	stoppedBeforeCleanup(t, cancel, cli)
	conn, err := net.DialUDP("udp", nil, app.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rig := &lookRig{client: cli, app: conn}
	if len(cli.Paths()) != 1 || !rig.echo(t, []byte("primary already usable")) {
		t.Fatal("primary could not carry traffic during candidate dials")
	}
	cancel()
	select {
	case <-cli.WireClosed():
		if closed.Load() != 1 || stopped.Load() != 3 {
			t.Fatalf("released %d rules and stopped %d candidate dials", closed.Load(), stopped.Load())
		}
	case <-time.After(time.Second):
		t.Fatal("candidate dials outlived cancellation")
	}
}

func TestFakeTCPShutdownDuringProbe(t *testing.T) {
	overUDP(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cfg := probeCfg()
	cfg.Transport = "auto"
	srv, app := udpListen(t), udpListen(t)
	defer srv.Close()
	defer app.Close()
	go NewServer(srv, startEcho(ctx, t), cfg).Run(ctx)
	cli := NewClient(app, srv.LocalAddr().(*net.UDPAddr), cfg, 0)
	probing := make(chan struct{})
	var calls atomic.Int32
	dialFakeTCPWire = func(ctx context.Context, _ *net.UDPAddr, wait time.Duration, _ uint32) (wireConn, int, error) {
		if calls.Add(1) == 1 {
			close(probing)
		}
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-time.After(wait):
			return nil, 0, errors.New("probe timed out")
		}
	}
	startWithin(t, ctx, cli)
	stoppedBeforeCleanup(t, cancel, cli)
	go cli.probeFakeTCP()
	select {
	case <-probing:
	case <-time.After(time.Second):
		t.Fatal("probe did not start")
	}
	cancel()
	select {
	case <-cli.WireClosed():
	case <-time.After(time.Second):
		t.Fatal("probe blocked wire cleanup")
	}
	cli.probeFakeTCP()
	if calls.Load() != 1 {
		t.Fatal("probe ran after shutdown")
	}
}

func TestFakeTCPRouteBudget(t *testing.T) {
	for _, tc := range []struct {
		ipv6                       bool
		config, route, wire, hello int
	}{
		{true, 1452, 1432, 1372, 1372},
		{true, 1452, 1280, 1220, 1220},
		{true, 1452, 1500, 1440, 1400},
		{false, 1452, 1500, 1440, 1400},
		{false, 1452, 1400, 1360, 1360},
		{true, 1360, 1432, 1348, 1348},
		{true, 1452, 0, 1440, 1220},
		{false, 1452, 0, 1440, 1400},
	} {
		cfg := Config{Transport: "faketcp", MaxWire: tc.config}
		wire, hello := fakeTCPBudget(cfg.linkConfig().MaxWire, tc.route, tc.ipv6)
		if wire != tc.wire || min(hello, mimic.TLSSegment) != tc.hello {
			t.Errorf("%+v: wire %d, handshake budget %d", tc, wire, hello)
		}
	}
}

// A smaller route must protect both directions before calibration runs.
// A new link gets a fresh limit even if an old calibration is replayed.
func TestFakeTCPRouteChange(t *testing.T) {
	overUDP(t)
	dial := dialFakeTCPWire
	var mtu atomic.Int32
	mtu.Store(1412) // IPv4 test transport, same payload as IPv6 MTU 1432
	dialFakeTCPWire = func(ctx context.Context, addr *net.UDPAddr, wait time.Duration, isn uint32) (wireConn, int, error) {
		w, _, err := dial(ctx, addr, wait, isn)
		return w, int(mtu.Load()), err
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	wire, app := udpListen(t), udpListen(t)
	defer wire.Close()
	defer app.Close()
	cfg := probeCfg()
	cfg.Transport, cfg.Look, cfg.LookName = "faketcp", "tls", "example.org"
	srv := NewServer(wire, startEcho(ctx, t), cfg)
	go srv.Run(ctx)
	cli := NewClient(app, wire.LocalAddr().(*net.UDPAddr), cfg, 0)
	startWithin(t, ctx, cli)
	stoppedBeforeCleanup(t, cancel, cli)
	check := func(want int) {
		t.Helper()
		cli.mu.Lock()
		l := cli.link
		cli.mu.Unlock()
		if got := l.MaxWire(); got != want {
			t.Fatalf("client wire %d, want %d", got, want)
		}
		waitFor(t, func() bool {
			srv.mu.Lock()
			defer srv.mu.Unlock()
			ss := srv.sessions[l.ID()]
			return ss != nil && ss.link.MaxWire() == want
		})
	}
	check(1372)
	cli.applyCalibration(sizing.Window{}, 1300)
	check(1300)
	cli.applyCalibration(sizing.Window{}, 1440)
	check(1372)
	for _, tc := range []struct{ route, want int }{{1500, 1440}, {1350, 1310}} {
		mtu.Store(int32(tc.route))
		cli.hsMu.Lock()
		err := cli.handshake()
		cli.hsMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		check(tc.want)
	}
}

func stoppedBeforeCleanup(t *testing.T, cancel context.CancelFunc, cli *Client) {
	t.Cleanup(func() {
		cancel()
		cli.Wait()
	})
}

func sessionCount(s *Server) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAutoSwitchBackReleasesFakeTCP(t *testing.T) {
	overUDP(t)
	var released atomic.Int32
	holdFakeTCPFirewall = func(netip.AddrPort) (io.Closer, error) {
		return countedFirewallRule{closed: &released}, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	wire, app := udpListen(t), udpListen(t)
	defer wire.Close()
	defer app.Close()
	cfg := probeCfg()
	cfg.Streams = true
	go NewServer(wire, startEcho(ctx, t), cfg).Run(ctx)
	cfg.Transport, cfg.UploadRate, cfg.DownloadRate = "auto", 20e6, 40e6
	c := NewClient(app, wire.LocalAddr().(*net.UDPAddr), cfg, 0)
	startWithin(t, ctx, c)
	stoppedBeforeCleanup(t, cancel, c)
	for _, fake := range []bool{true, false} {
		prev := c.currentLink()
		if !c.switchWire(fake) || c.currentWireFakeTCP() != fake || c.currentLink() == prev {
			t.Fatalf("failed to switch to fake TCP = %v", fake)
		}
	}
	cancel()
	<-c.WireClosed()
	if released.Load() != 1 {
		t.Fatalf("released %d rules", released.Load())
	}
}

func TestFakeTCPServerWireCeiling(t *testing.T) {
	overUDP(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	socket, app := udpListen(t), udpListen(t)
	defer socket.Close()
	defer app.Close()
	cfg := probeCfg()
	cfg.Transport = "faketcp"
	serverCfg := cfg
	serverCfg.MaxWire = 1232
	srv := NewServer(socket, startEcho(ctx, t), serverCfg)
	go srv.Run(ctx)
	cli := NewClient(app, socket.LocalAddr().(*net.UDPAddr), cfg, 0)
	startWithin(t, ctx, cli)
	stoppedBeforeCleanup(t, cancel, cli)
	l := cli.currentLink()
	for _, size := range []int{1100, 1440} {
		cli.applyCalibration(sizing.Window{}, size)
		waitFor(t, func() bool {
			srv.mu.Lock()
			defer srv.mu.Unlock()
			ss := srv.sessions[l.ID()]
			return ss != nil && ss.link.MaxWire() == min(size, 1220)
		})
	}
	// Keep the writes in memory. A size error on the first write must
	// not discard any of the remaining requests, in any shuffle order.
	specs := []frame.ProbeSpec{{Size: 128, Count: 2}, {Size: 1440, Count: 2}}
	for _, tc := range []struct {
		err  error
		want int
	}{{fmt.Errorf("write: %w", syscall.EMSGSIZE), 4}, {net.ErrClosed, 1}} {
		calls := 0
		sendProbes(l, 1, specs, func(w []byte) (int, error) {
			calls++
			if calls == 1 {
				return 0, tc.err
			}
			return len(w), nil
		})
		if calls != tc.want {
			t.Fatalf("after %v got %d writes, want %d", tc.err, calls, tc.want)
		}
	}
}

func TestFakeTCPReplacedSessionCancelsOnlyOldDials(t *testing.T) {
	overUDP(t)
	cfg := probeCfg()
	cfg.Transport, cfg.Paths = "faketcp", 2
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv, app := udpListen(t), udpListen(t)
	defer srv.Close()
	defer app.Close()
	go NewServer(srv, startEcho(ctx, t), cfg).Run(ctx)
	dial := dialFakeTCPWire
	pending, stopped := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	dialFakeTCPWire = func(ctx context.Context, addr *net.UDPAddr, wait time.Duration, isn uint32) (wireConn, int, error) {
		if calls.Add(1) == 2 {
			close(pending)
			<-ctx.Done()
			close(stopped)
			return nil, 0, ctx.Err()
		}
		return dial(ctx, addr, wait, isn)
	}
	cli := NewClient(app, srv.LocalAddr().(*net.UDPAddr), cfg, 0)
	startWithin(t, ctx, cli)
	stoppedBeforeCleanup(t, cancel, cli)
	select {
	case <-pending:
	case <-time.After(time.Second):
		t.Fatal("candidate dial did not start")
	}
	// As in failover, the dial context ends as soon as a winner is installed.
	cli.hsMu.Lock()
	dialCtx, endDial := context.WithCancel(ctx)
	d := cli.dialServer(dialCtx, 0)
	if d.err == nil {
		cli.install(d)
	}
	endDial()
	cli.hsMu.Unlock()
	if d.err != nil {
		t.Fatal(d.err)
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("retired session kept dialing")
	}
	waitFor(t, func() bool { return len(cli.Paths()) == 2 })
}
