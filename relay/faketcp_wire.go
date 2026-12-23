// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/faketcp"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
	"github.com/AFK-in-RL/tsubasa/internal/sitestack"
	"github.com/AFK-in-RL/tsubasa/link"
)

// This file plugs the fake-TCP wire (internal/faketcp) into the relay's UDP-style
// datagram path: a client dials it as a wireConn, a server adapts its per-peer
// listener to the packetWire the Server reads/writes. The transport is selected by
// Config.Transport == "faketcp"; everything above (FEC, window shaping, the
// resequencer) is unchanged — fake-TCP only changes how a datagram reaches the wire.

// fakeTCPWireOverhead is TCP's extra framing over UDP: 20 - 8 bytes for either
// IP family. Trimming MaxWire by this keeps the same path MTU budget.
const fakeTCPWireOverhead = 12

func (c Config) linkConfig() Config {
	if c.Transport == "faketcp" {
		c.MaxWire -= fakeTCPWireOverhead
		c = c.trimWindow(fakeTCPWireOverhead)
	}
	return c
}

// A configured window is entered as IPv4 IP-total lengths. Convert it for the
// actual outer headers once; calibrated windows are already payload lengths.
func (c Config) trimWindow(overhead int) Config {
	if c.Win.Hi > 0 && c.Win.Hi >= c.Win.Lo {
		c.Win.Lo = max(0, c.Win.Lo-overhead)
		c.Win.Hi = max(0, c.Win.Hi-overhead)
	}
	return c
}

func (c Config) linkConfigFor(peer *net.UDPAddr) Config {
	c = c.linkConfig()
	if c.Transport == "faketcp" && peer.IP.To4() == nil {
		c = c.trimWindow(20) // IPv6's fixed header is 20 bytes longer
	}
	return c
}

// calibratedMaxWire adjusts a calibration result (measured on calFakeTCP's wire)
// for the wire the fresh session actually uses, so the datagram stays within the
// path MTU after a transport switch. Without this, a UDP-measured calMaxW replayed
// onto a fake-TCP session is 12 B too large (fragments on a tight MTU), and a
// fake-TCP-measured one replayed onto UDP needlessly wastes 12 B.
func calibratedMaxWire(calMaxW int, calFakeTCP, curFakeTCP bool) int {
	w := calMaxW
	if calFakeTCP {
		w += fakeTCPWireOverhead // undo the trim baked into the fake-TCP measurement
	}
	if curFakeTCP {
		w -= fakeTCPWireOverhead // re-apply it for this session's fake-TCP wire
	}
	return w
}

func randU32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("faketcp: random bytes: " + err.Error())
	}
	return binary.BigEndian.Uint32(b[:])
}
func toAddrPort(a *net.UDPAddr) netip.AddrPort {
	return unmapped(a.AddrPort())
}

func toUDPAddr(ap netip.AddrPort) *net.UDPAddr {
	return net.UDPAddrFromAddrPort(ap)
}

// dialFakeTCPWire is dialFakeTCP: a variable, so that a test can give a wire of
// its own where raw sockets are not to be had.
var dialFakeTCPWire = dialFakeTCP

var holdFakeTCPFirewall = faketcp.HoldClientFirewall

// holdFakeTCPFirewall keeps the destination's rule while this client lives, so
// closing one path or reconnecting never removes another flow's RST protection.
func (c *Client) holdFakeTCPFirewall(server *net.UDPAddr) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	addr := toAddrPort(server)
	if c.firewall[addr] != nil {
		return nil
	}
	rule, err := holdFakeTCPFirewall(addr)
	if err != nil {
		return err
	}
	if c.firewall == nil {
		c.firewall = make(map[netip.AddrPort]io.Closer)
	}
	c.firewall[addr] = rule
	return nil
}

func (c *Client) closeFakeTCPFirewall() {
	c.mu.Lock()
	rules := c.firewall
	c.firewall = nil
	c.mu.Unlock()
	for _, rule := range rules {
		if err := rule.Close(); err != nil {
			c.cfg.notef("faketcp: remove firewall rule: %v", err)
		}
	}
}

// dialFakeTCP brings up a client fake-TCP wire from the route's source IP and a
// source port reserved by the kernel; isn is from Config.synISN.
func dialFakeTCP(ctx context.Context, server *net.UDPAddr, timeout time.Duration, isn uint32) (wireConn, int, error) {
	probe, err := (&net.Dialer{}).DialContext(ctx, "udp", server.String()) // no packet sent; just resolves the source IP
	if err != nil {
		return nil, 0, fmt.Errorf("faketcp: route to %v: %w", server, err)
	}
	local := probe.LocalAddr().(*net.UDPAddr)
	mtu := routeMTU(probe.(*net.UDPConn))
	_ = probe.Close()
	lip, ok := netip.AddrFromSlice(local.IP)
	if !ok {
		return nil, 0, fmt.Errorf("faketcp: bad local ip %v", local.IP)
	}
	w, err := faketcp.DialContext(ctx, lip.Unmap(), 0, toAddrPort(server), isn, timeout)
	return w, mtu, err
}

// maxWire already excludes the 12 extra bytes of TCP over UDP. The kernel
// reports a full IP packet. With no IPv6 route information, only the TLS
// handshake falls back to the minimum; calibration can still use larger data.
func fakeTCPBudget(maxWire, mtu int, ipv6 bool) (wire, hello int) {
	if mtu <= 0 {
		if ipv6 {
			return maxWire, min(maxWire, mimic.MinTLSSegment)
		}
		return maxWire, maxWire
	}
	headers := 20 + 20 // IP and TCP, no options on data segments
	if ipv6 {
		headers = 40 + 20
	}
	wire = min(maxWire, mtu-headers)
	return wire, wire
}

// All streams of a session share the same route. Only a failed data write
// triggers a lookup, at most once per second even on a busy connection.
type mtuRefresh struct{ last atomic.Int64 }

func (r *mtuRefresh) shrink(cfg *Config, l *link.Link, peer *net.UDPAddr, failed int) {
	now, last := time.Now().UnixNano(), r.last.Load()
	if peer == nil || (now >= last && now-last < int64(time.Second)) || !r.last.CompareAndSwap(last, now) {
		return
	}
	var mtu int
	if cfg.mtuOf != nil {
		mtu = cfg.mtuOf(peer)
	} else if sock, err := cfg.dialUDP(peer); err == nil {
		mtu = routeMTU(sock) // route lookup only, no datagram sent
		_ = sock.Close()
	}
	limit, _ := fakeTCPBudget(l.MaxWire(), mtu, peer.IP.To4() == nil)
	if mtu <= 0 || limit >= failed {
		// The route cache may still report the old MTU. Try the IPv6
		// minimum once, without guessing ever smaller sizes.
		limit = mimic.MinTLSSegment
	}
	if limit < failed && l.LowerWireLimit(limit) {
		l.AskShape(l.Params().Win, limit)
		cfg.logf("faketcp: message too long, route MTU %d, reduced wire limit to %d", mtu, limit)
	}
}

// fakeTCPPaths owns the candidate dials for one installed session. A
// different session can take over while these handshakes are still pending.
type fakeTCPPaths struct {
	*multiWire
	cancel context.CancelFunc
	dials  sync.WaitGroup
}

func (m *fakeTCPPaths) Close() error {
	m.cancel()
	m.dials.Wait()
	return m.multiWire.Close()
}

// Start with the primary flow alone. Each further path becomes eligible for
// traffic only after the wire (including any TLS handshake) is ready.
func startFakeTCPPaths(parent context.Context, first wireConn, addr *net.UDPAddr, cfg Config, obf *obfs.Obfuscator, l *link.Link) *fakeTCPPaths {
	ctx, cancel := context.WithCancel(parent)
	m := &fakeTCPPaths{multiWire: newMultiWire(first, nil), cancel: cancel}
	m.fan() // transfer the primary reader before the client starts reading
	l.Carry(1)
	cfg.Transport, cfg.MaxWire = "faketcp", l.MaxWire()
	for i := 1; i < cfg.paths(); i++ {
		path := uint8(i)
		m.dials.Go(func() {
			w, mtu, err := dialFakeTCPWire(ctx, addr, 5*time.Second, cfg.synISN(time.Now()))
			wire, hello := fakeTCPBudget(cfg.MaxWire, mtu, addr.IP.To4() == nil)
			if err == nil && wire < cfg.MaxWire {
				err = fmt.Errorf("route MTU %d permits %d bytes, session needs %d", mtu, wire, cfg.MaxWire)
			}
			if err == nil && cfg.lookSegments() {
				pathCfg := cfg
				pathCfg.MaxWire = hello
				stop := context.AfterFunc(ctx, func() { _ = w.Close() })
				_, _, err = segmentHandshake(w, pathCfg, &crypto.PathJoin{SID: l.ID(), Path: path}, 2*l.HandshakeRTT()+lookResend)
				stop()
			}
			if err != nil || ctx.Err() != nil {
				if w != nil {
					_ = w.Close()
				}
				if ctx.Err() == nil {
					cfg.logf("session %d: fake-TCP path %d unavailable: %v", l.ID(), path, err)
				}
				return
			}
			_ = w.SetReadDeadline(time.Time{})
			if m.set(path, wrapWire(w, cfg, obf)) {
				l.OpenPathAt(path)
			}
		})
	}
	return m
}

// faketcpServerConn adapts a faketcp.WirePacketConn (netip.AddrPort-addressed) to
// the packetWire the Server uses (*net.UDPAddr-addressed).
type faketcpServerConn struct {
	l           faketcp.WirePacketConn
	localIP     netip.Addr
	first, last int // the ports it listens on
}

// ports is the ports the listener takes flows on, as a server tells a client.
func (f *faketcpServerConn) ports() []uint16 {
	out := make([]uint16, 0, f.last-f.first+1)
	for p := f.first; p <= f.last; p++ {
		out = append(out, uint16(p))
	}
	return out
}

func (f *faketcpServerConn) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n, ap, err := f.l.ReadFrom(b)
	if err != nil {
		return n, nil, err
	}
	return n, toUDPAddr(ap), nil
}

func (f *faketcpServerConn) WriteToUDP(b []byte, a *net.UDPAddr) (int, error) {
	return f.l.WriteTo(b, toAddrPort(a))
}

func (f *faketcpServerConn) SetReadDeadline(t time.Time) error { return f.l.SetReadDeadline(t) }
func (f *faketcpServerConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: f.localIP.AsSlice(), Port: f.first}
}
func (f *faketcpServerConn) Close() error { return f.l.Close() }

// toSite hands a stranger's fake-TCP packets, under a look, to a stack made at
// the first of them that answers as the site would and carries the flow there
// (sitestack), its packets marked as a Linux server's (faketcp.LinuxLook).
func (s *Server) toSite(ft *faketcpServerConn) func([]byte) {
	return func(raw []byte) {
		s.siteMu.Lock()
		if s.site == nil && !s.siteDone {
			face := faketcp.NewLinuxLook()
			st, err := sitestack.New(s.cfg.LookTarget, func(p []byte) error { return ft.sendRaw(face.Out(p)) })
			if err != nil {
				s.siteDone = true // said once; strangers then find the port closed
				s.siteMu.Unlock()
				s.cfg.logf("server: strangers' fake-TCP flows cannot be carried to %s: %v", s.cfg.LookTarget, err)
				return
			}
			s.site = st
			s.cfg.logf("server: strangers' fake-TCP flows are carried to %s", s.cfg.LookTarget)
		}
		st := s.site
		s.siteMu.Unlock()
		if st != nil {
			st.Inject(raw)
		}
	}
}

// closeSite ends the strangers' stack, and stops another being made.
func (s *Server) closeSite() {
	s.siteMu.Lock()
	st := s.site
	s.site, s.siteDone = nil, true
	s.siteMu.Unlock()
	if st != nil {
		st.Close()
	}
}

// sendRaw puts a whole IP packet on the listener's wire.
func (f *faketcpServerConn) sendRaw(pkt []byte) error {
	if a, ok := f.l.(admitter); ok {
		return a.SendRaw(pkt)
	}
	return faketcp.ErrUnsupported
}

// admitter is a fake-TCP listener that can be told whose SYNs it answers, and
// send what answers a stranger (faketcp.Listener on Linux).
type admitter interface {
	Admit(admit func(isn uint32, from netip.AddrPort) bool, stranger func(raw []byte))
	SendRaw(pkt []byte) error
}

// admit has the listener, where it can be told, answer as its own only the
// SYNs gate admits; the rest go to stranger.
func (f *faketcpServerConn) admit(gate *synGate, stranger func(raw []byte)) {
	if a, ok := f.l.(admitter); ok {
		a.Admit(func(isn uint32, from netip.AddrPort) bool { return gate.admit(isn, from, time.Now()) }, stranger)
	}
}

// ListenFakeTCP opens a fake-TCP server wire on addr (host:port, or
// host:first-last for a range of ports, as ListenPorts takes), ready to pass
// to NewTunServer / NewMultiTunServer in place of a UDP socket.
func ListenFakeTCP(addr string) (packetWire, error) {
	host, first, last, ranged, err := listenRange(normalizeListen(addr))
	if err != nil {
		return nil, fmt.Errorf("faketcp: %w", err)
	}
	if ranged {
		addr = net.JoinHostPort(host, strconv.Itoa(first))
	}
	ap, err := parseFakeTCPListenAddr(addr)
	if err != nil {
		return nil, err
	}
	if !ranged {
		first, last = int(ap.Port()), int(ap.Port())
	}
	l, err := faketcp.ListenAddrPorts(ap.Addr(), uint16(first), uint16(last), randU32())
	if err != nil {
		return nil, err
	}
	return &faketcpServerConn{l: l, localIP: ap.Addr(), first: first, last: last}, nil
}

func parseFakeTCPListenAddr(addr string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(normalizeListen(addr))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("faketcp: listen addr %q: %w", addr, err)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("faketcp: listen addr %q: port 0 is not supported", addr)
	}
	return ap, nil
}

// RunDualUDPFakeTCPServer serves VPN clients over BOTH a UDP socket and a fake-TCP
// listener at once, sharing one TUN through a single demultiplexing hub — so a
// transport=auto client can move between UDP and fake-TCP at the *same* exit.
// Each client needs a distinct inner address; when a client makes its session
// again on the other wire, the hub re-homes its inner address onto the new
// session, so replies follow it. Returns when ctx is cancelled.
func RunDualUDPFakeTCPServer(ctx context.Context, udp, ftcp packetWire, dev tunDevice, cfg Config) error {
	hub := newTunHub(dev)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go hub.run(runCtx)
	udpCfg := cfg
	udpCfg.Transport = "udp"
	ftCfg := cfg
	ftCfg.Transport = "faketcp"
	udpSrv := newMultiTunServerHub(udp, hub, udpCfg)
	ftSrv := newMultiTunServerHub(ftcp, hub, ftCfg)
	alsoCarried(runCtx, hub, udpCfg)
	return runServerPair(runCtx, "UDP", udpSrv.Run, "fake-TCP", ftSrv.Run)
}

// ListenWire opens the server wire for the given transport: a UDP socket
// ("" / "udp") or a fake-TCP listener ("faketcp"). Both satisfy the Server's
// socket. reusePort asks for SO_REUSEPORT on the UDP socket so Config.Workers > 1
// can open sibling receive sockets (Linux); it is ignored for fake-TCP. (The dual UDP+TCP server needs a concrete *net.UDPConn — use ListenUDP
// directly for that.)
func ListenWire(addr, transport string, reusePort bool) (packetWire, error) {
	if transport == "faketcp" {
		return ListenFakeTCP(addr)
	}
	return ListenPorts(addr, reusePort) // one port, or a range of them
}

// normalizeListen turns a ":port" or "host:port" listen string into a parseable
// AddrPort (":443" -> "0.0.0.0:443").
func normalizeListen(addr string) string {
	if len(addr) > 0 && addr[0] == ':' {
		return "0.0.0.0" + addr
	}
	return addr
}
