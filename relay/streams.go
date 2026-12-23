// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

// Reliable streams over a session (crypto.CapStream). The client takes an
// application's TCP connection where it starts and opens a stream for it; the
// server opens the TCP connection to where it was going and splices the two.
// The long way between them is the stream layer's: loss there is repaired by
// retransmission and the rate set by its own congestion control, so it is not
// the application's TCP, end to end across a lossy path, that sets the speed.
//
// A client's streams belong to a stream connection named by a token the client
// draws, not to a session: a re-handshake to the same server keeps them, and
// the server answers on the newest session used for that connection.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/link"

	"github.com/AFK-in-RL/tsubasa/internal/cc"
)

const (
	streamDialTimeout = 10 * time.Second
	streamIdle        = 2 * time.Minute  // a stream connection nothing has arrived on for this long is closed
	streamKeepalive   = 20 * time.Second // and its client pings it this often while streams are open

	resetDialFailed byte = 1
	resetTarget     byte = 3 // the target's connection failed or was reset
)

// ErrNoStreams says the session cannot carry streams: the server does not take
// them, or there is no session yet.
var ErrNoStreams = errors.New("relay: the server does not take streams")

// ---- server ----

type streamKey struct {
	key   *serverKey
	token uint32
}

const (
	segmentMaxLoss = 0.05 // packet loss above which batches go unsegmented
)

// serverStreams is one client's stream connection on a server.
type serverStreams struct {
	conn *rstream.Conn
	cur  atomic.Pointer[serverSession] // newest session seen for this token
	path streamPath

	// Used by the connection's goroutine alone, for SendBatch.
	batch *batchWriter
	wires [][]byte
	addrs []*net.UDPAddr
}

// onStream hands a stream packet to its client's stream connection, starting
// one for a token not seen before.
func (s *Server) onStream(ctx context.Context, ss *serverSession, ev link.Event) {
	if !s.cfg.Streams {
		if up, ok := ss.upstream().(bareUpstream); ok {
			up.bareUp(ev.Token, ev.Data) // not a stream of this server's: payload it carries, sent bare
		}
		return
	}
	k := streamKey{ss.key, ev.Token}
	s.streamMu.Lock()
	st := s.streamConns[k]
	s.streamMu.Unlock()
	if ev.Resume && st == nil {
		// Reject before processing any OPEN or data, even if the old and
		// new packet numbers would overlap. Repeat if GONE was lost.
		if ctx.Err() == nil && !ss.key.removed.Load() {
			_ = s.sendStream(ss, ev.Token, rstream.GonePacket(), true)
		}
		return
	}
	if st == nil {
		if ctx.Err() != nil {
			// The server is stopping: one started now would end at once, and
			// the client's next report would reach one that never sent what
			// it names.
			return
		}
		st = s.newServerStreams(ctx, k, ss, ev.Token)
		if st == nil {
			return // the user was removed while the packet was in flight
		}
	}
	// A packet still draining from the previous session may fill a gap,
	// but must never move replies back there. Receive workers can race.
	for cur := st.cur.Load(); ss.born > cur.born; cur = st.cur.Load() {
		if st.cur.CompareAndSwap(cur, ss) {
			break
		}
	}
	st.conn.Receive(ev.Data)
}

// newServerStreams starts the stream connection for a token not seen before
// (or returns the one another packet just started).
func (s *Server) newServerStreams(ctx context.Context, k streamKey, ss *serverSession, token uint32) *serverStreams {
	var addr netip.Addr
	if peer, _ := ss.snapshot(); peer != nil {
		addr = peer.AddrPort().Addr().Unmap()
	}
	resume, level := s.recallPath(ss.key, addr, time.Now())
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	if ss.key.removed.Load() {
		return nil
	}
	st := s.streamConns[k]
	if st == nil {
		if s.streamConns == nil {
			s.streamConns = make(map[streamKey]*serverStreams)
		}
		st = &serverStreams{batch: newBatchWriter(s.conn)}
		st.cur.Store(ss)
		var sendBatch func([][]byte, []bool) error
		if st.batch != nil {
			sendBatch = func(pkts [][]byte, filler []bool) error { return s.sendStreamBatch(st, token, pkts, filler) }
		}
		st.conn = rstream.New(rstream.Config{
			Client:       false,
			ExactTally:   ss.link.Has(crypto.CapExactTally),
			StreamRate:   ss.link.Has(crypto.CapStreamRate),
			RateOnce:     !ss.link.Has(crypto.CapRateOnOpen),
			Send:         func(p []byte, filler bool) error { return s.sendStream(st.cur.Load(), token, p, filler) },
			SendBatch:    sendBatch,
			MaxPacket:    func() int { return st.cur.Load().link.MaxStreamPayload() },
			Overhead:     ss.link.StreamOverhead(),
			Path:         func() *cc.Estimator { return st.path.of(st.cur.Load().link) },
			ReleasePath:  st.path.release,
			Reporting:    func(again bool) { st.cur.Load().link.ReportNow(again) },
			Reserve:      s.streamReserve(st),
			IdleTimeout:  streamIdle,
			TailRepair:   !s.cfg.NoTailRepair,
			StreamWindow: s.cfg.StreamWindow,
			ConnWindow:   s.cfg.ConnWindow,
			SendBuffer:   s.cfg.StreamSendBuffer,
			Resume:       resume,
			Logf:         s.cfg.logf,
		})
		st.path.conn.Store(st.conn)
		s.streamConns[k] = st
		go s.acceptStreams(ctx, k, st)
		go s.watchPath(ss.key, addr, level, st.conn)
		traceStream(s.cfg.logf, fmt.Sprintf("to %v", addr), st.conn)
	}
	return st
}

func (s *Server) sendStream(ss *serverSession, token uint32, p []byte, filler bool) error {
	w, err := ss.link.EncodeStream(token, p, filler)
	if err != nil {
		return err
	}
	ss.sent.Add(1)
	peer, _ := ss.snapshot()
	w, peer = s.outbound(ss, w, peer)
	if bw, ok := s.conn.(bareWriter); ok {
		_, err = bw.writeBareToUDP(w, peer) // the wire is a chain's: its hops repair no stream packet
		return err
	}
	_, err = s.conn.WriteToUDP(w, peer)
	if err != nil && s.cfg.Transport == "faketcp" && errors.Is(err, syscall.EMSGSIZE) {
		ss.mtu.shrink(&s.cfg, ss.link, peer, len(w))
	}
	return err
}

// sendStreamBatch seals stream packets and sends them in one system call.
func (s *Server) sendStreamBatch(st *serverStreams, token uint32, pkts [][]byte, filler []bool) error {
	ss := st.cur.Load()
	ss.sent.Add(1)
	peer, _ := ss.snapshot()
	st.wires, st.addrs = st.wires[:0], st.addrs[:0]
	var firstErr error
	for i, p := range pkts {
		w, err := ss.link.EncodeStream(token, p, filler[i])
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		w, a := s.outbound(ss, w, peer)
		st.wires = append(st.wires, w)
		st.addrs = append(st.addrs, a)
	}
	// Segmented runs go only while the connection loses few packets: a run
	// is lost whole where a queueing discipline drops it or a burst takes
	// it, and on a path losing many, repairs and recovery count on packets
	// lost one by one (on a netem path losing a fifth, runs of 8 cost a tenth
	// of the rate and 64 kB responses' p90 went from 510 to 800 ms; at 1 %
	// they cost nothing measurable).
	if err := st.batch.write(st.wires, st.addrs, st.conn.PacketLoss() < segmentMaxLoss); err != nil {
		return err
	}
	if err := st.batch.takeRefusal(); err != nil {
		s.cfg.logf("UDP segmentation offload refused (%v): sending stream packets one message each", err)
	}
	clear(st.wires)
	clear(st.addrs)
	return firstErr
}

// acceptStreams opens the connection each new stream asks for, until the
// stream connection closes (idle, or the server stopping).
func (s *Server) acceptStreams(ctx context.Context, k streamKey, st *serverStreams) {
	stop := context.AfterFunc(ctx, st.conn.Close)
	defer stop()
	for {
		str, err := st.conn.Accept(ctx)
		if err != nil {
			break
		}
		go s.serveStream(ctx, str, k.key.name)
	}
	st.conn.Close()
	s.streamMu.Lock()
	if s.streamConns[k] == st {
		delete(s.streamConns, k)
	}
	s.streamMu.Unlock()
}

func (s *Server) serveStream(ctx context.Context, str *rstream.Stream, user string) {
	ctx = context.WithValue(ctx, userOf{}, user)
	if target, ok := strings.CutPrefix(str.Addr(), udpPrefix); ok {
		s.serveUDP(ctx, str, target, user)
		return
	}
	dctx, cancel := context.WithTimeout(ctx, streamDialTimeout)
	dial := s.streamDial
	if dial == nil {
		dial = s.dialTarget("tcp")
	}
	conn, err := dial(dctx, str.Addr())
	cancel()
	if err != nil {
		if n, due := s.streamFails.count(time.Now()); due {
			s.cfg.logf("%d stream connection(s) failed, the latest to %q: %v", n, str.Addr(), err)
		}
		str.Reset(resetDialFailed)
		return
	}
	f := s.openFlow(user, "tcp", str.Addr())
	defer s.closeFlow(f)
	spliceStream(str, conn, f)
}

// userOf is the key under which a connection's context carries the name of
// the client it was opened for.
type userOf struct{}

// DialUser is the name of the client a connection is opened for, for a
// Config.Dial: "" for the shared password's.
func DialUser(ctx context.Context) (name string, ok bool) {
	name, ok = ctx.Value(userOf{}).(string)
	return name, ok
}

// udpPrefix opens a stream for datagrams to the address after it
// (crypto.CapDatagram).
const udpPrefix = "udp:"

// udpFlowIdle closes a UDP flow nothing has crossed for this long, either way:
// UDP never says it is done.
const udpFlowIdle = 2 * time.Minute

// serveUDP keeps a UDP socket to target for a stream opened to it, and
// carries datagrams between the two until the stream closes or the flow has
// been idle for udpFlowIdle.
func (s *Server) serveUDP(ctx context.Context, str *rstream.Stream, target, user string) {
	dctx, cancel := context.WithTimeout(ctx, streamDialTimeout)
	dial := s.udpDial
	if dial == nil {
		dial = s.dialTarget("udp")
	}
	conn, err := dial(dctx, target)
	cancel()
	if err != nil {
		if n, due := s.streamFails.count(time.Now()); due {
			s.cfg.logf("%d stream connection(s) failed, the latest to %q: %v", n, str.Addr(), err)
		}
		str.Reset(resetDialFailed)
		return
	}
	f := s.openFlow(user, "udp", target)
	defer s.closeFlow(f)
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	idleFor := s.udpIdle
	if idleFor == 0 {
		idleFor = udpFlowIdle
	}
	idle := func() bool { return time.Since(time.Unix(0, last.Load())) >= idleFor }
	tick := min(idleFor/4, 10*time.Second)
	done := make(chan struct{})
	go func() { // target -> stream
		defer close(done)
		buf := make([]byte, 65535)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(tick))
			n, err := conn.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && !idle() {
					continue
				}
				_ = str.Close() // the far end of the stream reads the end of the flow
				return
			}
			last.Store(time.Now().UnixNano())
			f.down.Add(uint64(n))
			if err := str.SendDatagram(buf[:n]); err != nil && !errors.Is(err, rstream.ErrDatagramTooLarge) {
				return
			}
		}
	}()
	for { // stream -> target
		_ = str.SetReadDeadline(time.Now().Add(tick))
		p, err := str.ReadDatagram()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) && !idle() {
				continue
			}
			break
		}
		last.Store(time.Now().UnixNano())
		f.up.Add(uint64(len(p)))
		_, _ = conn.Write(p) // a datagram the target's host refuses is lost, as UDP's are
	}
	_ = conn.Close()
	_ = str.Close()
	<-done
}

// dialTarget connects where a stream asks to go, resolving names here at the
// server. Local destinations are refused unless an exact TCP endpoint is in
// StreamAllow. UDP keeps the default restrictions. Nor, unless clients are to
// reach each other, may a stream connect to an inner address a client holds.
func (s *Server) dialTarget(network string) func(context.Context, string) (net.Conn, error) {
	if dial := s.cfg.Dial; dial != nil {
		return func(ctx context.Context, addr string) (net.Conn, error) { return dial(ctx, network, addr) }
	}
	d := net.Dialer{Timeout: streamDialTimeout, Control: func(n, address string, c syscall.RawConn) error {
		if !s.allowedStreamTarget(n, address) {
			if err := refuseLocalTarget(n, address, c); err != nil {
				return err
			}
		}
		if ap, err := netip.ParseAddrPort(address); err == nil && s.hub != nil && !s.cfg.ClientToClient && s.hub.holds(ap.Addr().Unmap()) {
			return fmt.Errorf("refusing a stream to %v, a client's address: -client-to-client lets it through", ap.Addr())
		}
		return nil
	}}
	return func(ctx context.Context, addr string) (net.Conn, error) { return d.DialContext(ctx, network, addr) }
}

func refuseLocalTarget(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	a := ap.Addr().Unmap()
	if a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return fmt.Errorf("refusing a stream to %v", a)
	}
	return nil
}

// spliceStream copies both ways between a stream and a TCP connection,
// passing a half-close on as one and an error as a reset.
func spliceStream(str *rstream.Stream, conn net.Conn, f *flow) {
	resetTargetConn := func() {
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetLinger(0) // the target sees a reset, as the stream was
		}
		_ = conn.Close()
	}
	done := make(chan struct{}, 2)
	go func() { // stream -> target
		defer func() { done <- struct{}{} }()
		if _, err := io.Copy(counted{conn, &f.up}, str); err != nil {
			resetTargetConn()
			return
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = conn.Close()
		}
	}()
	go func() { // target -> stream
		defer func() { done <- struct{}{} }()
		if _, err := io.Copy(counted{str, &f.down}, conn); err != nil {
			str.Reset(resetTarget)
			return
		}
		_ = str.CloseWrite()
	}()
	// After a request FIN the only copy left can be blocked reading
	// the target. Failing the stream alone cannot wake that read.
	abort := str.Aborted()
	for left := 2; left > 0; {
		select {
		case <-done:
			left--
		case <-abort:
			abort = nil
			resetTargetConn()
		}
	}
	_ = str.Close()
	_ = conn.Close()
}

// closeStreams ends every stream connection (the server stopping).
func (s *Server) closeStreams() {
	s.streamMu.Lock()
	conns := make([]*serverStreams, 0, len(s.streamConns))
	for _, st := range s.streamConns {
		conns = append(conns, st)
	}
	s.streamMu.Unlock()
	for _, st := range conns {
		st.conn.Close()
	}
}

// ---- client ----

// clientStreams is a client's stream connection, bound to the server it was
// made with.
type clientStreams struct {
	conn       *rstream.Conn
	token      uint32
	origin     uint32      // session where this token was created
	confirmed  atomic.Bool // the server has answered on this token
	server     string
	exact      bool
	repeatRate bool
	path       streamPath
}

// A re-handshake can reach a different build at the same address.
func (cs *clientStreams) compatible(server string, l *link.Link) bool {
	return cs.server == server && l.Has(crypto.CapStream) && cs.exact == l.Has(crypto.CapExactTally) &&
		(!cs.repeatRate || l.Has(crypto.CapRateOnOpen))
}

// streamPath is the account of the path a stream connection's packets go
// on, as the connection reads it each turn. A link it has not gone by
// before is made to keep one: asked for reports of what this end sends, and
// to wake the connection when one has come. The connection's goroutine
// alone uses it.
type streamPath struct {
	link        *link.Link
	unsubscribe func()
	none        *cc.Estimator // for when there is no link: an account that hears nothing
	conn        atomic.Pointer[rstream.Conn]
}

// wake has the connection take a turn, once there is one: the account is
// first read while the connection is being made.
func (p *streamPath) wake() {
	if c := p.conn.Load(); c != nil {
		c.Wake()
	}
}

func (p *streamPath) release() {
	if p.unsubscribe != nil {
		p.unsubscribe()
		p.unsubscribe = nil
		p.link = nil
	}
}

func (p *streamPath) of(l *link.Link) *cc.Estimator {
	if l != p.link {
		p.release()
		if l != nil {
			p.link = l
			l.WantReports(link.ReportEvery) // and with the connection's own reports (ReportNow)
			p.unsubscribe = l.OnReport(p.wake)
		}
	}
	if l == nil {
		if p.none == nil {
			p.none = cc.New()
		}
		return p.none
	}
	return l.Steady()
}

// The last link stays available to the wire workers as they wind down.
// Capability checks and actual opens use the same lifetime boundary.
func (c *Client) streamSession(need crypto.Caps) (string, *link.Link) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopping || c.link == nil || !c.link.Has(need) {
		return "", nil
	}
	return c.sessionOf, c.link
}

// StreamsAvailable says whether the current session carries streams.
func (c *Client) StreamsAvailable() bool {
	_, l := c.streamSession(crypto.CapStream)
	return l != nil
}

// DatagramsAvailable says whether the session carries UDP as datagrams on
// streams (crypto.CapDatagram).
func (c *Client) DatagramsAvailable() bool {
	_, l := c.streamSession(crypto.CapStream | crypto.CapDatagram)
	return l != nil
}

// ErrDatagramTooLarge is what SendDatagram returns for a datagram that does
// not fit in one of the connection's packets: lost, as one past a path's MTU
// would be, and the flow goes on.
var ErrDatagramTooLarge = rstream.ErrDatagramTooLarge

// DatagramFlow is a stream opened to carry UDP (OpenUDP).
type DatagramFlow interface {
	SendDatagram(p []byte) error
	ReadDatagram() ([]byte, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// OpenUDP opens a stream for datagrams to addr (host:port), to which the
// server keeps a UDP socket.
func (c *Client) OpenUDP(addr string) (DatagramFlow, error) {
	cs := c.streamConn(crypto.CapStream | crypto.CapDatagram)
	if cs == nil {
		return nil, ErrNoStreams
	}
	return cs.conn.Open(udpPrefix + addr)
}

// OpenStream opens a stream to addr (host:port), which the server connects to.
// It returns at once: what is written goes out with the request, and a target
// the server cannot reach shows as a reset on the first Read.
func (c *Client) OpenStream(addr string) (net.Conn, error) {
	cs := c.streamConn(crypto.CapStream)
	if cs == nil {
		return nil, ErrNoStreams
	}
	return cs.conn.Open(addr)
}

// StreamsOpen counts the streams open on the client's stream connection.
func (c *Client) StreamsOpen() int {
	c.streamMu.Lock()
	cs := c.streams
	c.streamMu.Unlock()
	if cs == nil {
		return 0
	}
	select {
	case <-cs.conn.Done():
		return 0
	default:
	}
	return cs.conn.Stats().Streams
}

// streamConn returns the stream connection for the current server, starting
// one if there is none (or the one there was belongs to another server).
func (c *Client) streamConn(need crypto.Caps) *clientStreams {
	c.streamMu.Lock()
	defer c.streamMu.Unlock()
	server, l := c.streamSession(need)
	if l == nil {
		return nil
	}
	exact := l.Has(crypto.CapExactTally)
	if c.streams != nil {
		select {
		case <-c.streams.conn.Done():
			c.streams = nil
		default:
			if c.streams.compatible(server, l) {
				return c.streams
			}
			c.streams.conn.Close() // another server knows nothing of these streams
			c.streams = nil
		}
	}
	var tb [4]byte
	if _, err := rand.Read(tb[:]); err != nil {
		return nil
	}
	cs := &clientStreams{token: binary.BigEndian.Uint32(tb[:]), origin: l.ID(), server: server, exact: exact,
		repeatRate: c.cfg.DownloadRate > 0 && l.Has(crypto.CapRateOnOpen)}
	cs.conn = rstream.New(rstream.Config{
		Client:      true,
		ExactTally:  exact,
		StreamRate:  l.Has(crypto.CapStreamRate),
		RateOnce:    !cs.repeatRate,
		Send:        func(p []byte, filler bool) error { return c.sendStream(cs, p, filler) },
		MaxPacket:   c.maxStreamPacket,
		Overhead:    l.StreamOverhead(),
		Path:        func() *cc.Estimator { return cs.path.of(c.currentLink()) },
		ReleasePath: cs.path.release,
		Reporting: func(again bool) {
			if l := c.currentLink(); l != nil {
				l.ReportNow(again)
			}
		},
		Reserve:      c.streamReserve(),
		UploadRate:   c.cfg.UploadRate,
		DownloadRate: c.cfg.DownloadRate,
		IdleTimeout:  streamIdle,
		Keepalive:    streamKeepalive,
		TailRepair:   !c.cfg.NoTailRepair,
		StreamWindow: c.cfg.StreamWindow,
		ConnWindow:   c.cfg.ConnWindow,
		SendBuffer:   c.cfg.StreamSendBuffer,
		Logf:         c.cfg.logf,
	})
	cs.path.conn.Store(cs.conn)
	c.streams = cs
	traceStream(c.cfg.logf, "to the exit", cs.conn)
	return cs
}

// currentLink is the session's link as it is now; nil between sessions.
func (c *Client) currentLink() *link.Link {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.link
}

func (c *Client) maxStreamPacket() int {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	if l == nil {
		return 0
	}
	return l.MaxStreamPayload()
}

func (c *Client) sendStream(cs *clientStreams, p []byte, filler bool) error {
	c.mu.Lock()
	if c.stopping || c.link == nil || !cs.compatible(c.sessionOf, c.link) {
		c.mu.Unlock()
		return ErrNoStreams
	}
	l, tun := c.link, c.tun
	c.lastTX = time.Now()
	c.mu.Unlock()
	// The first flight can arrive out of order. Until a reply, any packet
	// on the original session may create the token. A new session never may.
	encode := l.EncodeStream
	if cs.origin != l.ID() || cs.confirmed.Load() {
		encode = l.EncodeStreamResume
	}
	w, err := encode(cs.token, p, filler)
	if err != nil {
		return err
	}
	c.up.Add(uint64(len(p)))
	if bw, ok := tun.(bareWire); ok {
		_, err = bw.writeBare(w) // the wire is a chain's: its hops repair no stream packet
	} else {
		_, err = tun.Write(w)
	}
	if err != nil && c.cfg.Transport == "faketcp" && errors.Is(err, syscall.EMSGSIZE) {
		c.mu.Lock()
		var peer *net.UDPAddr
		if c.link == l && !c.stopping {
			peer = c.servers[c.serverIdx]
		}
		c.mu.Unlock()
		c.mtu.shrink(&c.cfg, l, peer, len(w)+c.cfg.wireOverhead(false))
	}
	return err
}

// onStream hands a stream packet from the server to the stream connection.
func (c *Client) onStream(ev link.Event) {
	if bare, ok := c.app.(barePort); ok {
		bare.bareIn(ev.Token, ev.Data) // not a stream of this client's: payload its application carries, sent bare
		return
	}
	c.streamMu.Lock()
	cs := c.streams
	c.streamMu.Unlock()
	if cs != nil && cs.token == ev.Token {
		if !cs.confirmed.Load() {
			cs.confirmed.Store(true)
		}
		c.down.Add(uint64(len(ev.Data)))
		cs.conn.Receive(ev.Data)
	}
}

// streamsAfterHandshake keeps the stream connection on the new session: a ping
// on it tells the server where to answer now. A session with another server
// (failover), or one without streams, ends it.
func (c *Client) streamsAfterHandshake(server string, l *link.Link) {
	c.streamMu.Lock()
	cs := c.streams
	keep := cs != nil && cs.compatible(server, l)
	if !keep {
		c.streams = nil
	}
	c.streamMu.Unlock()
	if cs == nil {
		return
	}
	if !keep {
		cs.conn.Close()
		return
	}
	cs.conn.Ping()
}

func (c *Client) closeStreams() {
	c.streamMu.Lock()
	cs := c.streams
	c.streams = nil
	c.streamMu.Unlock()
	if cs != nil {
		cs.conn.Close()
	}
}
