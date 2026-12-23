// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux || windows

package faketcp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

// The client side of the fake-TCP wire, and what the raw sockets of
// raw_linux.go and raw_windows.go share.

const recvBufLen = 65535 + ipv6HdrLen

var errClosed = errors.New("faketcp: socket closed")

type recvItem struct {
	data []byte
	peer netip.AddrPort
}

// start launches the read pump once the caller has set its back-reference.
func (s *rawSock) start() { go s.readLoop() }

// take hands a received packet addressed to one of our ports to onPkt.
func (s *rawSock) take(pkt []byte) {
	seg, err := parsePacket(pkt)
	if err == errChecksum && completePartialChecksum(pkt, seg) {
		err = nil
	}
	if err != nil || !s.ports.has(seg.dstPort) || (!s.localIP.IsUnspecified() && seg.dstIP != s.localIP) {
		return
	}
	src := netip.AddrPortFrom(seg.srcIP, seg.srcPort)
	s.onPkt(src, seg.dstIP, append([]byte(nil), pkt...))
}

func (s *rawSock) deliver(data []byte, peer netip.AddrPort) {
	select {
	case s.recvCh <- recvItem{data: data, peer: peer}:
	case <-s.closed:
	default: // drop on overflow rather than stall the read loop (unreliable wire)
	}
}

// ---- client Conn (connected, implements the relay's wireConn shape) ----------

// Conn is a client-side fake-TCP wire: it completes a fake handshake to the server
// on Dial, then Read/Write carry tsubasa datagrams as TCP segments.
type Conn struct {
	s         *rawSock
	ep        *Endpoint
	serverIP  netip.Addr
	deadline  readDeadline
	closeOnce sync.Once
}

// Dial brings up a fake-TCP connection from localIP:localPort to server. It
// reserves a kernel-selected TCP port when localPort is zero and retransmits
// the SYN until the handshake completes or timeout elapses.
func Dial(localIP netip.Addr, localPort uint16, server netip.AddrPort, isn uint32, timeout time.Duration) (WireConn, error) {
	return DialContext(context.Background(), localIP, localPort, server, isn, timeout)
}

// DialContext also lets the client stop an unanswered SYN during shutdown.
func DialContext(ctx context.Context, localIP netip.Addr, localPort uint16, server netip.AddrPort, isn uint32, timeout time.Duration) (WireConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	localIP = localIP.Unmap()
	server = netip.AddrPortFrom(server.Addr().Unmap(), server.Port())
	if !localIP.IsValid() || !server.IsValid() || localIP.Is4() != server.Addr().Is4() || server.Port() == 0 ||
		localIP.IsUnspecified() || server.Addr().IsUnspecified() || localIP.Zone() != "" || server.Addr().Zone() != "" {
		return nil, errors.New("faketcp: local and server addresses must have the same IP family and a nonzero server port")
	}
	sip := server.Addr()
	c := &Conn{serverIP: sip}
	s, err := openRawSock(localIP, localPort, server, func(src netip.AddrPort, _ netip.Addr, raw []byte) {
		if src != server { // only our server
			return
		}
		send, deliver := c.ep.OnPacket(raw)
		for _, p := range send {
			_ = c.s.send(p, sip)
		}
		for _, d := range deliver {
			c.s.deliver(d, server)
		}
	})
	if err != nil {
		return nil, err
	}
	c.s = s
	c.ep = newEndpoint(localIP, s.ports.first, sip, server.Port(), isn, false)
	s.start() // safe now: c.s is set, so a fast reply can't hit a nil socket

	deadline := time.Now().Add(timeout)
	for ctx.Err() == nil && time.Now().Before(deadline) {
		if syn := c.ep.Open(); syn != nil {
			_ = s.send(syn, sip)
		}
		if waitFor(ctx, c.ep.Established, min(300*time.Millisecond, time.Until(deadline))) {
			return c, nil
		}
	}
	s.close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("faketcp: handshake timed out (path may block TCP too)")
}

func (c *Conn) Write(b []byte) (int, error) {
	if len(b) > MaxPayload {
		return 0, fmt.Errorf("faketcp: datagram %d exceeds max payload %d", len(b), MaxPayload)
	}
	pkt := c.ep.Seal(b)
	if pkt == nil {
		return 0, errors.New("faketcp: not established")
	}
	if err := c.s.send(pkt, c.serverIP); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *Conn) Read(b []byte) (int, error) {
	n, _, err := c.deadline.read(b, c.s.recvCh, c.s.closed)
	return n, err
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.deadline.set(t)
	return nil
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		if fin := c.ep.finish(); fin != nil {
			_ = c.s.send(fin, c.serverIP)
		}
	})
	return c.s.close()
}

// ---- helpers -----------------------------------------------------------------

type timeoutError struct{}

func (timeoutError) Error() string   { return "faketcp: i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func waitFor(ctx context.Context, cond func() bool, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for ctx.Err() == nil && time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return ctx.Err() == nil && cond()
}
