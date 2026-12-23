// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package faketcp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// This file is the OS plumbing for the fake-TCP wire on Linux. It drives the
// portable Endpoint engine (faketcp.go / conn.go) over a raw socket:
//
//   - One AF_INET or AF_INET6 raw TCP socket sends complete IP packets and
//     receives packets for the bound address. A BPF filter narrows the receive
//     queue to our ports.
//   - The local kernel, seeing unsolicited "TCP" to a port it has no socket on,
//     would emit a RST and kill the fake flow; an iptables OUTPUT rule, or an
//     nft table where there is no iptables, drops those RSTs before conntrack.
//     Client rules follow the server endpoint; listener rules cover its ports.
//     Needs CAP_NET_RAW + CAP_NET_ADMIN (root).

// rawSock wraps the shared raw socket + its read pump + RST-suppression rule.
type rawSock struct {
	fd       int
	localIP  netip.Addr
	ports    portRange // our local TCP ports, filtered before the receive queue
	guards   []int     // bound TCP sockets reserve these ports until the raw socket closes
	recvCh   chan recvItem
	closed   chan struct{}
	closeMu  sync.RWMutex // send holds RLock; the read loop holds Lock to close the fd, so no Sendto races unix.Close (fd reuse)
	once     sync.Once
	rstDrop  io.Closer
	closeErr error
	onPkt    func(src netip.AddrPort, dstIP netip.Addr, raw []byte) // dispatch a parsed-eligible packet
}

// openRawSock opens the socket for our port. The filter goes by port alone:
// the peer is left to onPkt.
func openRawSock(local netip.Addr, port uint16, peer netip.AddrPort, onPkt func(netip.AddrPort, netip.Addr, []byte)) (*rawSock, error) {
	return openPortsSock(local, onePort(port), peer, onPkt)
}

// openPortsSock opens the socket for a range of our ports.
func openPortsSock(local netip.Addr, port portRange, peer netip.AddrPort, onPkt func(netip.AddrPort, netip.Addr, []byte)) (_ *rawSock, err error) {
	var guards []int
	defer func() {
		if err != nil {
			for _, fd := range guards {
				_ = unix.Close(fd)
			}
		}
	}()
	for p := int(port.first); p <= int(port.last); p++ {
		guard, actual, e := reserveTCP(local, uint16(p))
		if e != nil {
			return nil, e
		}
		guards = append(guards, guard)
		if port.first == 0 {
			port = onePort(actual)
			break
		}
	}
	family := unix.AF_INET
	if local.Is6() {
		family = unix.AF_INET6
	}
	fd, err := unix.Socket(family, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("faketcp: socket (need CAP_NET_RAW/root): %w", err)
	}
	defer func() {
		if err != nil {
			_ = unix.Close(fd)
		}
	}()
	if local.Is4() {
		err = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1)
	} else {
		// Raw IPv6 sockets are already IPv6-only. IPV6_V6ONLY is for the TCP
		// reservation below; setting it on a raw protocol socket returns EINVAL.
		for _, option := range []int{unix.IPV6_HDRINCL, unix.IPV6_RECVPKTINFO, unix.IPV6_RECVHOPLIMIT} {
			if err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, option, 1); err != nil {
				return nil, fmt.Errorf("faketcp: IPv6 socket option %d: %w", option, err)
			}
		}
		err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)
	}
	if err != nil {
		return nil, fmt.Errorf("faketcp: raw socket options: %w", err)
	}
	if err = unix.Bind(fd, ipSockaddr(local, 0)); err != nil {
		return nil, fmt.Errorf("faketcp: bind raw socket: %w", err)
	}
	if err = attachPortFilter(fd, port, local.Is6()); err != nil {
		return nil, err
	}
	scope := rstScope{local: local, ports: port}
	if peer.IsValid() {
		scope = rstScope{remote: peer}
	}
	rstDrop, err := holdRSTDrop(scope)
	if err != nil {
		return nil, err
	}
	// readLoop is NOT started here: the onPkt closure dereferences the caller's
	// back-reference (Conn.s / Listener.s), which is set only after we return. The
	// caller wires that up and then calls start(), so a fast reply can't hit a nil.
	return &rawSock{fd: fd, localIP: local, ports: port, guards: guards, recvCh: make(chan recvItem, 256), closed: make(chan struct{}), rstDrop: rstDrop, onPkt: onPkt}, nil
}

func ipSockaddr(ip netip.Addr, port uint16) unix.Sockaddr {
	if ip.Is4() {
		return &unix.SockaddrInet4{Addr: ip.As4(), Port: int(port)}
	}
	return &unix.SockaddrInet6{Addr: ip.As16(), Port: int(port)}
}

// reserveTCP lets the kernel choose an available source port (zero), or reserves
// the requested listening port. It never listens or opens a real TCP connection.
func reserveTCP(local netip.Addr, port uint16) (_ int, _ uint16, err error) {
	family := unix.AF_INET
	if local.Is6() {
		family = unix.AF_INET6
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return 0, 0, err
	}
	defer func() {
		if err != nil {
			_ = unix.Close(fd)
		}
	}()
	if local.Is6() {
		if err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1); err != nil {
			return 0, 0, err
		}
	}
	if err = unix.Bind(fd, ipSockaddr(local, port)); err != nil {
		return 0, 0, fmt.Errorf("faketcp: reserve TCP port: %w", err)
	}
	bound, err := unix.Getsockname(fd)
	if err != nil {
		return 0, 0, err
	}
	switch a := bound.(type) {
	case *unix.SockaddrInet4:
		port = uint16(a.Port)
	case *unix.SockaddrInet6:
		port = uint16(a.Port)
	}
	return fd, port, nil
}

// readLoop blocks on the raw socket, parses each packet, and dispatches the ones
// addressed to our port to onPkt (which feeds the right Endpoint). It owns the fd:
// whatever ends it -- close, or a receive error -- it ends the wire and closes the
// fd on the way out, once no send can still be using it.
func (s *rawSock) readLoop() {
	defer func() {
		s.close()
		s.closeMu.Lock()
		_ = unix.Close(s.fd)
		for _, fd := range s.guards {
			_ = unix.Close(fd)
		}
		s.closeMu.Unlock()
	}()
	buf := make([]byte, recvBufLen)
	var oob [128]byte
	for {
		packet := buf
		if s.localIP.Is6() {
			packet = buf[ipv6HdrLen:]
		}
		n, oobn, flags, from, err := unix.Recvmsg(s.fd, packet, oob[:], 0)
		select {
		case <-s.closed:
			return
		default:
		}
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return // fatal
		}
		if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
			continue
		}
		if s.localIP.Is6() {
			if !ipv6Header(buf, n, from, oob[:oobn]) {
				continue
			}
			n += ipv6HdrLen
		}
		s.take(buf[:n])
	}
}

// Some Android modem paths deliver CHECKSUM_PARTIAL packets with only the
// pseudo-header sum in the TCP checksum field. AF_INET{,6} raw sockets do not
// expose PACKET_AUXDATA, so accept that exact seed at the receive boundary and
// complete it before Endpoint parses the packet again. Seed matching is not
// payload validation; other invalid checksums still fail the strict parser.
// Called only after parsePacket has checked the lengths and returned errChecksum.
func completePartialChecksum(pkt []byte, s segment) bool {
	ihl := int(pkt[0]&15) * 4
	if s.srcIP.Is6() {
		ihl = ipv6HdrLen
	}
	tcp := pkt[ihl : ihl+tcpHdrLen+len(s.options)+len(s.payload)]
	sum := tcpPseudoSum(s.srcIP, s.dstIP, len(tcp))
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	if binary.BigEndian.Uint16(tcp[16:18]) != uint16(sum) {
		return false
	}
	binary.BigEndian.PutUint16(tcp[16:18], 0)
	binary.BigEndian.PutUint16(tcp[16:18], tcpChecksum(s.srcIP, s.dstIP, tcp, nil))
	return true
}

// Linux raw IPv6 reads start at TCP. Reconstruct only the fixed header used by
// the portable parser, retaining the exact local destination from pktinfo.
func ipv6Header(buf []byte, n int, from unix.Sockaddr, oob []byte) bool {
	src, ok := from.(*unix.SockaddrInet6)
	if !ok || n > 65535 {
		return false
	}
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return false
	}
	clear(buf[:ipv6HdrLen])
	found := false
	for _, msg := range msgs {
		if msg.Header.Level != unix.IPPROTO_IPV6 {
			continue
		}
		switch msg.Header.Type {
		case unix.IPV6_PKTINFO:
			if len(msg.Data) >= unix.SizeofInet6Pktinfo {
				copy(buf[24:40], msg.Data[:16])
				found = true
			}
		case unix.IPV6_HOPLIMIT:
			if len(msg.Data) >= 4 {
				buf[7] = byte(binary.NativeEndian.Uint32(msg.Data[:4]))
			}
		}
	}
	if !found {
		return false
	}
	buf[0], buf[6] = 0x60, unix.IPPROTO_TCP
	binary.BigEndian.PutUint16(buf[4:6], uint16(n))
	copy(buf[8:24], src.Addr[:])
	return true
}

// send writes a full IP+TCP packet to dstIP (the IP header already carries the
// real addresses; the sockaddr just routes it). The RLock keeps the fd from being
// closed mid-Sendto (and reused by another goroutine) during a concurrent Close.
func (s *rawSock) send(pkt []byte, dstIP netip.Addr) error {
	s.closeMu.RLock()
	defer s.closeMu.RUnlock()
	select {
	case <-s.closed:
		return errClosed
	default:
	}
	return unix.Sendto(s.fd, pkt, 0, ipSockaddr(dstIP, 0))
}

// close ends the wire and wakes the read loop, which closes the fd. Closing the fd
// here instead would not do it: a recvfrom already blocked on an fd is not woken
// when another thread closes it, so the loop would outlive the wire -- holding the
// socket open, still receiving -- and, once a packet did wake it, go on to read
// whatever file had taken the fd number since. Shutdown wakes it.
func (s *rawSock) close() error {
	s.once.Do(func() {
		close(s.closed)
		if s.rstDrop != nil {
			s.closeErr = s.rstDrop.Close()
		}
		_ = unix.Shutdown(s.fd, unix.SHUT_RDWR)
	})
	return s.closeErr
}

// ---- server Listener (per-peer, packet-oriented) -----------------------------

// trackedPeer is one fake-TCP peer plus when we last heard from it, so idle peers
// are reclaimed and the table is bounded against a spoofed-source flood.
type trackedPeer struct {
	ep       *Endpoint
	lastSeen time.Time
	isn      uint32       // peer's SYN, to distinguish a retransmission from port reuse
	pending  *trackedPeer // at most one replacement awaiting its final ACK
}

const (
	maxPeers     = 4096            // hard cap on tracked peers (memory-DoS backstop)
	peerTTL      = 5 * time.Minute // reclaim a peer idle this long
	peerSweepGap = 30 * time.Second
)

// Listener is a server-side fake-TCP wire: one raw socket answers fake handshakes
// from many clients and demultiplexes their datagrams by peer address.
type Listener struct {
	s         *rawSock
	admission atomic.Pointer[admission]
	mu        sync.Mutex
	peers     map[netip.AddrPort]*trackedPeer
	strangers map[netip.AddrPort]time.Time // flows whose SYN was refused, and when last heard
	nextISN   uint32
	deadline  readDeadline
	lastSweep time.Time
}

// ListenPorts opens a fake-TCP listener on the ports from first to last: a
// client's flow is answered from the port it came to.
func ListenPorts(first, last uint16, baseISN uint32) (WirePacketConn, error) {
	return ListenAddrPorts(netip.IPv4Unspecified(), first, last, baseISN)
}

// ListenAddrPorts listens on one address family. Use :: for an IPv6-only
// wildcard listener; the existing ListenPorts entry point remains IPv4-only.
func ListenAddrPorts(local netip.Addr, first, last uint16, baseISN uint32) (WirePacketConn, error) {
	local = local.Unmap()
	if !local.IsValid() || local.Zone() != "" || first == 0 || first > last {
		return nil, errors.New("faketcp: invalid listen address or port range")
	}
	l := &Listener{peers: make(map[netip.AddrPort]*trackedPeer), strangers: make(map[netip.AddrPort]time.Time), nextISN: baseISN}
	s, err := openPortsSock(local, portRange{first, last}, netip.AddrPort{}, l.onPacket)
	if err != nil {
		return nil, err
	}
	l.s = s
	s.start() // safe now: l.s is set, so onPacket can dereference it
	return l, nil
}

// admission is whose SYNs a listener answers (Admit).
type admission struct {
	admit    func(isn uint32, from netip.AddrPort) bool
	stranger func(raw []byte)
}

// Admit sets whose SYNs the listener answers, by a new flow's initial
// sequence number and source. A refused flow's packets, its SYN first, go to
// stranger, or are dropped where that is nil. A nil admit answers every SYN.
func (l *Listener) Admit(admit func(isn uint32, from netip.AddrPort) bool, stranger func(raw []byte)) {
	if admit == nil {
		l.admission.Store(nil)
		return
	}
	if stranger == nil {
		stranger = func([]byte) {}
	}
	l.admission.Store(&admission{admit: admit, stranger: stranger})
}

// SendRaw puts a whole IP/TCP packet on the wire as it is.
func (l *Listener) SendRaw(pkt []byte) error {
	s, err := parsePacket(pkt)
	if err != nil {
		return err
	}
	return l.s.send(pkt, s.dstIP)
}

func (p *trackedPeer) local(s segment) bool {
	return p.ep.localIP == s.dstIP && p.ep.localPort == s.dstPort
}

// A pending replacement may still be fresh when its predecessor expires.
// Use the same expiry rule on lookup and on the periodic sweep.
func (l *Listener) peerLocked(src netip.AddrPort, now time.Time) *trackedPeer {
	tp := l.peers[src]
	if tp == nil {
		return nil
	}
	if tp.pending != nil && now.Sub(tp.pending.lastSeen) > peerTTL {
		tp.pending = nil
	}
	if now.Sub(tp.lastSeen) > peerTTL {
		l.releaseLocked(src, tp)
		return tp.pending
	}
	return tp
}

func (l *Listener) releaseLocked(src netip.AddrPort, tp *trackedPeer) {
	if tp.pending != nil {
		l.peers[src] = tp.pending
	} else {
		delete(l.peers, src)
	}
}

// peerFor selects the endpoint before delivery. A lost close can leave the
// previous use of the port alive. Only a completed handshake can replace it.
// The boolean reports a flow to hand to the listener's other handler.
func (l *Listener) peerFor(src netip.AddrPort, seg segment, ad *admission, now time.Time) (*trackedPeer, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	tp := l.peerLocked(src, now)
	if tp == nil && ad != nil {
		if at, ok := l.strangers[src]; ok {
			if now.Sub(at) <= peerTTL {
				l.strangers[src] = now
				return nil, true
			}
			delete(l.strangers, src)
		}
	}
	if seg.flags == flagSYN {
		if tp != nil {
			if tp.isn == seg.seq && tp.local(seg) {
				return tp, false // retransmission, no extension of the idle deadline
			}
			if tp.pending != nil && tp.pending.isn == seg.seq && tp.pending.local(seg) {
				return tp.pending, false
			}
		}
		if ad != nil && !ad.admit(seg.seq, src) {
			if tp == nil && len(l.strangers) < maxPeers {
				l.strangers[src] = now
			}
			return nil, tp == nil
		}
		if now.Sub(l.lastSweep) > peerSweepGap {
			l.sweepLocked(now)
			l.lastSweep = now
		}
		if tp == nil && len(l.peers) >= maxPeers {
			return nil, false
		}
		l.nextISN += 0x01000000
		next := &trackedPeer{isn: seg.seq, lastSeen: now, ep: newEndpoint(seg.dstIP, seg.dstPort, src.Addr(), src.Port(), l.nextISN, true)}
		if tp == nil || !tp.ep.Established() {
			l.peers[src] = next
		} else {
			tp.pending = next
		}
		return next, false
	}
	if tp == nil {
		return nil, false
	}
	if next := tp.pending; next != nil && next.local(seg) &&
		seg.flags&(flagSYN|flagACK|flagFIN|flagRST) == flagACK && seg.ack == next.ep.synSeq+1 && seg.seq == next.isn+1 {
		tp = next
		l.peers[src] = tp
	}
	if !tp.local(seg) {
		return nil, false
	}
	tp.lastSeen = now
	return tp, false
}

func (l *Listener) onPacket(src netip.AddrPort, _ netip.Addr, raw []byte) {
	seg, err := parsePacket(raw)
	if err != nil {
		return
	}
	ad := l.admission.Load()
	tp, stranger := l.peerFor(src, seg, ad, time.Now())
	if stranger {
		ad.stranger(raw)
	}
	if tp == nil {
		return
	}
	ep := tp.ep
	send, deliver := ep.onSegment(seg)
	ep.mu.Lock()
	closed := ep.st == stateClosed
	ep.mu.Unlock()
	if closed {
		l.mu.Lock()
		if l.peers[src] == tp {
			l.releaseLocked(src, tp)
		}
		l.mu.Unlock()
	}
	dip := src.Addr()
	for _, p := range send {
		_ = l.s.send(p, dip)
	}
	for _, d := range deliver {
		l.s.deliver(d, src)
	}
}

// sweepLocked drops peers, and strangers, idle longer than peerTTL. Caller
// holds l.mu.
func (l *Listener) sweepLocked(now time.Time) {
	for k := range l.peers {
		l.peerLocked(k, now)
	}
	for k, at := range l.strangers {
		if now.Sub(at) > peerTTL {
			delete(l.strangers, k)
		}
	}
}

func (l *Listener) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	return l.deadline.read(b, l.s.recvCh, l.s.closed)
}

func (l *Listener) WriteTo(b []byte, peer netip.AddrPort) (int, error) {
	if len(b) > MaxPayload {
		return 0, fmt.Errorf("faketcp: datagram %d exceeds max payload %d", len(b), MaxPayload)
	}
	l.mu.Lock()
	tp := l.peers[peer]
	l.mu.Unlock()
	if tp == nil {
		return 0, errors.New("faketcp: no such peer")
	}
	pkt := tp.ep.Seal(b)
	if pkt == nil {
		return 0, errors.New("faketcp: peer not established")
	}
	if err := l.s.send(pkt, peer.Addr()); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (l *Listener) SetReadDeadline(t time.Time) error {
	l.deadline.set(t)
	return nil
}

func (l *Listener) Close() error { return l.s.close() }

// attachPortFilter narrows the raw socket to TCP segments whose dst port is
// one of ours, so we don't wake on the host's other TCP traffic. Classic BPF
// over the IPv4 packet: A = IHL*4; A = halfword at [A+2] (TCP dst port);
// accept iff first <= A <= last.
func attachPortFilter(fd int, port portRange, ipv6 bool) error {
	prog := portFilter(port, ipv6)
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
		Len: uint16(len(prog)), Filter: &prog[0],
	})
}

func portFilter(port portRange, ipv6 bool) []unix.SockFilter {
	const (
		ldB    = 0x30 // BPF_LD|BPF_B|BPF_ABS
		andK   = 0x54 // BPF_ALU|BPF_AND|BPF_K
		lshK   = 0x64 // BPF_ALU|BPF_LSH|BPF_K
		tax    = 0x07 // BPF_MISC|BPF_TAX
		ldhInd = 0x48 // BPF_LD|BPF_H|BPF_IND
		jgeK   = 0x35 // BPF_JMP|BPF_JGE|BPF_K
		jgtK   = 0x25 // BPF_JMP|BPF_JGT|BPF_K
		retK   = 0x06 // BPF_RET|BPF_K
	)
	prog := []unix.SockFilter{
		{Code: ldB, K: 0},     // A = IP[0]
		{Code: andK, K: 0x0f}, // A &= 0x0f
		{Code: lshK, K: 2},    // A <<= 2  (IHL*4)
		{Code: tax},           // X = A
		{Code: ldhInd, K: 2},  // A = [X+2] = TCP dst port
		{Code: jgeK, Jt: 0, Jf: 2, K: uint32(port.first)}, // below first: drop
		{Code: jgtK, Jt: 1, Jf: 0, K: uint32(port.last)},  // above last: drop
		{Code: retK, K: 0xFFFFFFFF},                       // accept whole packet
		{Code: retK, K: 0},                                // drop
	}
	if ipv6 {
		// IPv6 raw receives begin at TCP, without an IP header.
		prog = append([]unix.SockFilter{{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 2}}, prog[5:]...)
	}
	return prog
}
