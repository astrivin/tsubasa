// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package faketcp

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

func TestPortFilterUsesCorrectHeaderOffset(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		filters := portFilter(portRange{4500, 4507}, ipv6)
		raw := make([]bpf.RawInstruction, len(filters))
		for i, f := range filters {
			raw[i] = bpf.RawInstruction{Op: f.Code, Jt: f.Jt, Jf: f.Jf, K: f.K}
		}
		instructions, ok := bpf.Disassemble(raw)
		if !ok {
			t.Fatal("invalid BPF instructions")
		}
		vm, err := bpf.NewVM(instructions)
		if err != nil {
			t.Fatal(err)
		}
		ip := netip.MustParseAddr("127.0.0.1")
		if ipv6 {
			ip = netip.IPv6Loopback()
		}
		for _, port := range []uint16{4499, 4500, 4503, 4507, 4508} {
			pkt := buildPacket(segment{srcIP: ip, dstIP: ip, srcPort: 40000, dstPort: port, flags: flagACK})
			if ipv6 {
				pkt = pkt[ipv6HdrLen:]
			}
			got, err := vm.Run(pkt)
			if err != nil || (got != 0) != (port >= 4500 && port <= 4507) {
				t.Fatalf("IPv6=%v port=%d result=%d error=%v", ipv6, port, got, err)
			}
		}
	}
}

func TestIPv6PktinfoReconstructsPacket(t *testing.T) {
	src, dst := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	pkt := buildPacket(segment{srcIP: src, dstIP: dst, srcPort: 40000, dstPort: 443, flags: flagACK, payload: []byte("pktinfo")})
	clear(pkt[:ipv6HdrLen])
	cmsg := func(typ int32, body []byte) []byte {
		b := make([]byte, unix.CmsgSpace(len(body)))
		h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
		h.Level, h.Type = unix.IPPROTO_IPV6, typ
		h.SetLen(unix.CmsgLen(len(body)))
		copy(b[unix.CmsgLen(0):], body)
		return b
	}
	info := make([]byte, unix.SizeofInet6Pktinfo)
	copy(info, dst.AsSlice())
	hop := make([]byte, 4)
	binary.NativeEndian.PutUint32(hop, 55)
	oob := append(cmsg(unix.IPV6_PKTINFO, info), cmsg(unix.IPV6_HOPLIMIT, hop)...)
	from := &unix.SockaddrInet6{Addr: src.As16()}
	if !ipv6Header(pkt, len(pkt)-ipv6HdrLen, from, oob) {
		t.Fatal("pktinfo was rejected")
	}
	seg, err := parsePacket(pkt)
	if err != nil || seg.srcIP != src || seg.dstIP != dst || seg.ttl != 55 || string(seg.payload) != "pktinfo" {
		t.Fatalf("reconstructed packet: %+v, %v", seg, err)
	}
	if ipv6Header(pkt, len(pkt)-ipv6HdrLen, from, nil) {
		t.Fatal("accepted IPv6 without its destination")
	}
}

func TestTCPReservationUsesKernelPorts(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "::1"} {
		t.Run(addr, func(t *testing.T) {
			ip := netip.MustParseAddr(addr)
			fd, first, err := reserveTCP(ip, 0)
			if errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EADDRNOTAVAIL) {
				t.Skip(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if fd >= 0 {
					_ = unix.Close(fd)
				}
			}()
			other, second, err := reserveTCP(ip, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(other)
			if first == 0 || second == 0 || first == second {
				t.Fatalf("ports %d, %d", first, second)
			}
			if duplicate, _, err := reserveTCP(ip, first); err == nil {
				unix.Close(duplicate)
				t.Fatal("a reserved TCP port was allocated again")
			}
			if err := unix.Close(fd); err != nil {
				t.Fatal(err)
			}
			fd = -1
			listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: ip.AsSlice(), Port: int(first)})
			if err != nil {
				t.Fatalf("released port is not available: %v", err)
			}
			listener.Close()
		})
	}
}

func TestTakeHonorsBoundLocalIP(t *testing.T) {
	local, other := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	seen := 0
	s := &rawSock{localIP: local, ports: onePort(443), onPkt: func(netip.AddrPort, netip.Addr, []byte) { seen++ }}
	packet := func(dst netip.Addr, port uint16) []byte {
		return buildPacket(segment{srcIP: other, dstIP: dst, srcPort: 40000, dstPort: port, flags: flagSYN})
	}
	s.take(packet(other, 443))
	s.take(packet(local, 444))
	if seen != 0 {
		t.Fatal("accepted another local address or port")
	}
	s.take(packet(local, 443))
	if seen != 1 {
		t.Fatal("discarded the bound address and port")
	}
}

// Exercise IPv6 raw send, BPF and pktinfo over loopback without changing the
// firewall. No FakeTCP handshake is needed; kernel RSTs carry no test payload.
func TestIPv6RawSocketPacket(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("TSUBASA_TEST_NETNS") != "1" {
		t.Skip("raw sockets in a dedicated test network namespace")
	}
	old := ip6tablesExec
	defer func() { ip6tablesExec = old }()
	ip6tablesExec = func(...string) ([]byte, error) { return nil, nil }
	ip := netip.IPv6Loopback()
	received := make(chan []byte, 4)
	s, err := openPortsSock(ip, onePort(0), netip.AddrPort{}, func(_ netip.AddrPort, _ netip.Addr, b []byte) {
		seg, err := parsePacket(b)
		if err == nil && len(seg.payload) > 0 {
			received <- append([]byte(nil), seg.payload...)
		}
	})
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EADDRNOTAVAIL) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	s.start()
	defer s.close()
	source, port, err := reserveTCP(ip, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(source)
	pkt := buildPacket(segment{srcIP: ip, dstIP: ip, srcPort: port, dstPort: s.ports.first, seq: 100, flags: flagPSH | flagACK, ttl: 64, payload: []byte("IPv6 raw TCP")})
	if err := s.send(pkt, ip); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if string(got) != "IPv6 raw TCP" {
			t.Fatalf("received %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("IPv6 raw socket did not receive its packet")
	}
}

func TestIPv6ListenerRangeAndAutomaticPort(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("TSUBASA_TEST_NETNS") != "1" {
		t.Skip("raw sockets and firewall in a dedicated test network namespace")
	}
	ip := netip.IPv6Loopback()
	l, err := ListenAddrPorts(ip, 40400, 40401, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, port := range []uint16{40400, 40401} {
		c, err := Dial(ip, 0, netip.AddrPortFrom(ip, port), uint32(port), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte("hello")); err != nil {
			c.Close()
			t.Fatal(err)
		}
		buf := make([]byte, 32)
		_ = l.SetReadDeadline(time.Now().Add(time.Second))
		n, from, err := l.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "hello" || from.Port() == 0 {
			c.Close()
			t.Fatalf("read %q from %v: %v", buf[:n], from, err)
		}
		if _, err := l.WriteTo([]byte("reply"), from); err != nil {
			c.Close()
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		n, err = c.Read(buf)
		if err != nil || string(buf[:n]) != "reply" {
			c.Close()
			t.Fatalf("reply %q: %v", buf[:n], err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		// Closing the wire also releases its bind-only TCP reservation.
		until := time.Now().Add(time.Second)
		for {
			fd, _, err := reserveTCP(ip, from.Port())
			if err == nil {
				unix.Close(fd)
				break
			}
			if !errors.Is(err, unix.EADDRINUSE) || time.Now().After(until) {
				t.Fatalf("closed wire kept TCP port %d: %v", from.Port(), err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}
