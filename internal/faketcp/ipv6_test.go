// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestIPv6PacketChecksumAndLength(t *testing.T) {
	in := segment{
		srcIP: netip.MustParseAddr("2001:db8::1"), dstIP: netip.MustParseAddr("2001:db8::2"),
		srcPort: 40000, dstPort: 443, seq: 0x11223344, ack: 0x55667788,
		flags: flagPSH | flagACK, window: 4096, ttl: 64, payload: []byte("hello"),
	}
	pkt := buildPacket(in)
	if len(pkt) != 65 || pkt[0] != 0x60 || binary.BigEndian.Uint16(pkt[4:6]) != 25 {
		t.Fatalf("bad IPv6 header: %x", pkt)
	}
	// Independently computed Internet checksum for the IPv6 pseudo-header,
	// the TCP header above and the five bytes "hello".
	if got := binary.BigEndian.Uint16(pkt[56:58]); got != 0x5130 {
		t.Fatalf("TCP checksum = %04x, want 5130", got)
	}
	out, err := parsePacket(pkt)
	if err != nil || out.srcIP != in.srcIP || out.dstIP != in.dstIP || !bytes.Equal(out.payload, in.payload) {
		t.Fatalf("IPv6 round trip: %+v, %v", out, err)
	}
	for _, size := range []uint16{0, 19, 26} {
		bad := bytes.Clone(pkt)
		binary.BigEndian.PutUint16(bad[4:6], size)
		if _, err := parsePacket(bad); err != errShort {
			t.Fatalf("IPv6 payload length %d accepted: %v", size, err)
		}
	}
	pkt[len(pkt)-1] ^= 1
	if _, err := parsePacket(pkt); err != errChecksum {
		t.Fatalf("corrupted IPv6 TCP checksum accepted: %v", err)
	}
}

func TestIPv6EndpointHandshakeAndReordering(t *testing.T) {
	a, b := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	client := newEndpoint(a, 40000, b, 443, 1000, false)
	server := newEndpoint(b, 443, a, 40000, 5000, true)
	handshake(t, client, server)
	first, second := client.Seal([]byte("one")), client.Seal([]byte("two"))
	for _, packet := range [][]byte{second, first} {
		_, got := server.OnPacket(packet)
		if len(got) != 1 {
			t.Fatal("reordered IPv6 data was discarded")
		}
	}
	_, got := client.OnPacket(server.Seal([]byte("reply")))
	if len(got) != 1 || string(got[0]) != "reply" {
		t.Fatalf("IPv6 reply = %q", got)
	}
}
