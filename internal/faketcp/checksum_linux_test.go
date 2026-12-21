// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package faketcp

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// The observed Android modem packets carry the folded pseudo-header sum in
// the TCP checksum field, as CHECKSUM_PARTIAL does before checksum completion.
func partialPacket(t *testing.T, packet []byte) []byte {
	t.Helper()
	if _, err := parsePacket(packet); err != nil {
		t.Fatalf("invalid source packet: %v", err)
	}
	packet = bytes.Clone(packet)
	var pseudo [40]byte
	var tcp []byte
	if packet[0]>>4 == 4 {
		ihl := int(packet[0]&15) * 4
		tcp = packet[ihl:int(binary.BigEndian.Uint16(packet[2:4]))]
		copy(pseudo[:8], packet[12:20])
		pseudo[9] = 6
		binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcp)))
		binary.BigEndian.PutUint16(tcp[16:18], ^checksum(pseudo[:12]))
	} else {
		tcp = packet[ipv6HdrLen:]
		copy(pseudo[:32], packet[8:40])
		binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(tcp)))
		pseudo[39] = 6
		binary.BigEndian.PutUint16(tcp[16:18], ^checksum(pseudo[:]))
	}
	return packet
}

func TestRawReceivePartialChecksumSYNACK(t *testing.T) {
	for _, pair := range [][2]string{{"192.0.2.1", "198.51.100.2"}, {"2001:db8::1", "2001:db8::2"}} {
		t.Run(pair[0], func(t *testing.T) {
			clientIP, serverIP := netip.MustParseAddr(pair[0]), netip.MustParseAddr(pair[1])
			client := newEndpoint(clientIP, 40000, serverIP, 443, 1000, false)
			server := newEndpoint(serverIP, 443, clientIP, 40000, 5000, true)
			synack, _ := server.OnPacket(client.Open())
			sock := &rawSock{localIP: clientIP, ports: onePort(40000), onPkt: func(_ netip.AddrPort, _ netip.Addr, raw []byte) {
				client.OnPacket(raw)
			}}
			sock.take(partialPacket(t, synack[0]))
			if !client.Established() {
				t.Fatal("correct SYN-ACK with partial checksum was dropped before establishment")
			}
		})
	}
}

func TestRawReceivePartialChecksumHandshakeAndData(t *testing.T) {
	for _, pair := range [][2]string{{"192.0.2.1", "198.51.100.2"}, {"2001:db8::1", "2001:db8::2"}} {
		t.Run(pair[0], func(t *testing.T) {
			clientIP, serverIP := netip.MustParseAddr(pair[0]), netip.MustParseAddr(pair[1])
			client := newEndpoint(clientIP, 40000, serverIP, 443, 1000, false)
			server := newEndpoint(serverIP, 443, clientIP, 40000, 5000, true)
			var send, deliver [][]byte
			receiver := func(ep *Endpoint) *rawSock {
				return &rawSock{localIP: ep.localIP, ports: onePort(ep.localPort), onPkt: func(_ netip.AddrPort, _ netip.Addr, raw []byte) {
					// Endpoint uses the strict parser again: fixing only the first
					// check must not leave a second drop inside the state machine.
					if _, err := parsePacket(raw); err != nil {
						t.Fatalf("receive boundary did not complete the checksum: %v", err)
					}
					send, deliver = ep.OnPacket(raw)
				}}
			}
			clientSock, serverSock := receiver(client), receiver(server)
			serverSock.take(partialPacket(t, client.Open()))
			if len(send) != 1 {
				t.Fatal("partial-checksum SYN was discarded")
			}
			synack := partialPacket(t, send[0])
			if _, err := parsePacket(synack); err != errChecksum {
				t.Fatalf("fixture must reproduce the strict checksum failure, got %v", err)
			}
			clientSock.take(synack)
			if !client.Established() || len(send) != 1 {
				t.Fatal("partial-checksum SYN-ACK did not establish the client")
			}
			serverSock.take(partialPacket(t, send[0]))
			if !server.Established() {
				t.Fatal("partial-checksum ACK did not establish the server")
			}
			for _, body := range []string{"even", "odd", ""} {
				for _, direction := range []struct {
					from *Endpoint
					to   *rawSock
				}{{client, serverSock}, {server, clientSock}} {
					direction.to.take(partialPacket(t, direction.from.Seal([]byte(body))))
					if body == "" {
						if len(deliver) != 0 {
							t.Fatal("empty ACK delivered data")
						}
					} else if len(deliver) != 1 || string(deliver[0]) != body {
						t.Fatalf("partial-checksum payload %q was discarded: %q", body, deliver)
					}
				}
			}
		})
	}
}

func TestRawReceiveChecksumStillRejectsCorruption(t *testing.T) {
	for _, pair := range [][2]string{{"192.0.2.1", "198.51.100.2"}, {"2001:db8::1", "2001:db8::2"}} {
		t.Run(pair[0], func(t *testing.T) {
			src, dst := netip.MustParseAddr(pair[0]), netip.MustParseAddr(pair[1])
			packet := buildPacket(segment{srcIP: src, dstIP: dst, srcPort: 40000, dstPort: 443, seq: 1000, ack: 5001, flags: flagACK, payload: []byte("payload")})
			hdr, address := ipv4HdrLen, 12
			if src.Is6() {
				hdr, address = ipv6HdrLen, 8
			}
			seen := 0
			sock := &rawSock{localIP: dst, ports: onePort(443), onPkt: func(netip.AddrPort, netip.Addr, []byte) { seen++ }}
			for _, offset := range []int{address, hdr, hdr + 4, hdr + 8, hdr + 16, len(packet) - 1} {
				bad := bytes.Clone(packet)
				bad[offset] ^= 1
				sock.take(bad)
			}
			for n := 0; n < len(packet); n++ {
				sock.take(bytes.Clone(packet[:n]))
			}
			badOffset := partialPacket(t, packet)
			badOffset[hdr+12] = 0xf0
			sock.take(badOffset)
			wrongPort := partialPacket(t, buildPacket(segment{srcIP: src, dstIP: dst, srcPort: 40000, dstPort: 444, flags: flagSYN}))
			sock.take(wrongPort)
			wrongIP := partialPacket(t, buildPacket(segment{srcIP: dst, dstIP: src, srcPort: 40000, dstPort: 443, flags: flagSYN}))
			sock.take(wrongIP)
			if seen != 0 {
				t.Fatalf("delivered %d corrupt, truncated or misaddressed packets", seen)
			}
			original := bytes.Clone(packet)
			sock.take(packet)
			if seen != 1 || !bytes.Equal(packet, original) {
				t.Fatal("valid completed-checksum packet was changed or dropped")
			}
		})
	}
}

func TestRawReceiveCompletedChecksumEqualToPartialSeed(t *testing.T) {
	// Independently calculated windows make the full checksum equal to the
	// pseudo-header sum. Such a normal packet must pass without modification.
	for _, test := range []struct {
		src, dst string
		window   uint16
	}{{"192.0.2.1", "198.51.100.2", 4366}, {"2001:db8::1", "2001:db8::2", 12947}} {
		t.Run(test.src, func(t *testing.T) {
			src, dst := netip.MustParseAddr(test.src), netip.MustParseAddr(test.dst)
			packet := buildPacket(segment{srcIP: src, dstIP: dst, srcPort: 40000, dstPort: 443, seq: 1000, ack: 5001, flags: flagACK, window: test.window, payload: []byte("collision")})
			before := bytes.Clone(packet)
			if !bytes.Equal(packet, partialPacket(t, packet)) {
				t.Fatal("fixture's full checksum does not equal its partial seed")
			}
			seen := false
			sock := &rawSock{localIP: dst, ports: onePort(443), onPkt: func(netip.AddrPort, netip.Addr, []byte) { seen = true }}
			sock.take(packet)
			if !seen || !bytes.Equal(before, packet) {
				t.Fatal("valid checksum equal to seed was dropped or modified")
			}
		})
	}
}
