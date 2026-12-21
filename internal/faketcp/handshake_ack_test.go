// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import "testing"

func TestClientHandshakeRejectsWrongAcknowledgment(t *testing.T) {
	for _, isn := range []uint32{1000, 0xffffffff} {
		client := NewEndpoint(cIP, 40000, sIP, 443, isn, false)
		server := NewEndpoint(sIP, 443, cIP, 40000, isn+5000, true)
		synack, _ := server.OnPacket(client.Open())
		s, err := parsePacket(synack[0])
		if err != nil {
			t.Fatal(err)
		}
		for _, ack := range []uint32{isn, isn + 2} {
			s.ack = ack
			if send, _ := client.OnPacket(buildPacket(s)); len(send) != 0 || client.Established() {
				t.Fatalf("client ISN %d accepted SYN-ACK acknowledgment %d", isn, ack)
			}
		}
		ack, _ := client.OnPacket(synack[0])
		if len(ack) != 1 || !client.Established() {
			t.Fatal("valid SYN-ACK did not establish client")
		}
	}
}

func TestServerHandshakeRejectsWrongAcknowledgment(t *testing.T) {
	for _, isn := range []uint32{5000, 0xffffffff} {
		client := NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
		server := NewEndpoint(sIP, 443, cIP, 40000, isn, true)
		synack, _ := server.OnPacket(client.Open())
		final, _ := client.OnPacket(synack[0])
		s, err := parsePacket(final[0])
		if err != nil {
			t.Fatal(err)
		}
		for _, ack := range []uint32{server.synSeq, server.synSeq + 2} {
			s.ack = ack
			server.OnPacket(buildPacket(s))
			if server.Established() {
				t.Fatalf("server accepted ACK acknowledgment %d", ack)
			}
		}
		// The pure ACK can be lost: later data still completes the handshake,
		// even if its sequence advanced because an earlier datagram was lost.
		client.Seal([]byte("lost"))
		_, delivered := server.OnPacket(client.Seal([]byte("first received")))
		if !server.Established() || len(delivered) != 1 || string(delivered[0]) != "first received" {
			t.Fatal("valid data ACK after loss did not establish server")
		}
	}
}
