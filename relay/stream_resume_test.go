// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// Keep the session, stream and rate negotiation real, with no network I/O.
func streamLinks(t *testing.T, caps crypto.Caps) (*link.Link, *link.Link) {
	t.Helper()
	key := make([]byte, crypto.PSKSize)
	i, err := crypto.NewInitiator(key)
	if err != nil {
		t.Fatal(err)
	}
	r := crypto.NewResponder(key)
	i.Announce(caps)
	r.Announce(caps)
	h, err := i.Hello()
	if err != nil {
		t.Fatal(err)
	}
	resp, ss, err := r.Accept(h)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := i.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}
	makeLink := func(s *crypto.Session) *link.Link {
		l, err := link.New(s, sizing.Window{}, 1440, sizing.Auto)
		if err != nil {
			t.Fatal(err)
		}
		l.CapWireSize()
		return l
	}
	return makeLink(cli), makeLink(ss)
}

type streamTestWire struct {
	packetWire
	packets chan []byte
}

func (w streamTestWire) Write(p []byte) (int, error)                      { w.packets <- p; return len(p), nil }
func (w streamTestWire) WriteToUDP(p []byte, _ *net.UDPAddr) (int, error) { return w.Write(p) }
func (w streamTestWire) Read([]byte) (int, error)                         { return 0, net.ErrClosed }

func (w streamTestWire) next(t *testing.T, l *link.Link, typ link.EventType) link.Event {
	t.Helper()
	timeout := time.After(2 * time.Second)
	for {
		select {
		case b := <-w.packets:
			evs, err := l.Decode(b)
			if err != nil {
				t.Fatal(err)
			}
			for _, ev := range evs {
				if ev.Type == typ {
					return ev
				}
			}
		case <-timeout:
			t.Fatalf("no event %v", typ)
		}
	}
}

func TestStreamResumeAfterStateLoss(t *testing.T) {
	const caps = crypto.CapStream | crypto.CapStreamRate | crypto.CapRateOnOpen | crypto.CapStreamResume | crypto.CapExactTally
	a, b := streamLinks(t, caps)
	up := streamTestWire{packets: make(chan []byte, 128)}
	down := streamTestWire{packets: make(chan []byte, 128)}
	c := &Client{cfg: Config{Transport: "faketcp", UploadRate: 20e6, DownloadRate: 100e6}, link: a, tun: up, sessionOf: "exit"}
	defer c.closeStreams()
	s := &Server{cfg: Config{Streams: true}, conn: down}
	// An OPEN must never reach a real target, including on failure.
	s.streamDial = func(context.Context, string) (net.Conn, error) { return nil, net.ErrClosed }
	defer s.closeStreams()
	ss := &serverSession{key: &serverKey{}, link: b, peer: &net.UDPAddr{}, born: 1}
	cs := c.streamConn(crypto.CapStream)
	if _, err := cs.conn.Open("test:1"); err != nil {
		t.Fatal(err)
	}
	first := up.next(t, b, link.EventStream)
	if first.Resume {
		t.Fatal("new connection required prior state")
	}
	s.onStream(t.Context(), ss, first)
	st := s.streamConns[streamKey{ss.key, cs.token}]
	waitFor(t, func() bool { return st.conn.Stats().PacingRate == 100e6/8 })
	c.onStream(down.next(t, a, link.EventStream))
	if !cs.confirmed.Load() {
		t.Fatal("missing stream confirmation")
	}

	// Replacing the session keeps live state. Losing it on the server
	// requires GONE even if the very first notification is lost.
	nextA, nextB := streamLinks(t, caps)
	nextWire := streamTestWire{packets: make(chan []byte, 128)}
	c.mu.Lock()
	c.link, c.tun = nextA, nextWire
	c.mu.Unlock()
	newer := &serverSession{key: ss.key, link: nextB, peer: ss.peer, born: 2}
	c.streamsAfterHandshake("exit", nextA)
	ev := nextWire.next(t, nextB, link.EventStream)
	if !ev.Resume {
		t.Fatal("reconnection can recreate old token")
	}
	s.onStream(t.Context(), newer, ev)
	if st.cur.Load() != newer || st.conn.Stats().PacingRate != 100e6/8 {
		t.Fatal("live connection was replaced")
	}
	restartedWire := streamTestWire{packets: make(chan []byte, 128)}
	restarted := &Server{cfg: Config{Streams: true}, conn: restartedWire, streamDial: s.streamDial}
	defer restarted.closeStreams()
	for range 2 {
		restarted.onStream(t.Context(), newer, ev)
		if len(restarted.streamConns) != 0 {
			t.Fatal("continuation created state on a fresh server")
		}
	}
	_ = restartedWire.next(t, nextA, link.EventStream)
	c.onStream(restartedWire.next(t, nextA, link.EventStream))
	select {
	case <-cs.conn.Done():
	case <-time.After(time.Second):
		t.Fatal("GONE did not close old connection")
	}
	fresh := c.streamConn(crypto.CapStream)
	if fresh == cs {
		t.Fatal("reused lost connection")
	}
	if _, err := fresh.conn.Open("test:2"); err != nil {
		t.Fatal(err)
	}
	for {
		ev = nextWire.next(t, nextB, link.EventStream)
		if ev.Token == fresh.token {
			break
		}
	}
	if ev.Resume {
		t.Fatal("fresh OPEN sent as a continuation")
	}
	restarted.onStream(t.Context(), newer, ev)
	restored := restarted.streamConns[streamKey{ss.key, fresh.token}]
	waitFor(t, func() bool { return restored.conn.Stats().PacingRate == 100e6/8 })
}

func TestStreamResumeNegotiation(t *testing.T) {
	for _, caps := range []crypto.Caps{crypto.CapStream, crypto.CapStream | crypto.CapStreamResume} {
		a, b := streamLinks(t, caps)
		data := []byte("stream packet")
		w, err := a.EncodeStreamResume(0xfedcba98, data, false)
		if err != nil {
			t.Fatal(err)
		}
		evs, err := b.Decode(w)
		if err != nil || len(evs) == 0 || evs[0].Resume != (caps&crypto.CapStreamResume != 0) || evs[0].Token != 0xfedcba98 || !bytes.Equal(evs[0].Data, data) {
			t.Fatalf("caps %d: %v %v", caps, evs, err)
		}
	}
}
