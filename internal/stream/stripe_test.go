// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"testing"
	"time"
)

type hand struct {
	t      *testing.T
	now    time.Time
	a, b   *Conn
	ab, ba [][]byte // sent, and not yet delivered or lost
	sent   [][]byte // every packet a sent
}

func newHand(t *testing.T, ahead bool) *hand {
	h := &hand{t: t, now: time.Now()}
	fits := func(p []byte) {
		if len(p) > 1300 {
			t.Errorf("a packet of %d bytes where 1300 is the most", len(p))
		}
	}
	h.a = newConn(Config{ExactTally: true, Client: true, TailRepair: ahead, Send: func(p []byte, _ bool) error {
		fits(p)
		h.ab = append(h.ab, p)
		h.sent = append(h.sent, p)
		return nil
	}})
	h.b = newConn(Config{ExactTally: true, TailRepair: ahead, Send: func(p []byte, _ bool) error { fits(p); h.ba = append(h.ba, p); return nil }})
	return h
}

// peer is the stream the far end has been opened, without waiting for one.
func (h *hand) peer() *Stream {
	h.t.Helper()
	select {
	case s := <-h.b.accept:
		return s
	default:
		h.t.Fatal("the far end has heard of no stream")
		return nil
	}
}

// turn is one turn of an end's loop, without its pacing or its window: the
// timers, then everything it has to send.
func (h *hand) turn(c *Conn) {
	c.look()
	c.onTimers(h.now)
	c.queueWindowUpdates(h.now)
	c.stripesReview(h.now)
	for i := 0; i < 4096; i++ {
		probe := c.probesDue > 0
		sent, eliciting := c.sendPacket(h.now, 1300, true)
		if !sent {
			break
		}
		if probe && eliciting {
			c.probesDue--
		}
	}
	c.wakeWriters()
	if !c.wantSend() {
		c.quiet(h.now, false)
	}
}

// deliver hands what one end sent to the other, but for the packets lose
// says are lost.
func (h *hand) deliver(to *Conn, lose func(i int, p []byte) bool) {
	q := &h.ab
	if to == h.a {
		q = &h.ba
	}
	pkts := *q
	*q = nil
	for i, p := range pkts {
		if lose == nil || !lose(i, p) {
			to.onPacket(append([]byte(nil), p...), h.now)
		}
	}
}

func (h *hand) wait(d time.Duration) { h.now = h.now.Add(d) }

// trip is a's turn, the way to b, b's turn once its ACK is due, and the way
// back.
func (h *hand) trip(loseAB, loseBA func(i int, p []byte) bool) {
	h.turn(h.a)
	h.wait(20 * time.Millisecond)
	h.deliver(h.b, loseAB)
	h.wait(10 * time.Millisecond)
	h.turn(h.b)
	h.wait(20 * time.Millisecond)
	h.deliver(h.a, loseBA)
}

// taken reads what a stream holds in order, without waiting for more.
func taken(s *Stream) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := make([]byte, s.readQ.len())
	n := s.readQ.read(b)
	s.consumed += uint64(n)
	return b[:n]
}
