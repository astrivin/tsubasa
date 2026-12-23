// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"bytes"
	"math/rand/v2"
	"testing"
	"time"
)

func TestRecoverWithArrivalsAboveSettled(t *testing.T) {
	for _, tc := range []struct {
		name     string
		offset   int
		dropLast bool
	}{
		{"first bytes", 0, false}, {"middle", 2, false}, {"lost final report", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHand(t, true)
			s, err := h.a.Open("x:1")
			if err != nil {
				t.Fatal(err)
			}
			h.turn(h.a)
			h.wait(90 * time.Millisecond)
			h.deliver(h.b, nil)
			peer := h.peer()
			h.b.loss.remember(.025)
			h.a.arr.late = 10 * time.Millisecond
			body := randomBytes(16 << 10)
			if _, err := peer.Write(body); err != nil {
				t.Fatal(err)
			}
			peer.CloseWrite()
			h.turn(h.b)
			h.wait(3 * time.Millisecond)
			h.turn(h.b)
			pk := h.ba
			h.ba = nil
			h.wait(87 * time.Millisecond)
			for i, p := range pk[:tc.offset+7] {
				if i < tc.offset || i == tc.offset+6 {
					h.a.onPacket(p, h.now)
				}
			}
			h.turn(h.a)
			h.wait(4 * time.Millisecond)
			for _, p := range pk[tc.offset+7:] {
				h.a.onPacket(p, h.now)
			}
			h.turn(h.a)
			h.wait(6 * time.Millisecond)
			h.turn(h.a)
			if h.a.arr.open != 0 || h.a.arr.top < h.a.arr.settled || s.recvNext >= uint64(len(body)) {
				t.Fatal("expected a gap below already received packets")
			}
			if tc.dropLast {
				h.ab = h.ab[:len(h.ab)-1]
			}
			h.wait(90 * time.Millisecond)
			h.deliver(h.b, nil)
			h.turn(h.b)
			if tc.dropLast {
				h.wait(h.b.pto())
				h.turn(h.b)
				if h.b.ptoTotal == 0 {
					t.Fatal("no probe after lost final report")
				}
			}
			if len(h.ba) == 0 {
				t.Fatal("no repair after the last report", h.b.dump(h.now))
			}
			h.wait(90 * time.Millisecond)
			h.deliver(h.a, nil)
			if tc.dropLast {
				h.wait(10 * time.Millisecond)
				h.trip(nil, nil)
			}
			if got := taken(s); !bytes.Equal(got, body) {
				t.Fatalf("received %d of %d bytes", len(got), len(body))
			}
		})
	}
}

// Compare compressed reports with an independent record of individual
// arrivals. Shuffle and duplicate members and repairs across stripes.
func TestStripeFlightMatchesPacketHistory(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 9))
	for trial := 0; trial < 40; trial++ {
		h := newHand(t, true)
		h.a.loss.remember(.08)
		h.b.arr.late = 7 * time.Millisecond
		s, _ := h.a.Open("x:1")
		s.Write(make([]byte, 230<<10))
		h.turn(h.a)
		h.wait(4 * time.Millisecond)
		h.turn(h.a)
		if len(h.a.stripes) < 2 || h.a.repairsSent == 0 {
			t.Fatal("need multiple stripes and repairs")
		}
		seen := make(map[uint64]bool)
		for i, j := range rng.Perm(len(h.ab)) {
			if rng.IntN(5) == 0 {
				continue
			}
			p := h.ab[j]
			pn, _, _, _ := parsePacket(p)
			seen[pn] = true
			h.b.onPacket(p, h.now)
			if i%3 == 0 {
				h.b.onPacket(p, h.now)
			}
			if i%11 != 0 {
				continue
			}
			h.wait(time.Millisecond)
			r := &reader{b: h.b.appendReport(nil, h.now, 1300)[1:]}
			report := readTally(r, true)
			if report == nil || !h.a.validCounts(report) {
				t.Fatalf("invalid report at trial %d packet %d", trial, pn)
			}
			h.a.onTally(report, h.now)
			for _, st := range h.a.stripes {
				if st.got == st.k {
					continue
				} // complete, possibly rebuilt
				count := func(ps []*sentPacket) (held, flying int) {
					for _, p := range ps {
						if seen[p.pn] {
							held++
						} else if p.pn >= report.settled {
							flying++
						}
					}
					return
				}
				got, fly := count(st.members)
				repGot, repFly := count(st.reps)
				if got != st.got || fly != st.fly || repGot != st.repGot || repFly != st.repFly {
					t.Fatalf("stripe %d at %d: held/in flight %d/%d and repairs %d/%d, want %d/%d and %d/%d", st.first, report.settled, st.got, st.fly, st.repGot, st.repFly, got, fly, repGot, repFly)
				}
			}
		}
	}
}

func TestRestartWithOverlappingStripesSignalsGone(t *testing.T) {
	h := newHand(t, true)
	s, _ := h.a.Open("target:1")
	h.trip(nil, nil)
	h.peer().Write(make([]byte, 64<<10))
	for range 6 {
		h.trip(nil, nil)
	}
	if len(taken(s)) != 64<<10 {
		t.Fatal("old response incomplete")
	}
	// The server lost its history. Its first small response reuses the
	// first packet number of the previous, much larger response.
	h.b.Close()
	h.b = newConn(h.b.cfg)
	h.a.pingDue = true
	h.trip(nil, nil)
	next, err := h.a.Open("new:1")
	if err != nil {
		t.Fatal(err)
	}
	h.trip(nil, nil)
	h.peer().Write([]byte("next"))
	h.trip(nil, nil)
	h.trip(nil, nil)
	if !h.b.closed || next.err != ErrClosed {
		t.Fatalf("server closed=%v, client error=%v", h.b.closed, next.err)
	}
}

func TestImpossibleStripeCountsDoNotAcknowledgeData(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	s.Write(make([]byte, 4000))
	h.turn(h.a)
	st := h.a.stripes[0]
	for _, bad := range []heldStripe{
		{first: st.first, packets: st.k + 1},
		{first: st.first, repairs: 1, aheadRepairs: 1},
		{first: st.first, packets: st.k, aheadPackets: 1},
	} {
		h.a.onTally(&tally{exact: true, largest: h.a.pn, settled: st.first + 1, next: st.first + 1, stripes: []heldStripe{bad}}, h.now)
		if st.members[0].in || h.a.far.largest != 0 {
			t.Fatal("accepted impossible stripe counts")
		}
	}
}
