// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"testing"
	"time"
)

// A backlogged sender with a virtual clock. Feedback queues while the sender
// is unable to run. A real capacity cut also queues packets on the path.
func TestAutoPeriodicDelays(t *testing.T) {
	for _, tc := range []struct {
		name string
		rtt  time.Duration
		drop bool
	}{
		{"overlapping flights", 200 * time.Millisecond, false},
		{"flight drained during pause", 80 * time.Millisecond, false},
		{"capacity cut during pauses", 200 * time.Millisecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const rate = 1e6
			const mp = 1300
			now := time.Unix(1000, 0)
			c := newConn(Config{Client: true, Send: func([]byte) error { return nil }, MaxPacket: func() int { return mp }})
			c.cc = probing(rate)
			c.cc.cycleIdx = 2
			c.cc.minRTT, c.cc.minAt, c.srtt, c.minRTT = tc.rtt, now, tc.rtt, tc.rtt
			s, err := c.Open("x:1")
			if err != nil {
				t.Fatal(err)
			}
			s.peerMax, c.connPeerMax = 1<<40, 1<<40
			data := make([]byte, 64<<10)
			var linkFree time.Time
			var got, atRecovery uint64
			capacity := float64(rate)
			for tick := 0; tick < 29000; tick++ {
				now = now.Add(time.Millisecond)
				if tc.drop && tick == 5000 {
					capacity = rate / 10
				}
				if tick == 26000 {
					atRecovery = got
					if c.pace.total == 0 || !near(c.cc.bw.get(), capacity) {
						t.Fatalf("estimate %.0f, want %.0f during pauses (missed %.0f bytes)", c.cc.bw.get(), capacity, c.pace.total)
					}
				}
				// 159 ms of each 250 ms, with some jitter.
				if tick >= 1000 && tick < 26000 && tick%250 >= 91+(tick/250%5-2)*9 {
					continue
				}
				c.accountPacingDelay(now)
				for len(c.unacked) > 0 {
					p := c.unacked[0]
					at := p.at.Add(tc.rtt)
					if linkFree.After(at) {
						at = linkFree
					}
					at = at.Add(time.Duration(float64(p.size) * 1e9 / capacity))
					if now.Before(at) {
						break
					}
					linkFree = at
					got += uint64(p.size)
					c.onTally(&tally{largest: p.pn, settled: p.pn + 1, next: p.pn + 1, bytes: got}, now)
				}
				c.stripesReview(now)
				c.pace.due = time.Time{}
				if s.sendQ.len() < len(data) {
					s.sendQ.push(data)
				}
				for c.windowOpen(mp) && c.paceMaySend(now) {
					if sent, _ := c.sendPacket(now, mp, true); !sent {
						t.Fatal("send failed")
					}
				}
				c.nextDeadline(now)
				if !tc.drop && c.cc.bw.get() < 0.9*rate {
					t.Fatalf("estimate fell to %.0f after %d ms", c.cc.bw.get(), tick)
				}
			}
			if got != c.delivered || float64(got-atRecovery) < 2.4*capacity {
				t.Fatalf("delivered %d of %d, %.0f bytes/s in first 3s after recovery", c.delivered, got, float64(got-atRecovery)/3)
			}
		})
	}
}

func TestPacingBudgetEligibility(t *testing.T) {
	now := time.Unix(1000, 0)
	c := newConn(Config{Client: true})
	s, err := c.Open("x:1")
	if err != nil {
		t.Fatal(err)
	}
	s.openSent = true
	c.nextSend = now.Add(100 * time.Millisecond) // includes time imposed by Reserve
	c.pace.rate = 1e6
	check := func(want bool) {
		t.Helper()
		c.nextDeadline(now)
		if armed := !c.pace.due.IsZero(); armed != want {
			t.Fatalf("due %v, want armed=%v", c.pace.due, want)
		}
	}
	check(false) // idle
	c.pingDue = true
	check(false)
	c.pingDue = false
	s.sendQ.push(make([]byte, 4000))
	s.peerMax = 0
	check(false)
	s.peerMax = 4000
	c.connPeerMax = 0
	check(false)
	c.connPeerMax = 4000
	c.inflight = c.cc.cwnd()
	check(false)
	c.inflight = 0
	check(true)
	c.accountPacingDelay(c.nextSend.Add(MaxPacingCredit))
	if c.pace.total != 0 {
		t.Fatalf("counted scheduled wait: %g", c.pace.total)
	}
	for range 2 {
		c.accountPacingDelay(c.nextSend.Add(80 * time.Millisecond))
	}
	if c.pace.total != 78000 {
		t.Fatalf("expired budget %g, want 78000", c.pace.total)
	}
}

func TestBandwidthWindowAgesOnlyOnUsableRounds(t *testing.T) {
	var f maxFilter
	f.update(1, 100)
	for r := uint64(100); r < 100+bwRounds-1; r++ {
		f.update(r, 10)
		f.update(r, 20)
	}
	if f.get() != 100 {
		t.Fatal("lost peak during skipped rounds")
	}
	f.update(200, 10)
	if f.get() != 20 {
		t.Fatal("stale peak after a full window of usable rounds")
	}
	f.reset(400, 30)
	if f.get() != 30 {
		t.Fatal("reset retained an old peak")
	}
}

// Pacing pauses can overlap both sides of the same delivery sample.
// Counting the same gap twice would mask a real capacity drop here.
func TestPacingShortfall(t *testing.T) {
	const rate = 1e6
	for _, tc := range []struct {
		bytes   int
		protect bool
	}{
		{130000, true},  // 70 kB missing, covered by 78 kB of expired credit
		{80000, false},  // 120 kB missing despite only 78 kB of credit
		{220000, false}, // higher measurements still raise the estimate
	} {
		c := newConn(Config{Client: true})
		c.cc = probing(rate)
		now := time.Unix(1000, 0)
		at := now.Add(-200 * time.Millisecond)
		c.pn = 1
		c.pace.total = 78000
		c.unacked = []*sentPacket{{pn: 1, at: at, size: tc.bytes, deliveredAt: at, sendElapsed: 200 * time.Millisecond, missedAtSend: 78000, missedDuringSend: 78000}}
		c.listed = tc.bytes
		c.onTally(&tally{largest: 1, settled: 2, next: 2, bytes: uint64(tc.bytes)}, now)
		c.cc.finishBandwidthRound()
		if got := c.cc.bw.protectedUntil > 0; got != tc.protect {
			t.Fatalf("%d delivered: protected %v", tc.bytes, got)
		}
		if c.delivered != uint64(tc.bytes) || c.cc.bw.get() != max(float64(rate), float64(tc.bytes)*5) {
			t.Fatalf("delivered %d, estimate %v", c.delivered, c.cc.bw.get())
		}
	}
}
