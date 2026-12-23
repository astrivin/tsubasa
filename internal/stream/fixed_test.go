// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"testing"
	"time"
)

func TestFixedDirections(t *testing.T) {
	for _, tc := range []struct{ up, down int64 }{{0, 0}, {20e6, 0}, {0, 100e6}, {20e6, 100e6}} {
		var first []byte
		a := newConn(Config{Client: true, UploadRate: tc.up, DownloadRate: tc.down, StreamRate: true,
			Send: func(b []byte, _ bool) error {
				if first == nil {
					first = b
				}
				return nil
			}})
		b := newConn(Config{StreamRate: true})
		s, _ := a.Open("x:1")
		s.Write([]byte("request"))
		now := time.Now()
		a.sendPacket(now, 1300, true)
		b.onPacket(first, now)
		for c, bits := range map[*Conn]int64{a: tc.up, b: tc.down} {
			c.look()
			if (c.pv.Mode == "fixed") != (bits != 0) || (bits > 0 && c.pv.Pacing != float64(bits)/8) || c.path.View().Mode == "fixed" {
				t.Fatalf("target %d, path %s, view %+v", bits, c.path.View().Mode, c.pv)
			}
		}
		a.Close()
		b.Close()
	}
}

func TestFixedRequestRecoveredAndBounded(t *testing.T) {
	h := newHand(t, true)
	h.a.cfg.StreamRate, h.b.cfg.StreamRate = true, true
	h.a.cfg.DownloadRate = 40e6
	s, _ := h.a.Open("x:1")
	s.Write(make([]byte, 8000))
	h.a.loss.remember(.15)
	h.turn(h.a)
	h.wait(5 * time.Millisecond)
	h.turn(h.a)
	h.deliver(h.b, func(i int, _ []byte) bool { return i == 0 })
	if h.b.fixed != 5e6 || h.b.rebuilt == 0 {
		t.Fatalf("rebuilt %d, rate %v", h.b.rebuilt, h.b.fixed)
	}
	for _, rate := range []uint64{0, MaxFixedRate + 1} {
		if _, _, _, err := parsePacket(putUv([]byte{1, 0, fStreamRate}, rate)); err == nil {
			t.Fatalf("accepted %d", rate)
		}
	}
}

func TestFixedRateFollowsEarlyOpensUntilConfirmed(t *testing.T) {
	h := newHand(t, false)
	h.a.cfg.StreamRate, h.b.cfg.StreamRate = true, true
	h.a.cfg.DownloadRate = 100e6
	h.a.Open("first:1")
	h.a.sendPacket(h.now, 1300, true)
	h.a.Open("second:2")
	h.a.Open("third:3")
	h.a.sendPacket(h.now, 1300, true)
	check := func(b []byte, want int) {
		t.Helper()
		_, _, frames, err := parsePacket(b)
		if err != nil {
			t.Fatal(err)
		}
		rates := 0
		for _, f := range frames {
			if f.typ == fStreamRate {
				rates++
			}
			if f.typ == fOpen && rates != want {
				t.Fatalf("got %d rate frames before OPEN, want %d", rates, want)
			}
		}
		if rates != want {
			t.Fatalf("got %d rate frames, want %d", rates, want)
		}
	}
	check(h.ab[1], 1)
	h.b.onPacket(h.ab[1], h.now)
	if h.b.fixed != 100e6/8 {
		t.Fatalf("first response would use %v bytes/s", h.b.fixed)
	}
	h.b.onPacket(h.ab[0], h.now)
	h.wait(10 * time.Millisecond)
	h.turn(h.b)
	h.deliver(h.a, nil)
	h.a.Open("later:4")
	h.a.sendPacket(h.now, 1300, true)
	check(h.ab[2], 0)
}

func TestFixedRateFirstPacketOnlyForOlderPeer(t *testing.T) {
	h := newHand(t, false)
	h.a.cfg.StreamRate, h.a.cfg.RateOnce = true, true
	h.a.cfg.DownloadRate = 100e6
	for i := 0; i < 2; i++ {
		h.a.Open("test:1")
		h.a.sendPacket(h.now, 1300, true)
		_, _, frames, err := parsePacket(h.ab[i])
		if err != nil {
			t.Fatal(err)
		}
		if (frames[0].typ == fStreamRate) != (i == 0) {
			t.Fatalf("unexpected rate on packet %d", i+1)
		}
	}
}
