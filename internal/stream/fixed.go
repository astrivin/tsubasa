// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import "time"

// MaxFixedRate bounds both local settings and peer requests in bits per
// second. At 1 Tbit/s even a 256-byte packet takes over a nanosecond.
const MaxFixedRate = 1_000_000_000_000

// A fixed sender follows the requested rate even when local scheduling
// delays depress delivery samples. RTT still sizes the flight and stripes.
type fixedRate struct {
	rate float64 // bytes per second, including repairs
	mss  int
	rtt  time.Duration
	bdp  int
}

func (f *fixedRate) updateRTT(rtt time.Duration) {
	f.rtt = min(max(rtt, time.Millisecond), 2*time.Second)
	// Bound the flight by the usual connection window even for an
	// excessive request. Clamp before conversion on 32-bit platforms.
	f.bdp = int(min(f.rate*f.rtt.Seconds(), float64(defaultConnWindow/2)))
}

func (c *Conn) useFixed(bits int64, mss int) {
	c.fixed = fixedRate{rate: float64(bits) / 8, mss: mss}
	rtt := c.srtt
	if rtt <= 0 {
		rtt = c.cfg.InitialRTT
	}
	c.fixed.updateRTT(rtt)
	// Packet one can arrive after other packets or be rebuilt. Retire any
	// provisional automatic state without disturbing outstanding packets.
	c.cc = nil
	if c.cr.state != crOff {
		c.cr = careful{}
		c.loss = lossShare{} // discard the loss estimate seeded by crStart
	}
	c.burstLeft, c.appLimitedUntil = 0, 0
}

func (c *Conn) cwnd() int {
	if c.cc != nil {
		return c.cc.cwnd()
	}
	return max(minCwndPackets*c.fixed.mss, 2*c.fixed.bdp)
}
