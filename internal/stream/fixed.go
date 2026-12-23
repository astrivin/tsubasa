// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/cc"
)

// MaxFixedRate bounds both local settings and peer requests in bits per second.
const MaxFixedRate = 1_000_000_000_000

// fixedView changes only this sender's snapshot. Keep the path's RTT, fates
// and flight accounting, including datagrams that share it with the streams.
func (c *Conn) fixedView(v *cc.View) {
	rtt := v.SRTT
	if rtt <= 0 {
		rtt = cc.InitialRTT
	}
	rtt = min(max(rtt, time.Millisecond), 2*time.Second)
	v.Mode, v.Pacing, v.Bandwidth = "fixed", c.fixed, 0
	v.BDP = int(min(c.fixed*rtt.Seconds(), float64(min(c.cfg.ConnWindow, defaultConnWindow)/2)))
	v.Window = max(4*v.MSS, 2*v.BDP)
	v.LossKnown, v.ProbeRTT, v.LossFactor = false, false, 1
	v.Resume, v.LimitedUntil = "", 0
}
