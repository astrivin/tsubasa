// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import "time"

// pacingBudget counts bytes the local pacer had to forgo. A deadline is
// armed only with payload ready and room in both windows. It includes any
// wait imposed by Reserve. No packets or delivery counters are added.
type pacingBudget struct {
	due                 time.Time
	rate                float64 // scheduled bytes/s
	total               float64
	atFirst, atDelivery float64 // total at firstSentAt and deliveredAt
}

// Account before processing queued reports, which may themselves span the
// pause. Move the accounting cursor so a later check in the same turn only
// charges newly expired credit. The pacer still controls actual sends.
func (c *Conn) accountPacingDelay(now time.Time) {
	p := &c.pace
	if p.due.IsZero() {
		return
	}
	if lost := now.Sub(p.due) - MaxPacingCredit; lost > 0 {
		p.total += p.rate * lost.Seconds()
		p.due = now.Add(-MaxPacingCredit)
		if c.cc.mode == bbrProbeBW {
			c.cc.cyc[c.cc.cycles%4].full = false
		}
	}
}
