// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux || windows

package faketcp

import (
	"net/netip"
	"sync"
	"time"
)

// readDeadline wakes reads already waiting when their deadline changes.
type readDeadline struct {
	mu      sync.Mutex
	at      time.Time
	changed chan struct{}
}

func (d *readDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.at = t
	if d.changed != nil {
		close(d.changed)
	}
	d.changed = make(chan struct{})
}

func (d *readDeadline) read(b []byte, recv <-chan recvItem, closed <-chan struct{}) (int, netip.AddrPort, error) {
	for {
		d.mu.Lock()
		if d.changed == nil {
			d.changed = make(chan struct{})
		}
		at, changed := d.at, d.changed
		d.mu.Unlock()
		var timer *time.Timer
		var expired <-chan time.Time
		if !at.IsZero() {
			if !time.Now().Before(at) {
				return 0, netip.AddrPort{}, timeoutError{}
			}
			timer = time.NewTimer(time.Until(at))
			expired = timer.C
		}
		var item recvItem
		var err error
		changedDeadline := false
		select {
		case item = <-recv:
		case <-expired:
			err = timeoutError{}
		case <-closed:
			err = errClosed
		case <-changed:
			changedDeadline = true
		}
		if timer != nil {
			timer.Stop()
		}
		if changedDeadline {
			continue
		}
		return copy(b, item.data), item.peer, err
	}
}
