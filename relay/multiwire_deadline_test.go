// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func deadlineTestMultiWire(t *testing.T) *multiWire {
	t.Helper()
	first, peer := net.Pipe()
	second, other := net.Pipe()
	t.Cleanup(func() { _ = peer.Close(); _ = other.Close() })
	w := newMultiWire(first, []wireConn{second})
	t.Cleanup(func() { _ = w.Close() })
	return w
}

func TestMultiWireDeadlineChangeWakesBlockedRead(t *testing.T) {
	w := deadlineTestMultiWire(t)
	read := make(chan error, 1)
	go func() {
		_, err := w.Read(make([]byte, 1))
		read <- err
	}()
	time.Sleep(25 * time.Millisecond) // the read is already waiting on the queue
	_ = w.SetReadDeadline(time.Now())
	select {
	case err := <-read:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("read returned %v, want a deadline error", err)
		}
	case <-time.After(time.Second):
		t.Fatal("moving the deadline did not wake the blocked read")
	}
}

func TestMultiWireDeadlineCanBeExtendedOrCleared(t *testing.T) {
	for _, clear := range []bool{false, true} {
		name := "extended"
		if clear {
			name = "cleared"
		}
		t.Run(name, func(t *testing.T) {
			w := deadlineTestMultiWire(t)
			old := time.Now().Add(200 * time.Millisecond)
			_ = w.SetReadDeadline(old)
			read := make(chan error, 1)
			go func() {
				_, err := w.Read(make([]byte, 1))
				read <- err
			}()
			time.Sleep(25 * time.Millisecond)
			next := time.Now().Add(time.Minute)
			if clear {
				next = time.Time{}
			}
			_ = w.SetReadDeadline(next)
			select {
			case err := <-read:
				t.Fatalf("the old deadline still ended the read: %v", err)
			case <-time.After(time.Until(old.Add(100 * time.Millisecond))):
			}
			_ = w.SetReadDeadline(time.Now())
			select {
			case err := <-read:
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("read returned %v, want a deadline error", err)
				}
			case <-time.After(time.Second):
				t.Fatal("the replacement deadline did not end the read")
			}
		})
	}
}
