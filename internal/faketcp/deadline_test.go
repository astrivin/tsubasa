// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package faketcp

import (
	"errors"
	"testing"
	"time"
)

func TestChangedDeadlineWakesBlockedRead(t *testing.T) {
	for _, listener := range []bool{false, true} {
		s := &rawSock{recvCh: make(chan recvItem), closed: make(chan struct{})}
		c := &Conn{s: s}
		read, set := c.Read, c.SetReadDeadline
		if listener {
			l := &Listener{s: s}
			read = func(b []byte) (int, error) { n, _, err := l.ReadFrom(b); return n, err }
			set = l.SetReadDeadline
		}
		done := make(chan error, 1)
		go func() { _, err := read(make([]byte, 32)); done <- err }()
		select {
		case err := <-done:
			t.Fatalf("read returned before a deadline: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		_ = set(time.Now())
		select {
		case err := <-done:
			var timeout timeoutError
			if !errors.As(err, &timeout) {
				t.Fatalf("read returned %v, want timeout", err)
			}
		case <-time.After(time.Second):
			close(s.closed)
			t.Fatal("changing a deadline did not wake an already blocked read")
		}
		close(s.closed)
	}
}

func TestClearingReadDeadlineKeepsWaiting(t *testing.T) {
	s := &rawSock{recvCh: make(chan recvItem, 1), closed: make(chan struct{})}
	defer close(s.closed)
	c := &Conn{s: s}
	_ = c.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	done := make(chan error, 1)
	go func() {
		b := make([]byte, 8)
		n, err := c.Read(b)
		if err == nil && string(b[:n]) != "later" {
			err = errors.New("wrong received data")
		}
		done <- err
	}()
	time.Sleep(10 * time.Millisecond)
	_ = c.SetReadDeadline(time.Time{})
	select {
	case err := <-done:
		t.Fatalf("cleared deadline still ended the read: %v", err)
	case <-time.After(60 * time.Millisecond):
	}
	s.recvCh <- recvItem{data: []byte("later")}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("read did not receive after deadline was cleared")
	}
}
