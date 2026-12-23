// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"testing"
	"time"

	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/link"
)

func TestLateStreamPacketKeepsNewSession(t *testing.T) {
	key := &serverKey{}
	old := &serverSession{key: key, born: 1}
	current := &serverSession{key: key, born: 2}
	st := &serverStreams{conn: rstream.New(rstream.Config{Send: func([]byte, bool) error { return nil }})}
	defer st.conn.Close()
	st.cur.Store(old)
	srv := &Server{cfg: Config{Streams: true}, streamConns: map[streamKey]*serverStreams{{key, 7}: st}}
	srv.onStream(t.Context(), current, link.Event{Token: 7})
	if st.cur.Load() != current {
		t.Fatal("new session did not take over")
	}
	// The OPEN on the old session is still needed, even if the replacement
	// announcement itself has not arrived.
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	client := rstream.New(rstream.Config{Client: true, Send: func(b []byte, _ bool) error {
		srv.onStream(ctx, old, link.Event{Token: 7, Data: b})
		return nil
	}})
	defer client.Close()
	if _, err := client.Open("example.org:443"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.conn.Accept(ctx); err != nil {
		t.Fatal(err)
	}
	if st.cur.Load() != current {
		t.Fatal("late packet moved replies back to the old session")
	}
}

// A target which accepts the request EOF but has no response yet.
type halfOpenTarget struct {
	net.Conn
	eof chan struct{}
}

func (c halfOpenTarget) CloseWrite() error { close(c.eof); return nil }

func TestStreamAbortAfterHalfClose(t *testing.T) {
	for _, reason := range []string{"connection", "reset"} {
		t.Run(reason, func(t *testing.T) {
			remote := rstream.New(rstream.Config{Send: func([]byte, bool) error { return nil }})
			defer remote.Close()
			local := rstream.New(rstream.Config{Client: true, Send: func(p []byte, _ bool) error { remote.Receive(p); return nil }})
			defer local.Close()
			out, err := local.Open("example.org:443")
			if err != nil {
				t.Fatal(err)
			}
			out.CloseWrite()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			in, err := remote.Accept(ctx)
			if err != nil {
				t.Fatal(err)
			}
			a, b := net.Pipe()
			defer b.Close()
			target := halfOpenTarget{a, make(chan struct{})}
			done := make(chan struct{})
			go func() { spliceStream(in, target, &flow{}); close(done) }()
			select {
			case <-target.eof:
			case <-ctx.Done():
				t.Fatal("request EOF was not forwarded")
			}
			if reason == "reset" {
				out.Reset(1)
			} else {
				remote.Close()
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("target read remained blocked after stream abort")
			}
		})
	}
}
