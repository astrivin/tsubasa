// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/binary"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/sizing"
)

// The datagram adapter stands in for raw TCP here. All session, measurement and
// path selection code is real; the network loses 35%, 2% and 20% on the three
// flows in each direction. Compare useful echoes with the original single flow.
func TestFakeTCPMeasuresPathsAndUsesTheBest(t *testing.T) {
	overUDP(t)
	measure := func(paths int) float64 {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cfg := probeCfg()
		cfg.Transport, cfg.Paths, cfg.judgeOn = "faketcp", paths, 150
		cfg.Win = sizing.Window{}
		srvConn := udpListen(t)
		defer srvConn.Close()
		srv := NewServer(srvConn, startEcho(ctx, t), cfg)
		go srv.Run(ctx)
		var losing atomic.Bool
		tap := &flowTap{conn: udpListen(t), server: srvConn.LocalAddr().(*net.UDPAddr), rng: rand.New(rand.NewSource(41)),
			flows: make(map[string]*tapFlow), loss: func(flow int) float64 {
				if !losing.Load() {
					return 0 // establish the main session before comparing loss
				}
				return []float64{0.35, 0.02, 0.20}[flow]
			}}
		go tap.run(ctx, t)
		local := udpListen(t)
		defer local.Close()
		cli := NewClient(local, tap.conn.LocalAddr().(*net.UDPAddr), cfg, 0)
		startWithin(t, ctx, cli)
		defer func() { cancel(); cli.Wait() }()
		app, err := net.DialUDP("udp", nil, local.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		var mu sync.Mutex
		echoed := make(map[uint32]bool)
		go func() {
			buf := make([]byte, 256)
			for ctx.Err() == nil {
				_ = app.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				if n, err := app.Read(buf); err == nil && n >= 4 {
					mu.Lock()
					echoed[binary.BigEndian.Uint32(buf[:4])] = true
					mu.Unlock()
				}
			}
		}()
		var seq uint32
		traffic := func(d time.Duration) {
			buf := make([]byte, 200)
			for until := time.Now().Add(d); time.Now().Before(until); {
				binary.BigEndian.PutUint32(buf, seq)
				_, _ = app.Write(buf)
				seq++
				time.Sleep(2 * time.Millisecond)
			}
		}
		losing.Store(true)
		warm := time.Second
		if paths > 1 {
			warm = 6 * time.Second
		}
		traffic(warm)
		first := seq
		up0, down0 := tap.counts()
		traffic(2 * time.Second)
		time.Sleep(250 * time.Millisecond)
		up1, down1 := tap.counts()
		mu.Lock()
		got := 0
		for i := first; i < seq; i++ {
			if echoed[i] {
				got++
			}
		}
		mu.Unlock()
		rate := float64(got) / float64(seq-first)
		if paths > 1 {
			for name, counts := range map[string][]int{"upload": diff(up1, up0), "download": diff(down1, down0)} {
				if len(counts) != paths || counts[1] < 4*(counts[0]+counts[2]) {
					t.Errorf("%s did not primarily use the 2%% loss flow: %v", name, counts)
				}
			}
			active := 0
			for _, path := range cli.Paths() {
				if path.Active {
					active++
				}
			}
			if active != 1 {
				t.Errorf("%d active data paths, want one", active)
			}
		}
		t.Logf("%d FakeTCP path(s): %d/%d useful echoes (%.1f%%); upload %v, download %v", paths,
			got, seq-first, 100*rate, diff(up1, up0), diff(down1, down0))
		return rate
	}
	one, best := measure(1), measure(3)
	if best < 0.90 || best-one < 0.30 {
		t.Fatalf("path selection did not improve useful delivery: single %.1f%%, selected %.1f%%", 100*one, 100*best)
	}
}

// flowTap stands between a client with several sockets and a server, as a NAT
// would: each client socket gets a socket of its own towards the server, so the
// server sees as many source addresses as the client has paths. Each flow loses
// a fraction of its datagrams, both ways; flows are numbered in the order they
// first appear.
type flowTap struct {
	conn   *net.UDPConn
	server *net.UDPAddr
	loss   func(flow int) float64

	mu    sync.Mutex
	rng   *rand.Rand
	flows map[string]*tapFlow
	order []*tapFlow
}

type tapFlow struct {
	n        int
	client   *net.UDPAddr
	up       *net.UDPConn
	sentUp   int // datagrams the client sent on the flow
	sentDown int // and the server
	path     int // the path number in the client's packets on this flow; -1 until one is seen
	astray   int // packets from the server on this flow that name another path
}

func (tp *flowTap) lost(f *tapFlow) bool {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	return tp.rng.Float64() < tp.loss(f.n)
}

func (tp *flowTap) run(ctx context.Context, t *testing.T) {
	defer tp.conn.Close()
	buf := make([]byte, maxDatagram)
	for ctx.Err() == nil {
		_ = tp.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, from, err := tp.conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		tp.mu.Lock()
		f := tp.flows[from.String()]
		if f == nil {
			up, derr := net.DialUDP("udp", nil, tp.server)
			if derr != nil {
				tp.mu.Unlock()
				t.Errorf("tap: %v", derr)
				return
			}
			f = &tapFlow{n: len(tp.order), client: from, up: up, path: -1}
			tp.flows[from.String()] = f
			tp.order = append(tp.order, f)
			go tp.back(ctx, f)
		}
		f.sentUp++
		if f.path < 0 && n >= 12 && buf[0]|buf[1]|buf[2]|buf[3] != 0 { // a data packet, not the handshake
			f.path = int(buf[4] & 0x7f)
		}
		tp.mu.Unlock()
		if !tp.lost(f) {
			_, _ = f.up.Write(buf[:n])
		}
	}
}

func (tp *flowTap) back(ctx context.Context, f *tapFlow) {
	defer f.up.Close()
	buf := make([]byte, maxDatagram)
	for ctx.Err() == nil {
		_ = f.up.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, err := f.up.Read(buf)
		if err != nil {
			continue
		}
		tp.mu.Lock()
		f.sentDown++
		// Everything from the server after its handshake answer is a data packet,
		// and names the path it is for: that must be this flow's.
		if !(f.n == 0 && f.sentDown == 1) && n >= 12 && f.path >= 0 && int(buf[4]&0x7f) != f.path {
			f.astray++
		}
		tp.mu.Unlock()
		if !tp.lost(f) {
			_, _ = tp.conn.WriteToUDP(buf[:n], f.client)
		}
	}
}

// counts is the datagrams each flow has carried so far, each way.
func (tp *flowTap) counts() (up, down []int) {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	for _, f := range tp.order {
		up, down = append(up, f.sentUp), append(down, f.sentDown)
	}
	return up, down
}

func diff(a, b []int) []int {
	out := make([]int, len(a))
	for i := range a {
		out[i] = a[i]
		if i < len(b) {
			out[i] -= b[i]
		}
	}
	return out
}
