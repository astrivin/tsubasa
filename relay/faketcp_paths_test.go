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
