// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestCarriedClientStreamRates(t *testing.T) {
	cfg := probeCfg()
	for _, tc := range []struct{ up, down int64 }{{0, 0}, {20e6, 0}, {0, 100e6}, {20e6, 100e6}} {
		cfg.UploadRate, cfg.DownloadRate = tc.up, tc.down
		c := NewCarriedClientVia(nil, nil, cfg, cfg, 0)
		if c.chain.cfg.UploadRate != 0 || c.chain.cfg.DownloadRate != 0 ||
			c.cfg.UploadRate != tc.up || c.cfg.DownloadRate != tc.down {
			t.Fatalf("rates %v: hop %d/%d, exit %d/%d", tc, c.chain.cfg.UploadRate, c.chain.cfg.DownloadRate, c.cfg.UploadRate, c.cfg.DownloadRate)
		}
	}
}

// The first hop owns the wire even if the exit rejects fixed downloads.
// The caller's context stays live until Start has returned.
func TestCarriedStartFailureReleasesHop(t *testing.T) {
	overUDP(t)
	var released atomic.Int32
	holdFakeTCPFirewall = func(netip.AddrPort) (io.Closer, error) {
		return countedFirewallRule{closed: &released}, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	wire, app := udpListen(t), udpListen(t)
	defer wire.Close()
	defer app.Close()
	hop := probeCfg()
	hop.Transport = "faketcp"
	carrier, inner := NewCarrier(wire, hop)
	defer inner.Close()
	go carrier.Run(ctx)
	exit := carriedConfig(hop)
	exit.MaxWire, _ = CarriedSizes(hop.MaxWire)
	go NewServer(inner, startEcho(ctx, t), exit).Run(ctx)
	exit.DownloadRate = 100e6
	c := NewCarriedClientVia(&udpApp{conn: app}, []*net.UDPAddr{wire.LocalAddr().(*net.UDPAddr)}, hop, exit, 0)
	stoppedBeforeCleanup(t, cancel, c)
	if err := c.Start(ctx); !errors.Is(err, errNoFixedDownload) {
		t.Fatalf("exit returned %v, want fixed download rejection", err)
	}
	if ctx.Err() != nil || c.chain.currentLink() == nil || released.Load() != 1 {
		t.Fatalf("caller context %v, hop rule released %d times", ctx.Err(), released.Load())
	}
	select {
	case <-c.chain.WireClosed():
	default:
		t.Fatal("Start returned before the hop closed")
	}
}
