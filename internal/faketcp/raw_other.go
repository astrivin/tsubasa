// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux && !windows

package faketcp

import (
	"context"
	"net/netip"
	"time"
)

// Dial is unsupported where there is no raw socket to send fake TCP by.
func Dial(localIP netip.Addr, localPort uint16, server netip.AddrPort, isn uint32, timeout time.Duration) (WireConn, error) {
	return nil, ErrUnsupported
}

func DialContext(context.Context, netip.Addr, uint16, netip.AddrPort, uint32, time.Duration) (WireConn, error) {
	return nil, ErrUnsupported
}

// ListenPorts is unsupported where there is no raw socket to send fake TCP by.
func ListenPorts(first, last uint16, baseISN uint32) (WirePacketConn, error) {
	return nil, ErrUnsupported
}

func ListenAddrPorts(local netip.Addr, first, last uint16, baseISN uint32) (WirePacketConn, error) {
	return nil, ErrUnsupported
}
