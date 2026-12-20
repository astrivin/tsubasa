// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package faketcp

import (
	"io"
	"net/netip"
)

type noFirewall struct{}

func (noFirewall) Close() error { return nil }

// HoldClientFirewall is a no-op where kernel resets are handled by WinDivert
// or the transport is unsupported.
func HoldClientFirewall(netip.AddrPort) (io.Closer, error) { return noFirewall{}, nil }
