// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package relay

import "net"

func routeMTU(*net.UDPConn) int { return 0 }
