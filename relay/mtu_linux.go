// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package relay

import (
	"net"

	"golang.org/x/sys/unix"
)

// routeMTU reads the connected route, which can be smaller than the device
// MTU and differ between IPv4 and IPv6 on the same device. Zero means unknown.
func routeMTU(c *net.UDPConn) int {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0
	}
	level, opt := unix.IPPROTO_IP, unix.IP_MTU
	if c.RemoteAddr().(*net.UDPAddr).IP.To4() == nil {
		level, opt = unix.IPPROTO_IPV6, unix.IPV6_MTU
	}
	var mtu int
	if rc.Control(func(fd uintptr) {
		mtu, err = unix.GetsockoptInt(int(fd), level, opt)
	}) != nil || err != nil {
		return 0
	}
	return mtu
}
