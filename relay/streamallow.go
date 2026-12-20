// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"fmt"
	"net/netip"
	"strings"
)

// ParseStreamAllow reads the server's comma-separated list of additional TCP
// stream destinations. Literal IP:port endpoints keep the permission fixed
// even when a DNS name changes its addresses.
func ParseStreamAllow(raw string) ([]netip.AddrPort, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []netip.AddrPort
	for _, value := range strings.Split(raw, ",") {
		ap, err := netip.ParseAddrPort(strings.TrimSpace(value))
		if err != nil {
			return nil, fmt.Errorf("stream-allow %q: expected an IP:port endpoint: %w", value, err)
		}
		out = append(out, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	}
	if err := validateStreamAllow(out); err != nil {
		return nil, err
	}
	return out, nil
}

func validateStreamAllow(addrs []netip.AddrPort) error {
	for _, ap := range addrs {
		a := ap.Addr().Unmap()
		if !ap.IsValid() || ap.Port() == 0 || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
			return fmt.Errorf("stream-allow %q: expected a unicast IP and nonzero port, without a zone", ap)
		}
	}
	return nil
}

func (s *Server) allowedStreamTarget(network, address string) bool {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return false
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return false
	}
	for _, allowed := range s.cfg.StreamAllow {
		if ap.Port() == allowed.Port() && ap.Addr().Unmap() == allowed.Addr().Unmap() {
			return true
		}
	}
	return false
}
