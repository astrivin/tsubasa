// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import "strconv"

// portRange is the ports a wire takes: one, or a range of them.
type portRange struct{ first, last uint16 }

func onePort(p uint16) portRange { return portRange{p, p} }

func (r portRange) has(p uint16) bool { return p >= r.first && p <= r.last }

func (r portRange) spelt(sep string) string {
	if r.first == r.last {
		return strconv.Itoa(int(r.first))
	}
	return strconv.Itoa(int(r.first)) + sep + strconv.Itoa(int(r.last))
}
