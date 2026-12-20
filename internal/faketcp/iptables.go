// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package faketcp

import (
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

var iptablesExec = func(args ...string) ([]byte, error) {
	return exec.Command("iptables", args...).CombinedOutput()
}

var ip6tablesExec = func(args ...string) ([]byte, error) {
	return exec.Command("ip6tables", args...).CombinedOutput()
}

var nftExec = func(args ...string) ([]byte, error) {
	return exec.Command("nft", args...).CombinedOutput()
}

// A client rule follows its server, regardless of the local address or port.
// A listener rule covers its bound address and port range.
type rstScope struct {
	local  netip.Addr
	ports  portRange
	remote netip.AddrPort
}

func (s rstScope) addr() netip.Addr {
	if s.remote.IsValid() {
		return s.remote.Addr()
	}
	return s.local
}

var rstRules struct {
	sync.Mutex
	byScope map[rstScope]*rstRule
}

type rstRule struct {
	refs   int
	remove func() error
}

type rstHold struct {
	once  sync.Once
	scope rstScope
	err   error
}

// HoldClientFirewall keeps a server's RST rule across reconnects. Individual
// connections share it; the application releases its hold when it stops.
func HoldClientFirewall(server netip.AddrPort) (io.Closer, error) {
	if !server.IsValid() || server.Port() == 0 {
		return nil, errors.New("faketcp: a server IP and nonzero port are required")
	}
	server = netip.AddrPortFrom(server.Addr().Unmap(), server.Port())
	return holdRSTDrop(rstScope{remote: server})
}

func holdRSTDrop(scope rstScope) (io.Closer, error) {
	rstRules.Lock()
	defer rstRules.Unlock()
	if r := rstRules.byScope[scope]; r != nil {
		r.refs++
		return &rstHold{scope: scope}, nil
	}
	remove, err := addRSTDrop(scope)
	if err != nil {
		return nil, err
	}
	if rstRules.byScope == nil {
		rstRules.byScope = make(map[rstScope]*rstRule)
	}
	rstRules.byScope[scope] = &rstRule{refs: 1, remove: remove}
	return &rstHold{scope: scope}, nil
}

func (h *rstHold) Close() error {
	h.once.Do(func() {
		rstRules.Lock()
		defer rstRules.Unlock()
		r := rstRules.byScope[h.scope]
		r.refs--
		if r.refs == 0 {
			h.err = r.remove()
			delete(rstRules.byScope, h.scope)
		}
	})
	return h.err
}

func iptablesRSTArgs(op string, scope rstScope, tag string) []string {
	args := []string{"-w", "5", "-t", "raw", op, "OUTPUT"}
	if op == "-I" {
		args = append(args, "1")
	}
	args = append(args, "-p", "tcp")
	if scope.remote.IsValid() {
		args = append(args, "-d", scope.remote.Addr().String(), "--dport", strconv.Itoa(int(scope.remote.Port())))
	} else {
		if !scope.local.IsUnspecified() {
			args = append(args, "-s", scope.local.String())
		}
		args = append(args, "--sport", scope.ports.spelt(":"))
	}
	return append(args, "--tcp-flags", "RST", "RST", "-m", "comment", "--comment", tag, "-j", "DROP")
}

// Each rule has a private tag (or nft table). Another process can neither borrow
// the only copy nor have its rule removed when this process closes a connection.
func addRSTDrop(scope rstScope) (func() error, error) {
	tag := "tsubasa_faketcp_" + strconv.Itoa(os.Getpid()) + "_" + strconv.FormatUint(rand.Uint64(), 16)
	run, name := iptablesExec, "iptables"
	if scope.addr().Is6() {
		run, name = ip6tablesExec, "ip6tables"
	}
	out, err := run(iptablesRSTArgs("-I", scope, tag)...)
	if errors.Is(err, exec.ErrNotFound) {
		return addRSTDropNft(scope, tag)
	}
	if err != nil {
		return nil, fmt.Errorf("faketcp: %s raw RST-drop (need CAP_NET_ADMIN/root): %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return func() error {
		out, err := run(iptablesRSTArgs("-D", scope, tag)...)
		if err != nil {
			return fmt.Errorf("faketcp: remove %s RST-drop: %w: %s", name, err, strings.TrimSpace(string(out)))
		}
		return nil
	}, nil
}

func addRSTDropNft(scope rstScope, table string) (func() error, error) {
	run := func(args ...string) error {
		out, err := nftExec(args...)
		if err != nil {
			return fmt.Errorf("faketcp: nft %s (need CAP_NET_ADMIN/root): %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	if err := run("create", "table", "inet", table); err != nil {
		return nil, err
	}
	remove := func() error { return run("delete", "table", "inet", table) }
	if err := run("add", "chain", "inet", table, "out", "{ type filter hook output priority -300; policy accept; }"); err != nil {
		return nil, errors.Join(err, remove())
	}
	family, proto := "ip", "ipv4"
	if scope.addr().Is6() {
		family, proto = "ip6", "ipv6"
	}
	args := []string{"add", "rule", "inet", table, "out", "meta", "nfproto", proto}
	if scope.remote.IsValid() {
		args = append(args, family, "daddr", scope.remote.Addr().String(), "tcp", "dport", strconv.Itoa(int(scope.remote.Port())))
	} else {
		if !scope.local.IsUnspecified() {
			args = append(args, family, "saddr", scope.local.String())
		}
		args = append(args, "tcp", "sport", scope.ports.spelt("-"))
	}
	args = append(args, "tcp", "flags", "&", "rst", "==", "rst", "drop")
	if err := run(args...); err != nil {
		return nil, errors.Join(err, remove())
	}
	return remove, nil
}
