// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package faketcp

import (
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestRSTDropScope(t *testing.T) {
	for _, ip := range []string{"198.51.100.10", "2001:db8::10"} {
		server := netip.AddrPortFrom(netip.MustParseAddr(ip), 443)
		got := iptablesRSTArgs("-D", rstScope{remote: server}, "our-rule")
		want := []string{"-w", "5", "-t", "raw", "-D", "OUTPUT", "-p", "tcp", "-d", ip, "--dport", "443", "--tcp-flags", "RST", "RST", "-m", "comment", "--comment", "our-rule", "-j", "DROP"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("client rule: got %q, want %q", got, want)
		}
	}
	args := iptablesRSTArgs("-I", rstScope{local: netip.IPv6Unspecified(), ports: portRange{4500, 4507}}, "listener")
	if !strings.Contains(strings.Join(args, " "), "-I OUTPUT 1 -p tcp --sport 4500:4507") {
		t.Fatalf("range rule: %q", args)
	}
}

func TestClientRSTHoldsShareAcrossReconnects(t *testing.T) {
	old := iptablesExec
	defer func() { iptablesExec = old }()
	var calls [][]string
	iptablesExec = func(args ...string) ([]byte, error) {
		calls = append(calls, slices.Clone(args))
		return nil, nil
	}
	server := netip.MustParseAddrPort("198.51.100.10:443")
	app, err := HoldClientFirewall(server)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	for i := 0; i < 3; i++ {
		conn, err := HoldClientFirewall(server)
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if len(calls) != 1 || calls[0][4] != "-I" {
		t.Fatalf("reconnect changed the rule: %q", calls)
	}
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[1][4] != "-D" {
		t.Fatalf("final close did not delete one rule: %q", calls)
	}
	if got, want := calls[1][6:], calls[0][7:]; !reflect.DeepEqual(got, want) {
		t.Fatalf("cleanup changed its match: got %q, want %q", got, want)
	}
	_ = app.Close()
	if len(calls) != 2 {
		t.Fatal("Close removed the rule twice")
	}
}

func TestIndependentRSTOwnersHavePrivateRules(t *testing.T) {
	old4, old6 := iptablesExec, ip6tablesExec
	defer func() { iptablesExec, ip6tablesExec = old4, old6 }()
	iptablesExec = func(...string) ([]byte, error) { t.Fatal("IPv6 used iptables"); return nil, nil }
	var calls [][]string
	ip6tablesExec = func(args ...string) ([]byte, error) {
		calls = append(calls, slices.Clone(args))
		return nil, nil
	}
	scope := rstScope{remote: netip.MustParseAddrPort("[2001:db8::1]:443")}
	first, err := addRSTDrop(scope)
	if err != nil {
		t.Fatal(err)
	}
	second, err := addRSTDrop(scope)
	if err != nil {
		t.Fatal(err)
	}
	tag := func(a []string) string { return a[slices.Index(a, "--comment")+1] }
	if tag(calls[0]) == tag(calls[1]) {
		t.Fatal("independent owners share a tag")
	}
	if err := first(); err != nil {
		t.Fatal(err)
	}
	if err := second(); err != nil {
		t.Fatal(err)
	}
	if tag(calls[2]) != tag(calls[0]) || tag(calls[3]) != tag(calls[1]) {
		t.Fatal("cleanup removed another owner's rule")
	}
}

func TestNFTFallbackAndRollback(t *testing.T) {
	oldIpt, oldNft := iptablesExec, nftExec
	defer func() { iptablesExec, nftExec = oldIpt, oldNft }()
	iptablesExec = func(...string) ([]byte, error) { return nil, &exec.Error{Name: "iptables", Err: exec.ErrNotFound} }
	for _, failRule := range []bool{false, true} {
		var calls [][]string
		nftExec = func(args ...string) ([]byte, error) {
			calls = append(calls, slices.Clone(args))
			if failRule && args[0] == "add" && args[1] == "rule" {
				return []byte("no permission"), errors.New("denied")
			}
			return nil, nil
		}
		remove, err := addRSTDrop(rstScope{remote: netip.MustParseAddrPort("198.51.100.10:443")})
		if failRule {
			if err == nil || !strings.Contains(err.Error(), "no permission") {
				t.Fatalf("rule failure was not reported: %v", err)
			}
		} else {
			if err != nil {
				t.Fatal(err)
			}
			if err := remove(); err != nil {
				t.Fatal(err)
			}
		}
		if len(calls) != 4 || calls[3][0] != "delete" || calls[3][3] != calls[0][3] {
			t.Fatalf("private table cleanup: %q", calls)
		}
		if !strings.Contains(strings.Join(calls[1], " "), "priority -300") {
			t.Fatal("nft RST drop runs after conntrack")
		}
		if !strings.Contains(strings.Join(calls[2], " "), "ip daddr 198.51.100.10 tcp dport 443") {
			t.Fatalf("wrong nft destination scope: %q", calls[2])
		}
	}
}

func TestRSTPermissionFailureDoesNotFallBack(t *testing.T) {
	oldIpt, oldNft := iptablesExec, nftExec
	defer func() { iptablesExec, nftExec = oldIpt, oldNft }()
	iptablesExec = func(...string) ([]byte, error) { return []byte("permission denied"), errors.New("failed") }
	nftExec = func(...string) ([]byte, error) { t.Fatal("unexpected nft fallback"); return nil, nil }
	if _, err := HoldClientFirewall(netip.MustParseAddrPort("198.51.100.10:444")); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("missing permission error: %v", err)
	}
}

func TestRSTCleanupFailureIsReturned(t *testing.T) {
	old := iptablesExec
	defer func() { iptablesExec = old }()
	calls := 0
	iptablesExec = func(args ...string) ([]byte, error) {
		calls++
		if args[4] == "-D" {
			return []byte("cleanup denied"), errors.New("denied")
		}
		return nil, nil
	}
	hold, err := HoldClientFirewall(netip.MustParseAddrPort("198.51.100.10:445"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := hold.Close(); err == nil || !strings.Contains(err.Error(), "cleanup denied") {
			t.Fatalf("cleanup error: %v", err)
		}
	}
	if calls != 2 {
		t.Fatalf("repeated Close retried commands: %d", calls)
	}
}

func TestRSTCleanupRetry(t *testing.T) {
	for _, tc := range []struct {
		name, message string
		retry, fail   bool
	}{
		{"absent", "iptables: Bad rule (does a matching rule exist in that chain?).", false, false},
		{"lock", "Another app is currently holding the xtables lock.", true, false},
		{"busy", "Resource temporarily unavailable", true, true},
		{"denied", "permission denied", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := iptablesExec
			defer func() { iptablesExec = old }()
			var calls [][]string
			iptablesExec = func(args ...string) ([]byte, error) {
				calls = append(calls, slices.Clone(args))
				if args[4] == "-D" && (len(calls) == 2 || tc.fail) {
					return []byte(tc.message), errors.New("failed")
				}
				return nil, nil
			}
			h, err := HoldClientFirewall(netip.MustParseAddrPort("198.51.100.1:443"))
			if err != nil {
				t.Fatal(err)
			}
			err = h.Close()
			if (err != nil) != tc.fail || h.Close() != err {
				t.Fatalf("unexpected cleanup result: %v", err)
			}
			want := 2
			if tc.retry {
				want++
			}
			if len(calls) != want || !slices.Equal(calls[0][7:], calls[1][6:]) || tc.retry && !slices.Equal(calls[1], calls[2]) {
				t.Fatalf("unexpected commands: %v", calls)
			}
			if tc.fail && (!strings.Contains(err.Error(), "198.51.100.1") || !strings.Contains(err.Error(), calls[0][slices.Index(calls[0], "--comment")+1])) {
				t.Fatalf("missing destination or tag: %v", err)
			}
		})
	}
}

func TestNFTDeleteAfterTimeout(t *testing.T) {
	calls := 0
	run := func(args ...string) ([]byte, error) {
		calls++
		if !slices.Equal(args, []string{"delete", "table", "inet", "private"}) {
			t.Fatalf("unexpected nft deletion: %q", args)
		}
		if calls == 1 {
			return nil, context.DeadlineExceeded
		}
		return []byte("Error: Could not process rule: No such file or directory"), errors.New("exit status 1")
	}
	if err := removeFirewallRule(run, "nft", "delete", "table", "inet", "private"); err != nil || calls != 2 {
		t.Fatalf("uncertain deletion: %v after %d calls", err, calls)
	}
}
