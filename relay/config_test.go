// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/fec"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func TestParseRate(t *testing.T) {
	for input, want := range map[string]int64{
		"": 0, "0": 0, "none": 0, "0.001k": 1, "800k": 800000,
		"20M": 20e6, " 100m ": 100e6, "1.5G": 15e8,
	} {
		if got, err := ParseRate(input); err != nil || got != want {
			t.Errorf("ParseRate(%q) = %d, %v, want %d", input, got, err, want)
		}
	}
	for _, input := range []string{"NaNM", "InfG", "-Infk", "-1M", "0M", "0.0001k", "1e12G", "1e308G", "10", "10T"} {
		if got, err := ParseRate(input); err == nil {
			t.Errorf("ParseRate(%q) = %d, want error", input, got)
		}
	}
}

func TestConfigValidateIncludesEffectiveWireOverheads(t *testing.T) {
	cfg := Config{
		PSK:       crypto.DerivePSK("config validation test psk, long enough"),
		MaxWire:   90,
		Transport: "faketcp",
		FEC:       FECConfig{Enabled: true},
		Obfs:      true,
		Policy:    sizing.Auto,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid effective budget rejected: %v", err)
	}
	cfg.MaxWire = 80
	if err := cfg.Validate(); err == nil {
		t.Fatal("too-small effective budget should be rejected")
	}
	cfg.MaxWire = 90
	cfg.Transport = "auto"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("auto should accept when both UDP and fake-TCP budgets fit: %v", err)
	}
	cfg.MaxWire = 80
	if err := cfg.Validate(); err == nil {
		t.Fatal("auto should reject when its fake-TCP branch is too small")
	}
}

func TestConfigValidateRejectsOversizedWireMTU(t *testing.T) {
	cfg := Config{PSK: crypto.DerivePSK("test"), MaxWire: sizing.MaxUDPPayload + 1, Policy: sizing.Auto}
	if err := cfg.Validate(); err == nil {
		t.Fatal("oversized MaxWire should be rejected")
	}
}

func TestConfigValidateRejectsUnknownTransport(t *testing.T) {
	cfg := Config{PSK: crypto.DerivePSK("test"), MaxWire: 1452, Transport: "tcp", Policy: sizing.Auto}
	if err := cfg.Validate(); err == nil {
		t.Fatal("unknown datagram transport should be rejected")
	}
}

func TestConfigAllowsFakeTCPPathsAndChecksTLSMTU(t *testing.T) {
	cfg := probeCfg()
	cfg.Paths = 4
	for _, transport := range []string{"udp", "faketcp", "auto"} {
		cfg.Transport = transport
		if err := cfg.Validate(); err != nil || cfg.paths() != 4 {
			t.Fatalf("%s with four paths: %v", transport, err)
		}
	}
	cfg.Transport, cfg.Look, cfg.LookName = "faketcp", "tls", "www.example.org"
	cfg.MaxWire = 1232
	if err := cfg.Validate(); err != nil {
		t.Fatalf("IPv6 minimum MTU should fit: %v", err)
	}
	cfg.MaxWire--
	if err := cfg.Validate(); err == nil {
		t.Fatal("TLS segment budget below the supported minimum was accepted")
	}
}

func TestConfigValidateRejectsInvalidOperationalSettings(t *testing.T) {
	base := Config{PSK: crypto.DerivePSK("test"), MaxWire: 1452, Policy: sizing.Auto}
	cases := map[string]func(*Config){
		"empty psk":        func(c *Config) { c.PSK = nil },
		"negative idle":    func(c *Config) { c.Idle = -1 },
		"too many workers": func(c *Config) { c.Workers = 1025 },
		"bad obfs":         func(c *Config) { c.ObfsPrefix = "bogus" },
		"large fec gen":    func(c *Config) { c.FEC.MaxGen = fec.MaxGenK + 1 },
		"large fec min":    func(c *Config) { c.FEC = FECConfig{MaxGen: 4, MinRedundancy: 5} },
		"negative fec wait": func(c *Config) {
			c.FEC.FlushInterval = -time.Millisecond
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := base
			mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}
