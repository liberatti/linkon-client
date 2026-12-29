package tests

import (
	"net/netip"
	"strings"
	"testing"

	"linkon-client/internal/platform"
)

func sampleNetConfig() platform.NetworkConfig {
	return platform.NetworkConfig{
		InterfaceName: "linkon0",
		Addresses:     []netip.Prefix{netip.MustParsePrefix("10.100.1.10/32")},
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("10.100.1.0/24"),
			netip.MustParsePrefix("10.100.0.1/32"),
			netip.MustParsePrefix("10.100.1.0/24"), // duplicate to verify dedup
		},
		DNS: []netip.Addr{netip.MustParseAddr("10.100.0.1")},
		MTU: 1280,
	}
}

func TestFormatLinuxCommands(t *testing.T) {
	cfg := sampleNetConfig()
	up := platform.FormatLinuxUpCommands(cfg)
	if len(up) != 4 {
		t.Fatalf("expected 4 Linux up commands, got %d: %+v", len(up), up)
	}
	if up[0].String() != "ip addr replace 10.100.1.10/32 dev linkon0" {
		t.Errorf("unexpected addr cmd: %s", up[0].String())
	}
	if up[1].String() != "ip link set dev linkon0 mtu 1280 up" {
		t.Errorf("unexpected link cmd: %s", up[1].String())
	}
	if up[2].String() != "ip route replace 10.100.1.0/24 dev linkon0" {
		t.Errorf("unexpected route[0] cmd: %s", up[2].String())
	}

	down := platform.FormatLinuxDownCommands(cfg)
	if len(down) != 3 {
		t.Fatalf("expected 3 Linux down commands, got %d", len(down))
	}
}

func TestFormatDarwinCommands(t *testing.T) {
	cfg := sampleNetConfig()
	cfg.InterfaceName = "utun4"
	up := platform.FormatDarwinUpCommands(cfg)
	if len(up) != 3 {
		t.Fatalf("expected 3 Darwin up commands, got %d", len(up))
	}
	if !strings.Contains(up[0].String(), "ifconfig utun4 inet 10.100.1.10/32 10.100.1.10 mtu 1280 up") {
		t.Errorf("unexpected ifconfig cmd: %s", up[0].String())
	}
	if up[1].String() != "route -n add -net 10.100.1.0/24 -interface utun4" {
		t.Errorf("unexpected darwin route cmd: %s", up[1].String())
	}
}

func TestFormatWindowsCommandsAndMask(t *testing.T) {
	if got := platform.IPv4MaskString(32); got != "255.255.255.255" {
		t.Errorf("IPv4MaskString(32) = %q", got)
	}
	if got := platform.IPv4MaskString(24); got != "255.255.255.0" {
		t.Errorf("IPv4MaskString(24) = %q", got)
	}
	if got := platform.IPv4MaskString(16); got != "255.255.0.0" {
		t.Errorf("IPv4MaskString(16) = %q", got)
	}

	cfg := sampleNetConfig()
	cfg.InterfaceName = "LinkOn"
	up := platform.FormatWindowsUpCommands(cfg)
	if len(up) != 5 {
		t.Fatalf("expected 5 Windows up commands, got %d: %+v", len(up), up)
	}
	if !strings.Contains(up[0].String(), "mask=255.255.255.255") {
		t.Errorf("unexpected windows addr cmd: %s", up[0].String())
	}
}
