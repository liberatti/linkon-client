package platform

import (
	"fmt"
	"net/netip"
	"strings"
)

// NetworkConfig describes the OS-level network settings to apply to the WireGuard TUN interface.
type NetworkConfig struct {
	InterfaceName string
	Addresses     []netip.Prefix
	AllowedIPs    []netip.Prefix
	DNS           []netip.Addr
	MTU           int
}

// CommandSpec represents an OS command and its arguments (useful for logging and unit testing).
type CommandSpec struct {
	Name string
	Args []string
}

func (c CommandSpec) String() string {
	return c.Name + " " + strings.Join(c.Args, " ")
}

// FormatLinuxUpCommands builds the iproute2 commands to configure addresses, MTU, link UP, and routes.
func FormatLinuxUpCommands(cfg NetworkConfig) []CommandSpec {
	var cmds []CommandSpec
	for _, addr := range cfg.Addresses {
		cmds = append(cmds, CommandSpec{
			Name: "ip",
			Args: []string{"addr", "replace", addr.String(), "dev", cfg.InterfaceName},
		})
	}
	linkArgs := []string{"link", "set", "dev", cfg.InterfaceName}
	if cfg.MTU > 0 {
		linkArgs = append(linkArgs, "mtu", fmt.Sprintf("%d", cfg.MTU))
	}
	linkArgs = append(linkArgs, "up")
	cmds = append(cmds, CommandSpec{Name: "ip", Args: linkArgs})

	for _, route := range DeduplicatePrefixes(cfg.AllowedIPs) {
		masked := route.Masked()
		args := []string{"route", "replace", masked.String(), "dev", cfg.InterfaceName}
		if masked.Addr().Is6() {
			args = append([]string{"-6"}, args...)
		}
		cmds = append(cmds, CommandSpec{Name: "ip", Args: args})
	}
	return cmds
}

// FormatLinuxDownCommands builds the iproute2 commands to remove routes and bring the interface down.
func FormatLinuxDownCommands(cfg NetworkConfig) []CommandSpec {
	var cmds []CommandSpec
	for _, route := range DeduplicatePrefixes(cfg.AllowedIPs) {
		masked := route.Masked()
		args := []string{"route", "del", masked.String(), "dev", cfg.InterfaceName}
		if masked.Addr().Is6() {
			args = append([]string{"-6"}, args...)
		}
		cmds = append(cmds, CommandSpec{Name: "ip", Args: args})
	}
	cmds = append(cmds, CommandSpec{
		Name: "ip",
		Args: []string{"link", "set", "dev", cfg.InterfaceName, "down"},
	})
	return cmds
}

// FormatDarwinUpCommands builds ifconfig and route commands for macOS utun interfaces.
func FormatDarwinUpCommands(cfg NetworkConfig) []CommandSpec {
	var cmds []CommandSpec
	for _, addr := range cfg.Addresses {
		ipStr := addr.Addr().String()
		if addr.Addr().Is4() {
			args := []string{cfg.InterfaceName, "inet", addr.String(), ipStr}
			if cfg.MTU > 0 {
				args = append(args, "mtu", fmt.Sprintf("%d", cfg.MTU))
			}
			args = append(args, "up")
			cmds = append(cmds, CommandSpec{Name: "ifconfig", Args: args})
		} else {
			cmds = append(cmds, CommandSpec{
				Name: "ifconfig",
				Args: []string{cfg.InterfaceName, "inet6", addr.String(), "up"},
			})
		}
	}

	for _, route := range DeduplicatePrefixes(cfg.AllowedIPs) {
		masked := route.Masked()
		if masked.Addr().Is6() {
			cmds = append(cmds, CommandSpec{
				Name: "route",
				Args: []string{"-n", "add", "-inet6", masked.String(), "-interface", cfg.InterfaceName},
			})
		} else {
			cmds = append(cmds, CommandSpec{
				Name: "route",
				Args: []string{"-n", "add", "-net", masked.String(), "-interface", cfg.InterfaceName},
			})
		}
	}
	return cmds
}

// FormatDarwinDownCommands builds route deletion commands for macOS utun teardown.
func FormatDarwinDownCommands(cfg NetworkConfig) []CommandSpec {
	var cmds []CommandSpec
	for _, route := range DeduplicatePrefixes(cfg.AllowedIPs) {
		masked := route.Masked()
		if masked.Addr().Is6() {
			cmds = append(cmds, CommandSpec{
				Name: "route",
				Args: []string{"-n", "delete", "-inet6", masked.String(), "-interface", cfg.InterfaceName},
			})
		} else {
			cmds = append(cmds, CommandSpec{
				Name: "route",
				Args: []string{"-n", "delete", "-net", masked.String(), "-interface", cfg.InterfaceName},
			})
		}
	}
	return cmds
}

// FormatWindowsUpCommands builds netsh commands for Windows Wintun interfaces.
func FormatWindowsUpCommands(cfg NetworkConfig) []CommandSpec {
	var cmds []CommandSpec
	for _, addr := range cfg.Addresses {
		if addr.Addr().Is4() {
			cmds = append(cmds, CommandSpec{
				Name: "netsh",
				Args: []string{
					"interface", "ip", "set", "address",
					fmt.Sprintf("name=%s", cfg.InterfaceName),
					"source=static",
					fmt.Sprintf("addr=%s", addr.Addr().String()),
					fmt.Sprintf("mask=%s", IPv4MaskString(addr.Bits())),
				},
			})
		}
	}
	if cfg.MTU > 0 {
		cmds = append(cmds, CommandSpec{
			Name: "netsh",
			Args: []string{
				"interface", "ipv4", "set", "subinterface",
				cfg.InterfaceName,
				fmt.Sprintf("mtu=%d", cfg.MTU),
				"store=active",
			},
		})
	}
	for _, route := range DeduplicatePrefixes(cfg.AllowedIPs) {
		masked := route.Masked()
		if masked.Addr().Is4() {
			cmds = append(cmds, CommandSpec{
				Name: "netsh",
				Args: []string{
					"interface", "ipv4", "add", "route",
					masked.String(),
					cfg.InterfaceName,
					"store=active",
				},
			})
		}
	}
	for i, dns := range cfg.DNS {
		if !dns.Is4() {
			continue
		}
		if i == 0 {
			cmds = append(cmds, CommandSpec{
				Name: "netsh",
				Args: []string{
					"interface", "ip", "set", "dns",
					fmt.Sprintf("name=%s", cfg.InterfaceName),
					"source=static",
					fmt.Sprintf("addr=%s", dns.String()),
				},
			})
		} else {
			cmds = append(cmds, CommandSpec{
				Name: "netsh",
				Args: []string{
					"interface", "ip", "add", "dns",
					fmt.Sprintf("name=%s", cfg.InterfaceName),
					fmt.Sprintf("addr=%s", dns.String()),
					fmt.Sprintf("index=%d", i+1),
				},
			})
		}
	}
	return cmds
}

// FormatWindowsDownCommands builds netsh route cleanup commands for Windows.
func FormatWindowsDownCommands(cfg NetworkConfig) []CommandSpec {
	var cmds []CommandSpec
	for _, route := range DeduplicatePrefixes(cfg.AllowedIPs) {
		masked := route.Masked()
		if masked.Addr().Is4() {
			cmds = append(cmds, CommandSpec{
				Name: "netsh",
				Args: []string{
					"interface", "ipv4", "delete", "route",
					masked.String(),
					cfg.InterfaceName,
				},
			})
		}
	}
	return cmds
}

// DeduplicatePrefixes normalizes and removes duplicate CIDR prefixes while preserving order.
func DeduplicatePrefixes(prefixes []netip.Prefix) []netip.Prefix {
	seen := make(map[netip.Prefix]struct{}, len(prefixes))
	out := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		m := p.Masked()
		if _, ok := seen[m]; ok {
			continue
		}
		seen[m] = struct{}{}
		out = append(out, m)
	}
	return out
}

// IPv4MaskString converts a CIDR prefix length (0-32) to dotted-decimal netmask (e.g., 24 -> 255.255.255.0).
func IPv4MaskString(bits int) string {
	if bits < 0 {
		bits = 0
	}
	if bits > 32 {
		bits = 32
	}
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << (32 - uint(bits))
	}
	return fmt.Sprintf("%d.%d.%d.%d", byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask))
}
