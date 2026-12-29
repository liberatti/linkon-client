package config

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// InterfaceConfig holds the [Interface] section of a WireGuard .conf file.
type InterfaceConfig struct {
	PrivateKey string         `json:"private_key"`
	Addresses  []netip.Prefix `json:"addresses"`
	MTU        int            `json:"mtu,omitempty"`
	DNS        []netip.Addr   `json:"dns,omitempty"`
	ListenPort int            `json:"listen_port,omitempty"`
}

// PeerConfig holds a [Peer] section of a WireGuard .conf file.
type PeerConfig struct {
	PublicKey           string         `json:"public_key"`
	PresharedKey        string         `json:"preshared_key,omitempty"`
	Endpoint            string         `json:"endpoint,omitempty"`
	AllowedIPs          []netip.Prefix `json:"allowed_ips"`
	PersistentKeepalive int            `json:"persistent_keepalive,omitempty"`
}

// WGConfig represents a parsed WireGuard configuration file.
type WGConfig struct {
	Interface InterfaceConfig `json:"interface"`
	Peers     []PeerConfig    `json:"peers"`
}

// ParseWGConfig parses a WireGuard .conf text into a validated WGConfig.
func ParseWGConfig(content string) (*WGConfig, error) {
	cfg := &WGConfig{}
	var section string
	var currentPeer *PeerConfig

	scanner := bufio.NewScanner(strings.NewReader(content))
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		// Strip inline comments (# or ;)
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch sec {
			case "interface":
				section = "interface"
				currentPeer = nil
			case "peer":
				section = "peer"
				cfg.Peers = append(cfg.Peers, PeerConfig{})
				currentPeer = &cfg.Peers[len(cfg.Peers)-1]
			default:
				return nil, fmt.Errorf("line %d: unknown section [%s]", lineNum, sec)
			}
			continue
		}

		eqIdx := strings.Index(line, "=")
		if eqIdx < 0 {
			return nil, fmt.Errorf("line %d: expected key = value", lineNum)
		}
		key := strings.ToLower(strings.TrimSpace(line[:eqIdx]))
		val := strings.TrimSpace(line[eqIdx+1:])

		switch section {
		case "interface":
			if err := parseInterfaceField(&cfg.Interface, key, val, lineNum); err != nil {
				return nil, err
			}
		case "peer":
			if currentPeer == nil {
				return nil, fmt.Errorf("line %d: peer field outside [Peer] section", lineNum)
			}
			if err := parsePeerField(currentPeer, key, val, lineNum); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("line %d: key %q outside any section", lineNum, key)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan config: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func parseInterfaceField(iface *InterfaceConfig, key, val string, lineNum int) error {
	switch key {
	case "privatekey":
		iface.PrivateKey = val
	case "address":
		for _, part := range splitCSV(val) {
			p, err := parsePrefixOrAddr(part)
			if err != nil {
				return fmt.Errorf("line %d: invalid Address %q: %w", lineNum, part, err)
			}
			iface.Addresses = append(iface.Addresses, p)
		}
	case "mtu":
		n, err := strconv.Atoi(val)
		if err != nil || n < 576 || n > 65535 {
			return fmt.Errorf("line %d: invalid MTU %q", lineNum, val)
		}
		iface.MTU = n
	case "dns":
		for _, part := range splitCSV(val) {
			addr, err := netip.ParseAddr(part)
			if err != nil {
				// Ignore non-IP search domains gracefully if present
				continue
			}
			iface.DNS = append(iface.DNS, addr)
		}
	case "listenport":
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 || n > 65535 {
			return fmt.Errorf("line %d: invalid ListenPort %q", lineNum, val)
		}
		iface.ListenPort = n
	default:
		// Ignore unsupported wg-quick directives (PreUp, PostUp, Table, SaveConfig, etc.)
	}
	return nil
}

func parsePeerField(peer *PeerConfig, key, val string, lineNum int) error {
	switch key {
	case "publickey":
		peer.PublicKey = val
	case "presharedkey":
		peer.PresharedKey = val
	case "endpoint":
		peer.Endpoint = val
	case "allowedips":
		for _, part := range splitCSV(val) {
			p, err := parsePrefixOrAddr(part)
			if err != nil {
				return fmt.Errorf("line %d: invalid AllowedIPs %q: %w", lineNum, part, err)
			}
			peer.AllowedIPs = append(peer.AllowedIPs, p)
		}
	case "persistentkeepalive":
		if strings.EqualFold(val, "off") {
			peer.PersistentKeepalive = 0
			return nil
		}
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 || n > 65535 {
			return fmt.Errorf("line %d: invalid PersistentKeepalive %q", lineNum, val)
		}
		peer.PersistentKeepalive = n
	}
	return nil
}

// Validate checks that required fields and cryptographic keys are valid.
func (c *WGConfig) Validate() error {
	if c.Interface.PrivateKey == "" {
		return errors.New("missing [Interface] PrivateKey")
	}
	if _, err := KeyBase64ToHex(c.Interface.PrivateKey); err != nil {
		return fmt.Errorf("invalid [Interface] PrivateKey: %w", err)
	}
	if len(c.Interface.Addresses) == 0 {
		return errors.New("missing [Interface] Address")
	}
	if len(c.Peers) == 0 {
		return errors.New("at least one [Peer] section is required")
	}
	for i, p := range c.Peers {
		if p.PublicKey == "" {
			return fmt.Errorf("peer[%d]: missing PublicKey", i)
		}
		if _, err := KeyBase64ToHex(p.PublicKey); err != nil {
			return fmt.Errorf("peer[%d]: invalid PublicKey: %w", i, err)
		}
		if p.PresharedKey != "" {
			if _, err := KeyBase64ToHex(p.PresharedKey); err != nil {
				return fmt.Errorf("peer[%d]: invalid PresharedKey: %w", i, err)
			}
		}
		if len(p.AllowedIPs) == 0 {
			return fmt.Errorf("peer[%d]: missing AllowedIPs", i)
		}
	}
	return nil
}

// PrimaryIP returns the first configured overlay IP address without prefix length.
func (c *WGConfig) PrimaryIP() string {
	if len(c.Interface.Addresses) == 0 {
		return ""
	}
	return c.Interface.Addresses[0].Addr().String()
}

// PrimaryEndpoint returns the first peer's endpoint, if any.
func (c *WGConfig) PrimaryEndpoint() string {
	if len(c.Peers) == 0 {
		return ""
	}
	return c.Peers[0].Endpoint
}

// EffectiveMTU returns the configured MTU or the WireGuard default (1420).
func (c *WGConfig) EffectiveMTU() int {
	if c.Interface.MTU > 0 {
		return c.Interface.MTU
	}
	return 1420
}

// AllAllowedIPs returns the union of AllowedIPs across all peers.
func (c *WGConfig) AllAllowedIPs() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range c.Peers {
		out = append(out, p.AllowedIPs...)
	}
	return out
}

// ToUAPI serializes the WireGuard configuration into wireguard-go UAPI key=value format.
// If endpointOverride is non-empty, it replaces the first peer's Endpoint (used for wstunnel local UDP bridge
// or pre-resolved DNS endpoints).
func (c *WGConfig) ToUAPI(endpointOverride string) (string, error) {
	privHex, err := KeyBase64ToHex(c.Interface.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("encode private key: %w", err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)
	if c.Interface.ListenPort > 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", c.Interface.ListenPort)
	}
	b.WriteString("replace_peers=true\n")

	for i, p := range c.Peers {
		pubHex, err := KeyBase64ToHex(p.PublicKey)
		if err != nil {
			return "", fmt.Errorf("peer[%d] public key: %w", i, err)
		}
		fmt.Fprintf(&b, "public_key=%s\n", pubHex)

		if p.PresharedKey != "" {
			pskHex, err := KeyBase64ToHex(p.PresharedKey)
			if err != nil {
				return "", fmt.Errorf("peer[%d] preshared key: %w", i, err)
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", pskHex)
		}

		ep := p.Endpoint
		if i == 0 && endpointOverride != "" {
			ep = endpointOverride
		}
		if ep != "" {
			fmt.Fprintf(&b, "endpoint=%s\n", ep)
		}

		b.WriteString("replace_allowed_ips=true\n")
		for _, aip := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", aip.Masked().String())
		}

		if p.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.PersistentKeepalive)
		}
	}

	return b.String(), nil
}

// RedactedSummary returns a safe, log-friendly description with NO secret keys.
func (c *WGConfig) RedactedSummary() string {
	var allowed []string
	for _, p := range c.AllAllowedIPs() {
		allowed = append(allowed, p.String())
	}
	return fmt.Sprintf("ip=%s mtu=%d peers=%d endpoint=%s allowed_ips=[%s]",
		c.PrimaryIP(), c.EffectiveMTU(), len(c.Peers), c.PrimaryEndpoint(), strings.Join(allowed, ","))
}

// KeyBase64ToHex decodes a standard base64 32-byte WireGuard key into lowercase hex.
func KeyBase64ToHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("expected 32-byte key, got %d bytes", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parsePrefixOrAddr(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
