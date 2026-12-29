package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// TransportMode defines how WireGuard packets are carried to the LinkOn server.
type TransportMode string

const (
	TransportDirect   TransportMode = "direct"
	TransportWstunnel TransportMode = "wstunnel"
)

// WstunnelConfig holds WebSocket tunnel parameters for wstunnel v10 mode.
type WstunnelConfig struct {
	ServerURL  string `json:"server_url"`            // e.g., wss://app.exemplo.com or ws://host:8080
	PathPrefix string `json:"path_prefix,omitempty"` // optional --http-upgrade-path-prefix (default: v1)
	RemoteHost string `json:"remote_host,omitempty"` // target host behind wstunnel server (default: 127.0.0.1)
	RemotePort int    `json:"remote_port,omitempty"` // target UDP port behind wstunnel server (default: 51820)
	LocalPort  int    `json:"local_port,omitempty"`  // optional local UDP bind port (0 = ephemeral)
}

// LinkOnBundle represents the JSON payload returned by
// GET /api/peer/<id>/config?mode=wstunnel|direct&format=json.
type LinkOnBundle struct {
	Mode               string `json:"mode"`
	PreferredMode      string `json:"preferred_mode,omitempty"`
	PreferedMode       string `json:"prefered_mode,omitempty"`
	Filename           string `json:"filename"`
	ConfigContent      string `json:"config_content"`
	DirectEndpoint     string `json:"direct_endpoint,omitempty"`
	WstunnelEnabled    bool   `json:"wstunnel_enabled"`
	WstunnelURL        string `json:"wstunnel_url,omitempty"`
	WstunnelPort       int    `json:"wstunnel_port,omitempty"`
	WstunnelPathPrefix string `json:"wstunnel_path_prefix,omitempty"`
	WstunnelCommand    string `json:"wstunnel_command"`
}

// ResolvedPreferredMode returns the preferred transport mode from preferred_mode / prefered_mode / mode.
func (b *LinkOnBundle) ResolvedPreferredMode() string {
	if s := strings.TrimSpace(b.PreferredMode); s != "" {
		return strings.ToLower(s)
	}
	if s := strings.TrimSpace(b.PreferedMode); s != "" {
		return strings.ToLower(s)
	}
	return strings.ToLower(strings.TrimSpace(b.Mode))
}

type linkOnEnvelope struct {
	Data *LinkOnBundle `json:"data"`
}

// ParseLinkOnBundle parses either a direct LinkOnBundle JSON object or a {"data": {...}} envelope.
func ParseLinkOnBundle(raw []byte) (*LinkOnBundle, error) {
	var env linkOnEnvelope
	if err := json.Unmarshal(raw, &env); err == nil && env.Data != nil && env.Data.ConfigContent != "" {
		return env.Data, nil
	}

	var b LinkOnBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("parse LinkOn JSON bundle: %w", err)
	}
	if strings.TrimSpace(b.ConfigContent) == "" {
		return nil, errors.New("LinkOn JSON bundle missing config_content")
	}
	return &b, nil
}

// ParseWstunnelCommand extracts WstunnelConfig from a LinkOn-generated wstunnel v10 CLI command, e.g.:
//
//	wstunnel client -L udp://127.0.0.1:51820:127.0.0.1:51820?timeout_sec=0 --http-upgrade-path-prefix linkon wss://vpn.example.com
func ParseWstunnelCommand(cmd string) (*WstunnelConfig, error) {
	tokens := strings.Fields(strings.TrimSpace(cmd))
	if len(tokens) == 0 {
		return nil, errors.New("empty wstunnel command")
	}

	cfg := &WstunnelConfig{
		RemoteHost: "127.0.0.1",
		RemotePort: 51820,
	}

	var positional []string
	for i := 0; i < len(tokens); i++ {
		tok := strings.Trim(tokens[i], `"'`)
		switch tok {
		case "-L", "--local-to-remote":
			if i+1 < len(tokens) {
				i++
				spec := strings.Trim(tokens[i], `"'`)
				parseLocalToRemoteSpec(spec, cfg)
			}
		case "--http-upgrade-path-prefix":
			if i+1 < len(tokens) {
				i++
				cfg.PathPrefix = strings.Trim(strings.Trim(tokens[i], `"'`), "/")
			}
		default:
			lower := strings.ToLower(tok)
			switch {
			case strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://"):
				cfg.ServerURL = tok
			case strings.HasPrefix(lower, "https://"):
				cfg.ServerURL = "wss://" + tok[len("https://"):]
			case strings.HasPrefix(lower, "http://"):
				cfg.ServerURL = "ws://" + tok[len("http://"):]
			case strings.HasPrefix(tok, "--http-upgrade-path-prefix="):
				cfg.PathPrefix = strings.Trim(strings.TrimPrefix(tok, "--http-upgrade-path-prefix="), `/'"`)
			case !strings.HasPrefix(tok, "-") && tok != "wstunnel" && tok != "wstunnel.exe" && tok != "client":
				positional = append(positional, tok)
			}
		}
	}

	// Fallback: accept bare host or host:port as the last positional argument
	if cfg.ServerURL == "" && len(positional) > 0 {
		candidate := positional[len(positional)-1]
		if strings.Contains(candidate, ".") || strings.Contains(candidate, ":") || strings.EqualFold(candidate, "localhost") {
			cfg.ServerURL = "ws://" + candidate
		}
	}

	if cfg.ServerURL == "" {
		return nil, errors.New("wstunnel command missing server URL")
	}
	if _, err := url.Parse(cfg.ServerURL); err != nil {
		return nil, fmt.Errorf("invalid wstunnel server URL %q: %w", cfg.ServerURL, err)
	}
	return cfg, nil
}

// parseLocalToRemoteSpec parses specs such as:
//   - udp://127.0.0.1:51820:127.0.0.1:51820?timeout_sec=0
//   - udp://51820:127.0.0.1:51820
func parseLocalToRemoteSpec(spec string, cfg *WstunnelConfig) {
	// Strip scheme and query string
	s := strings.TrimPrefix(spec, "udp://")
	if q := strings.Index(s, "?"); q >= 0 {
		s = s[:q]
	}
	parts := strings.Split(s, ":")
	switch len(parts) {
	case 4:
		// localHost:localPort:remoteHost:remotePort
		if lp := parsePort(parts[1]); lp > 0 {
			cfg.LocalPort = lp
		}
		if parts[2] != "" {
			cfg.RemoteHost = parts[2]
		}
		if rp := parsePort(parts[3]); rp > 0 {
			cfg.RemotePort = rp
		}
	case 3:
		// localPort:remoteHost:remotePort
		if lp := parsePort(parts[0]); lp > 0 {
			cfg.LocalPort = lp
		}
		if parts[1] != "" {
			cfg.RemoteHost = parts[1]
		}
		if rp := parsePort(parts[2]); rp > 0 {
			cfg.RemotePort = rp
		}
	}
}

func parsePort(s string) int {
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err == nil && n > 0 && n <= 65535 {
		return n
	}
	return 0
}
