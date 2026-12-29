package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Env variable names for structured container/headless configuration.
const (
	EnvProfileName        = "LINKON_PROFILE_NAME"
	EnvPrivateKey         = "LINKON_PRIVATE_KEY"
	EnvAddress            = "LINKON_ADDRESS"
	EnvDNS                = "LINKON_DNS"
	EnvMTU                = "LINKON_MTU"
	EnvListenPort         = "LINKON_LISTEN_PORT"
	EnvPeerPublicKey      = "LINKON_PEER_PUBLIC_KEY"
	EnvPresharedKey       = "LINKON_PRESHARED_KEY"
	EnvPeerEndpoint       = "LINKON_PEER_ENDPOINT"
	EnvAllowedIPs         = "LINKON_ALLOWED_IPS"
	EnvKeepalive          = "LINKON_KEEPALIVE"
	EnvTransportMode      = "LINKON_TRANSPORT_MODE"
	EnvWstunnelURL        = "LINKON_WSTUNNEL_URL"
	EnvWstunnelPathPrefix = "LINKON_WSTUNNEL_PATH_PREFIX"
	EnvWstunnelRemoteHost = "LINKON_WSTUNNEL_REMOTE_HOST"
	EnvWstunnelRemotePort = "LINKON_WSTUNNEL_REMOTE_PORT"
)

// HasEnvConfig reports whether structured LINKON_* tunnel variables are set in the environment.
func HasEnvConfig() bool {
	for _, key := range []string{
		EnvPrivateKey,
		EnvAddress,
		EnvPeerPublicKey,
		EnvPeerEndpoint,
		EnvAllowedIPs,
		EnvTransportMode,
		EnvWstunnelURL,
	} {
		if strings.TrimSpace(os.Getenv(key)) != "" {
			return true
		}
	}
	return false
}

// LoadProfileFromEnv builds and validates an in-memory Profile from structured LINKON_* env vars.
func LoadProfileFromEnv() (*Profile, error) {
	return loadProfileFromLookup(os.Getenv)
}

func loadProfileFromLookup(getenv func(string) string) (*Profile, error) {
	get := func(key string) (string, error) {
		val := strings.TrimSpace(getenv(key))
		if strings.ContainsAny(val, "\r\n") {
			return "", fmt.Errorf("invalid %s: must not contain newline characters", key)
		}
		return val, nil
	}

	privateKey, err := get(EnvPrivateKey)
	if err != nil {
		return nil, err
	}
	address, err := get(EnvAddress)
	if err != nil {
		return nil, err
	}
	dns, err := get(EnvDNS)
	if err != nil {
		return nil, err
	}
	mtuStr, err := get(EnvMTU)
	if err != nil {
		return nil, err
	}
	listenPortStr, err := get(EnvListenPort)
	if err != nil {
		return nil, err
	}
	peerPubKey, err := get(EnvPeerPublicKey)
	if err != nil {
		return nil, err
	}
	presharedKey, err := get(EnvPresharedKey)
	if err != nil {
		return nil, err
	}
	peerEndpoint, err := get(EnvPeerEndpoint)
	if err != nil {
		return nil, err
	}
	allowedIPs, err := get(EnvAllowedIPs)
	if err != nil {
		return nil, err
	}
	keepaliveStr, err := get(EnvKeepalive)
	if err != nil {
		return nil, err
	}
	modeStr, err := get(EnvTransportMode)
	if err != nil {
		return nil, err
	}
	wsURL, err := get(EnvWstunnelURL)
	if err != nil {
		return nil, err
	}
	wsPrefix, err := get(EnvWstunnelPathPrefix)
	if err != nil {
		return nil, err
	}
	wsRemoteHost, err := get(EnvWstunnelRemoteHost)
	if err != nil {
		return nil, err
	}
	wsRemotePortStr, err := get(EnvWstunnelRemotePort)
	if err != nil {
		return nil, err
	}
	profileName, err := get(EnvProfileName)
	if err != nil {
		return nil, err
	}

	if privateKey == "" {
		return nil, fmt.Errorf("missing required env var %s", EnvPrivateKey)
	}
	if address == "" {
		return nil, fmt.Errorf("missing required env var %s", EnvAddress)
	}
	if peerPubKey == "" {
		return nil, fmt.Errorf("missing required env var %s", EnvPeerPublicKey)
	}
	if allowedIPs == "" {
		return nil, fmt.Errorf("missing required env var %s", EnvAllowedIPs)
	}

	mode, err := resolveEnvTransportMode(modeStr, wsURL)
	if err != nil {
		return nil, err
	}

	var wstCfg *WstunnelConfig
	var wstEnabled bool
	if mode == TransportWstunnel {
		if wsURL == "" {
			return nil, fmt.Errorf("missing required env var %s for wstunnel mode", EnvWstunnelURL)
		}
		if err := validateWstunnelURL(wsURL); err != nil {
			return nil, fmt.Errorf("invalid %s: %w", EnvWstunnelURL, err)
		}
		remoteHost := wsRemoteHost
		if remoteHost == "" {
			remoteHost = "127.0.0.1"
		}
		remotePort := 51820
		if wsRemotePortStr != "" {
			n, err := strconv.Atoi(wsRemotePortStr)
			if err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("invalid %s: must be a port between 1 and 65535", EnvWstunnelRemotePort)
			}
			remotePort = n
		}
		wstCfg = &WstunnelConfig{
			ServerURL:  wsURL,
			PathPrefix: strings.Trim(wsPrefix, "/"),
			RemoteHost: remoteHost,
			RemotePort: remotePort,
		}
		wstEnabled = true
		if peerEndpoint == "" {
			peerEndpoint = fmt.Sprintf("127.0.0.1:%d", remotePort)
		}
	} else {
		if peerEndpoint == "" {
			return nil, fmt.Errorf("missing required env var %s for direct mode", EnvPeerEndpoint)
		}
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", privateKey)
	fmt.Fprintf(&b, "Address = %s\n", address)
	if dns != "" {
		fmt.Fprintf(&b, "DNS = %s\n", dns)
	}
	if mtuStr != "" {
		fmt.Fprintf(&b, "MTU = %s\n", mtuStr)
	}
	if listenPortStr != "" {
		fmt.Fprintf(&b, "ListenPort = %s\n", listenPortStr)
	}

	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", peerPubKey)
	if presharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", presharedKey)
	}
	if peerEndpoint != "" {
		fmt.Fprintf(&b, "Endpoint = %s\n", peerEndpoint)
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\n", allowedIPs)
	if keepaliveStr != "" {
		fmt.Fprintf(&b, "PersistentKeepalive = %s\n", keepaliveStr)
	}

	confContent := b.String()
	if _, err := ParseWGConfig(confContent); err != nil {
		return nil, fmt.Errorf("invalid environment WireGuard configuration: %w", err)
	}

	if profileName == "" {
		profileName = "env"
	}

	now := time.Now().UTC()
	prof := &Profile{
		ID:              "env",
		Name:            profileName,
		TransportMode:   mode,
		ConfigContent:   confContent,
		WstunnelEnabled: &wstEnabled,
		Wstunnel:        wstCfg,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if mode == TransportDirect {
		prof.DirectEndpoint = peerEndpoint
	}
	return prof, nil
}

func resolveEnvTransportMode(modeStr, wsURL string) (TransportMode, error) {
	switch strings.ToLower(strings.TrimSpace(modeStr)) {
	case "":
		if wsURL != "" {
			return TransportWstunnel, nil
		}
		return TransportDirect, nil
	case string(TransportDirect):
		return TransportDirect, nil
	case string(TransportWstunnel):
		return TransportWstunnel, nil
	default:
		return "", fmt.Errorf("invalid %s %q: must be %q or %q", EnvTransportMode, modeStr, TransportDirect, TransportWstunnel)
	}
}

func validateWstunnelURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" {
		return errors.New("scheme must be ws:// or wss://")
	}
	if u.Host == "" {
		return errors.New("missing host")
	}
	return nil
}
