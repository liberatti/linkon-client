package transport

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync/atomic"

	"linkon-client/internal/config"
)

// DirectTransport connects WireGuard directly to the server's public UDP endpoint.
type DirectTransport struct {
	rawEndpoint string
	logger      *slog.Logger
	active      atomic.Bool
}

// NewDirectTransport creates a direct UDP transport for the given host:port endpoint.
func NewDirectTransport(endpoint string, logger *slog.Logger) *DirectTransport {
	return &DirectTransport{
		rawEndpoint: endpoint,
		logger:      logger,
	}
}

// Start resolves the endpoint hostname (if needed) to an IP:port suitable for wireguard-go UAPI.
func (d *DirectTransport) Start(ctx context.Context) (string, error) {
	host, port, err := net.SplitHostPort(d.rawEndpoint)
	if err != nil {
		return "", fmt.Errorf("invalid direct endpoint %q: %w", d.rawEndpoint, err)
	}

	// If already an IP literal, return directly
	if ip := net.ParseIP(host); ip != nil {
		d.active.Store(true)
		return net.JoinHostPort(ip.String(), port), nil
	}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", fmt.Errorf("resolve endpoint %q: %w", host, err)
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("no IP addresses found for endpoint %q", host)
	}

	// Prefer IPv4 when available for maximum compatibility with overlay endpoints
	selected := ips[0].IP
	for _, ipa := range ips {
		if v4 := ipa.IP.To4(); v4 != nil {
			selected = v4
			break
		}
	}

	resolved := net.JoinHostPort(selected.String(), port)
	d.logger.Info("resolved direct UDP endpoint", "host", host, "resolved", resolved)
	d.active.Store(true)
	return resolved, nil
}

// Mode returns TransportDirect.
func (d *DirectTransport) Mode() config.TransportMode {
	return config.TransportDirect
}

// Healthy returns true while the direct transport is active.
func (d *DirectTransport) Healthy() bool {
	return d.active.Load()
}

// Close marks the direct transport as inactive.
func (d *DirectTransport) Close() error {
	d.active.Store(false)
	return nil
}
