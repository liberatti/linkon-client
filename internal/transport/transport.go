package transport

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand"
	"strings"
	"sync"
	"time"

	"linkon-client/internal/config"
)

// StatusCallback is invoked when the underlying transport connectivity state changes.
type StatusCallback func(connected bool, err error)

// Transport abstracts how WireGuard UDP packets reach the LinkOn server.
type Transport interface {
	// Start initializes the transport and returns the UDP endpoint (ip:port) for wireguard-go.
	Start(ctx context.Context) (endpoint string, err error)
	// Mode returns the active transport mode ("direct" or "wstunnel").
	Mode() config.TransportMode
	// Healthy reports whether the transport is currently active and connected.
	Healthy() bool
	// Close tears down the transport cleanly.
	Close() error
}

// New creates the appropriate Transport implementation for the given profile.
func New(profile *config.Profile, wgCfg *config.WGConfig, logger *slog.Logger, onStatus StatusCallback) (Transport, error) {
	if logger == nil {
		logger = slog.Default()
	}
	switch profile.EffectiveMode() {
	case config.TransportWstunnel:
		if profile.Wstunnel == nil || profile.Wstunnel.ServerURL == "" {
			return nil, fmt.Errorf("wstunnel mode requires a valid wstunnel server URL")
		}
		return NewWstunnelTransport(*profile.Wstunnel, logger, onStatus), nil
	case config.TransportDirect:
		ep := wgCfg.PrimaryEndpoint()
		if profile.DirectEndpoint != "" && (ep == "" || strings.HasPrefix(ep, "127.0.0.1:") || strings.HasPrefix(ep, "localhost:")) {
			ep = profile.DirectEndpoint
		}
		if ep == "" {
			return nil, fmt.Errorf("direct mode requires a [Peer] Endpoint in the WireGuard config")
		}
		return NewDirectTransport(ep, logger), nil
	default:
		return nil, fmt.Errorf("unsupported transport mode: %q", profile.TransportMode)
	}
}

// Backoff computes exponential backoff durations with jitter.
type Backoff struct {
	Initial    time.Duration
	Max        time.Duration
	Multiplier float64

	mu      sync.Mutex
	current time.Duration
	rng     *rand.Rand
}

// NewBackoff creates a Backoff with sensible defaults for WebSocket reconnection.
func NewBackoff(initial, max time.Duration) *Backoff {
	if initial <= 0 {
		initial = time.Second
	}
	if max < initial {
		max = 30 * time.Second
	}
	return &Backoff{
		Initial:    initial,
		Max:        max,
		Multiplier: 2.0,
		rng:        rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

// Next returns the next backoff duration (with ±20% jitter) and advances internal state.
func (b *Backoff) Next() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.current == 0 {
		b.current = b.Initial
	} else {
		next := time.Duration(float64(b.current) * b.Multiplier)
		if next > b.Max {
			next = b.Max
		}
		b.current = next
	}

	// Apply ±20% jitter
	jitterFactor := 0.8 + b.rng.Float64()*0.4
	d := time.Duration(float64(b.current) * jitterFactor)
	if d > b.Max {
		d = b.Max
	}
	return d
}

// Reset resets the backoff back to its initial interval.
func (b *Backoff) Reset() {
	b.mu.Lock()
	b.current = 0
	b.mu.Unlock()
}
