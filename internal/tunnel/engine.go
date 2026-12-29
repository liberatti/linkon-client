package tunnel

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"linkon-client/internal/config"
	"linkon-client/internal/platform"
	"linkon-client/internal/transport"
)

// State represents the tunnel lifecycle state.
type State string

const (
	StateDisconnected State = "disconnected"
	StateConnecting   State = "connecting"
	StateConnected    State = "connected"
	StateReconnecting State = "reconnecting"
	StateError        State = "error"
)

const (
	// DefaultInitialHandshakeTimeout is how long we wait for the very first WireGuard handshake
	// before triggering an automatic reconnect (including fresh DNS resolution).
	DefaultInitialHandshakeTimeout = 20 * time.Second
	// DefaultHandshakeStaleTimeout matches WireGuard's standard 180s session/rekey window.
	// If no handshake occurs within this duration, the tunnel is considered dead and reconnected.
	DefaultHandshakeStaleTimeout = 180 * time.Second
	// DefaultTransportDownTimeout is how long an unhealthy transport (e.g. dropped wstunnel)
	// may remain down before triggering a full tunnel reconnect.
	DefaultTransportDownTimeout = 20 * time.Second
)

// Stats holds a snapshot of the active tunnel state and counters.
type Stats struct {
	State             State                `json:"state"`
	ProfileID         string               `json:"profile_id,omitempty"`
	ProfileName       string               `json:"profile_name,omitempty"`
	InterfaceName     string               `json:"interface_name,omitempty"`
	OverlayIP         string               `json:"overlay_ip,omitempty"`
	TransportMode     config.TransportMode `json:"transport_mode,omitempty"`
	TransportHealthy  bool                 `json:"transport_healthy"`
	HandshakeFresh    bool                 `json:"handshake_fresh"`
	Endpoint          string               `json:"endpoint,omitempty"`
	RxBytes           uint64               `json:"rx_bytes"`
	TxBytes           uint64               `json:"tx_bytes"`
	LastHandshake     time.Time            `json:"last_handshake,omitempty"`
	ConnectedSince    time.Time            `json:"connected_since,omitempty"`
	ReconnectAttempts int                  `json:"reconnect_attempts"`
	NextRetryAt       time.Time            `json:"next_retry_at,omitempty"`
	LastError         string               `json:"last_error,omitempty"`
}

// Engine manages the WireGuard userspace device, OS networking, health-check, and auto-reconnect lifecycle.
type Engine struct {
	baseLogger *slog.Logger
	logDir     string
	onChange   func(Stats)

	initialHandshakeTimeout time.Duration
	handshakeStaleTimeout   time.Duration
	transportDownTimeout    time.Duration

	mu              sync.Mutex
	logger          *slog.Logger
	profLogFile     *os.File
	stats           Stats
	activeProfile   *config.Profile
	dev             *device.Device
	transport       transport.Transport
	netCfg          *platform.NetworkConfig
	cancelMon       context.CancelFunc
	monDone         chan struct{}
	cancelReconnect context.CancelFunc
	reconnecting    bool
	backoff         *transport.Backoff
}

// NewEngine creates a new tunnel Engine.
func NewEngine(logger *slog.Logger, onChange func(Stats)) *Engine {
	if logger == nil {
		logger = slog.Default()
	}
	return &Engine{
		baseLogger:              logger,
		logger:                  logger,
		onChange:                onChange,
		initialHandshakeTimeout: DefaultInitialHandshakeTimeout,
		handshakeStaleTimeout:   DefaultHandshakeStaleTimeout,
		transportDownTimeout:    DefaultTransportDownTimeout,
		backoff:                 transport.NewBackoff(3*time.Second, 60*time.Second),
		stats: Stats{
			State: StateDisconnected,
		},
	}
}

// SetLogDir configures a directory where per-profile connection logs (<profileID>.log) are written.
func (e *Engine) SetLogDir(dir string) {
	e.mu.Lock()
	e.logDir = dir
	e.mu.Unlock()
}

func (e *Engine) openProfileLogger(profileID string) *slog.Logger {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.profLogFile != nil {
		_ = e.profLogFile.Close()
		e.profLogFile = nil
	}
	if e.logDir == "" || profileID == "" {
		e.logger = e.baseLogger
		return e.logger
	}
	_ = os.MkdirAll(e.logDir, 0o700)
	p := filepath.Join(e.logDir, filepath.Base(profileID)+".log")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		e.logger = e.baseLogger
		return e.logger
	}
	e.profLogFile = f
	profHandler := slog.NewTextHandler(f, &slog.HandlerOptions{Level: slog.LevelInfo})
	e.logger = slog.New(&multiHandler{handlers: []slog.Handler{e.baseLogger.Handler(), profHandler}})
	return e.logger
}

func (e *Engine) closeProfileLogger() {
	e.mu.Lock()
	if e.profLogFile != nil {
		_ = e.profLogFile.Close()
		e.profLogFile = nil
	}
	e.logger = e.baseLogger
	e.mu.Unlock()
}

func (e *Engine) activeLogger() *slog.Logger {
	e.mu.Lock()
	l := e.logger
	e.mu.Unlock()
	if l == nil {
		return e.baseLogger
	}
	return l
}

type multiHandler struct {
	handlers []slog.Handler
}

func (m *multiHandler) Enabled(ctx context.Context, lvl slog.Level) bool {
	for _, h := range m.handlers {
		if h.Enabled(ctx, lvl) {
			return true
		}
	}
	return false
}

func (m *multiHandler) Handle(ctx context.Context, r slog.Record) error {
	for _, h := range m.handlers {
		if h.Enabled(ctx, r.Level) {
			_ = h.Handle(ctx, r.Clone())
		}
	}
	return nil
}

func (m *multiHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := make([]slog.Handler, len(m.handlers))
	for i, h := range m.handlers {
		next[i] = h.WithAttrs(attrs)
	}
	return &multiHandler{handlers: next}
}

func (m *multiHandler) WithGroup(name string) slog.Handler {
	next := make([]slog.Handler, len(m.handlers))
	for i, h := range m.handlers {
		next[i] = h.WithGroup(name)
	}
	return &multiHandler{handlers: next}
}

// Stats returns a thread-safe copy of the current tunnel statistics.
func (e *Engine) Stats() Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stats
}

// IsActive returns true if the tunnel is connecting, connected, or auto-reconnecting.
func (e *Engine) IsActive() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stats.State == StateConnecting ||
		e.stats.State == StateConnected ||
		e.stats.State == StateReconnecting
}

// Connect establishes the transport, creates the TUN interface, starts wireguard-go,
// applies UAPI config, and configures OS routes and DNS.
func (e *Engine) Connect(ctx context.Context, profile *config.Profile) error {
	if profile == nil {
		return fmt.Errorf("profile is nil")
	}

	// Disconnect any previously active tunnel cleanly first.
	if e.IsActive() {
		_ = e.Disconnect()
	}

	e.openProfileLogger(profile.ID)

	if err := platform.CheckPrivileges(); err != nil {
		e.setError(profile, err)
		return err
	}

	if err := platform.PrepareTUN(); err != nil {
		e.setError(profile, err)
		return err
	}

	reconnCtx, cancelReconn := context.WithCancel(context.Background())
	e.mu.Lock()
	e.activeProfile = profile
	e.cancelReconnect = cancelReconn
	e.reconnecting = false
	e.backoff.Reset()
	e.mu.Unlock()

	if err := e.startSession(ctx, profile, 0); err != nil {
		// Cancel auto-reconnect if initial synchronous setup fails (e.g., invalid config or privileges)
		e.mu.Lock()
		if e.cancelReconnect != nil {
			e.cancelReconnect()
			e.cancelReconnect = nil
		}
		e.activeProfile = nil
		e.mu.Unlock()
		e.setError(profile, err)
		return err
	}

	_ = reconnCtx
	return nil
}

// startSession starts transport, TUN, wireguard-go, OS routes, and monitorLoop for a profile.
func (e *Engine) startSession(ctx context.Context, profile *config.Profile, attempt int) error {
	log := e.activeLogger()

	wgCfg, err := profile.ParseWG()
	if err != nil {
		return fmt.Errorf("invalid WireGuard config: %w", err)
	}

	mode := profile.EffectiveMode()
	targetState := StateConnecting
	if attempt > 0 {
		targetState = StateReconnecting
	}
	log.Info("connecting tunnel", "profile", profile.Name, "mode", mode, "attempt", attempt, "summary", wgCfg.RedactedSummary())

	e.updateStats(func(s *Stats) {
		*s = Stats{
			State:             targetState,
			ProfileID:         profile.ID,
			ProfileName:       profile.Name,
			OverlayIP:         wgCfg.PrimaryIP(),
			TransportMode:     mode,
			Endpoint:          wgCfg.PrimaryEndpoint(),
			ReconnectAttempts: attempt,
		}
	})

	// 1. Start underlying transport (direct UDP with fresh DNS resolution or wstunnel WebSocket bridge)
	tr, err := transport.New(profile, wgCfg, log, func(connected bool, trErr error) {
		e.updateStats(func(s *Stats) {
			s.TransportHealthy = connected
			if !connected && (s.State == StateConnected || s.State == StateConnecting) {
				s.State = StateReconnecting
				if trErr != nil {
					s.LastError = fmt.Sprintf("Transport disconnected; reconnecting: %v", trErr)
				} else {
					s.LastError = "Transport disconnected; reconnecting..."
				}
			} else if connected && s.HandshakeFresh {
				s.State = StateConnected
				s.LastError = ""
			}
		})
	})
	if err != nil {
		return err
	}

	resolvedEndpoint, err := tr.Start(ctx)
	if err != nil {
		_ = tr.Close()
		return err
	}

	// 2. Create userspace TUN device
	mtu := wgCfg.EffectiveMTU()
	if mode == config.TransportWstunnel && wgCfg.Interface.MTU == 0 {
		// Safe MTU over TCP/WebSocket to avoid fragmentation
		mtu = 1280
	}
	tunDev, err := tun.CreateTUN(platform.DefaultTUNName(), mtu)
	if err != nil {
		_ = tr.Close()
		return fmt.Errorf("create TUN device: %w", err)
	}

	ifaceName, err := tunDev.Name()
	if err != nil {
		_ = tunDev.Close()
		_ = tr.Close()
		return fmt.Errorf("read TUN interface name: %w", err)
	}

	// 3. Start wireguard-go device and apply UAPI configuration (never logged!)
	wgLogger := &device.Logger{
		Verbosef: func(format string, args ...any) {},
		Errorf: func(format string, args ...any) {
			log.Error(fmt.Sprintf("wireguard: "+format, args...))
		},
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), wgLogger)

	uapi, err := wgCfg.ToUAPI(resolvedEndpoint)
	if err != nil {
		dev.Close()
		_ = tr.Close()
		return fmt.Errorf("build UAPI config: %w", err)
	}

	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		_ = tr.Close()
		return fmt.Errorf("apply WireGuard UAPI config: %w", err)
	}

	if err := dev.Up(); err != nil {
		dev.Close()
		_ = tr.Close()
		return fmt.Errorf("bring up WireGuard device: %w", err)
	}

	// 4. Configure OS interface IP, MTU, routes (AllowedIPs), and DNS
	netCfg := &platform.NetworkConfig{
		InterfaceName: ifaceName,
		Addresses:     wgCfg.Interface.Addresses,
		AllowedIPs:    wgCfg.AllAllowedIPs(),
		DNS:           wgCfg.Interface.DNS,
		MTU:           mtu,
	}
	if err := platform.ConfigureInterface(*netCfg); err != nil {
		_ = platform.CleanupInterface(*netCfg)
		dev.Close()
		_ = tr.Close()
		return fmt.Errorf("configure OS network interface %s: %w", ifaceName, err)
	}

	monCtx, cancelMon := context.WithCancel(context.Background())
	monDone := make(chan struct{})

	e.mu.Lock()
	e.dev = dev
	e.transport = tr
	e.netCfg = netCfg
	e.cancelMon = cancelMon
	e.monDone = monDone
	// Stay in StateConnecting/StateReconnecting until a fresh WireGuard handshake completes
	e.stats = Stats{
		State:             targetState,
		ProfileID:         profile.ID,
		ProfileName:       profile.Name,
		InterfaceName:     ifaceName,
		OverlayIP:         wgCfg.PrimaryIP(),
		TransportMode:     mode,
		TransportHealthy:  tr.Healthy(),
		HandshakeFresh:    false,
		Endpoint:          resolvedEndpoint,
		ReconnectAttempts: attempt,
	}
	snapshot := e.stats
	e.mu.Unlock()

	e.notify(snapshot)
	log.Info("tunnel interface up; waiting for WireGuard handshake", "profile", profile.Name, "interface", ifaceName, "ip", wgCfg.PrimaryIP(), "mode", mode, "endpoint", resolvedEndpoint)

	go e.monitorLoop(monCtx, dev, tr, monDone)
	return nil
}

// teardownSession stops the active monitor, OS routes, wireguard-go device, and transport
// without clearing activeProfile or canceling the reconnect supervisor.
func (e *Engine) teardownSession() error {
	e.mu.Lock()
	cancelMon := e.cancelMon
	monDone := e.monDone
	dev := e.dev
	tr := e.transport
	netCfg := e.netCfg

	e.cancelMon = nil
	e.monDone = nil
	e.dev = nil
	e.transport = nil
	e.netCfg = nil
	e.mu.Unlock()

	if cancelMon != nil {
		cancelMon()
	}
	if monDone != nil {
		<-monDone
	}

	var firstErr error
	if netCfg != nil {
		if err := platform.CleanupInterface(*netCfg); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if dev != nil {
		dev.Close()
	}
	if tr != nil {
		if err := tr.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Disconnect cleanly stops any auto-reconnect, monitoring, OS routes/DNS, wireguard-go, and transport.
func (e *Engine) Disconnect() error {
	e.mu.Lock()
	cancelReconn := e.cancelReconnect
	e.cancelReconnect = nil
	e.activeProfile = nil
	e.reconnecting = false
	e.mu.Unlock()

	if cancelReconn != nil {
		cancelReconn()
	}

	firstErr := e.teardownSession()

	e.updateStats(func(s *Stats) {
		*s = Stats{
			State: StateDisconnected,
		}
	})
	e.activeLogger().Info("tunnel disconnected")
	e.closeProfileLogger()
	return firstErr
}

func (e *Engine) monitorLoop(ctx context.Context, dev *device.Device, tr transport.Transport, done chan struct{}) {
	defer close(done)
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	startedAt := time.Now()
	loggedConnected := false
	everConnected := false
	var transportDownSince time.Time

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			raw, err := dev.IpcGet()
			if err != nil {
				continue
			}
			now := time.Now()
			rx, tx, handshake := ParseUAPIStats(raw)
			healthy := tr.Healthy()
			fresh := IsHandshakeFresh(handshake, now, e.handshakeStaleTimeout)

			justConnected := false
			reconnectReason := ""
			var profName, overlayIP string
			var tMode config.TransportMode

			if !healthy {
				if transportDownSince.IsZero() {
					transportDownSince = now
				}
			} else {
				transportDownSince = time.Time{}
			}

			e.updateStats(func(s *Stats) {
				if s.State != StateConnecting && s.State != StateConnected && s.State != StateReconnecting {
					return
				}
				s.RxBytes = rx
				s.TxBytes = tx
				s.LastHandshake = handshake
				s.TransportHealthy = healthy
				s.HandshakeFresh = fresh

				if fresh && healthy {
					if s.State != StateConnected {
						s.State = StateConnected
						s.ConnectedSince = now
						s.ReconnectAttempts = 0
						s.NextRetryAt = time.Time{}
						s.LastError = ""
					}
					everConnected = true
					if !loggedConnected {
						loggedConnected = true
						justConnected = true
						profName = s.ProfileName
						overlayIP = s.OverlayIP
						tMode = s.TransportMode
					}
					return
				}

				if everConnected {
					if !fresh {
						s.State = StateReconnecting
						s.LastError = "WireGuard handshake expired (no response from server); reconnecting..."
						reconnectReason = "handshake_stale"
					} else if !healthy {
						s.State = StateReconnecting
						if s.LastError == "" {
							s.LastError = "Transport connection lost; reconnecting..."
						}
						if !transportDownSince.IsZero() && now.Sub(transportDownSince) >= e.transportDownTimeout {
							reconnectReason = "transport_down"
						}
					}
				} else if handshake.IsZero() && now.Sub(startedAt) >= e.initialHandshakeTimeout {
					s.State = StateReconnecting
					s.LastError = "Handshake timed out (no response from server); reconnecting..."
					reconnectReason = "initial_handshake_timeout"
				}
			})

			if justConnected {
				e.backoff.Reset()
				e.activeLogger().Info("WireGuard handshake established", "profile", profName, "ip", overlayIP, "mode", tMode)
			}

			if reconnectReason != "" {
				e.activeLogger().Warn("tunnel health check failed; scheduling automatic reconnect", "reason", reconnectReason)
				go e.triggerReconnect(reconnectReason)
				return
			}
		}
	}
}

func (e *Engine) triggerReconnect(reason string) {
	e.mu.Lock()
	if e.reconnecting || e.activeProfile == nil {
		e.mu.Unlock()
		return
	}
	e.reconnecting = true
	profile := e.activeProfile
	if e.cancelReconnect != nil {
		e.cancelReconnect()
	}
	reconnCtx, cancelReconn := context.WithCancel(context.Background())
	e.cancelReconnect = cancelReconn
	e.mu.Unlock()

	defer func() {
		e.mu.Lock()
		e.reconnecting = false
		e.mu.Unlock()
	}()

	log := e.activeLogger()
	attempt := e.Stats().ReconnectAttempts

	for {
		_ = e.teardownSession()

		if reconnCtx.Err() != nil {
			return
		}

		attempt++
		delay := e.backoff.Next()
		retryAt := time.Now().Add(delay)

		e.updateStats(func(s *Stats) {
			s.State = StateReconnecting
			s.ProfileID = profile.ID
			s.ProfileName = profile.Name
			s.HandshakeFresh = false
			s.TransportHealthy = false
			s.ReconnectAttempts = attempt
			s.NextRetryAt = retryAt
			if s.LastError == "" {
				s.LastError = fmt.Sprintf("Connection lost (%s); retrying in %s...", reason, delay.Round(time.Second))
			}
		})

		log.Info("waiting before automatic reconnect", "profile", profile.Name, "attempt", attempt, "delay", delay.Round(time.Millisecond), "reason", reason)

		select {
		case <-reconnCtx.Done():
			return
		case <-time.After(delay):
		}

		if reconnCtx.Err() != nil {
			return
		}

		if err := e.startSession(reconnCtx, profile, attempt); err != nil {
			if reconnCtx.Err() != nil {
				return
			}
			log.Warn("automatic reconnect attempt failed", "profile", profile.Name, "attempt", attempt, "error", err)
			e.updateStats(func(s *Stats) {
				s.State = StateReconnecting
				s.ReconnectAttempts = attempt
				s.LastError = fmt.Sprintf("Reconnect attempt #%d failed: %v", attempt, err)
			})
			continue
		}

		// New session + monitorLoop started; exit supervisor until next failure (if any)
		return
	}
}

func (e *Engine) setError(profile *config.Profile, err error) {
	e.activeLogger().Error("tunnel error", "profile", profile.Name, "error", err)
	e.updateStats(func(s *Stats) {
		s.State = StateError
		s.ProfileID = profile.ID
		s.ProfileName = profile.Name
		s.LastError = err.Error()
	})
}

func (e *Engine) updateStats(fn func(*Stats)) {
	e.mu.Lock()
	fn(&e.stats)
	snapshot := e.stats
	e.mu.Unlock()
	e.notify(snapshot)
}

func (e *Engine) notify(s Stats) {
	if e.onChange != nil {
		e.onChange(s)
	}
}

// IsHandshakeFresh returns true if lastHandshake is non-zero and within maxAge of now.
func IsHandshakeFresh(lastHandshake, now time.Time, maxAge time.Duration) bool {
	if lastHandshake.IsZero() {
		return false
	}
	if maxAge <= 0 {
		maxAge = DefaultHandshakeStaleTimeout
	}
	age := now.Sub(lastHandshake)
	return age <= maxAge
}

// ParseUAPIStats extracts aggregated rx_bytes, tx_bytes, and latest handshake timestamp from IpcGet output.
func ParseUAPIStats(uapi string) (rxBytes, txBytes uint64, lastHandshake time.Time) {
	scanner := bufio.NewScanner(strings.NewReader(uapi))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "rx_bytes":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				rxBytes += n
			}
		case "tx_bytes":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				txBytes += n
			}
		case "last_handshake_time_sec":
			if sec, err := strconv.ParseInt(v, 10, 64); err == nil && sec > 0 {
				t := time.Unix(sec, 0)
				if t.After(lastHandshake) {
					lastHandshake = t
				}
			}
		}
	}
	return rxBytes, txBytes, lastHandshake
}

// FormatBytes formats a byte counter into a human-readable string (e.g., "1.4 MB").
func FormatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}
