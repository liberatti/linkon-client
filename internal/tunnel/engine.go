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
	StateError        State = "error"
)

// Stats holds a snapshot of the active tunnel state and counters.
type Stats struct {
	State            State                `json:"state"`
	ProfileID        string               `json:"profile_id,omitempty"`
	ProfileName      string               `json:"profile_name,omitempty"`
	InterfaceName    string               `json:"interface_name,omitempty"`
	OverlayIP        string               `json:"overlay_ip,omitempty"`
	TransportMode    config.TransportMode `json:"transport_mode,omitempty"`
	TransportHealthy bool                 `json:"transport_healthy"`
	Endpoint         string               `json:"endpoint,omitempty"`
	RxBytes          uint64               `json:"rx_bytes"`
	TxBytes          uint64               `json:"tx_bytes"`
	LastHandshake    time.Time            `json:"last_handshake,omitempty"`
	ConnectedSince   time.Time            `json:"connected_since,omitempty"`
	LastError        string               `json:"last_error,omitempty"`
}

// Engine manages the WireGuard userspace device, OS networking, and transport lifecycle.
type Engine struct {
	baseLogger *slog.Logger
	logDir     string
	onChange   func(Stats)

	mu          sync.Mutex
	logger      *slog.Logger
	profLogFile *os.File
	stats       Stats
	dev         *device.Device
	transport   transport.Transport
	netCfg      *platform.NetworkConfig
	cancelMon   context.CancelFunc
	monDone     chan struct{}
}

// NewEngine creates a new tunnel Engine.
func NewEngine(logger *slog.Logger, onChange func(Stats)) *Engine {
	if logger == nil {
		logger = slog.Default()
	}
	return &Engine{
		baseLogger: logger,
		logger:     logger,
		onChange:   onChange,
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

// IsActive returns true if the tunnel is connecting or connected.
func (e *Engine) IsActive() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stats.State == StateConnecting || e.stats.State == StateConnected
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

	log := e.openProfileLogger(profile.ID)

	if err := platform.CheckPrivileges(); err != nil {
		e.setError(profile, err)
		return err
	}

	if err := platform.PrepareTUN(); err != nil {
		e.setError(profile, err)
		return err
	}

	wgCfg, err := profile.ParseWG()
	if err != nil {
		e.setError(profile, fmt.Errorf("invalid WireGuard config: %w", err))
		return err
	}

	mode := profile.EffectiveMode()
	log.Info("connecting tunnel", "profile", profile.Name, "mode", mode, "summary", wgCfg.RedactedSummary())

	e.updateStats(func(s *Stats) {
		*s = Stats{
			State:         StateConnecting,
			ProfileID:     profile.ID,
			ProfileName:   profile.Name,
			OverlayIP:     wgCfg.PrimaryIP(),
			TransportMode: mode,
			Endpoint:      wgCfg.PrimaryEndpoint(),
		}
	})

	// 1. Start underlying transport (direct UDP or wstunnel WebSocket bridge)
	tr, err := transport.New(profile, wgCfg, log, func(connected bool, trErr error) {
		e.updateStats(func(s *Stats) {
			s.TransportHealthy = connected
			if !connected && trErr != nil && s.State == StateConnected {
				s.LastError = fmt.Sprintf("WebSocket reconnecting: %v", trErr)
			} else if connected {
				s.LastError = ""
			}
		})
	})
	if err != nil {
		e.setError(profile, err)
		return err
	}

	resolvedEndpoint, err := tr.Start(ctx)
	if err != nil {
		_ = tr.Close()
		e.setError(profile, err)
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
		e.setError(profile, fmt.Errorf("create TUN device: %w", err))
		return err
	}

	ifaceName, err := tunDev.Name()
	if err != nil {
		_ = tunDev.Close()
		_ = tr.Close()
		e.setError(profile, fmt.Errorf("read TUN interface name: %w", err))
		return err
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
		e.setError(profile, fmt.Errorf("build UAPI config: %w", err))
		return err
	}

	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		_ = tr.Close()
		e.setError(profile, fmt.Errorf("apply WireGuard UAPI config: %w", err))
		return err
	}

	if err := dev.Up(); err != nil {
		dev.Close()
		_ = tr.Close()
		e.setError(profile, fmt.Errorf("bring up WireGuard device: %w", err))
		return err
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
		e.setError(profile, fmt.Errorf("configure OS network interface %s: %w", ifaceName, err))
		return err
	}

	monCtx, cancelMon := context.WithCancel(context.Background())
	monDone := make(chan struct{})

	e.mu.Lock()
	e.dev = dev
	e.transport = tr
	e.netCfg = netCfg
	e.cancelMon = cancelMon
	e.monDone = monDone
	// Stay in StateConnecting until the first WireGuard handshake completes with the server
	e.stats = Stats{
		State:            StateConnecting,
		ProfileID:        profile.ID,
		ProfileName:      profile.Name,
		InterfaceName:    ifaceName,
		OverlayIP:        wgCfg.PrimaryIP(),
		TransportMode:    mode,
		TransportHealthy: tr.Healthy(),
		Endpoint:         resolvedEndpoint,
	}
	snapshot := e.stats
	e.mu.Unlock()

	e.notify(snapshot)
	log.Info("tunnel interface up; waiting for WireGuard handshake", "profile", profile.Name, "interface", ifaceName, "ip", wgCfg.PrimaryIP(), "mode", mode, "endpoint", resolvedEndpoint)

	go e.monitorLoop(monCtx, dev, tr, monDone)
	return nil
}

// Disconnect cleanly stops monitoring, removes OS routes/DNS, closes wireguard-go, and closes transport.
func (e *Engine) Disconnect() error {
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

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			raw, err := dev.IpcGet()
			if err != nil {
				continue
			}
			rx, tx, handshake := ParseUAPIStats(raw)
			healthy := tr.Healthy()
			justConnected := false
			var profName, overlayIP string
			var tMode config.TransportMode

			e.updateStats(func(s *Stats) {
				if s.State != StateConnecting && s.State != StateConnected {
					return
				}
				s.RxBytes = rx
				s.TxBytes = tx
				s.LastHandshake = handshake
				s.TransportHealthy = healthy

				if !handshake.IsZero() && healthy {
					if s.State != StateConnected {
						s.State = StateConnected
						s.ConnectedSince = time.Now()
						s.LastError = ""
					}
					if !loggedConnected {
						loggedConnected = true
						justConnected = true
						profName = s.ProfileName
						overlayIP = s.OverlayIP
						tMode = s.TransportMode
					}
				} else if handshake.IsZero() && time.Since(startedAt) > 15*time.Second {
					s.LastError = "Waiting for server handshake (check endpoint or WebSocket settings)"
				}
			})

			if justConnected {
				e.activeLogger().Info("WireGuard handshake established", "profile", profName, "ip", overlayIP, "mode", tMode)
			}
		}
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
