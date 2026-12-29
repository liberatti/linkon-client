package tray

import (
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"fyne.io/systray"

	"linkon-client/assets/icons"
	"linkon-client/internal/config"
	"linkon-client/internal/platform"
	"linkon-client/internal/tunnel"
	"linkon-client/internal/ui"
)

// App manages the system tray icon and coordinates the native UI window with the tunnel Engine.
type App struct {
	store    *config.Store
	engine   *tunnel.Engine
	uiServer *ui.Server
	logger   *slog.Logger

	mOpenUI *systray.MenuItem
	mQuit   *systray.MenuItem

	shutdownOnce sync.Once
}

// New creates a new Systray App.
func New(store *config.Store, logger *slog.Logger) *App {
	a := &App{
		store:  store,
		logger: logger,
	}
	a.engine = tunnel.NewEngine(logger, a.onTunnelChange)
	a.engine.SetLogDir(store.LogsDir())
	a.uiServer = ui.NewServer(store, a.engine, logger, nil)
	return a
}

// SetVersion sets the client version displayed in the UI header.
func (a *App) SetVersion(v string) {
	if a.uiServer != nil {
		a.uiServer.SetVersion(v)
	}
}

// Run starts the systray main loop and blocks until exit or OS termination signal.
func (a *App) Run() {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		a.logger.Info("received signal, shutting down cleanly", "signal", sig.String())
		a.shutdown()
	}()

	systray.Run(a.onReady, a.onExit)
}

func (a *App) onReady() {
	systray.SetIcon(icons.ForState(icons.StateDisconnected))
	systray.SetTitle("LinkOn")
	systray.SetTooltip("LinkOn Client — Disconnected")

	if _, err := a.uiServer.Start("127.0.0.1:0"); err != nil {
		a.logger.Warn("failed to start local UI server", "error", err)
	}

	a.mOpenUI = systray.AddMenuItem("Open Client", "Open LinkOn Client window")
	systray.AddSeparator()
	a.mQuit = systray.AddMenuItem("Quit", "Force disconnect all tunnels and exit LinkOn Client")

	go a.eventLoop()
}

func (a *App) forceCleanup() {
	ui.CloseWindow()
	if a.uiServer != nil {
		_ = a.uiServer.Close()
	}

	// Disconnect WireGuard, wstunnel, and OS routes with a hard 4s deadline so Exit never hangs
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := a.engine.Disconnect(); err != nil {
			a.logger.Warn("disconnect during forced exit reported error", "error", err)
		}
	}()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		a.logger.Warn("forced exit timeout reached while disconnecting tunnel")
	}
}

func (a *App) onExit() {
	a.shutdownOnce.Do(func() {
		a.logger.Info("cleaning up tunnel on systray exit")
		a.forceCleanup()
	})
}

func (a *App) shutdown() {
	a.shutdownOnce.Do(func() {
		a.logger.Info("forcing disconnect and exiting client")
		a.forceCleanup()
		systray.Quit()
		os.Exit(0)
	})
}

func (a *App) eventLoop() {
	for {
		select {
		case <-a.mOpenUI.ClickedCh:
			go a.handleOpenUI()
		case <-a.mQuit.ClickedCh:
			a.shutdown()
			return
		}
	}
}

func (a *App) handleOpenUI() {
	if a.uiServer == nil || a.uiServer.URL() == "" {
		return
	}
	if err := ui.OpenWindow(a.uiServer.URL()); err != nil {
		a.logger.Error("failed to open native UI window", "url", a.uiServer.URL(), "error", err)
		platform.Notify("LinkOn Client", fmt.Sprintf("Failed to open window: %v", err))
	}
}

func (a *App) onTunnelChange(stats tunnel.Stats) {
	switch stats.State {
	case tunnel.StateDisconnected:
		systray.SetIcon(icons.ForState(icons.StateDisconnected))
		systray.SetTooltip("LinkOn Client — Disconnected")

	case tunnel.StateConnecting:
		systray.SetIcon(icons.ForState(icons.StateConnecting))
		systray.SetTooltip(fmt.Sprintf("LinkOn Client — Connecting (%s)...", stats.ProfileName))

	case tunnel.StateReconnecting:
		systray.SetIcon(icons.ForState(icons.StateConnecting))
		if stats.ReconnectAttempts > 0 {
			systray.SetTooltip(fmt.Sprintf("LinkOn Client — Reconnecting (%s, attempt #%d)...", stats.ProfileName, stats.ReconnectAttempts))
		} else {
			systray.SetTooltip(fmt.Sprintf("LinkOn Client — Reconnecting (%s)...", stats.ProfileName))
		}

	case tunnel.StateConnected:
		iconState := icons.StateConnected
		if !stats.HandshakeFresh || (stats.TransportMode == config.TransportWstunnel && !stats.TransportHealthy) {
			iconState = icons.StateConnecting
		}
		systray.SetIcon(icons.ForState(iconState))
		systray.SetTooltip(fmt.Sprintf("LinkOn Client — Connected (%s)", stats.OverlayIP))

	case tunnel.StateError:
		systray.SetIcon(icons.ForState(icons.StateError))
		systray.SetTooltip("LinkOn Client — Error")
	}
}
