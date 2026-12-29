package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"linkon-client/internal/config"
	"linkon-client/internal/tray"
	"linkon-client/internal/tunnel"
	"linkon-client/internal/ui"
)

var (
	version = "dev"
	commit  = "none"
)

func main() {
	store, err := config.NewStore("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to initialize config directory: %v\n", err)
		os.Exit(1)
	}

	logger, closeLog := initLogger(store.LogFilePath())
	defer closeLog()

	if len(os.Args) < 2 {
		// Default mode: System Tray desktop app
		app := tray.New(store, logger)
		app.SetVersion(version)
		app.Run()
		return
	}

	switch os.Args[1] {
	case "tray":
		app := tray.New(store, logger)
		app.SetVersion(version)
		app.Run()
	case "ui":
		if err := runUI(store, logger, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "up":
		if err := runUp(store, logger, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "down":
		if err := runDown(store); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "status":
		if err := runStatus(store, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "import":
		if err := runImport(store, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "profiles":
		if err := runProfiles(store); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "version", "-v", "--version":
		fmt.Printf("linkon-client %s (commit %s)\n", version, commit)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func initLogger(logPath string) (*slog.Logger, func()) {
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})), func() {}
	}
	w := io.MultiWriter(os.Stderr, f)
	logger := slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
	return logger, func() { _ = f.Close() }
}

func runUI(store *config.Store, logger *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:47890", "Local UI listen address (loopback only)")
	noOpen := fs.Bool("no-open", false, "Do not open the window automatically")
	if err := fs.Parse(args); err != nil {
		return err
	}

	engine := tunnel.NewEngine(logger, nil)
	engine.SetLogDir(store.LogsDir())
	srv := ui.NewServer(store, engine, logger, nil)
	srv.SetVersion(version)
	url, err := srv.Start(*addr)
	if err != nil {
		url, err = srv.Start("127.0.0.1:0")
		if err != nil {
			return err
		}
	}

	fmt.Printf("LinkOn Client UI available at: %s\n", url)
	fmt.Println("Press Ctrl+C to shut down cleanly.")
	if !*noOpen {
		_ = ui.OpenWindow(url)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	fmt.Println("\nShutting down UI and disconnecting tunnel...")
	_ = srv.Close()
	return engine.Disconnect()
}

func runUp(store *config.Store, logger *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	profileFlag := fs.String("profile", "", "Profile name or ID (default: active profile)")
	fromEnv := fs.Bool("from-env", false, "Load tunnel configuration from LINKON_* environment variables")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var (
		profile *config.Profile
		err     error
	)
	switch {
	case *fromEnv:
		profile, err = config.LoadProfileFromEnv()
	case *profileFlag != "":
		profile, err = store.GetProfile(*profileFlag)
	case config.HasEnvConfig():
		profile, err = config.LoadProfileFromEnv()
	default:
		profile, err = store.ActiveProfile()
	}
	if err != nil {
		return err
	}

	pidPath := filepath.Join(store.BaseDir(), "linkon-client.pid")
	statusPath := filepath.Join(store.BaseDir(), "status.json")
	_ = os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())), 0o600)
	defer func() {
		_ = os.Remove(pidPath)
		_ = os.Remove(statusPath)
	}()

	engine := tunnel.NewEngine(logger, func(stats tunnel.Stats) {
		if data, err := json.MarshalIndent(stats, "", "  "); err == nil {
			_ = os.WriteFile(statusPath, data, 0o600)
		}
	})
	engine.SetLogDir(store.LogsDir())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := engine.Connect(ctx, profile); err != nil {
		return err
	}

	st := engine.Stats()
	fmt.Printf("Connected: profile=%s ip=%s mode=%s interface=%s\n",
		st.ProfileName, st.OverlayIP, st.TransportMode, st.InterfaceName)
	fmt.Println("Press Ctrl+C to disconnect cleanly.")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	fmt.Println("\nDisconnecting tunnel...")
	return engine.Disconnect()
}

func runDown(store *config.Store) error {
	pidPath := filepath.Join(store.BaseDir(), "linkon-client.pid")
	raw, err := os.ReadFile(pidPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Println("No active CLI instance found.")
			return nil
		}
		return err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return fmt.Errorf("invalid PID in %s", pidPath)
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		return fmt.Errorf("failed to send SIGTERM to PID %d: %w", pid, err)
	}
	fmt.Printf("Disconnect signal sent to PID %d.\n", pid)
	return nil
}

func runStatus(store *config.Store, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	check := fs.Bool("check", false, "Exit 0 only when the tunnel is connected (for container healthchecks)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	statusPath := filepath.Join(store.BaseDir(), "status.json")
	data, err := os.ReadFile(statusPath)
	if err == nil {
		var st tunnel.Stats
		if json.Unmarshal(data, &st) == nil && st.State != "" {
			if *check {
				if st.State == tunnel.StateConnected {
					return nil
				}
				return fmt.Errorf("tunnel not connected (state=%s)", st.State)
			}
			fmt.Printf("State:      %s\n", st.State)
			fmt.Printf("Profile:    %s\n", st.ProfileName)
			fmt.Printf("Overlay IP: %s\n", st.OverlayIP)
			fmt.Printf("Mode:       %s\n", st.TransportMode)
			fmt.Printf("Interface:  %s\n", st.InterfaceName)
			fmt.Printf("Traffic:    ↓ %s / ↑ %s\n", tunnel.FormatBytes(st.RxBytes), tunnel.FormatBytes(st.TxBytes))
			if !st.LastHandshake.IsZero() {
				fmt.Printf("Handshake:  %s ago\n", time.Since(st.LastHandshake).Round(time.Second))
			}
			return nil
		}
	}

	if *check {
		return errors.New("tunnel not connected (state=disconnected)")
	}

	fmt.Println("State:      disconnected")
	if p, err := store.ActiveProfile(); err == nil {
		fmt.Printf("Active profile: %s (%s)\n", p.Name, p.EffectiveMode())
	} else {
		fmt.Println("Active profile: (none)")
	}
	return nil
}

func runImport(store *config.Store, args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	name := fs.String("name", "", "Custom profile name")
	wsURL := fs.String("wstunnel-url", "", "wstunnel server URL (e.g. wss://vpn.example.com)")
	prefix := fs.String("path-prefix", "", "Optional wstunnel path prefix")
	setActive := fs.Bool("activate", true, "Set as active profile after import")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: linkon-client import [flags] <file.conf|bundle.json>")
	}

	opts := config.ImportOptions{Name: *name}
	if *wsURL != "" {
		opts.Wstunnel = &config.WstunnelConfig{
			ServerURL:  *wsURL,
			PathPrefix: *prefix,
		}
	}

	p, err := store.ImportFile(fs.Arg(0), opts)
	if err != nil {
		return err
	}
	if *setActive {
		_ = store.SetActiveProfile(p.ID)
	}
	wg, _ := p.ParseWG()
	ip := ""
	if wg != nil {
		ip = wg.PrimaryIP()
	}
	fmt.Printf("Profile imported successfully: %s (id=%s ip=%s mode=%s)\n", p.Name, p.ID, ip, p.EffectiveMode())
	return nil
}

func runProfiles(store *config.Store) error {
	profiles, err := store.ListProfiles()
	if err != nil {
		return err
	}
	st, _ := store.LoadSettings()
	if len(profiles) == 0 {
		fmt.Println("No profiles imported. Use: linkon-client import <file.conf|bundle.json>")
		return nil
	}
	for _, p := range profiles {
		marker := " "
		if st != nil && st.ActiveProfileID == p.ID {
			marker = "*"
		}
		ip := "—"
		if wg, err := p.ParseWG(); err == nil {
			ip = wg.PrimaryIP()
		}
		fmt.Printf("%s %-24s  %-10s  %-16s  (%s)\n", marker, p.Name, p.EffectiveMode(), ip, p.ID)
	}
	return nil
}

func printUsage() {
	fmt.Print(`LinkOn Client — Cross-platform WireGuard® + WebSocket (wstunnel) Client

Usage:
  linkon-client                                 Start in system tray
  linkon-client tray                            Start in system tray
  linkon-client ui [--addr 127.0.0.1:47890]     Open local LinkOn Client window
  linkon-client import [flags] <file>           Import WireGuard .conf or LinkOn API .json
  linkon-client profiles                        List imported profiles
  linkon-client up [--profile <name|id>] [--from-env]  Connect tunnel in foreground
  linkon-client down                                   Stop running CLI instance
  linkon-client status [--check]                       Show tunnel status and traffic
  linkon-client version                         Show binary version
`)
}
