//go:build linux

package platform

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultTUNName returns the default WireGuard interface name on Linux.
func DefaultTUNName() string {
	return "linkon0"
}

// PrepareTUN is a no-op on Linux.
func PrepareTUN() error {
	return nil
}

// CheckPrivileges verifies root or CAP_NET_ADMIN capability needed for /dev/net/tun and routing.
func CheckPrivileges() error {
	if os.Geteuid() == 0 {
		return nil
	}
	if hasCapNetAdmin() {
		return nil
	}
	return errors.New("insufficient privileges to create TUN/routes on Linux: run with sudo or grant CAP_NET_ADMIN (sudo setcap cap_net_admin+ep ./linkon-client)")
}

func hasCapNetAdmin() bool {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return false
	}
	defer f.Close()

	const capNetAdminBit = 12
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "CapEff:") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				return false
			}
			val, err := strconv.ParseUint(fields[1], 16, 64)
			if err != nil {
				return false
			}
			return (val & (1 << capNetAdminBit)) != 0
		}
	}
	return false
}

// ConfigureInterface applies IP addresses, MTU, routes, and optional DNS on Linux.
func ConfigureInterface(cfg NetworkConfig) error {
	for _, spec := range FormatLinuxUpCommands(cfg) {
		if out, err := exec.Command(spec.Name, spec.Args...).CombinedOutput(); err != nil {
			return fmt.Errorf("command %q failed: %w (%s)", spec.String(), err, strings.TrimSpace(string(out)))
		}
	}

	if len(cfg.DNS) > 0 {
		if err := configureLinuxDNS(cfg); err != nil {
			// DNS is best-effort; don't abort tunnel if resolvconf/resolvectl is unavailable
			return nil
		}
	}
	return nil
}

// CleanupInterface removes routes, DNS configuration, and brings the interface down on Linux.
func CleanupInterface(cfg NetworkConfig) error {
	if len(cfg.DNS) > 0 {
		cleanupLinuxDNS(cfg.InterfaceName)
	}
	var lastErr error
	for _, spec := range FormatLinuxDownCommands(cfg) {
		if err := exec.Command(spec.Name, spec.Args...).Run(); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

func configureLinuxDNS(cfg NetworkConfig) error {
	if resolvectl, err := exec.LookPath("resolvectl"); err == nil {
		args := append([]string{"dns", cfg.InterfaceName}, addrsToStrings(cfg.DNS)...)
		if err := exec.Command(resolvectl, args...).Run(); err == nil {
			return nil
		}
	}
	if resolvconf, err := exec.LookPath("resolvconf"); err == nil {
		var b strings.Builder
		for _, ip := range cfg.DNS {
			fmt.Fprintf(&b, "nameserver %s\n", ip.String())
		}
		cmd := exec.Command(resolvconf, "-a", cfg.InterfaceName, "-m", "0")
		cmd.Stdin = strings.NewReader(b.String())
		return cmd.Run()
	}
	return nil
}

func cleanupLinuxDNS(iface string) {
	if resolvectl, err := exec.LookPath("resolvectl"); err == nil {
		_ = exec.Command(resolvectl, "revert", iface).Run()
	}
	if resolvconf, err := exec.LookPath("resolvconf"); err == nil {
		_ = exec.Command(resolvconf, "-d", iface).Run()
	}
}

// OpenFile opens a file with the user's default desktop application.
func OpenFile(path string) error {
	return exec.Command("xdg-open", path).Start()
}

// Notify displays a desktop notification via notify-send when available.
func Notify(title, message string) {
	if bin, err := exec.LookPath("notify-send"); err == nil {
		_ = exec.Command(bin, "-a", "LinkOn Client", title, message).Start()
	}
}

// PickConfigFile opens a native file chooser via zenity or kdialog.
func PickConfigFile() (string, error) {
	if zenity, err := exec.LookPath("zenity"); err == nil {
		out, err := exec.Command(zenity,
			"--file-selection",
			"--title=Import LinkOn configuration (.conf / .json)",
			"--file-filter=LinkOn / WireGuard (*.conf *.json) | *.conf *.json",
			"--file-filter=All files | *",
		).Output()
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(out)), nil
	}
	if kdialog, err := exec.LookPath("kdialog"); err == nil {
		out, err := exec.Command(kdialog,
			"--getopenfilename", ".", "*.conf *.json | LinkOn / WireGuard Config",
		).Output()
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(out)), nil
	}
	return "", errors.New("graphical file picker not found (install zenity or kdialog, or use: linkon-client import <file>)")
}

// PromptWstunnelConfig optionally asks the user for a wstunnel URL and path prefix when importing a .conf file.
func PromptWstunnelConfig() (serverURL, pathPrefix string, configured bool, err error) {
	zenity, err := exec.LookPath("zenity")
	if err != nil {
		return "", "", false, nil
	}
	out, err := exec.Command(zenity,
		"--forms",
		"--title=Configuração WebSocket (wstunnel) — Opcional",
		"--text=Deixe em branco para modo UDP direto, ou informe os dados do wstunnel:",
		"--add-entry=URL WebSocket (ex.: wss://vpn.exemplo.com)",
		"--add-entry=Path Prefix (opcional)",
		"--separator=|",
	).Output()
	if err != nil {
		// User cancelled optional dialog -> treat as direct mode
		return "", "", false, nil
	}
	parts := strings.SplitN(strings.TrimSpace(string(out)), "|", 2)
	if len(parts) > 0 {
		serverURL = strings.TrimSpace(parts[0])
	}
	if len(parts) > 1 {
		pathPrefix = strings.Trim(strings.TrimSpace(parts[1]), "/")
	}
	return serverURL, pathPrefix, serverURL != "", nil
}

// autostartDesktopPath returns ~/.config/autostart/linkon-client.desktop.
func autostartDesktopPath() (string, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cfgDir, "autostart", "linkon-client.desktop"), nil
}

// IsAutoStartEnabled reports whether the XDG autostart desktop entry exists.
func IsAutoStartEnabled() bool {
	p, err := autostartDesktopPath()
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// SetAutoStart creates or removes the XDG autostart desktop entry.
func SetAutoStart(enabled bool) error {
	p, err := autostartDesktopPath()
	if err != nil {
		return err
	}
	if !enabled {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	content := fmt.Sprintf(`[Desktop Entry]
Type=Application
Name=LinkOn Client
Comment=WireGuard and WebSocket (wstunnel) VPN Client
Exec=%s
Terminal=false
Categories=Network;
X-GNOME-Autostart-enabled=true
`, exe)
	return os.WriteFile(p, []byte(content), 0o644)
}

func addrsToStrings[T fmt.Stringer](items []T) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.String())
	}
	return out
}
