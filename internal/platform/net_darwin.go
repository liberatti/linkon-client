//go:build darwin

package platform

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// DefaultTUNName lets macOS allocate the next available utunN interface.
func DefaultTUNName() string {
	return "utun"
}

// PrepareTUN is a no-op on macOS.
func PrepareTUN() error {
	return nil
}

// CheckPrivileges verifies root privileges required to create utun devices and routes on macOS.
func CheckPrivileges() error {
	if os.Geteuid() == 0 {
		return nil
	}
	return errors.New("administrative privileges required on macOS to create utun and routes: run with sudo ./linkon-client")
}

// ConfigureInterface configures the utun interface IP, MTU, routes, and DNS on macOS.
func ConfigureInterface(cfg NetworkConfig) error {
	for _, spec := range FormatDarwinUpCommands(cfg) {
		if out, err := exec.Command(spec.Name, spec.Args...).CombinedOutput(); err != nil {
			return fmt.Errorf("command %q failed: %w (%s)", spec.String(), err, strings.TrimSpace(string(out)))
		}
	}
	if len(cfg.DNS) > 0 {
		_ = configureDarwinDNS(cfg)
	}
	return nil
}

// CleanupInterface removes routes and DNS resolver entries on macOS.
func CleanupInterface(cfg NetworkConfig) error {
	if len(cfg.DNS) > 0 {
		_ = os.Remove("/etc/resolver/linkon")
	}
	var lastErr error
	for _, spec := range FormatDarwinDownCommands(cfg) {
		if err := exec.Command(spec.Name, spec.Args...).Run(); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

func configureDarwinDNS(cfg NetworkConfig) error {
	if err := os.MkdirAll("/etc/resolver", 0o755); err != nil {
		return err
	}
	var b strings.Builder
	for _, ip := range cfg.DNS {
		fmt.Fprintf(&b, "nameserver %s\n", ip.String())
	}
	return os.WriteFile("/etc/resolver/linkon", []byte(b.String()), 0o644)
}

// OpenFile opens a file with macOS default viewer.
func OpenFile(path string) error {
	return exec.Command("open", path).Start()
}

// Notify displays a macOS notification via osascript.
func Notify(title, message string) {
	script := fmt.Sprintf(`display notification %q with title %q`, message, title)
	_ = exec.Command("osascript", "-e", script).Start()
}

// PickConfigFile opens a native macOS file chooser via osascript.
func PickConfigFile() (string, error) {
	script := `POSIX path of (choose file with prompt "Import LinkOn configuration (.conf / .json)" of type {"conf", "json"})`
	out, err := exec.Command("osascript", "-e", script).Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// PromptWstunnelConfig asks for an optional wstunnel URL on macOS via osascript.
func PromptWstunnelConfig() (serverURL, pathPrefix string, configured bool, err error) {
	script := `text returned of (display dialog "URL WebSocket wstunnel (opcional, deixe em branco para UDP direto):" default answer "" with title "LinkOn Client")`
	out, err := exec.Command("osascript", "-e", script).Output()
	if err != nil {
		return "", "", false, nil
	}
	serverURL = strings.TrimSpace(string(out))
	if serverURL == "" {
		return "", "", false, nil
	}
	prefixScript := `text returned of (display dialog "Path Prefix do wstunnel (opcional):" default answer "" with title "LinkOn Client")`
	if pout, err := exec.Command("osascript", "-e", prefixScript).Output(); err == nil {
		pathPrefix = strings.Trim(strings.TrimSpace(string(pout)), "/")
	}
	return serverURL, pathPrefix, true, nil
}

func launchAgentPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", "com.linkon.client.plist"), nil
}

// IsAutoStartEnabled checks if the macOS LaunchAgent plist exists.
func IsAutoStartEnabled() bool {
	p, err := launchAgentPath()
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// SetAutoStart installs or removes the macOS LaunchAgent plist.
func SetAutoStart(enabled bool) error {
	p, err := launchAgentPath()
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
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.linkon.client</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
`, exe)
	return os.WriteFile(p, []byte(plist), 0o644)
}
