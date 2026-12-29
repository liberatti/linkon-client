//go:build windows

package platform

import (
	"embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// hiddenCmd creates an exec.Cmd configured to never flash a console window on Windows.
func hiddenCmd(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	return cmd
}

// embeddedWintun optionally embeds wintun.dll placed under internal/platform/wintun/ at build time.
// If present, PrepareTUN extracts it next to the executable automatically.
//
//go:embed wintun/*
var embeddedWintun embed.FS

// DefaultTUNName returns the Wintun adapter name on Windows.
func DefaultTUNName() string {
	return "LinkOn"
}

// PrepareTUN ensures the embedded wintun.dll is extracted and discoverable by the Windows loader.
func PrepareTUN() error {
	candidates := []string{
		fmt.Sprintf("wintun/wintun_%s.dll", runtime.GOARCH),
		"wintun/wintun.dll",
	}

	var dllData []byte
	for _, c := range candidates {
		if data, err := embeddedWintun.ReadFile(c); err == nil && len(data) > 0 {
			dllData = data
			break
		}
	}

	// Check if wintun.dll already exists next to the executable
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		target := filepath.Join(exeDir, "wintun.dll")
		if _, err := os.Stat(target); err == nil {
			return nil
		}
		if len(dllData) > 0 {
			if err := os.WriteFile(target, dllData, 0o755); err == nil {
				return nil
			}
		}
	}

	// Fallback to user cache dir (e.g. when running from a read-only directory) and register DLL search path
	if len(dllData) > 0 {
		cacheDir, err := os.UserCacheDir()
		if err != nil {
			cacheDir = os.TempDir()
		}
		dllDir := filepath.Join(cacheDir, "linkon-client")
		if err := os.MkdirAll(dllDir, 0o755); err != nil {
			return fmt.Errorf("create wintun cache dir: %w", err)
		}
		target := filepath.Join(dllDir, "wintun.dll")
		if _, err := os.Stat(target); err != nil {
			if err := os.WriteFile(target, dllData, 0o755); err != nil {
				return fmt.Errorf("extract embedded wintun.dll: %w", err)
			}
		}
		if err := windows.SetDllDirectory(dllDir); err != nil {
			return fmt.Errorf("set DLL search directory: %w", err)
		}
	}
	return nil
}

// CheckPrivileges verifies Administrator elevation (UAC) needed for Wintun and routing on Windows.
func CheckPrivileges() error {
	var sid *windows.SID
	err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&sid,
	)
	if err != nil {
		return nil
	}
	defer windows.FreeSid(sid)

	token := windows.Token(0)
	member, err := token.IsMember(sid)
	if err != nil {
		return nil
	}
	if !member {
		return errors.New("Administrator privileges are required on Windows to create the Wintun interface and routes: right-click and choose 'Run as administrator'")
	}
	return nil
}

// ConfigureInterface applies IP, MTU, routes, and DNS to the Wintun adapter on Windows.
func ConfigureInterface(cfg NetworkConfig) error {
	for _, spec := range FormatWindowsUpCommands(cfg) {
		if out, err := hiddenCmd(spec.Name, spec.Args...).CombinedOutput(); err != nil {
			return fmt.Errorf("command %q failed: %w (%s)", spec.String(), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// CleanupInterface removes routes added for the Wintun adapter on Windows.
func CleanupInterface(cfg NetworkConfig) error {
	var lastErr error
	for _, spec := range FormatWindowsDownCommands(cfg) {
		if err := hiddenCmd(spec.Name, spec.Args...).Run(); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

// OpenFile opens a file or URL with the default Windows application via ShellExecute (no cmd window).
func OpenFile(path string) error {
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, target, nil, nil, windows.SW_SHOWNORMAL)
}

// Notify displays a Windows notification balloon via PowerShell without flashing a console window.
func Notify(title, message string) {
	ps := fmt.Sprintf(`Add-Type -AssemblyName System.Windows.Forms; $n = New-Object System.Windows.Forms.NotifyIcon; $n.Icon = [System.Drawing.SystemIcons]::Information; $n.Visible = $true; $n.ShowBalloonTip(4000, '%s', '%s', [System.Windows.Forms.ToolTipIcon]::Info)`,
		strings.ReplaceAll(title, "'", "''"),
		strings.ReplaceAll(message, "'", "''"),
	)
	_ = hiddenCmd("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps).Start()
}

// PickConfigFile opens a native Windows OpenFileDialog via PowerShell without flashing a console window.
func PickConfigFile() (string, error) {
	ps := `Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Title = 'Import LinkOn configuration (.conf / .json)'; $d.Filter = 'LinkOn / WireGuard (*.conf;*.json)|*.conf;*.json|All files (*.*)|*.*'; if ($d.ShowDialog() -eq 'OK') { Write-Output $d.FileName }`
	out, err := hiddenCmd("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps).Output()
	if err != nil {
		return "", err
	}
	res := strings.TrimSpace(string(out))
	if res == "" {
		return "", errors.New("selection cancelled")
	}
	return res, nil
}

// PromptWstunnelConfig asks for an optional wstunnel URL on Windows via Microsoft.VisualBasic InputBox.
func PromptWstunnelConfig() (serverURL, pathPrefix string, configured bool, err error) {
	ps := `Add-Type -AssemblyName Microsoft.VisualBasic; Write-Output ([Microsoft.VisualBasic.Interaction]::InputBox('URL WebSocket wstunnel (opcional, deixe vazio para UDP direto):', 'LinkOn Client', ''))`
	out, err := hiddenCmd("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps).Output()
	if err != nil {
		return "", "", false, nil
	}
	serverURL = strings.TrimSpace(string(out))
	if serverURL == "" {
		return "", "", false, nil
	}
	psPrefix := `Add-Type -AssemblyName Microsoft.VisualBasic; Write-Output ([Microsoft.VisualBasic.Interaction]::InputBox('Path Prefix do wstunnel (opcional):', 'LinkOn Client', ''))`
	if pout, err := hiddenCmd("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", psPrefix).Output(); err == nil {
		pathPrefix = strings.Trim(strings.TrimSpace(string(pout)), "/")
	}
	return serverURL, pathPrefix, true, nil
}

const runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
const runValueName = "LinkOnClient"

// IsAutoStartEnabled reports whether LinkOnClient is registered in HKCU Run.
func IsAutoStartEnabled() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetStringValue(runValueName)
	return err == nil && val != ""
}

// SetAutoStart registers or removes LinkOnClient from HKCU Run.
func SetAutoStart(enabled bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !enabled {
		if err := k.DeleteValue(runValueName); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return k.SetStringValue(runValueName, fmt.Sprintf(`"%s"`, exe))
}
