//go:build linux

package ui

import (
	"os"
	"os/exec"
	"path/filepath"
	"sync"
)

var (
	windowMu   sync.Mutex
	windowProc *os.Process
)

// CloseWindow forcefully terminates the standalone app window if running.
func CloseWindow() {
	windowMu.Lock()
	p := windowProc
	windowProc = nil
	windowMu.Unlock()
	if p != nil {
		_ = p.Kill()
	}
}

// OpenWindow opens the LinkOn Connect UI in a dedicated standalone app window (chromeless, no address bar/tabs).
func OpenWindow(url string) error {
	windowMu.Lock()
	if windowProc != nil {
		// Check if previous app window is still alive
		if err := windowProc.Signal(os.Signal(nil)); err == nil {
			windowMu.Unlock()
			return nil
		}
		windowProc = nil
	}
	windowMu.Unlock()

	cacheDir, err := os.UserCacheDir()
	if err != nil {
		cacheDir = os.TempDir()
	}
	profileDir := filepath.Join(cacheDir, "linkon-client", "app-window")
	_ = os.MkdirAll(profileDir, 0o700)

	chromiumBins := []string{
		"chromium",
		"chromium-browser",
		"google-chrome",
		"google-chrome-stable",
		"brave-browser",
		"microsoft-edge",
		"vivaldi",
	}
	for _, bin := range chromiumBins {
		if path, err := exec.LookPath(bin); err == nil {
			cmd := exec.Command(path,
				"--app="+url,
				"--class=linkon-client",
				"--window-size=440,640",
				"--user-data-dir="+profileDir,
				"--no-first-run",
				"--no-default-browser-check",
			)
			if err := cmd.Start(); err == nil {
				trackWindow(cmd)
				return nil
			}
		}
	}

	if path, err := exec.LookPath("epiphany"); err == nil {
		cmd := exec.Command(path, "--application-mode", "--profile="+profileDir, url)
		if err := cmd.Start(); err == nil {
			trackWindow(cmd)
			return nil
		}
	}

	return exec.Command("xdg-open", url).Start()
}

func trackWindow(cmd *exec.Cmd) {
	windowMu.Lock()
	windowProc = cmd.Process
	windowMu.Unlock()
	go func() {
		_ = cmd.Wait()
		windowMu.Lock()
		if windowProc == cmd.Process {
			windowProc = nil
		}
		windowMu.Unlock()
	}()
}
