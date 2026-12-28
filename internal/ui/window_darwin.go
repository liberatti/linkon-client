//go:build darwin

package ui

import (
	"os"
	"os/exec"
	"path/filepath"
)

// CloseWindow is a best-effort hook on macOS.
func CloseWindow() {}

// OpenWindow opens the LinkOn Connect UI in a dedicated standalone app window on macOS.
func OpenWindow(url string) error {
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		cacheDir = os.TempDir()
	}
	profileDir := filepath.Join(cacheDir, "linkon-client", "app-window")
	_ = os.MkdirAll(profileDir, 0o700)

	appBins := []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
	}
	for _, bin := range appBins {
		if _, err := os.Stat(bin); err == nil {
			cmd := exec.Command(bin,
				"--app="+url,
				"--window-size=440,640",
				"--user-data-dir="+profileDir,
				"--no-first-run",
			)
			if err := cmd.Start(); err == nil {
				return nil
			}
		}
	}
	return exec.Command("open", url).Start()
}
