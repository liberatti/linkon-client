//go:build windows

package ui

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"

	"linkon-client/assets/icons"
)

const (
	wmSetIcon      = 0x0080
	iconSmall      = 0
	iconBig        = 1
	imageIcon      = 1
	lrLoadFromFile = 0x00000010
	lrDefaultSize  = 0x00000040
)

var (
	user32DLL        = windows.NewLazySystemDLL("user32.dll")
	procLoadImageW   = user32DLL.NewProc("LoadImageW")
	procSendMessageW = user32DLL.NewProc("SendMessageW")
)

var (
	windowMu     sync.Mutex
	windowOpen   bool
	activeWindow webview2.WebView
)

// CloseWindow forcefully closes the native WebView2 window if open.
func CloseWindow() {
	windowMu.Lock()
	w := activeWindow
	windowMu.Unlock()
	if w != nil {
		w.Dispatch(func() {
			w.Terminate()
		})
	}
}

// OpenWindow opens the LinkOn Connect UI inside a native Win32 WebView2 desktop window
// (no browser tabs, no address bar, no console window). Closing the window keeps the tray app running.
func OpenWindow(url string) error {
	windowMu.Lock()
	if windowOpen {
		windowMu.Unlock()
		return nil
	}
	windowOpen = true
	windowMu.Unlock()

	errCh := make(chan error, 1)

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer func() {
			windowMu.Lock()
			activeWindow = nil
			windowOpen = false
			windowMu.Unlock()
		}()

		cacheDir, _ := os.UserCacheDir()
		dataPath := filepath.Join(cacheDir, "linkon-client", "webview2")

		w := webview2.NewWithOptions(webview2.WebViewOptions{
			Debug:     false,
			AutoFocus: true,
			DataPath:  dataPath,
			WindowOptions: webview2.WindowOptions{
				Title:  "LinkOn Connect",
				Width:  440,
				Height: 640,
				Center: true,
			},
		})
		if w == nil {
			errCh <- openEdgeAppFallback(url, dataPath)
			return
		}
		errCh <- nil
		windowMu.Lock()
		activeWindow = w
		windowMu.Unlock()
		defer w.Destroy()

		applyWindowIcon(uintptr(w.Window()), dataPath)
		w.SetSize(440, 640, webview2.HintNone)
		w.Navigate(url)
		w.Run()
	}()

	return <-errCh
}

func applyWindowIcon(hwnd uintptr, dataPath string) {
	if hwnd == 0 || len(icons.ConnectedICO) == 0 {
		return
	}
	_ = os.MkdirAll(dataPath, 0o755)
	icoPath := filepath.Join(dataPath, "linkon.ico")
	if err := os.WriteFile(icoPath, icons.ConnectedICO, 0o644); err != nil {
		return
	}
	ptr, err := windows.UTF16PtrFromString(icoPath)
	if err != nil {
		return
	}
	hIcon, _, _ := procLoadImageW.Call(
		0,
		uintptr(unsafe.Pointer(ptr)),
		imageIcon,
		0,
		0,
		lrLoadFromFile|lrDefaultSize,
	)
	if hIcon == 0 {
		return
	}
	_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconSmall, hIcon)
	_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconBig, hIcon)
}

func openEdgeAppFallback(url, dataPath string) error {
	edgePaths := []string{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
	}
	for _, p := range edgePaths {
		if _, err := os.Stat(p); err == nil {
			cmd := exec.Command(p,
				"--app="+url,
				"--window-size=440,640",
				"--user-data-dir="+filepath.Join(dataPath, "edge-app"),
			)
			cmd.SysProcAttr = &syscall.SysProcAttr{
				HideWindow:    true,
				CreationFlags: windows.CREATE_NO_WINDOW,
			}
			return cmd.Start()
		}
	}
	return fmt.Errorf("WebView2 Runtime not found on Windows")
}
