package icons

import (
	_ "embed"
	"runtime"
)

//go:embed disconnected.png
var DisconnectedPNG []byte

//go:embed connecting.png
var ConnectingPNG []byte

//go:embed connected.png
var ConnectedPNG []byte

//go:embed error.png
var ErrorPNG []byte

//go:embed disconnected.ico
var DisconnectedICO []byte

//go:embed connecting.ico
var ConnectingICO []byte

//go:embed connected.ico
var ConnectedICO []byte

//go:embed error.ico
var ErrorICO []byte

// State represents the visual icon state in the system tray.
type State string

const (
	StateDisconnected State = "disconnected"
	StateConnecting   State = "connecting"
	StateConnected    State = "connected"
	StateError        State = "error"
)

// ForState returns the OS-appropriate embedded icon bytes (ICO on Windows, PNG elsewhere).
func ForState(s State) []byte {
	if runtime.GOOS == "windows" {
		switch s {
		case StateConnecting:
			return ConnectingICO
		case StateConnected:
			return ConnectedICO
		case StateError:
			return ErrorICO
		default:
			return DisconnectedICO
		}
	}
	switch s {
	case StateConnecting:
		return ConnectingPNG
	case StateConnected:
		return ConnectedPNG
	case StateError:
		return ErrorPNG
	default:
		return DisconnectedPNG
	}
}
