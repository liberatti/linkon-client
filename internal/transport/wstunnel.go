package transport

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"linkon-client/internal/config"
)

const (
	wstunnelDefaultPathPrefix = "v1"
	wstunnelHeaderPrefix      = "authorization.bearer."
	wstunnelPingInterval      = 20 * time.Second
	wstunnelPongWait          = 45 * time.Second
	wstunnelWriteWait         = 10 * time.Second
	wstunnelDialTimeout       = 15 * time.Second
	maxUDPPacketSize          = 65535
)

// WstunnelTransport implements a native, pure-Go wstunnel v10 WebSocket-to-UDP bridge.
// It binds a local UDP socket for wireguard-go and encapsulates datagrams over ws:// or wss://
// with automatic exponential-backoff reconnection and ping/pong health checks.
type WstunnelTransport struct {
	cfg      config.WstunnelConfig
	logger   *slog.Logger
	onStatus StatusCallback
	backoff  *Backoff

	mu         sync.Mutex
	udpConn    *net.UDPConn
	peerAddr   *net.UDPAddr // last observed local WireGuard UDP socket address
	wsConn     *websocket.Conn
	wsWriteMu  sync.Mutex
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	healthy    atomic.Bool
	closed     atomic.Bool
}

// NewWstunnelTransport creates a new wstunnel v10 transport.
func NewWstunnelTransport(cfg config.WstunnelConfig, logger *slog.Logger, onStatus StatusCallback) *WstunnelTransport {
	if cfg.RemoteHost == "" {
		cfg.RemoteHost = "127.0.0.1"
	}
	if cfg.RemotePort == 0 {
		cfg.RemotePort = 51820
	}
	return &WstunnelTransport{
		cfg:      cfg,
		logger:   logger,
		onStatus: onStatus,
		backoff:  NewBackoff(1*time.Second, 30*time.Second),
	}
}

// Mode returns TransportWstunnel.
func (w *WstunnelTransport) Mode() config.TransportMode {
	return config.TransportWstunnel
}

// Healthy returns true when the WebSocket connection is currently established.
func (w *WstunnelTransport) Healthy() bool {
	return w.healthy.Load()
}

// SetBackoff overrides the exponential backoff configuration (useful for tuning and tests).
func (w *WstunnelTransport) SetBackoff(b *Backoff) {
	if b != nil {
		w.backoff = b
	}
}

// Start binds the local UDP bridge socket, establishes the initial WebSocket connection
// (or starts the reconnection loop), and returns the local UDP endpoint (127.0.0.1:<port>).
func (w *WstunnelTransport) Start(ctx context.Context) (string, error) {
	if _, err := BuildWstunnelURL(w.cfg.ServerURL, w.cfg.PathPrefix); err != nil {
		return "", err
	}

	udpConn, err := listenLocalUDP(w.cfg.LocalPort)
	if err != nil {
		return "", fmt.Errorf("bind local UDP bridge: %w", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	w.mu.Lock()
	w.udpConn = udpConn
	w.cancel = cancel
	w.mu.Unlock()

	localEndpoint := udpConn.LocalAddr().String()
	w.logger.Info("wstunnel local UDP bridge listening", "local_endpoint", localEndpoint, "server_url", w.cfg.ServerURL)

	// Perform initial dial synchronously so immediate auth/URL/TLS errors surface clearly.
	wsConn, err := w.dialWebSocket(runCtx)
	if err != nil {
		cancel()
		_ = udpConn.Close()
		return "", fmt.Errorf("initial wstunnel connect failed: %w", err)
	}

	w.setWSConn(wsConn)
	w.healthy.Store(true)
	w.backoff.Reset()
	if w.onStatus != nil {
		w.onStatus(true, nil)
	}

	w.wg.Add(2)
	go w.udpReadLoop(runCtx, udpConn)
	go w.supervisorLoop(runCtx, wsConn)

	return localEndpoint, nil
}

// Close shuts down the WebSocket connection, supervisor goroutines, and local UDP bridge.
func (w *WstunnelTransport) Close() error {
	if !w.closed.CompareAndSwap(false, true) {
		return nil
	}
	w.healthy.Store(false)

	w.mu.Lock()
	cancel := w.cancel
	udpConn := w.udpConn
	wsConn := w.wsConn
	w.wsConn = nil
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if wsConn != nil {
		w.wsWriteMu.Lock()
		_ = wsConn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, "client shutdown"),
			time.Now().Add(2*time.Second),
		)
		w.wsWriteMu.Unlock()
		_ = wsConn.Close()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
	w.wg.Wait()
	return nil
}

func (w *WstunnelTransport) setWSConn(c *websocket.Conn) {
	w.mu.Lock()
	w.wsConn = c
	w.mu.Unlock()
}

func (w *WstunnelTransport) getWSConn() *websocket.Conn {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.wsConn
}

func (w *WstunnelTransport) supervisorLoop(ctx context.Context, initialConn *websocket.Conn) {
	defer w.wg.Done()

	conn := initialConn
	for {
		if conn != nil {
			err := w.serveWS(ctx, conn)
			w.setWSConn(nil)
			_ = conn.Close()
			conn = nil
			w.healthy.Store(false)

			if ctx.Err() != nil {
				return
			}
			w.logger.Warn("wstunnel WebSocket disconnected; scheduling reconnect", "error", err)
			if w.onStatus != nil {
				w.onStatus(false, err)
			}
		}

		delay := w.backoff.Next()
		w.logger.Info("wstunnel reconnecting after backoff", "delay", delay.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}

		nextConn, err := w.dialWebSocket(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			w.logger.Warn("wstunnel reconnect attempt failed", "error", err)
			if w.onStatus != nil {
				w.onStatus(false, err)
			}
			continue
		}

		w.setWSConn(nextConn)
		w.healthy.Store(true)
		w.backoff.Reset()
		w.logger.Info("wstunnel WebSocket reconnected", "server_url", w.cfg.ServerURL)
		if w.onStatus != nil {
			w.onStatus(true, nil)
		}
		conn = nextConn
	}
}

// serveWS reads WebSocket frames (forwarding binary frames to local UDP) and sends periodic pings.
func (w *WstunnelTransport) serveWS(ctx context.Context, conn *websocket.Conn) error {
	_ = conn.SetReadDeadline(time.Now().Add(wstunnelPongWait))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(wstunnelPongWait))
	})

	pingCtx, cancelPing := context.WithCancel(ctx)
	pingDone := make(chan struct{})
	go func() {
		defer close(pingDone)
		ticker := time.NewTicker(wstunnelPingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-pingCtx.Done():
				return
			case <-ticker.C:
				w.wsWriteMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(wstunnelWriteWait))
				err := conn.WriteMessage(websocket.PingMessage, nil)
				w.wsWriteMu.Unlock()
				if err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()

	var readErr error
	loggedDownlink := false
	for {
		msgType, payload, err := conn.ReadMessage()
		if err != nil {
			readErr = err
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(wstunnelPongWait))

		if msgType != websocket.BinaryMessage || len(payload) == 0 {
			continue
		}

		w.mu.Lock()
		udpConn := w.udpConn
		peer := w.peerAddr
		w.mu.Unlock()

		if udpConn != nil && peer != nil {
			if _, err := udpConn.WriteToUDP(payload, peer); err != nil && ctx.Err() == nil {
				w.logger.Warn("write to local WireGuard UDP failed", "error", err)
			} else if !loggedDownlink {
				loggedDownlink = true
				w.logger.Info("wstunnel first downlink packet delivered to WireGuard", "bytes", len(payload), "peer", peer.String())
			}
		}
	}

	cancelPing()
	_ = conn.Close()
	<-pingDone
	return readErr
}

// udpReadLoop reads WireGuard UDP packets from the local socket and forwards them as WebSocket binary frames.
func (w *WstunnelTransport) udpReadLoop(ctx context.Context, udpConn *net.UDPConn) {
	defer w.wg.Done()
	buf := make([]byte, maxUDPPacketSize)
	loggedUplink := false
	for {
		n, srcAddr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			w.logger.Warn("local UDP read error", "error", err)
			continue
		}
		if n == 0 {
			continue
		}

		// Record the local WireGuard socket address so downlink packets know where to go.
		w.mu.Lock()
		w.peerAddr = srcAddr
		w.mu.Unlock()

		wsConn := w.getWSConn()
		if wsConn == nil {
			// WebSocket is currently reconnecting; drop datagram (WireGuard handles retransmission).
			continue
		}

		w.wsWriteMu.Lock()
		_ = wsConn.SetWriteDeadline(time.Now().Add(wstunnelWriteWait))
		err = wsConn.WriteMessage(websocket.BinaryMessage, buf[:n])
		w.wsWriteMu.Unlock()
		if err != nil {
			w.logger.Warn("wstunnel WS write error", "error", err)
			_ = wsConn.Close()
		} else if !loggedUplink {
			loggedUplink = true
			w.logger.Info("wstunnel first uplink packet forwarded to server", "bytes", n, "src", srcAddr.String())
		}
	}
}

func (w *WstunnelTransport) dialWebSocket(ctx context.Context) (*websocket.Conn, error) {
	wsURL, err := BuildWstunnelURL(w.cfg.ServerURL, w.cfg.PathPrefix)
	if err != nil {
		return nil, err
	}

	jwtToken, err := BuildWstunnelJWT(uuid.NewString(), w.cfg.RemoteHost, w.cfg.RemotePort)
	if err != nil {
		return nil, fmt.Errorf("build wstunnel JWT: %w", err)
	}

	dialer := websocket.Dialer{
		Proxy:            http.ProxyFromEnvironment,
		HandshakeTimeout: wstunnelDialTimeout,
		Subprotocols: []string{
			"v1",
			wstunnelHeaderPrefix + jwtToken,
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	conn, resp, err := dialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("websocket handshake failed (HTTP %d): %w", resp.StatusCode, err)
		}
		return nil, err
	}
	return conn, nil
}

// BuildWstunnelURL constructs the wstunnel v10 WebSocket upgrade endpoint URL:
// <ws|wss>://<host>[:port]/<path_prefix>/events.
func BuildWstunnelURL(serverURL, pathPrefix string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil {
		return "", fmt.Errorf("invalid wstunnel URL %q: %w", serverURL, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "ws", "wss":
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	default:
		return "", fmt.Errorf("unsupported wstunnel URL scheme %q (expected ws:// or wss://)", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("wstunnel URL %q missing host", serverURL)
	}

	prefix := strings.Trim(strings.TrimSpace(pathPrefix), "/")
	if prefix == "" {
		prefix = wstunnelDefaultPathPrefix
	}
	basePath := strings.TrimRight(u.Path, "/")
	u.Path = fmt.Sprintf("%s/%s/events", basePath, prefix)
	return u.String(), nil
}

// wstunnelJWTClaims matches erebe/wstunnel v10 JwtTunnelConfig JSON serialization.
type wstunnelJWTClaims struct {
	ID string              `json:"id"`
	P  wstunnelUDPProtocol `json:"p"`
	R  string              `json:"r"`
	RP uint16              `json:"rp"`
}

type wstunnelUDPProtocol struct {
	UDP wstunnelUDPParams `json:"Udp"`
}

type wstunnelUDPParams struct {
	Timeout *int64 `json:"timeout"`
}

// BuildWstunnelJWT creates a wstunnel v10 compatible HS256 JWT encoding the UDP tunnel target.
func BuildWstunnelJWT(requestID, remoteHost string, remotePort int) (string, error) {
	if remoteHost == "" {
		remoteHost = "127.0.0.1"
	}
	if remotePort <= 0 || remotePort > 65535 {
		return "", fmt.Errorf("invalid remote port %d", remotePort)
	}

	headerJSON := []byte(`{"typ":"JWT","alg":"HS256"}`)
	claims := wstunnelJWTClaims{
		ID: requestID,
		P:  wstunnelUDPProtocol{UDP: wstunnelUDPParams{Timeout: nil}},
		R:  remoteHost,
		RP: uint16(remotePort),
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(headerJSON) + "." + enc.EncodeToString(payloadJSON)

	mac := hmac.New(sha256.New, []byte("linkon-wstunnel-client"))
	mac.Write([]byte(signingInput))
	sig := enc.EncodeToString(mac.Sum(nil))

	return signingInput + "." + sig, nil
}

func listenLocalUDP(preferredPort int) (*net.UDPConn, error) {
	if preferredPort > 0 && preferredPort <= 65535 {
		if c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: preferredPort}); err == nil {
			return c, nil
		}
	}
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
}
