package tests

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"linkon-client/internal/config"
	"linkon-client/internal/transport"
)

func TestBuildWstunnelURL(t *testing.T) {
	tests := []struct {
		server string
		prefix string
		want   string
	}{
		{"wss://vpn.exemplo.com", "", "wss://vpn.exemplo.com/v1/events"},
		{"wss://vpn.exemplo.com/", "custom", "wss://vpn.exemplo.com/custom/events"},
		{"ws://10.0.0.1:8080", "/edge/", "ws://10.0.0.1:8080/edge/events"},
		{"https://vpn.exemplo.com/sub", "pfx", "wss://vpn.exemplo.com/sub/pfx/events"},
	}
	for _, tc := range tests {
		got, err := transport.BuildWstunnelURL(tc.server, tc.prefix)
		if err != nil {
			t.Fatalf("BuildWstunnelURL(%q, %q) error: %v", tc.server, tc.prefix, err)
		}
		if got != tc.want {
			t.Errorf("BuildWstunnelURL(%q, %q) = %q, want %q", tc.server, tc.prefix, got, tc.want)
		}
	}

	if _, err := transport.BuildWstunnelURL("ftp://bad.host", ""); err == nil {
		t.Fatal("expected error for unsupported scheme")
	}
}

func TestBuildWstunnelJWT(t *testing.T) {
	tok, err := transport.BuildWstunnelJWT("req-123", "127.0.0.1", 51820)
	if err != nil {
		t.Fatalf("BuildWstunnelJWT failed: %v", err)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode JWT payload: %v", err)
	}
	var claims struct {
		ID string `json:"id"`
		P  struct {
			UDP struct {
				Timeout *int64 `json:"timeout"`
			} `json:"Udp"`
		} `json:"p"`
		R  string `json:"r"`
		RP uint16 `json:"rp"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		t.Fatalf("unmarshal JWT claims: %v", err)
	}
	if claims.ID != "req-123" || claims.R != "127.0.0.1" || claims.RP != 51820 {
		t.Fatalf("unexpected JWT claims: %+v", claims)
	}
	if claims.P.UDP.Timeout != nil {
		t.Fatalf("expected nil UDP timeout, got %v", *claims.P.UDP.Timeout)
	}
}

func TestBackoffGrowthAndReset(t *testing.T) {
	b := transport.NewBackoff(100*time.Millisecond, 500*time.Millisecond)
	d1 := b.Next()
	d2 := b.Next()
	_ = b.Next()
	d4 := b.Next()

	if d1 < 80*time.Millisecond || d1 > 120*time.Millisecond {
		t.Errorf("unexpected initial backoff: %v", d1)
	}
	if d2 < 160*time.Millisecond || d2 > 240*time.Millisecond {
		t.Errorf("unexpected 2nd backoff: %v", d2)
	}
	if d4 > 500*time.Millisecond {
		t.Errorf("backoff exceeded max: %v", d4)
	}

	b.Reset()
	dReset := b.Next()
	if dReset > 120*time.Millisecond {
		t.Errorf("backoff did not reset: %v", dReset)
	}
}

func TestTransportFactorySelection(t *testing.T) {
	wgCfg := &config.WGConfig{
		Peers: []config.PeerConfig{{Endpoint: "198.51.100.10:51820"}},
	}

	directProfile := &config.Profile{TransportMode: config.TransportDirect}
	tr, err := transport.New(directProfile, wgCfg, slog.Default(), nil)
	if err != nil {
		t.Fatalf("New direct failed: %v", err)
	}
	if tr.Mode() != config.TransportDirect {
		t.Fatalf("mode = %s, want direct", tr.Mode())
	}

	wsProfile := &config.Profile{
		TransportMode: config.TransportWstunnel,
		Wstunnel:      &config.WstunnelConfig{ServerURL: "wss://vpn.exemplo.com"},
	}
	trWS, err := transport.New(wsProfile, wgCfg, slog.Default(), nil)
	if err != nil {
		t.Fatalf("New wstunnel failed: %v", err)
	}
	if trWS.Mode() != config.TransportWstunnel {
		t.Fatalf("mode = %s, want wstunnel", trWS.Mode())
	}
}

func TestWstunnelTransport_RelayAndReconnect(t *testing.T) {
	var connections atomic.Int32
	upgrader := websocket.Upgrader{
		Subprotocols: []string{"v1"},
		CheckOrigin:  func(r *http.Request) bool { return true },
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/testprefix/events" {
			http.Error(w, "wrong path", http.StatusNotFound)
			return
		}
		proto := r.Header.Get("Sec-WebSocket-Protocol")
		if !strings.Contains(proto, "authorization.bearer.") {
			http.Error(w, "missing jwt subprotocol", http.StatusUnauthorized)
			return
		}
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		connNum := connections.Add(1)

		for {
			mt, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			if mt == websocket.BinaryMessage {
				_ = c.WriteMessage(websocket.BinaryMessage, append([]byte("echo:"), msg...))
				if connNum == 1 && string(msg) == "drop-me" {
					return
				}
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	tr := transport.NewWstunnelTransport(config.WstunnelConfig{
		ServerURL:  wsURL,
		PathPrefix: "testprefix",
		RemoteHost: "127.0.0.1",
		RemotePort: 51820,
	}, slog.Default(), nil)
	tr.SetBackoff(transport.NewBackoff(50*time.Millisecond, 100*time.Millisecond))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	endpoint, err := tr.Start(ctx)
	if err != nil {
		t.Fatalf("WstunnelTransport.Start failed: %v", err)
	}
	defer tr.Close()

	udpAddr, err := net.ResolveUDPAddr("udp4", endpoint)
	if err != nil {
		t.Fatalf("resolve local endpoint: %v", err)
	}
	clientUDP, err := net.DialUDP("udp4", nil, udpAddr)
	if err != nil {
		t.Fatalf("dial local UDP bridge: %v", err)
	}
	defer clientUDP.Close()

	// 1. Test normal bidirectional datagram relay
	if _, err := clientUDP.Write([]byte("hello-wg")); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, err := clientUDP.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if string(buf[:n]) != "echo:hello-wg" {
		t.Fatalf("got %q, want echo:hello-wg", string(buf[:n]))
	}

	// 2. Trigger server drop and verify automatic reconnection
	_, _ = clientUDP.Write([]byte("drop-me"))
	_, _ = clientUDP.Read(buf)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if connections.Load() >= 2 && tr.Healthy() {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if connections.Load() < 2 {
		t.Fatalf("expected automatic reconnect (connections >= 2), got %d", connections.Load())
	}
}
