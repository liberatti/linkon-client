package tests

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"

	"linkon-client/internal/config"
	"linkon-client/internal/tunnel"
	"linkon-client/internal/ui"
)

func TestUIServer_ProfilesStatusSettingsAndLogs(t *testing.T) {
	store, err := config.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	engine := tunnel.NewEngine(slog.Default(), nil)
	srv := ui.NewServer(store, engine, slog.Default(), nil)

	baseURL, err := srv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	// 1. Verify embedded index.html is served
	resp, err := http.Get(baseURL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "LinkOn") {
		t.Fatalf("unexpected GET / response: status=%d", resp.StatusCode)
	}

	// 2. Import a profile cleanly via API (no wstunnel fields on import)
	priv := genTestKey(t)
	pub := genTestKey(t)
	psk := genTestKey(t)
	conf := "[Interface]\nAddress = 10.100.1.15/32\nPrivateKey = " + priv + "\n\n[Peer]\nPublicKey = " + pub + "\nPresharedKey = " + psk + "\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 10.100.1.0/24\n"

	payload, _ := json.Marshal(map[string]string{
		"filename": "office.conf",
		"content":  conf,
		"name":     "Escritorio",
	})
	resp, err = http.Post(baseURL+"/api/profiles/import", "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("POST /api/profiles/import: %v", err)
	}
	var imported map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&imported)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %+v", resp.StatusCode, imported)
	}
	id, _ := imported["id"].(string)
	if id == "" {
		t.Fatal("missing imported profile id")
	}

	// 2b. Configure wstunnel settings on the imported profile via Settings endpoint
	settingsPayload, _ := json.Marshal(map[string]string{
		"name":           "Escritorio WS",
		"transport_mode": "wstunnel",
		"wstunnel_url":   "wss://vpn.exemplo.com",
		"path_prefix":    "edge",
	})
	putReq, _ := http.NewRequest(http.MethodPut, baseURL+"/api/profiles/"+id+"/settings", bytes.NewReader(settingsPayload))
	putReq.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatalf("PUT /api/profiles/{id}/settings: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK updating settings, got %d", resp.StatusCode)
	}

	// 3. List profiles and verify NO secrets leak in JSON
	resp, err = http.Get(baseURL + "/api/profiles")
	if err != nil {
		t.Fatalf("GET /api/profiles: %v", err)
	}
	rawProfiles, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(rawProfiles), priv) || strings.Contains(string(rawProfiles), psk) {
		t.Fatalf("GET /api/profiles leaked private/preshared key!")
	}
	var listResp struct {
		Profiles []ui.ProfileView `json:"profiles"`
	}
	if err := json.Unmarshal(rawProfiles, &listResp); err != nil {
		t.Fatalf("decode profiles: %v", err)
	}
	if len(listResp.Profiles) != 1 || listResp.Profiles[0].Name != "Escritorio WS" || listResp.Profiles[0].OverlayIP != "10.100.1.15" || listResp.Profiles[0].WstunnelURL != "wss://vpn.exemplo.com" || listResp.Profiles[0].PathPrefix != "edge" {
		t.Fatalf("unexpected profiles: %+v", listResp.Profiles)
	}

	// 4. Check status endpoint
	resp, err = http.Get(baseURL + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	var st ui.StatusResponse
	_ = json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	if st.State != tunnel.StateDisconnected || st.ActiveProfileID != id {
		t.Fatalf("unexpected status: %+v", st)
	}

	// 5. Delete profile
	req, _ := http.NewRequest(http.MethodDelete, baseURL+"/api/profiles/"+id, nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE profile: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on delete, got %d", resp.StatusCode)
	}

	// 6. Verify logs endpoint reads and clears log file
	if err := os.WriteFile(store.LogFilePath(), []byte("time=2026-01-01 level=INFO msg=\"tunnel connected\"\ntime=2026-01-01 level=WARN msg=\"reconnecting\"\n"), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}
	resp, err = http.Get(baseURL + "/api/logs?lines=10")
	if err != nil {
		t.Fatalf("GET /api/logs: %v", err)
	}
	var logResp struct {
		Path  string   `json:"path"`
		Lines []string `json:"lines"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&logResp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(logResp.Lines) != 2 {
		t.Fatalf("unexpected logs response: status=%d lines=%d", resp.StatusCode, len(logResp.Lines))
	}

	resp, err = http.Post(baseURL+"/api/logs/clear", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /api/logs/clear: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on clear logs, got %d", resp.StatusCode)
	}
}
