package ui

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"linkon-client/internal/config"
	"linkon-client/internal/platform"
	"linkon-client/internal/tunnel"
)

//go:embed static/*
var staticFS embed.FS

// ProfileView is a safe, secret-free representation of a stored profile for the UI.
type ProfileView struct {
	ID            string               `json:"id"`
	Name          string               `json:"name"`
	TransportMode config.TransportMode `json:"transport_mode"`
	OverlayIP     string               `json:"overlay_ip"`
	Endpoint      string               `json:"endpoint,omitempty"`
	AllowedIPs      []string             `json:"allowed_ips,omitempty"`
	WstunnelEnabled bool                 `json:"wstunnel_enabled"`
	WstunnelURL     string               `json:"wstunnel_url,omitempty"`
	PathPrefix      string               `json:"path_prefix,omitempty"`
	Active        bool                 `json:"active"`
	Connected     bool                 `json:"connected"`
	UpdatedAt     time.Time            `json:"updated_at"`
}

// StatusResponse combines tunnel runtime stats with the selected profile ID.
type StatusResponse struct {
	tunnel.Stats
	Version         string `json:"version,omitempty"`
	ActiveProfileID string `json:"active_profile_id,omitempty"`
	RxFormatted     string `json:"rx_formatted"`
	TxFormatted     string `json:"tx_formatted"`
}

// Server serves the embedded local Web UI and JSON API exclusively on loopback (127.0.0.1).
type Server struct {
	store             *config.Store
	engine            *tunnel.Engine
	logger            *slog.Logger
	onProfilesChanged func()
	version           string

	httpSrv  *http.Server
	listener net.Listener
	url      string
}

// NewServer creates a new local UI Server.
func NewServer(store *config.Store, engine *tunnel.Engine, logger *slog.Logger, onProfilesChanged func()) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		store:             store,
		engine:            engine,
		logger:            logger,
		onProfilesChanged: onProfilesChanged,
		version:           "dev",
	}
	s.httpSrv = &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s
}

// SetVersion sets the client version string exposed to the UI header.
func (s *Server) SetVersion(v string) {
	if strings.TrimSpace(v) != "" {
		s.version = strings.TrimSpace(v)
	}
}

// Start binds to addr (default "127.0.0.1:0" for an ephemeral loopback port) and starts serving.
func (s *Server) Start(addr string) (string, error) {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", fmt.Errorf("listen UI server on %s: %w", addr, err)
	}
	s.listener = ln
	s.url = "http://" + ln.Addr().String()

	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("UI HTTP server stopped with error", "error", err)
		}
	}()
	s.logger.Info("local UI server listening", "url", s.url)
	return s.url, nil
}

// URL returns the base http://127.0.0.1:<port> URL of the running UI server.
func (s *Server) URL() string {
	return s.url
}

// Close immediately closes the HTTP server and all active listeners/connections.
func (s *Server) Close() error {
	if s.httpSrv == nil {
		return nil
	}
	return s.httpSrv.Close()
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/profiles", s.handleListProfiles)
	mux.HandleFunc("POST /api/profiles/pick-file", s.handlePickFile)
	mux.HandleFunc("POST /api/profiles/import", s.handleImportProfile)
	mux.HandleFunc("POST /api/profiles/{id}/select", s.handleSelectProfile)
	mux.HandleFunc("PUT /api/profiles/{id}/settings", s.handleUpdateProfileSettings)
	mux.HandleFunc("DELETE /api/profiles/{id}", s.handleDeleteProfile)
	mux.HandleFunc("POST /api/connect", s.handleConnect)
	mux.HandleFunc("POST /api/disconnect", s.handleDisconnect)
	mux.HandleFunc("GET /api/logs", s.handleGetLogs)
	mux.HandleFunc("POST /api/logs/clear", s.handleClearLogs)

	sub, err := fs.Sub(staticFS, "static")
	if err == nil {
		mux.Handle("GET /", http.FileServer(http.FS(sub)))
	}

	return mux
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := s.engine.Stats()
	activeID := ""
	if settings, err := s.store.LoadSettings(); err == nil && settings != nil {
		activeID = settings.ActiveProfileID
	}
	writeJSON(w, http.StatusOK, StatusResponse{
		Stats:           st,
		Version:         s.version,
		ActiveProfileID: activeID,
		RxFormatted:     tunnel.FormatBytes(st.RxBytes),
		TxFormatted:     tunnel.FormatBytes(st.TxBytes),
	})
}

func (s *Server) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	profiles, err := s.store.ListProfiles()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	settings, _ := s.store.LoadSettings()
	activeID := ""
	if settings != nil {
		activeID = settings.ActiveProfileID
	}
	st := s.engine.Stats()

	views := make([]ProfileView, 0, len(profiles))
	for _, p := range profiles {
		v := ProfileView{
			ID:              p.ID,
			Name:            p.Name,
			TransportMode:   p.EffectiveMode(),
			WstunnelEnabled: p.SupportsWstunnel(),
			Active:          p.ID == activeID,
			Connected:       (st.State == tunnel.StateConnected || st.State == tunnel.StateConnecting || st.State == tunnel.StateReconnecting) && st.ProfileID == p.ID,
			UpdatedAt:       p.UpdatedAt,
		}
		if wg, err := p.ParseWG(); err == nil {
			v.OverlayIP = wg.PrimaryIP()
			v.Endpoint = wg.PrimaryEndpoint()
			if p.DirectEndpoint != "" && (v.Endpoint == "" || strings.HasPrefix(v.Endpoint, "127.0.0.1:")) {
				v.Endpoint = p.DirectEndpoint
			}
			for _, prefix := range wg.AllAllowedIPs() {
				v.AllowedIPs = append(v.AllowedIPs, prefix.String())
			}
		}
		if p.Wstunnel != nil {
			v.WstunnelURL = p.Wstunnel.ServerURL
			v.PathPrefix = p.Wstunnel.PathPrefix
		}
		views = append(views, v)
	}

	writeJSON(w, http.StatusOK, map[string]any{"profiles": views})
}

func (s *Server) handlePickFile(w http.ResponseWriter, r *http.Request) {
	filePath, err := platform.PickConfigFile()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("failed to read file: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"filename": filepath.Base(filePath),
		"content":  string(raw),
	})
}

type importRequest struct {
	Filename string `json:"filename"`
	Content  string `json:"content"`
	Name     string `json:"name"`
}

func (s *Server) handleImportProfile(w http.ResponseWriter, r *http.Request) {
	var req importRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeError(w, http.StatusBadRequest, "configuration content is empty")
		return
	}

	filename := strings.TrimSpace(req.Filename)
	if filename == "" {
		if strings.HasPrefix(strings.TrimSpace(req.Content), "{") {
			filename = "profile.json"
		} else {
			filename = "profile.conf"
		}
	}

	// Write to a temporary file inside a secure temp dir so Store.ImportFile handles both .conf and .json uniformly
	tmpDir, err := os.MkdirTemp("", "linkon-import-*")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer os.RemoveAll(tmpDir)

	tmpPath := filepath.Join(tmpDir, filepath.Base(filename))
	if err := os.WriteFile(tmpPath, []byte(req.Content), 0o600); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	opts := config.ImportOptions{Name: strings.TrimSpace(req.Name)}

	profile, err := s.store.ImportFile(tmpPath, opts)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.store.SetActiveProfile(profile.ID)
	s.notifyProfilesChanged()

	writeJSON(w, http.StatusCreated, map[string]any{
		"id":             profile.ID,
		"name":           profile.Name,
		"transport_mode": profile.EffectiveMode(),
	})
}

type profileSettingsRequest struct {
	Name          string `json:"name"`
	TransportMode string `json:"transport_mode"`
	WstunnelURL   string `json:"wstunnel_url"`
	PathPrefix    string `json:"path_prefix"`
}

func (s *Server) isProfileInUse(profileID string) bool {
	st := s.engine.Stats()
	return (st.State == tunnel.StateConnected || st.State == tunnel.StateConnecting || st.State == tunnel.StateReconnecting) && st.ProfileID == profileID
}

func (s *Server) handleUpdateProfileSettings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.isProfileInUse(id) {
		writeError(w, http.StatusConflict, "cannot edit a profile while it is connecting or connected; disconnect first")
		return
	}
	profile, err := s.store.GetProfile(id)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	var req profileSettingsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	if name := strings.TrimSpace(req.Name); name != "" {
		profile.Name = name
	}

	mode := strings.ToLower(strings.TrimSpace(req.TransportMode))
	if mode == "" {
		mode = string(profile.EffectiveMode())
	}

	switch config.TransportMode(mode) {
	case config.TransportDirect:
		profile.TransportMode = config.TransportDirect
		if wsURL := strings.TrimSpace(req.WstunnelURL); wsURL != "" {
			if profile.Wstunnel == nil {
				profile.Wstunnel = &config.WstunnelConfig{RemoteHost: "127.0.0.1", RemotePort: 51820}
			}
			profile.Wstunnel.ServerURL = wsURL
			profile.Wstunnel.PathPrefix = strings.Trim(strings.TrimSpace(req.PathPrefix), "/")
		}
	case config.TransportWstunnel:
		if !profile.SupportsWstunnel() {
			writeError(w, http.StatusBadRequest, "WebSocket (wstunnel) is not enabled for this profile")
			return
		}
		wsURL := strings.TrimSpace(req.WstunnelURL)
		if wsURL == "" {
			writeError(w, http.StatusBadRequest, "please enter the wstunnel URL (e.g. wss://vpn.example.com)")
			return
		}
		parsed, err := url.Parse(wsURL)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "ws" && parsed.Scheme != "wss") {
			writeError(w, http.StatusBadRequest, "invalid wstunnel URL: use ws:// or wss:// followed by host")
			return
		}
		if profile.Wstunnel == nil {
			profile.Wstunnel = &config.WstunnelConfig{RemoteHost: "127.0.0.1", RemotePort: 51820}
		}
		profile.TransportMode = config.TransportWstunnel
		profile.Wstunnel.ServerURL = wsURL
		profile.Wstunnel.PathPrefix = strings.Trim(strings.TrimSpace(req.PathPrefix), "/")
	default:
		writeError(w, http.StatusBadRequest, "invalid transport mode (use direct or wstunnel)")
		return
	}

	if err := s.store.SaveProfile(profile); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.notifyProfilesChanged()

	writeJSON(w, http.StatusOK, map[string]any{
		"id":             profile.ID,
		"name":           profile.Name,
		"transport_mode": profile.EffectiveMode(),
		"wstunnel_url":   req.WstunnelURL,
		"path_prefix":    strings.Trim(strings.TrimSpace(req.PathPrefix), "/"),
	})
}

func (s *Server) handleSelectProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.SetActiveProfile(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.notifyProfilesChanged()
	writeJSON(w, http.StatusOK, map[string]any{"active_profile_id": id})
}

func (s *Server) handleDeleteProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.isProfileInUse(id) {
		writeError(w, http.StatusConflict, "cannot remove a profile while it is connecting or connected; disconnect first")
		return
	}
	if err := s.store.DeleteProfile(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.notifyProfilesChanged()
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

type connectRequest struct {
	ProfileID string `json:"profile_id"`
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	var req connectRequest
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req)

	var (
		profile *config.Profile
		err     error
	)
	if req.ProfileID != "" {
		profile, err = s.store.GetProfile(req.ProfileID)
	} else {
		profile, err = s.store.ActiveProfile()
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	_ = s.store.SetActiveProfile(profile.ID)
	s.notifyProfilesChanged()

	if err := s.engine.Connect(context.Background(), profile); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, s.engine.Stats())
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.Disconnect(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.engine.Stats())
}

func (s *Server) resolveLogPath(profileID string) string {
	profileID = strings.TrimSpace(profileID)
	if profileID != "" {
		return s.store.ProfileLogPath(profileID)
	}
	if st := s.engine.Stats(); st.ProfileID != "" {
		return s.store.ProfileLogPath(st.ProfileID)
	}
	if p, err := s.store.ActiveProfile(); err == nil && p != nil {
		return s.store.ProfileLogPath(p.ID)
	}
	return s.store.LogFilePath()
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	maxLines := 200
	if raw := r.URL.Query().Get("lines"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > 1000 {
				n = 1000
			}
			maxLines = n
		}
	}

	profileID := strings.TrimSpace(r.URL.Query().Get("profile_id"))
	logPath := s.resolveLogPath(profileID)
	data, err := os.ReadFile(logPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSON(w, http.StatusOK, map[string]any{
				"profile_id": profileID,
				"path":       logPath,
				"lines":      []string{},
			})
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	text := strings.TrimRight(string(data), "\r\n")
	var lines []string
	if text != "" {
		lines = strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
		if len(lines) > maxLines {
			lines = lines[len(lines)-maxLines:]
		}
	} else {
		lines = []string{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"profile_id": profileID,
		"path":       logPath,
		"lines":      lines,
	})
}

func (s *Server) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	profileID := strings.TrimSpace(r.URL.Query().Get("profile_id"))
	if profileID == "" {
		var body struct {
			ProfileID string `json:"profile_id"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body)
		profileID = strings.TrimSpace(body.ProfileID)
	}
	logPath := s.resolveLogPath(profileID)
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cleared": true, "profile_id": profileID})
}

func (s *Server) notifyProfilesChanged() {
	if s.onProfilesChanged != nil {
		s.onProfilesChanged()
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
