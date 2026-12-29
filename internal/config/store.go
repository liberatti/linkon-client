package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Profile represents an imported LinkOn VPN profile stored locally.
type Profile struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	TransportMode   TransportMode   `json:"transport_mode"`
	ConfigContent   string          `json:"config_content"`
	DirectEndpoint  string          `json:"direct_endpoint,omitempty"`
	WstunnelEnabled *bool           `json:"wstunnel_enabled,omitempty"`
	Wstunnel        *WstunnelConfig `json:"wstunnel,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

// ParseWG parses the embedded WireGuard .conf content of this profile.
func (p *Profile) ParseWG() (*WGConfig, error) {
	return ParseWGConfig(p.ConfigContent)
}

// SupportsWstunnel reports whether WebSocket (wstunnel) transport is allowed for this profile.
// Returns false if the LinkOn server explicitly exported wstunnel_enabled=false.
func (p *Profile) SupportsWstunnel() bool {
	if p.WstunnelEnabled != nil && !*p.WstunnelEnabled {
		return false
	}
	return true
}

// EffectiveMode returns the resolved transport mode (wstunnel if allowed and configured, else direct).
func (p *Profile) EffectiveMode() TransportMode {
	if p.SupportsWstunnel() && p.TransportMode == TransportWstunnel && p.Wstunnel != nil && p.Wstunnel.ServerURL != "" {
		return TransportWstunnel
	}
	return TransportDirect
}

// AppSettings stores top-level application preferences.
type AppSettings struct {
	ActiveProfileID string `json:"active_profile_id,omitempty"`
	AutoStart       bool   `json:"auto_start"`
}

// ImportOptions allows overriding profile name or adding wstunnel settings when importing a .conf file.
type ImportOptions struct {
	Name       string
	Wstunnel   *WstunnelConfig
	ForceMode  TransportMode
}

// Store manages persisted profiles and settings with 0600 file permissions.
type Store struct {
	baseDir     string
	profilesDir string
	settingsPath string
}

// DefaultConfigDir returns the user-specific configuration directory for linkon-client.
func DefaultConfigDir() (string, error) {
	if override := os.Getenv("LINKON_CONFIG_DIR"); override != "" {
		return override, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(dir, "linkon-client"), nil
}

// NewStore initializes a Store rooted at baseDir (or DefaultConfigDir if empty).
func NewStore(baseDir string) (*Store, error) {
	if baseDir == "" {
		var err error
		baseDir, err = DefaultConfigDir()
		if err != nil {
			return nil, err
		}
	}
	profilesDir := filepath.Join(baseDir, "profiles")
	if err := os.MkdirAll(profilesDir, 0o700); err != nil {
		return nil, fmt.Errorf("create profiles dir: %w", err)
	}
	return &Store{
		baseDir:      baseDir,
		profilesDir:  profilesDir,
		settingsPath: filepath.Join(baseDir, "settings.json"),
	}, nil
}

// BaseDir returns the root directory of the store.
func (s *Store) BaseDir() string {
	return s.baseDir
}

// LogFilePath returns the path to the global application log file.
func (s *Store) LogFilePath() string {
	return filepath.Join(s.baseDir, "linkon-client.log")
}

// LogsDir returns the directory storing per-profile connection logs.
func (s *Store) LogsDir() string {
	dir := filepath.Join(s.baseDir, "logs")
	_ = os.MkdirAll(dir, 0o700)
	return dir
}

// ProfileLogPath returns the log file path for a specific profile ID.
func (s *Store) ProfileLogPath(profileID string) string {
	safeID := filepath.Base(strings.TrimSpace(profileID))
	if safeID == "" || safeID == "." || safeID == string(filepath.Separator) {
		return s.LogFilePath()
	}
	return filepath.Join(s.LogsDir(), safeID+".log")
}

// LoadSettings reads persisted AppSettings (returns defaults if not yet created).
func (s *Store) LoadSettings() (*AppSettings, error) {
	data, err := os.ReadFile(s.settingsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &AppSettings{}, nil
		}
		return nil, fmt.Errorf("read settings: %w", err)
	}
	var st AppSettings
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parse settings: %w", err)
	}
	return &st, nil
}

// SaveSettings writes AppSettings with 0600 permissions.
func (s *Store) SaveSettings(st *AppSettings) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileSecure(s.settingsPath, data)
}

// SaveProfile saves or updates a profile with 0600 permissions.
func (s *Store) SaveProfile(p *Profile) error {
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now

	if _, err := p.ParseWG(); err != nil {
		return fmt.Errorf("validate profile WireGuard config: %w", err)
	}

	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeFileSecure(s.profilePath(p.ID), data)
}

// GetProfile loads a single profile by ID or name.
func (s *Store) GetProfile(idOrName string) (*Profile, error) {
	// Direct ID lookup first
	if p, err := s.readProfileFile(s.profilePath(idOrName)); err == nil {
		return p, nil
	}
	// Fallback to case-insensitive name lookup
	profiles, err := s.ListProfiles()
	if err != nil {
		return nil, err
	}
	for _, p := range profiles {
		if strings.EqualFold(p.Name, idOrName) {
			return p, nil
		}
	}
	return nil, fmt.Errorf("profile %q not found", idOrName)
}

// ListProfiles returns all stored profiles sorted by name.
func (s *Store) ListProfiles() ([]*Profile, error) {
	entries, err := os.ReadDir(s.profilesDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var profiles []*Profile
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p, err := s.readProfileFile(filepath.Join(s.profilesDir, e.Name()))
		if err != nil {
			continue
		}
		profiles = append(profiles, p)
	}
	sort.Slice(profiles, func(i, j int) bool {
		return strings.ToLower(profiles[i].Name) < strings.ToLower(profiles[j].Name)
	})
	return profiles, nil
}

// DeleteProfile removes a profile, its log file, and clears ActiveProfileID if it was active.
func (s *Store) DeleteProfile(id string) error {
	if err := os.Remove(s.profilePath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = os.Remove(s.ProfileLogPath(id))
	st, err := s.LoadSettings()
	if err == nil && st.ActiveProfileID == id {
		st.ActiveProfileID = ""
		_ = s.SaveSettings(st)
	}
	return nil
}

// SetActiveProfile sets the active profile ID in AppSettings.
func (s *Store) SetActiveProfile(id string) error {
	if _, err := s.GetProfile(id); err != nil {
		return err
	}
	st, err := s.LoadSettings()
	if err != nil {
		return err
	}
	st.ActiveProfileID = id
	return s.SaveSettings(st)
}

// ActiveProfile returns the currently active profile, or the first available profile if none is selected.
func (s *Store) ActiveProfile() (*Profile, error) {
	st, err := s.LoadSettings()
	if err != nil {
		return nil, err
	}
	if st.ActiveProfileID != "" {
		if p, err := s.GetProfile(st.ActiveProfileID); err == nil {
			return p, nil
		}
	}
	profiles, err := s.ListProfiles()
	if err != nil {
		return nil, err
	}
	if len(profiles) == 0 {
		return nil, errors.New("no profiles imported yet")
	}
	return profiles[0], nil
}

// ImportFile imports either a WireGuard .conf file or a LinkOn API .json bundle.
func (s *Store) ImportFile(path string, opts ImportOptions) (*Profile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	ext := strings.ToLower(filepath.Ext(path))
	trimmed := strings.TrimSpace(string(raw))
	isJSON := ext == ".json" || strings.HasPrefix(trimmed, "{")

	var profile *Profile
	if isJSON {
		bundle, err := ParseLinkOnBundle(raw)
		if err != nil {
			return nil, err
		}
		name := opts.Name
		if name == "" {
			name = cleanProfileName(bundle.Filename)
		}
		if name == "" {
			name = cleanProfileName(filepath.Base(path))
		}
		mode := TransportDirect
		var wst *WstunnelConfig
		wstEnabled := bundle.WstunnelEnabled
		if wstEnabled {
			if bundle.WstunnelCommand != "" {
				wst, err = ParseWstunnelCommand(bundle.WstunnelCommand)
				if err != nil {
					return nil, fmt.Errorf("parse wstunnel_command in bundle: %w", err)
				}
			}
			if bundle.WstunnelURL != "" {
				if wst == nil {
					wst = &WstunnelConfig{RemoteHost: "127.0.0.1", RemotePort: 51820}
				}
				wst.ServerURL = strings.TrimSpace(bundle.WstunnelURL)
				if bundle.WstunnelPathPrefix != "" {
					wst.PathPrefix = strings.Trim(strings.TrimSpace(bundle.WstunnelPathPrefix), "/")
				}
			}
			if bundle.ResolvedPreferredMode() == "wstunnel" {
				mode = TransportWstunnel
			}
		}
		if opts.Wstunnel != nil && opts.Wstunnel.ServerURL != "" && wstEnabled {
			wst = opts.Wstunnel
			mode = TransportWstunnel
		}
		if opts.ForceMode != "" {
			if opts.ForceMode != TransportWstunnel || wstEnabled {
				mode = opts.ForceMode
			}
		}
		profile = &Profile{
			Name:            name,
			TransportMode:   mode,
			ConfigContent:   bundle.ConfigContent,
			DirectEndpoint:  strings.TrimSpace(bundle.DirectEndpoint),
			WstunnelEnabled: &wstEnabled,
			Wstunnel:        wst,
		}
	} else {
		name := opts.Name
		if name == "" {
			name = cleanProfileName(filepath.Base(path))
		}
		mode := TransportDirect
		if opts.Wstunnel != nil && opts.Wstunnel.ServerURL != "" {
			mode = TransportWstunnel
		}
		if opts.ForceMode != "" {
			mode = opts.ForceMode
		}
		profile = &Profile{
			Name:          name,
			TransportMode: mode,
			ConfigContent: string(raw),
			Wstunnel:      opts.Wstunnel,
		}
	}

	if err := s.SaveProfile(profile); err != nil {
		return nil, err
	}

	// If no active profile is set yet, automatically select the newly imported one
	st, err := s.LoadSettings()
	if err == nil && st.ActiveProfileID == "" {
		st.ActiveProfileID = profile.ID
		_ = s.SaveSettings(st)
	}
	return profile, nil
}

func (s *Store) profilePath(id string) string {
	return filepath.Join(s.profilesDir, id+".json")
}

func (s *Store) readProfileFile(path string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Profile
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func cleanProfileName(filename string) string {
	base := filepath.Base(filename)
	base = strings.TrimSuffix(base, ".json")
	base = strings.TrimSuffix(base, ".conf")
	return strings.TrimSpace(base)
}

func writeFileSecure(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
