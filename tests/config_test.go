package tests

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"linkon-client/internal/config"
)

func genTestKey(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func sampleConf(t *testing.T) (conf, priv, pub, psk string) {
	t.Helper()
	priv = genTestKey(t)
	pub = genTestKey(t)
	psk = genTestKey(t)
	conf = `# LinkOn generated WireGuard config
[Interface]
Address = 10.100.1.10/32
PrivateKey = ` + priv + `
MTU = 1280
DNS = 10.100.0.1, 1.1.1.1

[Peer]
PublicKey = ` + pub + `
PresharedKey = ` + psk + `
Endpoint = vpn.exemplo.com:51820
AllowedIPs = 10.100.1.0/24, 10.100.0.1/32
PersistentKeepalive = 25
`
	return conf, priv, pub, psk
}

func TestParseWGConfig_ValidAndUAPI(t *testing.T) {
	conf, priv, _, psk := sampleConf(t)

	cfg, err := config.ParseWGConfig(conf)
	if err != nil {
		t.Fatalf("ParseWGConfig failed: %v", err)
	}

	if cfg.PrimaryIP() != "10.100.1.10" {
		t.Fatalf("PrimaryIP = %q, want 10.100.1.10", cfg.PrimaryIP())
	}
	if cfg.EffectiveMTU() != 1280 {
		t.Fatalf("EffectiveMTU = %d, want 1280", cfg.EffectiveMTU())
	}
	if len(cfg.Interface.DNS) != 2 {
		t.Fatalf("DNS count = %d, want 2", len(cfg.Interface.DNS))
	}
	if len(cfg.Peers) != 1 || len(cfg.Peers[0].AllowedIPs) != 2 {
		t.Fatalf("unexpected peers/allowed_ips: %+v", cfg.Peers)
	}
	if cfg.Peers[0].PersistentKeepalive != 25 {
		t.Fatalf("PersistentKeepalive = %d, want 25", cfg.Peers[0].PersistentKeepalive)
	}

	// Verify RedactedSummary never leaks secrets
	summary := cfg.RedactedSummary()
	if strings.Contains(summary, priv) || strings.Contains(summary, psk) {
		t.Fatalf("RedactedSummary leaked secret key material: %s", summary)
	}

	// Verify ToUAPI with endpoint override
	uapi, err := cfg.ToUAPI("127.0.0.1:41234")
	if err != nil {
		t.Fatalf("ToUAPI failed: %v", err)
	}
	if !strings.Contains(uapi, "endpoint=127.0.0.1:41234\n") {
		t.Fatalf("UAPI missing overridden endpoint:\n%s", uapi)
	}
	if !strings.Contains(uapi, "allowed_ip=10.100.1.0/24\n") || !strings.Contains(uapi, "allowed_ip=10.100.0.1/32\n") {
		t.Fatalf("UAPI missing allowed_ip entries:\n%s", uapi)
	}
	if !strings.Contains(uapi, "persistent_keepalive_interval=25\n") {
		t.Fatalf("UAPI missing keepalive:\n%s", uapi)
	}
}

func TestParseWGConfig_Errors(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"bad key", "[Interface]\nAddress = 10.0.0.2/32\nPrivateKey = notbase64\n[Peer]\nPublicKey = abc\nAllowedIPs = 10.0.0.0/24\n"},
		{"missing allowed ips", "[Interface]\nAddress = 10.0.0.2/32\nPrivateKey = " + genTestKey(t) + "\n[Peer]\nPublicKey = " + genTestKey(t) + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.ParseWGConfig(tc.raw); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestParseWstunnelCommand(t *testing.T) {
	cmd := `wstunnel client -L udp://127.0.0.1:51820:127.0.0.1:51820?timeout_sec=0 --http-upgrade-path-prefix linkon-edge wss://app.exemplo.com`
	wst, err := config.ParseWstunnelCommand(cmd)
	if err != nil {
		t.Fatalf("ParseWstunnelCommand failed: %v", err)
	}
	if wst.ServerURL != "wss://app.exemplo.com" {
		t.Errorf("ServerURL = %q, want wss://app.exemplo.com", wst.ServerURL)
	}
	if wst.PathPrefix != "linkon-edge" {
		t.Errorf("PathPrefix = %q, want linkon-edge", wst.PathPrefix)
	}
	if wst.LocalPort != 51820 || wst.RemoteHost != "127.0.0.1" || wst.RemotePort != 51820 {
		t.Errorf("unexpected forwarding config: %+v", wst)
	}

	// Also accept https:// and bare host:port
	wstHTTPS, err := config.ParseWstunnelCommand(`wstunnel client -L udp://127.0.0.1:51820:127.0.0.1:51820?timeout_sec=0 https://vpn.exemplo.com`)
	if err != nil || wstHTTPS.ServerURL != "wss://vpn.exemplo.com" {
		t.Fatalf("https conversion failed: %+v, err=%v", wstHTTPS, err)
	}
	wstBare, err := config.ParseWstunnelCommand(`wstunnel client -L udp://127.0.0.1:51820:127.0.0.1:51820?timeout_sec=0 192.168.1.10:8080`)
	if err != nil || wstBare.ServerURL != "ws://192.168.1.10:8080" {
		t.Fatalf("bare host:port conversion failed: %+v, err=%v", wstBare, err)
	}
}

func TestParseLinkOnBundle_EnvelopeAndDirect(t *testing.T) {
	conf, _, _, _ := sampleConf(t)
	escaped := strings.ReplaceAll(conf, "\n", `\n`)

	enveloped := `{"data":{"mode":"wstunnel","filename":"laptop-wstunnel.conf","config_content":"` + escaped + `","wstunnel_enabled":true,"wstunnel_command":"wstunnel client -L udp://127.0.0.1:51820:127.0.0.1:51820?timeout_sec=0 wss://vpn.exemplo.com"}}`
	b, err := config.ParseLinkOnBundle([]byte(enveloped))
	if err != nil {
		t.Fatalf("ParseLinkOnBundle enveloped failed: %v", err)
	}
	if b.Filename != "laptop-wstunnel.conf" || !b.WstunnelEnabled {
		t.Fatalf("unexpected bundle: %+v", b)
	}
}

func TestStoreImportAndPermissions(t *testing.T) {
	tmp := t.TempDir()
	store, err := config.NewStore(tmp)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}

	conf, _, _, _ := sampleConf(t)
	confPath := filepath.Join(tmp, "work-vpn.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatalf("write conf: %v", err)
	}

	p, err := store.ImportFile(confPath, config.ImportOptions{
		Wstunnel: &config.WstunnelConfig{ServerURL: "wss://vpn.exemplo.com", PathPrefix: "ws"},
	})
	if err != nil {
		t.Fatalf("ImportFile failed: %v", err)
	}
	if p.EffectiveMode() != config.TransportWstunnel {
		t.Fatalf("EffectiveMode = %s, want wstunnel", p.EffectiveMode())
	}

	// Verify 0600 permissions on POSIX systems
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(tmp, "profiles", p.ID+".json"))
		if err != nil {
			t.Fatalf("stat profile: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("profile permissions = %o, want 0600", perm)
		}
	}

	profiles, err := store.ListProfiles()
	if err != nil || len(profiles) != 1 {
		t.Fatalf("ListProfiles = %d, err=%v", len(profiles), err)
	}

	active, err := store.ActiveProfile()
	if err != nil || active.ID != p.ID {
		t.Fatalf("ActiveProfile mismatch: %+v, err=%v", active, err)
	}

	// Verify JSON bundle with wstunnel_enabled=false disables wstunnel support on profile
	escaped := strings.ReplaceAll(conf, "\n", `\n`)
	noWSJSON := `{"mode":"direct","filename":"direct-only.conf","config_content":"` + escaped + `","direct_endpoint":"vpn.exemplo.com:51820","wstunnel_enabled":false,"wstunnel_command":null}`
	noWSPath := filepath.Join(tmp, "direct-only.json")
	if err := os.WriteFile(noWSPath, []byte(noWSJSON), 0o600); err != nil {
		t.Fatalf("write json: %v", err)
	}
	pDirect, err := store.ImportFile(noWSPath, config.ImportOptions{})
	if err != nil {
		t.Fatalf("ImportFile direct-only json failed: %v", err)
	}
	if pDirect.SupportsWstunnel() {
		t.Fatalf("expected SupportsWstunnel() == false when wstunnel_enabled=false")
	}
	if pDirect.EffectiveMode() != config.TransportDirect || pDirect.DirectEndpoint != "vpn.exemplo.com:51820" {
		t.Fatalf("unexpected direct-only profile: mode=%s direct_endpoint=%q", pDirect.EffectiveMode(), pDirect.DirectEndpoint)
	}

	// Verify preferred_mode selects default transport when wstunnel_enabled=true
	prefDirectJSON := `{"mode":"wstunnel","preferred_mode":"direct","filename":"pref-direct.conf","config_content":"` + escaped + `","direct_endpoint":"vpn.exemplo.com:51820","wstunnel_enabled":true,"wstunnel_command":"wstunnel client -L udp://127.0.0.1:51820:127.0.0.1:51820?timeout_sec=0 wss://vpn.exemplo.com"}`
	prefDirectPath := filepath.Join(tmp, "pref-direct.json")
	if err := os.WriteFile(prefDirectPath, []byte(prefDirectJSON), 0o600); err != nil {
		t.Fatalf("write pref json: %v", err)
	}
	pPref, err := store.ImportFile(prefDirectPath, config.ImportOptions{})
	if err != nil {
		t.Fatalf("ImportFile pref-direct json failed: %v", err)
	}
	if !pPref.SupportsWstunnel() || pPref.EffectiveMode() != config.TransportDirect {
		t.Fatalf("expected direct default with wstunnel supported; got mode=%s supportsWS=%v", pPref.EffectiveMode(), pPref.SupportsWstunnel())
	}
}

func TestLoadProfileFromEnv_DirectAndWstunnel(t *testing.T) {
	priv := genTestKey(t)
	pub := genTestKey(t)
	psk := genTestKey(t)

	if config.HasEnvConfig() {
		t.Fatalf("expected HasEnvConfig() == false with clean environment")
	}

	t.Run("direct mode", func(t *testing.T) {
		t.Setenv(config.EnvProfileName, "container-direct")
		t.Setenv(config.EnvTransportMode, "direct")
		t.Setenv(config.EnvPrivateKey, priv)
		t.Setenv(config.EnvAddress, "10.100.1.20/32")
		t.Setenv(config.EnvDNS, "10.100.0.1")
		t.Setenv(config.EnvMTU, "1280")
		t.Setenv(config.EnvPeerPublicKey, pub)
		t.Setenv(config.EnvPresharedKey, psk)
		t.Setenv(config.EnvPeerEndpoint, "vpn.exemplo.com:51820")
		t.Setenv(config.EnvAllowedIPs, "10.100.0.0/16")
		t.Setenv(config.EnvKeepalive, "25")

		if !config.HasEnvConfig() {
			t.Fatalf("expected HasEnvConfig() == true")
		}

		p, err := config.LoadProfileFromEnv()
		if err != nil {
			t.Fatalf("LoadProfileFromEnv failed: %v", err)
		}
		if p.Name != "container-direct" || p.EffectiveMode() != config.TransportDirect {
			t.Fatalf("unexpected profile: name=%q mode=%s", p.Name, p.EffectiveMode())
		}
		if p.DirectEndpoint != "vpn.exemplo.com:51820" {
			t.Fatalf("DirectEndpoint = %q, want vpn.exemplo.com:51820", p.DirectEndpoint)
		}
		wg, err := p.ParseWG()
		if err != nil {
			t.Fatalf("ParseWG failed: %v", err)
		}
		if wg.PrimaryIP() != "10.100.1.20" || wg.EffectiveMTU() != 1280 || wg.Peers[0].PersistentKeepalive != 25 {
			t.Fatalf("unexpected WGConfig: ip=%s mtu=%d keepalive=%d", wg.PrimaryIP(), wg.EffectiveMTU(), wg.Peers[0].PersistentKeepalive)
		}
	})

	t.Run("wstunnel mode", func(t *testing.T) {
		t.Setenv(config.EnvTransportMode, "wstunnel")
		t.Setenv(config.EnvPrivateKey, priv)
		t.Setenv(config.EnvAddress, "10.100.1.21/32")
		t.Setenv(config.EnvPeerPublicKey, pub)
		t.Setenv(config.EnvAllowedIPs, "10.100.0.0/16")
		t.Setenv(config.EnvWstunnelURL, "wss://vpn.exemplo.com")
		t.Setenv(config.EnvWstunnelPathPrefix, "/linkon/")
		t.Setenv(config.EnvWstunnelRemoteHost, "127.0.0.1")
		t.Setenv(config.EnvWstunnelRemotePort, "51820")

		p, err := config.LoadProfileFromEnv()
		if err != nil {
			t.Fatalf("LoadProfileFromEnv wstunnel failed: %v", err)
		}
		if p.Name != "env" || p.EffectiveMode() != config.TransportWstunnel {
			t.Fatalf("unexpected wstunnel profile: name=%q mode=%s", p.Name, p.EffectiveMode())
		}
		if p.Wstunnel == nil || p.Wstunnel.ServerURL != "wss://vpn.exemplo.com" || p.Wstunnel.PathPrefix != "linkon" {
			t.Fatalf("unexpected WstunnelConfig: %+v", p.Wstunnel)
		}
	})
}

func TestLoadProfileFromEnv_Errors(t *testing.T) {
	priv := genTestKey(t)
	pub := genTestKey(t)

	t.Run("missing required fields", func(t *testing.T) {
		if _, err := config.LoadProfileFromEnv(); err == nil {
			t.Fatalf("expected error with empty env")
		}
	})

	t.Run("invalid wstunnel url scheme", func(t *testing.T) {
		t.Setenv(config.EnvTransportMode, "wstunnel")
		t.Setenv(config.EnvPrivateKey, priv)
		t.Setenv(config.EnvAddress, "10.100.1.21/32")
		t.Setenv(config.EnvPeerPublicKey, pub)
		t.Setenv(config.EnvAllowedIPs, "10.100.0.0/16")
		t.Setenv(config.EnvWstunnelURL, "https://vpn.exemplo.com")

		if _, err := config.LoadProfileFromEnv(); err == nil {
			t.Fatalf("expected error for non-ws/wss URL")
		}
	})

	t.Run("rejects newline injection", func(t *testing.T) {
		t.Setenv(config.EnvTransportMode, "direct")
		t.Setenv(config.EnvPrivateKey, priv)
		t.Setenv(config.EnvAddress, "10.100.1.21/32\nPostUp = echo pwned")
		t.Setenv(config.EnvPeerPublicKey, pub)
		t.Setenv(config.EnvPeerEndpoint, "vpn.exemplo.com:51820")
		t.Setenv(config.EnvAllowedIPs, "10.100.0.0/16")

		if _, err := config.LoadProfileFromEnv(); err == nil {
			t.Fatalf("expected error for newline in env value")
		}
	})

	t.Run("error does not leak private key", func(t *testing.T) {
		badPriv := "super-secret-invalid-private-key-value"
		t.Setenv(config.EnvTransportMode, "direct")
		t.Setenv(config.EnvPrivateKey, badPriv)
		t.Setenv(config.EnvAddress, "10.100.1.21/32")
		t.Setenv(config.EnvPeerPublicKey, pub)
		t.Setenv(config.EnvPeerEndpoint, "vpn.exemplo.com:51820")
		t.Setenv(config.EnvAllowedIPs, "10.100.0.0/16")

		_, err := config.LoadProfileFromEnv()
		if err == nil {
			t.Fatalf("expected error for invalid private key")
		}
		if strings.Contains(err.Error(), badPriv) {
			t.Fatalf("error leaked private key: %v", err)
		}
	})
}
