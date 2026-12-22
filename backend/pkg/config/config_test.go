package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	cfg := Load()

	if cfg.ListenAddr != ":8080" {
		t.Fatalf("expected default listen addr \":8080\", got %q", cfg.ListenAddr)
	}
	if cfg.JWTTTL != 12*time.Hour {
		t.Fatalf("expected default JWT TTL of 12h, got %s", cfg.JWTTTL)
	}
	if cfg.DB.Host != "localhost" || cfg.DB.Port != "5432" || cfg.DB.Name != "kubemg" {
		t.Fatalf("unexpected default DB config: %+v", cfg.DB)
	}
	if cfg.DB.SSLMode != "disable" {
		t.Fatalf("expected default sslmode \"disable\", got %q", cfg.DB.SSLMode)
	}
	if cfg.DB.MaxOpenConns != 25 || cfg.DB.MaxIdleConns != 10 || cfg.DB.ConnMaxLifetime != 30*time.Minute {
		t.Fatalf("unexpected default DB pool: %d open, %d idle, %s lifetime",
			cfg.DB.MaxOpenConns, cfg.DB.MaxIdleConns, cfg.DB.ConnMaxLifetime)
	}
}

// Keystroke capture stores what a prompt refused to echo, so it is opt-in
// (#390): unset means output only, and only an explicit true turns it on.
func TestSessionRecordingInputIsOptIn(t *testing.T) {
	t.Setenv("KUBEMG_SESSION_RECORDING_INPUT", "")
	if Load().SessionRecording.Input {
		t.Fatal("keystroke capture must be off when KUBEMG_SESSION_RECORDING_INPUT is unset")
	}
	t.Setenv("KUBEMG_SESSION_RECORDING_INPUT", "true")
	if !Load().SessionRecording.Input {
		t.Fatal("KUBEMG_SESSION_RECORDING_INPUT=true must turn keystroke capture on")
	}
}

func TestLoadReadsEnvironment(t *testing.T) {
	t.Setenv("DB_HOST", "postgres")
	t.Setenv("DB_PORT", "6543")
	t.Setenv("DB_USER", "svc")
	t.Setenv("DB_PASSWORD", "pw")
	t.Setenv("DB_NAME", "kubemg_test")
	t.Setenv("DB_SSLMODE", "require")
	t.Setenv("DB_MAX_OPEN_CONNS", "40")
	t.Setenv("DB_MAX_IDLE_CONNS", "20")
	t.Setenv("DB_CONN_MAX_LIFETIME", "5m")
	t.Setenv("JWT_SECRET", "env-secret")
	t.Setenv("JWT_TTL", "45m")
	t.Setenv("KUBEMG_LISTEN_ADDR", ":9090")

	cfg := Load()

	if cfg.ListenAddr != ":9090" {
		t.Fatalf("expected listen addr \":9090\", got %q", cfg.ListenAddr)
	}
	if cfg.JWTSecret != "env-secret" {
		t.Fatalf("expected JWT secret from env, got %q", cfg.JWTSecret)
	}
	if cfg.JWTTTL != 45*time.Minute {
		t.Fatalf("expected TTL 45m, got %s", cfg.JWTTTL)
	}

	if cfg.DB.MaxOpenConns != 40 || cfg.DB.MaxIdleConns != 20 || cfg.DB.ConnMaxLifetime != 5*time.Minute {
		t.Fatalf("expected DB pool 40/20/5m from env, got %d/%d/%s",
			cfg.DB.MaxOpenConns, cfg.DB.MaxIdleConns, cfg.DB.ConnMaxLifetime)
	}

	dsn := cfg.DB.DSN()
	for _, want := range []string{
		"host=postgres", "port=6543", "user=svc",
		"password=pw", "dbname=kubemg_test", "sslmode=require",
	} {
		if !strings.Contains(dsn, want) {
			t.Fatalf("expected DSN to contain %q, got %q", want, dsn)
		}
	}
}

func TestAllowedOrigins(t *testing.T) {
	defaults := Load().AllowedOrigins
	if len(defaults) == 0 || defaults[0] != "http://localhost:5173" {
		t.Fatalf("expected the Vite dev server to be allowed by default, got %v", defaults)
	}

	t.Setenv("CORS_ALLOWED_ORIGINS", "https://kubemg.internal, https://ops.example.com ,")
	got := Load().AllowedOrigins
	want := []string{"https://kubemg.internal", "https://ops.example.com"}
	if len(got) != len(want) {
		t.Fatalf("expected %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("expected %v, got %v", want, got)
		}
	}

	t.Setenv("CORS_ALLOWED_ORIGINS", "   ")
	if len(Load().AllowedOrigins) != len(defaults) {
		t.Fatal("a blank value must fall back to the defaults")
	}
}

func TestEnvDurationFallbacks(t *testing.T) {
	t.Setenv("JWT_TTL", "3600")
	if got := Load().JWTTTL; got != time.Hour {
		t.Fatalf("expected bare seconds to parse as 1h, got %s", got)
	}

	t.Setenv("JWT_TTL", "not-a-duration")
	if got := Load().JWTTTL; got != 12*time.Hour {
		t.Fatalf("expected fallback of 12h for invalid input, got %s", got)
	}
}

func TestTrustedProxies(t *testing.T) {
	if got := Load().TrustedProxies; len(got) != 0 {
		t.Fatalf("no proxy should be trusted by default, got %v", got)
	}
	t.Setenv("KUBEMG_TRUSTED_PROXIES", "10.0.0.0/8, 192.0.2.7 ,fd00::/8")
	if got := Load().TrustedProxies; len(got) != 3 {
		t.Fatalf("expected three entries, got %v", got)
	}

	if err := ParseTrustedProxies([]string{"10.0.0.0/8", "192.0.2.7", "fd00::/8", "::1"}); err != nil {
		t.Fatalf("valid entries refused: %v", err)
	}
	for _, bad := range []string{"10.0.0.0/33", "ingress-nginx", "10.0.0"} {
		if err := ParseTrustedProxies([]string{bad}); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestLoadReadsTheAgentEndpoint(t *testing.T) {
	if cfg := Load(); cfg.AgentURL != "" || cfg.AgentListenAddr != "" {
		t.Fatalf("expected no agent endpoint by default, got %q on %q", cfg.AgentURL, cfg.AgentListenAddr)
	}
	t.Setenv("KUBEMG_AGENT_URL", "https://agents.example.com/")
	t.Setenv("KUBEMG_AGENT_LISTEN_ADDR", ":8444")
	cfg := Load()
	if cfg.AgentURL != "https://agents.example.com" || cfg.AgentListenAddr != ":8444" {
		t.Fatalf("expected the agent endpoint from env, got %q on %q", cfg.AgentURL, cfg.AgentListenAddr)
	}
}

func TestParseAgentURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"":                           true,
		"https://agents.example.com": true,
		"http://10.0.0.5:8444":       true,
		"agents.example.com":         false,
		"ftp://agents.example.com":   false,
		"https://":                   false,
		"://broken":                  false,
	} {
		if err := ParseAgentURL(raw); (err == nil) != ok {
			t.Errorf("ParseAgentURL(%q) = %v, want ok=%t", raw, err, ok)
		}
	}
}

// deploy/compose passes every one of these through, empty when the operator set
// nothing. Empty has to mean the default, not an empty value.
func TestAnEmptySettingFromComposeKeepsItsDefault(t *testing.T) {
	forwarded := []string{
		"KUBEMG_TLS_SUPPLIED_DIR", "KUBEMG_ALLOW_INSECURE", "KUBEMG_AGENT_CA_BUNDLE", "KUBEMG_TRUSTED_PROXIES",
		"KUBEMG_SHELL_IMAGE", "KUBEMG_DEBUG_IMAGE", "KUBEMG_AUDIT_RETENTION_DAYS",
		"KUBEMG_SESSION_RECORDING_INPUT", "KUBEMG_SECRET_KEY_PREVIOUS",
		"KUBEMG_RESOURCE_CACHE_TTL", "KUBEMG_EVENT_CACHE_TTL",
	}
	for _, name := range forwarded {
		t.Setenv(name, "") // restores the caller's value afterwards
		os.Unsetenv(name)
	}
	unset := Load()
	for _, name := range forwarded {
		t.Setenv(name, "")
	}
	if empty := Load(); !reflect.DeepEqual(empty, unset) {
		t.Fatalf("empty settings changed the configuration:\n got %+v\nwant %+v", empty, unset)
	}
}
