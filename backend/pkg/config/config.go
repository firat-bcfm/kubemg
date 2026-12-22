package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/kubemg/kubemg/backend/pkg/agentpkg"
	"github.com/kubemg/kubemg/backend/pkg/cache"
	"github.com/kubemg/kubemg/backend/pkg/shell"
)

// DB holds PostgreSQL connection settings.
type DB struct {
	Host     string
	Port     string
	User     string
	Password string
	Name     string
	SSLMode  string
	// MaxOpenConns caps the connections one replica holds open. Without a cap a
	// burst of console panels opens as many as it has queries in flight, and a
	// few replicas together can run Postgres into max_connections.
	// `DB_MAX_OPEN_CONNS`.
	MaxOpenConns int
	// MaxIdleConns is how many of those are kept for the next request rather
	// than closed, so a burst does not dial and tear down a connection per
	// query. `DB_MAX_IDLE_CONNS`.
	MaxIdleConns int
	// ConnMaxLifetime retires a connection after this long, so a failover or a
	// connection pooler in front of Postgres is followed within the window
	// rather than never. Zero keeps connections for good.
	// `DB_CONN_MAX_LIFETIME`.
	ConnMaxLifetime time.Duration
}

// DSN renders the settings as a lib/pq connection string.
func (d DB) DSN() string {
	return fmt.Sprintf(
		"host=%s port=%s user=%s password=%s dbname=%s sslmode=%s",
		dsnValue(d.Host), dsnValue(d.Port), dsnValue(d.User), dsnValue(d.Password), dsnValue(d.Name), dsnValue(d.SSLMode),
	)
}

// dsnValue quotes a value the connection string would otherwise end early or
// read differently: a space, a quote or a backslash in a password. One that is
// already in quotes is left alone, since that was the only way to pass a space.
func dsnValue(value string) string {
	if len(value) > 1 && strings.HasPrefix(value, "'") && strings.HasSuffix(value, "'") {
		return value
	}
	if value != "" && !strings.ContainsAny(value, " \t\r\n\v\f'\\") {
		return value
	}
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(value) + "'"
}

// Config is the fully resolved backend configuration.
type Config struct {
	ListenAddr string
	// JWTSecret signs sessions and generated kubeconfigs. It is **empty when
	// unset**, rather than carrying a placeholder: a shipped default signing key
	// is a signing key everybody has, and the boot path now mints a real one and
	// keeps it in the database instead. See db.ServerSecretJWTSigningKey.
	JWTSecret string
	// SecretKey encrypts the credentials stored in the database (the generated
	// signing key, agent tunnel tokens, direct-mode ServiceAccount tokens, and
	// datasource, Helm repository, alarm and SSO credentials): 32 bytes as hex
	// or base64, from KUBEMG_SECRET_KEY. Empty stores them in the clear and warns
	// at boot; a malformed key refuses to boot.
	//
	// Like the recording key it is read from the environment and never stored:
	// a key kept in the database beside its ciphertext protects nothing.
	SecretKey string
	// SecretKeyPrevious is the key SecretKey replaces, from
	// KUBEMG_SECRET_KEY_PREVIOUS, set only for the boot that rotates to it: it
	// opens what it sealed and never seals, and the boot re-seals every value it
	// opened under SecretKey. Set without SecretKey, or equal to it, refuses to
	// boot.
	SecretKeyPrevious string

	JWTTTL    time.Duration
	DB        DB
	// AdminUsername names the bootstrap administrator.
	AdminUsername string
	// AdminPassword is likewise empty when unset, and for the same reason: the
	// boot path generates one and prints it once instead of seeding a fleet
	// gateway with a password from an example file.
	AdminPassword string
	// MFAResetUsername is the break-glass for a sole super admin who lost both
	// the phone and the recovery codes: the account it names has its second
	// factor removed at boot. Empty does nothing. See api.ResetMFAAtBoot.
	MFAResetUsername string
	// CLIDir is where the image keeps the kubemg CLI binaries it serves.
	CLIDir string
	// SANamespace is the namespace on target clusters that holds KubeMG's
	// per-user service accounts.
	SANamespace string
	// AllowedOrigins are the browser origins allowed to call the API.
	AllowedOrigins []string
	// TrustedProxies are the peers (IPs or CIDRs) whose X-Forwarded-For and
	// X-Real-IP are believed. Empty, the default, believes nobody's: the address
	// on every audit row, on last sign-in and in the sign-in throttle is the
	// connecting peer. See ParseTrustedProxies.
	TrustedProxies []string
	// PublicURL is the address agents and operators reach this server on. It is
	// baked into every generated install command, so it has to be the outside
	// view of the bastion rather than its listen address.
	PublicURL string
	// AgentURL is the address agents dial, when it is not PublicURL: clusters
	// that can reach this server only over the internet, while the console,
	// sign-in and API stay on an internal address. It is what install packages
	// carry as bastion-url, and what their download links are rendered on.
	// Empty, the default, is PublicURL. `KUBEMG_AGENT_URL`.
	AgentURL string
	// AgentListenAddr opens a second listener that answers only the agent
	// tunnel and the install downloads, everything else 404. It is the port to
	// expose for AgentURL, so the main listener can stay internal. Empty, the
	// default, opens none. `KUBEMG_AGENT_LISTEN_ADDR`.
	AgentListenAddr string
	// AgentImage is the container image installed into target clusters.
	AgentImage string
	// AgentNamespace is where the agent is installed on target clusters.
	AgentNamespace string
	// AgentImagePullSecret names a Secret in that namespace the agent and the
	// browser shell images are pulled with, for a mirror that requires
	// authentication. Empty names none. `KUBEMG_AGENT_IMAGE_PULL_SECRET`.
	AgentImagePullSecret string
	// TunnelMaxResponseBytes is the raw `KUBEMG_TUNNEL_MAX_RESPONSE_BYTES`: the
	// most one agent response may be once joined, for agents whose own cap was
	// raised. Empty is the default, 16 MiB. It is parsed, and refused if it is out
	// of range, where the server starts, so a typo is not a silent default.
	TunnelMaxResponseBytes string
	// Shell is the browser shell: a pod KubeMG runs on a target cluster with a
	// terminal attached to it.
	Shell Shell
	// DebugImage is what an ephemeral debug container runs when a pod has no
	// shell of its own to exec into. Unlike the shell there is no enable
	// switch: any grant that can already exec into a pod can ask for one, and
	// the cluster's own RBAC decides whether the write lands. `KUBEMG_DEBUG_IMAGE`.
	DebugImage string
	// AuditRetentionDays is how long proxied calls are kept before the
	// background pruner drops them. Like the settings above it is only the
	// boot-time default; an operator overrides it from the Settings page.
	AuditRetentionDays int
	// ReadCacheTTL is how long a live cluster read is served from memory before
	// being asked of the cluster again. It trades a few seconds of staleness for
	// far fewer tunnel round trips, impersonated API calls and audit records on
	// the reads a console repeats. A negative value turns the cache off.
	ReadCacheTTL time.Duration
	// EventCacheTTL is the same window for the cluster events timeline, which
	// earns its own because Events are the cluster's own append-only account:
	// nothing an operator does through KubeMG writes one, so there is no write
	// for a stale entry to hide. It is deliberately longer, because this is the
	// page a whole team opens at the same moment during an incident and each
	// opening is otherwise a cluster-wide list on an API server already under
	// strain. `KUBEMG_EVENT_CACHE_TTL`.
	EventCacheTTL time.Duration
	// EventScanLimit is how many events a single timeline read will walk before
	// it reports the answer as partial. This is the knob that decides what one
	// page view costs on a cluster holding tens of thousands of them: the API
	// server pages a list in key order, so reading "the newest" genuinely means
	// walking, and the only honest choices are to bound the walk and say so or to
	// read the whole collection. `KUBEMG_EVENT_SCAN_LIMIT`.
	EventScanLimit int
	// SessionRecording captures interactive container sessions for replay.
	SessionRecording SessionRecording
	// TLS is how the bastion terminates HTTPS. It is not decoration: client-go
	// refuses to send a bearer token over plain http, so kubectl cannot use the
	// proxy at all without it.
	TLS TLS
	// AllowInsecureBind overrides the refusal to serve plaintext HTTP on a
	// listener reachable from more than this machine. Without TLS, session
	// JWTs transit unencrypted; a loopback bind (127.0.0.1, localhost) is still
	// allowed without this, because nothing off-box can intercept it.
	// `KUBEMG_ALLOW_INSECURE`.
	AllowInsecureBind bool
	// MetricsAddr is the host:port of a separate internal listener that serves
	// only GET /metrics for Prometheus scraping. Empty (the default) disables
	// it. Bind to a loopback or private address — never to the same address as
	// KUBEMG_LISTEN_ADDR, which is reachable from agent clusters.
	// `KUBEMG_METRICS_ADDR`.
	MetricsAddr string
}

// Shell configures the browser shell.
//
// The image is the load-bearing setting: it is KubeMG's own, pinned and minimal,
// and an air-gapped site points this at its mirror. Clearing it switches the
// feature off, because a shell with no image is a button that fails.
type Shell struct {
	// Enabled offers the feature at all. On by default: a shell nobody starts
	// costs nothing, and the pod only exists once somebody asks for one.
	Enabled bool
	// Image is what the pod runs. `KUBEMG_SHELL_IMAGE`.
	Image string
}

// SessionRecording configures replay capture for exec and attach sessions.
//
// It is on by default, because a gateway whose whole claim is that it can tell
// you what somebody did in a production shell should be able to show you. The
// directory is what makes it real: recordings have to outlive the container, so
// an unmounted volume means recordings that vanish on the next deploy.
type SessionRecording struct {
	Enabled bool
	// Dir is where .cast.gz recordings are written. Mount it.
	Dir string
	// MaxBytes caps one recording. Zero takes the recorder's own default.
	MaxBytes int64
	// Key encrypts recordings at rest: 32 bytes as hex or base64, from
	// KUBEMG_SESSION_RECORDING_KEY. Empty writes plain gzip and warns at boot.
	//
	// It is read from the environment rather than stored in the database on
	// purpose. The database is the one thing that is always backed up alongside
	// the recordings volume, and a key kept next to the ciphertext protects
	// against nothing. Losing it means losing the recordings — that is the trade,
	// and it is the same trade every at-rest encryption makes.
	Key string
	// Input records keystrokes as well as output. On by default, because a
	// keystroke log is the half of a recording an auditor cannot reconstruct from
	// the other. Turn it off where operators type credentials into interactive
	// tools: what is lost is exactly what a prompt does not echo.
	Input bool
}

// TLS configures the bastion's own listener.
type TLS struct {
	Enabled  bool
	CertFile string
	KeyFile  string
	// SuppliedDir is a directory the deployment mounts, checked before anything
	// is minted: a `tls.crt` + `tls.key` (or certbot's `fullchain.pem` +
	// `privkey.pem`) found in it is what the listener serves.
	//
	// It exists so that replacing the self-signed certificate is a file copy
	// and a restart rather than an environment variable, two paths and a
	// rebuilt compose file. A pair found here wins over CertFile/KeyFile — that
	// is the whole point on an install whose first boot already minted one,
	// where the alternative would be for the generated certificate to keep
	// winning over the real one the operator just put in place.
	SuppliedDir string
	// SelfSigned mints a certificate when neither SuppliedDir nor
	// CertFile/KeyFile holds one yet, so a fresh install serves HTTPS without
	// an operator having to produce one first. A real deployment drops its own
	// files in and this does nothing.
	SelfSigned bool
	// Hosts are extra SANs for a generated certificate. The public URL's host
	// and loopback are always included.
	Hosts []string
	// AgentCABundle is a path to the PEM chain agents must trust to dial this
	// server. It is read independently of Enabled, because the certificate
	// agents see is not always the one this process serves: an ingress or load
	// balancer in front of KubeMG terminates TLS with its own.
	//
	// Set it whenever that chain is not one the public CAs vouch for — an
	// internal corporate PKI is the common case, and it is invisible to the
	// self-signed detection that covers the generated certificate.
	AgentCABundle string
}

// defaultDebugImage is what a fresh install offers before an operator points
// it anywhere else. busybox is small, widely mirrored, and has enough of a
// shell to poke at a pod's filesystem and process list — exactly what
// `kubectl debug` reaches for by default. An air-gapped site has no path to
// Docker Hub, which is precisely why this is a setting and not a constant.
const defaultDebugImage = "busybox:1.36"

// Load reads configuration from the environment, applying development defaults.
func Load() Config {
	return Config{
		ListenAddr: env("KUBEMG_LISTEN_ADDR", ":8080"),
		JWTSecret:  env("JWT_SECRET", ""),
		SecretKey:  env("KUBEMG_SECRET_KEY", ""),

		SecretKeyPrevious: env("KUBEMG_SECRET_KEY_PREVIOUS", ""),

		JWTTTL:     envDuration("JWT_TTL", 12*time.Hour),
		DB: DB{
			Host:     env("DB_HOST", "localhost"),
			Port:     env("DB_PORT", "5432"),
			User:     env("DB_USER", "kubemg"),
			Password: env("DB_PASSWORD", "kubemg_secret"),
			Name:     env("DB_NAME", "kubemg"),
			SSLMode:  env("DB_SSLMODE", "disable"),

			MaxOpenConns:    envInt("DB_MAX_OPEN_CONNS", 25),
			MaxIdleConns:    envInt("DB_MAX_IDLE_CONNS", 10),
			ConnMaxLifetime: envDuration("DB_CONN_MAX_LIFETIME", 30*time.Minute),
		},
		AdminUsername: env("KUBEMG_ADMIN_USERNAME", "admin"),
		AdminPassword: env("KUBEMG_ADMIN_PASSWORD", ""),
		MFAResetUsername: env("KUBEMG_MFA_RESET_USERNAME", ""),
		CLIDir:           env("KUBEMG_CLI_DIR", "/usr/share/kubemg/cli"),
		SANamespace:   env("KUBEMG_SA_NAMESPACE", "kubemg-system"),
		AllowedOrigins: envList(
			"CORS_ALLOWED_ORIGINS",
			[]string{"http://localhost:5173", "http://127.0.0.1:5173"},
		),
		TrustedProxies: envList("KUBEMG_TRUSTED_PROXIES", nil),
		PublicURL:            strings.TrimRight(env("KUBEMG_PUBLIC_URL", "http://localhost:8080"), "/"),
		AgentURL:             strings.TrimRight(env("KUBEMG_AGENT_URL", ""), "/"),
		AgentListenAddr:      env("KUBEMG_AGENT_LISTEN_ADDR", ""),
		AgentImage:           env("KUBEMG_AGENT_IMAGE", agentpkg.DefaultImage),
		AgentNamespace:       env("KUBEMG_AGENT_NAMESPACE", agentpkg.DefaultNamespace),
		AgentImagePullSecret: env("KUBEMG_AGENT_IMAGE_PULL_SECRET", ""),

		TunnelMaxResponseBytes: env("KUBEMG_TUNNEL_MAX_RESPONSE_BYTES", ""),
		Shell: Shell{
			Enabled: envBool("KUBEMG_SHELL_ENABLED", true),
			Image:   env("KUBEMG_SHELL_IMAGE", shell.DefaultImage),
		},
		DebugImage:         env("KUBEMG_DEBUG_IMAGE", defaultDebugImage),
		AuditRetentionDays: envInt("KUBEMG_AUDIT_RETENTION_DAYS", 30),
		ReadCacheTTL:       envDuration("KUBEMG_RESOURCE_CACHE_TTL", cache.DefaultTTL),
		EventCacheTTL:      envDuration("KUBEMG_EVENT_CACHE_TTL", 30*time.Second),
		EventScanLimit:     envInt("KUBEMG_EVENT_SCAN_LIMIT", 4000),
		SessionRecording: SessionRecording{
			Enabled:  envBool("KUBEMG_SESSION_RECORDING_ENABLED", true),
			Dir:      env("KUBEMG_SESSION_RECORDING_DIR", "/var/lib/kubemg/recordings"),
			MaxBytes: int64(envInt("KUBEMG_SESSION_RECORDING_MAX_BYTES", 0)),
			Key:      env("KUBEMG_SESSION_RECORDING_KEY", ""),
			// Off unless asked for: a keystroke a prompt refuses to echo (a password,
			// a pasted token) is the one thing input capture adds, and it is the
			// one thing not worth storing (#390).
			Input: envBool("KUBEMG_SESSION_RECORDING_INPUT", false),
		},
		TLS: TLS{
			Enabled:  envBool("KUBEMG_TLS_ENABLED", false),
			CertFile: env("KUBEMG_TLS_CERT_FILE", "/etc/kubemg/tls/tls.crt"),
			KeyFile:  env("KUBEMG_TLS_KEY_FILE", "/etc/kubemg/tls/tls.key"),
			// Separate from the directory above on purpose: that one holds what
			// the server minted and must survive, this one holds what an
			// operator hands it and is theirs to overwrite.
			SuppliedDir: env("KUBEMG_TLS_SUPPLIED_DIR", "/etc/kubemg/ssl"),
			// Defaulting this on only matters when TLS is enabled at all, and
			// there it is the difference between a server that starts and one
			// that stops on a missing file nobody has been asked for yet.
			SelfSigned:    envBool("KUBEMG_TLS_SELF_SIGNED", true),
			Hosts:         envList("KUBEMG_TLS_HOSTS", nil),
			AgentCABundle: env("KUBEMG_AGENT_CA_BUNDLE", ""),
		},
		AllowInsecureBind: envBool("KUBEMG_ALLOW_INSECURE", false),
		MetricsAddr:       env("KUBEMG_METRICS_ADDR", ""),
	}
}

// envBool reads a boolean. Anything unparseable falls back rather than failing
// the boot, in keeping with envInt above.
func envBool(key string, fallback bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return fallback
	}
	return value
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// ParseTrustedProxies checks every KUBEMG_TRUSTED_PROXIES entry is an IP or a
// CIDR. It is checked at boot rather than left to the router, which would
// otherwise have to choose between trusting nothing (and recording the proxy's
// address on every row without saying why) and failing on the first request.
func ParseTrustedProxies(entries []string) error {
	for _, entry := range entries {
		if net.ParseIP(entry) != nil {
			continue
		}
		if _, _, err := net.ParseCIDR(entry); err != nil {
			return fmt.Errorf("KUBEMG_TRUSTED_PROXIES: %q is neither an IP address nor a CIDR", entry)
		}
	}
	return nil
}

// ParseAgentURL checks KUBEMG_AGENT_URL is an address an agent can dial. It is
// checked at boot because the value lands verbatim in every install package, and
// a bad one surfaces only as agents that never connect.
func ParseAgentURL(raw string) error {
	if raw == "" {
		return nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("KUBEMG_AGENT_URL: %q is not an absolute http:// or https:// address", raw)
	}
	return nil
}

// envList reads a comma-separated environment variable.
func envList(key string, fallback []string) []string {
	raw := os.Getenv(key)
	if strings.TrimSpace(raw) == "" {
		return fallback
	}

	out := make([]string, 0, strings.Count(raw, ",")+1)
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	if len(out) == 0 {
		return fallback
	}
	return out
}

// envInt reads a positive integer. A value that is not one at all falls back
// rather than failing the boot: a typo in a retention window should not stop
// the platform from starting.
func envInt(key string, fallback int) int {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || value <= 0 {
		return fallback
	}
	return value
}

func envDuration(key string, fallback time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	if d, err := time.ParseDuration(v); err == nil {
		return d
	}
	if secs, err := strconv.Atoi(v); err == nil {
		return time.Duration(secs) * time.Second
	}
	return fallback
}
