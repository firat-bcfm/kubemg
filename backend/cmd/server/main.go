package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/kubemg/kubemg/backend/pkg/api"
	"github.com/kubemg/kubemg/backend/pkg/auditforward"
	"github.com/kubemg/kubemg/backend/pkg/auditpolicy"
	"github.com/kubemg/kubemg/backend/pkg/auth"
	"github.com/kubemg/kubemg/backend/pkg/bastion"
	"github.com/kubemg/kubemg/backend/pkg/certs"
	"github.com/kubemg/kubemg/backend/pkg/config"
	"github.com/kubemg/kubemg/backend/pkg/credentials"
	"github.com/kubemg/kubemg/backend/pkg/db"
	"github.com/kubemg/kubemg/backend/pkg/guardrails"
	"github.com/kubemg/kubemg/backend/pkg/jit"
	"github.com/kubemg/kubemg/backend/pkg/k8s"
	"github.com/kubemg/kubemg/backend/pkg/metrics"
	"github.com/kubemg/kubemg/backend/pkg/observability"
	"github.com/kubemg/kubemg/backend/pkg/secretbox"
	"github.com/kubemg/kubemg/backend/pkg/terminal"
	"github.com/kubemg/kubemg/backend/pkg/webui"
)

// version is stamped at build time (`-ldflags "-X main.version=..."`) and is
// "dev" in every build that was not cut by the release pipeline. It is logged
// at boot because the first question about a bastion nobody can reach is which
// build is running, and an image tag is what somebody *meant* to deploy.
var version = "dev"

func main() {
	cfg := config.Load()
	if err := config.ParseTrustedProxies(cfg.TrustedProxies); err != nil {
		log.Fatalf("refusing to start: %v", err)
	}
	if err := config.ParseAgentURL(cfg.AgentURL); err != nil {
		log.Fatalf("refusing to start: %v", err)
	}
	tunnelLimit, err := bastion.ParseTunnelResponseLimit(cfg.TunnelMaxResponseBytes)
	if err != nil {
		log.Fatalf("refusing to start: %v", err)
	}
	// The metrics listener binds long before the API does, so a metrics address
	// that collides with the API's wins the port, and the API dies afterwards
	// with "address already in use" — an error that names neither variable.
	// Refuse it here, before either listener starts.
	if sameListener(cfg.ListenAddr, cfg.MetricsAddr) {
		log.Fatalf(
			"refusing to start: KUBEMG_METRICS_ADDR (%s) and KUBEMG_LISTEN_ADDR (%s) bind the same port "+
				"on an overlapping interface. Give the metrics listener a port of its own, e.g. 127.0.0.1:9090",
			cfg.MetricsAddr, cfg.ListenAddr,
		)
	}
	// The agent listener is the same collision a third way round.
	for name, addr := range map[string]string{"KUBEMG_LISTEN_ADDR": cfg.ListenAddr, "KUBEMG_METRICS_ADDR": cfg.MetricsAddr} {
		if sameListener(addr, cfg.AgentListenAddr) {
			log.Fatalf(
				"refusing to start: KUBEMG_AGENT_LISTEN_ADDR (%s) and %s (%s) bind the same port "+
					"on an overlapping interface. Give the agent listener a port of its own, e.g. :8444",
				cfg.AgentListenAddr, name, addr,
			)
		}
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	applyMemoryLimit(logger)

	// The credential key is settled before the database is touched: a key that
	// is set but malformed is an operator who believes the credentials are
	// encrypted, and a server that quietly stored them in the clear instead
	// would be worse than one that refuses to start.
	secretKey, err := secretbox.ParseRotating(cfg.SecretKey, cfg.SecretKeyPrevious)
	if err != nil {
		log.Fatalf("KUBEMG_SECRET_KEY is unusable: %v", err)
	}
	db.UseSecretBox(secretKey)

	gdb, err := db.Open(cfg.DB)
	if err != nil {
		log.Fatalf("database connection failed: %v", err)
	}
	if err := db.Migrate(gdb); err != nil {
		log.Fatalf("database migration failed: %v", err)
	}
	if err := sealStoredSecrets(context.Background(), gdb, secretKey, logger); err != nil {
		log.Fatalf("%v", err)
	}

	var met *metrics.Metrics
	if cfg.MetricsAddr != "" {
		met = metrics.Default()
		met.RegisterBuildInfo(version)
		met.RegisterGORMCallbacks(gdb)
		go func() {
			mux := http.NewServeMux()
			mux.Handle("/metrics", met.Handler())
			// Warned rather than refused, unlike a plaintext API bind: the
			// endpoint carries no credential, and plaintext scraping is how
			// Prometheus works. It is still said once, because nothing else in
			// front of this listener will restrict it.
			if metricsReachableOffHost(cfg.MetricsAddr) {
				logger.Warn("serving prometheus metrics on a listener reachable from beyond this machine",
					slog.String("addr", cfg.MetricsAddr),
					slog.String("note", "plaintext and unauthenticated: restrict it to the scraper at the network layer"),
				)
			} else {
				logger.Info("serving prometheus metrics", slog.String("addr", cfg.MetricsAddr))
			}
			if err := newMetricsServer(cfg.MetricsAddr, mux).ListenAndServe(); err != nil {
				logger.Error("metrics listener exited", slog.String("error", err.Error()))
			}
		}()
	}

	store := db.NewStore(gdb)

	// Everything from here to the router is what makes an install possible with
	// no configuration at all: the signing key, the first administrator and the
	// question of whether this database has ever been set up. All three used to
	// be an operator's problem before the first boot; the console now asks for
	// what it genuinely needs and the server supplies the rest.
	boot := context.Background()

	signingKey, err := resolveSigningKey(boot, store, cfg, logger)
	if err != nil {
		log.Fatalf("signing key setup failed: %v", err)
	}

	seeded, err := seedAdmin(boot, store, cfg)
	if err != nil {
		log.Fatalf("admin bootstrap failed: %v", err)
	}
	reportUnsafeUsernames(boot, store, logger)
	// Whether this database has ever been offered the wizard — which is not the
	// same question as whether it has users. See api.ResolveSetupStamp.
	if err := api.ResolveSetupStamp(boot, store, seeded, 0); err != nil {
		log.Fatalf("setup state could not be recorded: %v", err)
	}

	clusters := k8s.NewManager()

	// The bastion and the proxy share one connection pool: the tunnel listener
	// fills it, the proxy draws from it, and the API reads it to report which
	// clusters have an agent attached.
	gateway := bastion.NewServer(bastion.ServerOptions{Store: store, Logger: logger, MaxResponseBytes: tunnelLimit})

	// Which verbs reach the audit table and whether shells are recorded are
	// runtime settings, and both are read on the gateway's hot path. The policy is
	// the handoff: the HTTP layer resolves it from the database and publishes it
	// here, the gateway reads it lock-free. It starts out recording everything, so
	// a server that has not read its settings yet keeps a complete trail.
	policy := auditpolicy.New()

	// The command guardrails follow the same handoff, and for the same reason:
	// the rules live in the database and the decision is taken on the gateway's
	// hot path. It starts out empty, so a server that has not read its rules yet
	// refuses nothing — a guardrail failing open is a policy that did not apply,
	// while one failing closed would be a fleet nobody can reach.
	guard := guardrails.New()

	// And the register of issued kubeconfigs, by the same handoff. It starts out
	// knowing of no revocation, which is the direction that has to be safe: an
	// unread register means "nothing is known to be withdrawn", never "refuse
	// every credential" — a blip that locks a fleet out of kubectl is worse than
	// one that briefly honours a file which is expiring on its own clock anyway.
	issued := credentials.New()

	// The trail goes two places on purpose: structured logs are what a SIEM
	// already tails, and the table is what the audit page queries. Persisting
	// is asynchronous so a slow database never becomes a slow kubectl. The verb
	// selection applies to the table only — see StoreAuditor.
	auditStore := bastion.NewStoreAuditor(store, logger, policy)
	// A drop is logged either way; with metrics on it is also counted where an
	// alert can see it, since a trail with holes in it otherwise looks exactly
	// like a quiet afternoon. Both calls are no-ops with metrics off.
	auditStore.OnDrop(met.AuditDropHook(metrics.SinkStore))
	met.ObserveAuditQueue(metrics.SinkStore, auditStore.QueueLen)
	auditCtx, stopAudit := context.WithCancel(context.Background())
	go auditStore.Run(auditCtx)

	// Alarms are the third consumer of the same records, and the only one that
	// pushes: a refused action or an OOMKilled pod goes to whoever has to know
	// now. It is started unconditionally because it costs nothing until a rule
	// exists — with none configured, Observe returns immediately and nothing polls.
	alarms := observability.NewDispatcher(observability.DispatcherOptions{
		Store:  store,
		Logger: logger,
		Origin: cfg.PublicURL,
	})
	go alarms.Run(auditCtx)

	// Interactive sessions are recorded for replay when a directory is
	// configured. A recorder that cannot be prepared leaves recording off rather
	// than stopping the server: an unmountable volume must not take the console
	// down with it, and the gap is loud in the log and visible in the UI, which
	// says whether this server is recording at all.
	recorder, recording := resolveRecorder(cfg, store, logger)

	// And the shipper, which is the only consumer that pushes the *complete*
	// trail: a SIEM that cannot reach into this container's log stream gets the
	// records sent to it instead. Like the dispatcher it costs nothing until a
	// destination exists — with none configured, Record returns on an atomic
	// read and nothing dials.
	//
	// The verb selection is deliberately not handed to it. Narrowing the
	// queryable table is a storage decision; narrowing what leaves for a SIEM
	// would be an audit decision, and the structured log does not make it either.
	forwarder := auditforward.New(auditforward.Options{
		Store:  store,
		Logger: logger,
		OnDrop: met.AuditDropHook(metrics.SinkForward),
	})
	met.ObserveAuditQueue(metrics.SinkForward, forwarder.QueueLen)
	go forwarder.Run(auditCtx)

	// One auditor, two consumers: the proxy records what it forwarded to a
	// cluster, and the API records the one thing it does that is more sensitive
	// than most of that — serving somebody a recording of a production shell.
	auditor := bastion.NewMultiAuditor(
		bastion.NewAuditor(logger),
		auditStore,
		api.NewAlarmAuditor(alarms),
		forwarder,
	)
	// The tunnel listener writes records of its own — an agent being displaced
	// by a newer connection — and re-checks every live tunnel's credential, so a
	// token rotated on another replica stops working here too.
	gateway.UseAuditor(auditor)
	go gateway.RunCredentialSweep(auditCtx)

	// The second-factor break-glass runs once the trail can record it, so the
	// reset is never an act with no record.
	api.ResetMFAAtBoot(boot, store, auditor, cfg.MFAResetUsername, logger)

	// Just-in-time elevated access. It shares the audit writer with the proxy, so
	// "who was given production and why" lands in the same trail as the calls they
	// then made; its approval notices go out through the alarm dispatcher, which is
	// where the Slack and Teams destinations already are; and the tokens in those
	// notices are signed with the server's own signing key, since a second secret
	// to configure would be a second secret to leave unset.
	access := jit.New(jit.Options{
		Store:          store,
		Auditor:        auditor,
		Notify:         alarms,
		CallbackSecret: []byte(signingKey),
		ConsoleURL:     cfg.PublicURL,
		Logger:         logger,
	})

	// Published from the settings by the router; the default budget is in
	// force from the first call, before the first publish lands.
	rateLimit := bastion.NewRateLimiter(bastion.RateLimit{})
	rateLimit.OnThrottle(met.ProxyThrottleHook())

	proxy := bastion.NewProxy(bastion.ProxyOptions{
		Store:          store,
		Registry:       gateway.Registry(),
		Auditor:        auditor,
		Recorder:       recorder,
		Policy:         policy,
		Guard:          guard,
		Credentials:    issued,
		RateLimit:      rateLimit,
		AllowedOrigins: cfg.AllowedOrigins,
		PublicURL:      cfg.PublicURL,
		// Republished from the settings by the router; the boot value guards
		// the namespace from the first call.
		AgentNamespaces: []string{cfg.AgentNamespace},
	})

	// TLS is resolved before the router is built: an agent's install package
	// has to carry whatever certificate this server will actually present, and
	// that is only known once the material exists on disk.
	tlsMaterial, err := resolveTLS(boot, cfg, store, logger)
	if err != nil {
		log.Fatalf("tls setup failed: %v", err)
	}

	// WebSocket tickets live in the database, not in this process: the ticket
	// is minted by one request and redeemed by the next, and behind a load
	// balancer the two need not reach the same replica.
	tokens := auth.NewManager(signingKey, cfg.JWTTTL)
	tokens.UseWSTicketStore(store)

	router := api.NewRouter(api.Options{
		Store:                store,
		JWT:                  tokens,
		Tokens:               clusters,
		Health:               clusters,
		SANamespace:          cfg.SANamespace,
		AllowedOrigins:       cfg.AllowedOrigins,
		TrustedProxies:       cfg.TrustedProxies,
		Bastion:              gateway,
		Proxy:                proxy,
		PublicURL:            cfg.PublicURL,
		AgentURL:             cfg.AgentURL,
		AgentImage:           cfg.AgentImage,
		AgentNamespace:       cfg.AgentNamespace,
		AgentImagePullSecret: cfg.AgentImagePullSecret,
		ShellImage:           cfg.Shell.Image,
		ShellEnabled:         cfg.Shell.Enabled,
		DebugImage:           cfg.DebugImage,
		BastionCA:            tlsMaterial.agentCA,
		// What the console's footer names this install as. See api.Options.Version.
		Version: version,
		Metrics: met,
		// Housekeeping shares the audit writer's lifetime: both are background
		// work that has to stop when the process is winding down.
		AuditRetentionDays: cfg.AuditRetentionDays,
		ReadCacheTTL:       cfg.ReadCacheTTL,
		EventCacheTTL:      cfg.EventCacheTTL,
		EventScanLimit:     cfg.EventScanLimit,
		RecordingDir:       recording.dir,
		CLIDir:             cfg.CLIDir,
		RecordingKey:       recording.key,
		RecordingInput:     recording.input,
		Auditor:            auditor,
		AuditPolicy:        policy,
		RateLimit:          rateLimit,
		Guardrails:         guard,
		Credentials:        issued,
		Alarms:             alarms,
		Forwarder:          forwarder,
		JIT:                access,
		JITCallbackSecret:  []byte(signingKey),
		// What this install was started with, for the setup wizard to report
		// rather than pretend to own. See api.Deployment.
		Deployment: api.Deployment{
			SigningKeyFromEnv: strings.TrimSpace(cfg.JWTSecret) != "",
			SecretKeySet:      secretKey.Enabled(),
			SecretKeyRotating: secretKey.Rotating(),
			TLSEnabled:        cfg.TLS.Enabled,
			TLSSelfSigned:     tlsMaterial.selfSigned,
			TLSCertFile:       tlsMaterial.certFile,
			TLSSuppliedDir:    tlsMaterial.suppliedDir,
			TLSSupplied:       tlsMaterial.supplied,
			AgentCABundleSet:  strings.TrimSpace(cfg.TLS.AgentCABundle) != "",
			AgentListenAddr:   cfg.AgentListenAddr,
			MFAResetArmed:     strings.TrimSpace(cfg.MFAResetUsername) != "",
		},
		Background: auditCtx,
		Logger:     logger,
	})

	// The console is served from the same origin as the API it calls, which is
	// what makes a production install need no CORS configuration at all. It is
	// mounted after every API route because it answers on NoRoute: it can only
	// ever be reached by a path the API did not claim. A binary built without a
	// frontend build — the dev stack, where Vite serves the console — has none
	// embedded, and this is a no-op that says so.
	webui.Mount(router, logger)

	// Both listeners are under one stop, and both are added before either serves.
	serving := newListeners(api.AgentTunnelPath)
	server := serving.add(newHTTPServer(cfg.ListenAddr, router.Handler()))
	// What is still only in memory when the process is told to stop: up to two
	// seconds of audit records, more when the database or a forwarder is behind.
	drain := func() {
		logger.Info("stopping")
		serving.stop(requestGrace, streamGrace, logger)
		if flush(stopAudit, flushGrace, logger, auditStore.Wait, forwarder.Wait, alarms.Wait) {
			logger.Info("stopped")
		}
	}

	if cfg.AgentListenAddr != "" {
		// Refused before either listener starts, for the same reason the main
		// listener's plaintext bind is: the agent endpoint is the one meant to be
		// reachable from outside.
		if !cfg.TLS.Enabled && !isLoopbackAddr(cfg.AgentListenAddr) && !cfg.AllowInsecureBind {
			log.Fatalf(
				"refusing to serve the agent endpoint as plaintext HTTP on %s: it is reachable from more than "+
					"this machine. Set KUBEMG_TLS_ENABLED=true, or KUBEMG_ALLOW_INSECURE=true when a proxy in "+
					"front terminates TLS",
				cfg.AgentListenAddr,
			)
		}
		agentServer := serving.add(newHTTPServer(cfg.AgentListenAddr, api.AgentListenerHandler(router.Handler())))
		go serveAgentListener(cfg, agentServer, tlsMaterial, logger)
	}

	if cfg.TLS.Enabled {
		logger.Info("serving https",
			slog.String("version", version),
			slog.String("addr", cfg.ListenAddr),
			slog.String("certificate", tlsMaterial.certFile),
		)
		serve := func() error {
			return serveTLS(server, tlsMaterial.certFile, tlsMaterial.keyFile, logger)
		}
		if err := serveUntilStopped(serve, drain); err != nil {
			log.Fatalf("server exited: %v", err)
		}
		return
	}

	// Plaintext still starts on a loopback bind, because the console works over
	// it and a dev stack should not need certificates to run on one machine.
	// A listener reachable from anywhere else is a different question: nothing
	// stops an operator exposing this directly, and every session JWT would
	// transit unencrypted and replayable by an on-path attacker. Refuse it
	// rather than let it scroll past as a warning.
	if !isLoopbackAddr(cfg.ListenAddr) && !cfg.AllowInsecureBind {
		log.Fatalf(
			"refusing to serve plaintext HTTP on %s: it is reachable from more than this machine, "+
				"and every session JWT would transit unencrypted. Set KUBEMG_TLS_ENABLED=true, "+
				"bind KUBEMG_LISTEN_ADDR to loopback (e.g. 127.0.0.1:8080), "+
				"or set KUBEMG_ALLOW_INSECURE=true to start anyway",
			cfg.ListenAddr,
		)
	}

	// kubectl is the part plaintext breaks: client-go refuses to send a bearer
	// token over http — unless something in front terminates TLS, which is what
	// an https public URL over a plaintext listener means (the Helm chart's edge
	// mode). Say which it is once at boot: a warning that kubectl will not work
	// is false behind an ingress, and an operator learns to ignore the log line
	// that was right the other time.
	if behindTLSProxy(cfg.PublicURL) {
		logger.Info("serving plain http behind a TLS-terminating proxy",
			slog.String("version", version),
			slog.String("addr", cfg.ListenAddr),
			slog.String("public_url", cfg.PublicURL),
			slog.String("note", "agents verify the proxy's certificate; set KUBEMG_AGENT_CA_BUNDLE if a private CA issued it"),
		)
	} else {
		logger.Warn("serving http without TLS; generated kubeconfigs and kubectl exec will not work",
			slog.String("version", version),
			slog.String("addr", cfg.ListenAddr),
			slog.String("fix", "set KUBEMG_TLS_ENABLED=true"),
		)
	}
	if err := serveUntilStopped(server.ListenAndServe, drain); err != nil {
		log.Fatalf("server exited: %v", err)
	}
}

// sealStoredSecrets checks every stored credential against the configured key
// and encrypts, in place, whatever is still in the clear. It refuses to let the
// server start over ciphertext it cannot open — encrypted under another key, or
// with the key removed — because every path past this point would otherwise
// fail one credential at a time, far from the cause.
func sealStoredSecrets(ctx context.Context, gdb *gorm.DB, box *secretbox.Box, logger *slog.Logger) error {
	report, err := db.MigrateSecrets(ctx, db.NewSecretRows(gdb), box)
	if err != nil {
		if errors.Is(err, db.ErrSecretKeyMismatch) {
			return fmt.Errorf("refusing to start: %v. The database holds credentials encrypted under a "+
				"KUBEMG_SECRET_KEY this server does not have. Restore the key the database was "+
				"encrypted with; a different or missing key cannot read them, and nothing here will "+
				"treat ciphertext as a credential. To move to a new key, set the old one as "+
				"KUBEMG_SECRET_KEY_PREVIOUS for one boot", err)
		}
		return fmt.Errorf("stored credential migration failed: %v", err)
	}
	if !box.Enabled() {
		// Loud, once, at boot: a copy of this database is the signing key for every
		// session and the tunnel credential of every agent.
		logger.Warn("credentials are stored in the database unencrypted; "+
			"a copy of the database is the session signing key and every agent's tunnel credential",
			slog.Int("plaintext_values", report.Plaintext),
			slog.String("fix", "set KUBEMG_SECRET_KEY (openssl rand -base64 32) and keep it with your backups, not in them"))
		return nil
	}
	logger.Info("stored credentials are encrypted at rest",
		slog.Int("encrypted_now", report.Sealed),
		slog.Int("already_encrypted", report.Encrypted))
	if box.Rotating() {
		// Every value the previous key opened has been re-sealed by now, so it
		// is no longer needed by anything this database holds — only by backups
		// taken before this boot, which is where it belongs.
		logger.Warn("rotated stored credentials to the new KUBEMG_SECRET_KEY; "+
			"remove KUBEMG_SECRET_KEY_PREVIOUS and keep it only with the backups taken before this boot",
			slog.Int("rotated", report.Rotated))
	}
	return nil
}

// serveAgentListener runs the agent listener: the tunnel and the install
// downloads on a port of their own, so the main listener, and with it the
// console, sign-in and API, can stay on an internal address. It terminates TLS
// with the main listener's certificate, which every agent already pins.
func serveAgentListener(cfg config.Config, server *http.Server, material tlsMaterial, logger *slog.Logger) {
	if cfg.TLS.Enabled {
		logger.Info("serving the agent endpoint over https", slog.String("addr", cfg.AgentListenAddr))
		if err := serveTLS(server, material.certFile, material.keyFile, logger); !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("agent listener exited: %v", err)
		}
		return
	}
	logger.Info("serving the agent endpoint over http", slog.String("addr", cfg.AgentListenAddr))
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("agent listener exited: %v", err)
	}
}

// urlHost is the host of an address, or empty for none.
func urlHost(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

// headerTimeout bounds how long a client may take to send its request headers.
// It is the only deadline the API listener sets: a read or write timeout would
// apply to the whole request, and this server holds exec sessions, `logs -f`,
// watches and the agent tunnel open for hours. Without it, a client that
// trickles a header a byte at a time holds a connection forever, and enough of
// them exhaust the listener — the Slowloris shape, which gin.Engine.Run and
// http.ListenAndServe both leave open.
const headerTimeout = 10 * time.Second

// newHTTPServer is the base of every listener this binary opens: the API (TLS
// or not) and the metrics port.
func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: headerTimeout}
}

// serveTLS starts srv over TLS, picking up a renewed certificate without a
// restart. A pair that cannot be loaded at boot is still refused.
func serveTLS(srv *http.Server, certFile, keyFile string, logger *slog.Logger) error {
	reloader, err := certs.NewReloader(certFile, keyFile, logger)
	if err != nil {
		return err
	}
	srv.TLSConfig = &tls.Config{GetCertificate: reloader.GetCertificate}
	// Empty strings: the certificate comes from TLSConfig.GetCertificate.
	return srv.ListenAndServeTLS("", "")
}

// The metrics listener can bound the whole request where the API cannot: a
// scrape is one short GET with nothing streamed, so there is no session for a
// deadline to cut off. The write bound sits well above Prometheus' own 10s
// default scrape timeout, and the idle bound above its 1m default interval,
// so a scraper keeps one connection across scrapes.
const (
	metricsReadTimeout  = 10 * time.Second
	metricsWriteTimeout = 30 * time.Second
	metricsIdleTimeout  = 2 * time.Minute
)

// newMetricsServer is the metrics listener: newHTTPServer, with the
// whole-request deadlines the API listener has to go without.
func newMetricsServer(addr string, handler http.Handler) *http.Server {
	srv := newHTTPServer(addr, handler)
	srv.ReadTimeout = metricsReadTimeout
	srv.WriteTimeout = metricsWriteTimeout
	srv.IdleTimeout = metricsIdleTimeout
	return srv
}

// isLoopbackAddr reports whether a listen address (as passed to
// http.Server.ListenAndServe — host:port, or :port for every interface) can
// only ever be reached from this machine. An empty host binds every
// interface, which is the opposite of loopback-only.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// metricsReachableOffHost reports whether the metrics listener is worth a
// warning at boot: anything isLoopbackAddr would not call loopback-only.
func metricsReachableOffHost(addr string) bool {
	return !isLoopbackAddr(addr)
}

// sameListener reports whether the metrics address would compete with the API
// for the same socket: the same port on an overlapping interface. An empty
// metrics address is the endpoint switched off, and port 0 asks the kernel for
// a free port each time, so neither collides with anything.
//
// A wildcard host — empty, 0.0.0.0 or :: — is read as covering every address.
// That is the safe reading: being wrong one way costs picking another port,
// being wrong the other way is the failure this exists to name. Two different
// hostnames are not resolved, because that would make the boot depend on DNS;
// they are taken as distinct, and if they do name one address the bind itself
// still fails.
func sameListener(listen, metrics string) bool {
	if listen == "" || metrics == "" {
		return false
	}
	listenHost, listenPort, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	metricsHost, metricsPort, err := net.SplitHostPort(metrics)
	if err != nil {
		return false
	}

	lp, err := net.LookupPort("tcp", listenPort)
	if err != nil {
		return false
	}
	mp, err := net.LookupPort("tcp", metricsPort)
	if err != nil {
		return false
	}
	if lp != mp || lp == 0 {
		return false
	}
	return hostsOverlap(listenHost, metricsHost)
}

// hostsOverlap reports whether two listen hosts could bind the same address.
func hostsOverlap(a, b string) bool {
	if isWildcardHost(a) || isWildcardHost(b) || strings.EqualFold(a, b) {
		return true
	}
	ipA, ipB := net.ParseIP(a), net.ParseIP(b)
	if ipA != nil && ipB != nil {
		return ipA.Equal(ipB)
	}
	// localhost is bound as a loopback address, so it meets a literal one.
	if strings.EqualFold(a, "localhost") {
		return ipB != nil && ipB.IsLoopback()
	}
	if strings.EqualFold(b, "localhost") {
		return ipA != nil && ipA.IsLoopback()
	}
	return false
}

// isWildcardHost reports whether a listen host binds every interface.
func isWildcardHost(host string) bool {
	if host == "" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsUnspecified()
}

// recordingSetup is what the HTTP layer needs to serve recordings back: where
// they are, the key they were written with, and whether keystrokes are part of
// them. All three are zero when recording is off, which is what the replay routes
// report rather than answering with a file path nothing wrote.
type recordingSetup struct {
	dir   string
	key   []byte
	input bool
}

// resolveRecorder prepares terminal session recording, returning the recorder the
// proxy tees sessions into alongside that setup.
//
// A misconfigured key stops recording rather than silently writing recordings in
// the clear: an operator who set a key believes the files are encrypted, and a
// server that quietly disagreed with them would be worse than one that says so.
// A *missing* key is different — it is the documented default and the state every
// install before this upgrade is in — so it warns loudly and carries on.
func resolveRecorder(
	cfg config.Config, store *db.Store, logger *slog.Logger,
) (bastion.SessionRecorder, recordingSetup) {
	if !cfg.SessionRecording.Enabled {
		logger.Info("terminal session recording is off",
			slog.String("enable", "KUBEMG_SESSION_RECORDING_ENABLED=true"))
		return nil, recordingSetup{}
	}

	key, err := terminal.ParseKey(cfg.SessionRecording.Key)
	if err != nil {
		logger.Error("terminal session recording is enabled but the recording key is unusable; "+
			"sessions will be audited but not recorded",
			slog.String("error", err.Error()))
		return nil, recordingSetup{}
	}

	recorder, err := terminal.NewRecorder(terminal.Options{
		Dir:       cfg.SessionRecording.Dir,
		Sessions:  store,
		MaxBytes:  cfg.SessionRecording.MaxBytes,
		Key:       key,
		OmitInput: !cfg.SessionRecording.Input,
		Logger:    logger,
	})
	if err != nil {
		logger.Error("terminal session recording is enabled but could not be started; "+
			"sessions will be audited but not recorded",
			slog.String("directory", cfg.SessionRecording.Dir),
			slog.String("error", err.Error()))
		return nil, recordingSetup{}
	}

	if !recorder.Encrypting() {
		// Loud, once, at boot: this is the difference between a stolen volume
		// snapshot being an inconvenience and it being every password anyone
		// typed into a production shell.
		logger.Warn("session recordings are being written unencrypted; "+
			"they hold production shell output and keystrokes",
			slog.String("fix", "set KUBEMG_SESSION_RECORDING_KEY (openssl rand -base64 32)"),
			slog.String("directory", recorder.Dir()))
	}

	logger.Info("recording interactive sessions for replay",
		slog.String("directory", recorder.Dir()),
		slog.Bool("encrypted", recorder.Encrypting()),
		slog.Bool("keystrokes", recorder.RecordingInput()))
	return recorder, recordingSetup{
		dir:   recorder.Dir(),
		key:   recorder.Key(),
		input: recorder.RecordingInput(),
	}
}

// behindTLSProxy reports whether a plaintext listener is reached over https:
// the public URL is what agents, browsers and kubectl dial, so an https one in
// front of a plaintext process means a proxy terminates TLS for it.
func behindTLSProxy(publicURL string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(publicURL)), "https://")
}

// tlsMaterial is what the rest of the process needs to know about TLS: the
// certificate an agent must trust, if it is not one the public CAs cover.
type tlsMaterial struct {
	agentCA string
	// selfSigned reports that the certificate this process serves vouches for
	// itself. The setup wizard says so, because replacing it later means
	// re-issuing the install package for every cluster that pinned it.
	selfSigned bool
	// certFile and keyFile are what the listener actually serves, which is not
	// always what the configuration named: a certificate found in the supplied
	// directory wins over both the generated pair and the configured paths.
	certFile string
	keyFile  string
	// supplied reports that the pair came from that directory rather than from
	// this process, and suppliedDir names it either way — a check that tells an
	// operator where to put a certificate is worth more than one that tells them
	// they have not.
	supplied    bool
	suppliedDir string
}

// resolveTLS provisions the listener's certificate and decides what agents are
// told to trust. With TLS off it does nothing beyond an explicit CA bundle; with
// TLS on it serves a certificate an operator dropped into the supplied
// directory, or the files they configured, and mints a self-signed pair when
// there is neither — so a first boot serves HTTPS rather than refusing to start
// on a file nobody has been asked for yet.
//
// A minted pair is kept in pairs as well as on disk (certs.EnsureKept), so a
// lost volume restores the certificate agents pinned instead of minting a new
// one. A nil pairs is the disk alone.
func resolveTLS(ctx context.Context, cfg config.Config, pairs certs.PairStore, logger *slog.Logger) (tlsMaterial, error) {
	out := tlsMaterial{
		certFile:    cfg.TLS.CertFile,
		keyFile:     cfg.TLS.KeyFile,
		suppliedDir: cfg.TLS.SuppliedDir,
	}

	// An explicit bundle wins over anything inferred, and is read whether or
	// not this process terminates TLS: behind an ingress the certificate agents
	// verify is the ingress's, which nothing here can see. An internal
	// corporate PKI is the case that matters — it is not self-signed, so no
	// amount of inspecting our own certificate would reveal that agents need it.
	bundle := strings.TrimSpace(cfg.TLS.AgentCABundle)
	if bundle != "" {
		pemBytes, err := certs.LoadBundle(bundle)
		if err != nil {
			return tlsMaterial{}, err
		}
		logger.Info("pinning an operator-supplied CA bundle into agent install packages",
			slog.String("bundle", bundle))
		out.agentCA = string(pemBytes)
	}

	if !cfg.TLS.Enabled {
		return out, nil
	}

	// The supplied directory is read first, and a pair in it wins. On a first
	// boot that is the only certificate there is; on every boot after one, the
	// generated pair also exists — and letting it win would mean an operator who
	// dropped a real certificate in place watched the self-signed one keep
	// serving, with nothing saying why.
	material, supplied, err := certs.Supplied(cfg.TLS.SuppliedDir)
	if err != nil {
		return tlsMaterial{}, err
	}
	if supplied {
		out.certFile, out.keyFile, out.supplied = material.CertFile, material.KeyFile, true
		logger.Info("serving the certificate found in the supplied directory",
			slog.String("directory", cfg.TLS.SuppliedDir),
			slog.String("certificate", material.CertFile))
	} else {
		// Refused before Ensure rather than on its answer: Ensure writes the pair
		// it reports as generated, so refusing afterwards would leave a
		// self-signed certificate on disk that the next boot finds, honours, and
		// pins into every agent package — with the setting that forbade it still
		// off.
		//
		// The stored copy is not consulted with self-signing off either: what it
		// holds is a pair this process minted, which is what that setting forbids.
		// Agents verify the name they dial, so a separate agent URL's host goes
		// on the certificate beside the public one.
		extra := cfg.TLS.Hosts
		if host := urlHost(cfg.AgentURL); host != "" {
			extra = append(slices.Clone(extra), host)
		}
		hosts := certs.HostsFor(cfg.PublicURL, extra)
		if !cfg.TLS.SelfSigned {
			has, err := certs.HasPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
			if err != nil {
				return tlsMaterial{}, err
			}
			if !has {
				return tlsMaterial{}, fmt.Errorf(
					"no certificate in %s or at %s, and KUBEMG_TLS_SELF_SIGNED is off",
					cfg.TLS.SuppliedDir, cfg.TLS.CertFile)
			}
			material, err = certs.Ensure(cfg.TLS.CertFile, cfg.TLS.KeyFile, hosts)
		} else {
			material, err = certs.EnsureKept(ctx, cfg.TLS.CertFile, cfg.TLS.KeyFile, hosts, pairs)
		}
		if err != nil {
			return tlsMaterial{}, err
		}
		switch {
		case material.Generated:
			logger.Warn("generated a self-signed certificate; replace it before this is a real deployment",
				slog.String("certificate", cfg.TLS.CertFile),
				slog.String("replace_by", "putting tls.crt and tls.key in "+cfg.TLS.SuppliedDir),
				slog.Any("hosts", hosts),
			)
		case material.Restored:
			logger.Info("restored the self-signed certificate from the database",
				slog.String("certificate", cfg.TLS.CertFile),
				slog.String("note", "the disk had no copy; this is the certificate installed agents pinned"))
		case material.Kept:
			logger.Info("kept a copy of the self-signed certificate in the database",
				slog.String("certificate", cfg.TLS.CertFile),
				slog.String("note", "a lost volume now restores it instead of minting a new one"))
		}
	}

	// The CA is pinned into agent install packages only when it is self-signed —
	// including a self-signed certificate the operator supplied themselves, since
	// agents have no other way to verify one. Shipping a publicly-trusted
	// certificate to every agent would pin KubeMG to that one certificate, so
	// renewing it would strand the whole fleet.
	if certs.SelfSigned(material.CertPEM) {
		out.selfSigned = true
		if bundle == "" {
			out.agentCA = string(material.CertPEM)
		}
	}
	return out, nil
}

// resolveSigningKey settles the key that signs sessions, generated kubeconfigs
// and the JIT approval links.
//
// `JWT_SECRET` wins wherever it is set — a deployment already rotating it out of
// a secret manager is untouched. Where it is not, the server mints one and keeps
// it in the database, which is what lets an install come up having been told
// nothing at all. The alternative KubeMG shipped with until now was a literal
// default in the source, and a signing key everybody has is not a signing key.
//
// It is generated once and read forever after: minting a fresh one on every boot
// would invalidate every session and every kubeconfig on each restart.
func resolveSigningKey(
	ctx context.Context, store *db.Store, cfg config.Config, logger *slog.Logger,
) (string, error) {
	if key := strings.TrimSpace(cfg.JWTSecret); key != "" {
		logger.Info("signing sessions with the configured key", slog.String("source", "JWT_SECRET"))
		return key, nil
	}

	key, err := store.EnsureServerSecret(ctx, db.ServerSecretJWTSigningKey, func() (string, error) {
		return randomSecret(32)
	})
	if err != nil {
		return "", err
	}
	logger.Info("signing sessions with a server-generated key",
		slog.String("source", "database"),
		slog.String("note", "set JWT_SECRET to supply your own; it takes precedence"))
	return key, nil
}

// reportUnsafeUsernames names the accounts stored before usernames were
// checked whose name a colon or a control character now disqualifies. Each is
// harmless on the wire — the gateway prefixes every impersonated user — but an
// administrator should rename it, and nothing else would ever say so.
func reportUnsafeUsernames(ctx context.Context, store *db.Store, logger *slog.Logger) {
	names, err := store.UnsafeUsernames(ctx)
	if err != nil {
		logger.Warn("could not check stored usernames", slog.String("error", err.Error()))
		return
	}
	if len(names) == 0 {
		return
	}
	logger.Warn("accounts carry a username new accounts may no longer take; rename them in the user editor",
		slog.Any("usernames", names),
		slog.String("rule", "no ':' and no control characters"))
}

// seedAdmin creates the bootstrap admin account on a fresh database so the
// platform is reachable before any user exists. It reports whether it created
// one, which is how the caller tells a fresh install from an existing one.
//
// With no `KUBEMG_ADMIN_PASSWORD` it generates a password and prints it once,
// here, rather than seeding a fleet gateway with something guessable. That log
// line is the only place the password is ever readable — the console makes
// changing it the first step of setup, and after that it is a hash like any
// other.
func seedAdmin(ctx context.Context, store *db.Store, cfg config.Config) (bool, error) {
	count, err := store.CountUsers(ctx)
	if err != nil {
		return false, err
	}
	if count > 0 {
		return false, nil
	}

	password := strings.TrimSpace(cfg.AdminPassword)
	generated := password == ""
	if generated {
		if password, err = randomPassword(); err != nil {
			return false, err
		}
	}

	hash, err := auth.HashPassword(password)
	if err != nil {
		return false, err
	}
	admin := &db.User{
		Username:     cfg.AdminUsername,
		PasswordHash: hash,
		SystemRole:   db.SystemRoleSuperAdmin,
		IsActive:     true,
	}
	if err := store.CreateUser(ctx, admin); err != nil {
		return false, err
	}

	// Remember which account this is for as long as it still holds the password
	// seeded here. Setup refuses to finish while that is true, so a bastion
	// cannot end up configured, connected to production, and still reachable
	// with the password that scrolled past in a log.
	if err := store.PutSettings(ctx, map[string]string{
		db.SettingBootstrapAdminID: strconv.FormatUint(uint64(admin.ID), 10),
	}, admin.ID); err != nil {
		return false, err
	}

	if generated {
		// Deliberately on the plain logger and deliberately shouted: this is a
		// credential printed to stdout exactly once, and somebody has to see it
		// scroll past to be able to sign in at all.
		log.Printf("\n"+
			"  ┌───────────────────────────────────────────────────────────────┐\n"+
			"  │  KubeMG is not configured yet. Sign in to set it up:          │\n"+
			"  │                                                               │\n"+
			"  │    username: %-49s│\n"+
			"  │    password: %-49s│\n"+
			"  │                                                               │\n"+
			"  │  This password is shown once. Change it in the first step of  │\n"+
			"  │  setup; set KUBEMG_ADMIN_PASSWORD to choose your own instead. │\n"+
			"  └───────────────────────────────────────────────────────────────┘\n",
			cfg.AdminUsername, password)
	} else {
		log.Printf("bootstrap admin user %q created", cfg.AdminUsername)
	}
	return true, nil
}

// randomSecret returns n cryptographically random bytes, base64url-encoded so it
// survives an environment variable, a YAML file and a copy-paste unchanged.
func randomSecret(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// randomPassword returns a password a human has to type once. It is shorter than
// a signing key for that reason, and drawn from an alphabet with no character
// whose shape is ambiguous in a terminal font — a password nobody can transcribe
// is a bastion nobody can sign into.
func randomPassword() (string, error) {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	const length = 20

	// Rejection sampling rather than a modulo: 256 does not divide by 56, so
	// folding a byte would quietly favour the first 32 letters of the alphabet.
	// The ceiling is the largest multiple of the alphabet that fits in a byte.
	ceiling := byte(256 / len(alphabet) * len(alphabet))

	out := make([]byte, 0, length)
	buf := make([]byte, length)
	for len(out) < length {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b >= ceiling {
				continue
			}
			if out = append(out, alphabet[int(b)%len(alphabet)]); len(out) == length {
				break
			}
		}
	}
	return string(out), nil
}
