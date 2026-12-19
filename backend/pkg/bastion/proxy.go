package bastion

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kubemg/kubemg/backend/pkg/auditpolicy"
	"github.com/kubemg/kubemg/backend/pkg/auth"
	"github.com/kubemg/kubemg/backend/pkg/credentials"
	"github.com/kubemg/kubemg/backend/pkg/db"
	"github.com/kubemg/kubemg/backend/pkg/guardrails"
	"github.com/kubemg/kubemg/backend/pkg/kubeparams"
)

// GroupPrefix namespaces the Kubernetes groups KubeMG impersonates, so a
// cluster administrator can bind ClusterRoles to "kubemg:view" and friends
// without colliding with groups the cluster already uses.
const GroupPrefix = "kubemg:"

// GroupAllUsers is asserted on every proxied call, giving the cluster one
// subject to hang baseline access off.
const GroupAllUsers = GroupPrefix + "users"

// GroupReadOnly is asserted beside kubemg:view for a caller whose access is
// lowered to reading but who may see the whole cluster otherwise. The agent
// package binds it to reading nodes and storage, which view leaves out.
const GroupReadOnly = GroupPrefix + "readonly"

// UserPrefix namespaces the Kubernetes user a KubeMG account is impersonated
// as. It is Kubernetes' own `usernamePrefix` rule, for the same reason: a
// username is chosen by a person or an identity provider, and the agent may
// impersonate any user. Without it an account named
// `system:serviceaccount:kube-system:<something>` would be shown to the API
// server as that ServiceAccount and inherit every binding it holds.
//
// It sits under GroupPrefix but never collides with KubeMG's own fixed
// identities (`kubemg:shell-runner` and friends): those carry no `u:` segment,
// and no account name may contain a colon at all.
const UserPrefix = GroupPrefix + "u:"

// ImpersonationUser is the one place the Kubernetes identity for a caller is
// decided — the header, the audit row and the identity page all read it.
//
// A persisted account is always prefixed. The only unprefixed names are
// KubeMG's own service identities, which exist solely as unsaved rows (ID 0)
// built in code with a `kubemg:` name — a shape no stored account can take, so
// a username cannot talk its way into it.
func ImpersonationUser(user *db.User) string {
	if user.ID == 0 && strings.HasPrefix(user.Username, GroupPrefix) &&
		!strings.HasPrefix(user.Username, UserPrefix) {
		return user.Username
	}
	return UserPrefix + user.Username
}

// maxRequestBody caps what a client may push through the tunnel in one call.
const maxRequestBody = 8 << 20

// proxyTimeout bounds a single proxied call. Long-running verbs — watch, exec,
// port-forward — are streams and never reach this path, so nothing legitimate
// is waiting on it.
const proxyTimeout = 60 * time.Second

// hopByHopHeaders never survive a proxy hop; forwarding them corrupts the
// connection semantics on the far side.
var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// impersonationHeaders are stripped from anything a client sends. A client that
// could set these would choose its own identity on the target cluster, which
// would defeat the entire gateway.
var impersonationHeaders = []string{
	"Impersonate-User",
	"Impersonate-Group",
	"Impersonate-Uid",
	"Authorization",
}

// impersonateExtraPrefix is the family of `Impersonate-Extra-<key>` headers.
// The agent holds no `userextras` grant, so one arriving today fails closed at
// the API server — but that is a property of somebody else's manifest, and a
// client-chosen identity attribute has no business reaching it in the first
// place.
const impersonateExtraPrefix = "Impersonate-Extra-"

func isImpersonateExtra(name string) bool {
	return len(name) >= len(impersonateExtraPrefix) &&
		strings.EqualFold(name[:len(impersonateExtraPrefix)], impersonateExtraPrefix)
}

// discoveryPrefixes are the paths kubectl must reach before it can do anything
// at all. They are read-only and carry no namespace, so a namespace-scoped
// grant would otherwise lock a user out of their own clusters.
var discoveryPrefixes = []string{"/api", "/apis", "/version", "/openapi", "/.well-known"}

// ProxyStore is the persistence the proxy needs to decide who the caller is and
// what they may reach.
type ProxyStore interface {
	UserByID(ctx context.Context, id uint) (*db.User, error)
	ClusterByID(ctx context.Context, id uint) (*db.Cluster, error)
	AccessForUser(ctx context.Context, userID uint) (map[uint]db.UserClusterAccess, error)
	// ForgetAgentTeamGroup withdraws a team group's confirmation on a cluster,
	// for the one case where the cluster shows the confirmation was wrong. See
	// withdrawStaleGroup.
	ForgetAgentTeamGroup(ctx context.Context, clusterID uint, name string) (bool, error)
	// ForgetAgentReadOnlyGroup is the same for GroupReadOnly.
	ForgetAgentReadOnlyGroup(ctx context.Context, clusterID uint) (bool, error)
}

// Proxy replays a client's Kubernetes API calls down a cluster's agent tunnel
// under an impersonated identity. Nothing about the caller's own credentials
// reaches the target cluster: KubeMG authenticates as the agent's service
// account and *asserts* who it is acting for.
type Proxy struct {
	store    ProxyStore
	registry *Registry
	auditor  Auditor
	// recorder captures interactive sessions. Nil means recording is off, which
	// changes nothing else about how a session is proxied.
	recorder SessionRecorder
	// policy is the runtime switch in front of that recorder. It can only ever
	// turn recording off — a process with no recorder has nowhere to write, and no
	// database row changes that.
	policy *auditpolicy.Policy
	// guard refuses calls and commands a safety policy names. Nil refuses
	// nothing, which is what a gateway wired without one does — see pkg/guardrails.
	guard *guardrails.Engine
	// issued is the register of handed-out kubeconfigs, read lock-free. Nil
	// revokes nothing, which is what a gateway wired without one does — see
	// pkg/credentials for why an unreadable register must fail open.
	issued *credentials.Register
	// limiter paces what one identity drives into one cluster. Nil paces
	// nothing — see ratelimit.go.
	limiter *RateLimiter
	// clientUpgrader accepts the browser terminal's / kubectl's WebSocket, built
	// once with this server's origin allowlist. See newClientUpgrader.
	clientUpgrader websocket.Upgrader
	// agentNS is where the agent runs; see agentns.go.
	agentNS agentNamespaces
	// sessions counts the exec, attach and port-forward sessions open here.
	sessions openSessions
}

// ProxyOptions wires the proxy handler.
type ProxyOptions struct {
	Store    ProxyStore
	Registry *Registry
	// Auditor records every proxied call. A no-op default is not provided on
	// purpose — an unaudited gateway is the thing this product exists to avoid.
	Auditor Auditor
	// Recorder captures exec and attach sessions for replay. Left nil, sessions
	// are proxied exactly as before and only the audit records describe them.
	Recorder SessionRecorder
	// Policy is the runtime audit configuration. Nil records everything, which is
	// what the tests and a server wired without settings do.
	Policy *auditpolicy.Policy
	// Guard holds the command guardrails. Nil refuses nothing: a gateway without
	// one behaves exactly as it did before guardrails existed, which is the right
	// failure mode for a control that stops calls RBAC permits.
	Guard *guardrails.Engine
	// Credentials is the published set of withdrawn kubeconfigs. Nil revokes
	// nothing — the correct failure mode for a control whose unavailability must
	// not lock a fleet out of kubectl.
	Credentials *credentials.Register
	// RateLimit is the per-identity, per-cluster call budget. Nil paces
	// nothing, which is what the tests get; the server always wires one.
	RateLimit *RateLimiter
	// AllowedOrigins are the browser origins the API's CORS config already
	// trusts, and PublicURL is this server's own address — together they are
	// checked against the Origin header on the browser terminal's WebSocket
	// upgrade. Neither is required: an empty allowlist leaves the upgrader
	// checking nothing, which is what every caller before this option existed
	// got.
	AllowedOrigins []string
	PublicURL      string
	// AgentNamespaces is where the agent is installed, refused to every grant
	// below cluster-admin (see agentns.go). The API layer republishes it from
	// the settings with SetAgentNamespaces.
	AgentNamespaces []string
}

// NewProxy builds the kubectl proxy handler.
func NewProxy(opts ProxyOptions) *Proxy {
	auditor := opts.Auditor
	if auditor == nil {
		auditor = NewAuditor(nil)
	}
	// Every record the proxy writes marks the inbound request it was written
	// under, so the API layer's refusal recorder never writes a second row for
	// a refusal already here — see attempt.go.
	auditor = NoteAttempts(auditor)
	registry := opts.Registry
	if registry == nil {
		registry = NewRegistry()
	}
	proxy := &Proxy{
		store:          opts.Store,
		registry:       registry,
		auditor:        auditor,
		recorder:       opts.Recorder,
		policy:         opts.Policy,
		guard:          opts.Guard,
		issued:         opts.Credentials,
		limiter:        opts.RateLimit,
		clientUpgrader: newClientUpgrader(buildOriginAllowlist(opts.AllowedOrigins, opts.PublicURL)),
	}
	proxy.agentNS.store(opts.AgentNamespaces)
	return proxy
}

// buildOriginAllowlist mirrors api.server.consoleOrigins: a wildcard CORS entry
// contributes nothing here (it is a licence for cross-origin fetches, not for
// a WebSocket to accept a handshake from anywhere), and the public URL is
// always added so a console with no explicit CORS origin configured — the
// common case, since it is same-origin — still has one.
func buildOriginAllowlist(configured []string, publicURL string) []string {
	origins := make([]string, 0, len(configured)+1)
	for _, origin := range configured {
		if origin = strings.TrimRight(strings.TrimSpace(origin), "/"); origin != "" && origin != "*" {
			origins = append(origins, origin)
		}
	}
	if trimmed := strings.TrimRight(strings.TrimSpace(publicURL), "/"); trimmed != "" {
		origins = append(origins, trimmed)
	}
	return origins
}

// originAllowed reports whether an Origin header value names one of the
// allowlisted origins. Matching is case-insensitive on the whole value, which
// is what a scheme+host origin string calls for.
func originAllowed(allowlist []string, origin string) bool {
	for _, candidate := range allowlist {
		if strings.EqualFold(candidate, origin) {
			return true
		}
	}
	return false
}

// Handle serves one proxied Kubernetes API request. It is mounted behind the
// normal JWT middleware, so by the time it runs the caller is authenticated —
// what is left to decide is which cluster and which namespaces they may touch.
func (p *Proxy) Handle(c *gin.Context) {
	started := time.Now()

	user, cluster, grant, ok := p.resolve(c)
	if !ok {
		return
	}

	path := c.Param("path")
	if path == "" {
		path = "/"
	}
	delimiter := decodedDelimiter(path)
	// The in-page terminal authenticates with a query parameter because a
	// browser cannot set headers on a WebSocket. Strip it here so the session
	// token reaches neither the target cluster nor the audit trail.
	if raw := strippedQuery(c.Request.URL.RawQuery); raw != "" {
		path += "?" + raw
	}

	event := Event{
		At:                 started.UTC(),
		UserID:             user.ID,
		Username:           user.Username,
		ClusterID:          cluster.ID,
		Cluster:            cluster.Name,
		Verb:               VerbFor(c.Request.Method, path),
		Method:             c.Request.Method,
		Path:               path,
		ImpersonatedUser:   ImpersonationUser(user),
		ImpersonatedGroups: ImpersonationGroups(grant, cluster),
		WithheldTeamGroups: WithheldTeamGroups(grant, cluster),
	}
	parsed := ParsePath(path)
	event.Namespace = parsed.Namespace
	event.Resource = parsed.Resource
	event.Name = ObjectName(parsed, event.Verb, path, nil)

	// Past net/url's parameter limit, what the API server makes of the query
	// depends on the Go it was built with: one with the same limit reads it as
	// empty and lists, one built before the limit opens the watch. Which one
	// the cluster runs is unknown, so the call is refused rather than
	// predicted. Its record names the verb the caller asked for.
	if kubeparams.TooManyParams(path) {
		event.RefusedBy = RefusedByKubeMG
		p.fail(c, &event, http.StatusBadRequest, "the query has more parameters than kubemg reads ("+
			strconv.Itoa(kubeparams.MaxParams)+" by default); split the call")
		return
	}

	if delimiter != "" {
		event.RefusedBy = RefusedByKubeMG
		p.fail(c, &event, http.StatusForbidden, delimiter)
		return
	}
	if allowed, reason := allowedPath(grant, c.Request.Method, parsed, path); !allowed {
		event.RefusedBy = RefusedByKubeMG
		p.fail(c, &event, http.StatusForbidden, reason)
		return
	}
	if reason := readOnlyRefusal(grant, c.Request.Method, path); reason != "" {
		event.RefusedBy = RefusedByKubeMG
		p.fail(c, &event, http.StatusForbidden, reason)
		return
	}
	if reason := p.agentNamespaceRefusal(user, grant, parsed); reason != "" {
		event.RefusedBy = RefusedByKubeMG
		p.fail(c, &event, http.StatusForbidden, reason)
		return
	}
	if reason := clusterWideSecretRefusal(user, grant, parsed); reason != "" {
		event.RefusedBy = RefusedByKubeMG
		p.fail(c, &event, http.StatusForbidden, reason)
		return
	}

	// The safety policies. They sit here — after the grant is resolved, before a
	// tunnel is looked up — for two reasons: a refusal must not depend on whether
	// an agent happens to be attached, and the record of it must carry the
	// identity the rest of the trail is keyed by.
	decision := p.guardAPIRequest(cluster.ID, c.Request.Method, path)
	if decision.Blocked() {
		p.failGuardrail(c, &event, decision)
		return
	}
	// A non-interactive exec carries its command in the query string and runs it
	// without ever typing anything, so the keystroke guard downstream would never
	// see it. This is the shape a script uses, and the easy way around a rule that
	// only watched a terminal.
	if parsed.Subresource == "exec" {
		if command := execCommand(path); command != "" {
			if verdict := p.guardCommand(cluster.ID, command); verdict.Blocked() {
				p.failGuardrail(c, &event, verdict)
				return
			} else if verdict != nil && decision == nil {
				decision = verdict
			}
		}
	}
	// A warn-only match still has to reach the trail: reading what a rule would
	// have caught is the whole reason to run one in warn before arming it.
	noteGuardrail(&event, decision)

	// port-forward is carried in its WebSocket form only. A SPDY client is
	// refused here rather than left to hang on an upgrade nobody will answer.
	if reason, refused := unsupportedStream(c.Request, parsed); refused {
		event.RefusedBy = RefusedByKubeMG
		p.fail(c, &event, http.StatusNotImplemented, reason)
		return
	}

	// Paced here, after every check that costs the cluster nothing and before
	// the tunnel is looked up: a refusal must not depend on an agent being
	// attached, any more than a guardrail's does. A stream spends its token on
	// the handshake and is never touched again.
	if err := p.limiter.Wait(c.Request.Context(), user.ID, user.Username, cluster.ID, cluster.Name); err != nil {
		p.failThrottled(c, &event, err)
		return
	}

	tunnel, ok := p.registry.Get(cluster.ID)
	if !ok {
		p.fail(c, &event, http.StatusServiceUnavailable, ErrNoTunnel.Error())
		return
	}

	header := forwardHeaders(c.Request.Header, user, cluster, grant)

	// exec and attach need a live channel in both directions; a watch or a
	// followed log needs one that stays open. Both are streams, and neither
	// fits the request/response pair below.
	switch {
	case spdySession(c.Request, parsed, path):
		p.refuseSPDYSession(c, tunnel, &event, header)
		return
	case wantsUpgrade(parsed):
		event.Streaming = true
		// One id for the whole session, carried on both of its audit records and
		// on its recording — that is what makes the trail and the replay one
		// thing rather than two lists a person has to line up by timestamp.
		event.SessionID = newSessionID()
		p.serveUpgradeStream(c, tunnel, &event, header, offeredSubprotocols(parsed), parsed, nil)
		return
	case wantsBodyStream(parsed, path):
		event.Streaming = true
		p.serveBodyStream(c, tunnel, &event, header)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody))
	if err != nil {
		event.RefusedBy = RefusedByKubeMG
		p.fail(c, &event, http.StatusRequestEntityTooLarge, "request body is too large to proxy")
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), proxyTimeout)
	defer cancel()

	var resp *Response
	for withdrawn := 0; ; withdrawn++ {
		resp, err = tunnel.Do(ctx, &Request{
			Method: c.Request.Method,
			Path:   path,
			Header: header,
			Body:   body,
		})
		if err != nil {
			status, message := tunnelFailure(err)
			p.fail(c, &event, status, message)
			return
		}
		if resp.Error != "" {
			p.fail(c, &event, http.StatusBadGateway, "the in-cluster agent could not reach the API server: "+kubectlRefusal(resp.Error))
			return
		}
		// A refusal is small, so reading it decoded costs nothing; anything else is
		// passed through exactly as the API server sent it.
		if resp.Status != http.StatusForbidden || decodeBody(resp, maxDecodedBody) != nil {
			break
		}
		group, stale := refusedTeamGroup(resp.Status, resp.Body, event.ImpersonatedGroups)
		if !stale {
			break
		}
		// A path that relays an upstream body can carry a refusal that is not the
		// API server's, so it never moves the confirmation: the caller is told why
		// and the team stays confirmed.
		if relaysUpstream(path, parsed) {
			p.fail(c, &event, http.StatusForbidden, staleExplanation(group))
			return
		}
		next, ok := p.withdrawStaleGroup(c.Request.Context(), cluster, group, resp.Status)
		if !ok {
			p.fail(c, &event, http.StatusForbidden, staleExplanation(group))
			return
		}
		// Only a read is asked for again. The refusal came before the API server
		// looked at the request, but a write the caller can simply send again is
		// theirs to repeat, not ours.
		if !replayable(c.Request.Method) || withdrawn >= len(event.ImpersonatedGroups) {
			p.fail(c, &event, http.StatusForbidden, staleWithdrawnMessage(group))
			return
		}
		// The refused attempt is a record of its own, carrying the team group it
		// asserted; the retry is another call and pays for itself.
		p.recordRefusedAttempt(c.Request.Context(), event, resp.Status, group)
		cluster = next
		header = forwardHeaders(c.Request.Header, user, cluster, grant)
		event.ImpersonatedGroups = ImpersonationGroups(grant, cluster)
		event.WithheldTeamGroups = WithheldTeamGroups(grant, cluster)
		if err := p.limiter.Wait(c.Request.Context(), user.ID, user.Username, cluster.ID, cluster.Name); err != nil {
			p.failThrottled(c, &event, err)
			return
		}
		started = time.Now()
		event.At = started.UTC()
	}

	// The body is already whole here; ObjectName reads a create's name off it
	// only when it is plain JSON, and leaves a compressed or protobuf answer be.
	event.Name = ObjectName(parsed, event.Verb, path, resp)
	event.Status = resp.Status
	event.Duration = time.Since(started)
	p.auditor.Record(c.Request.Context(), event)

	writeResponse(c, resp)
}

// Call performs one proxied API request on behalf of a user without an inbound
// HTTP request driving it. The resource endpoints use it to read a cluster's
// state on demand — same impersonation, same namespace enforcement and same
// audit trail as a kubectl call, because a read from the UI is not a special
// case that deserves less scrutiny.
//
// auditDiff is carried on the resulting audit row's Event.Diff, but only if
// the call actually succeeds — see the comment on Event.Diff for why that
// check lives here rather than in whoever calls Call. Every caller but the
// manifest write passes nil.
func (p *Proxy) Call(
	ctx context.Context,
	user *db.User,
	cluster *db.Cluster,
	grant db.UserClusterAccess,
	method, path string,
	body []byte,
	auditDiff []byte,
) (*Response, error) {
	return p.CallWithHeader(ctx, user, cluster, grant, method, path, nil, body, auditDiff)
}

// callerHeaders are the only headers a CallWithHeader caller may add. Argo CD's
// API server reads its session from the `argocd.token` cookie, and a cookie is
// what survives the API server's Service proxy: the cluster's authentication
// filter consumes Authorization before the request is proxied on. Everything
// else — identity, encoding, content type — stays KubeMG's to decide.
var callerHeaders = []string{"Cookie"}

// CallWithHeader is Call with extra request headers, limited to callerHeaders;
// any other name is dropped. Neither the header nor its value is recorded: the
// audit row carries the path, as it does for every call.
func (p *Proxy) CallWithHeader(
	ctx context.Context,
	user *db.User,
	cluster *db.Cluster,
	grant db.UserClusterAccess,
	method, path string,
	extra http.Header,
	body []byte,
	auditDiff []byte,
) (*Response, error) {
	started := time.Now()
	parsed := ParsePath(path)
	verb := VerbFor(method, path)

	event := Event{
		At:                 started.UTC(),
		UserID:             user.ID,
		Username:           user.Username,
		ClusterID:          cluster.ID,
		Cluster:            cluster.Name,
		Verb:               verb,
		Method:             method,
		Path:               path,
		Namespace:          parsed.Namespace,
		Resource:           parsed.Resource,
		Name:               ObjectName(parsed, verb, path, nil),
		ImpersonatedUser:   ImpersonationUser(user),
		ImpersonatedGroups: ImpersonationGroups(grant, cluster),
		WithheldTeamGroups: WithheldTeamGroups(grant, cluster),
	}

	record := func(status int, err error) {
		event.Status = status
		event.Duration = time.Since(started)
		if err != nil {
			event.Error = err.Error()
		}
		p.auditor.Record(ctx, event)
	}

	if allowed, reason := allowedPath(grant, method, parsed, path); !allowed {
		err := errors.New(reason)
		event.RefusedBy = RefusedByKubeMG
		record(http.StatusForbidden, err)
		return nil, &CallError{Status: http.StatusForbidden, Message: reason}
	}
	if reason := readOnlyRefusal(grant, method, path); reason != "" {
		event.RefusedBy = RefusedByKubeMG
		record(http.StatusForbidden, errors.New(reason))
		return nil, &CallError{Status: http.StatusForbidden, Message: reason}
	}
	if reason := p.agentNamespaceRefusal(user, grant, parsed); reason != "" {
		event.RefusedBy = RefusedByKubeMG
		record(http.StatusForbidden, errors.New(reason))
		return nil, &CallError{Status: http.StatusForbidden, Message: reason}
	}

	// The same policies apply to a read the console makes on a user's behalf. A
	// guardrail that only covered kubectl would be a control the UI walks around,
	// and every write in the resource API — scale, restart, apply — comes through
	// here rather than through Handle.
	decision := p.guardAPIRequest(cluster.ID, method, path)
	noteGuardrail(&event, decision)
	if decision.Blocked() {
		message := decision.Message()
		event.RefusedBy = RefusedByKubeMG
		record(http.StatusForbidden, errors.New(message))
		return nil, &CallError{Status: http.StatusForbidden, Message: message, Policy: decision.Policy, Scope: decision.Scope}
	}

	if err := p.limiter.Wait(ctx, user.ID, user.Username, cluster.ID, cluster.Name); err != nil {
		callErr := throttledCallError(err)
		event.RefusedBy = RefusedByKubeMG
		record(callErr.Status, errors.New(callErr.Message))
		return nil, callErr
	}

	tunnel, ok := p.registry.Get(cluster.ID)
	if !ok {
		record(http.StatusServiceUnavailable, ErrNoTunnel)
		return nil, &CallError{Status: http.StatusServiceUnavailable, Message: ErrNoTunnel.Error()}
	}

	ctx, cancel := context.WithTimeout(ctx, proxyTimeout)
	defer cancel()

	header := map[string][]string{
		"Accept": {"application/json"},
		// Asked for explicitly so the agent's HTTP client passes the compressed
		// answer through instead of undoing it, and the tunnel carries a tenth of
		// the bytes. It is undone here, under maxDecodedBody — see decodeBody.
		"Accept-Encoding":   {"gzip"},
		"Impersonate-User":  {ImpersonationUser(user)},
		"Impersonate-Group": ImpersonationGroups(grant, cluster),
	}
	if len(body) > 0 {
		header["Content-Type"] = []string{contentTypeFor(method)}
	}
	for _, name := range callerHeaders {
		if values := extra.Values(name); len(values) > 0 {
			header[name] = slices.Clone(values)
		}
	}

	var resp *Response
	for withdrawn := 0; ; withdrawn++ {
		var err error
		resp, err = tunnel.Do(ctx, &Request{Method: method, Path: path, Header: header, Body: body})
		if err != nil {
			status, message := tunnelFailure(err)
			record(status, err)
			return nil, &CallError{Status: status, Message: message}
		}
		if resp.Error != "" {
			record(http.StatusBadGateway, errors.New(resp.Error))
			// The console keeps the plain text: its reads are held to maxDecodedBody
			// whatever the ceiling is, so naming the setting would send a person to a
			// control that cannot help them.
			return nil, &CallError{
				Status:   http.StatusBadGateway,
				Message:  "the in-cluster agent could not reach the API server: " + resp.Error,
				TooLarge: responseTooLarge(resp.Error),
			}
		}
		if err := decodeBody(resp, maxDecodedBody); err != nil {
			record(http.StatusBadGateway, err)
			return nil, &CallError{
				Status:   http.StatusBadGateway,
				Message:  err.Error(),
				TooLarge: errors.Is(err, errDecodedTooLarge),
			}
		}
		group, stale := refusedTeamGroup(resp.Status, resp.Body, event.ImpersonatedGroups)
		if !stale {
			break
		}
		// See Handle: only the API server's own structured refusal, never one from
		// a path that relays an upstream body, and only a read is asked for again.
		message := staleExplanation(group)
		if relaysUpstream(path, parsed) {
			record(resp.Status, errors.New(message))
			return nil, &CallError{Status: resp.Status, Message: message}
		}
		next, ok := p.withdrawStaleGroup(ctx, cluster, group, resp.Status)
		if !ok {
			record(resp.Status, errors.New(message))
			return nil, &CallError{Status: resp.Status, Message: message}
		}
		if !replayable(method) || withdrawn >= len(event.ImpersonatedGroups) {
			message = staleWithdrawnMessage(group)
			record(resp.Status, errors.New(message))
			return nil, &CallError{Status: resp.Status, Message: message}
		}
		p.recordRefusedAttempt(ctx, event, resp.Status, group)
		cluster = next
		header["Impersonate-Group"] = ImpersonationGroups(grant, cluster)
		event.ImpersonatedGroups = ImpersonationGroups(grant, cluster)
		event.WithheldTeamGroups = WithheldTeamGroups(grant, cluster)
		if err := p.limiter.Wait(ctx, user.ID, user.Username, cluster.ID, cluster.Name); err != nil {
			callErr := throttledCallError(err)
			event.RefusedBy = RefusedByKubeMG
			record(callErr.Status, errors.New(callErr.Message))
			return nil, callErr
		}
		started = time.Now()
		event.At = started.UTC()
	}

	// The diff is attached only once the round trip is known to have
	// succeeded — see diffForAuditRow.
	event.Diff = diffForAuditRow(auditDiff, resp.Status)
	// Read off the body decodeBody already undid, so a create's name costs no
	// second decode.
	event.Name = ObjectName(parsed, event.Verb, path, resp)
	record(resp.Status, nil)
	return resp, nil
}

/*
 * Watch is Call's long-lived sibling: one streaming GET, held open for as long
 * as the caller wants it, under the same impersonated identity.
 *
 * It exists for the one read whose cost is wrong as a request. Everything else
 * in the resource API is a question somebody asked once — a list, a manifest, a
 * describe — and paying a round trip for it is the right price. A cluster's
 * Events are the opposite: the question ("what is happening") is continuous, the
 * answer changes constantly, and asking it as a list means either a repeated
 * cluster-wide read on every page view or a background poll that runs whether
 * anybody is looking. A watch is one call that keeps answering, which is the
 * shape the API server is built for and the shape every controller uses.
 *
 * Everything Call establishes still holds and for the same reasons: the
 * namespace scope is checked before the tunnel is looked up, guardrails apply
 * (a watch is an API call like any other), and the audit trail gets a record.
 * The record is written at **open** rather than at close: a stream that runs for
 * six hours must appear in the trail when it starts, not when it ends, or the
 * one call worth noticing is the one the trail is missing.
 */
func (p *Proxy) Watch(
	ctx context.Context,
	user *db.User,
	cluster *db.Cluster,
	grant db.UserClusterAccess,
	path string,
) (*Stream, error) {
	started := time.Now()
	parsed := ParsePath(path)
	// A watch is its own verb in Kubernetes' vocabulary and in the audit
	// policy's, so it is recorded as one rather than folded into a list.
	verb := VerbFor(http.MethodGet, path)

	event := Event{
		At:                 started.UTC(),
		UserID:             user.ID,
		Username:           user.Username,
		ClusterID:          cluster.ID,
		Cluster:            cluster.Name,
		Verb:               verb,
		Method:             http.MethodGet,
		Path:               path,
		Namespace:          parsed.Namespace,
		Resource:           parsed.Resource,
		Name:               ObjectName(parsed, verb, path, nil),
		ImpersonatedUser:   ImpersonationUser(user),
		ImpersonatedGroups: ImpersonationGroups(grant, cluster),
		WithheldTeamGroups: WithheldTeamGroups(grant, cluster),
	}

	record := func(status int, err error) {
		event.Status = status
		event.Duration = time.Since(started)
		if err != nil {
			event.Error = err.Error()
		}
		p.auditor.Record(ctx, event)
	}

	if allowed, reason := allowedPath(grant, http.MethodGet, parsed, path); !allowed {
		err := errors.New(reason)
		event.RefusedBy = RefusedByKubeMG
		record(http.StatusForbidden, err)
		return nil, &CallError{Status: http.StatusForbidden, Message: reason}
	}
	if reason := readOnlyRefusal(grant, http.MethodGet, path); reason != "" {
		event.RefusedBy = RefusedByKubeMG
		record(http.StatusForbidden, errors.New(reason))
		return nil, &CallError{Status: http.StatusForbidden, Message: reason}
	}
	if reason := p.agentNamespaceRefusal(user, grant, parsed); reason != "" {
		event.RefusedBy = RefusedByKubeMG
		record(http.StatusForbidden, errors.New(reason))
		return nil, &CallError{Status: http.StatusForbidden, Message: reason}
	}

	decision := p.guardAPIRequest(cluster.ID, http.MethodGet, path)
	noteGuardrail(&event, decision)
	if decision.Blocked() {
		message := decision.Message()
		event.RefusedBy = RefusedByKubeMG
		record(http.StatusForbidden, errors.New(message))
		return nil, &CallError{Status: http.StatusForbidden, Message: message}
	}

	if err := p.limiter.Wait(ctx, user.ID, user.Username, cluster.ID, cluster.Name); err != nil {
		callErr := throttledCallError(err)
		event.RefusedBy = RefusedByKubeMG
		record(callErr.Status, errors.New(callErr.Message))
		return nil, callErr
	}

	tunnel, ok := p.registry.Get(cluster.ID)
	if !ok {
		record(http.StatusServiceUnavailable, ErrNoTunnel)
		return nil, &CallError{Status: http.StatusServiceUnavailable, Message: ErrNoTunnel.Error()}
	}

	// Only the open is bounded — that is the whole point of the call. The stream
	// then lives as long as `ctx` does, which is the caller's business.
	stream, head, err := tunnel.OpenStream(ctx, &StreamOpen{
		Method: http.MethodGet,
		Path:   path,
		Header: map[string][]string{
			"Accept":            {"application/json"},
			"Impersonate-User":  {ImpersonationUser(user)},
			"Impersonate-Group": ImpersonationGroups(grant, cluster),
		},
	})
	if err != nil {
		status, message := tunnelFailure(err)
		record(status, err)
		return nil, &CallError{Status: status, Message: message}
	}
	if head.Status < 200 || head.Status >= 300 {
		// The API server refused it — a grant that may not watch events, most
		// likely. The stream is closed here so the caller only ever holds an open
		// one, and the refusal travels as the status it was.
		stream.Close(nil)
		record(head.Status, errors.New("the cluster refused the watch"))
		return nil, &CallError{Status: head.Status, Message: "the cluster refused the watch"}
	}

	record(head.Status, nil)
	return stream, nil
}

// diffForAuditRow decides whether a manifest write's diff should ride along on
// this call's audit row. It exists as its own function, rather than an inline
// condition, so the one rule the roadmap calls load-bearing — a stored diff
// is "never stored for a refused write" — is something a test can pin without
// standing up a live tunnel: a guardrail block or a tunnel failure never
// reaches the call site at all, and a refusal the cluster itself sends back —
// a 403 from its own RBAC, a 409 on a stale resourceVersion — is exactly the
// case a bare 2xx check below has to catch.
func diffForAuditRow(auditDiff []byte, status int) []byte {
	if len(auditDiff) == 0 || status < 200 || status >= 300 {
		return nil
	}
	return auditDiff
}

// CallError is a proxied call that failed, carrying the status the HTTP layer
// should hand back.
//
// Policy and Scope are set only when the refusal came from a guardrail rather
// than from the cluster's own RBAC or the tunnel itself — the same distinction
// failGuardrail draws for the streaming path. Without them, callResourceWith
// could only hand the manifest editor a bare "forbidden" string, and the
// editor's confirmation step (roadmap "a diff before the write") has nothing
// to explain against the offending field without knowing which policy fired.
type CallError struct {
	Status  int
	Message string
	Policy  string
	Scope   string
	// RetryAfter is set on a call refused by the rate limit: whole seconds
	// before the caller's budget would take it.
	RetryAfter int
	// TooLarge marks an answer refused for its size somewhere on the way: by
	// the agent's read ceiling, by the joined-parts ceiling here, or by
	// maxDecodedBody once ungzipped. Nothing was wrong with the request, so a
	// list read can ask again for fewer objects (see the console's paging).
	TooLarge bool
}

func (e *CallError) Error() string { return e.Message }

// IsResponseTooLarge reports whether err is a Call refused only because the
// answer was too big to carry.
func IsResponseTooLarge(err error) bool {
	var callErr *CallError
	return errors.As(err, &callErr) && callErr.TooLarge
}

// agentResponseTooLarge is the agent's own refusal of an API-server answer past
// its read ceiling (kube.ErrResponseTooLarge in the agent module). It arrives as
// a response error string, so it is matched as one.
const agentResponseTooLarge = "response from the API server is too large to tunnel"

// responseTooLarge reports whether an agent-delivered error is one of the two
// size refusals: the agent's, or this side's joined-parts ceiling.
func responseTooLarge(agentErr string) bool {
	return agentErr == agentResponseTooLarge || agentErr == errResponseTooLarge.Error()
}

// kubectlRefusal is what a kubectl or helm caller reads for an agent error. A
// size refusal gets the setting that raises it, which is the path that setting
// exists for: those clients ask for everything in one request. The agent sends
// only its fixed text (compared exactly above), so the setting is added here.
// The limit is left out on purpose: the server cannot know the agent's number
// when it announced none, or when the agent's own cap is lower, and a wrong
// number is worse than none. The server's own joined-parts refusal already names
// the setting, so it is left as it is.
func kubectlRefusal(agentErr string) string {
	if agentErr != agentResponseTooLarge {
		return agentErr
	}
	return agentErr + " (raise KUBEMG_TUNNEL_MAX_RESPONSE_BYTES on the server, up to 64 MiB, " +
		"or ask for fewer objects at a time; an older agent, or one with its own " +
		"KUBEMG_MAX_RESPONSE_BYTES, keeps a lower cap)"
}

// resolve identifies the caller and the cluster, and loads the grant that
// governs the call. It writes the error response itself when it refuses.
func (p *Proxy) resolve(c *gin.Context) (*db.User, *db.Cluster, db.UserClusterAccess, bool) {
	var noGrant db.UserClusterAccess

	claims, ok := auth.ClaimsFrom(c)
	if !ok {
		auth.RefuseSession(c, "missing bearer token")
		return nil, nil, noGrant, false
	}

	// A generated kubeconfig is a file on somebody's laptop and its token is a
	// JWT, which cannot be withdrawn by its own means. So the credential's id is
	// matched against the published register before anything else is read: it is
	// a lock-free map lookup, and a withdrawn file has no business costing this
	// server two database reads. A credential that carries no id — a session, a
	// machine token, or a kubeconfig minted before the register existed — is not
	// revoked here, because nothing in the register can name it.
	if p.issued.Observe(claims.ID) {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
			"error": "this credential has been revoked - generate a new kubeconfig from the KubeMG console, " +
				"or run kubemg login if it came from the CLI",
		})
		return nil, nil, noGrant, false
	}

	ctx := c.Request.Context()
	user, err := p.store.UserByID(ctx, claims.UserID)
	if errors.Is(err, db.ErrNotFound) {
		auth.RefuseSession(c, "user no longer exists")
		return nil, nil, noGrant, false
	}
	if err != nil {
		c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "could not load user"})
		return nil, nil, noGrant, false
	}
	if !user.IsActive {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "this account is disabled"})
		return nil, nil, noGrant, false
	}
	user.Normalize()

	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid cluster id"})
		return nil, nil, noGrant, false
	}

	cluster, err := p.store.ClusterByID(ctx, uint(id))
	if errors.Is(err, db.ErrNotFound) {
		c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "cluster not found"})
		return nil, nil, noGrant, false
	}
	if err != nil {
		c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "could not load cluster"})
		return nil, nil, noGrant, false
	}
	if !cluster.UsesAgent() {
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{
			"error": "this cluster is registered for direct API access; generate a kubeconfig instead",
		})
		return nil, nil, noGrant, false
	}

	grant, ok := p.grantFor(c, user, cluster, claims.ReadOnly)
	if !ok {
		return nil, nil, noGrant, false
	}
	return user, cluster, grant, true
}

// grantFor returns the access governing this call, as db.EffectiveGrant decides
// it. An admin has no stored grant to read.
func (p *Proxy) grantFor(
	c *gin.Context, user *db.User, cluster *db.Cluster, readOnlyCredential bool,
) (db.UserClusterAccess, bool) {
	var grants map[uint]db.UserClusterAccess
	if !user.IsAdmin() {
		var err error
		if grants, err = p.store.AccessForUser(c.Request.Context(), user.ID); err != nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "could not load cluster access"})
			return db.UserClusterAccess{}, false
		}
	}

	grant, ok := db.EffectiveGrant(user, cluster, grants, readOnlyCredential, time.Now())
	if !ok {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "no access to this cluster"})
		return db.UserClusterAccess{}, false
	}
	return grant, true
}

// fail records the refusal in the audit trail before answering. A denied call
// is exactly the kind of thing an audit trail exists to hold.
func (p *Proxy) fail(c *gin.Context, event *Event, status int, message string) {
	event.Status = status
	event.Error = message
	event.Duration = time.Since(event.At)
	p.auditor.Record(c.Request.Context(), *event)

	c.AbortWithStatusJSON(status, refusalBody(status, message))
}

// refusalBody is a refusal in both shapes its readers know. kubectl and helm
// print only a Kubernetes Status's message: any other JSON reaches the person
// at the terminal as `an error on the server ("unknown")`, with the reason
// dropped. The console reads `error`, which client-go ignores.
func refusalBody(status int, message string) gin.H {
	return gin.H{
		"kind":       "Status",
		"apiVersion": "v1",
		"metadata":   gin.H{},
		"status":     "Failure",
		"message":    message,
		"reason":     statusReason(status),
		"code":       status,
		"error":      message,
	}
}

// statusReason is the reason client-go itself gives a status code whose body is
// not a Status, so a client that branches on the reason behaves as it did.
func statusReason(status int) metav1.StatusReason {
	switch status {
	case http.StatusBadRequest:
		return metav1.StatusReasonBadRequest
	case http.StatusForbidden:
		return metav1.StatusReasonForbidden
	case http.StatusRequestEntityTooLarge:
		return metav1.StatusReasonRequestEntityTooLarge
	case http.StatusServiceUnavailable:
		return metav1.StatusReasonServiceUnavailable
	case http.StatusGatewayTimeout:
		return metav1.StatusReasonTimeout
	}
	if status >= http.StatusInternalServerError {
		return metav1.StatusReasonInternalError
	}
	return metav1.StatusReasonUnknown
}

// throttleCancelled is a caller that left while its call was being paced. It is
// still the limit's doing, so it is recorded as the same refusal.
const throttleCancelled = "the call was cancelled while waiting for its turn under the rate limit"

// throttledCallError is a rate-limit refusal as the resource API carries it.
func throttledCallError(err error) *CallError {
	var throttled *ThrottledError
	if errors.As(err, &throttled) {
		return &CallError{
			Status:     http.StatusTooManyRequests,
			Message:    throttled.Error(),
			RetryAfter: throttled.RetryAfterSeconds(),
		}
	}
	return &CallError{Status: http.StatusTooManyRequests, Message: throttleCancelled}
}

// failThrottled answers a call the rate limit refused. kubectl is the caller
// here, so the answer is a Kubernetes Status with Retry-After: client-go waits
// that long and retries on its own, and prints the message if it gives up.
func (p *Proxy) failThrottled(c *gin.Context, event *Event, err error) {
	callErr := throttledCallError(err)
	event.RefusedBy = RefusedByKubeMG
	event.Status = callErr.Status
	event.Error = callErr.Message
	event.Duration = time.Since(event.At)
	p.auditor.Record(c.Request.Context(), *event)

	status := gin.H{
		"kind":       "Status",
		"apiVersion": "v1",
		"metadata":   gin.H{},
		"status":     "Failure",
		"message":    callErr.Message,
		"reason":     "TooManyRequests",
		"code":       callErr.Status,
	}
	if callErr.RetryAfter > 0 {
		c.Header("Retry-After", strconv.Itoa(callErr.RetryAfter))
		status["details"] = gin.H{"retryAfterSeconds": callErr.RetryAfter}
	}
	c.AbortWithStatusJSON(callErr.Status, status)
}

// contentTypeFor names the media type a body is sent as.
//
// Everything here is `application/json` except a PATCH, which the API server
// refuses outright with a 415 unless the body's *patch strategy* is named in the
// content type — `application/json` is not one of the four it accepts. A merge
// patch is what every caller through Call sends: a document naming the fields it
// changes and leaving the rest of the object alone, which is the whole reason to
// patch rather than to read-modify-write.
//
// This is a one-line rule and it fails silently without it: the two callers that
// patch are both best-effort, so a 415 reads as an annotation that quietly never
// lands rather than as an error anybody sees.
func contentTypeFor(method string) string {
	if method == http.MethodPatch {
		return "application/merge-patch+json"
	}
	return "application/json"
}

// ImpersonationGroups renders the Kubernetes groups asserted for a grant on a
// cluster. The role travels as a group rather than as a local allow/deny check
// on purpose: the target cluster's RBAC stays the authority on what the role
// can do.
//
// After the role and GroupAllUsers come the caller's team groups on this
// cluster — see TeamGroups for which of them. Every header, audit row and
// identity page reads this one function, so what a cluster is told and what
// KubeMG says it told it cannot drift apart. A nil cluster asserts no team
// groups; it is how KubeMG's own fixed identities, which belong to no group,
// call it.
func ImpersonationGroups(grant db.UserClusterAccess, cluster *db.Cluster) []string {
	role := grant.K8sRole
	if role == "" {
		role = db.K8sRoleView
	}
	groups := []string{GroupPrefix + role, GroupAllUsers}
	// Confirmed like a team group, and for the same reason: the cluster refuses
	// the whole call for a group its agent may not assert.
	if grant.ReadsClusterScope() && cluster != nil && cluster.UsesAgent() && cluster.AgentReadOnlyGroup {
		groups = append(groups, GroupReadOnly)
	}
	asserted, _ := TeamGroups(grant, cluster)
	return append(groups, asserted...)
}

// TeamGroupPrefix namespaces a KubeMG group asserted as a Kubernetes group, so
// an operator can bind a Role to `kubemg:g:<team>` once per cluster and manage
// who is in the team from KubeMG.
const TeamGroupPrefix = GroupPrefix + "g:"

// TeamGroups splits the grant's team groups on a cluster into those asserted
// and those withheld, both as Kubernetes group names, sorted.
//
// A team group is asserted only on an agent cluster, only for a group whose
// grant on this cluster put it on the grant (AccessForUser), only for a name
// that is a valid team group name, and only once an administrator confirmed the
// cluster's agent package allows it. That last condition is what makes it
// withheld rather than asserted: the agent's ClusterRole names the groups it
// may impersonate, the API server refuses the whole call when one is not on the
// list, and a refused call would take the member's base role down with it.
// Withheld groups are recorded on the audit row and shown on the identity page,
// so the narrower identity is visible, never silent.
//
// A name that is not valid is neither: it can never be asserted, so it is not
// waiting for anything. Creating such a group is refused; one that predates the
// rule is flagged where groups are managed.
func TeamGroups(grant db.UserClusterAccess, cluster *db.Cluster) (asserted, withheld []string) {
	if cluster == nil || !cluster.UsesAgent() || len(grant.TeamGroups) == 0 {
		return nil, nil
	}
	confirmed := cluster.AgentTeamGroupList()
	// Read-only mode keeps every team group off the call; see db.ReadOnlyLimit.
	readOnly := grant.ReadOnly != nil && grant.ReadOnly.TeamsWithheld
	for _, name := range grant.TeamGroups {
		if !db.ValidTeamGroupName(name) {
			continue
		}
		group := TeamGroupPrefix + name
		if !readOnly && slices.Contains(confirmed, name) {
			asserted = append(asserted, group)
		} else {
			withheld = append(withheld, group)
		}
	}
	slices.Sort(asserted)
	slices.Sort(withheld)
	return slices.Compact(asserted), slices.Compact(withheld)
}

// WithheldTeamGroups is the withheld half of TeamGroups, for the audit row.
func WithheldTeamGroups(grant db.UserClusterAccess, cluster *db.Cluster) []string {
	_, withheld := TeamGroups(grant, cluster)
	return withheld
}

// confirmable reports whether a group is one KubeMG asserts only on an
// administrator's word that the agent may, which is the only kind a cluster can
// show to be wrong.
func confirmable(group string) bool {
	return group == GroupReadOnly || strings.HasPrefix(group, TeamGroupPrefix)
}

// groupNamed is a confirmable group as a refusal writes it.
func groupNamed(group string) string {
	if group == GroupReadOnly {
		return "the group " + group
	}
	return "the team group " + group
}

// refusedTeamGroup recognises the API server refusing the agent a team group
// its ClusterRole does not name, and says which group.
//
// It is the one way a team group still breaks a call: an administrator
// confirmed the re-apply, so KubeMG asserts the group, but the package applied
// on the cluster does not carry it. The API server then refuses the whole
// impersonation, base role included, before it looks at the request.
//
// What is trusted is the structure, never the words: a Status whose reason is
// Forbidden and whose details name the resource `groups` and one of the groups
// this call asserted. A message is free text that a pod or a webhook can write
// to say anything; the details of a Status are the server's own account of what
// it refused.
func refusedTeamGroup(status int, body []byte, asserted []string) (string, bool) {
	if status != http.StatusForbidden {
		return "", false
	}
	var refusal struct {
		Kind    string `json:"kind"`
		Reason  string `json:"reason"`
		Details struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"details"`
	}
	if json.Unmarshal(body, &refusal) != nil ||
		refusal.Kind != "Status" || refusal.Reason != "Forbidden" || refusal.Details.Kind != "groups" {
		return "", false
	}
	for _, group := range asserted {
		if confirmable(group) && group == refusal.Details.Name {
			return group, true
		}
	}
	return "", false
}

// namedTeamGroup is refusedTeamGroup for a refusal that arrives as text: the
// upgrade handshake hands over the message, not the Status. It is only ever used
// to explain a refusal, never to act on one.
func namedTeamGroup(status int, message string, asserted []string) (string, bool) {
	if status != http.StatusForbidden || !strings.Contains(message, `cannot impersonate resource "groups"`) {
		return "", false
	}
	for _, group := range asserted {
		if confirmable(group) && strings.Contains(message, `groups "`+group+`" is forbidden`) {
			return group, true
		}
	}
	return "", false
}

// relaysUpstream reports whether a path may carry a body that is not the API
// server's own: any subresource (pods/proxy and services/proxy relay a pod's
// answer, exec and attach a container's) and the legacy /proxy form. On such a
// path a refusal that looks like the API server's proves nothing.
func relaysUpstream(path string, parsed APIPath) bool {
	if parsed.Subresource != "" {
		return true
	}
	bare, _, _ := strings.Cut(path, "?")
	return slices.Contains(strings.Split(bare, "/"), "proxy")
}

// replayable reports whether a call may be sent again without asking anybody:
// a read has no effect to repeat.
func replayable(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

// staleExplanation is what a caller reads when the cluster refused a team group
// its agent may not assert, in terms of the step that fixes it.
func staleExplanation(group string) string {
	return "the cluster refused this call because its agent may not assert " + groupNamed(group) +
		": the re-apply was confirmed, but the agent package applied on the cluster does not name the group. " +
		"Re-apply the package from the cluster's Agent install sheet"
}

// staleWithdrawnMessage is what a caller reads when the confirmation was also
// withdrawn but the call cannot be sent again on their behalf: the next attempt
// is made without the group.
func staleWithdrawnMessage(group string) string {
	if group == GroupReadOnly {
		return "the cluster refused this call because its agent may not assert " + groupNamed(group) +
			": the agent package applied on the cluster does not name it. KubeMG has withdrawn the confirmation, " +
			"so this call will work if you send it again, without nodes and storage. " +
			"Re-apply the package from the cluster's Agent install sheet and confirm it to see those again"
	}
	return "the cluster refused this call because its agent may not assert the team group " + group +
		": the agent package applied on the cluster does not name it. KubeMG has withdrawn the confirmation, " +
		"so the team is waiting again and this call will work with the base role if you send it again. " +
		"Re-apply the package from the cluster's Agent install sheet and confirm it to restore the team's access"
}

// withdrawStaleGroup is what happens when the cluster shows a confirmation was
// wrong. The API server refuses an impersonation whose group the agent may not
// assert before it looks at anything else, so one stale group would otherwise
// take the cluster away from every member of every confirmed team, base role
// included, until somebody re-applies the package. Instead the confirmation is
// withdrawn, which is the visible state a group is in before anyone confirms:
// the team is withheld and the base role is asserted.
//
// It answers the cluster as it now stands. It answers false, and changes
// nothing, if the group cannot be withdrawn. The withdrawal is recorded on its
// own audit row, because it changes which identities the cluster is told about,
// like the confirmation it undoes.
func (p *Proxy) withdrawStaleGroup(ctx context.Context, cluster *db.Cluster, group string, status int) (*db.Cluster, bool) {
	next := *cluster
	var forgotten bool
	var err error
	if group == GroupReadOnly {
		next.AgentReadOnlyGroup = false
		forgotten, err = p.store.ForgetAgentReadOnlyGroup(ctx, cluster.ID)
	} else {
		name := strings.TrimPrefix(group, TeamGroupPrefix)
		next.AgentTeamGroups = db.WithoutTeamGroup(cluster.AgentTeamGroups, name)
		forgotten, err = p.store.ForgetAgentTeamGroup(ctx, cluster.ID, name)
	}
	if err != nil {
		return nil, false
	}
	if forgotten {
		// KubeMG's own act, not the caller's: nobody asked for it, so the row has
		// no user, and the caller's request is on the row of its own attempt.
		p.auditor.Record(ctx, Event{
			At:        time.Now().UTC(),
			ClusterID: cluster.ID,
			Cluster:   cluster.Name,
			Verb:      VerbAgentTeamGroups,
			Method:    http.MethodDelete,
			Path:      "/api/v1/clusters/" + strconv.FormatUint(uint64(cluster.ID), 10) + "/agent-team-groups",
			Resource:  "agent",
			Name:      group,
			Status:    status,
			Error: "withdrawn: the cluster's API server refused the agent the group " + group +
				", so its confirmation was dropped and it is waiting again until the package is re-applied and confirmed",
		})
	}
	return &next, true
}

// recordRefusedAttempt writes the audit row of a call the cluster refused for a
// team group and that is about to be asked for again, so the row that carried
// the group exists whatever the second attempt does.
func (p *Proxy) recordRefusedAttempt(ctx context.Context, event Event, status int, group string) {
	event.Status = status
	event.Duration = time.Since(event.At)
	event.Error = "the cluster refused " + groupNamed(group) + "; the confirmation was withdrawn and the call asked again without it"
	p.auditor.Record(ctx, event)
}

// forwardHeaders builds the header set the agent replays. Client-supplied
// credentials and impersonation headers are dropped first, then KubeMG asserts
// the identity it decided on.
func forwardHeaders(src http.Header, user *db.User, cluster *db.Cluster, grant db.UserClusterAccess) map[string][]string {
	out := map[string][]string{}
	for name, values := range src {
		if slices.ContainsFunc(hopByHopHeaders, func(h string) bool {
			return strings.EqualFold(h, name)
		}) {
			continue
		}
		if slices.ContainsFunc(impersonationHeaders, func(h string) bool {
			return strings.EqualFold(h, name)
		}) || isImpersonateExtra(name) {
			continue
		}
		out[http.CanonicalHeaderKey(name)] = slices.Clone(values)
	}

	out["Impersonate-User"] = []string{ImpersonationUser(user)}
	out["Impersonate-Group"] = ImpersonationGroups(grant, cluster)
	return out
}

// allowedPath decides whether a call may go down the tunnel at all, before
// any policy reads it.
//
// First the path has to mean the same thing here as it will to the API server
// (ambiguousPath) — for every grant, scoped or not, because everything after
// this reads ParsePath's answer. Then the namespace scope attached to the
// grant: an unscoped grant allows everything the impersonated role allows; a
// scoped grant refuses anything that does not name one of its namespaces,
// including cluster-wide reads, because a cluster-wide list would return
// objects from namespaces the grant does not cover. Discovery is the one
// exception, and only for reading.
func allowedPath(grant db.UserClusterAccess, method string, parsed APIPath, path string) (bool, string) {
	if reason := ambiguousPath(path); reason != "" {
		return false, reason
	}
	allowed := grant.NamespaceList()
	if len(allowed) == 0 {
		return true, ""
	}
	if readOnlyMethod(method) && isDiscovery(path) {
		return true, ""
	}
	if parsed.Namespace == "" {
		return false, "your access to this cluster is limited to " + strings.Join(allowed, ", ") +
			"; this request is not scoped to a namespace"
	}
	if !slices.Contains(allowed, parsed.Namespace) {
		return false, "namespace " + parsed.Namespace + " is outside your granted scope"
	}
	return true, ""
}

// isDiscovery reports whether a path is one of the read-only endpoints kubectl
// needs before it can resolve any resource at all.
func isDiscovery(path string) bool {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	// Discovery is the root of each prefix and its version listings; a path
	// that continues into a resource is a real API call, not discovery.
	for _, prefix := range discoveryPrefixes {
		if path == prefix || path == prefix+"/" {
			return true
		}
		if strings.HasPrefix(path, prefix+"/") && ParsePath(path).Resource == "" {
			return true
		}
	}
	return false
}

// strippedQuery removes KubeMG's own query parameters from a proxied URL. Only
// the session token qualifies today: it is an artefact of how browsers open a
// WebSocket and means nothing to the Kubernetes API server.
func strippedQuery(raw string) string {
	if raw == "" || !strings.Contains(raw, auth.QueryTokenParam) {
		return raw
	}

	kept := make([]string, 0, strings.Count(raw, "&")+1)
	for _, param := range strings.Split(raw, "&") {
		name, _, _ := strings.Cut(param, "=")
		if name == auth.QueryTokenParam {
			continue
		}
		kept = append(kept, param)
	}
	return strings.Join(kept, "&")
}

// wantsUpgrade reports whether a call needs a bidirectional session rather than
// a response body. These are the interactive subresources. port-forward is one
// of them only in its WebSocket form; unsupportedStream has already turned away
// the SPDY shape by the time this runs.
func wantsUpgrade(parsed APIPath) bool {
	switch parsed.Subresource {
	case "exec", "attach", "portforward":
		return true
	default:
		return false
	}
}

// offeredSubprotocols is what to ask the cluster for when the client named
// nothing itself. The two families are not interchangeable: a port-forward
// negotiated as a channel protocol is a session neither end can read.
func offeredSubprotocols(parsed APIPath) []string {
	if parsed.Subresource == "portforward" {
		return PortForwardSubprotocols
	}
	return ChannelSubprotocols
}

// wantsBodyStream reports whether a call returns a body that keeps arriving —
// a watch, or a followed log. Only a collection watches: the API server serves
// a GET on a named object with its get handler, one answer whatever the query
// says, so it takes the request/response path.
func wantsBodyStream(parsed APIPath, path string) bool {
	if parsed.Subresource == "log" {
		return followRequested(path)
	}
	return parsed.Name == "" && watchRequested(path)
}

// unsupportedStream flags what the tunnel still cannot carry.
//
// port-forward multiplexes arbitrary TCP inside one session, and Kubernetes
// offers two framings for that: the original SPDY/3.1 upgrade, and a WebSocket
// one (v2.portforward.k8s.io) that carries the same channel-prefixed stream.
// KubeMG carries the WebSocket shape, because the whole tunnel is a WebSocket
// and the frames pass through untouched; SPDY would mean implementing a second
// multiplexing protocol inside the first one to reach a transport Kubernetes is
// itself retiring. A SPDY client gets an honest 501 naming the way forward
// rather than a stalled upgrade.
func unsupportedStream(r *http.Request, parsed APIPath) (string, bool) {
	if parsed.Subresource != "portforward" || websocket.IsWebSocketUpgrade(r) {
		return "", false
	}
	return "port-forward over this gateway needs its WebSocket transport; " +
		"run kubectl with KUBECTL_PORT_FORWARD_WEBSOCKETS=true (default on Kubernetes 1.31 and later). " +
		"The SPDY transport is not proxied.", true
}

// followRequested reports whether the API server will keep a log read open.
// One it streams that the gateway took for a bounded read would go down the
// request/response path: buffered whole, nothing reaching the client, and cut
// off at proxyTimeout.
func followRequested(path string) bool {
	return kubeparams.Bool(kubeparams.Query(path), "follow")
}

// tunnelFailure maps a tunnel error onto an HTTP status the client can act on.
func tunnelFailure(err error) (int, string) {
	var remote *ErrRemoteStatus
	switch {
	case errors.As(err, &remote):
		// The cluster's API server replied with a non-101 HTTP status (e.g.
		// 401 Unauthorized, 403 Forbidden). Relay it verbatim — the client
		// is talking to the cluster, not to the tunnel.
		return remote.Status, remote.Message
	case errors.Is(err, ErrTunnelClosed), errors.Is(err, ErrNoTunnel):
		return http.StatusServiceUnavailable, "the in-cluster agent disconnected before the request completed"
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout, "the target cluster did not answer in time"
	case errors.Is(err, context.Canceled):
		return http.StatusBadGateway, "the request was cancelled"
	default:
		return http.StatusBadGateway, "could not reach the target cluster through its agent"
	}
}

// writeResponse replays the API server's answer to the client verbatim, minus
// the headers that describe the hop rather than the payload.
func writeResponse(c *gin.Context, resp *Response) {
	for name, values := range resp.Header {
		if slices.ContainsFunc(hopByHopHeaders, func(h string) bool {
			return strings.EqualFold(h, name)
		}) {
			continue
		}
		// Content-Length is re-derived from the body we actually write.
		if strings.EqualFold(name, "Content-Length") {
			continue
		}
		for _, value := range values {
			c.Writer.Header().Add(name, value)
		}
	}

	c.Status(resp.Status)
	if len(resp.Body) > 0 {
		_, _ = c.Writer.Write(resp.Body)
	}
}
