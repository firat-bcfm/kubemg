package bastion

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/kubemg/kubemg/backend/pkg/kubeparams"
)

// Event is one proxied API call, recorded whether it succeeded or not. It is
// deliberately flat: an audit trail is read by a SIEM far more often than by a
// person, and nesting buys nothing.
type Event struct {
	At        time.Time
	UserID    uint
	Username  string
	ClusterID uint
	Cluster   string
	// Verb is the Kubernetes verb the request maps onto ("get", "create", …),
	// which is what an auditor reasons in. Method keeps the raw HTTP truth.
	Verb   string
	Method string
	// Path is the API path with its query string, so a `kubectl get pods -w`
	// is distinguishable from a plain list.
	Path string
	// Namespace and Resource are parsed out of the path when it looks like a
	// Kubernetes API URL, and empty when it does not.
	Namespace string
	Resource  string
	// Name is the object the call addressed. Every verb but one names it in
	// the path; a create posts to the collection, so its name is taken from
	// the API server's answer instead (see ObjectName) and is empty when the
	// create was refused — a name that was never written is not guessed at.
	Name string
	// Impersonated* is the identity KubeMG asserted to the API server. This is
	// the crux of the record: it ties a KubeMG account to the Kubernetes
	// subject that actually performed the action.
	ImpersonatedUser   string
	ImpersonatedGroups []string
	// WithheldTeamGroups are the caller's team groups KubeMG did not assert
	// because the cluster's agent was not yet confirmed to allow them (see
	// TeamGroups). Empty on almost every record.
	WithheldTeamGroups []string
	Status             int
	Duration           time.Duration
	// Error explains a call that never reached the API server.
	Error string
	// RefusedBy is RefusedByKubeMG when KubeMG refused the call itself — a
	// namespace outside the grant, a guardrail, a check the API layer makes
	// before the tunnel — and empty otherwise, so an auditor can tell "KubeMG
	// said no" from "the cluster said no" without reading the message.
	RefusedBy string

	// Streaming marks a long-lived call — exec, attach, watch, logs -f. Such a
	// call is recorded twice, once when it opens and once when it ends, because
	// a session that runs for an hour must not be invisible until it stops.
	Streaming bool
	Phase     string
	// BytesOut and BytesIn are filled on the closing record: what came back
	// from the cluster, and what the user typed into it.
	BytesOut int64
	BytesIn  int64
	// SessionID identifies one interactive session, carried on both of its
	// records. It is also what a terminal recording is filed under, so it is the
	// join between a line in the trail and the replay of it.
	SessionID string

	// GuardrailPolicy names the safety policy this call matched, and
	// GuardrailAction is what the match did — "block" or "warn". Both are empty
	// on the overwhelming majority of records.
	//
	// A warn-only match is recorded exactly like a block, minus the refusal. That
	// is the entire point of the mode: a rule is rolled out in warn, the trail is
	// read to find out what it would have caught, and only then is it armed.
	GuardrailPolicy string
	GuardrailAction string

	// Diff is the field-level structural diff of a manifest write (see
	// pkg/objdiff), already JSON-encoded by the caller that computed it —
	// this package does not import objdiff so that a proxy built to relay
	// arbitrary API calls does not also have to know how to decode a
	// Kubernetes manifest. It is set by Call's diff parameter and only ever
	// reaches the audit row on the success path: Call clears it before
	// recording a guardrail refusal, a tunnel failure, or a non-2xx response
	// from the cluster, because the roadmap rule this exists for is "never
	// stored for a refused write" and the one place that can honestly tell a
	// refusal from a success is the call that just made the round trip.
	Diff []byte
}

// Audit phases for a streaming call. A non-streaming call carries neither.
const (
	PhaseOpen  = "open"
	PhaseClose = "close"
)

// Auditor records proxied API actions.
type Auditor interface {
	Record(ctx context.Context, event Event)
}

// SlogAuditor writes audit records as structured logs. Shipping them to stdout
// keeps the container's log stream the single collection point; a database sink
// can implement Auditor later without touching the proxy.
type SlogAuditor struct {
	logger *slog.Logger
}

// NewAuditor builds an auditor over the given logger, defaulting to JSON on
// stderr so records survive without any configuration.
func NewAuditor(logger *slog.Logger) *SlogAuditor {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	return &SlogAuditor{logger: logger}
}

// Record emits one audit line. A failed call logs at warn so the stream can be
// filtered down to refusals without reprocessing every successful read.
func (a *SlogAuditor) Record(ctx context.Context, event Event) {
	attrs := []any{
		slog.String("audit", "kubemg.proxy"),
		slog.Time("timestamp", event.At),
		slog.Uint64("user_id", uint64(event.UserID)),
		slog.String("username", event.Username),
		slog.Uint64("cluster_id", uint64(event.ClusterID)),
		slog.String("cluster", event.Cluster),
		slog.String("verb", event.Verb),
		slog.String("method", event.Method),
		slog.String("uri", event.Path),
		slog.String("impersonate_user", event.ImpersonatedUser),
		slog.String("impersonate_groups", strings.Join(event.ImpersonatedGroups, ",")),
		slog.Int("status_code", event.Status),
		slog.Int64("duration_ms", event.Duration.Milliseconds()),
	}
	if len(event.WithheldTeamGroups) > 0 {
		attrs = append(attrs, slog.String("withheld_team_groups", strings.Join(event.WithheldTeamGroups, ",")))
	}
	// The same two facts the stored row carries, from the same place: a SIEM
	// correlating on source address should not have to join against the table to
	// get one.
	if source := SourceFrom(ctx).Truncate(); source.Addr != "" || source.UserAgent != "" {
		attrs = append(attrs,
			slog.String("source_addr", source.Addr),
			slog.String("user_agent", source.UserAgent),
		)
	}
	if via := ViaFrom(ctx); via != "" {
		attrs = append(attrs, slog.String("via", via))
	}
	if event.Namespace != "" {
		attrs = append(attrs, slog.String("namespace", event.Namespace))
	}
	if event.Resource != "" {
		attrs = append(attrs, slog.String("resource", event.Resource))
	}
	if event.Name != "" {
		attrs = append(attrs, slog.String("name", event.Name))
	}
	if event.Error != "" {
		attrs = append(attrs, slog.String("error", event.Error))
	}
	if event.RefusedBy != "" {
		attrs = append(attrs, slog.String("refused_by", event.RefusedBy))
	}
	if event.Streaming {
		attrs = append(attrs, slog.Bool("streaming", true), slog.String("phase", event.Phase))
	}
	if event.SessionID != "" {
		attrs = append(attrs, slog.String("session_id", event.SessionID))
	}
	if event.GuardrailPolicy != "" {
		attrs = append(attrs,
			slog.String("guardrail_policy", event.GuardrailPolicy),
			slog.String("guardrail_action", event.GuardrailAction),
		)
	}
	if event.BytesOut != 0 || event.BytesIn != 0 {
		attrs = append(attrs,
			slog.Int64("bytes_out", event.BytesOut),
			slog.Int64("bytes_in", event.BytesIn),
		)
	}

	level := slog.LevelInfo
	if event.Error != "" || event.Status >= http.StatusBadRequest {
		level = slog.LevelWarn
	}
	a.logger.Log(ctx, level, "proxied kubernetes api call", attrs...)
}

// VerbFor maps an HTTP method onto the Kubernetes verb it performs. A GET is
// reported as "list" when the path addresses a collection rather than a named
// object, because "get secrets" and "list secrets" are very different lines to
// find in an audit trail. Like the API server's request-info resolver, it reads
// `watch` only on a collection: a GET on a named object is a get whatever its
// query says, and the cluster answers it once.
func VerbFor(method, path string) string {
	// An interactive session is reported by what it is. Recording a shell in a
	// production pod as a "get" would bury the single most sensitive thing in
	// the trail under the most common one.
	parsed := ParsePath(path)
	switch parsed.Subresource {
	case "exec", "attach", "portforward":
		return parsed.Subresource
	}

	switch method {
	case http.MethodPost:
		return "create"
	case http.MethodPut:
		return "update"
	case http.MethodPatch:
		return "patch"
	case http.MethodDelete:
		return "delete"
	case http.MethodGet:
		if parsed.Subresource == "log" {
			return "log"
		}
		if parsed.Name != "" {
			return "get"
		}
		if watchRequested(path) {
			return "watch"
		}
		return "list"
	default:
		return strings.ToLower(method)
	}
}

// watchRequested reports whether the API server will treat the call as a
// watch. Any spelling it streams on must be recorded as one: a watch filed
// under "list" names the wrong verb and loses the floor selective audit keeps
// for streaming calls. Past net/url's parameter limit the gateway refuses the
// call before anything routes on this, and its record still names the watch
// the caller asked for, so the query is read past the limit.
func watchRequested(path string) bool {
	return kubeparams.Bool(kubeparams.QueryPastLimit(path), "watch")
}

// APIPath is the Kubernetes-shaped decomposition of a request path. Fields are
// empty when the path does not match the API layout, which is the case for
// /version, /healthz and the discovery endpoints.
type APIPath struct {
	Namespace string
	Resource  string
	Name      string
	// Subresource is the trailing segment for calls like pods/log or pods/exec,
	// the ones an auditor cares about most.
	Subresource string
}

// ParsePath decomposes a Kubernetes API path. It handles both the legacy core
// group (/api/v1/…) and the grouped APIs (/apis/<group>/<version>/…), with or
// without a namespace scope.
func ParsePath(path string) APIPath {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}

	parts := []string{}
	for _, part := range strings.Split(path, "/") {
		if part != "" {
			parts = append(parts, part)
		}
	}

	// Drop the API root so both /api/v1/… and /apis/g/v1/… leave the same tail.
	switch {
	case len(parts) >= 2 && parts[0] == "api":
		parts = parts[2:]
	case len(parts) >= 3 && parts[0] == "apis":
		parts = parts[3:]
	default:
		return APIPath{}
	}

	var out APIPath
	if len(parts) >= 2 && parts[0] == "namespaces" && len(parts) != 2 {
		// /namespaces/<ns>/<resource>… — a namespace-scoped call. A bare
		// /namespaces/<ns> is an operation *on* the namespace object instead,
		// so it falls through to the cluster-scoped branch below.
		out.Namespace = parts[1]
		parts = parts[2:]
	}

	if len(parts) > 0 {
		out.Resource = parts[0]
	}
	if len(parts) > 1 {
		out.Name = parts[1]
	}
	if len(parts) > 2 {
		out.Subresource = parts[2]
	}
	return out
}

// maxObjectName is the longest name the API server accepts for any object (a
// DNS subdomain), and the width of the audit column that stores it.
const maxObjectName = 253

// ObjectName is the name an audit record carries for the object a call
// addressed. The path is the answer for every verb that names its object in the
// URL. A list or watch names one only through its field selector, and the name
// is the one the API server's request-info resolver takes from it, which is
// what RBAC and the cluster's own audit log see (kubeparams.SelectedName). A
// create posts to the collection, so the only honest source is the API
// server's own answer: on success it returns the object it wrote, generateName
// resolved, as metadata.name. The request body is never read for it — what the
// caller asked for is not what the cluster created.
//
// It answers empty rather than guessing for a create that did not succeed, and
// for an answer it cannot read as it stands: a body still compressed, or
// encoded as anything but JSON (kubectl may ask for protobuf). The tunnel is a
// trust boundary and a query is the caller's, so a name from either that is
// not a plausible object name is dropped. resp is nil before the call is made.
func ObjectName(parsed APIPath, verb, path string, resp *Response) string {
	if parsed.Name != "" {
		return parsed.Name
	}
	if verb == "list" || verb == "watch" {
		return plausibleName(kubeparams.SelectedName(kubeparams.Query(path)))
	}
	if verb != "create" || resp == nil || resp.Status < 200 || resp.Status > 299 || len(resp.Body) == 0 {
		return ""
	}
	if encoding := strings.TrimSpace(headerValue(resp.Header, "Content-Encoding")); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return ""
	}
	if contentType := headerValue(resp.Header, "Content-Type"); contentType != "" && !strings.Contains(strings.ToLower(contentType), "json") {
		return ""
	}
	var object struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(resp.Body, &object); err != nil {
		return ""
	}
	return plausibleName(object.Metadata.Name)
}

// plausibleName drops a name no object could have: one longer than the API
// server accepts, which is also the width of the audit column, or one with a
// control character in it.
func plausibleName(name string) string {
	if len(name) > maxObjectName || strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return ""
	}
	return name
}
