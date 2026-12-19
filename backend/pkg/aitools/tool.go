// Package aitools is what an assistant may ask of KubeMG: one registry of
// read-only tools, shared by the MCP endpoint and the console's own assistant.
//
// A tool is a read that already exists. It names one route of this server's
// API, and the read is made through that route as the person asking (see
// Reader), so their grant, its namespaces, the guardrails, the pacing and every
// refusal are the ones the console already meets. Nothing here decides who may
// see what, and nothing here may: a second place that did would be the one that
// drifts.
//
// What the package adds is the shape of the answer. A console row carries
// everything a page might draw; an assistant pays for every field it is sent and
// is warned about a long answer. So each answer is reduced to what answers a
// question, scrubbed of anything that looks like a credential, and cut to
// maxAnswer — and it says when it was cut.
package aitools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
)

// Answer is one route's response.
type Answer struct {
	Status int
	Body   []byte
	// ByCluster says a 4xx was the cluster's own rather than KubeMG's.
	ByCluster bool
}

// Reader makes one GET of this server's own API as the person asking. path
// starts after /api/v1. It is called from several goroutines at once.
type Reader interface {
	Read(ctx context.Context, path string, query url.Values) (Answer, error)
}

// Caller is who a tool runs for.
type Caller struct {
	Reader Reader
	// ClusterID holds every tool to one cluster: a machine token's, or the one
	// under investigation. Zero is every cluster the account reaches.
	ClusterID uint
}

// Target is the object a call was about, for the audit record.
type Target struct {
	ClusterID             uint
	Namespace, Kind, Name string
}

// Who refused a call.
const (
	RefusedByKubeMG  = "kubemg"
	RefusedByCluster = "cluster"
)

// Result is a finished call. Text is what the assistant reads, whether it is an
// answer or the reason there is none.
type Result struct {
	Text      string
	Status    int
	Error     string
	RefusedBy string
	Target    Target
	// Arguments are the ones the call was made with, for the audit record.
	Arguments url.Values
}

// Failed reports whether the call produced no answer.
func (r Result) Failed() bool { return r.Error != "" }

// Tool is one thing an assistant can ask.
type Tool struct {
	Name  string
	Title string
	// Description is one sentence, which is what a model picks a tool by.
	Description string

	params []param
	run    func(ctx context.Context, call *call) (any, error)
}

type paramKind string

const (
	kindString paramKind = "string"
	kindInt    paramKind = "integer"
	kindBool   paramKind = "boolean"
)

// param is one argument. The schema an assistant is shown and the check its
// arguments go through are both built from this list, so they cannot disagree.
type param struct {
	name        string
	kind        paramKind
	description string
	required    bool
	enum        []string
	min, max    int
	// object says the value names something in Kubernetes and goes into a path
	// or a selector, so it is held to the characters such a name may have.
	object bool
}

// Schema is the tool's arguments as JSON Schema.
func (t Tool) Schema() map[string]any {
	properties := map[string]any{}
	required := []string{}
	for _, p := range t.params {
		property := map[string]any{"type": string(p.kind), "description": p.description}
		if len(p.enum) > 0 {
			property["enum"] = p.enum
		}
		if p.kind == kindInt && p.max > 0 {
			property["minimum"], property["maximum"] = p.min, p.max
		}
		properties[p.name] = property
		if p.required {
			required = append(required, p.name)
		}
	}
	schema := map[string]any{
		"type":                 "object",
		"properties":           properties,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

// HeldSchema is Schema for an assistant held to one cluster: it is not asked for
// a cluster, because there is nothing to choose.
func (t Tool) HeldSchema() map[string]any {
	schema := t.Schema()
	delete(schema["properties"].(map[string]any), argCluster)
	if required, ok := schema["required"].([]string); ok {
		schema["required"] = slices.DeleteFunc(required, func(name string) bool { return name == argCluster })
	}
	return schema
}

// call is one run of a tool.
type call struct {
	caller Caller
	args   map[string]any
}

func (c *call) str(name string) string {
	value, _ := c.args[name].(string)
	return value
}

func (c *call) flag(name string) bool {
	value, _ := c.args[name].(bool)
	return value
}

// num reads an integer argument, or fallback when it was left out.
func (c *call) num(name string, fallback int) int {
	if value, ok := c.args[name].(int); ok {
		return value
	}
	return fallback
}

func (c *call) cluster() uint { return uint(c.num(argCluster, 0)) }

// readError is an answer that was not a 200, in the server's own words.
type readError struct {
	status  int
	message string
	by      string
}

func (e *readError) Error() string {
	who := "KubeMG"
	if e.by == RefusedByCluster {
		who = "The cluster"
	}
	switch {
	case e.status >= http.StatusInternalServerError:
		return fmt.Sprintf("The read failed (%d): %s", e.status, e.message)
	case e.status == http.StatusNotFound:
		return fmt.Sprintf("%s found nothing there (404): %s", who, e.message)
	default:
		return fmt.Sprintf("%s refused this (%d): %s", who, e.status, e.message)
	}
}

// badArgument refuses what the assistant asked for before any read is made.
func badArgument(format string, args ...any) error {
	return &readError{status: http.StatusBadRequest, by: RefusedByKubeMG, message: fmt.Sprintf(format, args...)}
}

// read makes one GET and decodes it. Numbers are kept as written: a byte count
// turned into a float comes back as 1.073741824e+09.
func (c *call) read(ctx context.Context, path string, query url.Values) (map[string]any, error) {
	for name, values := range query {
		if len(values) == 0 || values[0] == "" {
			query.Del(name)
		}
	}
	answer, err := c.caller.Reader.Read(ctx, path, query)
	if err != nil {
		return nil, &readError{status: http.StatusInternalServerError, message: err.Error()}
	}
	if answer.Status < 200 || answer.Status > 299 {
		refused := &readError{status: answer.Status, message: errorMessage(answer)}
		if answer.Status < http.StatusInternalServerError {
			refused.by = RefusedByKubeMG
			if answer.ByCluster {
				refused.by = RefusedByCluster
			}
		}
		return nil, refused
	}
	decoder := json.NewDecoder(bytes.NewReader(answer.Body))
	decoder.UseNumber()
	var out map[string]any
	if err := decoder.Decode(&out); err != nil || out == nil {
		return nil, &readError{status: http.StatusBadGateway, message: "the answer could not be read"}
	}
	return out, nil
}

// readCluster is read under the call's own cluster.
func (c *call) readCluster(ctx context.Context, path string, query url.Values) (map[string]any, error) {
	return c.read(ctx, fmt.Sprintf("/clusters/%d%s", c.cluster(), path), query)
}

func errorMessage(answer Answer) string {
	var payload struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(answer.Body, &payload) == nil && strings.TrimSpace(payload.Error) != "" {
		return payload.Error
	}
	if text := http.StatusText(answer.Status); text != "" {
		return text
	}
	return "status " + strconv.Itoa(answer.Status)
}

// Run answers one call. It never panics and never returns an error of its own:
// whatever went wrong is in the Result, as a sentence the assistant can repeat.
func (t Tool) Run(ctx context.Context, caller Caller, raw json.RawMessage) (result Result) {
	defer func() {
		if recovered := recover(); recovered != nil {
			// Caught here because a tool may run on a goroutine no HTTP recovery
			// covers, where one bad answer would take the server down.
			slog.Error("an assistant tool panicked", slog.String("tool", t.Name),
				slog.Any("panic", recovered), slog.String("stack", string(debug.Stack())))
			result = fail(result, &readError{status: http.StatusInternalServerError, message: "the tool failed"})
		}
	}()

	args, err := t.parse(raw)
	if err != nil {
		return fail(result, err)
	}
	current := &call{caller: caller, args: args}
	if err := t.hold(current); err != nil {
		result.Target, result.Arguments = targetOf(current), argumentsOf(args)
		return fail(result, err)
	}
	result.Target, result.Arguments = targetOf(current), argumentsOf(args)

	value, err := t.run(ctx, current)
	if err != nil {
		return fail(result, err)
	}
	text, err := render(value)
	if err != nil {
		return fail(result, err)
	}
	result.Status, result.Text = http.StatusOK, text
	return result
}

func fail(result Result, err error) Result {
	refused := &readError{}
	if !errors.As(err, &refused) {
		refused = &readError{status: http.StatusInternalServerError, message: err.Error()}
	}
	refused.message = Scrub(refused.message)
	result.Status, result.RefusedBy = refused.status, refused.by
	result.Error = refused.message
	result.Text = refused.Error()
	return result
}

// hold keeps the call to the caller's one cluster, when it has one. A cluster
// left out is that one; a different one is refused rather than swapped, or the
// assistant would describe the wrong cluster under the right name.
func (t Tool) hold(c *call) error {
	index := slices.IndexFunc(t.params, func(p param) bool { return p.name == argCluster })
	if index < 0 {
		return nil
	}
	asked := c.cluster()
	if held := c.caller.ClusterID; held != 0 {
		if asked != 0 && asked != held {
			return &readError{status: http.StatusForbidden, by: RefusedByKubeMG,
				message: fmt.Sprintf("this connection is held to cluster %d", held)}
		}
		c.args[argCluster] = int(held)
		return nil
	}
	if asked == 0 && t.params[index].required {
		return badArgument("%s needs a %s; clusters_list names them", t.Name, argCluster)
	}
	return nil
}

func targetOf(c *call) Target {
	target := Target{ClusterID: c.cluster(), Namespace: c.str(argNamespace), Kind: c.str(argKind), Name: c.str(argName)}
	if pod := c.str(argPod); pod != "" && target.Name == "" {
		target.Kind, target.Name = "pods", pod
	}
	return target
}

// maxRecordedArgument bounds one argument in the audit record.
const maxRecordedArgument = 200

func argumentsOf(args map[string]any) url.Values {
	out := url.Values{}
	for name, value := range args {
		text := Scrub(fmt.Sprint(value))
		if len(text) > maxRecordedArgument {
			text = strings.ToValidUTF8(text[:maxRecordedArgument], "")
		}
		out.Set(name, text)
	}
	return out
}

// objectName is what may stand in for a name in Kubernetes: a DNS name, plus
// the colons RBAC objects carry and the slashes and dots of a crd: kind. It
// cannot hold a path segment of its own, a query or a space.
var objectName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._:-]*[A-Za-z0-9])?$`)

// parse checks the arguments against the tool's parameters. Models send "4" for
// 4 and "true" for true often enough that both are read; anything else that does
// not fit is refused with the parameter named, which is what lets the next
// attempt be right.
func (t Tool) parse(raw json.RawMessage) (map[string]any, error) {
	given := map[string]any{}
	if text := strings.TrimSpace(string(raw)); text != "" && text != "null" {
		decoder := json.NewDecoder(strings.NewReader(text))
		decoder.UseNumber()
		if err := decoder.Decode(&given); err != nil {
			return nil, badArgument("the arguments are not a JSON object")
		}
	}
	args := map[string]any{}
	for name := range given {
		if !slices.ContainsFunc(t.params, func(p param) bool { return p.name == name }) {
			known := make([]string, len(t.params))
			for i, p := range t.params {
				known[i] = p.name
			}
			return nil, badArgument("%s has no argument %q; it takes %s", t.Name, clip(name, 40), strings.Join(known, ", "))
		}
	}
	for _, p := range t.params {
		value, present := given[p.name]
		if !present || value == nil || value == "" {
			if p.required && p.name != argCluster {
				return nil, badArgument("%s needs %s", t.Name, p.name)
			}
			continue
		}
		parsed, err := p.parse(value)
		if err != nil {
			return nil, err
		}
		args[p.name] = parsed
	}
	return args, nil
}

func (p param) parse(value any) (any, error) {
	text := strings.TrimSpace(fmt.Sprint(value))
	switch p.kind {
	case kindInt:
		// Through a float, because 200.0 is a whole number in JSON.
		number, err := strconv.ParseFloat(text, 64)
		// Bounded even where the parameter is not: a number no column can hold
		// would fail the audit batch it is written in, other people's rows with it.
		if err != nil || number != math.Trunc(number) || number < float64(p.min) || number > math.MaxInt32 ||
			(p.max > 0 && number > float64(p.max)) {
			if p.max > 0 {
				return nil, badArgument("%s must be a whole number from %d to %d", p.name, p.min, p.max)
			}
			return nil, badArgument("%s must be a whole number", p.name)
		}
		return int(number), nil
	case kindBool:
		parsed, err := strconv.ParseBool(strings.ToLower(text))
		if err != nil {
			return nil, badArgument("%s must be true or false", p.name)
		}
		return parsed, nil
	}
	if _, isText := value.(string); !isText {
		return nil, badArgument("%s must be text", p.name)
	}
	if p.name == argKind {
		kind, err := normalizeKind(text, p.enum)
		if err != nil {
			return nil, err
		}
		return kind, nil
	}
	if len(p.enum) > 0 && !slices.Contains(p.enum, text) {
		return nil, badArgument("%s must be one of %s", p.name, strings.Join(p.enum, ", "))
	}
	if p.object && (len(text) > 253 || !objectName.MatchString(text)) {
		return nil, badArgument("%s is not a name Kubernetes allows", p.name)
	}
	if len(text) > 500 {
		return nil, badArgument("%s is longer than 500 characters", p.name)
	}
	return text, nil
}

// customKind addresses a discovered kind, as the console does.
var customKind = regexp.MustCompile(`^crd:[a-z0-9]([a-z0-9.-]*[a-z0-9])?/[a-z0-9]+/[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

// normalizeKind reads a kind the way people and models write it - Pod, pods,
// deployment - as the plural this API uses.
func normalizeKind(text string, known []string) (string, error) {
	kind := strings.ToLower(text)
	if strings.HasPrefix(kind, "crd:") {
		if !customKind.MatchString(kind) {
			return "", badArgument("a custom resource's kind is crd:{group}/{version}/{plural}, as resources_list kind=crds gives it")
		}
		// Whether this tool takes one is said by the route it calls.
		return kind, nil
	}
	for _, candidate := range []string{kind, kind + "s", kind + "es", strings.TrimSuffix(kind, "y") + "ies"} {
		if slices.Contains(known, candidate) {
			return candidate, nil
		}
	}
	return "", badArgument("kind must be one of %s", strings.Join(known, ", "))
}

func clip(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	return strings.ToValidUTF8(text[:limit], "") + "…"
}
