package bastion

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/kubemg/kubemg/backend/pkg/db"
)

func gzipped(t *testing.T, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	if _, err := writer.Write(plain); err != nil {
		t.Fatalf("gzip: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("gzip: %v", err)
	}
	return buf.Bytes()
}

func gzipResponse(body []byte) *Response {
	return &Response{
		Status: http.StatusOK,
		Header: map[string][]string{
			"Content-Type":     {"application/json"},
			"Content-Encoding": {"gzip"},
			"Content-Length":   {"42"},
		},
		Body: body,
	}
}

// The caller sees the body the API server meant, and nothing that still claims
// it is compressed.
func TestDecodeBodyUndoesGzip(t *testing.T) {
	resp := gzipResponse(gzipped(t, []byte(`{"kind":"PodList"}`)))
	if err := decodeBody(resp, maxDecodedBody); err != nil {
		t.Fatalf("decodeBody: %v", err)
	}
	if string(resp.Body) != `{"kind":"PodList"}` {
		t.Fatalf("body = %q", resp.Body)
	}
	if headerValue(resp.Header, "Content-Encoding") != "" || headerValue(resp.Header, "Content-Length") != "" {
		t.Fatalf("encoding headers survived: %v", resp.Header)
	}
	if headerValue(resp.Header, "Content-Type") != "application/json" {
		t.Fatalf("an unrelated header was dropped: %v", resp.Header)
	}
}

// A small answer the API server did not compress passes through untouched.
func TestDecodeBodyLeavesAnUncompressedBodyAlone(t *testing.T) {
	resp := &Response{Status: http.StatusOK, Body: []byte(`{}`)}
	if err := decodeBody(resp, maxDecodedBody); err != nil || string(resp.Body) != `{}` {
		t.Fatalf("decodeBody = %v, body %q", err, resp.Body)
	}
}

// The ceiling counts what the body becomes, not what crossed the tunnel: a
// few kilobytes of gzip that expand past it are refused, and a body exactly at
// it is not.
func TestDecodeBodyBoundsTheDecompressedSize(t *testing.T) {
	const limit = 1024
	exact := gzipResponse(gzipped(t, bytes.Repeat([]byte("a"), limit)))
	if err := decodeBody(exact, limit); err != nil {
		t.Fatalf("a body at the limit was refused: %v", err)
	}

	bomb := gzipped(t, make([]byte, maxDecodedBody+1))
	if len(bomb) > 64<<10 {
		t.Fatalf("test premise: the bomb should be small on the wire, got %d bytes", len(bomb))
	}
	if err := decodeBody(gzipResponse(bomb), maxDecodedBody); !errors.Is(err, errDecodedTooLarge) {
		t.Fatalf("decodeBody = %v, want errDecodedTooLarge", err)
	}
}

// A body that claims gzip and is not is an error, never garbage handed on as
// JSON.
func TestDecodeBodyRefusesACorruptStream(t *testing.T) {
	truncated := gzipped(t, []byte(strings.Repeat(`{"kind":"Pod"}`, 100)))
	for _, body := range [][]byte{[]byte("not gzip"), truncated[:len(truncated)/2]} {
		if err := decodeBody(gzipResponse(body), maxDecodedBody); err == nil {
			t.Errorf("decodeBody(%q...) accepted a corrupt stream", body[:min(len(body), 8)])
		}
	}
}

// End to end through the tunnel: Call asks for gzip, the agent passes the
// compressed answer on as it came, and the caller gets it decoded.
func TestCallAsksForGzipAndDecodesTheAnswer(t *testing.T) {
	h := newHarness(t)
	cluster := h.addCluster(1, "prod-eu", "kmg_valid")
	user := h.addUser(10, "alice", db.SystemRoleUser)

	agent, err := h.dialAgent("kmg_valid", func(Request) Response {
		return *gzipResponse(gzipped(t, []byte(`{"kind":"PodList","items":[]}`)))
	})
	if err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	waitFor(t, func() bool { return h.gateway.Registry().Connected(1) })

	grant := db.UserClusterAccess{UserID: user.ID, ClusterID: cluster.ID, K8sRole: db.K8sRoleView}
	resp, err := h.proxy.Call(context.Background(), user, h.row(1), grant, http.MethodGet, "/api/v1/pods", nil, nil)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if string(resp.Body) != `{"kind":"PodList","items":[]}` {
		t.Fatalf("body = %q", resp.Body)
	}

	seen := agent.requests()
	if len(seen) != 1 || headerValue(seen[0].Header, "Accept-Encoding") != "gzip" {
		t.Fatalf("Call did not ask for gzip: %v", seen)
	}
}

// A body past the ceiling fails the call as the agent's own refusal did, and
// the trail records it as the failure it was.
func TestCallRefusesAnAnswerThatExpandsPastTheCeiling(t *testing.T) {
	h := newHarness(t)
	cluster := h.addCluster(1, "prod-eu", "kmg_valid")
	user := h.addUser(10, "alice", db.SystemRoleUser)

	bomb := gzipped(t, make([]byte, maxDecodedBody+1))
	if _, err := h.dialAgent("kmg_valid", func(Request) Response { return *gzipResponse(bomb) }); err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	waitFor(t, func() bool { return h.gateway.Registry().Connected(1) })

	grant := db.UserClusterAccess{UserID: user.ID, ClusterID: cluster.ID, K8sRole: db.K8sRoleView}
	_, err := h.proxy.Call(context.Background(), user, h.row(1), grant, http.MethodGet, "/api/v1/pods", nil, nil)
	var callErr *CallError
	if !errors.As(err, &callErr) || callErr.Status != http.StatusBadGateway {
		t.Fatalf("Call = %v, want a 502", err)
	}
	if !IsResponseTooLarge(err) {
		t.Fatal("a body refused for its decoded size must be marked TooLarge, so a list can ask for less")
	}

	events := h.audit.events()
	if len(events) != 1 || events[0].Status != http.StatusBadGateway || events[0].Error == "" {
		t.Fatalf("audit = %+v, want one failed record", events)
	}
}

// The agent's own size refusal arrives as a response error string; it is marked
// TooLarge too, while any other agent error is not (#401).
func TestCallMarksTheAgentsSizeRefusal(t *testing.T) {
	for _, tc := range []struct {
		agentErr string
		tooLarge bool
	}{
		{agentResponseTooLarge, true},
		{errResponseTooLarge.Error(), true},
		{"dial tcp 10.0.0.1:443: connect: connection refused", false},
	} {
		h := newHarness(t)
		cluster := h.addCluster(1, "prod-eu", "kmg_valid")
		user := h.addUser(10, "alice", db.SystemRoleUser)
		agentErr := tc.agentErr
		if _, err := h.dialAgent("kmg_valid", func(Request) Response { return Response{Error: agentErr} }); err != nil {
			t.Fatalf("dial agent: %v", err)
		}
		waitFor(t, func() bool { return h.gateway.Registry().Connected(1) })

		grant := db.UserClusterAccess{UserID: user.ID, ClusterID: cluster.ID, K8sRole: db.K8sRoleView}
		_, err := h.proxy.Call(context.Background(), user, h.row(1), grant, http.MethodGet, "/api/v1/secrets", nil, nil)
		if err == nil {
			t.Fatalf("%q: Call succeeded", tc.agentErr)
		}
		if got := IsResponseTooLarge(err); got != tc.tooLarge {
			t.Errorf("%q: IsResponseTooLarge = %v, want %v", tc.agentErr, got, tc.tooLarge)
		}
	}
}

// The agent sends its refusal as exactly this text, and every server already
// deployed compares it the same way, so an agent that is upgraded first must
// still be recognised. The agent module pins the same string on its side.
func TestTheAgentsSizeRefusalIsMatchedExactly(t *testing.T) {
	const onTheWire = "response from the API server is too large to tunnel"
	if agentResponseTooLarge != onTheWire || !responseTooLarge(onTheWire) {
		t.Fatalf("the agent's refusal %q is not recognised", onTheWire)
	}
	if responseTooLarge(onTheWire + " (limit 8 MiB)") {
		t.Fatal("a refusal with anything appended must not match: only the exact text is the agent's")
	}
}

// A kubectl or helm caller reads the setting that raises the limit, once, and
// no number: the server cannot know the agent's. Reached through the proxy route
// a kubeconfig uses, not the console's Call.
func TestKubectlRefusalNamesTheSettingAndNoLimit(t *testing.T) {
	for _, tc := range []struct{ agentErr, want string }{
		{agentResponseTooLarge, "KUBEMG_TUNNEL_MAX_RESPONSE_BYTES"},
		{errResponseTooLarge.Error(), "KUBEMG_TUNNEL_MAX_RESPONSE_BYTES"},
	} {
		got := kubectlRefusal(tc.agentErr)
		if strings.Count(got, tc.want) != 1 {
			t.Errorf("%q names the setting %d times: %q", tc.agentErr, strings.Count(got, tc.want), got)
		}
		if strings.Contains(got, " MiB;") || strings.Contains(got, "limit ") {
			t.Errorf("%q states a limit the server cannot know: %q", tc.agentErr, got)
		}
	}
	if got := kubectlRefusal("dial tcp: refused"); got != "dial tcp: refused" {
		t.Errorf("an unrelated error was changed: %q", got)
	}
}

// The console keeps the plain text: raising the setting does not help its reads.
func TestConsoleRefusalDoesNotNameTheSetting(t *testing.T) {
	h := newHarness(t)
	h.gateway.responseLimit = 32 << 20
	cluster := h.addCluster(1, "prod-eu", "kmg_valid")
	user := h.addUser(10, "alice", db.SystemRoleUser)
	if _, err := h.dialAgent("kmg_valid", func(Request) Response { return Response{Error: agentResponseTooLarge} }); err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	waitFor(t, func() bool { return h.gateway.Registry().Connected(1) })

	grant := db.UserClusterAccess{UserID: user.ID, ClusterID: cluster.ID, K8sRole: db.K8sRoleView}
	_, err := h.proxy.Call(context.Background(), user, h.row(1), grant, http.MethodGet, "/api/v1/secrets", nil, nil)
	if !IsResponseTooLarge(err) {
		t.Fatalf("the refusal must still be recognised, got %v", err)
	}
	if strings.Contains(err.Error(), "KUBEMG_TUNNEL_MAX_RESPONSE_BYTES") {
		t.Fatalf("the console's message suggests a setting that cannot help it: %q", err.Error())
	}
}

// Through the route a kubeconfig uses, which is where helm list lands: the agent's
// size refusal reaches the caller with the setting named once, and no limit.
func TestProxyRouteNamesTheSettingForAKubectlCaller(t *testing.T) {
	for _, agentErr := range []string{agentResponseTooLarge, errResponseTooLarge.Error()} {
		h := newHarness(t)
		h.addCluster(1, "prod-eu", "kmg_valid")
		admin := h.addUser(10, "admin", db.SystemRoleAdmin)
		if _, err := h.dialAgent("kmg_valid", func(Request) Response { return Response{Error: agentErr} }); err != nil {
			t.Fatalf("dial agent: %v", err)
		}
		waitFor(t, func() bool { return h.gateway.Registry().Connected(1) })

		resp := h.proxyRequest(http.MethodGet, "/api/v1/clusters/1/proxy/api/v1/secrets", h.token(admin))
		// The Status's message, which is the part kubectl and helm print.
		var status struct {
			Message string `json:"message"`
		}
		err := json.NewDecoder(resp.Body).Decode(&status)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway || err != nil {
			t.Fatalf("status = %d, decode error %v; want a 502 Status", resp.StatusCode, err)
		}
		text := status.Message
		if n := strings.Count(text, "KUBEMG_TUNNEL_MAX_RESPONSE_BYTES"); n != 1 {
			t.Errorf("%q: the setting is named %d times: %s", agentErr, n, text)
		}
		if strings.Contains(text, "limit ") {
			t.Errorf("%q: the message states a limit: %s", agentErr, text)
		}
	}
}
