package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubemg/kubemg/cli/internal/store"
)

// fakeMCP is the assistant half of a kubemg server: it mints a token per
// session and answers messages, recording what it was sent.
type fakeMCP struct {
	*httptest.Server
	mu      sync.Mutex
	session string // the refresh token it accepts; empty accepts none
	minted  int
	live    string // the access token it accepts
	ttl     time.Duration
	headers []http.Header
	bodies  []string
	answer  func(w http.ResponseWriter, r *http.Request, message map[string]any)
}

func newFakeMCP(t *testing.T) *fakeMCP {
	t.Helper()
	f := &fakeMCP{session: "kmgr_secret", ttl: 15 * time.Minute}
	f.answer = func(w http.ResponseWriter, _ *http.Request, message map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		// Indented on purpose: the bridge owes its reader one line.
		out, _ := json.MarshalIndent(map[string]any{"jsonrpc": "2.0", "id": message["id"],
			"result": map[string]any{"method": message["method"], "protocolVersion": "2025-11-25"}}, "", "  ")
		_, _ = w.Write(out)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/auth/cli/mcp", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.session == "" || r.Header.Get("Authorization") != "Bearer "+f.session {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"this CLI session was revoked; run kubemg login"}`)
			return
		}
		f.minted++
		f.live = "access-" + string(rune('0'+f.minted))
		_ = json.NewEncoder(w).Encode(map[string]any{"token": f.live, "expires_at": time.Now().Add(f.ttl)})
	})
	mux.HandleFunc("POST /api/v1/mcp", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		allowed := r.Header.Get("Authorization") == "Bearer "+f.live
		f.headers = append(f.headers, r.Header.Clone())
		f.bodies = append(f.bodies, string(body))
		answer := f.answer
		f.mu.Unlock()
		if !allowed {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"this CLI session was revoked; run kubemg login"}`)
			return
		}
		var message map[string]any
		_ = json.Unmarshal(body, &message)
		if message["id"] == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		answer(w, r, message)
	})
	f.Server = httptest.NewTLSServer(mux)
	t.Cleanup(f.Close)
	return f
}

func (f *fakeMCP) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func (f *fakeMCP) signIn(t *testing.T, h *harness, refresh string) {
	t.Helper()
	if err := h.app.store.SaveSession(store.Session{Server: f.URL, RefreshToken: refresh, SessionID: "s-1",
		ExpiresAt: time.Now().Add(time.Hour), Username: "dana",
		CAPEM: string(trustPEM(&fakeServer{Server: f.Server}))}); err != nil {
		t.Fatal(err)
	}
}

// say runs the bridge over the given lines and returns its answers by id.
func say(t *testing.T, h *harness, args []string, lines ...string) map[string]map[string]any {
	t.Helper()
	h.app.stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	if code := h.run(append([]string{"mcp"}, args...)...); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	return answers(t, h.stdout)
}

func answers(t *testing.T, out *bytes.Buffer) map[string]map[string]any {
	t.Helper()
	found := map[string]map[string]any{}
	for line := range strings.Lines(out.String()) {
		var answer map[string]any
		if err := json.Unmarshal([]byte(line), &answer); err != nil || answer["jsonrpc"] != "2.0" {
			t.Fatalf("stdout carries something that is not JSON-RPC: %q", line)
		}
		id, _ := json.Marshal(answer["id"])
		found[string(id)] = answer
	}
	return found
}

// toolText is a tool answer that failed, in the words the assistant reads.
func toolText(t *testing.T, answer map[string]any) string {
	t.Helper()
	result, _ := answer["result"].(map[string]any)
	if result["isError"] != true {
		t.Fatalf("not a failed tool answer: %v", answer)
	}
	return result["content"].([]any)[0].(map[string]any)["text"].(string)
}

const call = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"diagnose","arguments":{"cluster_id":1}}}`

func TestABridgeAnswersEveryLineWithALine(t *testing.T) {
	f, h := newFakeMCP(t), newHarness(t)
	f.signIn(t, h, "kmgr_secret")
	got := say(t, h, nil,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		``,
		`{"jsonrpc":"2.0","id":"two","method":"tools/list"}`,
		call)
	if len(got) != 3 || got["1"] == nil || got[`"two"`] == nil || got["7"] == nil {
		t.Fatalf("answers: %v", got)
	}
	if f.minted != 1 {
		t.Errorf("minted %d tokens for one conversation", f.minted)
	}
	// What was said is passed on as it was said.
	if joined := strings.Join(f.bodies, "\n"); len(f.bodies) != 4 || !strings.Contains(joined, call) {
		t.Errorf("sent: %q", f.bodies)
	}
	if h.stderr.Len() != 0 {
		t.Errorf("stderr: %s", h.stderr)
	}
}

func TestTheRequestNamesWhatTheMessageAsks(t *testing.T) {
	f, h := newFakeMCP(t), newHarness(t)
	f.signIn(t, h, "kmgr_secret")
	const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}`
	for _, test := range []struct{ message, version, method, name string }{
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"diagnose",` + meta + `}}`, "2026-07-28", "tools/call", "diagnose"},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tanı",` + meta + `}}`, "2026-07-28", "tools/call", "=?base64?dGFuxLE=?="},
		{`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"a://b",` + meta + `}}`, "2026-07-28", "resources/read", "a://b"},
		{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`, "", "initialize", ""},
	} {
		f.set(func() { f.headers = nil })
		say(t, h, nil, test.message)
		header := f.headers[0]
		if header.Get("Mcp-Protocol-Version") != test.version || header.Get("Mcp-Method") != test.method || header.Get("Mcp-Name") != test.name {
			t.Errorf("%s: %v", test.message, header)
		}
		if accept := header.Get("Accept"); !strings.Contains(accept, "application/json") || !strings.Contains(accept, "text/event-stream") {
			t.Errorf("Accept %q", accept)
		}
	}
}

// pipe runs the bridge with both ends held, for a conversation with an order.
type pipe struct {
	in   *io.PipeWriter
	out  *bufio.Reader
	done chan int
}

func converse(t *testing.T, h *harness) *pipe {
	t.Helper()
	inRead, inWrite := io.Pipe()
	outRead, outWrite := io.Pipe()
	h.app.stdin, h.app.stdout = inRead, outWrite
	p := &pipe{in: inWrite, out: bufio.NewReader(outRead), done: make(chan int, 1)}
	go func() {
		p.done <- h.app.run(context.Background(), []string{"mcp"})
		_ = outWrite.Close()
	}()
	t.Cleanup(func() { _ = inWrite.Close(); _ = outRead.Close() })
	return p
}

func (p *pipe) send(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(p.in, line+"\n"); err != nil {
		t.Fatal(err)
	}
}

func (p *pipe) read(t *testing.T) map[string]any {
	t.Helper()
	line, err := p.out.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	var answer map[string]any
	if err := json.Unmarshal([]byte(line), &answer); err != nil {
		t.Fatalf("%q: %v", line, err)
	}
	return answer
}

func TestTheAgreedVersionTravelsWithLaterMessages(t *testing.T) {
	f, h := newFakeMCP(t), newHarness(t)
	f.signIn(t, h, "kmgr_secret")
	p := converse(t, h)
	p.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2099-01-01"}}`)
	p.read(t)
	p.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	p.read(t)
	f.set(func() {
		if got := f.headers[1].Get("Mcp-Protocol-Version"); got != "2025-11-25" {
			t.Errorf("version %q", got)
		}
	})
}

// The assistant outlives the sign-in: it is told what to run, and works again
// once that was run, without being restarted.
func TestAnEndedSessionIsSaidAndANewOneIsPickedUp(t *testing.T) {
	f, h := newFakeMCP(t), newHarness(t)
	f.signIn(t, h, "kmgr_secret")
	p := converse(t, h)
	p.send(t, call)
	if p.read(t)["result"].(map[string]any)["method"] != "tools/call" {
		t.Fatal("the first call did not answer")
	}
	f.set(func() { f.session, f.live = "", "" })
	p.send(t, call)
	if text := toolText(t, p.read(t)); !strings.Contains(text, "run: kubemg login --server "+f.URL) {
		t.Fatalf("said %q", text)
	}
	f.set(func() { f.session = "kmgr_new" })
	f.signIn(t, h, "kmgr_new")
	p.send(t, call)
	if p.read(t)["result"].(map[string]any)["method"] != "tools/call" {
		t.Fatal("the new session was not picked up")
	}
	if h.opened != "" {
		t.Error("a browser was opened from the background")
	}
}

func TestWhatCannotBeAskedIsStillAnswered(t *testing.T) {
	for name, test := range map[string]struct {
		prepare func(*testing.T, *fakeMCP, *harness)
		want    string
	}{
		"never signed in": {func(*testing.T, *fakeMCP, *harness) {}, "run: kubemg login"},
		"session over on this machine": {func(t *testing.T, f *fakeMCP, h *harness) {
			if err := h.app.store.SaveSession(store.Session{Server: f.URL, RefreshToken: "x", ExpiresAt: time.Now().Add(-time.Minute)}); err != nil {
				t.Fatal(err)
			}
		}, "has ended - run: kubemg login"},
		"an older server": {func(t *testing.T, f *fakeMCP, h *harness) {
			f.signIn(t, h, "kmgr_secret")
			f.Config.Handler = http.NotFoundHandler()
		}, "older than this kubemg"},
		"a certificate nobody trusted": {func(t *testing.T, f *fakeMCP, h *harness) {
			if err := h.app.store.SaveSession(store.Session{Server: f.URL, RefreshToken: "kmgr_secret", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
		}, "certificate"},
		"nobody there": {func(t *testing.T, f *fakeMCP, h *harness) {
			f.signIn(t, h, "kmgr_secret")
			f.Close()
		}, "cannot reach"},
		"assistants turned off": {func(t *testing.T, f *fakeMCP, h *harness) {
			f.signIn(t, h, "kmgr_secret")
			f.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"error":"assistants are turned off on this server"}`)
			})
		}, "assistants are turned off on this server"},
		"an answer that is not JSON-RPC": {func(t *testing.T, f *fakeMCP, h *harness) {
			f.signIn(t, h, "kmgr_secret")
			f.answer = func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = io.WriteString(w, "<html>proxy error</html>")
			}
		}, "the server answered 502"},
	} {
		t.Run(name, func(t *testing.T) {
			f, h := newFakeMCP(t), newHarness(t)
			test.prepare(t, f, h)
			got := say(t, h, nil, call, `{"jsonrpc":"2.0","id":8,"method":"tools/list"}`)
			if text := toolText(t, got["7"]); !strings.Contains(text, test.want) {
				t.Errorf("the tool said %q", text)
			}
			failure, _ := got["8"]["error"].(map[string]any)
			if text, _ := failure["message"].(string); !strings.Contains(text, test.want) {
				t.Errorf("the list said %v", got["8"])
			}
		})
	}
}

func TestAProtocolErrorKeepsTheServersWords(t *testing.T) {
	f, h := newFakeMCP(t), newHarness(t)
	f.signIn(t, h, "kmgr_secret")
	f.answer = func(w http.ResponseWriter, _ *http.Request, message map[string]any) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": message["id"],
			"error": map[string]any{"code": -32022, "message": "unsupported version", "data": map[string]any{"supported": []string{"2025-11-25"}}}})
	}
	failure := say(t, h, nil, call)["7"]["error"].(map[string]any)
	if failure["code"] != float64(-32022) || failure["data"] == nil {
		t.Fatalf("%v", failure)
	}
}

func TestAMessageThatIsNotOneIsRefused(t *testing.T) {
	f, h := newFakeMCP(t), newHarness(t)
	f.signIn(t, h, "kmgr_secret")
	for line, code := range map[string]float64{`{"jsonrpc":`: -32700, `[` + call + `]`: -32600} {
		got := say(t, h, nil, line)
		if failure, _ := got["null"]["error"].(map[string]any); failure["code"] != code {
			t.Errorf("%s: %v", line, got)
		}
	}
	if len(f.bodies) != 0 {
		t.Errorf("sent %q", f.bodies)
	}
}

// A call taken back ends at the server too, gets no answer, and holds nothing
// up behind it.
func TestACallCanBeTakenBack(t *testing.T) {
	f, h := newFakeMCP(t), newHarness(t)
	f.signIn(t, h, "kmgr_secret")
	arrived, gone := make(chan struct{}), make(chan struct{})
	quick := f.answer
	f.answer = func(w http.ResponseWriter, r *http.Request, message map[string]any) {
		if message["id"] != float64(7) {
			quick(w, r, message)
			return
		}
		close(arrived)
		<-r.Context().Done()
		close(gone)
	}
	p := converse(t, h)
	p.send(t, call)
	<-arrived
	p.send(t, `{"jsonrpc":"2.0","id":8,"method":"tools/list"}`)
	if got := p.read(t); got["id"] != float64(8) {
		t.Fatalf("waited behind the first call: %v", got)
	}
	p.send(t, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`)
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Fatal("the server was not told")
	}
	_ = p.in.Close()
	if rest, _ := io.ReadAll(p.out); len(rest) != 0 {
		t.Fatalf("answered a call that was taken back: %s", rest)
	}
	if code := <-p.done; code != 0 {
		t.Fatalf("exit %d", code)
	}
}

func TestATokenIsReplacedBeforeItEnds(t *testing.T) {
	f, h := newFakeMCP(t), newHarness(t)
	f.signIn(t, h, "kmgr_secret")
	f.ttl = 30 * time.Second
	p := converse(t, h)
	for range 2 {
		p.send(t, call)
		p.read(t)
	}
	f.set(func() {
		if f.minted != 2 {
			t.Errorf("minted %d", f.minted)
		}
	})
}

func TestAMachineAccountNeedsNoSession(t *testing.T) {
	f, h := newFakeMCP(t), newHarness(t)
	h.env["KUBEMG_TOKEN"] = "kmgm_ci"
	f.live = "kmgm_ci"
	ca := caFile(t, &fakeServer{Server: f.Server})
	got := say(t, h, []string{"--server", f.URL, "--ca-file", ca}, call)
	if got["7"]["result"].(map[string]any)["method"] != "tools/call" || f.minted != 0 {
		t.Fatalf("%v, minted %d", got, f.minted)
	}
	f.live = ""
	if text := toolText(t, say(t, h, []string{"--server", f.URL, "--ca-file", ca}, call)["7"]); !strings.Contains(text, "refused KUBEMG_TOKEN") {
		t.Errorf("said %q", text)
	}
	if len(f.bodies) != 2 {
		t.Errorf("a refused machine token was sent again: %d", len(f.bodies))
	}

	h.env["KUBEMG_TOKEN"] = ""
	if code := h.run("mcp", "--ca-file", ca); code != 2 {
		t.Errorf("--ca-file without a machine token: exit %d", code)
	}
}

func TestTheLoginHintNamesABinaryNoPathHolds(t *testing.T) {
	h := newHarness(t)
	h.app.executable = func() string { return "/Users/dana/Library/Application Support/x/kubemg" }
	if got := h.app.loginHint("https://k"); got != `run: "/Users/dana/Library/Application Support/x/kubemg" login --server https://k` {
		t.Error(got)
	}
}
