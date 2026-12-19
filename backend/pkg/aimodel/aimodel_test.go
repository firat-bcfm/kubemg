package aimodel

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testKey = "sk-test-0123456789"

// step is one answer of a fake provider.
type step struct {
	status int
	header map[string]string
	body   string
}

// fake answers each request with the next step and keeps what it was sent.
type fake struct {
	*httptest.Server
	t      *testing.T
	steps  []step
	bodies []map[string]any
	seen   []*http.Request
}

func newFake(t *testing.T, steps ...step) *fake {
	t.Helper()
	f := &fake{t: t, steps: steps}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		f.bodies, f.seen = append(f.bodies, body), append(f.seen, r)
		if len(f.seen) > len(f.steps) {
			t.Errorf("unexpected request %d", len(f.seen))
			w.WriteHeader(http.StatusTeapot)
			return
		}
		next := f.steps[len(f.seen)-1]
		w.Header().Set("Content-Type", "text/event-stream")
		if next.status >= 400 {
			w.Header().Set("Content-Type", "application/json")
		}
		for name, value := range next.header {
			w.Header().Set(name, value)
		}
		if next.status != 0 {
			w.WriteHeader(next.status)
		}
		_, _ = io.WriteString(w, next.body)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fake) client(protocol string) *Client {
	f.t.Helper()
	client, err := New(Config{Protocol: protocol, BaseURL: f.URL, Model: "model-1", Key: testKey})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(client.Close)
	return client
}

// events writes Anthropic's stream.
func events(lines ...string) string {
	var out strings.Builder
	for _, line := range lines {
		var head struct{ Type string }
		_ = json.Unmarshal([]byte(line), &head)
		fmt.Fprintf(&out, "event: %s\ndata: %s\n\n", head.Type, line)
	}
	return out.String()
}

// chunks writes a Chat Completions stream.
func chunks(lines ...string) string {
	var out strings.Builder
	for _, line := range lines {
		fmt.Fprintf(&out, "data: %s\n\n", line)
	}
	return out.String()
}

const messageStart = `{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"model-1","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":10,"cache_read_input_tokens":90,"output_tokens":1}}}`

// The two providers' spellings of the same four answers.
var (
	anthropicCalls = events(messageStart,
		`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"c2lnbmVk"}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Reading the pod."}}`,
		`{"type":"content_block_stop","index":1}`,
		`{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_1","name":"pod_logs","input":{}}}`,
		`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"pod\":"}}`,
		`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"\"api-1\"}"}}`,
		`{"type":"content_block_stop","index":2}`,
		`{"type":"content_block_start","index":3,"content_block":{"type":"tool_use","id":"toolu_2","name":"events","input":{}}}`,
		`{"type":"content_block_stop","index":3}`,
		`{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"output_tokens":42}}`,
		`{"type":"message_stop"}`)
	anthropicDone = events(messageStart,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"It ran out"}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":" of memory."}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":7}}`,
		`{"type":"message_stop"}`)
	anthropicRefused = events(messageStart,
		`{"type":"message_delta","delta":{"stop_reason":"refusal","stop_sequence":null,"stop_details":{"type":"refusal","category":"cyber","explanation":"Not this one."}},"usage":{"output_tokens":1}}`,
		`{"type":"message_stop"}`)
	anthropicCut = events(messageStart,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"It ran out"}}`)

	openAICalls = chunks(
		`{"choices":[{"index":0,"delta":{"role":"assistant","content":"Reading the pod."}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"toolu_1","type":"function","function":{"name":"pod_logs","arguments":""}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"pod\":"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"api-1\"}"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"toolu_2","type":"function","function":{"name":"events","arguments":""}}]}}]}`,
		`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
		`{"choices":[],"usage":{"prompt_tokens":100,"completion_tokens":42}}`,
		`[DONE]`)
	openAIDone = chunks(
		`{"choices":[{"index":0,"delta":{"content":"It ran out"}}]}`,
		`{"choices":[{"index":0,"delta":{"content":" of memory."},"finish_reason":"stop"}]}`,
		`{"choices":[],"usage":{"prompt_tokens":100,"completion_tokens":7}}`,
		`[DONE]`)
	openAIRefused = chunks(
		`{"choices":[{"index":0,"delta":{"refusal":"Not this one."}}]}`,
		`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`, `[DONE]`)
	openAICut = chunks(`{"choices":[{"index":0,"delta":{"content":"It ran out"}}]}`)
)

type spelling struct{ protocol, calls, done, refused, cut string }

func bothProtocols(t *testing.T, run func(t *testing.T, s spelling)) {
	t.Helper()
	for _, s := range []spelling{
		{ProtocolAnthropic, anthropicCalls, anthropicDone, anthropicRefused, anthropicCut},
		{ProtocolOpenAI, openAICalls, openAIDone, openAIRefused, openAICut},
	} {
		t.Run(s.protocol, func(t *testing.T) { run(t, s) })
	}
}

var podLogs = Tool{Name: "pod_logs", Description: "Reads a pod's log.", Schema: map[string]any{
	"type":       "object",
	"properties": map[string]any{"pod": map[string]any{"type": "string"}},
	"required":   []string{"pod"}, "additionalProperties": false,
}}

func TestAToolRound(t *testing.T) {
	bothProtocols(t, func(t *testing.T, s spelling) {
		provider := newFake(t, step{body: s.calls}, step{body: s.done})
		client := provider.client(s.protocol)
		request := Request{System: "You read clusters.", Tools: []Tool{podLogs}, MaxOutput: 500,
			Turns: []Turn{Question("earlier"), Said("an earlier answer"), Question("why?")}}

		var heard strings.Builder
		first, err := client.Ask(context.Background(), request, func(text string) { heard.WriteString(text) })
		if err != nil {
			t.Fatal(err)
		}
		if first.Stop != StopTools || len(first.Calls) != 2 || heard.String() != "Reading the pod." {
			t.Fatalf("first = %+v, heard %q", first, heard.String())
		}
		if call := first.Calls[0]; call.ID != "toolu_1" || call.Name != "pod_logs" || string(call.Arguments) != `{"pod":"api-1"}` {
			t.Fatalf("call = %+v %s", call, call.Arguments)
		}
		if string(first.Calls[1].Arguments) != "{}" {
			t.Fatalf("a call with no arguments = %q", first.Calls[1].Arguments)
		}
		if first.Usage != (Usage{Input: 100, Output: 42}) {
			t.Fatalf("usage = %+v", first.Usage)
		}

		request.Turns = append(request.Turns, first.Turn, Results([]ToolResult{
			{CallID: "toolu_1", Text: "OOMKilled"}, {CallID: "toolu_2", Text: "refused", Failed: true},
		}))
		second, err := client.Ask(context.Background(), request, nil)
		if err != nil || second.Stop != StopDone || second.Text != "It ran out of memory." {
			t.Fatalf("second = %+v, %v", second, err)
		}

		before, after := provider.bodies[0]["messages"].([]any), provider.bodies[1]["messages"].([]any)
		for i := range before {
			if a, b := mustJSON(t, before[i]), mustJSON(t, after[i]); a != b {
				t.Errorf("message %d changed between rounds:\n%s\n%s", i, a, b)
			}
		}
		sent := mustJSON(t, after)
		for _, want := range []string{"an earlier answer", "toolu_1", "toolu_2", "OOMKilled"} {
			if !strings.Contains(sent, want) {
				t.Errorf("the second round does not carry %q: %s", want, sent)
			}
		}
	})
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// What Claude thought is tied to the conversation; changing it is refused.
func TestThinkingGoesBackUnchanged(t *testing.T) {
	provider := newFake(t, step{body: anthropicCalls}, step{body: anthropicDone})
	client := provider.client(ProtocolAnthropic)
	request := Request{System: "s", Tools: []Tool{podLogs}, Turns: []Turn{Question("why?")}, MaxOutput: 500}
	first, err := client.Ask(context.Background(), request, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Turns = append(request.Turns, first.Turn, Results([]ToolResult{{CallID: "toolu_1", Text: "x"}}))
	if _, err := client.Ask(context.Background(), request, nil); err != nil {
		t.Fatal(err)
	}
	answer := provider.bodies[1]["messages"].([]any)[1].(map[string]any)["content"].([]any)
	if got := mustJSON(t, answer[0]); got != `{"signature":"c2lnbmVk","thinking":"","type":"thinking"}` {
		t.Fatalf("thinking went back as %s", got)
	}
	body := provider.bodies[1]
	for _, unwanted := range []string{"tool_choice", "thinking", "temperature", "output_config"} {
		if _, set := body[unwanted]; set {
			t.Errorf("%s is sent, which some models refuse", unwanted)
		}
	}
	tool := body["tools"].([]any)[0].(map[string]any)["input_schema"]
	if got := mustJSON(t, tool); got != `{"additionalProperties":false,"properties":{"pod":{"type":"string"}},"required":["pod"],"type":"object"}` {
		t.Errorf("schema = %s", got)
	}
}

func TestHowAnAnswerEnds(t *testing.T) {
	bothProtocols(t, func(t *testing.T, s spelling) {
		t.Run("refused", func(t *testing.T) {
			reply, err := newFake(t, step{body: s.refused}).client(s.protocol).Ask(context.Background(),
				Request{Turns: []Turn{Question("q")}, MaxOutput: 10}, nil)
			if err != nil || reply.Stop != StopRefused || reply.Refusal != "Not this one." {
				t.Fatalf("reply = %+v, %v", reply, err)
			}
		})
		t.Run("cut off", func(t *testing.T) {
			// Not asked again: the text has already been shown.
			_, err := newFake(t, step{body: s.cut}).client(s.protocol).Ask(context.Background(),
				Request{Turns: []Turn{Question("q")}, MaxOutput: 10}, nil)
			if !errors.Is(err, ErrCutOff) {
				t.Fatalf("err = %v", err)
			}
		})
		t.Run("out of room", func(t *testing.T) {
			body := strings.NewReplacer(`"stop_reason":"tool_use"`, `"stop_reason":"max_tokens"`,
				`"finish_reason":"tool_calls"`, `"finish_reason":"length"`).Replace(s.calls)
			reply, err := newFake(t, step{body: body}).client(s.protocol).Ask(context.Background(),
				Request{Turns: []Turn{Question("q")}, MaxOutput: 10}, nil)
			if err != nil || reply.Stop != StopLength || reply.Calls != nil {
				t.Fatalf("reply = %+v, %v", reply, err)
			}
		})
	})
}

func TestAProviderThatRefusesTheRequest(t *testing.T) {
	bothProtocols(t, func(t *testing.T, s spelling) {
		ask := func(f *fake) error {
			_, err := f.client(s.protocol).Ask(context.Background(), Request{Turns: []Turn{Question("q")}, MaxOutput: 10}, nil)
			return err
		}
		t.Run("bad key", func(t *testing.T) {
			provider := newFake(t, step{status: 401, body: `{"error":{"type":"authentication_error","message":"invalid key ` + testKey + `"}}`})
			err := ask(provider)
			var refused *Error
			if !errors.As(err, &refused) || refused.Status != 401 || !strings.Contains(err.Error(), "invalid key [key]") {
				t.Fatalf("err = %v", err)
			}
		})
		t.Run("busy, then not", func(t *testing.T) {
			provider := newFake(t, step{status: 429, header: map[string]string{"Retry-After": "0.01"},
				body: `{"error":{"message":"slow down"}}`}, step{body: s.done})
			if err := ask(provider); err != nil {
				t.Fatal(err)
			}
		})
		t.Run("busy for long", func(t *testing.T) {
			provider := newFake(t, step{status: 429, header: map[string]string{"Retry-After": "3600"},
				body: `{"error":{"message":"quota reached"}}`})
			if err := ask(provider); err == nil || !strings.Contains(err.Error(), "429: quota reached") {
				t.Fatalf("err = %v", err)
			}
		})
		t.Run("redirected", func(t *testing.T) {
			elsewhere := newFake(t)
			provider := newFake(t, step{status: 307, header: map[string]string{"Location": elsewhere.URL + "/x"}})
			if err := ask(provider); err == nil || !strings.Contains(err.Error(), "enter that address instead") {
				t.Fatalf("err = %v", err)
			}
		})
		t.Run("a page instead of a model", func(t *testing.T) {
			provider := newFake(t, step{status: 404, header: map[string]string{"Content-Type": "text/html"},
				body: "<html>" + strings.Repeat("x", 5000) + "</html>"})
			if err := ask(provider); err == nil || len(err.Error()) > 800 {
				t.Fatalf("err = %v", err)
			}
		})
		t.Run("error in the middle", func(t *testing.T) {
			body := s.cut + "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n"
			if err := ask(newFake(t, step{body: body})); err == nil || !strings.Contains(err.Error(), "Overloaded") {
				t.Fatalf("err = %v", err)
			}
		})
	})
}

func TestWhereTheKeyGoes(t *testing.T) {
	// None of these may reach the provider: the server's environment is not
	// where the model is configured.
	t.Setenv("ANTHROPIC_API_KEY", "from-the-environment")
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "from-the-environment")
	t.Setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:1")
	t.Setenv("ANTHROPIC_CUSTOM_HEADERS", "X-Extra: from-the-environment")

	claude := newFake(t, step{body: anthropicDone})
	if _, err := claude.client(ProtocolAnthropic).Ask(context.Background(), Request{Turns: []Turn{Question("q")}, MaxOutput: 10}, nil); err != nil {
		t.Fatal(err)
	}
	got := claude.seen[0]
	if got.URL.Path != "/v1/messages" || got.Header.Get("X-Api-Key") != testKey || got.Header.Get("Authorization") != "" || got.Header.Get("X-Extra") != "" {
		t.Errorf("claude got %s %v", got.URL.Path, got.Header)
	}

	other := newFake(t, step{body: openAIDone})
	if _, err := other.client(ProtocolOpenAI).Ask(context.Background(), Request{Turns: []Turn{Question("q")}, MaxOutput: 10}, nil); err != nil {
		t.Fatal(err)
	}
	if got := other.seen[0]; got.URL.Path != "/chat/completions" || got.Header.Get("Authorization") != "Bearer "+testKey {
		t.Errorf("the other got %s %v", got.URL.Path, got.Header)
	}
}

func TestBedrockIsAskedAgainInTheOlderVersion(t *testing.T) {
	provider := newFake(t, step{status: 400, body: `{"message":"invalid anthropic version"}`}, step{body: anthropicDone}, step{body: anthropicDone})
	client := provider.client(ProtocolAnthropic)
	model := newAnthropic(client)
	model.bedrock = true
	for range 2 {
		if _, err := model.ask(context.Background(), Request{Turns: []Turn{Question("q")}, MaxOutput: 10}, func(string) {}); err != nil {
			t.Fatal(err)
		}
	}
	first, second, third := provider.seen[0], provider.seen[1], provider.seen[2]
	if first.Header.Get("Anthropic-Version") == olderVersion || second.Header.Get("Anthropic-Version") != olderVersion || third.Header.Get("Anthropic-Version") != olderVersion {
		t.Fatalf("versions: %v %v %v", first.Header["Anthropic-Version"], second.Header["Anthropic-Version"], third.Header["Anthropic-Version"])
	}
	for base, want := range map[string]bool{
		"https://bedrock-runtime.eu-west-1.amazonaws.com/anthropic":     true,
		"https://bedrock-mantle.us-east-1.api.aws/anthropic":            true,
		"https://api.anthropic.com":                                     false,
		"https://bedrock-runtime.us-east-1.amazonaws.com.evil.test/foo": false,
	} {
		if got := isBedrock(base); got != want {
			t.Errorf("isBedrock(%q) = %v", base, got)
		}
	}
}

func TestServersThatAreOnlyNearlyCompatible(t *testing.T) {
	ask := func(t *testing.T, steps ...step) (Reply, *fake) {
		t.Helper()
		provider := newFake(t, steps...)
		reply, err := provider.client(ProtocolOpenAI).Ask(context.Background(), Request{Turns: []Turn{Question("q")}, MaxOutput: 10}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return reply, provider
	}
	t.Run("the old name of the limit", func(t *testing.T) {
		_, provider := ask(t, step{status: 400, body: `{"error":"unknown field max_completion_tokens"}`}, step{body: openAIDone})
		if provider.bodies[1]["max_tokens"] != float64(10) || provider.bodies[1]["max_completion_tokens"] != nil {
			t.Fatalf("second body = %v", provider.bodies[1])
		}
	})
	t.Run("whole calls under one index, no ids, stop for a reason", func(t *testing.T) {
		reply, _ := ask(t, step{body: chunks(
			`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"one","arguments":"{}"}}]}}]}`,
			`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"b","function":{"name":"two","arguments":"{}"}}]}}]}`,
			`{"choices":[{"delta":{"tool_calls":[{"function":{"name":"three"}}]},"finish_reason":"stop"}]}`)})
		if reply.Stop != StopTools || len(reply.Calls) != 3 || reply.Calls[1].Name != "two" || reply.Calls[2].ID == "" {
			t.Fatalf("reply = %+v", reply)
		}
	})
	t.Run("no reason, only the closing line", func(t *testing.T) {
		if reply, _ := ask(t, step{body: chunks(`{"choices":[{"delta":{"content":"hi"}}]}`, `[DONE]`)}); reply.Text != "hi" || reply.Stop != StopDone {
			t.Fatalf("reply = %+v", reply)
		}
	})
}

func TestCheck(t *testing.T) {
	bothProtocols(t, func(t *testing.T, s spelling) {
		calls := strings.ReplaceAll(s.calls, "pod_logs", checkTool.Name)
		provider := newFake(t, step{body: calls}, step{body: s.done})
		said, err := provider.client(s.protocol).Check(context.Background())
		if err != nil || said != "It ran out of memory." {
			t.Fatalf("said %q, %v", said, err)
		}
		// A model that only talks is of no use here, however politely.
		_, err = newFake(t, step{body: s.done}).client(s.protocol).Check(context.Background())
		if err == nil || !strings.Contains(err.Error(), "without calling the tool") || !strings.Contains(err.Error(), "It ran out of memory.") {
			t.Fatalf("err = %v", err)
		}
		_, err = newFake(t, step{body: s.refused}).client(s.protocol).Check(context.Background())
		if err == nil || !strings.Contains(err.Error(), "Not this one.") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestAddresses(t *testing.T) {
	for _, tc := range []struct{ protocol, raw, want string }{
		{ProtocolAnthropic, "https://api.anthropic.com", "https://api.anthropic.com"},
		{ProtocolAnthropic, " https://x.services.ai.azure.com/anthropic/v1/messages ", "https://x.services.ai.azure.com/anthropic"},
		{ProtocolAnthropic, "https://api.anthropic.com/v1/", "https://api.anthropic.com"},
		{ProtocolOpenAI, "https://x.openai.azure.com/openai/v1/", "https://x.openai.azure.com/openai/v1"},
		{ProtocolOpenAI, "http://vllm.ai.svc:8000/v1/chat/completions", "http://vllm.ai.svc:8000/v1"},
		{ProtocolOpenAI, "https://x.openai.azure.com/openai/deployments/a/chat/completions?api-version=1", ""},
		{ProtocolOpenAI, "https://user:pass@gateway.example.com/v1", ""},
		{ProtocolOpenAI, "api.openai.com/v1", ""},
		{ProtocolOpenAI, "ftp://api.openai.com/v1", ""},
	} {
		got, err := NormalizeURL(tc.protocol, tc.raw)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("NormalizeURL(%q) = %q, %v", tc.raw, got, err)
		}
	}

	config := Config{Protocol: ProtocolOpenAI, Model: "m", BaseURL: "http://vllm.ai.svc:8000/v1"}
	if err := config.Validate(); !errors.Is(err, ErrPlainHTTP) {
		t.Errorf("plain http = %v", err)
	}
	config.AllowHTTP = true
	if err := config.Validate(); err != nil {
		t.Errorf("confirmed plain http = %v", err)
	}
	config = Config{Protocol: ProtocolOpenAI, Model: "m", BaseURL: "http://127.0.0.1:11434/v1"}
	if err := config.Validate(); err != nil {
		t.Errorf("loopback = %v", err)
	}
	config.CABundle = "not a certificate"
	if err := config.Validate(); err == nil {
		t.Error("a CA bundle with no certificate was accepted")
	}
}

func TestAPrivateCertificateAuthority(t *testing.T) {
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, openAIDone)
	}))
	defer provider.Close()
	ask := func(bundle string) error {
		client, err := New(Config{Protocol: ProtocolOpenAI, Model: "m", BaseURL: provider.URL, CABundle: bundle})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err = client.Ask(ctx, Request{Turns: []Turn{Question("q")}, MaxOutput: 10}, nil)
		return err
	}
	if err := ask(""); err == nil || !strings.Contains(err.Error(), "could not reach 127.0.0.1") {
		t.Errorf("an unknown authority = %v", err)
	}
	if err := ask(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw}))); err != nil {
		t.Errorf("a named authority = %v", err)
	}
}
