package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kubemg/kubemg/backend/pkg/db"
)

func (f *fakeStore) AIModelConfig(_ context.Context) (*db.AIModelConfig, error) {
	if f.aiModel == nil {
		return nil, db.ErrNotFound
	}
	copied := *f.aiModel
	return &copied, nil
}

func (f *fakeStore) PutAIModelConfig(_ context.Context, config *db.AIModelConfig) error {
	copied := *config
	f.aiModel = &copied
	return nil
}

func (f *fakeStore) DeleteAIModelConfig(_ context.Context) error {
	f.aiModel = nil
	return nil
}

func (f *fakeStore) SpendAIQuestion(_ context.Context, userID uint, _ time.Time, limit int) (bool, error) {
	if f.aiQuestions[userID] >= limit {
		return false, nil
	}
	if f.aiQuestions == nil {
		f.aiQuestions = map[uint]int{}
	}
	f.aiQuestions[userID]++
	return true, nil
}

func TestAIModelSettings(t *testing.T) {
	const route = "/api/v1/settings/ai"
	env := newTestEnvWith(t, nil)
	token := env.tokenFor(t, env.store.addUser("root", "admin-password", db.RoleAdmin))
	user := env.tokenFor(t, env.store.addUser("devops", "password-1", db.RoleUser))

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		if rec := env.do(t, method, route, user, map[string]any{}); rec.Code != http.StatusForbidden {
			t.Fatalf("a non-admin's %s: %d", method, rec.Code)
		}
	}
	empty := decode[aiModelResponse](t, env.do(t, http.MethodGet, route, token, nil))
	if empty.Configured || empty.QuestionsPerDay != 50 {
		t.Fatalf("with no model = %+v", empty)
	}
	if rec := env.do(t, http.MethodPost, route+"/test", token, nil); rec.Code != http.StatusConflict {
		t.Fatalf("a test with no model: %d", rec.Code)
	}

	form := func(changes map[string]any) map[string]any {
		body := map[string]any{"protocol": "anthropic", "base_url": "https://api.anthropic.com/v1/messages", "model": "claude-opus-5-5"}
		for name, value := range changes {
			body[name] = value
		}
		return body
	}
	rec := env.do(t, http.MethodPut, route, token, form(map[string]any{"key": "model-key"}))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "model-key") {
		t.Fatalf("put: %d %s", rec.Code, rec.Body.String())
	}
	if stored := env.store.aiModel; stored.BaseURL != "https://api.anthropic.com" || stored.MaxRounds != 12 || stored.APIKey != "model-key" {
		t.Fatalf("stored = %+v", stored)
	}
	// Left out, the key is kept, and for the same host only.
	if rec := env.do(t, http.MethodPut, route, token, form(map[string]any{"model": "claude-haiku-5-5", "questions_per_day": 5})); rec.Code != http.StatusOK {
		t.Fatalf("edit: %d %s", rec.Code, rec.Body.String())
	}
	if stored := env.store.aiModel; stored.APIKey != "model-key" || stored.Model != "claude-haiku-5-5" || stored.QuestionsPerDay != 5 {
		t.Fatalf("stored = %+v", stored)
	}
	for name, body := range map[string]map[string]any{
		"another host":        form(map[string]any{"base_url": "https://attacker.example.net"}),
		"another scheme":      form(map[string]any{"base_url": "http://api.anthropic.com", "allow_http": true}),
		"no model":            form(map[string]any{"model": " "}),
		"an unknown protocol": form(map[string]any{"protocol": "grpc"}),
		"a limit out of hand": form(map[string]any{"max_rounds": 400}),
		"a limit of nothing":  form(map[string]any{"questions_per_day": 0}),
		"no certificate":      form(map[string]any{"ca_bundle": "nothing"}),
		"a newline in a key":  form(map[string]any{"key": "a\nb"}),
	} {
		if rec := env.do(t, http.MethodPut, route, token, body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s was accepted: %d", name, rec.Code)
		}
	}
	if env.store.aiModel.Model != "claude-haiku-5-5" {
		t.Fatalf("a refused save was written: %+v", env.store.aiModel)
	}

	plain := form(map[string]any{"protocol": "openai", "base_url": "http://vllm.ai.svc:8000/v1", "key": ""})
	if rec := env.do(t, http.MethodPut, route, token, plain); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"plain_http"`) {
		t.Fatalf("plain http: %d %s", rec.Code, rec.Body.String())
	}
	plain["allow_http"] = true
	if body := decode[aiModelResponse](t, env.do(t, http.MethodPut, route, token, plain)); !body.AllowHTTP || body.HasKey {
		t.Fatalf("confirmed plain http = %+v", body)
	}

	if rec := env.do(t, http.MethodDelete, route, token, nil); rec.Code != http.StatusNoContent || env.store.aiModel != nil {
		t.Fatalf("delete: %d", rec.Code)
	}
}

func TestTestingTheModel(t *testing.T) {
	answers := []string{
		"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"a\",\"function\":{\"name\":\"connection_check\",\"arguments\":\"{}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n",
		"data: {\"choices\":[{\"delta\":{\"content\":\"It works.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
		"data: {\"choices\":[{\"delta\":{\"content\":\"Hello!\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
	}
	asked := 0
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if asked == len(answers) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"message":"Incorrect API key provided"}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, answers[asked])
		asked++
	}))
	defer provider.Close()

	env := newTestEnvWith(t, nil)
	token := env.tokenFor(t, env.store.addUser("root", "admin-password", db.RoleAdmin))
	env.store.aiModel = &db.AIModelConfig{Protocol: "openai", BaseURL: provider.URL, Model: "small", APIKey: "k"}

	test := func() *httptest.ResponseRecorder {
		return env.do(t, http.MethodPost, "/api/v1/settings/ai/test", token, nil)
	}
	if rec := test(); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "It works.") {
		t.Fatalf("a model that calls tools: %d %s", rec.Code, rec.Body.String())
	}
	if rec := test(); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "without calling the tool") {
		t.Fatalf("a model that only talks: %d %s", rec.Code, rec.Body.String())
	}
	if rec := test(); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "401: Incorrect API key provided") {
		t.Fatalf("a wrong key: %d %s", rec.Code, rec.Body.String())
	}
}
