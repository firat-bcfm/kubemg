package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kubemg/kubemg/backend/pkg/aitools"
	"github.com/kubemg/kubemg/backend/pkg/auth"
	"github.com/kubemg/kubemg/backend/pkg/bastion"
	"github.com/kubemg/kubemg/backend/pkg/db"
)

const cliMCPPath = "/api/v1/auth/cli/mcp"

/* ------------------------------------------------------------- fixtures --- */

// scriptedAgent is a cluster behind a real tunnel: every request the gateway
// sends down is answered by answer, and remembered.
type scriptedAgent struct {
	mu     sync.Mutex
	asked  []bastion.Request
	answer func(path string, query url.Values) (int, any)
}

func (a *scriptedAgent) paths() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []string{}
	for _, request := range a.asked {
		path, _, _ := strings.Cut(request.Path, "?")
		out = append(out, path)
	}
	return out
}

func (a *scriptedAgent) forget() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked = nil
}

func attachAgent(t *testing.T, env *testEnv, cluster *db.Cluster, answer func(string, url.Values) (int, any)) *scriptedAgent {
	t.Helper()
	agent := &scriptedAgent{answer: answer}
	server := httptest.NewServer(env.router)
	t.Cleanup(server.Close)
	conn, err := dialAgent(t, server, cluster.AgentToken)
	if err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	go func() {
		for {
			var message bastion.Message
			if conn.ReadJSON(&message) != nil {
				return
			}
			if message.Type != bastion.MessageRequest || message.Request == nil {
				continue
			}
			agent.mu.Lock()
			agent.asked = append(agent.asked, *message.Request)
			agent.mu.Unlock()
			path, raw, _ := strings.Cut(message.Request.Path, "?")
			query, _ := url.ParseQuery(raw)
			status, value := agent.answer(path, query)
			body, _ := json.Marshal(value)
			if text, ok := value.(string); ok {
				body = []byte(text)
			}
			response := &bastion.Response{Status: status, Body: body}
			if refusal, ok := value.(error); ok {
				response = &bastion.Response{Error: refusal.Error()} // the agent's own, not the cluster's
			}
			if conn.WriteJSON(bastion.Message{Type: bastion.MessageResponse, ID: message.ID,
				Response: response}) != nil {
				return
			}
		}
	}()
	waitUntil(t, func() bool { return env.registry.Connected(cluster.ID) })
	return agent
}

func emptyCluster(string, url.Values) (int, any) { return 200, map[string]any{"items": []any{}} }

func mcpTokenFor(t *testing.T, env *testEnv, session cliSessionResponse) string {
	t.Helper()
	rec := env.do(t, http.MethodPost, cliMCPPath, session.RefreshToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("mint: %d %s", rec.Code, rec.Body.String())
	}
	return decode[cliCredentialResponse](t, rec).Token
}

// rpc posts one JSON-RPC message the way an MCP client does.
func rpc(t *testing.T, env *testEnv, token, method string, params any) *httptest.ResponseRecorder {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req := httptest.NewRequest(http.MethodPost, auth.MCPRoute, strings.NewReader(string(payload)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	env.router.ServeHTTP(rec, req)
	return rec
}

type toolAnswer struct {
	Text   string
	Failed bool
	Body   map[string]any
}

// callTool makes one tool call and reads its answer.
func callTool(t *testing.T, env *testEnv, token, name string, arguments map[string]any) toolAnswer {
	t.Helper()
	rec := rpc(t, env, token, "tools/call", map[string]any{"name": name, "arguments": arguments})
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: %d %s", name, rec.Code, rec.Body.String())
	}
	reply := decode[struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
		Error any `json:"error"`
	}](t, rec)
	if reply.Error != nil || len(reply.Result.Content) != 1 {
		t.Fatalf("%s: %s", name, rec.Body.String())
	}
	out := toolAnswer{Text: reply.Result.Content[0].Text, Failed: reply.Result.IsError}
	if !out.Failed {
		if err := json.Unmarshal([]byte(out.Text), &out.Body); err != nil {
			t.Fatalf("%s: %v in %s", name, err, out.Text)
		}
	}
	return out
}

/* ------------------------------------------------------------- protocol --- */

func TestTheAssistantEndpointIntroducesItself(t *testing.T) {
	env := newTestEnv(t)
	dana := env.store.addUser("dana", "pw", db.RoleUser)
	token := mcpTokenFor(t, env, signInCLI(t, env, dana))

	rec := rpc(t, env, token, "initialize", map[string]any{
		"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "test", "version": "1"}})
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("initialize: %d %s %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	// No session: any replica answers any request.
	if rec.Header().Get("Mcp-Session-Id") != "" {
		t.Fatal("the endpoint started a session")
	}
	hello := decode[struct {
		Result struct {
			Instructions string         `json:"instructions"`
			Capabilities map[string]any `json:"capabilities"`
		} `json:"result"`
	}](t, rec).Result
	if hello.Instructions != mcpInstructions || hello.Capabilities["tools"] == nil || hello.Capabilities["logging"] != nil {
		t.Fatalf("initialize: %s", rec.Body.String())
	}
	if len(mcpInstructions) > 2000 {
		t.Fatalf("the instructions are %d characters; a client may keep 2,000", len(mcpInstructions))
	}
	for _, tool := range aitools.All() {
		if !strings.Contains(mcpInstructions, tool.Name) {
			t.Errorf("the instructions do not say when to use %s", tool.Name)
		}
	}

	listed := decode[struct {
		Result struct {
			Tools []struct {
				Name        string         `json:"name"`
				InputSchema map[string]any `json:"inputSchema"`
				Annotations map[string]any `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}](t, rpc(t, env, token, "tools/list", map[string]any{})).Result.Tools
	if len(listed) != len(aitools.All()) {
		t.Fatalf("%d tools listed", len(listed))
	}
	for _, tool := range listed {
		if tool.Annotations["readOnlyHint"] != true || tool.InputSchema["type"] != "object" {
			t.Errorf("%s: %+v", tool.Name, tool)
		}
	}

	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		if rec := env.do(t, method, auth.MCPRoute, token, nil); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d", method, rec.Code)
		}
	}
}

type bearerTransport struct{ token string }

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

// A real client, on the revision of the protocol that has no handshake. The
// requests this file writes by hand are the older one's.
func TestACurrentClientConnects(t *testing.T) {
	env := newTestEnv(t)
	dana := env.store.addUser("dana", "pw", db.RoleUser)
	token := mcpTokenFor(t, env, signInCLI(t, env, dana))
	server := httptest.NewServer(env.router)
	t.Cleanup(server.Close)

	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(t.Context(),
		&mcp.StreamableClientTransport{Endpoint: server.URL + auth.MCPRoute,
			HTTPClient: &http.Client{Transport: bearerTransport{token}}}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = session.Close() }()
	if hello := session.InitializeResult(); hello.ProtocolVersion != "2026-07-28" || hello.Instructions != mcpInstructions {
		t.Fatalf("connected as %+v", hello)
	}
	tools, err := session.ListTools(t.Context(), nil)
	if err != nil || len(tools.Tools) != len(aitools.All()) {
		t.Fatalf("tools/list: %v", err)
	}
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "clusters_list"})
	if err != nil || result.IsError || len(result.Content) != 1 {
		t.Fatalf("tools/call: %+v, %v", result, err)
	}
}

// The list a tool takes and the routes it reads are two lists.
func TestEveryKindAnAssistantMayListIsARoute(t *testing.T) {
	env := newTestEnv(t)
	routes := map[string]bool{}
	for _, route := range env.router.Routes() {
		routes[route.Method+" "+route.Path] = true
	}
	for _, kind := range aitools.ListedKinds() {
		if !routes["GET /api/v1/clusters/:id/resources/"+kind] {
			t.Errorf("no route lists %s", kind)
		}
	}
}

/* ----------------------------------------------------------- credential --- */

func TestAnAssistantTokenOpensOneRoute(t *testing.T) {
	env := newTestEnv(t)
	dana := env.store.addUser("dana", "pw", db.RoleAdmin)
	dana.SystemRole, dana.Role = db.SystemRoleSuperAdmin, db.RoleAdmin
	cluster := env.store.addAgentCluster("edge", db.EnvProd, "kmg_agent")
	token := mcpTokenFor(t, env, signInCLI(t, env, dana))

	refused := 0
	for _, route := range env.router.Routes() {
		if route.Path == auth.MCPRoute {
			continue
		}
		path := strings.NewReplacer(":id", itoa(cluster.ID), "*path", "api/v1/pods").Replace(route.Path)
		anonymous := env.do(t, route.Method, path, "", nil)
		if anonymous.Code != http.StatusUnauthorized {
			continue // It asks nobody who they are: sign-in, health, the install URL.
		}
		rec := env.do(t, route.Method, path, token, nil)
		switch {
		case rec.Code == http.StatusForbidden && strings.Contains(rec.Body.String(), auth.MCPRoute):
			refused++
		case rec.Code == http.StatusUnauthorized && strings.HasPrefix(route.Path, "/api/v1/auth/cli/"),
			rec.Code == http.StatusUnauthorized && strings.HasPrefix(route.Path, "/api/v1/auth/mfa/challenge"),
			rec.Code == http.StatusUnauthorized && route.Path == "/agent/v1/tunnel":
			// Routes with a credential of their own, which this is not.
		default:
			t.Errorf("%s %s: %d %s", route.Method, route.Path, rec.Code, rec.Body.String())
		}
	}
	if refused < 100 {
		t.Fatalf("only %d routes were tried", refused)
	}
	if rec := rpc(t, env, token, "tools/list", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("the one route it opens: %d %s", rec.Code, rec.Body.String())
	}
}

func TestOnlyAnAssistantTokenOpensTheEndpoint(t *testing.T) {
	env := newTestEnv(t)
	dana := env.store.addUser("dana", "pw", db.RoleUser)
	cluster := env.store.addAgentCluster("edge", db.EnvDev, "kmg_agent")
	env.store.grant(dana.ID, cluster.ID, db.K8sRoleView, nil)
	session := signInCLI(t, env, dana)
	kubeconfig := decode[cliCredentialResponse](t, cliCredential(t, env, session.RefreshToken,
		map[string]any{"cluster_id": cluster.ID})).Token

	for name, test := range map[string]struct {
		token  string
		status int
	}{
		"nothing":           {"", http.StatusUnauthorized},
		"a console session": {env.tokenFor(t, dana), http.StatusForbidden},
		"a kubeconfig":      {kubeconfig, http.StatusForbidden},
		"the CLI's own":     {session.RefreshToken, http.StatusUnauthorized},
	} {
		if rec := rpc(t, env, test.token, "tools/list", map[string]any{}); rec.Code != test.status {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
}

func TestTheAssistantTokenLastsMinutesUnderItsSession(t *testing.T) {
	env := newTestEnv(t)
	dana := env.store.addUser("dana", "pw", db.RoleUser)
	session := signInCLI(t, env, dana)
	claims, err := env.jwt.Parse(mcpTokenFor(t, env, session))
	if err != nil {
		t.Fatal(err)
	}
	if claims.ID != session.SessionID || claims.Scope != auth.ScopeMCP || claims.ClusterID != 0 {
		t.Fatalf("claims = %+v", claims)
	}
	if left := time.Until(claims.ExpiresAt.Time); left > cliAccessTokenTTL || left < cliAccessTokenTTL-time.Minute {
		t.Fatalf("it lasts %s", left)
	}
	// Never past the session it stands for.
	for _, row := range env.store.cli.sessions {
		row.ExpiresAt = time.Now().Add(3 * time.Minute)
	}
	if claims, err = env.jwt.Parse(mcpTokenFor(t, env, session)); err != nil || time.Until(claims.ExpiresAt.Time) > 3*time.Minute {
		t.Fatalf("it outlives its session: %+v, %v", claims, err)
	}
	if rec := env.do(t, http.MethodPost, cliMCPPath, env.tokenFor(t, dana), nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("minted from a console session: %d", rec.Code)
	}
}

// The gateway's check covers nothing that does not reach the gateway, and
// clusters_list never does.
func TestEndingTheSessionEndsTheAssistant(t *testing.T) {
	for name, end := range map[string]func(t *testing.T, env *testEnv, dana *db.User, session cliSessionResponse) *httptest.ResponseRecorder{
		"revoked": func(t *testing.T, env *testEnv, dana *db.User, session cliSessionResponse) *httptest.ResponseRecorder {
			return env.do(t, http.MethodPost, cliSessionsPath+"/"+session.SessionID+"/revoke", env.tokenFor(t, dana), nil)
		},
		"signed out": func(t *testing.T, env *testEnv, _ *db.User, session cliSessionResponse) *httptest.ResponseRecorder {
			return env.do(t, http.MethodPost, "/api/v1/auth/cli/logout", session.RefreshToken, nil)
		},
		"revoke-all": func(t *testing.T, env *testEnv, dana *db.User, _ cliSessionResponse) *httptest.ResponseRecorder {
			return env.do(t, http.MethodPost, kubeconfigsPath+"/revoke-all", env.tokenFor(t, dana), nil)
		},
		"password change": func(t *testing.T, env *testEnv, dana *db.User, _ cliSessionResponse) *httptest.ResponseRecorder {
			return env.do(t, http.MethodPost, passwordPath, env.tokenFor(t, dana), map[string]any{
				"current_password": "old-password", "new_password": "new-password", "revoke_kubeconfigs": true})
		},
	} {
		t.Run(name, func(t *testing.T) {
			auditor := &recordingAuditor{}
			env := newTestEnvWith(t, func(o *Options) { o.Auditor = auditor })
			dana := env.store.addUser("dana", "old-password", db.RoleUser)
			session := signInCLI(t, env, dana)
			token := mcpTokenFor(t, env, session)
			callTool(t, env, token, "clusters_list", nil)

			if rec := end(t, env, dana, session); rec.Code >= 300 {
				t.Fatalf("ending it: %d %s", rec.Code, rec.Body.String())
			}
			before := len(auditor.all())
			for _, method := range []string{"tools/call", "tools/list", "initialize"} {
				rec := rpc(t, env, token, method, map[string]any{"name": "clusters_list"})
				if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "revoked") {
					t.Fatalf("%s after it: %d %s", method, rec.Code, rec.Body.String())
				}
			}
			for _, event := range auditor.all()[before:] {
				if event.Verb == verbAssistantTool {
					t.Fatalf("a tool ran: %+v", event)
				}
			}
		})
	}
}

func TestADisabledAccountsAssistantStops(t *testing.T) {
	env := newTestEnv(t)
	dana := env.store.addUser("dana", "pw", db.RoleUser)
	token := mcpTokenFor(t, env, signInCLI(t, env, dana))
	dana.IsActive = false
	if rec := rpc(t, env, token, "tools/list", map[string]any{}); rec.Code < 400 {
		t.Fatalf("a disabled account: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAMachineAccountsAssistantStaysOnItsCluster(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	robot := env.store.addMachineAccount("triage")
	held := env.store.addAgentCluster("held", db.EnvProd, "kmg_held")
	other := env.store.addAgentCluster("other", db.EnvProd, "kmg_other")
	env.store.grant(robot.ID, held.ID, db.K8sRoleView, nil)
	env.store.grant(robot.ID, other.ID, db.K8sRoleView, nil)
	secret := decode[issueMachineTokenResponse](t, env.do(t, http.MethodPost,
		"/api/v1/machine-accounts/"+itoa(robot.ID)+"/tokens", env.tokenFor(t, admin),
		map[string]any{"name": "ci", "cluster_id": held.ID})).Secret

	if got := callTool(t, env, secret, "clusters_list", nil); !strings.Contains(got.Text, "held") || strings.Contains(got.Text, "other") {
		t.Fatalf("clusters_list: %s", got.Text)
	}
	got := callTool(t, env, secret, "resources_list", map[string]any{"cluster_id": other.ID, "kind": "pods"})
	if !got.Failed || !strings.Contains(got.Text, "held to cluster "+itoa(held.ID)) {
		t.Fatalf("another cluster: %s", got.Text)
	}
	// And its token opens the console API no more than it did.
	if rec := env.do(t, http.MethodGet, "/api/v1/clusters", secret, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("the console API: %d", rec.Code)
	}
}

func TestTheSwitchTurnsAssistantsOff(t *testing.T) {
	for stored, on := range map[string]bool{"": true, "true": true, "TRUE ": true, "false": false, "no": false, "1": false, "enabled": false} {
		if got := storedMCPEnabled(map[string]string{db.SettingMCPEnabled: stored}); got != on {
			t.Errorf("%q reads %v", stored, got)
		}
	}

	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	session := signInCLI(t, env, admin)
	token := mcpTokenFor(t, env, session)
	set := func(on bool) {
		if rec := env.do(t, http.MethodPut, "/api/v1/settings", env.tokenFor(t, admin), map[string]any{"mcp_enabled": on}); rec.Code != http.StatusOK {
			t.Fatalf("settings: %d %s", rec.Code, rec.Body.String())
		}
	}
	set(false)
	// A token already out stops too, not only the next one.
	for _, rec := range []*httptest.ResponseRecorder{rpc(t, env, token, "tools/list", map[string]any{}),
		env.do(t, http.MethodPost, cliMCPPath, session.RefreshToken, nil)} {
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "turned off") {
			t.Fatalf("switched off: %d %s", rec.Code, rec.Body.String())
		}
	}
	set(true)
	if rec := rpc(t, env, token, "tools/list", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("switched on again: %d %s", rec.Code, rec.Body.String())
	}
}

/* ------------------------------------------------------------ narrowing --- */

func TestAnAssistantSeesWhatThePersonDoes(t *testing.T) {
	env, _ := newRefusalEnv(t)
	dana := env.store.addUser("dana", "pw", db.RoleUser)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	cluster := env.store.addAgentCluster("edge", db.EnvProd, "kmg_agent")
	hidden := env.store.addAgentCluster("hidden", db.EnvProd, "kmg_hidden")
	env.store.grant(dana.ID, cluster.ID, db.K8sRoleView, []string{"team-a"})
	agent := attachAgent(t, env, cluster, emptyCluster)
	token := mcpTokenFor(t, env, signInCLI(t, env, dana))
	on := func(arguments map[string]any) map[string]any {
		arguments["cluster_id"] = cluster.ID
		return arguments
	}

	t.Run("clusters", func(t *testing.T) {
		if got := callTool(t, env, token, "clusters_list", nil); strings.Contains(got.Text, "hidden") || !strings.Contains(got.Text, "edge") {
			t.Fatalf("%s", got.Text)
		}
		if got := callTool(t, env, token, "resources_list", map[string]any{"cluster_id": hidden.ID, "kind": "pods"}); !got.Failed {
			t.Fatalf("%s", got.Text)
		}
	})

	t.Run("a list of every namespace", func(t *testing.T) {
		agent.forget()
		if got := callTool(t, env, token, "resources_list", on(map[string]any{"kind": "configmaps"})); got.Failed {
			t.Fatalf("%s", got.Text)
		}
		if paths := agent.paths(); !slices.Equal(paths, []string{"/api/v1/namespaces/team-a/configmaps"}) {
			t.Fatalf("it read %v", paths)
		}
		got := callTool(t, env, token, "resources_list", on(map[string]any{"kind": "configmaps", "namespace": "team-b"}))
		if !got.Failed || !strings.HasPrefix(got.Text, "KubeMG refused this (403)") {
			t.Fatalf("another namespace: %s", got.Text)
		}
		if got = callTool(t, env, token, "resources_list", on(map[string]any{"kind": "nodes"})); !got.Failed {
			t.Fatalf("a cluster-scoped list: %s", got.Text)
		}
	})

	t.Run("log search", func(t *testing.T) {
		var asked []string
		var mu sync.Mutex
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			mu.Lock()
			asked = append(asked, r.Form.Get("query"))
			mu.Unlock()
			_, _ = w.Write([]byte(`{"_time":"2026-12-19T10:00:00Z","_msg":"DB_PASSWORD=hunter2","kubernetes.pod_namespace":"team-a"}` + "\n"))
		}))
		t.Cleanup(server.Close)
		_ = env.store.PutObservabilitySource(t.Context(), &db.ObservabilitySource{ClusterID: cluster.ID, Kind: db.SourceLogs,
			Provider: db.ProviderVictoriaLogs, AccessMode: db.AccessDirect, URL: server.URL, AuthMode: db.AuthNone, Enabled: true})
		got := callTool(t, env, token, "logs_search", on(map[string]any{"filter": "x"}))
		if got.Failed || len(asked) == 0 || !strings.Contains(asked[len(asked)-1], "team-a") {
			t.Fatalf("%s, asked %v", got.Text, asked)
		}
		if strings.Contains(got.Text, "hunter2") {
			t.Fatalf("a credential in a line: %s", got.Text)
		}
		before := len(asked)
		if got = callTool(t, env, token, "logs_search", on(map[string]any{"namespace": "team-b"})); !got.Failed || len(asked) != before {
			t.Fatalf("another namespace: %s, asked %v", got.Text, asked[before:])
		}
	})

	t.Run("alerts", func(t *testing.T) {
		server := (&fakeAlertmanager{}).serve(t)
		_ = env.store.PutObservabilitySource(t.Context(), &db.ObservabilitySource{ClusterID: cluster.ID, Kind: db.SourceAlerts,
			Provider: db.ProviderAlertmanager, AccessMode: db.AccessDirect, URL: server.URL, AuthMode: db.AuthNone, Enabled: true})
		got := callTool(t, env, token, "alerts_list", on(map[string]any{}))
		if got.Failed || !strings.Contains(got.Text, "KubePodCrashLooping") ||
			strings.Contains(got.Text, "team-b") || strings.Contains(got.Text, "Watchdog") {
			t.Fatalf("%s", got.Text)
		}
	})

	t.Run("the audit trail", func(t *testing.T) {
		env.store.audit = []db.AuditEvent{
			{At: time.Now().Add(-time.Minute), UserID: dana.ID, Username: "dana", Verb: "get", ClusterID: cluster.ID, Via: bastion.ViaMCP, Status: 200},
			{At: time.Now().Add(-time.Minute), UserID: admin.ID, Username: "admin", Verb: "delete", ClusterID: cluster.ID, Status: 200},
		}
		got := callTool(t, env, token, "audit_search", nil)
		if got.Failed || strings.Contains(got.Text, `"admin"`) || len(got.Body["records"].([]any)) != 1 || got.Body["note"] == nil {
			t.Fatalf("%s", got.Text)
		}
		all := callTool(t, env, mcpTokenFor(t, env, signInCLI(t, env, admin)), "audit_search", nil)
		if len(all.Body["records"].([]any)) != 2 {
			t.Fatalf("an administrator: %s", all.Text)
		}
	})

	t.Run("vulnerabilities", func(t *testing.T) {
		env.store.vulnScanning[cluster.ID] = db.ClusterVulnScanning{ClusterID: cluster.ID, Provider: db.ScannerTrivyOperator, Enabled: true}
		env.store.vulnSummaries[cluster.ID] = []db.VulnWorkloadSummary{{Namespace: "team-a", Kind: "Deployment", Name: "web", Critical: 1, Level: db.VulnLevelDanger}}
		got := callTool(t, env, token, "vulnerabilities", on(map[string]any{}))
		if !got.Failed || !strings.Contains(got.Text, "404") || strings.Contains(got.Text, "web") {
			t.Fatalf("%s", got.Text)
		}
		got = callTool(t, env, mcpTokenFor(t, env, signInCLI(t, env, admin)), "vulnerabilities", on(map[string]any{}))
		if got.Failed || !strings.Contains(got.Text, "web") {
			t.Fatalf("an administrator: %s", got.Text)
		}
	})
}

func TestARefusalNamesTheClusterOrKubeMG(t *testing.T) {
	env, auditor := newRefusalEnv(t)
	dana := env.store.addUser("dana", "pw", db.RoleUser)
	cluster := env.store.addAgentCluster("edge", db.EnvProd, "kmg_agent")
	env.store.grant(dana.ID, cluster.ID, db.K8sRoleView, nil)
	attachAgent(t, env, cluster, func(string, url.Values) (int, any) {
		return 403, map[string]any{"kind": "Status", "message": `services is forbidden: User "kubemg:u:dana" cannot list`}
	})
	token := mcpTokenFor(t, env, signInCLI(t, env, dana))
	got := callTool(t, env, token, "resources_list", map[string]any{"cluster_id": cluster.ID, "kind": "services"})
	if !got.Failed || !strings.HasPrefix(got.Text, "The cluster refused this (403): services is forbidden") {
		t.Fatalf("%s", got.Text)
	}
	last := auditor.all()[len(auditor.all())-1]
	if last.Verb != verbAssistantTool || last.Status != 403 || last.RefusedBy != "" || !strings.Contains(last.Error, "forbidden") {
		t.Fatalf("recorded as %+v", last)
	}

	got = callTool(t, env, token, "pod_logs", map[string]any{"cluster_id": cluster.ID, "namespace": "a", "pod": "../x"})
	last = auditor.all()[len(auditor.all())-1]
	if !got.Failed || last.Status != 400 || last.RefusedBy != bastion.RefusedByKubeMG {
		t.Fatalf("%s, recorded as %+v", got.Text, last)
	}
}

/* -------------------------------------------------------------- secrets --- */

// A Secret's values, whatever is asked. The cluster here holds one, hands it
// over on every read that could carry it, and mentions it in a pod's
// environment and its log.
func TestNoToolAnswersWithASecretsValue(t *testing.T) {
	env, _ := newRefusalEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	cluster := env.store.addAgentCluster("edge", db.EnvProd, "kmg_agent")
	value := "hunter2-hunter2"
	encoded := base64.StdEncoding.EncodeToString([]byte(value))
	secret := map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
		"metadata": map[string]any{"name": "db", "namespace": "shop", "annotations": map[string]any{
			"kubectl.kubernetes.io/last-applied-configuration": `{"kind":"Secret","data":{"password":"` + encoded + `"}}`}},
		"data": map[string]any{"password": encoded}}
	pod := map[string]any{"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "db", "namespace": "shop"},
		"spec": map[string]any{"containers": []any{map[string]any{"name": "app", "image": "app:1",
			"env": []any{map[string]any{"name": "DB_PASSWORD", "value": value}}}},
			"volumes": []any{map[string]any{"name": "s", "secret": map[string]any{"secretName": "db"}}}},
		"status": map[string]any{"phase": "Running", "containerStatuses": []any{
			map[string]any{"name": "app", "restartCount": 2, "ready": false, "state": map[string]any{"running": map[string]any{}}}}}}
	attachAgent(t, env, cluster, func(path string, _ url.Values) (int, any) {
		switch {
		case strings.HasSuffix(path, "/log"):
			return 200, "connecting with DB_PASSWORD=" + value + "\n"
		case strings.HasSuffix(path, "/secrets"):
			return 200, map[string]any{"items": []any{secret}}
		case strings.Contains(path, "/secrets/"):
			return 200, secret
		case strings.HasSuffix(path, "/pods"):
			return 200, map[string]any{"items": []any{pod}}
		case strings.HasSuffix(path, "/db"):
			return 200, pod
		}
		return 200, map[string]any{"items": []any{}}
	})
	token := mcpTokenFor(t, env, signInCLI(t, env, admin))

	answered := 0
	for _, tool := range aitools.All() {
		properties := tool.Schema()["properties"].(map[string]any)
		kinds := []string{""}
		if _, takes := properties["kind"]; takes {
			kinds = []string{"secrets", "pods", "deployments", "namespaces"}
		}
		for _, kind := range kinds {
			arguments := map[string]any{}
			for name, value := range map[string]any{"cluster_id": cluster.ID, "kind": kind, "name": "db",
				"namespace": "shop", "pod": "db", "metric": "pod_cpu"} {
				if _, takes := properties[name]; takes && value != "" {
					arguments[name] = value
				}
			}
			got := callTool(t, env, token, tool.Name, arguments)
			if !got.Failed {
				answered++
			}
			if strings.Contains(got.Text, value) || strings.Contains(got.Text, encoded) {
				t.Errorf("%s %s answered with it: %s", tool.Name, kind, got.Text)
			}
		}
	}
	// The assertion above holds for a tool that failed, too.
	if answered < 12 {
		t.Fatalf("only %d calls answered", answered)
	}
	got := callTool(t, env, token, "diagnose", map[string]any{"cluster_id": cluster.ID, "kind": "pods", "name": "db", "namespace": "shop"})
	if got.Failed || !strings.Contains(got.Text, "connecting with DB_PASSWORD=[removed by KubeMG]") {
		t.Fatalf("diagnose: %s", got.Text)
	}
}

/* ---------------------------------------------------------------- audit --- */

func TestEveryToolCallLeavesOneRecord(t *testing.T) {
	env, auditor := newRefusalEnv(t)
	dana := env.store.addUser("dana", "pw", db.RoleUser)
	cluster := env.store.addAgentCluster("edge", db.EnvProd, "kmg_agent")
	env.store.grant(dana.ID, cluster.ID, db.K8sRoleView, nil)
	attachAgent(t, env, cluster, emptyCluster)
	token := mcpTokenFor(t, env, signInCLI(t, env, dana))
	arguments := map[string]any{"cluster_id": cluster.ID, "kind": "services", "namespace": "shop"}

	before := len(auditor.all())
	callTool(t, env, token, "resources_list", arguments)
	// The same read again is answered from memory, and is still a call.
	callTool(t, env, token, "resources_list", arguments)
	events, via, sources := auditor.all()[before:], auditor.allVia()[before:], auditor.allSources()[before:]

	tools, reads := 0, 0
	for i, event := range events {
		if via[i] != bastion.ViaMCP || sources[i].Addr == "" {
			t.Fatalf("record %d: via %q from %+v", i, via[i], sources[i])
		}
		if event.Username != "dana" || event.ClusterID != cluster.ID {
			t.Fatalf("record %d: %+v", i, event)
		}
		if event.Verb != verbAssistantTool {
			reads++
			continue
		}
		tools++
		if event.Cluster != "edge" || event.Namespace != "shop" || event.Resource != "services" || event.Status != 200 {
			t.Fatalf("the record of the call: %+v", event)
		}
		path, query, _ := strings.Cut(event.Path, "?")
		asked, _ := url.ParseQuery(query)
		if path != auth.MCPRoute || asked.Get("tool") != "resources_list" || asked.Get("kind") != "services" {
			t.Fatalf("path = %s", event.Path)
		}
	}
	if tools != 2 || reads != 1 {
		t.Fatalf("%d tool records over %d reads: %+v", tools, reads, events)
	}

	// The person's own call is not marked, and one after the assistant's is not
	// either.
	before = len(auditor.all())
	env.do(t, http.MethodGet, "/api/v1/clusters/"+itoa(cluster.ID)+"/resources/ingresses?namespace=shop", env.tokenFor(t, dana), nil)
	if via := auditor.allVia()[before:]; len(via) == 0 || slices.Contains(via, bastion.ViaMCP) {
		t.Fatalf("the console's own read: via %q", via)
	}
}

func TestTheTrailIsFilteredByVia(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	for i, via := range []string{"", bastion.ViaMCP, bastion.ViaConsoleAssistant, bastion.ViaMCP} {
		env.store.audit = append(env.store.audit, db.AuditEvent{ID: uint(i + 1), At: time.Now(), UserID: admin.ID, Verb: "list", Via: via, Status: 200})
	}
	for via, want := range map[string]int64{"": 4, bastion.ViaMCP: 2, bastion.ViaConsoleAssistant: 1} {
		rec := env.do(t, http.MethodGet, "/api/v1/audit?via="+via, env.tokenFor(t, admin), nil)
		page := decode[struct {
			Total  int64 `json:"total"`
			Events []struct {
				Via string `json:"via"`
			} `json:"events"`
		}](t, rec)
		if page.Total != want || (via != "" && page.Events[0].Via != via) {
			t.Errorf("via=%q: %s", via, rec.Body.String())
		}
	}
	if rec := env.do(t, http.MethodGet, "/api/v1/audit?via=mpc", env.tokenFor(t, admin), nil); rec.Code != http.StatusBadRequest {
		t.Errorf("an unknown one: %d", rec.Code)
	}
}

// The in-process caller is not a way around the middleware it goes through.
func TestAnInProcessReadIsOnlyARead(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	claims := &auth.Claims{UserID: admin.ID, Username: "admin", Role: admin.Role}
	cluster := env.store.addAgentCluster("edge", db.EnvDev, "kmg_agent")
	for at, want := range map[string]int{
		"GET /api/v1/settings":                        200,
		"PUT /api/v1/settings":                        403,
		"POST /api/v1/auth/password":                  403,
		"DELETE /api/v1/clusters/" + itoa(cluster.ID): 403,
	} {
		method, path, _ := strings.Cut(at, " ")
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		rec := httptest.NewRecorder()
		env.router.ServeHTTP(rec, req.WithContext(auth.WithCaller(req.Context(), claims)))
		if rec.Code != want {
			t.Errorf("%s: %d %s", at, rec.Code, rec.Body.String())
		}
	}
	if env.store.clusters[cluster.ID] == nil {
		t.Fatal("the cluster is gone")
	}
}

func TestAnAnswerTooLargeIsRefusedNotHeld(t *testing.T) {
	var recorder answerRecorder
	chunk := make([]byte, 1<<20)
	for range 20 {
		if n, err := recorder.Write(chunk); n != len(chunk) || err != nil {
			t.Fatalf("write: %d, %v", n, err)
		}
	}
	if !recorder.tooLarge || recorder.body.Len() > maxToolRead {
		t.Fatalf("held %d bytes", recorder.body.Len())
	}
}
