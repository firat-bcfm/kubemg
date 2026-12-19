package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kubemg/kubemg/backend/pkg/bastion"
	"github.com/kubemg/kubemg/backend/pkg/db"
	"github.com/kubemg/kubemg/backend/pkg/observability"
)

// withAlarms wires a dispatcher, which the default test stack leaves off — a
// server without one still registers the routes, and the tests that assert the
// "not running" answers depend on that.
func withAlarms(opts *Options) {
	opts.Alarms = observability.NewDispatcher(observability.DispatcherOptions{
		Store: opts.Store.(observability.AlarmStore),
	})
}

func TestAlarmChannelsAreAdminOnly(t *testing.T) {
	env := newTestEnv(t)
	user := env.store.addUser("devops", "pw", db.RoleUser)

	for _, path := range []string{"/api/v1/alarms/channels", "/api/v1/alarms/rules"} {
		rec := env.do(t, http.MethodGet, path, env.tokenFor(t, user), nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: expected %d for a non-admin, got %d", path, http.StatusForbidden, rec.Code)
		}
	}
}

func TestCreateAlarmChannelNeverReturnsTheSecret(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)

	rec := env.do(t, http.MethodPost, "/api/v1/alarms/channels", env.tokenFor(t, admin), map[string]any{
		"name":      "oncall",
		"kind":      db.ChannelPagerDuty,
		"url":       "https://events.pagerduty.com/v2/enqueue",
		"auth_mode": db.AuthKey,
		"secret":    "routing-key-abc",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected %d, got %d (%s)", http.StatusCreated, rec.Code, rec.Body.String())
	}

	body := decode[alarmChannelResponse](t, rec)
	if !body.HasSecret {
		t.Fatal("the response should say a credential is stored")
	}
	// The whole point: an admin console that reads credentials back out turns one
	// compromised session into every integration KubeMG holds.
	if raw := rec.Body.String(); contains(raw, "routing-key-abc") {
		t.Fatalf("the secret must never be serialized: %s", raw)
	}
}

func TestUpdateAlarmChannelKeepsTheStoredSecret(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)

	channel := env.store.addAlarmChannel(db.AlarmChannel{
		Name: "siem", Kind: db.ChannelWebhook,
		URL: "https://siem.example.com/in", AuthMode: db.AuthBearer,
		Secret: "kept-token", Enabled: true,
	})

	// Changing the URL with no secret supplied must not clear the credential —
	// otherwise a field nobody can read has to be re-entered to save any change.
	path := fmt.Sprintf("/api/v1/alarms/channels/%d", channel.ID)
	rec := env.do(t, http.MethodPut, path, env.tokenFor(t, admin), map[string]any{
		"name":      "siem",
		"kind":      db.ChannelWebhook,
		"url":       "https://siem.example.com/ingest",
		"auth_mode": db.AuthBearer,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected %d, got %d (%s)", http.StatusOK, rec.Code, rec.Body.String())
	}

	stored, err := env.store.AlarmChannelByID(t.Context(), channel.ID)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if stored.Secret != "kept-token" {
		t.Fatalf("the stored secret should survive an edit, got %q", stored.Secret)
	}
	if stored.URL != "https://siem.example.com/ingest" {
		t.Fatalf("the URL should have changed, got %q", stored.URL)
	}
}

// A header is as good a place for a token as the secret field, so its values
// leave the API the way the secret does: not at all. Only the names come back.
func TestAlarmChannelHeadersAreNeverReadBack(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	token := env.tokenFor(t, admin)

	rec := env.do(t, http.MethodPost, "/api/v1/alarms/channels", token, map[string]any{
		"name":    "siem",
		"kind":    db.ChannelWebhook,
		"url":     "https://siem.example.com/in",
		"headers": `{"X-Tenant":"tenant-prod","X-Api-Key":"key-abc-123"}`,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected %d, got %d (%s)", http.StatusCreated, rec.Code, rec.Body.String())
	}
	created := decode[alarmChannelResponse](t, rec)
	if got := strings.Join(created.HeaderNames, ","); got != "X-Api-Key,X-Tenant" {
		t.Fatalf("header_names = %q, want the sorted names", got)
	}

	list := env.do(t, http.MethodGet, "/api/v1/alarms/channels", token, nil)
	for _, raw := range []string{rec.Body.String(), list.Body.String()} {
		if contains(raw, "key-abc-123") || contains(raw, "tenant-prod") {
			t.Fatalf("a header value must never be serialized: %s", raw)
		}
	}
}

func TestUpdateAlarmChannelHeaders(t *testing.T) {
	const stored = `{"X-Api-Key":"kept"}`
	for _, tc := range []struct {
		name    string
		headers any // absent when nil
		send    bool
		want    string
	}{
		{name: "omitted keeps the stored set", want: stored},
		{name: "null keeps the stored set", send: true, headers: nil, want: stored},
		{name: "empty clears them", send: true, headers: "", want: ""},
		{name: "a value replaces the whole set", send: true, headers: `{"X-Tenant":"b"}`, want: `{"X-Tenant":"b"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			admin := env.store.addUser("admin", "pw", db.RoleAdmin)
			channel := env.store.addAlarmChannel(db.AlarmChannel{
				Name: "siem", Kind: db.ChannelWebhook, URL: "https://siem.example.com/in",
				AuthMode: db.AuthNone, Headers: stored, Enabled: true,
			})

			body := map[string]any{
				"name": "siem", "kind": db.ChannelWebhook, "url": "https://siem.example.com/ingest",
			}
			if tc.send {
				body["headers"] = tc.headers
			}
			path := fmt.Sprintf("/api/v1/alarms/channels/%d", channel.ID)
			rec := env.do(t, http.MethodPut, path, env.tokenFor(t, admin), body)
			if rec.Code != http.StatusOK {
				t.Fatalf("expected %d, got %d (%s)", http.StatusOK, rec.Code, rec.Body.String())
			}
			got, err := env.store.AlarmChannelByID(t.Context(), channel.ID)
			if err != nil {
				t.Fatalf("read back: %v", err)
			}
			if got.Headers != tc.want {
				t.Fatalf("stored headers = %q, want %q", got.Headers, tc.want)
			}
		})
	}
}

func TestAlarmChannelURLIsValidated(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)

	for _, url := range []string{"", "not-a-url", "ftp://example.com/x", "https://u:p@example.com/x"} {
		rec := env.do(t, http.MethodPost, "/api/v1/alarms/channels", env.tokenFor(t, admin), map[string]any{
			"name": "bad", "kind": db.ChannelWebhook, "url": url,
		})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("url %q: expected %d, got %d", url, http.StatusBadRequest, rec.Code)
		}
	}
}

func TestPagerDutyChannelNeedsItsRoutingKey(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)

	rec := env.do(t, http.MethodPost, "/api/v1/alarms/channels", env.tokenFor(t, admin), map[string]any{
		"name": "oncall", "kind": db.ChannelPagerDuty,
		"url": "https://events.pagerduty.com/v2/enqueue",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected %d, got %d (%s)", http.StatusBadRequest, rec.Code, rec.Body.String())
	}
}

func TestDeletingAChannelTakesItsRulesWithIt(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)

	channel := env.store.addAlarmChannel(db.AlarmChannel{
		Name: "am", Kind: db.ChannelAlertmanager,
		URL: "https://am.example.com/api/v2/alerts", Enabled: true,
	})
	env.store.addAlarmRule(db.AlarmRule{
		Name: "oom", ChannelID: channel.ID, Enabled: true,
		Trigger: db.TriggerClusterEvent, EventReasons: "OOMKilled",
	})

	path := fmt.Sprintf("/api/v1/alarms/channels/%d", channel.ID)
	rec := env.do(t, http.MethodDelete, path, env.tokenFor(t, admin), nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected %d, got %d (%s)", http.StatusNoContent, rec.Code, rec.Body.String())
	}

	rules, err := env.store.ListAlarmRules(t.Context())
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	// A rule whose channel is gone is a condition that matches and goes nowhere,
	// which looks exactly like coverage right up to the incident nobody was paged
	// for.
	if len(rules) != 0 {
		t.Fatalf("the rule should have gone with its channel, got %d", len(rules))
	}
}

func TestAlarmRuleValidation(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	channel := env.store.addAlarmChannel(db.AlarmChannel{
		Name: "am", Kind: db.ChannelAlertmanager, URL: "https://am.example.com/x", Enabled: true,
	})
	token := env.tokenFor(t, admin)

	cases := []struct {
		name string
		body map[string]any
	}{
		{"no name", map[string]any{
			"trigger": db.TriggerAudit, "channel_id": channel.ID,
		}},
		{"no channel", map[string]any{
			"name": "r", "trigger": db.TriggerAudit,
		}},
		{"a channel that does not exist", map[string]any{
			"name": "r", "trigger": db.TriggerAudit, "channel_id": 999,
		}},
		{"an unknown trigger", map[string]any{
			"name": "r", "trigger": "telepathy", "channel_id": channel.ID,
		}},
		{"a verb the trail never records", map[string]any{
			"name": "r", "trigger": db.TriggerAudit, "channel_id": channel.ID,
			"verbs": []string{"telekinesis"},
		}},
		{"a cluster-event rule matching everything", map[string]any{
			"name": "r", "trigger": db.TriggerClusterEvent, "channel_id": channel.ID,
		}},
		{"an impossible severity", map[string]any{
			"name": "r", "trigger": db.TriggerAudit, "channel_id": channel.ID,
			"severity": "apocalyptic",
		}},
	}
	for _, tc := range cases {
		rec := env.do(t, http.MethodPost, "/api/v1/alarms/rules", token, tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: expected %d, got %d (%s)",
				tc.name, http.StatusBadRequest, rec.Code, rec.Body.String())
		}
	}
}

func TestCreateAlarmRuleStoresItsMatchers(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	channel := env.store.addAlarmChannel(db.AlarmChannel{
		Name: "am", Kind: db.ChannelAlertmanager, URL: "https://am.example.com/x", Enabled: true,
	})

	rec := env.do(t, http.MethodPost, "/api/v1/alarms/rules", env.tokenFor(t, admin), map[string]any{
		"name":        "denied writes",
		"trigger":     db.TriggerAudit,
		"channel_id":  channel.ID,
		"verbs":       []string{"delete", "delete", " create "},
		"denied_only": true,
		"severity":    db.SeverityCritical,
		"namespaces":  []string{"prod", ""},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected %d, got %d (%s)", http.StatusCreated, rec.Code, rec.Body.String())
	}

	rule := decode[db.AlarmRule](t, rec)
	// Duplicates and blanks are dropped: a blank matcher term matches nothing and
	// would silently narrow the rule to zero.
	if rule.Verbs != "delete,create" {
		t.Errorf("expected the verbs deduplicated and trimmed, got %q", rule.Verbs)
	}
	if rule.Namespaces != "prod" {
		t.Errorf("expected the blank namespace dropped, got %q", rule.Namespaces)
	}
	if !rule.DeniedOnly || rule.Severity != db.SeverityCritical {
		t.Errorf("matchers were not stored: %+v", rule)
	}
}

// "Somebody else is now this cluster's agent" is the alarm the displacement
// record exists for, so a rule naming it must be accepted — and its message
// must not describe it as a proxied call.
func TestAlarmRuleCanNameTheAgentCredentialVerbs(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	channel := env.store.addAlarmChannel(db.AlarmChannel{
		Name: "am", Kind: db.ChannelAlertmanager, URL: "https://am.example.com/x", Enabled: true,
	})

	rec := env.do(t, http.MethodPost, "/api/v1/alarms/rules", env.tokenFor(t, admin), map[string]any{
		"name":       "agent takeover",
		"trigger":    db.TriggerAudit,
		"channel_id": channel.ID,
		"verbs":      []string{bastion.VerbAgentDisplaced, bastion.VerbAgentTokenRotate},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected %d, got %d (%s)", http.StatusCreated, rec.Code, rec.Body.String())
	}

	message := auditMessage(bastion.Event{
		Verb:    bastion.VerbAgentDisplaced,
		Cluster: "prod-eu",
		Method:  http.MethodGet,
		Path:    "/agent/v1/tunnel?previous_source=10.0.0.1&source=10.9.9.9",
		Status:  http.StatusOK,
	}, false)
	if strings.Contains(message, "proxied") || !strings.Contains(message, "source=10.9.9.9") ||
		!strings.Contains(message, "prod-eu") {
		t.Fatalf("unexpected displacement alarm message: %q", message)
	}
}

// "This cluster went offline" is a rule on the disconnect, and a network drop is
// not a refusal: a "refusals only" rule must not start paging for it.
func TestAlarmRuleCanNameTheAgentLifecycleVerbs(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	channel := env.store.addAlarmChannel(db.AlarmChannel{
		Name: "am", Kind: db.ChannelAlertmanager, URL: "https://am.example.com/x", Enabled: true,
	})
	rec := env.do(t, http.MethodPost, "/api/v1/alarms/rules", env.tokenFor(t, admin), map[string]any{
		"name":       "agent offline",
		"trigger":    db.TriggerAudit,
		"channel_id": channel.ID,
		"verbs":      []string{bastion.VerbAgentConnected, bastion.VerbAgentDisconnected},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected %d, got %d (%s)", http.StatusCreated, rec.Code, rec.Body.String())
	}

	drop := bastion.Event{
		Verb: bastion.VerbAgentDisconnected, Cluster: "prod-eu", Method: http.MethodGet,
		Path: "/agent/v1/tunnel?duration=3h0m0s", Status: http.StatusInternalServerError, Error: "i/o timeout",
	}
	message := auditMessage(drop, false)
	if strings.Contains(message, "proxied") || !strings.Contains(message, "prod-eu") ||
		!strings.Contains(message, "i/o timeout") {
		t.Fatalf("unexpected disconnect alarm message: %q", message)
	}
	if auditDenied(drop) {
		t.Fatal("a lost connection is not a refusal")
	}
	if !auditDenied(bastion.Event{Verb: "get", Status: http.StatusForbidden}) {
		t.Fatal("a 403 is")
	}
}

// Confirming a team group changes which identities a cluster is told about, so
// an alarm rule must be able to name it, and its message must say what was
// confirmed rather than describing a proxied call.
func TestAlarmRuleCanNameTheTeamGroupConfirmation(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	channel := env.store.addAlarmChannel(db.AlarmChannel{
		Name: "am", Kind: db.ChannelAlertmanager, URL: "https://am.example.com/x", Enabled: true,
	})

	rec := env.do(t, http.MethodPost, "/api/v1/alarms/rules", env.tokenFor(t, admin), map[string]any{
		"name":       "team group confirmed",
		"trigger":    db.TriggerAudit,
		"channel_id": channel.ID,
		"verbs":      []string{bastion.VerbAgentTeamGroups},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected %d, got %d (%s)", http.StatusCreated, rec.Code, rec.Body.String())
	}

	message := auditMessage(bastion.Event{
		Verb:     bastion.VerbAgentTeamGroups,
		Username: "admin",
		Cluster:  "prod-eu",
		Name:     "kubemg:g:payments",
		Method:   http.MethodPost,
		Path:     "/api/v1/clusters/3/agent-team-groups/confirm",
		Status:   http.StatusOK,
	}, false)
	if strings.Contains(message, "proxied") || !strings.Contains(message, "kubemg:g:payments") ||
		!strings.Contains(message, "prod-eu") {
		t.Fatalf("unexpected team group alarm message: %q", message)
	}

	// A withdrawal is KubeMG's own act: no person is named as having done it.
	withdrawn := auditMessage(bastion.Event{
		Verb:    bastion.VerbAgentTeamGroups,
		Cluster: "prod-eu",
		Name:    "kubemg:g:payments",
		Method:  http.MethodDelete,
		Path:    "/api/v1/clusters/3/agent-team-groups",
		Status:  http.StatusForbidden,
	}, false)
	if !strings.Contains(withdrawn, "KubeMG withdrew the confirmation") || strings.Contains(withdrawn, "confirmed the groups") ||
		!strings.Contains(withdrawn, "kubemg:g:payments") || !strings.Contains(withdrawn, "prod-eu") {
		t.Fatalf("unexpected withdrawal alarm message: %q", withdrawn)
	}
}

func TestTestingAChannelWithoutADispatcherSaysSo(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	channel := env.store.addAlarmChannel(db.AlarmChannel{
		Name: "am", Kind: db.ChannelAlertmanager, URL: "https://am.example.com/x", Enabled: true,
	})

	path := fmt.Sprintf("/api/v1/alarms/channels/%d/test", channel.ID)
	rec := env.do(t, http.MethodPost, path, env.tokenFor(t, admin), nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected %d, got %d (%s)", http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	}
}

func TestAlarmRuleListCarriesItsVocabularies(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)

	rec := env.do(t, http.MethodGet, "/api/v1/alarms/rules", env.tokenFor(t, admin), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected %d, got %d", http.StatusOK, rec.Code)
	}

	body := decode[struct {
		Rules             []db.AlarmRule `json:"rules"`
		Triggers          []string       `json:"triggers"`
		Severities        []string       `json:"severities"`
		SuggestedReasons  []string       `json:"suggested_reasons"`
		DispatcherRunning bool           `json:"dispatcher_running"`
	}](t, rec)

	// The form's options and the server's validation come from the same place, so
	// they cannot drift apart.
	if len(body.Triggers) != len(db.AlarmTriggers) || len(body.Severities) != len(db.AlarmSeverities) {
		t.Fatalf("the vocabularies should travel with the list: %+v", body)
	}
	if len(body.SuggestedReasons) == 0 {
		t.Error("an operator should be offered the reasons worth alarming on")
	}
	if body.DispatcherRunning {
		t.Error("this stack has no dispatcher and should say so")
	}
}

// contains is strings.Contains, kept local so the assertion above reads as one
// line rather than as an import.
func contains(haystack, needle string) bool {
	return len(needle) > 0 && len(haystack) >= len(needle) &&
		indexOf(haystack, needle) >= 0
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

func TestTestingAChannelReachesTheEndpoint(t *testing.T) {
	var got atomic.Int32
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		got.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer endpoint.Close()

	env := newTestEnvWith(t, withAlarms)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	channel := env.store.addAlarmChannel(db.AlarmChannel{
		Name: "am", Kind: db.ChannelAlertmanager, URL: endpoint.URL, Enabled: true,
	})

	path := fmt.Sprintf("/api/v1/alarms/channels/%d/test", channel.ID)
	rec := env.do(t, http.MethodPost, path, env.tokenFor(t, admin), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected %d, got %d (%s)", http.StatusOK, rec.Code, rec.Body.String())
	}

	body := decode[struct {
		OK bool `json:"ok"`
	}](t, rec)
	if !body.OK {
		t.Fatalf("the endpoint accepted the alarm; the test should say so: %s", rec.Body.String())
	}
	if got.Load() != 1 {
		t.Fatalf("expected exactly one delivery, got %d", got.Load())
	}
}

func TestTestingAChannelReportsARefusalAsAnAnswer(t *testing.T) {
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unknown routing key", http.StatusBadRequest)
	}))
	defer endpoint.Close()

	env := newTestEnvWith(t, withAlarms)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	channel := env.store.addAlarmChannel(db.AlarmChannel{
		Name: "pd", Kind: db.ChannelPagerDuty, URL: endpoint.URL,
		AuthMode: db.AuthKey, Secret: "bad-key", Enabled: true,
	})

	path := fmt.Sprintf("/api/v1/alarms/channels/%d/test", channel.ID)
	rec := env.do(t, http.MethodPost, path, env.tokenFor(t, admin), nil)
	// The operator asked whether it works. "No, and here is what the endpoint
	// said" is a successful answer to that question, not a server error.
	if rec.Code != http.StatusOK {
		t.Fatalf("expected %d, got %d (%s)", http.StatusOK, rec.Code, rec.Body.String())
	}
	body := decode[struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
	}](t, rec)
	if body.OK {
		t.Fatal("a 400 from the endpoint is not a working channel")
	}
	if !contains(body.Message, "unknown routing key") {
		t.Fatalf("the endpoint's own words are the useful part, got %q", body.Message)
	}
}

// A Slack or Teams webhook's path is its credential, so a channel reads back by
// scheme and host alone, and an edit that does not retype the URL keeps it.
func TestAlarmChannelURLIsNeverReadBack(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	token := env.tokenFor(t, admin)
	const hook = "https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXXXXXXXXXXXXXX"

	rec := env.do(t, http.MethodPost, "/api/v1/alarms/channels", token, map[string]any{
		"name": "oncall", "kind": db.ChannelSlack, "url": hook,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected %d, got %d (%s)", http.StatusCreated, rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "XXXXXXXX") || strings.Contains(rec.Body.String(), "/services/") {
		t.Fatalf("the webhook path must never be serialized: %s", rec.Body.String())
	}
	created := decode[alarmChannelResponse](t, rec)
	if created.URLMasked != "https://hooks.slack.com/…" {
		t.Fatalf("url_masked = %q, want the scheme and host", created.URLMasked)
	}

	list := env.do(t, http.MethodGet, "/api/v1/alarms/channels", token, nil)
	if strings.Contains(list.Body.String(), "XXXXXXXX") {
		t.Fatalf("the list must not carry the webhook path: %s", list.Body.String())
	}

	rec = env.do(t, http.MethodPut, fmt.Sprintf("/api/v1/alarms/channels/%d", created.ID), token, map[string]any{
		"name": "oncall-renamed", "kind": db.ChannelSlack,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("an edit without the URL must keep it, got %d (%s)", rec.Code, rec.Body.String())
	}
	stored, _ := env.store.AlarmChannelByID(t.Context(), created.ID)
	if stored.URL != hook {
		t.Fatalf("the stored URL should survive an edit that omits it, got %q", stored.URL)
	}

	if rec := env.do(t, http.MethodPost, "/api/v1/alarms/channels", token, map[string]any{
		"name": "no-url", "kind": db.ChannelSlack,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("a new channel still needs a URL: expected %d, got %d", http.StatusBadRequest, rec.Code)
	}
}

// net/http wraps a transport failure as `Post "<url>": …`, which would hand an
// unreachable webhook's token back as the Test answer and the last message.
func TestTestingAnUnreachableChannelDoesNotEchoTheURL(t *testing.T) {
	endpoint := httptest.NewServer(http.NotFoundHandler())
	addr := endpoint.URL
	endpoint.Close()

	env := newTestEnvWith(t, withAlarms)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	channel := env.store.addAlarmChannel(db.AlarmChannel{
		Name: "slack", Kind: db.ChannelSlack, URL: addr + "/services/T000/B000/sekrit-token", Enabled: true,
	})

	rec := env.do(t, http.MethodPost, fmt.Sprintf("/api/v1/alarms/channels/%d/test", channel.ID),
		env.tokenFor(t, admin), nil)
	if strings.Contains(rec.Body.String(), "sekrit-token") {
		t.Fatalf("the test answer must not carry the webhook path: %s", rec.Body.String())
	}
	stored, _ := env.store.AlarmChannelByID(t.Context(), channel.ID)
	if strings.Contains(stored.LastMessage, "sekrit-token") || stored.LastStatus == "" {
		t.Fatalf("the recorded failure must say what happened without the path, got %q/%q",
			stored.LastStatus, stored.LastMessage)
	}
}
