package bastion

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kubemg/kubemg/backend/pkg/db"
)

func TestReadOnlyGateTable(t *testing.T) {
	const ns = "/api/v1/namespaces/team-a"
	cases := []struct {
		method, path string
		allowed      bool
	}{
		{http.MethodGet, ns + "/pods", true},
		{http.MethodHead, ns + "/pods/web", true},
		{http.MethodGet, ns + "/pods?watch=true", true},
		{http.MethodGet, ns + "/pods/web/log?follow=true", true},
		{http.MethodGet, ns + "/pods/web/status", true},
		{http.MethodGet, ns + "/configmaps/app", true},
		{http.MethodGet, "/apis/apps/v1/deployments", true},
		{http.MethodGet, "/api/v1/nodes", true},
		{http.MethodGet, "/api", true},
		{http.MethodGet, "/version", true},
		{http.MethodGet, "/openapi/v3", true},
		// Objects that only share a name with what is refused.
		{http.MethodGet, ns + "/pods/proxy", true},
		{http.MethodGet, ns + "/services/exec", true},
		{http.MethodGet, "/api/v1/namespaces/secrets/pods", true},
		{http.MethodGet, "/api/v1/namespaces/secrets", true},
		{http.MethodGet, "/apis/external-secrets.io/v1/namespaces/team-a/externalsecrets", true},
		{http.MethodGet, "/apis/example.com/v1/namespaces/team-a/secrets", true},

		{http.MethodPost, ns + "/pods", false},
		{http.MethodPut, "/apis/apps/v1/namespaces/team-a/deployments/web", false},
		{http.MethodPatch, "/apis/apps/v1/namespaces/team-a/deployments/web/scale", false},
		{http.MethodDelete, ns + "/pods/web", false},
		{http.MethodDelete, ns + "/pods", false},
		{http.MethodPost, ns + "/pods/web/eviction", false},
		{http.MethodPost, ns + "/serviceaccounts/default/token", false},
		{http.MethodOptions, ns + "/pods", false},
		// Refused in this version, though nothing would be stored.
		{http.MethodPatch, "/apis/apps/v1/namespaces/team-a/deployments/web?dryRun=All", false},

		{http.MethodGet, ns + "/secrets", false},
		{http.MethodGet, ns + "/secrets/db", false},
		{http.MethodHead, ns + "/secrets/db", false},
		{http.MethodGet, ns + "/secrets?watch=true", false},
		{http.MethodGet, "/api/v1/secrets", false},
		{http.MethodGet, "/api/v1/secrets/", false},
		{http.MethodGet, "/api/v1/watch/secrets", false},
		{http.MethodGet, "/api/v1/watch/namespaces/team-a/secrets", false},
		{http.MethodGet, "/api/v1/watch/namespaces/team-a/secrets/db", false},

		// The one POST that only asks, and the ones that look like it.
		{http.MethodPost, "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", true},
		{http.MethodPost, "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews?fieldManager=kubectl", true},
		{http.MethodPost, "/apis/authorization.k8s.io/v1/subjectaccessreviews", false},
		{http.MethodPost, "/apis/authorization.k8s.io/v1/namespaces/team-a/localsubjectaccessreviews", false},
		{http.MethodPost, "/apis/example.com/v1/selfsubjectaccessreviews", false},
		{http.MethodPut, "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", false},
	}
	// Every one of these is a GET on the wire over WebSocket.
	for _, sub := range []string{"exec", "attach", "portforward", "proxy", "proxy/", "proxy/metrics"} {
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
			cases = append(cases, struct {
				method, path string
				allowed      bool
			}{method, ns + "/pods/web/" + sub, false})
		}
	}
	for _, path := range []string{
		ns + "/services/http:web:80/proxy/admin", "/api/v1/nodes/worker-1/proxy/run/x",
		"/api/v1/proxy/nodes/worker-1", "/api/v1/proxy/namespaces/team-a/services/web",
	} {
		cases = append(cases, struct {
			method, path string
			allowed      bool
		}{http.MethodGet, path, false})
	}

	end := time.Date(2026, 12, 19, 18, 0, 0, 0, time.UTC)
	limited := db.UserClusterAccess{K8sRole: db.K8sRoleView, ReadOnly: &db.ReadOnlyLimit{Mode: true, Until: &end}}
	for _, tc := range cases {
		reason := readOnlyRefusal(limited, tc.method, tc.path)
		if (reason == "") != tc.allowed {
			t.Errorf("%s %s: refusal = %q, want allowed %v", tc.method, tc.path, reason, tc.allowed)
		}
		if reason := readOnlyRefusal(db.UserClusterAccess{K8sRole: db.K8sRoleEdit}, tc.method, tc.path); reason != "" {
			t.Errorf("%s %s: refused with no limit on the grant: %q", tc.method, tc.path, reason)
		}
	}
}

// What an assistant reads: which limit, when it ends, who can end it.
func TestReadOnlyRefusalSaysWhatHolds(t *testing.T) {
	end := time.Date(2026, 12, 19, 18, 0, 0, 0, time.UTC)
	cases := []struct {
		limit db.ReadOnlyLimit
		want  []string
	}{
		{db.ReadOnlyLimit{Mode: true, Until: &end}, []string{"Read-only mode is on", "until 2026-12-19 18:00 UTC", "in a browser"}},
		{db.ReadOnlyLimit{Mode: true}, []string{"until it is turned off", "in a browser"}},
		{db.ReadOnlyLimit{Credential: true}, []string{"This credential is read-only"}},
	}
	for _, tc := range cases {
		got := readOnlyRefusal(db.UserClusterAccess{ReadOnly: &tc.limit}, http.MethodDelete, "/api/v1/namespaces/a/pods/b")
		for _, part := range append(tc.want, "DELETE is not a read") {
			if !strings.Contains(got, part) {
				t.Errorf("refusal %q does not say %q", got, part)
			}
		}
	}
}

// readOnlyHarness is an agent that answers yes to everything: the cluster as it
// looks to somebody whose own RoleBinding, or whose team's, allows the call
// whatever kubemg's role says. What is refused here is refused by kubemg.
func readOnlyHarness(t *testing.T) (*harness, *fakeAgent) {
	t.Helper()
	h := newHarness(t)
	cluster := h.addCluster(1, "prod-eu", "kmg_valid")
	h.store.mu.Lock()
	cluster.Environment = db.EnvProd
	cluster.AgentTeamGroups = "payments"
	h.store.mu.Unlock()
	agent, err := h.dialAgent("kmg_valid", okResponse(`{"kind":"PodList"}`))
	if err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	waitFor(t, func() bool { return h.gateway.Registry().Connected(1) })
	return h, agent
}

func (h *harness) setReadOnly(user *db.User, until *time.Time, scope string) {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	next := *user
	next.ReadOnlyUntil, next.ReadOnlyScope = until, scope
	h.store.users[user.ID] = &next
}

func (h *harness) setEnvironment(clusterID uint, environment string) {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	next := *h.store.clusters[clusterID]
	next.Environment = environment
	h.store.clusters[clusterID] = &next
}

// Nobody's access survives the mode: not an administrator's, who has no grant to
// lower, not a live elevation, and not what the cluster itself bound to the
// person or their team.
func TestReadOnlyModeHoldsForEveryKindOfAccess(t *testing.T) {
	later := time.Now().Add(time.Hour)
	elevationEnds := time.Now().Add(30 * time.Minute)
	people := []struct {
		name       string
		systemRole string
		grant      db.UserClusterAccess
	}{
		{"administrator", db.SystemRoleAdmin, db.UserClusterAccess{}},
		{"edit grant", db.SystemRoleUser, db.UserClusterAccess{K8sRole: db.K8sRoleEdit}},
		{"live JIT elevation", db.SystemRoleUser, db.MergeAccess(
			db.UserClusterAccess{K8sRole: db.K8sRoleView},
			db.UserClusterAccess{K8sRole: db.K8sRoleClusterAdmin, Source: "jit", ExpiresAt: &elevationEnds})},
		{"team group and personal binding", db.SystemRoleUser,
			db.UserClusterAccess{K8sRole: db.K8sRoleView, TeamGroups: []string{"payments"}}},
	}
	calls := []struct{ method, path string }{
		{http.MethodDelete, "/api/v1/namespaces/team-a/pods/web"},
		{http.MethodPost, "/api/v1/namespaces/team-a/pods"},
		{http.MethodGet, "/api/v1/namespaces/team-a/secrets/db"},
		{http.MethodGet, "/api/v1/namespaces/team-a/pods/web/exec?command=sh"},
		{http.MethodGet, "/api/v1/namespaces/team-a/pods/web/attach"},
		{http.MethodGet, "/api/v1/namespaces/team-a/pods/web/portforward"},
		{http.MethodGet, "/api/v1/namespaces/team-a/services/web/proxy/"},
	}

	for _, person := range people {
		t.Run(person.name, func(t *testing.T) {
			h, agent := readOnlyHarness(t)
			user := h.addUser(10, "dana", person.systemRole)
			h.store.access[10] = map[uint]db.UserClusterAccess{1: person.grant}
			h.setReadOnly(user, &later, db.ReadOnlyScopeProduction)

			for _, call := range calls {
				resp := h.proxyRequest(call.method, "/api/v1/clusters/1/proxy"+call.path, h.token(user))
				body, _ := io.ReadAll(resp.Body)
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("%s %s: status = %d, want 403", call.method, call.path, resp.StatusCode)
				}
				// A Status kubectl prints as it stands.
				var status struct{ Kind, Message string }
				if json.Unmarshal(body, &status) != nil || status.Kind != "Status" ||
					!strings.Contains(status.Message, "Read-only mode is on") {
					t.Fatalf("%s %s: body = %s", call.method, call.path, body)
				}
			}
			if seen := agent.requests(); len(seen) != 0 {
				t.Fatalf("%d refused calls reached the cluster", len(seen))
			}
			for _, event := range h.audit.events() {
				if event.RefusedBy != RefusedByKubeMG || event.Status != http.StatusForbidden {
					t.Fatalf("a refusal was recorded as %+v", event)
				}
			}

			// A read goes through, as view and as no team.
			if resp := h.proxyRequest(http.MethodGet, "/api/v1/clusters/1/proxy/api/v1/namespaces/team-a/pods", h.token(user)); resp.StatusCode != http.StatusOK {
				t.Fatalf("a read was refused: %d", resp.StatusCode)
			}
			want := []string{"kubemg:view", "kubemg:users"}
			if got := agent.requests()[0].Header["Impersonate-Group"]; !slices.Equal(got, want) {
				t.Fatalf("Impersonate-Group = %v, want %v", got, want)
			}
			events := h.audit.events()
			if last := events[len(events)-1]; len(person.grant.TeamGroups) > 0 &&
				!slices.Equal(last.WithheldTeamGroups, []string{"kubemg:g:payments"}) {
				t.Fatalf("withheld = %v, want the team the mode kept off the call", last.WithheldTeamGroups)
			}
		})
	}
}

func TestReadOnlyModeCoversItsClustersUntilItsEnd(t *testing.T) {
	h, _ := readOnlyHarness(t)
	admin := h.addUser(10, "root", db.SystemRoleAdmin)
	write := func() int {
		return h.proxyRequest(http.MethodDelete, "/api/v1/clusters/1/proxy/api/v1/namespaces/team-a/pods/web", h.token(admin)).StatusCode
	}
	later, past := time.Now().Add(time.Hour), time.Now().Add(-time.Second)

	for _, tc := range []struct {
		name, environment, scope string
		until                    *time.Time
		want                     int
	}{
		{"off", db.EnvProd, "", nil, http.StatusOK},
		{"production covers production", db.EnvProd, db.ReadOnlyScopeProduction, &later, http.StatusForbidden},
		{"production leaves staging", db.EnvStaging, db.ReadOnlyScopeProduction, &later, http.StatusOK},
		{"all covers staging", db.EnvStaging, db.ReadOnlyScopeAll, &later, http.StatusForbidden},
		{"an unknown scope covers staging", db.EnvStaging, "team", &later, http.StatusForbidden},
		{"until turned off", db.EnvProd, db.ReadOnlyScopeProduction, nil, http.StatusForbidden},
		{"a second past its end", db.EnvProd, db.ReadOnlyScopeAll, &past, http.StatusOK},
	} {
		h.setEnvironment(1, tc.environment)
		h.setReadOnly(admin, tc.until, tc.scope)
		if got := write(); got != tc.want {
			t.Errorf("%s: status = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// KubeMG's own calls carry a grant it built itself, some of them in the
// person's name. The mode is not theirs to be lowered by: charts, the alarm
// watcher and the browser shell's lifecycle go on as they were.
func TestReadOnlyModeLeavesKubeMGsOwnCallsAlone(t *testing.T) {
	h, agent := readOnlyHarness(t)
	until := time.Now().Add(time.Hour)
	admin := h.addUser(10, "root", db.SystemRoleAdmin)
	admin.ReadOnlyUntil, admin.ReadOnlyScope = &until, db.ReadOnlyScopeAll
	own := db.UserClusterAccess{UserID: 10, ClusterID: 1, K8sRole: db.K8sRoleClusterAdmin}

	for _, tc := range []struct {
		name string
		user *db.User
		path string
	}{
		{"the metrics hop", admin, "/api/v1/namespaces/monitoring/services/prometheus:9090/proxy/api/v1/query"},
		{"the alarm watcher", &db.User{Username: "kubemg:alarm-watcher"}, "/api/v1/events"},
	} {
		resp, err := h.proxy.Call(context.Background(), tc.user, h.store.clusters[1], own, http.MethodGet, tc.path, nil, nil)
		if err != nil || resp.Status != http.StatusOK {
			t.Fatalf("%s was refused: %v", tc.name, err)
		}
	}
	for _, seen := range agent.requests() {
		if !slices.Contains(seen.Header["Impersonate-Group"], "kubemg:cluster-admin") {
			t.Fatalf("%s went out as %v", seen.Path, seen.Header["Impersonate-Group"])
		}
	}
}

// The console's reads and writes come through Call and Watch, which hold the
// same line.
func TestReadOnlyGateOnTheConsolesCalls(t *testing.T) {
	h, agent := readOnlyHarness(t)
	user := h.addUser(10, "dana", db.SystemRoleUser)
	limited := db.UserClusterAccess{K8sRole: db.K8sRoleView, ReadOnly: &db.ReadOnlyLimit{Mode: true}}

	_, callErr := h.proxy.Call(context.Background(), user, h.store.clusters[1], limited,
		http.MethodPut, "/apis/apps/v1/namespaces/team-a/deployments/web/scale", []byte(`{}`), nil)
	_, watchErr := h.proxy.Watch(context.Background(), user, h.store.clusters[1], limited, "/api/v1/secrets?watch=true")
	for name, err := range map[string]error{"Call": callErr, "Watch": watchErr} {
		var refused *CallError
		if !errors.As(err, &refused) || refused.Status != http.StatusForbidden ||
			!strings.Contains(refused.Message, "Read-only mode is on") {
			t.Fatalf("%s: err = %v, want the read-only refusal", name, err)
		}
	}
	if len(agent.requests())+len(agent.streamOpens()) != 0 {
		t.Fatal("a refused call reached the cluster")
	}
}
