package bastion

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/kubemg/kubemg/backend/pkg/db"
)

// Who is asserted as kubemg:readonly. The group shows nodes and storage, so it
// goes only to somebody who could see those before the limit: for anybody else
// turning read-only mode on would be a way to see more.
func TestReadOnlyGroupGoesOnlyToWhoeverSawTheClusterBefore(t *testing.T) {
	now := time.Now()
	soon := now.Add(time.Hour)
	cluster := func(change func(*db.Cluster)) *db.Cluster {
		c := &db.Cluster{ID: 1, ConnectionMode: db.ModeAgent, Environment: db.EnvProd, AgentReadOnlyGroup: true}
		if change != nil {
			change(c)
		}
		return c
	}
	mode := func(role string) *db.User {
		return &db.User{ID: 10, SystemRole: role, ReadOnlyScope: db.ReadOnlyScopeProduction}
	}
	plain := &db.User{ID: 10, SystemRole: db.SystemRoleUser}
	admin := &db.User{ID: 10, SystemRole: db.SystemRoleAdmin}

	for name, tc := range map[string]struct {
		user       *db.User
		grant      db.UserClusterAccess
		credential bool
		cluster    *db.Cluster
		want       bool
	}{
		"administrator in the mode":          {user: mode(db.SystemRoleAdmin), cluster: cluster(nil), want: true},
		"administrator's read-only file":     {user: admin, credential: true, cluster: cluster(nil), want: true},
		"cluster-admin grant":                {user: mode(db.SystemRoleUser), grant: db.UserClusterAccess{K8sRole: db.K8sRoleClusterAdmin}, cluster: cluster(nil), want: true},
		"live elevation to cluster-admin":    {user: mode(db.SystemRoleUser), grant: db.UserClusterAccess{K8sRole: db.K8sRoleClusterAdmin, Source: "jit", ExpiresAt: &soon}, cluster: cluster(nil), want: true},
		"cluster-admin of one namespace":     {user: mode(db.SystemRoleUser), grant: db.UserClusterAccess{K8sRole: db.K8sRoleClusterAdmin, Namespaces: "team-a"}, cluster: cluster(nil)},
		"edit grant":                         {user: mode(db.SystemRoleUser), grant: db.UserClusterAccess{K8sRole: db.K8sRoleEdit}, cluster: cluster(nil)},
		"view grant":                         {user: mode(db.SystemRoleUser), grant: db.UserClusterAccess{K8sRole: db.K8sRoleView}, cluster: cluster(nil)},
		"view grant with a read-only file":   {user: plain, credential: true, grant: db.UserClusterAccess{K8sRole: db.K8sRoleView}, cluster: cluster(nil)},
		"administrator with nothing lowered": {user: admin, cluster: cluster(nil)},
		"agent not confirmed":                {user: mode(db.SystemRoleAdmin), cluster: cluster(func(c *db.Cluster) { c.AgentReadOnlyGroup = false })},
		"direct-mode cluster":                {user: mode(db.SystemRoleAdmin), cluster: cluster(func(c *db.Cluster) { c.ConnectionMode = db.ModeDirect })},
		"a cluster the mode does not cover":  {user: mode(db.SystemRoleAdmin), cluster: cluster(func(c *db.Cluster) { c.Environment = db.EnvStaging })},
	} {
		t.Run(name, func(t *testing.T) {
			grant, ok := db.EffectiveGrant(tc.user, tc.cluster, map[uint]db.UserClusterAccess{1: tc.grant}, tc.credential, now)
			if !ok {
				t.Fatal("no grant")
			}
			groups := ImpersonationGroups(grant, tc.cluster)
			if got := slices.Contains(groups, GroupReadOnly); got != tc.want {
				t.Fatalf("groups = %v, kubemg:readonly asserted = %v, want %v", groups, got, tc.want)
			}
			if tc.want && groups[0] != "kubemg:view" {
				t.Fatalf("groups = %v, want the role itself still lowered to view", groups)
			}
		})
	}
}

func adminReadingOnly(t *testing.T, respond func(Request) Response) (*harness, string, *fakeAgent) {
	t.Helper()
	h := newHarness(t)
	cluster := h.addCluster(1, "prod-eu", "kmg_valid")
	h.store.mu.Lock()
	cluster.Environment = db.EnvProd
	cluster.AgentReadOnlyGroup = true
	h.store.mu.Unlock()
	admin := h.addUser(10, "dana", db.SystemRoleAdmin)
	h.setReadOnly(admin, nil, db.ReadOnlyScopeProduction)
	agent, err := h.dialAgent("kmg_valid", respond)
	if err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	waitFor(t, func() bool { return h.gateway.Registry().Connected(1) })
	return h, h.token(admin), agent
}

// The group is asserted on the wire and on the record, and it opens nothing the
// gateway refuses: the kubelet behind a node and Secrets stay shut.
func TestProxyAssertsTheReadOnlyGroup(t *testing.T) {
	h, token, agent := adminReadingOnly(t, okResponse(`{"kind":"NodeList"}`))

	if resp := h.proxyRequest(http.MethodGet, "/api/v1/clusters/1/proxy/api/v1/nodes", token); resp.StatusCode != http.StatusOK {
		t.Fatalf("reading nodes: %d", resp.StatusCode)
	}
	want := []string{"kubemg:view", "kubemg:users", "kubemg:readonly"}
	if got := agent.requests()[0].Header["Impersonate-Group"]; !slices.Equal(got, want) {
		t.Fatalf("Impersonate-Group = %v, want %v", got, want)
	}
	if events := h.audit.events(); !slices.Equal(events[len(events)-1].ImpersonatedGroups, want) {
		t.Fatalf("recorded groups = %v", events[len(events)-1].ImpersonatedGroups)
	}

	for _, call := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/nodes/n1/proxy/runningpods/"},
		{http.MethodPatch, "/api/v1/nodes/n1"},
		{http.MethodDelete, "/api/v1/persistentvolumes/pv"},
		{http.MethodGet, "/api/v1/secrets"},
	} {
		if resp := h.proxyRequest(call.method, "/api/v1/clusters/1/proxy"+call.path, token); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s: status = %d, want 403", call.method, call.path, resp.StatusCode)
		}
	}
	if seen := agent.requests(); len(seen) != 1 {
		t.Fatalf("%d calls reached the cluster, want only the read", len(seen))
	}
}

// A confirmation the cluster shows to be wrong is withdrawn, as a team group's
// is: the administrator keeps reading as view instead of losing the cluster.
func TestProxyWithdrawsAStaleReadOnlyGroup(t *testing.T) {
	h, token, agent := adminReadingOnly(t, func(r Request) Response {
		if slices.Contains(r.Header["Impersonate-Group"], GroupReadOnly) {
			return Response{
				Status: http.StatusForbidden,
				Header: map[string][]string{"Content-Type": {"application/json"}},
				Body:   []byte(impersonationRefusal(GroupReadOnly)),
			}
		}
		return okResponse(`{"kind":"PodList"}`)(r)
	})

	if resp := h.proxyRequest(http.MethodGet, "/api/v1/clusters/1/proxy/api/v1/namespaces/team-a/pods", token); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want view to answer", resp.StatusCode)
	}
	if seen := agent.requests(); len(seen) != 2 || slices.Contains(seen[1].Header["Impersonate-Group"], GroupReadOnly) {
		t.Fatalf("want one retry without the group, got %d calls", len(seen))
	}
	h.store.mu.Lock()
	confirmed := h.store.clusters[1].AgentReadOnlyGroup
	h.store.mu.Unlock()
	if confirmed {
		t.Fatal("the confirmation was not withdrawn")
	}
	withdrawal := h.audit.events()[0]
	if withdrawal.Verb != VerbAgentTeamGroups || withdrawal.Name != GroupReadOnly || withdrawal.Username != "" {
		t.Fatalf("unexpected withdrawal row: %+v", withdrawal)
	}
}
