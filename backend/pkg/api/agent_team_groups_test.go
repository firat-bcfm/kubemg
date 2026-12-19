package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/kubemg/kubemg/backend/pkg/bastion"
	"github.com/kubemg/kubemg/backend/pkg/db"
)

// grantTeam gives a group a role on a cluster and, when members are named,
// puts them in it.
func (f *fakeStore) grantTeam(group *db.Group, clusterID uint, role string, members ...*db.User) {
	if f.groupAccess[group.ID] == nil {
		f.groupAccess[group.ID] = map[uint]db.GroupClusterAccess{}
	}
	f.groupAccess[group.ID][clusterID] = db.GroupClusterAccess{GroupID: group.ID, ClusterID: clusterID, K8sRole: role}
	for _, member := range members {
		if f.members[group.ID] == nil {
			f.members[group.ID] = map[uint]bool{}
		}
		f.members[group.ID][member.ID] = true
	}
}

// The install package for a cluster names the teams granted *that* cluster, and
// the sheet says each one waits until the re-apply is confirmed. A team granted
// another cluster only, and a group whose name can never be asserted, are in
// neither the package nor the lists.
func TestClusterKustomizeListsTheClustersTeamGroups(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	cluster := env.store.addAgentCluster("edge-us", db.EnvStaging, "kmg_install-token")
	other := env.store.addAgentCluster("edge-eu", db.EnvStaging, "kmg_other-token")
	env.store.grantTeam(env.store.addGroup("payments"), cluster.ID, db.K8sRoleView)
	env.store.grantTeam(env.store.addGroup("platform"), other.ID, db.K8sRoleView)
	legacy := env.store.addGroup("Legacy Team")
	legacy.K8sName = ""
	env.store.grantTeam(legacy, cluster.ID, db.K8sRoleView)

	body := mintInstall(t, env, admin, cluster.ID)
	if !slices.Equal(body.TeamGroups, []string{"payments"}) {
		t.Fatalf("team_groups = %v, want only the team granted this cluster", body.TeamGroups)
	}
	if len(body.ConfirmedTeamGroups) != 0 || !slices.Equal(body.WaitingTeamGroups, []string{"payments"}) {
		t.Fatalf("confirmed = %v, waiting = %v, want payments waiting", body.ConfirmedTeamGroups, body.WaitingTeamGroups)
	}
	rbac := body.Files["rbac.yaml"]
	if !strings.Contains(rbac, `"kubemg:g:payments"`) {
		t.Fatal("the package does not let the agent assert the team granted this cluster")
	}
	if strings.Contains(rbac, "kubemg:g:platform") || strings.Contains(rbac, "Legacy") {
		t.Fatalf("the package names a team this cluster does not grant:\n%s", rbac)
	}
	if !strings.Contains(body.Manifest, `"kubemg:g:payments"`) {
		t.Fatal("the flat manifest must carry the same group list as the package")
	}
}

// A package rendered while the store cannot say which groups are granted would
// take back the agent's right to assert teams already confirmed. It is refused.
func TestClusterKustomizeFailsClosedWhenTeamGroupsCannotBeRead(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	cluster := env.store.addAgentCluster("edge-us", db.EnvStaging, "kmg_install-token")
	env.store.teamGroupsErr = errors.New("database is down")

	for _, path := range []string{"/kustomize", "/kustomize?format=yaml"} {
		rec := env.do(t, http.MethodGet, "/api/v1/clusters/"+itoa(cluster.ID)+path, env.tokenFor(t, admin), nil)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("%s: expected %d, got %d (%s)", path, http.StatusInternalServerError, rec.Code, rec.Body.String())
		}
	}
}

// Confirming the re-apply stores the teams the applied package names that are
// still granted here, records who confirmed what, and starts asserting them. A
// name no longer granted is dropped; a granted team the package did not carry
// keeps waiting.
func TestConfirmAgentTeamGroups(t *testing.T) {
	auditor := &recordingAuditor{}
	env := newTestEnvWith(t, func(o *Options) { o.Auditor = auditor })
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	cluster := env.store.addAgentCluster("edge-us", db.EnvStaging, "kmg_install-token")
	env.store.grantTeam(env.store.addGroup("payments"), cluster.ID, db.K8sRoleView)
	env.store.grantTeam(env.store.addGroup("platform"), cluster.ID, db.K8sRoleEdit)

	rec := env.do(t, http.MethodPost, "/api/v1/clusters/"+itoa(cluster.ID)+"/agent-team-groups/confirm",
		env.tokenFor(t, admin), map[string]any{"team_groups": []string{"payments", "ghost"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected %d, got %d (%s)", http.StatusOK, rec.Code, rec.Body.String())
	}
	body := decode[agentTeamGroupsResponse](t, rec)
	if !slices.Equal(body.ConfirmedTeamGroups, []string{"payments"}) {
		t.Fatalf("confirmed = %v, want payments", body.ConfirmedTeamGroups)
	}
	if !slices.Equal(body.WaitingTeamGroups, []string{"platform"}) {
		t.Fatalf("waiting = %v, want platform, which the applied package did not carry", body.WaitingTeamGroups)
	}
	if got := env.store.clusters[cluster.ID].AgentTeamGroups; got != "payments" {
		t.Fatalf("stored confirmation = %q, want payments", got)
	}

	var confirmed *bastion.Event
	for _, event := range auditor.all() {
		if event.Verb == bastion.VerbAgentTeamGroups {
			confirmed = &event
		}
	}
	if confirmed == nil {
		t.Fatal("the confirmation was not recorded in the audit trail")
	}
	if confirmed.Username != "admin" || confirmed.ClusterID != cluster.ID || confirmed.Name != "kubemg:g:payments" {
		t.Fatalf("the record must name who confirmed which groups on which cluster, got %+v", *confirmed)
	}
}

// kubemg:readonly is in every package, waits like a team group does, and is
// confirmed only when the request says so. A console from before the group sends
// no such field, and that must neither confirm it nor take it back.
func TestConfirmAgentReadOnlyGroup(t *testing.T) {
	auditor := &recordingAuditor{}
	env := newTestEnvWith(t, func(o *Options) { o.Auditor = auditor })
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	cluster := env.store.addAgentCluster("edge-us", db.EnvProd, "kmg_install-token")
	confirm := func(body map[string]any) agentTeamGroupsResponse {
		rec := env.do(t, http.MethodPost, "/api/v1/clusters/"+itoa(cluster.ID)+"/agent-team-groups/confirm",
			env.tokenFor(t, admin), body)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected %d, got %d (%s)", http.StatusOK, rec.Code, rec.Body.String())
		}
		return decode[agentTeamGroupsResponse](t, rec)
	}

	install := mintInstall(t, env, admin, cluster.ID)
	if install.ReadOnlyGroup || !strings.Contains(install.Files["rbac.yaml"], `"kubemg:readonly"`) {
		t.Fatal("the package must name the group while its confirmation waits")
	}
	if confirm(map[string]any{"team_groups": []string{}}).ReadOnlyGroup {
		t.Fatal("a request that does not mention the group confirmed it")
	}
	if !confirm(map[string]any{"team_groups": []string{}, "read_only_group": true}).ReadOnlyGroup {
		t.Fatal("the group was not confirmed")
	}
	events := auditor.all()
	if last := events[len(events)-1]; last.Verb != bastion.VerbAgentTeamGroups || last.Name != "kubemg:readonly" || last.Username != "admin" {
		t.Fatalf("unexpected record: %+v", last)
	}
	if !confirm(map[string]any{"team_groups": []string{}}).ReadOnlyGroup || !mintInstall(t, env, admin, cluster.ID).ReadOnlyGroup {
		t.Fatal("a request that does not mention the group took the confirmation back")
	}
}

func TestConfirmAgentTeamGroupsRefusals(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	user := env.store.addUser("devops", "pw", db.RoleUser)
	cluster := env.store.addAgentCluster("edge-us", db.EnvStaging, "kmg_install-token")
	direct := env.store.addCluster("prod-eu", db.EnvProd)
	confirm := func(clusterID uint, token string, body any) int {
		return env.do(t, http.MethodPost, "/api/v1/clusters/"+itoa(clusterID)+"/agent-team-groups/confirm",
			token, body).Code
	}
	payload := map[string]any{"team_groups": []string{"payments"}}

	if code := confirm(cluster.ID, env.tokenFor(t, user), payload); code != http.StatusForbidden {
		t.Fatalf("a non-admin confirmed the agent's team groups: %d", code)
	}
	if code := confirm(direct.ID, env.tokenFor(t, admin), payload); code != http.StatusConflict {
		t.Fatalf("a direct-mode cluster has no agent to confirm, got %d", code)
	}
	bad := map[string]any{"team_groups": []string{"system:masters"}}
	if code := confirm(cluster.ID, env.tokenFor(t, admin), bad); code != http.StatusBadRequest {
		t.Fatalf("an invalid group name was accepted, got %d", code)
	}
	env.store.teamGroupsErr = errors.New("database is down")
	if code := confirm(cluster.ID, env.tokenFor(t, admin), payload); code != http.StatusInternalServerError {
		t.Fatalf("a confirmation that cannot be checked must be refused, got %d", code)
	}
	if got := env.store.clusters[cluster.ID].AgentTeamGroups; got != "" {
		t.Fatalf("a refused confirmation changed the stored list to %q", got)
	}
}

// The display name is free text, as it was before team groups. What a cluster is
// told is the Kubernetes name, which defaults to a slug of the display name and
// is the one held to the rule.
func TestCreateGroupKeepsTheDisplayNameFreeAndValidatesTheKubernetesName(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	token := env.tokenFor(t, admin)

	create := func(body map[string]string) *httptest.ResponseRecorder {
		return env.do(t, http.MethodPost, "/api/v1/groups", token, body)
	}

	for display, want := range map[string]string{
		"Platform Team":   "platform-team",
		"SRE":             "sre",
		"  Payments / EU": "payments-eu",
	} {
		rec := create(map[string]string{"name": display})
		if rec.Code != http.StatusCreated {
			t.Fatalf("group %q: expected %d, got %d (%s)", display, http.StatusCreated, rec.Code, rec.Body.String())
		}
		got := decode[groupResponse](t, rec)
		if got.Name != strings.TrimSpace(display) || got.K8sName != want || got.TeamGroup != "kubemg:g:"+want {
			t.Fatalf("group %q: got name %q, k8s_name %q, team_group %q", display, got.Name, got.K8sName, got.TeamGroup)
		}
	}

	// An explicit Kubernetes name is kept as given.
	rec := create(map[string]string{"name": "Payments (Core)", "k8s_name": "pay-core"})
	if rec.Code != http.StatusCreated || decode[groupResponse](t, rec).K8sName != "pay-core" {
		t.Fatalf("expected the chosen name to be kept, got %d (%s)", rec.Code, rec.Body.String())
	}

	// The Kubernetes name is the one that bites; the refusal says why.
	for _, body := range []map[string]string{
		{"name": "Anything", "k8s_name": "Platform"},
		{"name": "Anything", "k8s_name": "a:b"},
		{"name": "Anything", "k8s_name": "-edge"},
		{"name": "Anything", "k8s_name": strings.Repeat("a", 64)},
		{"name": "!!!"}, // nothing left to make a name from
	} {
		rec := create(body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%v: expected %d, got %d", body, http.StatusBadRequest, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "kubemg:g:") {
			t.Fatalf("%v: the refusal must say why, got %s", body, rec.Body.String())
		}
	}

	// Two display names can slug alike; the second is refused, never suffixed,
	// so the administrator picks the name that ends up in RBAC.
	if rec := create(map[string]string{"name": "sre!"}); rec.Code != http.StatusConflict {
		t.Fatalf("a Kubernetes name already in use: expected %d, got %d", http.StatusConflict, rec.Code)
	}
	if rec := create(map[string]string{"name": "sre!", "k8s_name": "site-reliability"}); rec.Code != http.StatusCreated {
		t.Fatalf("expected the second group with its own name, got %d (%s)", rec.Code, rec.Body.String())
	}
}

// A group that Migrate has not reached carries no Kubernetes name. The listing
// says so, by naming no team group for it, instead of leaving an operator to
// wait for a group the cluster is never sent.
func TestGroupListingNamesNoTeamGroupWithoutAKubernetesName(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	env.store.addGroup("Legacy Team").K8sName = ""
	env.store.addGroup("Payments Team")

	rec := env.do(t, http.MethodGet, "/api/v1/groups", env.tokenFor(t, admin), nil)
	got := map[string]string{}
	for _, group := range decode[groupListResponse](t, rec).Groups {
		got[group.Name] = group.TeamGroup
	}
	if got["Legacy Team"] != "" || got["Payments Team"] != "kubemg:g:payments-team" {
		t.Fatalf("team groups = %v, want none for the unmigrated group and kubemg:g:payments-team", got)
	}
}

// The identity page shows the confirmed team among the groups the cluster is
// told, and the unconfirmed one as withheld — the same split the proxy makes.
func TestGrantIdentityShowsAssertedAndWithheldTeamGroups(t *testing.T) {
	env := newTestEnv(t)
	user := env.store.addUser("devops", "secret123", db.RoleUser)
	cluster := env.store.addAgentCluster("edge", "dev", "agent-token")
	cluster.AgentTeamGroups = "platform"
	env.store.grantTeam(env.store.addGroup("platform"), cluster.ID, db.K8sRoleView, user)
	env.store.grantTeam(env.store.addGroup("payments"), cluster.ID, db.K8sRoleView, user)

	rec := env.do(t, http.MethodGet,
		"/api/v1/clusters/"+itoa(cluster.ID)+"/resources/access-review/identity", env.tokenFor(t, user), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected %d, got %d (%s)", http.StatusOK, rec.Code, rec.Body.String())
	}
	body := decode[struct {
		Groups   []string `json:"groups"`
		Withheld []string `json:"withheld_team_groups"`
	}](t, rec)
	want := []string{"kubemg:view", "kubemg:users", "kubemg:g:platform"}
	if !slices.Equal(body.Groups, want) {
		t.Fatalf("groups = %v, want %v", body.Groups, want)
	}
	if !slices.Equal(body.Withheld, []string{"kubemg:g:payments"}) {
		t.Fatalf("withheld = %v, want the unconfirmed team", body.Withheld)
	}
}

// An administrator may name a group until a cluster has confirmed the name, and
// not after: RoleBindings there may be bound to it. The change is audited.
func TestAGroupsKubernetesNameCanBeSetUntilItIsConfirmed(t *testing.T) {
	auditor := &recordingAuditor{}
	env := newTestEnvWith(t, func(o *Options) { o.Auditor = auditor })
	admin := env.store.addUser("admin", "pw", db.RoleAdmin)
	token := env.tokenFor(t, admin)
	cluster := env.store.addAgentCluster("edge-us", db.EnvStaging, "kmg_install-token")
	group := env.store.addGroup("Ödeme Ekibi")
	group.K8sName = "" // left without a name by the migration
	env.store.grantTeam(group, cluster.ID, db.K8sRoleView)
	patch := func(name string) *httptest.ResponseRecorder {
		return env.do(t, http.MethodPatch, "/api/v1/groups/"+itoa(group.ID), token, map[string]any{"k8s_name": name})
	}

	if rec := patch("payments"); rec.Code != http.StatusOK {
		t.Fatalf("naming a group: %d (%s)", rec.Code, rec.Body.String())
	} else if got := decode[groupResponse](t, rec); got.K8sName != "payments" || got.TeamGroup != "kubemg:g:payments" || got.K8sNameLocked {
		t.Fatalf("response = %+v", got)
	}
	if rec := patch("payments-eu"); rec.Code != http.StatusOK {
		t.Fatalf("renaming before a confirmation: %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := patch("Not Valid"); rec.Code != http.StatusBadRequest {
		t.Fatalf("an invalid name: %d, want 400", rec.Code)
	}

	if rec := patch(""); rec.Code != http.StatusBadRequest {
		t.Fatalf("clearing a name, which the next start would derive again: %d, want 400", rec.Code)
	}

	other := env.store.addGroup("other")
	if rec := env.do(t, http.MethodPatch, "/api/v1/groups/"+itoa(other.ID), token, map[string]any{"k8s_name": "payments-eu"}); rec.Code != http.StatusConflict {
		t.Fatalf("a name another group has: %d, want 409", rec.Code)
	}

	rec := env.do(t, http.MethodPost, "/api/v1/clusters/"+itoa(cluster.ID)+"/agent-team-groups/confirm", token,
		map[string]any{"team_groups": []string{"payments-eu"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm: %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := patch("payments"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "can no longer be changed") {
		t.Fatalf("renaming a confirmed name: %d (%s), want 409 saying why", rec.Code, rec.Body.String())
	}

	var changes []bastion.Event
	for _, event := range auditor.all() {
		if event.Verb == bastion.VerbGroupK8sName {
			changes = append(changes, event)
		}
	}
	if len(changes) != 2 || changes[0].Username != "admin" || changes[0].Name != " -> payments" || changes[1].Name != "payments -> payments-eu" {
		t.Fatalf("the changes must be audited with who, from and to, got %+v", changes)
	}
}
