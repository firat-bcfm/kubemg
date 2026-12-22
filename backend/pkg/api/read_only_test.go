package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kubemg/kubemg/backend/pkg/bastion"
	"github.com/kubemg/kubemg/backend/pkg/db"
)

const (
	readOnlyPath    = "/api/v1/auth/me/read-only"
	readOnlyEndPath = "/api/v1/auth/me/read-only/end"
	cliReadOnlyPath = "/api/v1/auth/cli/read-only"
)

func (f *fakeStore) SetReadOnly(_ context.Context, id uint, next db.ReadOnlyState, now time.Time) (*db.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	user, ok := f.users[id]
	if !ok {
		return nil, db.ErrNotFound
	}
	if next.Narrower(user.ReadOnly(), now) {
		return user, db.ErrReadOnlyNarrower
	}
	user.ReadOnlyUntil, user.ReadOnlyScope = next.Until, next.Scope
	return user, nil
}

func (f *fakeStore) EndReadOnly(_ context.Context, id uint) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	user, ok := f.users[id]
	if !ok {
		return db.ErrNotFound
	}
	user.ReadOnlyUntil, user.ReadOnlyScope = nil, ""
	return nil
}

func readOnlyEvents(auditor *recordingAuditor) []bastion.Event {
	out := []bastion.Event{}
	for _, event := range auditor.all() {
		if event.Verb == verbReadOnlyOn || event.Verb == verbReadOnlyOff {
			out = append(out, event)
		}
	}
	return out
}

func TestTurningReadOnlyModeOnIsFreeAndRecorded(t *testing.T) {
	auditor := &recordingAuditor{}
	env := newTestEnvWith(t, func(o *Options) { o.Auditor = auditor })
	admin := env.store.addUser("root", "pw", db.RoleAdmin)
	giveFactor(t, env, admin)
	token := env.tokenFor(t, admin)

	before := time.Now()
	rec := env.do(t, http.MethodPost, readOnlyPath, token, map[string]any{"hours": 4})
	if rec.Code != http.StatusOK {
		t.Fatalf("on: %d %s", rec.Code, rec.Body.String())
	}
	got := decode[readOnlyResponse](t, rec)
	if got.ReadOnly == nil || got.ReadOnly.Scope != db.ReadOnlyScopeProduction || got.ReadOnly.Until == nil {
		t.Fatalf("mode = %+v, want production with an end", got.ReadOnly)
	}
	if length := got.ReadOnly.Until.Sub(before); length < 4*time.Hour-2*time.Second || length > 4*time.Hour+2*time.Second {
		t.Fatalf("mode lasts %s, want 4 hours", length)
	}
	// Longer and wider needs nothing either.
	if rec := env.do(t, http.MethodPost, readOnlyPath, token,
		map[string]any{"until_turned_off": true, "scope": "all"}); rec.Code != http.StatusOK {
		t.Fatalf("widen: %d %s", rec.Code, rec.Body.String())
	}
	me := decode[userResponse](t, env.do(t, http.MethodGet, "/api/v1/auth/me", token, nil))
	if me.ReadOnly == nil || me.ReadOnly.Until != nil || me.ReadOnly.Scope != db.ReadOnlyScopeAll {
		t.Fatalf("me.read_only = %+v, want every cluster with no end", me.ReadOnly)
	}

	events := readOnlyEvents(auditor)
	if len(events) != 2 {
		t.Fatalf("recorded %d times, want twice", len(events))
	}
	if events[0].Username != "root" || !strings.Contains(events[0].Path, "scope=production") ||
		!strings.Contains(events[0].Path, "until=20") || !strings.Contains(events[1].Path, "scope=all&until=turned-off") {
		t.Fatalf("the records do not say who, which clusters and until when: %+v", events)
	}
}

func TestReadOnlyModeRefusesWhatItCannotRead(t *testing.T) {
	env := newTestEnv(t)
	dana := env.store.addUser("dana", "pw", db.RoleUser)
	token := env.tokenFor(t, dana)
	for _, body := range []map[string]any{
		{}, {"hours": 2}, {"hours": -1}, {"hours": 4, "until_turned_off": true}, {"hours": 4, "scope": "staging"},
	} {
		if rec := env.do(t, http.MethodPost, readOnlyPath, token, body); rec.Code != http.StatusBadRequest {
			t.Errorf("%v: status = %d, want 400", body, rec.Code)
		}
	}
	if dana.ReadOnlyScope != "" {
		t.Fatal("a refused request turned the mode on")
	}
}

// An assistant holding the terminal can make the mode last longer. It cannot
// shorten it, narrow it or end it, by the CLI's route or any other it can reach.
func TestTheCLICannotLiftReadOnlyMode(t *testing.T) {
	auditor := &recordingAuditor{}
	env := newTestEnvWith(t, func(o *Options) { o.Auditor = auditor })
	dana := env.store.addUser("dana", "pw", db.RoleUser)
	refresh := signInCLI(t, env, dana).RefreshToken

	if rec := env.do(t, http.MethodPost, cliReadOnlyPath, refresh, map[string]any{"hours": 4, "scope": "all"}); rec.Code != http.StatusOK {
		t.Fatalf("on: %d %s", rec.Code, rec.Body.String())
	}
	held := *dana.ReadOnlyUntil
	for name, body := range map[string]map[string]any{
		"shorter":             {"hours": 1, "scope": "all"},
		"fewer clusters":      {"hours": 8, "scope": "production"},
		"shorter, by default": {"hours": 1},
	} {
		rec := env.do(t, http.MethodPost, cliReadOnlyPath, refresh, body)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "in a browser") {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	if !dana.ReadOnlyUntil.Equal(held) || dana.ReadOnlyScope != db.ReadOnlyScopeAll {
		t.Fatalf("the mode moved to %v %q", dana.ReadOnlyUntil, dana.ReadOnlyScope)
	}
	// What it tried is in the trail.
	refused := 0
	for _, event := range readOnlyEvents(auditor) {
		if event.Status == http.StatusConflict && event.RefusedBy == bastion.RefusedByKubeMG {
			refused++
		}
	}
	if refused != 3 {
		t.Fatalf("%d refusals recorded, want 3", refused)
	}

	for _, path := range []string{readOnlyEndPath, readOnlyPath} {
		if rec := env.do(t, http.MethodPost, path, refresh, map[string]any{"hours": 4}); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s took the CLI's token: %d", path, rec.Code)
		}
	}
	if rec := env.do(t, http.MethodPost, cliReadOnlyPath+"/end", refresh, map[string]any{}); rec.Code != http.StatusNotFound {
		t.Errorf("the CLI has a way to end it: %d", rec.Code)
	}
	// A longer one is accepted.
	if rec := env.do(t, http.MethodPost, cliReadOnlyPath, refresh, map[string]any{"hours": 8, "scope": "all"}); rec.Code != http.StatusOK {
		t.Fatalf("longer: %d %s", rec.Code, rec.Body.String())
	}
}

func TestTheConsoleDoesNotNarrowReadOnlyModeEither(t *testing.T) {
	env := newTestEnv(t)
	dana := env.store.addUser("dana", "pw", db.RoleUser)
	giveFactor(t, env, dana)
	token := env.tokenFor(t, dana)
	env.do(t, http.MethodPost, readOnlyPath, token, map[string]any{"hours": 8})
	if rec := env.do(t, http.MethodPost, readOnlyPath, token, map[string]any{"hours": 1}); rec.Code != http.StatusConflict {
		t.Fatalf("an earlier end without the factor: %d", rec.Code)
	}
}

func TestEndingReadOnlyModeEarly(t *testing.T) {
	auditor := &recordingAuditor{}
	env := newTestEnvWith(t, func(o *Options) { o.Auditor = auditor })
	on := func(user *db.User) {
		user.ReadOnlyUntil, user.ReadOnlyScope = nil, db.ReadOnlyScopeProduction
	}

	plain := env.store.addUser("plain", "pw", db.RoleUser)
	on(plain)
	if rec := env.do(t, http.MethodPost, readOnlyEndPath, env.tokenFor(t, plain), map[string]any{}); rec.Code != http.StatusOK || plain.ReadOnlyScope != "" {
		t.Fatalf("no factor on the account: %d, scope %q", rec.Code, plain.ReadOnlyScope)
	}

	dana := env.store.addUser("dana", "pw", db.RoleUser)
	secret, _ := giveFactor(t, env, dana)
	on(dana)
	// Having passed the factor at sign-in is not passing it now.
	token := mfaTokenFor(t, env, dana)
	if rec := env.do(t, http.MethodPost, readOnlyEndPath, token, map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("no code: %d", rec.Code)
	}
	if rec := env.do(t, http.MethodPost, readOnlyEndPath, token, map[string]any{"code": "000000"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong code: %d", rec.Code)
	}
	if dana.ReadOnlyScope == "" {
		t.Fatal("the mode ended without the factor")
	}
	if rec := env.do(t, http.MethodPost, readOnlyEndPath, token, map[string]any{"code": codeAt(t, secret, 0)}); rec.Code != http.StatusOK || dana.ReadOnlyScope != "" {
		t.Fatalf("the right code: %d %s", rec.Code, rec.Body.String())
	}

	offs := 0
	for _, event := range readOnlyEvents(auditor) {
		if event.Verb == verbReadOnlyOff {
			offs++
		}
	}
	if offs != 2 {
		t.Fatalf("read-only-off recorded %d times, want 2", offs)
	}
}

func TestReadOnlyModeIsNotForMachineAccounts(t *testing.T) {
	env := newTestEnv(t)
	bot := env.store.addUser("bot", "pw", db.RoleUser)
	bot.AccountType = db.AccountTypeMachine
	if rec := env.do(t, http.MethodPost, readOnlyPath, env.tokenFor(t, bot), map[string]any{"hours": 1}); rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", rec.Code)
	}
}

// The three places the API decides a grant answer alike, an administrator
// included: resourceCluster used to put cluster-admin back after the others.
func TestReadOnlyModeReachesEveryResolver(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("root", "pw", db.RoleAdmin)
	prod := env.store.addCluster("prod-eu", db.EnvProd)
	prod.ConnectionMode = db.ModeAgent
	dev := env.store.addCluster("dev-eu", db.EnvDev)
	dev.ConnectionMode = db.ModeAgent
	token := env.tokenFor(t, admin)
	refresh := signInCLI(t, env, admin).RefreshToken

	roles := func() map[string]string {
		out := map[string]string{}
		type list struct {
			Clusters []struct {
				Name    string `json:"name"`
				K8sRole string `json:"k8s_role"`
				Role    string `json:"role"`
			} `json:"clusters"`
		}
		for _, row := range decode[list](t, env.do(t, http.MethodGet, "/api/v1/clusters", token, nil)).Clusters {
			out["list "+row.Name] = row.K8sRole
		}
		for _, row := range decode[list](t, env.do(t, http.MethodGet, cliClustersPath, refresh, nil)).Clusters {
			out["cli "+row.Name] = row.Role
		}
		for _, cluster := range []*db.Cluster{prod, dev} {
			base := "/api/v1/clusters/" + itoa(cluster.ID)
			out["one "+cluster.Name] = decode[clusterResponse](t, env.do(t, http.MethodGet, base, token, nil)).K8sRole
			identity := decode[map[string]any](t, env.do(t, http.MethodGet, base+"/resources/access-review/identity", token, nil))
			out["resource "+cluster.Name], _ = identity["k8s_role"].(string)
		}
		return out
	}

	for key, role := range roles() {
		if role != db.K8sRoleClusterAdmin {
			t.Errorf("mode off, %s: %q", key, role)
		}
	}
	admin.ReadOnlyScope = db.ReadOnlyScopeProduction
	for key, role := range roles() {
		want := db.K8sRoleClusterAdmin
		if strings.HasSuffix(key, "prod-eu") {
			want = db.K8sRoleView
		}
		if role != want {
			t.Errorf("mode on production, %s: %q, want %q", key, role, want)
		}
	}
}

// The console's own writes meet the same refusal, and it says why.
func TestReadOnlyModeRefusesTheConsolesWrites(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("root", "pw", db.RoleAdmin)
	admin.CanRevealSecrets = true
	prod := env.store.addCluster("prod-eu", db.EnvProd)
	prod.ConnectionMode = db.ModeAgent
	admin.ReadOnlyScope = db.ReadOnlyScopeAll
	base := "/api/v1/clusters/" + itoa(prod.ID) + "/resources"

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"scale": env.do(t, http.MethodPost, base+"/scale", env.tokenFor(t, admin),
			map[string]any{"kind": "deployments", "namespace": "team-a", "name": "web", "replicas": 3}),
		"delete":  env.do(t, http.MethodDelete, base+"/object?kind=pods&namespace=team-a&name=web", env.tokenFor(t, admin), nil),
		"secrets": env.do(t, http.MethodGet, base+"/secrets?namespace=team-a", env.tokenFor(t, admin), nil),
	} {
		// A scale reads first, and no agent is attached here, so it may stop at
		// the tunnel; the other two are refused before one is looked for.
		if name == "scale" && rec.Code == http.StatusServiceUnavailable {
			continue
		}
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Read-only mode is on") {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
}

// A direct-mode credential is a token the cluster mints and no gateway stands in
// front of, so under the mode a new one is not handed out at all.
func TestReadOnlyModeRefusesANewDirectModeCredential(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("root", "pw", db.RoleAdmin)
	dana := env.store.addUser("dana", "pw", db.RoleUser)
	prod := env.store.addCluster("prod-eu", db.EnvProd)
	prod.ConnectionMode = db.ModeDirect
	dev := env.store.addCluster("dev-eu", db.EnvDev)
	dev.ConnectionMode = db.ModeDirect
	env.store.access[dana.ID] = map[uint]db.UserClusterAccess{
		prod.ID: {K8sRole: db.K8sRoleView}, dev.ID: {K8sRole: db.K8sRoleView},
	}
	generate := func(user *db.User, cluster *db.Cluster) *httptest.ResponseRecorder {
		return env.do(t, http.MethodPost, "/api/v1/clusters/"+itoa(cluster.ID)+"/kubeconfig/generate", env.tokenFor(t, user), map[string]any{})
	}
	for _, user := range []*db.User{admin, dana} {
		if rec := generate(user, prod); rec.Code != http.StatusOK {
			t.Fatalf("%s, mode off: %d %s", user.Username, rec.Code, rec.Body.String())
		}
		user.ReadOnlyScope = db.ReadOnlyScopeProduction
		before := len(env.store.issuances)
		rec := generate(user, prod)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Read-only mode is on") {
			t.Fatalf("%s, mode on: %d %s", user.Username, rec.Code, rec.Body.String())
		}
		if len(env.store.issuances) != before {
			t.Fatal("a refused credential was registered")
		}
		if rec := generate(user, dev); rec.Code != http.StatusOK {
			t.Fatalf("%s, a cluster the mode does not cover: %d", user.Username, rec.Code)
		}
	}
}

// Sessions open before the mode are not ended by it, so the answer counts them,
// and only those on the clusters it covers.
func TestTurningReadOnlyModeOnCountsWhatStaysOpen(t *testing.T) {
	var proxy *bastion.Proxy
	env := newTestEnvWith(t, func(o *Options) { proxy = o.Proxy })
	dana := env.store.addUser("dana", "pw", db.RoleUser)
	prod := env.store.addCluster("prod-eu", db.EnvProd)
	dev := env.store.addCluster("dev-eu", db.EnvDev)
	for _, open := range []struct{ user, cluster uint }{
		{dana.ID, prod.ID}, {dana.ID, prod.ID}, {dana.ID, dev.ID}, {dana.ID + 100, prod.ID},
	} {
		defer proxy.BeginSession(open.user, open.cluster)()
	}
	token := env.tokenFor(t, dana)
	for scope, want := range map[string]int{"production": 2, "all": 3} {
		dana.ReadOnlyUntil, dana.ReadOnlyScope = nil, ""
		got := decode[readOnlyResponse](t, env.do(t, http.MethodPost, readOnlyPath, token, map[string]any{"hours": 1, "scope": scope}))
		if got.OpenSessions != want {
			t.Errorf("%s: %d open sessions, want %d", scope, got.OpenSessions, want)
		}
	}
}

// Asked for from either side, a read-only credential says so in the token, the
// names, the register and the answer, and the gateway holds it to that with the
// account's own mode off.
func TestAReadOnlyCredentialIsMarkedEverywhere(t *testing.T) {
	auditor := &recordingAuditor{}
	env := newTestEnvWith(t, func(o *Options) { o.Auditor = auditor })
	admin := env.store.addUser("root", "pw", db.RoleAdmin)
	prod := env.store.addCluster("prod-eu", db.EnvProd)
	prod.ConnectionMode = db.ModeAgent
	refresh := signInCLI(t, env, admin).RefreshToken
	generatePath := "/api/v1/clusters/" + itoa(prod.ID) + "/kubeconfig/generate"

	write := func(token string) *httptest.ResponseRecorder {
		return env.do(t, http.MethodDelete, "/api/v1/clusters/"+itoa(prod.ID)+"/proxy/api/v1/namespaces/a/pods/b", token, nil)
	}
	tokenIn := func(kubeconfig string) string {
		_, rest, _ := strings.Cut(kubeconfig, "token: ")
		token, _, _ := strings.Cut(rest, "\n")
		return token
	}
	check := func(name, token string, readOnly bool) {
		t.Helper()
		claims, err := env.jwt.Parse(token)
		if err != nil || claims.ReadOnly != readOnly {
			t.Errorf("%s: claims %+v (%v), want ro %v", name, claims, err, readOnly)
		}
		// No agent is attached, so what is let through stops at the tunnel.
		rec := write(token)
		if refused := strings.Contains(rec.Body.String(), "This credential is read-only"); refused != readOnly {
			t.Errorf("%s: a write answered %d %s", name, rec.Code, rec.Body.String())
		}
	}

	for _, readOnly := range []bool{false, true} {
		file := decode[generateKubeconfigResponse](t, env.do(t, http.MethodPost, generatePath, env.tokenFor(t, admin),
			map[string]any{"read_only": readOnly}))
		static := decode[generateKubeconfigResponse](t, cliCredential(t, env, refresh,
			map[string]any{"cluster_id": prod.ID, "static": true, "read_only": readOnly}))
		wantContext, wantFile, wantRole := "root@prod-eu", "prod-eu-root.kubeconfig", db.K8sRoleClusterAdmin
		if readOnly {
			wantContext, wantFile, wantRole = "root@prod-eu-readonly", "prod-eu-root-readonly.kubeconfig", db.K8sRoleView
		}
		for name, got := range map[string]generateKubeconfigResponse{"console": file, "cli static": static} {
			if got.Context != wantContext || got.Filename != wantFile || got.K8sRole != wantRole || got.ReadOnly != readOnly ||
				!strings.Contains(got.Kubeconfig, "current-context: "+wantContext) {
				t.Errorf("%s, read-only %v: %+v", name, readOnly, got)
			}
			check(name, tokenIn(got.Kubeconfig), readOnly)
		}
		minted := decode[cliCredentialResponse](t, cliCredential(t, env, refresh,
			map[string]any{"cluster_id": prod.ID, "read_only": readOnly}))
		if minted.ReadOnly != readOnly {
			t.Errorf("the CLI was told read_only %v, asked %v", minted.ReadOnly, readOnly)
		}
		check("cli", minted.Token, readOnly)
	}

	type register struct {
		Kubeconfigs []kubeconfigResponse `json:"kubeconfigs"`
	}
	rows := decode[register](t, env.do(t, http.MethodGet, "/api/v1/kubeconfigs", env.tokenFor(t, admin), nil)).Kubeconfigs
	marked := 0
	for _, row := range rows {
		if row.ReadOnly != (row.K8sRole == db.K8sRoleView) {
			t.Errorf("register row %+v", row)
		}
		if row.ReadOnly {
			marked++
		}
	}
	if len(rows) != 4 || marked != 2 {
		t.Errorf("%d rows with %d read-only, want 4 with 2", len(rows), marked)
	}
	recorded := 0
	for _, event := range auditor.all() {
		if event.Verb == verbKubeconfigIssue && strings.HasSuffix(event.Path, "?read_only=true") {
			recorded++
		}
	}
	if recorded != 2 {
		t.Errorf("%d issue records say read-only, want 2", recorded)
	}
}

// Issued while the mode is on, a full file is a full file again when it ends,
// so that is the role the register keeps.
func TestTheRegisterKeepsTheHeldRoleUnderTheMode(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("root", "pw", db.RoleAdmin)
	prod := env.store.addCluster("prod-eu", db.EnvProd)
	prod.ConnectionMode = db.ModeAgent
	admin.ReadOnlyScope = db.ReadOnlyScopeAll
	rec := env.do(t, http.MethodPost, "/api/v1/clusters/"+itoa(prod.ID)+"/kubeconfig/generate", env.tokenFor(t, admin), map[string]any{})
	if rec.Code != http.StatusOK || env.store.issuances[0].K8sRole != db.K8sRoleClusterAdmin || env.store.issuances[0].ReadOnly {
		t.Fatalf("%d, row %+v", rec.Code, env.store.issuances)
	}
}

func TestADirectModeKubeconfigCannotBeReadOnly(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("root", "pw", db.RoleAdmin)
	cluster := env.store.addCluster("legacy", db.EnvDev)
	cluster.ConnectionMode = db.ModeDirect
	path := "/api/v1/clusters/" + itoa(cluster.ID) + "/kubeconfig/generate"
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"body":  env.do(t, http.MethodPost, path, env.tokenFor(t, admin), map[string]any{"read_only": true}),
		"query": env.do(t, http.MethodPost, path+"?read_only=true", env.tokenFor(t, admin), nil),
	} {
		if rec.Code != http.StatusConflict {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	if len(env.store.issuances) != 0 {
		t.Error("a refused request was registered")
	}
}

// Relabelling a production cluster would lift the mode from it without the
// second factor that ending the mode asks for.
func TestRelabellingACoveredClusterDoesNotLiftTheMode(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("root", "pw", db.RoleAdmin)
	prod := env.store.addCluster("prod-eu", db.EnvProd)
	path, token := "/api/v1/clusters/"+itoa(prod.ID), env.tokenFor(t, admin)
	patch := func(body map[string]any) int { return env.do(t, http.MethodPatch, path, token, body).Code }

	admin.ReadOnlyScope = db.ReadOnlyScopeProduction
	if got := patch(map[string]any{"environment": db.EnvDev}); got != http.StatusConflict || env.store.clusters[prod.ID].Environment != db.EnvProd {
		t.Fatalf("relabelled under the mode: %d", got)
	}
	if got := patch(map[string]any{"description": "the EU one"}); got != http.StatusOK {
		t.Fatalf("a label the mode does not read: %d", got)
	}
	// Under "all" the environment decides nothing.
	admin.ReadOnlyScope = db.ReadOnlyScopeAll
	if got := patch(map[string]any{"environment": db.EnvDev}); got != http.StatusOK {
		t.Fatalf("relabelled under a mode that covers every cluster: %d", got)
	}
}
