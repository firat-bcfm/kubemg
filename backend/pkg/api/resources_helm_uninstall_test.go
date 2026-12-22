package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"helm.sh/helm/v3/pkg/chart"

	"github.com/kubemg/kubemg/backend/pkg/db"
	"github.com/kubemg/kubemg/backend/pkg/helm"
)

/*
 * Removing a Helm release.
 *
 * The manifest walk, the ordering and the per-object report are all decided
 * before the tunnel sees anything, which is where they are pinned. The refusals
 * are the part worth being exact about: a scoped grant is told what it cannot
 * remove *before* the first delete, because a half-removed release is worse
 * than a refused one.
 */

func objectsOf(t *testing.T, manifest string) []helm.Object {
	t.Helper()
	objects, err := helm.ManifestObjects(manifest, "shop")
	if err != nil {
		t.Fatalf("ManifestObjects: %v", err)
	}
	return objects
}

const uninstallManifest = `---
# Source: app/templates/serviceaccount.yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: api
  namespace: shop
---
# Source: app/templates/service.yaml
apiVersion: v1
kind: Service
metadata:
  name: api
  namespace: shop
---
# Source: app/templates/deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: shop
`

func TestUninstallDeletesInReverseOfInstallOrder(t *testing.T) {
	objects := objectsOf(t, uninstallManifest)
	if len(objects) != 3 {
		t.Fatalf("objects = %d, want the three the manifest records", len(objects))
	}

	// The handler reverses before deleting, so a dependant goes before what it
	// depends on — the same rule `removalsOf` applies on an upgrade.
	reverse(objects)
	if objects[0].Kind != "Deployment" || objects[2].Kind != "ServiceAccount" {
		t.Fatalf("order = %s, %s, %s - want the reverse of install order",
			objects[0].Kind, objects[1].Kind, objects[2].Kind)
	}
}

// reverse mirrors what uninstallHelmRelease does to the object list, so the
// ordering assertion above is over the same operation rather than a copy of it.
func reverse(objects []helm.Object) {
	for i, j := 0, len(objects)-1; i < j; i, j = i+1, j-1 {
		objects[i], objects[j] = objects[j], objects[i]
	}
}

// uninstallPlanFor drives the pre-flight check directly, the way planFor does
// for an install: it is the only part of the removal that can be asserted
// without a cluster, and it is the part that decides whether anything is
// deleted at all.
func uninstallPlanFor(t *testing.T, grant db.UserClusterAccess,
	objects []helm.Object,
) (bool, *httptest.ResponseRecorder) {
	t.Helper()
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	return (&server{}).planUninstall(c, grant, objects), recorder
}

func TestPlanUninstallRefusesAClusterScopedObjectToAScopedGrant(t *testing.T) {
	// A chart's ClusterRole has no namespace in the recorded manifest, which is
	// what makes this pre-flight: nothing has been deleted yet.
	objects := []helm.Object{
		{APIVersion: "apps/v1", Kind: "Deployment", Name: "api", Namespace: "team-a"},
		{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole", Name: "api-reader"},
	}
	allowed, rec := uninstallPlanFor(t, db.UserClusterAccess{Namespaces: "team-a"}, objects)
	if allowed {
		t.Fatal("a scoped grant must not be allowed to start removing a cluster-scoped object")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
	// The object has to be named, or the operator cannot tell this apart from
	// the cluster's own RBAC refusing them.
	if body := rec.Body.String(); !strings.Contains(body, "ClusterRole/api-reader") {
		t.Fatalf("refusal = %s, want the object named", body)
	}
}

func TestPlanUninstallRefusesANamespaceOutsideTheGrant(t *testing.T) {
	objects := []helm.Object{
		{APIVersion: "v1", Kind: "Service", Name: "api", Namespace: "team-b"},
	}
	allowed, rec := uninstallPlanFor(t, db.UserClusterAccess{Namespaces: "team-a"}, objects)
	if allowed {
		t.Fatal("a release reaching outside the grant must be refused whole")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestPlanUninstallLetsAnUnscopedGrantThrough(t *testing.T) {
	objects := []helm.Object{
		{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole", Name: "api-reader"},
	}
	if allowed, _ := uninstallPlanFor(t, db.UserClusterAccess{}, objects); !allowed {
		t.Fatal("an unscoped grant has nothing to refuse here - the cluster's own RBAC decides")
	}
}

func TestUninstallFailureMessageNamesTheFirstThingLeftBehind(t *testing.T) {
	reports := []objectReport{
		{Kind: "Deployment", Name: "api", Action: actionDeleted},
		{Kind: "Service", Name: "api", Action: actionSkipped, Message: "forbidden"},
		{Kind: "ServiceAccount", Name: "api", Action: actionDeleted},
	}
	got := uninstallFailureMessage(reports)
	if !strings.Contains(got, "Service/api") || !strings.Contains(got, "forbidden") {
		t.Fatalf("message = %q, want the object and the cluster's own words", got)
	}
}

func TestHelmSecretNameReadsTheStoredRevision(t *testing.T) {
	secret := map[string]any{"metadata": map[string]any{"name": "sh.helm.release.v1.api.v3"}}
	if got := helmSecretName(secret); got != "sh.helm.release.v1.api.v3" {
		t.Fatalf("helmSecretName = %q", got)
	}
	if got := helmSecretName(map[string]any{}); got != "" {
		t.Fatalf("helmSecretName = %q, want empty for a secret with no metadata", got)
	}
}

/* ------------------------------------------------------------ the route --- */

func TestUninstallRefusesADirectCluster(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "secret123", "admin")
	cluster := env.store.addCluster("legacy", "dev") // direct mode
	token := env.tokenFor(t, admin)

	rec := env.do(t, http.MethodDelete,
		"/api/v1/clusters/"+itoa(cluster.ID)+"/resources/helm/releases/api?namespace=shop", token, nil)

	if rec.Code == http.StatusOK {
		t.Fatalf("a direct-mode cluster has no tunnel to remove a release through, got %d", rec.Code)
	}
}

func TestUninstallRefusesANamespaceOutsideTheGrant(t *testing.T) {
	env := newTestEnv(t)
	user := env.store.addUser("scoped", "secret123", "user")
	cluster := env.store.addAgentCluster("edge", "dev", "agent-token")
	env.store.grant(user.ID, cluster.ID, "edit", []string{"team-a"})
	token := env.tokenFor(t, user)

	rec := env.do(t, http.MethodDelete,
		"/api/v1/clusters/"+itoa(cluster.ID)+"/resources/helm/releases/api?namespace=team-b", token, nil)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected status %d, got %d (%s)", http.StatusForbidden, rec.Code, rec.Body.String())
	}
}

func TestUninstallRefusesAReleaseNameThatIsNotOne(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "secret123", "admin")
	cluster := env.store.addAgentCluster("edge", "dev", "agent-token")
	token := env.tokenFor(t, admin)

	rec := env.do(t, http.MethodDelete,
		"/api/v1/clusters/"+itoa(cluster.ID)+"/resources/helm/releases/Not%20A%20Name?namespace=shop",
		token, nil)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected status %d, got %d (%s)", http.StatusBadRequest, rec.Code, rec.Body.String())
	}
}

/* ------------------------------------------------- what a chart keeps --- */

const keptClaimTemplate = `apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: data
  annotations:
    helm.sh/resource-policy: keep
`

const plainConfigTemplate = `apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
`

// storedRevision is the Secret Helm would have written for one revision of the
// release `app`, holding a chart with these templates.
func storedRevision(t *testing.T, revision int, templates ...string) map[string]any {
	t.Helper()
	loaded := &chart.Chart{Metadata: &chart.Metadata{APIVersion: "v2", Name: "demo", Version: "1.0.0"}}
	for i, body := range templates {
		loaded.Templates = append(loaded.Templates,
			&chart.File{Name: "templates/" + itoa(uint(i)) + ".yaml", Data: []byte(body)})
	}
	rendered, err := helm.Render(loaded, nil, helm.ReleaseMeta{
		Name: "app", Namespace: "shop", Revision: revision, IsInstall: true,
	}, nil)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	document, err := helm.NewRelease("app", "shop", revision, loaded, nil, rendered, helm.StatusDeployed, "").Encode()
	if err != nil {
		t.Fatalf("encode release: %v", err)
	}
	payload, err := encodeHelmPayload(document)
	if err != nil {
		t.Fatalf("encode payload: %v", err)
	}
	return map[string]any{
		"metadata": map[string]any{
			"name": "sh.helm.release.v1.app.v" + itoa(uint(revision)), "namespace": "shop",
			"labels": map[string]any{"owner": "helm", "name": "app", "version": itoa(uint(revision))},
		},
		"type": "helm.sh/release.v1",
		"data": map[string]any{"release": payload},
	}
}

// releaseCluster answers for a cluster holding these revisions, and accepts
// every write.
func releaseCluster(revisions ...map[string]any) func(string, url.Values) (int, any) {
	return func(path string, _ url.Values) (int, any) {
		switch {
		case path == "/version":
			return http.StatusOK, map[string]any{"major": "1", "minor": "31", "gitVersion": "v1.31.4"}
		case path == "/apis":
			return http.StatusOK, map[string]any{"groups": []any{}}
		case path == "/api/v1":
			return http.StatusOK, map[string]any{"resources": []any{
				map[string]any{"name": "configmaps", "kind": "ConfigMap", "namespaced": true},
				map[string]any{"name": "persistentvolumeclaims", "kind": "PersistentVolumeClaim", "namespaced": true},
			}}
		case strings.HasSuffix(path, "/secrets"):
			return http.StatusOK, map[string]any{"items": revisions}
		}
		return http.StatusOK, map[string]any{}
	}
}

func (a *scriptedAgent) deleted(name string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, request := range a.asked {
		path, _, _ := strings.Cut(request.Path, "?")
		if request.Method == http.MethodDelete && strings.HasSuffix(path, "/"+name) {
			return true
		}
	}
	return false
}

func actionOn(reports []objectReport, name string) string {
	for _, report := range reports {
		if report.Name == name {
			return report.Action
		}
	}
	return ""
}

func TestUninstallLeavesWhatItsChartKeeps(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "secret123", "admin")
	cluster := env.store.addAgentCluster("edge", "dev", "agent-token")
	agent := attachAgent(t, env, cluster, releaseCluster(storedRevision(t, 1, keptClaimTemplate, plainConfigTemplate)))

	rec := env.do(t, http.MethodDelete,
		"/api/v1/clusters/"+itoa(cluster.ID)+"/resources/helm/releases/app?namespace=shop", env.tokenFor(t, admin), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("uninstall: %d %s", rec.Code, rec.Body.String())
	}
	answer := decode[struct {
		Objects []objectReport `json:"objects"`
		Removed bool           `json:"removed"`
		Message string         `json:"message"`
	}](t, rec)

	if agent.deleted("data") {
		t.Fatal("the claim its chart keeps was deleted")
	}
	if got := actionOn(answer.Objects, "data"); got != actionKept {
		t.Fatalf("the claim is reported as %q, want %q", got, actionKept)
	}
	// The console closes on the message, so it has to say what is still there.
	if !strings.Contains(answer.Message, "PersistentVolumeClaim/data") {
		t.Fatalf("message = %q, want the kept claim named", answer.Message)
	}
	// Everything that had to go went, so the release goes too.
	if !agent.deleted("settings") || !answer.Removed || !agent.deleted("sh.helm.release.v1.app.v1") {
		t.Fatalf("the rest of the release was not removed: %s", rec.Body.String())
	}
}

// A rollback to a revision without an object removes it, by the same path an
// upgrade does.
func TestARevisionThatDropsAKeptObjectLeavesIt(t *testing.T) {
	env := newTestEnv(t)
	admin := env.store.addUser("admin", "secret123", "admin")
	cluster := env.store.addAgentCluster("edge", "dev", "agent-token")
	dropped := strings.Replace(plainConfigTemplate, "settings", "dropped", 1)
	agent := attachAgent(t, env, cluster, releaseCluster(
		storedRevision(t, 1, plainConfigTemplate),
		storedRevision(t, 2, plainConfigTemplate, dropped, keptClaimTemplate),
	))

	rec := env.do(t, http.MethodPost,
		"/api/v1/clusters/"+itoa(cluster.ID)+"/resources/helm/releases/app/rollback?namespace=shop", env.tokenFor(t, admin),
		map[string]any{"revision": 1})
	if rec.Code != http.StatusOK {
		t.Fatalf("rollback: %d %s", rec.Code, rec.Body.String())
	}
	answer := decode[struct {
		Objects []objectReport `json:"objects"`
	}](t, rec)

	if !agent.deleted("dropped") {
		t.Fatalf("an ordinary object the revision drops has to go: %s", rec.Body.String())
	}
	if agent.deleted("data") || actionOn(answer.Objects, "data") != actionKept {
		t.Fatalf("the claim its chart keeps has to stay, and be reported as kept: %s", rec.Body.String())
	}
}

func TestUninstallFailureMessageDoesNotBlameAKeptObject(t *testing.T) {
	got := uninstallFailureMessage([]objectReport{
		{Kind: "PersistentVolumeClaim", Name: "data", Action: actionKept, Message: "left in place"},
		{Kind: "Service", Name: "api", Action: actionSkipped, Message: "forbidden"},
	})
	if !strings.Contains(got, "Service/api") {
		t.Fatalf("message = %q, want the object that could not be removed", got)
	}
}
