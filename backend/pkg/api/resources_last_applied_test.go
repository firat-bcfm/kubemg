package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Each of these reads the live object, changes one thing and puts it back. If
// kubectl's last-applied record is lost on the way, the next `kubectl apply`
// leaves every field since deleted from the manifest on the object, and says it
// succeeded.
func TestAnActionKeepsKubectlsLastAppliedRecord(t *testing.T) {
	const lastApplied = `{"kind":"Deployment","metadata":{"name":"web"}}`
	template := func(image string) map[string]any {
		return map[string]any{"spec": map[string]any{
			"containers": []any{map[string]any{"name": "web", "image": image}},
		}}
	}
	live := func(kind string, spec map[string]any) map[string]any {
		return map[string]any{
			"kind": kind,
			"metadata": map[string]any{
				"name": "web", "uid": "u-1", "resourceVersion": "7",
				"annotations": map[string]any{
					lastAppliedAnnotation:        lastApplied,
					deploymentRevisionAnnotation: "2",
				},
				"managedFields": []any{map[string]any{"manager": "kubectl"}},
			},
			"spec": spec,
		}
	}
	replicaSet := func(name, revision, image string) map[string]any {
		return map[string]any{
			"metadata": map[string]any{
				"name": name, "annotations": map[string]any{deploymentRevisionAnnotation: revision},
				"ownerReferences": []any{map[string]any{"kind": "Deployment", "name": "web", "uid": "u-1", "controller": true}},
			},
			"spec": map[string]any{"template": template(image)},
		}
	}

	env := newTestEnv(t)
	admin := env.store.addUser("admin", "secret123", "admin")
	cluster := env.store.addAgentCluster("edge", "dev", "agent-token")
	agent := attachAgent(t, env, cluster, func(path string, _ url.Values) (int, any) {
		switch {
		case strings.HasSuffix(path, "/deployments/web"):
			return http.StatusOK, live("Deployment", map[string]any{
				"selector": map[string]any{"matchLabels": map[string]any{"app": "web"}},
				"template": template("web:2"),
			})
		case strings.HasSuffix(path, "/replicasets"):
			return http.StatusOK, map[string]any{"items": []any{
				replicaSet("web-1", "1", "web:1"), replicaSet("web-2", "2", "web:2"),
			}}
		case strings.HasSuffix(path, "/cronjobs/web"):
			return http.StatusOK, live("CronJob", map[string]any{"suspend": false})
		case strings.HasSuffix(path, "/nodes/web"):
			return http.StatusOK, live("Node", map[string]any{})
		}
		return http.StatusOK, map[string]any{"items": []any{}}
	})
	token := env.tokenFor(t, admin)

	for _, tc := range []struct {
		name, route string
		body        map[string]any
	}{
		{"restart", "/restart", map[string]any{"kind": "deployments", "name": "web", "namespace": "shop"}},
		{"suspend", "/suspend", map[string]any{"kind": "cronjobs", "name": "web", "namespace": "shop", "suspend": true}},
		{"cordon", "/node/schedulable", map[string]any{"name": "web", "unschedulable": true}},
		{"rollback", "/workload/rollback", map[string]any{"kind": "deployments", "name": "web", "namespace": "shop", "revision": 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent.forget()
			rec := env.do(t, http.MethodPost,
				"/api/v1/clusters/"+itoa(cluster.ID)+"/resources"+tc.route, token, tc.body)
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}

			agent.mu.Lock()
			defer agent.mu.Unlock()
			for _, request := range agent.asked {
				if request.Method != http.MethodPut {
					continue
				}
				var written struct {
					Metadata struct {
						Annotations   map[string]string `json:"annotations"`
						ManagedFields []any             `json:"managedFields"`
					} `json:"metadata"`
				}
				if err := json.Unmarshal(request.Body, &written); err != nil {
					t.Fatalf("the write is not an object: %v", err)
				}
				if got := written.Metadata.Annotations[lastAppliedAnnotation]; got != lastApplied {
					t.Errorf("the last-applied record was written back as %q", got)
				}
				if len(written.Metadata.ManagedFields) != 0 {
					t.Error("managedFields were written back")
				}
				return
			}
			t.Fatal("nothing was written to the cluster")
		})
	}
}
