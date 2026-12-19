package aitools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeReader answers a path with a body, and remembers what was asked.
type fakeReader struct {
	mu      sync.Mutex
	answers map[string]Answer
	asked   []string
}

func (f *fakeReader) Read(_ context.Context, path string, query url.Values) (Answer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, path+"?"+query.Encode())
	if answer, ok := f.answers[path]; ok {
		if answer.Status == 0 {
			answer.Status = 200
		}
		return answer, nil
	}
	return Answer{Status: 404, Body: []byte(`{"error":"no such thing"}`)}, nil
}

func body(text string) Answer { return Answer{Body: []byte(text)} }

func runNamed(t *testing.T, reader *fakeReader, held uint, name, args string) Result {
	t.Helper()
	tool, ok := Lookup(name)
	if !ok {
		t.Fatalf("no tool %q", name)
	}
	return tool.Run(context.Background(), Caller{Reader: reader, ClusterID: held}, json.RawMessage(args))
}

func answered(t *testing.T, result Result) map[string]any {
	t.Helper()
	if result.Failed() {
		t.Fatalf("failed: %s", result.Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Text), &out); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, result.Text)
	}
	return out
}

func TestEveryToolDeclaresItself(t *testing.T) {
	want := []string{"clusters_list", "diagnose", "resources_list", "resource_describe", "resource_yaml",
		"pod_logs", "workload_logs", "dependencies", "traffic_map", "metrics", "logs_search", "alerts_list",
		"audit_search", "helm_releases", "waste_report", "capacity", "vulnerabilities"}
	got := []string{}
	for _, tool := range All() {
		got = append(got, tool.Name)
		if tool.Title == "" || tool.run == nil {
			t.Errorf("%s is not finished", tool.Name)
		}
		// One sentence: a model reads every description on every turn.
		if n := len(tool.Description); n < 40 || n > 260 || !strings.HasSuffix(tool.Description, ".") ||
			strings.Contains(strings.TrimSuffix(tool.Description, "."), ". ") {
			t.Errorf("%s: the description is not one sentence: %q", tool.Name, tool.Description)
		}
		schema := tool.Schema()
		if schema["type"] != "object" || schema["additionalProperties"] != false {
			t.Errorf("%s: schema = %v", tool.Name, schema)
		}
		if _, err := json.Marshal(schema); err != nil {
			t.Errorf("%s: %v", tool.Name, err)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("tools = %v, want %v", got, want)
	}
}

func TestArgumentsAreCheckedBeforeAnythingIsRead(t *testing.T) {
	for name, test := range map[string]struct{ tool, args, says string }{
		"unknown argument": {"pod_logs", `{"cluster_id":1,"namespace":"a","pod":"b","container_name":"c"}`, `no argument "container_name"`},
		"missing":          {"pod_logs", `{"cluster_id":1,"namespace":"a"}`, "needs pod"},
		"no cluster":       {"capacity", `{}`, "clusters_list"},
		"not an object":    {"capacity", `[1]`, "not a JSON object"},
		"range":            {"pod_logs", `{"cluster_id":1,"namespace":"a","pod":"b","tail":9000}`, "from 1 to 1000"},
		"fraction":         {"capacity", `{"cluster_id":1.5}`, "whole number"},
		"past any id":      {"capacity", `{"cluster_id":1e30}`, "whole number"},
		"negative":         {"capacity", `{"cluster_id":-1}`, "whole number"},
		"kind":             {"resource_describe", `{"cluster_id":1,"kind":"widgets","name":"a"}`, "kind must be one of"},
		"custom kind":      {"resource_describe", `{"cluster_id":1,"kind":"crd:../../secrets","name":"a"}`, "crd:{group}/{version}/{plural}"},
		"a path as a pod":  {"pod_logs", `{"cluster_id":1,"namespace":"a","pod":"../secret/value"}`, "not a name Kubernetes allows"},
		"a query in it":    {"pod_logs", `{"cluster_id":1,"namespace":"a","pod":"b?previous=true"}`, "not a name Kubernetes allows"},
		"PromQL":           {"metrics", `{"cluster_id":1,"metric":"sum(up)"}`, "metric must be one of"},
	} {
		reader := &fakeReader{}
		result := runNamed(t, reader, 0, test.tool, test.args)
		if result.Status != 400 || result.RefusedBy != RefusedByKubeMG || !strings.Contains(result.Text, test.says) {
			t.Errorf("%s: %+v", name, result)
		}
		if len(reader.asked) != 0 {
			t.Errorf("%s: read %v first", name, reader.asked)
		}
	}
}

func TestArgumentsAreReadTheWayModelsWriteThem(t *testing.T) {
	for _, kind := range []string{"Deployment", "deployments", "deployment"} {
		reader := &fakeReader{answers: map[string]Answer{"/clusters/4/resources/describe": body(`{"kind":"Deployment"}`)}}
		answered(t, runNamed(t, reader, 0, "resource_describe", `{"cluster_id":"4","kind":"`+kind+`","name":"api","namespace":""}`))
		if want := "/clusters/4/resources/describe?kind=deployments&name=api"; reader.asked[0] != want {
			t.Errorf("%s asked %s, want %s", kind, reader.asked[0], want)
		}
	}
	for given, want := range map[string]string{"Ingress": "ingresses", "networkpolicy": "networkpolicies", "StorageClass": "storageclasses"} {
		if got, err := normalizeKind(given, objectKinds); err != nil || got != want {
			t.Errorf("%s = %q, %v", given, got, err)
		}
	}
}

// A tool reads one of these and nothing else. The routes that hand out a
// credential are named here so that adding one is a decision somebody makes.
func TestNoToolReachesARouteThatHandsOutACredential(t *testing.T) {
	arguments := map[string]string{
		"clusters_list": `{}`, "audit_search": `{}`,
		"metrics":       `{"cluster_id":1,"metric":"pod_cpu"}`,
		"pod_logs":      `{"cluster_id":1,"namespace":"a","pod":"b"}`,
		"traffic_map":   `{"cluster_id":1,"kind":"services","name":"a","namespace":"b"}`,
		"workload_logs": `{"cluster_id":1,"kind":"deployments","name":"a","namespace":"b"}`,
	}
	allowed := []string{"/clusters", "/audit", "/vulnerabilities", "/metrics/waste", "/metrics/capacity",
		"/observability/metrics/query", "/observability/logs/query", "/observability/alerts",
		"/resources/describe", "/resources/object", "/resources/dependencies", "/resources/traffic",
		"/resources/workload/pods", "/resources/pods/b/logs", "/resources/pods/a", "/resources/helm/releases"}
	for _, tool := range All() {
		for _, kind := range append(ListedKinds(), "crd:example.com/v1/widgets") {
			reader := &fakeReader{answers: map[string]Answer{
				"/clusters/1/resources/describe": body(`{"kind":"Pod"}`),
				"/clusters":                      body(`{"clusters":[]}`),
			}}
			args, fixed := arguments[tool.Name]
			if !fixed {
				args = fmt.Sprintf(`{"cluster_id":1,"kind":%q,"name":"a","namespace":"b"}`, kind)
				if !slices.ContainsFunc(tool.params, func(p param) bool { return p.name == argKind }) {
					args = `{"cluster_id":1}`
				} else if !slices.ContainsFunc(tool.params, func(p param) bool { return p.name == argName }) {
					args = fmt.Sprintf(`{"cluster_id":1,"kind":%q}`, kind)
				}
			}
			runNamed(t, reader, 0, tool.Name, args)
			for _, asked := range reader.asked {
				path, _, _ := strings.Cut(strings.TrimPrefix(asked, "/clusters/1"), "?")
				listed := strings.TrimPrefix(path, "/resources/")
				if !slices.Contains(allowed, path) && !slices.Contains(ListedKinds(), listed) && listed != "custom" {
					t.Fatalf("%s read %s", tool.Name, asked)
				}
			}
		}
	}
}

func TestARefusalSaysWhoRefused(t *testing.T) {
	for name, test := range map[string]struct {
		answer   Answer
		text, by string
	}{
		"kubemg":  {Answer{Status: 403, Body: []byte(`{"error":"namespace is outside your granted scope"}`)}, "KubeMG refused this (403): namespace is outside your granted scope", RefusedByKubeMG},
		"cluster": {Answer{Status: 403, Body: []byte(`{"error":"nodes is forbidden"}`), ByCluster: true}, "The cluster refused this (403): nodes is forbidden", RefusedByCluster},
		"missing": {Answer{Status: 404, Body: []byte(`{"error":"pods \"x\" not found"}`), ByCluster: true}, `The cluster found nothing there (404): pods "x" not found`, RefusedByCluster},
		"tunnel":  {Answer{Status: 503, Body: []byte(`{"error":"no agent is connected"}`)}, "The read failed (503): no agent is connected", ""},
		"no body": {Answer{Status: 429}, "KubeMG refused this (429): Too Many Requests", RefusedByKubeMG},
	} {
		reader := &fakeReader{answers: map[string]Answer{"/clusters/1/metrics/capacity": test.answer}}
		result := runNamed(t, reader, 0, "capacity", `{"cluster_id":1}`)
		if result.Text != test.text || result.RefusedBy != test.by || result.Status != test.answer.Status || !result.Failed() {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

// A token that names a cluster reaches that one through every tool.
func TestAHeldCallerStaysOnItsCluster(t *testing.T) {
	clusters := body(`{"clusters":[{"id":1,"name":"a","connection_mode":"agent"},{"id":2,"name":"b","connection_mode":"agent"}]}`)
	for _, tool := range All() {
		if !slices.ContainsFunc(tool.params, func(p param) bool { return p.name == argCluster }) {
			continue
		}
		reader := &fakeReader{}
		required := map[string]any{"cluster_id": 1}
		for _, p := range tool.params {
			if p.required && p.name != argCluster {
				required[p.name] = "x"
				if len(p.enum) > 0 {
					required[p.name] = p.enum[0]
				}
			}
		}
		args, _ := json.Marshal(required)
		result := runNamed(t, reader, 2, tool.Name, string(args))
		if result.Status != 403 || !strings.Contains(result.Text, "held to cluster 2") || len(reader.asked) != 0 {
			t.Errorf("%s: %+v, read %v", tool.Name, result, reader.asked)
		}
	}

	reader := &fakeReader{answers: map[string]Answer{"/clusters": clusters, "/audit": body(`{"events":[],"total":0}`)}}
	listed := answered(t, runNamed(t, reader, 2, "clusters_list", `{}`))
	if got := encode(listed["clusters"]); strings.Contains(got, `"a"`) || !strings.Contains(got, `"b"`) {
		t.Fatalf("a held caller was shown %s", got)
	}
	answered(t, runNamed(t, reader, 2, "audit_search", `{}`))
	if last := reader.asked[len(reader.asked)-1]; !strings.Contains(last, "cluster_id=2") {
		t.Fatalf("a held caller searched every cluster's trail: %s", last)
	}
}

func TestALongListIsCutAndSaysSo(t *testing.T) {
	var pods []string
	for i := range 1500 {
		pods = append(pods, fmt.Sprintf(`{"name":"orders-%04d","namespace":"shop","phase":"Running","node":"node-%d","ready":1,"total":1,
			"restarts":0,"created_at":"2026-12-19T10:00:00Z","pod_ip":"10.0.0.1","owner":{"kind":"Deployment","name":"orders"},
			"containers":[{"name":"app","image":"registry.example.com/shop/orders:1","ready":true,"state":"running","cpu_request_millicores":0}]}`, i, i%9))
	}
	reader := &fakeReader{answers: map[string]Answer{"/clusters/1/resources/pods": body(`{"pods":[` + strings.Join(pods, ",") + `]}`)}}

	for _, args := range []string{`{"cluster_id":1,"kind":"pods"}`, `{"cluster_id":1,"kind":"pods","limit":500}`} {
		result := runNamed(t, reader, 0, "resources_list", args)
		out := answered(t, result)
		if len(result.Text) > maxAnswer {
			t.Fatalf("%s: %d bytes", args, len(result.Text))
		}
		items := out["items"].([]any)
		if out["truncated"] != true || out["total"] != float64(1500) || len(items)+int(out["items_omitted"].(float64)) != 1500 {
			t.Fatalf("%s: %d items, total %v, omitted %v, truncated %v", args, len(items), out["total"], out["items_omitted"], out["truncated"])
		}
	}
	if !strings.HasSuffix(reader.asked[0], "?all_namespaces=true") {
		t.Fatalf("asked %s", reader.asked[0])
	}

	out := answered(t, runNamed(t, reader, 0, "resources_list", `{"cluster_id":1,"kind":"pods","name_contains":"ORDERS-0007"}`))
	if out["total"] != float64(1) || out["truncated"] != nil {
		t.Fatalf("narrowed: %v", out)
	}
}

// The server stopping short is not the tool stopping short, and neither may go
// unsaid.
func TestTheServersTruncationIsPassedOn(t *testing.T) {
	list := `{"services":[{"name":"a"}],"truncated":true,"truncated_at":2000}`
	out := answered(t, runNamed(t, &fakeReader{answers: map[string]Answer{"/clusters/1/resources/services": body(list)}},
		0, "resources_list", `{"cluster_id":1,"kind":"services"}`))
	if out["truncated"] != true || out["truncated_at"] != float64(2000) || out["total"] != nil {
		t.Fatalf("list: %v", out)
	}
	for tool, at := range map[string]struct{ path, args, answer string }{
		"helm_releases":   {"/resources/helm/releases", `{"cluster_id":1}`, `{"releases":[],"truncated":true}`},
		"metrics":         {"/observability/metrics/query", `{"cluster_id":1,"metric":"pod_cpu"}`, `{"result":{"series":[],"truncated":true}}`},
		"logs_search":     {"/observability/logs/query", `{"cluster_id":1}`, `{"result":{"entries":[],"limited":true}}`},
		"vulnerabilities": {"/vulnerabilities", `{"cluster_id":1}`, `{"workloads":[],"summary_truncated":true}`},
		"waste_report":    {"/metrics/waste", `{"cluster_id":1}`, `{"workloads":[],"truncated":true}`},
	} {
		out := answered(t, runNamed(t, &fakeReader{answers: map[string]Answer{"/clusters/1" + at.path: body(at.answer)}}, 0, tool, at.args))
		if out["truncated"] != true {
			t.Errorf("%s dropped it: %v", tool, out)
		}
	}
	out = answered(t, runNamed(t, &fakeReader{answers: map[string]Answer{"/audit": body(`{"events":[{"verb":"get"}],"total":90}`)}}, 0, "audit_search", `{}`))
	if out["truncated"] != true {
		t.Errorf("audit_search showed 1 of 90 as all of them: %v", out)
	}
}

func TestFitKeepsTheStructureAndStaysInBudget(t *testing.T) {
	long := strings.Repeat("a line of text \"quoted\"\n", 4000)
	inner := make([]any, 400)
	for i := range inner {
		inner[i] = map[string]any{"name": fmt.Sprintf("row-%d", i), "detail": strings.Repeat("x", 80)}
	}
	text, err := render(map[string]any{"one": []any{map[string]any{"rows": inner}}, "yaml": long, "empty": []any{}, "gone": nil})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("cut into something that is not JSON: %v", err)
	}
	if len(text) > maxAnswer || out["truncated"] != true {
		t.Fatalf("%d bytes, truncated %v", len(text), out["truncated"])
	}
	row := out["one"].([]any)[0].(map[string]any)
	if kept := len(row["rows"].([]any)); kept+int(row["rows_omitted"].(float64)) != 400 {
		t.Fatalf("kept %d, omitted %v", kept, row["rows_omitted"])
	}
	if !strings.HasSuffix(out["yaml"].(string), cutMark) {
		t.Fatal("a cut text does not say so")
	}
	if _, there := out["gone"]; there || out["empty"] == nil {
		t.Fatalf("null went through, or an empty list did not: %v", out["empty"])
	}
}

func TestALogKeepsItsEndAndLosesItsCredentials(t *testing.T) {
	log := strings.Repeat("2026-12-19T10:00:00Z GET /healthz 200\n", 2000) + "DB_PASSWORD=hunter2\npanic: no such table\n"
	payload, _ := json.Marshal(map[string]any{"log": log, "tail": 200})
	reader := &fakeReader{answers: map[string]Answer{"/clusters/1/resources/pods/api-0/logs": {Body: payload}}}
	result := runNamed(t, reader, 0, "pod_logs", `{"cluster_id":1,"namespace":"shop","pod":"api-0","previous":true,"tail":500}`)
	out := answered(t, result)
	if got := out["log"].(string); !strings.HasSuffix(got, "panic: no such table") || strings.Contains(got, "hunter2") ||
		!strings.HasPrefix(got, "2026-") {
		t.Fatalf("log = …%q", got[max(0, len(got)-120):])
	}
	if out["truncated"] != true || len(result.Text) > maxAnswer {
		t.Fatalf("%d bytes, truncated %v", len(result.Text), out["truncated"])
	}
	if want := "namespace=shop&previous=true&tail=500"; !strings.HasSuffix(reader.asked[0], want) {
		t.Fatalf("asked %s", reader.asked[0])
	}
	if result.Target != (Target{ClusterID: 1, Namespace: "shop", Kind: "pods", Name: "api-0"}) {
		t.Fatalf("target = %+v", result.Target)
	}
}

func TestWorkloadLogsReadsTheWorstPodsFirst(t *testing.T) {
	var pods []string
	answers := map[string]Answer{}
	for i := range 12 {
		ready := 1
		if i >= 10 {
			ready = 0
		}
		pods = append(pods, fmt.Sprintf(`{"name":"api-%d","ready":%d,"total":1,"restarts":%d,"containers":[{"name":"app"},{"name":"proxy"}]}`, i, ready, i))
		answers[fmt.Sprintf("/clusters/1/resources/pods/api-%d/logs", i)] = body(`{"log":"line"}`)
	}
	delete(answers, "/clusters/1/resources/pods/api-11/logs")
	answers["/clusters/1/resources/workload/pods"] = body(`{"pods":[` + strings.Join(pods, ",") + `],"containers":["app","proxy"]}`)
	out := answered(t, runNamed(t, &fakeReader{answers: answers}, 0, "workload_logs",
		`{"cluster_id":1,"kind":"deployments","name":"api","namespace":"shop"}`))
	logs := out["logs"].([]any)
	if len(logs) != maxLogPods || out["pods_omitted"] != float64(4) || out["truncated"] != true {
		t.Fatalf("%d logs, omitted %v, truncated %v", len(logs), out["pods_omitted"], out["truncated"])
	}
	first, second := logs[0].(map[string]any), logs[1].(map[string]any)
	if first["pod"] != "api-11" || second["pod"] != "api-10" || second["container"] != "app" {
		t.Fatalf("first two: %v, %v", first, second)
	}
	// One pod that cannot be read does not take the others with it.
	if first["error"] == nil || second["log"] != "line" {
		t.Fatalf("first two: %v, %v", first, second)
	}
}

func TestAChartIsSummarized(t *testing.T) {
	var points []string
	for i := range 360 {
		value := 10
		if i == 200 {
			value = 900
		}
		points = append(points, fmt.Sprintf(`{"at":"2026-12-19T%02d:%02d:00Z","value":%d}`, i/60, i%60, value))
	}
	answer := `{"result":{"kind":"pod_cpu","unit":"millicores","query":"sum(…)","series":[{"name":"app","points":[` + strings.Join(points, ",") + `]}]}}`
	out := answered(t, runNamed(t, &fakeReader{answers: map[string]Answer{"/clusters/1/observability/metrics/query": body(answer)}},
		0, "metrics", `{"cluster_id":1,"metric":"pod_cpu","namespace":"shop","pod":"api-0","range":"6h"}`))
	series := out["series"].([]any)[0].(map[string]any)
	// The spike is one sample wide. Averaging it away would hide the answer.
	if series["max"] != float64(900) || series["max_at"] != "2026-12-19T03:20:00Z" || series["last"] != float64(10) ||
		len(series["points"].([]any)) != chartPoints {
		t.Fatalf("series = %v", series)
	}
}

func TestDiagnoseGathersWhatAPersonWould(t *testing.T) {
	answers := map[string]Answer{
		"/clusters/1/resources/describe": body(`{"kind":"Deployment","name":"api","namespace":"shop","events_available":true,
			"conditions":[{"type":"Available","status":"False"}],"events":[{"reason":"BackOff","message":"Back-off restarting"}],
			"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{}"}}`),
		"/clusters/1/resources/workload/pods": body(`{"pods":[
			{"name":"api-0","ready":1,"total":1,"restarts":0,"containers":[{"name":"app","ready":true,"state":"running","restarts":0}]},
			{"name":"api-1","ready":0,"total":1,"restarts":7,"containers":[{"name":"app","ready":false,"state":"CrashLoopBackOff","restarts":7,"last_termination_reason":"Error"}]}]}`),
		"/clusters/1/resources/pods/api-1/logs": body(`{"log":"panic: DB_PASSWORD=hunter2 refused"}`),
		"/clusters/1/resources/dependencies": body(`{"root":"w","nodes":[{"id":"cm","kind":"ConfigMap","name":"settings","state":"broken","problem":"not found"}],
			"edges":[{"from":"w","to":"cm"}],"notes":[]}`),
		"/audit": body(`{"events":[{"at":"2026-12-19T09:00:00Z","username":"dana","verb":"update","path":"/apis/…","status":200}],"total":1,"scoped_to_self":true}`),
	}
	reader := &fakeReader{answers: answers}
	result := runNamed(t, reader, 0, "diagnose", `{"cluster_id":1,"kind":"Deployment","name":"api","namespace":"shop"}`)
	out := answered(t, result)
	for _, want := range []string{"CrashLoopBackOff", "Back-off restarting", `"previous":true`, "cm: not found", "dana", "only your own changes"} {
		if !strings.Contains(result.Text, want) {
			t.Errorf("no %q in %s", want, result.Text)
		}
	}
	if strings.Contains(result.Text, "hunter2") || strings.Contains(result.Text, "last-applied") {
		t.Errorf("%s", result.Text)
	}
	if first := out["pods"].(map[string]any)["items"].([]any)[0].(map[string]any); first["name"] != "api-1" {
		t.Errorf("the healthy pod came first: %v", first)
	}
	asked := strings.Join(reader.asked, "\n")
	if !strings.Contains(asked, "cluster_id=1&limit=10&name=api&namespace=shop&range=7d&resource=deployments&verb=create%2Cupdate%2Cpatch%2Cdelete") {
		t.Errorf("recent writes were asked for as:\n%s", asked)
	}

	// A part that cannot be read says so where it would have stood.
	answers["/clusters/1/resources/dependencies"] = Answer{Status: 403, Body: []byte(`{"error":"configmaps is forbidden"}`), ByCluster: true}
	out = answered(t, runNamed(t, &fakeReader{answers: answers}, 0, "diagnose", `{"cluster_id":1,"kind":"deployments","name":"api","namespace":"shop"}`))
	if got := fmt.Sprint(out["dependencies"]); !strings.Contains(got, "The cluster refused this (403): configmaps is forbidden") {
		t.Errorf("dependencies = %s", got)
	}
	// The object itself is the one part nothing can be said without.
	delete(answers, "/clusters/1/resources/describe")
	if result := runNamed(t, &fakeReader{answers: answers}, 0, "diagnose", `{"cluster_id":1,"kind":"pods","name":"api","namespace":"shop"}`); result.Status != 404 {
		t.Errorf("an object that is not there: %+v", result)
	}
}

type panickingReader struct{}

func (panickingReader) Read(context.Context, string, url.Values) (Answer, error) { panic("boom") }

func TestAPanicIsAFailedCall(t *testing.T) {
	tool, _ := Lookup("capacity")
	result := tool.Run(context.Background(), Caller{Reader: panickingReader{}}, json.RawMessage(`{"cluster_id":1}`))
	if result.Status != 500 || strings.Contains(result.Text, "boom") {
		t.Fatalf("%+v", result)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("a panic in a fan-out was lost")
		}
	}()
	each(3, func(int) { panic("boom") })
}
