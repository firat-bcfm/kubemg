package aitools

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/kubemg/kubemg/backend/pkg/observability"
)

// Argument names shared by the tools, so the same thing is called the same
// everywhere.
const (
	argCluster   = "cluster_id"
	argNamespace = "namespace"
	argKind      = "kind"
	argName      = "name"
	argPod       = "pod"
	argContainer = "container"
)

var (
	clusterParam = param{name: argCluster, kind: kindInt, required: true, min: 1,
		description: "The cluster's id, from clusters_list."}
	namespaceParam = param{name: argNamespace, kind: kindString, object: true,
		description: "The object's namespace. Leave it out for a cluster-scoped object."}
	listNamespaceParam = param{name: argNamespace, kind: kindString, object: true,
		description: "One namespace. Leave it out for every namespace you may see."}
	rangeParam = param{name: "range", kind: kindString, enum: []string{"15m", "1h", "6h", "24h", "7d", "30d"},
		description: "How far back to read."}
)

// listedKinds are the lists of the fixed inventory, by the route's own name.
var listedKinds = []string{
	"namespaces", "nodes", "events",
	"pods", "deployments", "statefulsets", "daemonsets", "replicasets", "jobs", "cronjobs",
	"services", "ingresses", "httproutes", "virtualservices", "networkpolicies",
	"horizontalpodautoscalers", "poddisruptionbudgets", "resourcequotas", "limitranges",
	"persistentvolumes", "persistentvolumeclaims", "storageclasses",
	"configmaps", "secrets", "serviceaccounts",
	"roles", "rolebindings", "clusterroles", "clusterrolebindings", "crds",
}

// objectKinds are the kinds one object can be read of: the lists, minus what is
// not an object of its own.
var objectKinds = slices.DeleteFunc(slices.Clone(listedKinds), func(kind string) bool { return kind == "events" })

var (
	trafficKinds = []string{"ingresses", "httproutes", "virtualservices", "services", "namespaces"}
	// podOwnerKinds are the workloads whose pods can be resolved.
	podOwnerKinds   = []string{"deployments", "statefulsets", "daemonsets", "replicasets", "jobs", "cronjobs"}
	dependencyKinds = []string{"pods", "deployments", "statefulsets", "daemonsets", "replicasets", "jobs", "cronjobs"}
)

func kindParam(kinds []string, custom bool) param {
	description := "One of: " + strings.Join(kinds, ", ") + "."
	if custom {
		description += " A custom resource is crd:{group}/{version}/{plural}, as resources_list kind=crds gives it."
	}
	return param{name: argKind, kind: kindString, required: true, enum: kinds, description: description, object: true}
}

func nameParam(description string) param {
	return param{name: argName, kind: kindString, required: true, object: true, description: description}
}

// registry is every tool, in the order an assistant is shown them.
var registry = []Tool{
	{
		Name: "clusters_list", Title: "List clusters",
		Description: "List the clusters you may reach, with each one's id, environment, health, whether its agent is connected, and your role and namespaces on it.",
		run:         clustersList,
	},
	{
		Name: "diagnose", Title: "Diagnose a workload or pod",
		Description: "Read everything usually needed to explain why one workload or pod is unhealthy: its conditions, events, container states, the last log lines before a restart, what it depends on, and who changed it recently.",
		params: []param{clusterParam, kindParam(dependencyKinds, false), nameParam("The workload's or pod's name."),
			{name: argNamespace, kind: kindString, object: true, required: true, description: "Its namespace."}},
		run: diagnose,
	},
	{
		Name: "resources_list", Title: "List resources",
		Description: "List the objects of one kind, with the fields the console's list shows; use kind=events for recent cluster events and kind=crds to discover custom resources.",
		params: []param{clusterParam, kindParam(listedKinds, true), listNamespaceParam,
			{name: "name_contains", kind: kindString, description: "Keep only objects whose name contains this."},
			{name: "cluster_scoped", kind: kindBool, description: "Set for a custom resource whose scope is Cluster."},
			{name: "limit", kind: kindInt, min: 1, max: 500, description: "The most rows to return; 100 by default."}},
		run: resourcesList,
	},
	{
		Name: "resource_describe", Title: "Describe a resource",
		Description: "Describe one object: its conditions, a summary of its spec and status, and its recent events.",
		params:      []param{clusterParam, kindParam(objectKinds, true), nameParam("The object's name."), namespaceParam},
		run:         resourceDescribe,
	},
	{
		Name: "resource_yaml", Title: "Read a manifest",
		Description: "Read one object's live manifest as YAML; a Secret's values are never included.",
		params:      []param{clusterParam, kindParam(objectKinds, true), nameParam("The object's name."), namespaceParam},
		run:         resourceYAML,
	},
	{
		Name: "pod_logs", Title: "Read a pod's log",
		Description: "Read the last log lines of one container; use previous=true for the run that ended before the last restart.",
		params: []param{clusterParam,
			{name: argNamespace, kind: kindString, object: true, required: true, description: "The pod's namespace."},
			{name: argPod, kind: kindString, object: true, required: true, description: "The pod's name."},
			{name: argContainer, kind: kindString, object: true, description: "The container. Needed when the pod has more than one."},
			{name: "previous", kind: kindBool, description: "Read the previous run's log, for a container that restarted."},
			{name: "tail", kind: kindInt, min: 1, max: 1000, description: "How many lines from the end; 200 by default."}},
		run: podLogs,
	},
	{
		Name: "workload_logs", Title: "Read a workload's logs",
		Description: "Read the last log lines of a workload's pods together, the pods that are not ready first.",
		params: []param{clusterParam, kindParam(podOwnerKinds, false), nameParam("The workload's name."),
			{name: argNamespace, kind: kindString, object: true, required: true, description: "Its namespace."},
			{name: argContainer, kind: kindString, object: true, description: "The container. The first one by default."},
			{name: "previous", kind: kindBool, description: "Read the previous run's log, for containers that restarted."},
			{name: "tail", kind: kindInt, min: 1, max: 500, description: "How many lines from the end of each pod; 50 by default."}},
		run: workloadLogs,
	},
	{
		Name: "dependencies", Title: "Read what a workload needs",
		Description: "List what a workload or pod depends on - ConfigMaps, Secrets, volumes, its service account - and which of them are missing.",
		params: []param{clusterParam, kindParam(dependencyKinds, false), nameParam("The workload's or pod's name."),
			{name: argNamespace, kind: kindString, object: true, required: true, description: "Its namespace."}},
		run: dependencies,
	},
	{
		Name: "traffic_map", Title: "Follow traffic",
		Description: "Follow traffic from a route or Service to the pods behind it and name the hop that is broken; with kind=namespaces, every route and Service of one namespace.",
		params: []param{clusterParam, kindParam(trafficKinds, false),
			nameParam("The object's name; for kind=namespaces, the namespace."),
			{name: argNamespace, kind: kindString, object: true, description: "Its namespace."}},
		run: trafficMap,
	},
	{
		Name: "metrics", Title: "Read a chart",
		Description: "Read one of KubeMG's charts over time from the cluster's metrics datasource; charts are chosen by name, and PromQL is not accepted.",
		params: []param{clusterParam,
			{name: "metric", kind: kindString, required: true, enum: observability.MetricKinds(), description: "The chart."},
			listNamespaceParam,
			{name: argPod, kind: kindString, object: true, description: "One pod, for the pod_ charts."},
			{name: argContainer, kind: kindString, object: true, description: "One container."},
			rangeParam},
		run: metrics,
	},
	{
		Name: "logs_search", Title: "Search logs",
		Description: "Search the cluster's log datasource, which also holds the logs of pods that no longer exist.",
		params: []param{clusterParam, listNamespaceParam,
			{name: argPod, kind: kindString, object: true, description: "One pod."},
			{name: argContainer, kind: kindString, object: true, description: "One container."},
			{name: "filter", kind: kindString, description: "Text a line must contain."},
			rangeParam,
			{name: "limit", kind: kindInt, min: 1, max: 500, description: "The most lines to return; 200 by default."}},
		run: logsSearch,
	},
	{
		Name: "alerts_list", Title: "List firing alerts",
		Description: "List the alerts firing on a cluster now, optionally for one namespace or object.",
		params: []param{clusterParam, listNamespaceParam,
			{name: argKind, kind: kindString, object: true, enum: objectKinds, description: "The kind of one object, with name."},
			{name: argName, kind: kindString, object: true, description: "One object's name, with kind."}},
		run: alertsList,
	},
	{
		Name: "audit_search", Title: "Search the audit trail",
		Description: "Search who did what through KubeMG; somebody who is not an administrator sees only their own calls.",
		params: []param{
			{name: argCluster, kind: kindInt, min: 1, description: "One cluster."},
			listNamespaceParam,
			{name: "resource", kind: kindString, object: true, description: "The plural kind that was addressed, such as deployments."},
			{name: argName, kind: kindString, object: true, description: "The exact name of the object that was addressed."},
			{name: "verbs", kind: kindString, description: "Verbs separated by commas, such as create,update,patch,delete."},
			{name: "search", kind: kindString, description: "Text to find in the path, the user, the object or the namespace."},
			{name: "failed", kind: kindBool, description: "Only refusals and errors."},
			rangeParam,
			{name: "limit", kind: kindInt, min: 1, max: 100, description: "The most records to return; 50 by default."}},
		run: auditSearch,
	},
	{
		Name: "helm_releases", Title: "List Helm releases",
		Description: "List the Helm releases on a cluster with chart, version, revision and status.",
		params:      []param{clusterParam, listNamespaceParam},
		run:         helmReleases,
	},
	{
		Name: "waste_report", Title: "Read the waste report",
		Description: "Report workloads that ask for much more than they use, unused volumes and idle load balancers, priced when rates are set.",
		params: []param{clusterParam,
			{name: "window", kind: kindString, enum: []string{"1d", "7d", "14d", "30d"}, description: "How much usage history to compare against."}},
		run: wasteReport,
	},
	{
		Name: "capacity", Title: "Read node capacity",
		Description: "Report each node's CPU, memory and pod slots - requested, used and free - with what is wrong with it; needs access to the whole cluster.",
		params:      []param{clusterParam},
		run:         capacity,
	},
	{
		Name: "vulnerabilities", Title: "List vulnerable workloads",
		Description: "List workloads with known vulnerabilities in their images: counts by severity, how many a newer version fixes, and whether the workload is exposed.",
		params:      []param{clusterParam, listNamespaceParam},
		run:         vulnerabilities,
	},
}

// All returns every tool, in the order an assistant is shown them.
func All() []Tool { return slices.Clone(registry) }

// Lookup finds a tool by name.
func Lookup(name string) (Tool, bool) {
	for _, tool := range registry {
		if tool.Name == name {
			return tool, true
		}
	}
	return Tool{}, false
}

// ListedKinds is the fixed inventory resources_list takes.
func ListedKinds() []string { return slices.Clone(listedKinds) }

/* ------------------------------------------------------------- the tools --- */

// rows reads a list out of an answer.
func rows(answer map[string]any, key string) []any {
	list, _ := answer[key].([]any)
	return list
}

func text(value any) string {
	held, _ := value.(string)
	return held
}

// number reads a decoded count.
func number(value any) int {
	parsed, _ := strconv.Atoi(fmt.Sprint(value))
	return parsed
}

// keep copies the named fields of an object that has them.
func keep(value any, keys ...string) map[string]any {
	from, _ := value.(map[string]any)
	out := make(map[string]any, len(keys))
	for _, key := range keys {
		if held, ok := from[key]; ok {
			out[key] = held
		}
	}
	return out
}

func keepEach(list []any, keys ...string) []any {
	out := make([]any, len(list))
	for i, item := range list {
		out[i] = keep(item, keys...)
	}
	return out
}

// listNotes are what a list says about itself, carried over whole: which of it
// is missing, and why.
var listNotes = []string{"truncated", "truncated_at", "available", "reason"}

func scopeQuery(namespace string) url.Values {
	query := url.Values{}
	if namespace == "" {
		query.Set("all_namespaces", "true")
	} else {
		query.Set("namespace", namespace)
	}
	return query
}

func objectQuery(c *call) url.Values {
	return url.Values{"kind": {c.str(argKind)}, "name": {c.str(argName)}, "namespace": {c.str(argNamespace)}}
}

// limited keeps the first limit rows and says how many there were.
func limited(out map[string]any, key string, list []any, limit int) {
	out["total"] = len(list)
	if len(list) > limit {
		out["truncated"] = true
		out[key+"_omitted"] = len(list) - limit
		list = list[:limit]
	}
	out[key] = list
}

func clustersList(ctx context.Context, c *call) (any, error) {
	answer, err := c.read(ctx, "/clusters", url.Values{})
	if err != nil {
		return nil, err
	}
	clusters := []any{}
	for _, item := range rows(answer, "clusters") {
		cluster := keep(item, "id", "name", "environment", "description", "status", "status_message",
			"kubernetes_version", "k8s_role", "namespaces", "connection_mode", "agent_attached", "agent_version")
		if held := c.caller.ClusterID; held != 0 && number(cluster["id"]) != int(held) {
			continue
		}
		if text(cluster["connection_mode"]) != "agent" {
			// Nothing but this list answers for one, so the assistant is told
			// before it tries.
			delete(cluster, "agent_attached")
			cluster["note"] = "registered for direct API access; its resources cannot be read here"
		}
		clusters = append(clusters, cluster)
	}
	return map[string]any{"clusters": clusters}, nil
}

func resourcesList(ctx context.Context, c *call) (any, error) {
	kind := c.str(argKind)
	query, path, field := scopeQuery(c.str(argNamespace)), "/resources/"+kind, kind
	switch {
	case strings.HasPrefix(kind, "crd:"):
		parts := strings.SplitN(strings.TrimPrefix(kind, "crd:"), "/", 3)
		path, field = "/resources/custom", "items"
		query.Set("group", parts[0])
		query.Set("version", parts[1])
		query.Set("plural", parts[2])
		if c.flag("cluster_scoped") {
			query.Set("scope", "cluster")
		}
	case kind == "deployments" || kind == "statefulsets" || kind == "daemonsets":
		field = "workloads"
	case kind == "events":
		field = "groups"
	}
	answer, err := c.readCluster(ctx, path, query)
	if err != nil {
		return nil, err
	}

	list := rows(answer, field)
	if contains := strings.ToLower(c.str("name_contains")); contains != "" {
		list = slices.DeleteFunc(list, func(item any) bool {
			object, _ := item.(map[string]any)
			name := text(object["name"])
			if name == "" {
				// An event group is named by what it happened to.
				name = encode(object)
			}
			return !strings.Contains(strings.ToLower(name), contains)
		})
	}
	for i, item := range list {
		switch kind {
		case "pods":
			list[i] = podLine(item)
		case "crds":
			crd := keep(item, "name", "kind", "scope")
			if object, _ := item.(map[string]any); object != nil {
				if versions := rows(object, "versions"); len(versions) > 0 {
					crd["list_as"] = fmt.Sprintf("crd:%s/%s/%s", text(object["group"]), text(versions[0]), text(object["plural"]))
				}
			}
			list[i] = crd
		case "events":
			list[i] = keep(item, "object", "type", "reason", "message", "count", "first_seen", "last_seen")
		default:
			list[i] = without(item, "labels", "annotations", "uid", "resource_version")
		}
	}

	out := keep(answer, append(slices.Clone(listNotes), "events_available", "unreadable_namespaces")...)
	if kind == "events" {
		// There it counts events rather than saying whether there are any.
		delete(out, "available")
	}
	out["kind"] = kind
	limited(out, "items", list, c.num("limit", 100))
	if cut, _ := answer["truncated"].(bool); cut {
		// The cluster's own list was cut too, so the count above is not the count.
		delete(out, "total")
	}
	return out, nil
}

// podLine is a pod as one row: what `kubectl get pods` says, plus what each
// container that is not running is stuck on.
func podLine(item any) map[string]any {
	pod, _ := item.(map[string]any)
	out := keep(pod, "name", "namespace", "phase", "node", "restarts", "created_at")
	out["ready"] = fmt.Sprintf("%v/%v", pod["ready"], pod["total"])
	if owner, ok := pod["owner"].(map[string]any); ok {
		out["owner"] = text(owner["kind"]) + "/" + text(owner["name"])
	}
	problems := []any{}
	for _, item := range rows(pod, "containers") {
		container, _ := item.(map[string]any)
		name, state := text(container["name"]), text(container["state"])
		if state != "running" && state != "Completed" {
			problems = append(problems, name+": "+state)
		}
		if reason := text(container["last_termination_reason"]); reason != "" {
			problems = append(problems, name+": last run ended "+reason)
		}
	}
	out["problems"] = problems
	return out
}

// described drops what a description repeats or an assistant cannot use. The
// last applied configuration is the whole object a second time, values and all.
func described(answer map[string]any) map[string]any {
	if annotations, ok := answer["annotations"].(map[string]any); ok {
		delete(annotations, "kubectl.kubernetes.io/last-applied-configuration")
	}
	return answer
}

func resourceDescribe(ctx context.Context, c *call) (any, error) {
	answer, err := c.readCluster(ctx, "/resources/describe", objectQuery(c))
	if err != nil {
		return nil, err
	}
	return described(answer), nil
}

func resourceYAML(ctx context.Context, c *call) (any, error) {
	answer, err := c.readCluster(ctx, "/resources/object", objectQuery(c))
	if err != nil {
		return nil, err
	}
	out := keep(answer, "kind", "api_version", "redacted")
	out["yaml"] = text(answer["yaml"])
	return out, nil
}

func dependencies(ctx context.Context, c *call) (any, error) {
	answer, err := c.readCluster(ctx, "/resources/dependencies", objectQuery(c))
	if err != nil {
		return nil, err
	}
	return graph(answer), nil
}

func trafficMap(ctx context.Context, c *call) (any, error) {
	query := objectQuery(c)
	if c.str(argKind) == "namespaces" {
		query.Set("namespace", c.str(argName))
	}
	answer, err := c.readCluster(ctx, "/resources/traffic", query)
	if err != nil {
		return nil, err
	}
	return graph(answer), nil
}

// graph drops what only a drawing needs, and puts the broken hops first by
// naming them.
func graph(answer map[string]any) map[string]any {
	out := keep(answer, "root", "notes")
	problems := []any{}
	nodes := []any{}
	for _, item := range rows(answer, "nodes") {
		node := keep(item, "id", "kind", "namespace", "name", "detail", "state", "problem")
		if problem := text(node["problem"]); problem != "" {
			problems = append(problems, text(node["id"])+": "+problem)
		}
		nodes = append(nodes, node)
	}
	for _, item := range rows(answer, "edges") {
		edge, _ := item.(map[string]any)
		if problem := text(edge["problem"]); problem != "" {
			problems = append(problems, text(edge["from"])+" -> "+text(edge["to"])+": "+problem)
		}
	}
	out["problems"], out["nodes"], out["edges"] = problems, nodes, rows(answer, "edges")
	return out
}

func metrics(ctx context.Context, c *call) (any, error) {
	query := url.Values{"metric": {c.str("metric")}, "namespace": {c.str(argNamespace)},
		"pod": {c.str(argPod)}, "container": {c.str(argContainer)}, "range": {c.str("range")}}
	answer, err := c.readCluster(ctx, "/observability/metrics/query", query)
	if err != nil {
		return nil, err
	}
	result, _ := answer["result"].(map[string]any)
	out := keep(result, "kind", "unit", "start", "end", "truncated", "description")
	series := []any{}
	for _, item := range rows(result, "series") {
		series = append(series, summarize(item))
	}
	out["series"] = series
	out["note"] = "min, max and last are over every sample; points are averages of equal parts of the window"
	return out, nil
}

// chartPoints is how many points one series keeps: enough for a shape, at a
// fraction of what a chart is drawn from.
const chartPoints = 12

func summarize(item any) map[string]any {
	series, _ := item.(map[string]any)
	out := keep(series, "name")
	if text(out["name"]) == "" {
		out = keep(series, "labels")
	}
	points := rows(series, "points")
	if len(points) == 0 {
		return out
	}
	read := func(item any) (string, float64) {
		point, _ := item.(map[string]any)
		value, _ := strconv.ParseFloat(fmt.Sprint(point["value"]), 64)
		return text(point["at"]), value
	}
	at, low := read(points[0])
	high, highAt, total := low, at, 0.0
	for _, point := range points {
		at, value := read(point)
		if value < low {
			low = value
		}
		if value > high {
			high, highAt = value, at
		}
		total += value
	}
	_, last := read(points[len(points)-1])
	out["min"], out["max"], out["max_at"] = round(low), round(high), highAt
	out["avg"], out["last"] = round(total/float64(len(points))), round(last)

	kept := []any{}
	parts := min(chartPoints, len(points))
	for part := range parts {
		from, to := part*len(points)/parts, (part+1)*len(points)/parts
		sum := 0.0
		for _, point := range points[from:to] {
			_, value := read(point)
			sum += value
		}
		at, _ := read(points[from])
		kept = append(kept, []any{at, round(sum / float64(to-from))})
	}
	out["points"] = kept
	return out
}

// round keeps four significant digits' worth of a reading, which is more than a
// sampled value means.
func round(value float64) any {
	if value >= 1000 || value <= -1000 {
		return int64(value)
	}
	parsed, _ := strconv.ParseFloat(strconv.FormatFloat(value, 'g', 4, 64), 64)
	return parsed
}

func logsSearch(ctx context.Context, c *call) (any, error) {
	query := url.Values{"namespace": {c.str(argNamespace)}, "pod": {c.str(argPod)},
		"container": {c.str(argContainer)}, "filter": {c.str("filter")}, "range": {c.str("range")},
		"limit": {strconv.Itoa(c.num("limit", 200))}}
	answer, err := c.readCluster(ctx, "/observability/logs/query", query)
	if err != nil {
		return nil, err
	}
	result, _ := answer["result"].(map[string]any)
	out := keep(result, "start", "end")
	out["entries"] = rows(result, "entries")
	if limited, _ := result["limited"].(bool); limited {
		out["truncated"] = true
	}
	return out, nil
}

func alertsList(ctx context.Context, c *call) (any, error) {
	query := url.Values{"namespace": {c.str(argNamespace)}, "kind": {c.str(argKind)}, "name": {c.str(argName)}}
	answer, err := c.readCluster(ctx, "/observability/alerts", query)
	if err != nil {
		return nil, err
	}
	out := keep(answer, append(slices.Clone(listNotes), "hidden")...)
	out["alerts"] = keepEach(rows(answer, "alerts"), "name", "namespace", "severity", "state", "starts_at",
		"labels", "annotations", "silenced_by")
	return out, nil
}

// auditFields are what a record says. The Kubernetes identity is left out: it is
// the person's name with a prefix.
var auditFields = []string{"at", "username", "via", "cluster", "verb", "namespace", "resource", "name",
	"path", "status", "error", "refused_by", "source_addr"}

func auditSearch(ctx context.Context, c *call) (any, error) {
	query := url.Values{"namespace": {c.str(argNamespace)}, "resource": {c.str("resource")},
		"name": {c.str(argName)}, "verb": {c.str("verbs")}, "q": {c.str("search")},
		"range": {c.str("range")}, "limit": {strconv.Itoa(c.num("limit", 50))}}
	if cluster := c.cluster(); cluster != 0 {
		query.Set("cluster_id", strconv.FormatUint(uint64(cluster), 10))
	}
	if c.flag("failed") {
		query.Set("failed", "true")
	}
	if c.str("range") == "" {
		// A search has to have a start, and an unasked-for one reads the trail
		// from its beginning.
		query.Set("range", "24h")
	}
	answer, err := c.read(ctx, "/audit", query)
	if err != nil {
		return nil, err
	}
	events := rows(answer, "events")
	out := keep(answer, "total")
	out["range"] = query.Get("range")
	out["records"] = keepEach(events, auditFields...)
	if number(answer["total"]) > len(events) {
		out["truncated"] = true
	}
	if self, _ := answer["scoped_to_self"].(bool); self {
		out["note"] = "only your own calls; an administrator sees everybody's"
	}
	return out, nil
}

func helmReleases(ctx context.Context, c *call) (any, error) {
	answer, err := c.readCluster(ctx, "/resources/helm/releases", scopeQuery(c.str(argNamespace)))
	if err != nil {
		return nil, err
	}
	out := keep(answer, listNotes...)
	out["releases"] = keepEach(rows(answer, "releases"), "name", "namespace", "chart_name", "chart_version",
		"app_version", "revision", "status", "description", "updated_at")
	return out, nil
}

func wasteReport(ctx context.Context, c *call) (any, error) {
	answer, err := c.readCluster(ctx, "/metrics/waste", url.Values{"window": {c.str("window")}})
	if err != nil {
		return nil, err
	}
	// The queries are the page's "how was this asked", and the reserved view is
	// its own table.
	delete(answer, "query")
	if reserved, ok := answer["reserved"].(map[string]any); ok {
		namespaces := rows(reserved, "namespaces")
		answer["reserved"] = keep(reserved, "pods", "cpu", "memory", "monthly", "unscheduled", "namespaces_total")
		answer["reserved"].(map[string]any)["namespaces"] = keepEach(namespaces, "namespace", "pods", "cpu", "memory", "monthly")
	}
	answer["units"] = "cpu in millicores, memory and capacity in bytes, money per month"
	return answer, nil
}

func capacity(ctx context.Context, c *call) (any, error) {
	answer, err := c.readCluster(ctx, "/metrics/capacity", url.Values{})
	if err != nil {
		return nil, err
	}
	without(answer, "top_requests", "top_borrowers", "qos", "unlimited_containers")
	answer["units"] = "cpu in millicores, memory in bytes"
	return answer, nil
}

func vulnerabilities(ctx context.Context, c *call) (any, error) {
	answer, err := c.readCluster(ctx, "/vulnerabilities", url.Values{})
	if err != nil {
		// Outside its audience the route answers as an unknown one would, and the
		// assistant is told no more than that.
		return nil, err
	}
	out := keep(answer, "connected", "enabled", "provider", "summarized_at", "summary_message", "totals")
	if cut, _ := answer["summary_truncated"].(bool); cut {
		out["truncated"] = true
	}
	namespace := c.str(argNamespace)
	list := slices.DeleteFunc(rows(answer, "workloads"), func(item any) bool {
		workload, _ := item.(map[string]any)
		return namespace != "" && text(workload["namespace"]) != namespace
	})
	out["workloads"] = keepEach(list, "namespace", "kind", "name", "level", "critical", "high",
		"fixable_critical", "fixable_high", "kev", "kev_ids", "accepted", "exposed", "images")
	return out, nil
}
