package aitools

import (
	"context"
	"net/url"
	"strconv"
)

const (
	// diagnosePods is how many of a workload's pods are shown, worst first.
	diagnosePods = 5
	// diagnoseLogs is how many containers' logs are read: the previous run of
	// one that restarted, or the current one of a container that never became
	// ready. Two is enough to see whether they fail the same way.
	diagnoseLogs     = 2
	diagnoseLogLines = 40
	diagnoseLogBytes = 3_000
	// diagnoseEvents and diagnoseWrites leave room for the rest of the answer.
	diagnoseEvents = 15
	diagnoseWrites = 10
)

/*
 * diagnose is the one tool that composes: the reads somebody makes by hand when
 * a workload is unhealthy, in one answer. It is five calls an assistant would
 * otherwise have to think of, pay for and wait on one at a time, and the order
 * it thinks of them in is what decides whether it finds the cause.
 *
 * The object itself has to be readable, or there is nothing to diagnose and the
 * refusal is the answer. Everything else is a part that can fail on its own and
 * says so where it would have stood: a view grant that may not read a ConfigMap
 * still has events, and a missing part that looked like an empty one would be
 * read as "nothing wrong there".
 */
func diagnose(ctx context.Context, c *call) (any, error) {
	kind, name, namespace := c.str(argKind), c.str(argName), c.str(argNamespace)

	described, err := c.readCluster(ctx, "/resources/describe", objectQuery(c))
	if err != nil {
		return nil, err
	}
	out := map[string]any{}

	var pods, needs, writes any
	var logs []any
	each(3, func(part int) {
		switch part {
		case 0:
			pods, logs = diagnosedPods(ctx, c, kind, name)
		case 1:
			needs = orError(c.readCluster(ctx, "/resources/dependencies", objectQuery(c)))(graph)
		case 2:
			writes = orError(c.read(ctx, "/audit", url.Values{
				"cluster_id": {strconv.FormatUint(uint64(c.cluster()), 10)},
				"namespace":  {namespace}, "resource": {kind}, "name": {name},
				"verb": {"create,update,patch,delete"}, "range": {"7d"}, "limit": {strconv.Itoa(diagnoseWrites)},
			}))(recentWrites)
		}
	})

	object := keep(described, "kind", "name", "namespace", "created_at", "managed_by", "conditions", "status_summary", "spec_summary")
	out["object"] = object
	events := rows(described, "events")
	if available, _ := described["events_available"].(bool); available {
		if len(events) > diagnoseEvents {
			out["events_omitted"] = len(events) - diagnoseEvents
			events = events[:diagnoseEvents]
		}
		out["events"] = events
	} else {
		out["events"] = map[string]any{"error": text(described["events_reason"])}
	}
	out["pods"] = pods
	if logs != nil {
		out["logs"] = logs
	}
	out["dependencies"] = needs
	out["recent_writes"] = writes
	return out, nil
}

// orError turns a part's failed read into what stands in its place.
func orError(answer map[string]any, err error) func(func(map[string]any) map[string]any) any {
	return func(shape func(map[string]any) map[string]any) any {
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		return shape(answer)
	}
}

func recentWrites(answer map[string]any) map[string]any {
	out := map[string]any{"records": keepEach(rows(answer, "events"), "at", "username", "via", "verb", "path", "status", "error")}
	out["note"] = "changes made through KubeMG in 7 days; a change made outside it leaves no record here"
	if self, _ := answer["scoped_to_self"].(bool); self {
		out["note"] = "only your own changes through KubeMG in 7 days; somebody else's are not shown"
	}
	return out
}

// diagnosedPods reads the pods and the log lines worth having: the end of the
// run before a restart, which is the one `kubectl logs` does not show, or the
// current run of a container that has not become ready.
func diagnosedPods(ctx context.Context, c *call, kind, name string) (any, []any) {
	var pods []any
	out := map[string]any{}
	if kind == "pods" {
		pod, err := c.readCluster(ctx, "/resources/pods/"+url.PathEscape(name), url.Values{"namespace": {c.str(argNamespace)}})
		if err != nil {
			return map[string]any{"error": err.Error()}, nil
		}
		pods = []any{pod}
	} else {
		answer, err := c.readCluster(ctx, "/resources/workload/pods", objectQuery(c))
		if err != nil {
			return map[string]any{"error": err.Error()}, nil
		}
		pods = worstFirst(rows(answer, "pods"))
		out = keep(answer, "truncated")
	}
	out["total"] = len(pods)

	type target struct {
		pod, container string
		previous       bool
	}
	targets := []target{}
	for _, item := range pods {
		pod, _ := item.(map[string]any)
		for _, item := range rows(pod, "containers") {
			container, _ := item.(map[string]any)
			restarted := number(container["restarts"]) > 0
			ready, _ := container["ready"].(bool)
			if len(targets) < diagnoseLogs && (restarted || (!ready && text(container["state"]) == "running")) {
				targets = append(targets, target{text(pod["name"]), text(container["name"]), restarted})
			}
		}
	}
	logs := make([]any, len(targets))
	each(len(targets), func(i int) {
		at := targets[i]
		entry, err := readLog(ctx, c, at.pod, at.container, at.previous, diagnoseLogLines, diagnoseLogBytes)
		if err != nil {
			entry = map[string]any{"error": err.Error()}
		}
		entry["pod"], entry["container"], entry["previous"] = at.pod, at.container, at.previous
		logs[i] = entry
	})

	if len(pods) > diagnosePods {
		out["truncated"], out["items_omitted"] = true, len(pods)-diagnosePods
		pods = pods[:diagnosePods]
	}
	for _, pod := range pods {
		without(pod, "pod_ip", "ephemeral_containers", "labels")
	}
	out["items"] = pods
	if len(logs) == 0 {
		return out, nil
	}
	return out, logs
}
