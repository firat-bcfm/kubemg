package aitools

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	// maxLogBytes is how much of one log an answer carries on its own.
	maxLogBytes = 16_000
	// maxLogPods is how many pods of a workload are read. More would leave each
	// a handful of lines.
	maxLogPods = 8
	// logsAtOnce is the console's own limit on one workload's log reads.
	logsAtOnce = 8
)

// readLog reads one container's log and keeps its end: that is where the reason
// for a failure is. The scrubber runs before the cut, so a credential is never
// halved into something it does not recognise.
func readLog(ctx context.Context, c *call, pod, container string, previous bool, tail, limit int) (map[string]any, error) {
	query := url.Values{"namespace": {c.str(argNamespace)}, "container": {container}, "tail": {strconv.Itoa(tail)}}
	if previous {
		query.Set("previous", "true")
	}
	answer, err := c.readCluster(ctx, "/resources/pods/"+url.PathEscape(pod)+"/logs", query)
	if err != nil {
		return nil, err
	}
	log := Scrub(strings.TrimRight(text(answer["log"]), "\n"))
	out := map[string]any{"log": log}
	if len(log) > limit {
		kept := strings.ToValidUTF8(log[len(log)-limit:], "")
		if _, whole, found := strings.Cut(kept, "\n"); found {
			kept = whole
		}
		out["log"], out["truncated"] = kept, true
	}
	return out, nil
}

func podLogs(ctx context.Context, c *call) (any, error) {
	out, err := readLog(ctx, c, c.str(argPod), c.str(argContainer), c.flag("previous"), c.num("tail", 200), maxLogBytes)
	if err != nil {
		return nil, err
	}
	out["pod"], out["container"], out["previous"] = c.str(argPod), c.str(argContainer), c.flag("previous")
	return out, nil
}

func workloadLogs(ctx context.Context, c *call) (any, error) {
	answer, err := c.readCluster(ctx, "/resources/workload/pods", objectQuery(c))
	if err != nil {
		return nil, err
	}
	pods := worstFirst(rows(answer, "pods"))
	out := keep(answer, "truncated")
	out["pods_total"] = len(pods)
	if len(pods) > maxLogPods {
		out["truncated"], out["pods_omitted"] = true, len(pods)-maxLogPods
		pods = pods[:maxLogPods]
	}
	logs := make([]any, len(pods))
	each(len(pods), func(i int) {
		pod, _ := pods[i].(map[string]any)
		name, container := text(pod["name"]), c.str(argContainer)
		if container == "" {
			if containers := rows(pod, "containers"); len(containers) > 0 {
				first, _ := containers[0].(map[string]any)
				container = text(first["name"])
			}
		}
		entry, err := readLog(ctx, c, name, container, c.flag("previous"), c.num("tail", 50), maxLogBytes/len(pods))
		if err != nil {
			// One pod whose log cannot be read is a line in the answer, not the end
			// of it: the others are why the question was asked.
			entry = map[string]any{"error": err.Error()}
		}
		entry["pod"], entry["container"], entry["phase"] = name, container, pod["phase"]
		logs[i] = entry
	})
	out["logs"] = logs
	out["containers"] = answer["containers"]
	return out, nil
}

// worstFirst orders pods by how much they need looking at: not ready before
// ready, then the one that has restarted most.
func worstFirst(pods []any) []any {
	rank := func(item any) (bool, int) {
		pod, _ := item.(map[string]any)
		return number(pod["ready"]) >= number(pod["total"]) && number(pod["total"]) > 0, number(pod["restarts"])
	}
	pods = slices.Clone(pods)
	slices.SortStableFunc(pods, func(a, b any) int {
		readyA, restartsA := rank(a)
		readyB, restartsB := rank(b)
		switch {
		case readyA != readyB && readyA:
			return 1
		case readyA != readyB:
			return -1
		default:
			return restartsB - restartsA
		}
	})
	return pods
}

// each runs fn for 0..n-1, logsAtOnce at a time, and waits. A panic in one is
// carried to the caller, where Run turns it into a failed call.
func each(n int, fn func(int)) {
	var (
		wait   sync.WaitGroup
		slots  = make(chan struct{}, logsAtOnce)
		once   sync.Once
		failed any
	)
	for i := range n {
		wait.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					once.Do(func() { failed = recovered })
				}
				<-slots
				wait.Done()
			}()
			fn(i)
		}()
	}
	wait.Wait()
	if failed != nil {
		panic(fmt.Sprint(failed))
	}
}
