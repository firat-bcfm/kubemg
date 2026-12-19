package bastion

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"
)

// The log line and the stored row say the same thing about who made a call,
// under the same name, and say nothing when it was the person themselves.
func TestAuditorsCarryWhatMadeTheCall(t *testing.T) {
	for _, via := range append([]string{""}, ViaValues...) {
		ctx := WithVia(context.Background(), via)

		var buf bytes.Buffer
		NewAuditor(slog.New(slog.NewJSONHandler(&buf, nil))).Record(ctx, Event{Verb: "list", Status: 200})
		var line map[string]any
		if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
			t.Fatal(err)
		}
		if got, present := line["via"]; present != (via != "") || (present && got != via) {
			t.Errorf("%q: the log says %v", via, got)
		}

		store := NewStoreAuditor(&queueSink{}, nil, nil)
		store.Record(ctx, Event{Verb: "list", Status: 200})
		if rows := drain(store); len(rows) != 1 || rows[0].Via != via {
			t.Errorf("%q: stored as %+v", via, rows)
		}
	}
}

// Two refusals with one status are told apart by who gave the last of them.
func TestAVerdictSaysWhoRefused(t *testing.T) {
	ctx, verdict := WithVerdict(context.Background())
	if verdict.ByCluster(403) {
		t.Fatal("nothing was refused yet")
	}
	noteRecorded(ctx, Event{Status: 403})
	if !verdict.ByCluster(403) || verdict.ByCluster(404) || verdict.ByCluster(500) {
		t.Fatal("the cluster's 403 was lost, or spread")
	}
	noteRecorded(ctx, Event{Status: 403, RefusedBy: RefusedByKubeMG})
	if verdict.ByCluster(403) {
		t.Fatal("KubeMG's own refusal was put on the cluster")
	}
}
