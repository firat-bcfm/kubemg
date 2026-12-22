package bastion

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubemg/kubemg/backend/pkg/db"
)

// A full queue drops rather than blocks, and each drop reaches the hook exactly
// once — that hook is how a hole in the trail becomes something an alert sees.
func TestStoreAuditorReportsEachDrop(t *testing.T) {
	auditor := NewStoreAuditor(&queueSink{}, nil, nil) // no Run: the queue can only fill
	var drops atomic.Int64
	auditor.OnDrop(func() { drops.Add(1) })

	done := make(chan struct{})
	var beforeFull int64
	go func() {
		defer close(done)
		for range auditQueueSize {
			auditor.Record(context.Background(), Event{Verb: "get", Status: 200})
		}
		beforeFull = drops.Load()
		auditor.Record(context.Background(), Event{Verb: "get", Status: 200})
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Record blocked when the queue was full")
	}
	if beforeFull != 0 {
		t.Fatalf("nothing is dropped before the queue fills, hook fired %d times", beforeFull)
	}
	if got := drops.Load(); got != 1 {
		t.Fatalf("one record over the limit is one drop, hook fired %d times", got)
	}
	if got := auditor.QueueLen(); got != auditQueueSize {
		t.Fatalf("QueueLen = %d, want %d", got, auditQueueSize)
	}
}

// Without a hook — metrics switched off — a drop is exactly what it was before:
// logged, counted internally, never a panic.
func TestStoreAuditorDropsWithNoHook(t *testing.T) {
	auditor := NewStoreAuditor(&queueSink{}, nil, nil)
	for range auditQueueSize + 3 {
		auditor.Record(context.Background(), Event{Verb: "get", Status: 200})
	}
	if got := auditor.dropped.Load(); got != 3 {
		t.Fatalf("dropped = %d, want 3", got)
	}
}

// refusingSink is a database that is up and refuses the write.
type refusingSink struct{}

func (refusingSink) AppendAuditEvents(context.Context, []db.AuditEvent) error {
	return errors.New("disk full")
}

// A batch the database refuses is not retried, so its records are missing from
// the audit page exactly as ones the queue had no room for are. An alert on the
// drop count has to see both.
func TestStoreAuditorReportsRecordsTheDatabaseRefused(t *testing.T) {
	auditor := NewStoreAuditor(refusingSink{}, nil, nil)
	var drops atomic.Int64
	auditor.OnDrop(func() { drops.Add(1) })

	const records = auditBatchSize + 5 // a full batch and the tail of one
	for range records {
		auditor.Record(context.Background(), Event{Verb: "get", Status: 200})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	auditor.Run(ctx) // drains what is queued, then returns

	if got := drops.Load(); got != records {
		t.Fatalf("%d records were lost, the hook fired %d times", records, got)
	}
}
