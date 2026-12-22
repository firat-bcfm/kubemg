package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/kubemg/kubemg/backend/pkg/auditpolicy"
	"github.com/kubemg/kubemg/backend/pkg/bastion"
	"github.com/kubemg/kubemg/backend/pkg/db"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type auditTable struct {
	mu   sync.Mutex
	rows []string
}

func (a *auditTable) AppendAuditEvents(_ context.Context, events []db.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, event := range events {
		a.rows = append(a.rows, event.Path)
	}
	return nil
}

// Every rollout sends SIGTERM. What was answered before it, and what it cut
// short, both have to reach the audit table.
func TestSIGTERMFinishesRequestsEndsStreamsAndWritesTheTrail(t *testing.T) {
	table := &auditTable{}
	auditor := bastion.NewStoreAuditor(table, quiet, auditpolicy.New())
	auditCtx, stopAudit := context.WithCancel(context.Background())
	defer stopAudit()
	go auditor.Run(auditCtx)
	record := func(r *http.Request) {
		auditor.Record(r.Context(), bastion.Event{Verb: "delete", Path: r.URL.Path, Status: http.StatusOK})
	}

	entered := make(chan struct{}, 4)
	mux := http.NewServeMux()
	mux.HandleFunc("/quick", func(_ http.ResponseWriter, r *http.Request) { record(r) })
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		time.Sleep(200 * time.Millisecond)
		record(r)
		_, _ = io.WriteString(w, "finished")
	})
	stream := func(_ http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-r.Context().Done()
		record(r)
	}
	mux.HandleFunc("/follow", stream)
	mux.HandleFunc("/exec", func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer conn.Close()
		stream(w, r)
	})
	mux.HandleFunc("/tunnel", func(http.ResponseWriter, *http.Request) {
		entered <- struct{}{}
		select {} // an agent's tunnel outlives every request
	})

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serving := newListeners("/tunnel")
	server := serving.add(newHTTPServer("", mux))
	stopped := make(chan error, 1)
	go func() {
		stopped <- serveUntilStopped(func() error { return server.Serve(listener) }, func() {
			serving.stop(time.Second, 5*time.Second, quiet)
			flush(stopAudit, 5*time.Second, quiet, auditor.Wait)
		})
	}()

	get := func(path string) (string, error) {
		resp, err := http.Get("http://" + listener.Addr().String() + path)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return string(body), err
	}
	if _, err := get("/quick"); err != nil {
		t.Fatal(err)
	}
	slow := make(chan string, 1)
	go func() { body, _ := get("/slow"); slow <- body }()
	for _, path := range []string{"/follow", "/exec", "/tunnel"} {
		go func() { _, _ = get(path) }()
	}
	for range 4 {
		<-entered
	}

	began := time.Now()
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("stopped with %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the server did not stop")
	}
	// The tunnel must not be waited for: the streams' own limit was not reached.
	if took := time.Since(began); took > 4*time.Second {
		t.Fatalf("stopping took %s", took)
	}
	if body := <-slow; body != "finished" {
		t.Fatalf("the request in flight was answered %q", body)
	}
	table.mu.Lock()
	defer table.mu.Unlock()
	for _, path := range []string{"/quick", "/slow", "/follow", "/exec"} {
		if !slices.Contains(table.rows, path) {
			t.Errorf("no audit record of %s; the table has %v", path, table.rows)
		}
	}
}

func TestAServerThatCannotServeSaysWhy(t *testing.T) {
	want := errors.New("address already in use")
	err := serveUntilStopped(func() error { return want }, func() { t.Error("drained without a signal") })
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
}

// A webhook or syslog server that never answers must not hold the process
// until it is killed.
func TestFlushGivesUpOnAWriterThatNeverFinishes(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	if flush(stop, 50*time.Millisecond, quiet, func() {}, func() { select {} }) {
		t.Fatal("reported a stuck writer as finished")
	}
	if ctx.Err() == nil {
		t.Fatal("the writers were not told to stop")
	}
}
