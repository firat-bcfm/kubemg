package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// How long each part of a stop may take. The first two are short because
// `docker stop` kills after ten seconds and the audit trail has to be written
// before that. All three together stay under the thirty Kubernetes allows.
const (
	requestGrace = 4 * time.Second
	streamGrace  = 2 * time.Second
	flushGrace   = 15 * time.Second
)

// serveUntilStopped runs serve until it fails, whose error it returns, or until
// the process is told to stop, when it runs drain. A second signal is not
// caught, so it ends the process at once.
func serveUntilStopped(serve func() error, drain func()) error {
	stopping, release := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer release()

	failed := make(chan error, 1)
	go func() { failed <- serve() }()
	select {
	case err := <-failed:
		return err
	case <-stopping.Done():
	}
	release()
	drain()
	return nil
}

// listeners is every server this process answers callers on, stopped together.
type listeners struct {
	// base is the parent of every request's context. Cancelling it tells a
	// stream that would never end by itself to end: an exec session, a `logs -f`
	// and a watch each write their closing record on the way out.
	base   context.Context
	cancel context.CancelFunc
	// active counts the requests being handled, upgraded ones included, which
	// http.Server.Shutdown does not wait for.
	active atomic.Int64
	// uncounted is the path of the agents' tunnels, which stay open for as long
	// as the process does: the last streams need them.
	uncounted string
	servers   []*http.Server
}

func newListeners(uncounted string) *listeners {
	base, cancel := context.WithCancel(context.Background())
	return &listeners{base: base, cancel: cancel, uncounted: uncounted}
}

// add puts srv under this stop. Every server is added before any is served.
func (l *listeners) add(srv *http.Server) *http.Server {
	next := srv.Handler
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != l.uncounted {
			l.active.Add(1)
			defer l.active.Add(-1)
		}
		next.ServeHTTP(w, r)
	})
	srv.BaseContext = func(net.Listener) context.Context { return l.base }
	l.servers = append(l.servers, srv)
	return srv
}

// stop takes no new request, gives the ones being answered up to requests to
// finish, then ends what is left and gives that up to streams.
func (l *listeners) stop(requests, streams time.Duration, logger *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), requests)
	defer cancel()
	var closing sync.WaitGroup
	for _, srv := range l.servers {
		closing.Add(1)
		go func() {
			defer closing.Done()
			if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
				logger.Warn("could not close a listener cleanly", slog.String("error", err.Error()))
			}
		}()
	}
	closing.Wait()

	l.cancel()
	deadline := time.Now().Add(streams)
	for l.active.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if left := l.active.Load(); left > 0 {
		logger.Warn("stopping with requests still open", slog.Int64("requests", left))
	}
}

// flush stops the writers behind the request path and waits for each to write
// out what it holds. One that cannot, a syslog server that is down, does not
// keep the process from exiting: it is given up on after limit.
func flush(stop context.CancelFunc, limit time.Duration, logger *slog.Logger, waits ...func()) bool {
	stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, wait := range waits {
			wait()
		}
	}()
	select {
	case <-done:
		return true
	case <-time.After(limit):
		logger.Error("stopping before everything queued was written", slog.Duration("waited", limit))
		return false
	}
}
