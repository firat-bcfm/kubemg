package tunnel

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/kubemg/kubemg/agent/internal/kube"
	"github.com/kubemg/kubemg/agent/internal/protocol"
)

// Leaving a page as its watch starts sends the close right behind the open. The
// close has to end that watch even when it is read before the stream's own
// goroutine has run; one that is dropped leaves the watch open at the API
// server, read by nobody, until the tunnel goes.
func TestACloseRightBehindItsOpenEndsTheStream(t *testing.T) {
	var watching atomic.Int64
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "" {
			_, _ = w.Write([]byte("{}"))
			return
		}
		watching.Add(1)
		defer watching.Add(-1)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(api.Close)

	const pairs = 100
	sent := make(chan struct{})
	client := bastionHandshake(t, func(conn *websocket.Conn) {
		for i := range pairs {
			id := fmt.Sprintf("s7-%d", i)
			if conn.WriteJSON(protocol.Message{Type: protocol.MessageStreamOpen, ID: id,
				StreamOpen: &protocol.StreamOpen{Method: http.MethodGet, Path: "/api/v1/pods?watch=1"}}) != nil {
				return
			}
			if conn.WriteJSON(protocol.Message{Type: protocol.MessageStreamClose, ID: id,
				StreamClose: &protocol.StreamClose{}}) != nil {
				return
			}
		}
		close(sent)
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	})

	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenPath, []byte("sa-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	kubeClient, err := kube.New(kube.Options{APIURL: api.URL, InsecureSkipVerify: true, TokenPath: tokenPath})
	if err != nil {
		t.Fatal(err)
	}
	client.kube = kubeClient

	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		_ = client.Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-finished })

	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("the streams were never opened")
	}

	// Both have to stay at nothing, not only pass through it on the way up.
	open := func() int64 {
		client.streams.mu.Lock()
		defer client.streams.mu.Unlock()
		return int64(len(client.streams.streams)) + watching.Load()
	}
	deadline := time.Now().Add(5 * time.Second)
	for quiet := 0; quiet < 10; {
		if open() == 0 {
			quiet++
		} else {
			quiet = 0
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d streams and watches are still open after every one was closed", open())
		}
		time.Sleep(20 * time.Millisecond)
	}
}
