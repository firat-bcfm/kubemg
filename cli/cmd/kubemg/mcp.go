package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/kubemg/kubemg/cli/internal/client"
)

/*
 * kubemg mcp: how an assistant on this machine reaches the server.
 *
 * A line of JSON-RPC in, a POST to /api/v1/mcp, a line out. It knows no tool by
 * name, so new tools arrive with a server upgrade and not with this binary.
 * What it adds is what an assistant's own HTTP client would not have: the
 * sign-in, and the certificate `kubemg login` pinned.
 *
 * Standard output carries JSON-RPC and nothing else. The session is read again
 * whenever a token is needed, so signing in again is enough: the assistant
 * does not have to be restarted.
 */

// maxBridgeLine bounds one message from the assistant. The server takes less.
const maxBridgeLine = 4 << 20

// maxBridgeCalls is how many messages are on their way at once.
const maxBridgeCalls = 8

// statelessProtocol is the first revision where a message names its protocol
// version itself and a result says what kind it is.
const statelessProtocol = "2026-07-28"

func (a *app) mcp(ctx context.Context, args []string) error {
	flags := newFlags("mcp")
	server := flags.String("server", "", "")
	caFile := flags.String("ca-file", "", "")
	if err := parse(flags, args); err != nil {
		return err
	}
	b := &bridge{app: a, server: *server, calls: map[string]context.CancelFunc{}, slots: make(chan struct{}, maxBridgeCalls)}
	b.machine = strings.TrimSpace(a.getenv("KUBEMG_TOKEN"))
	if *caFile != "" {
		if b.machine == "" {
			return usageError("--ca-file goes with KUBEMG_TOKEN; a session already holds the certificate you trusted at kubemg login")
		}
		var err error
		if b.caPEM, err = os.ReadFile(*caFile); err != nil {
			return fmt.Errorf("read the CA file: %w", err)
		}
	}
	if a.interactive() {
		fmt.Fprintln(a.stderr, "kubemg mcp is started by an AI assistant and speaks JSON-RPC. To add it to Claude Code: claude mcp add kubemg -- kubemg mcp")
	}
	return b.run(ctx)
}

type bridge struct {
	app     *app
	server  string
	caPEM   []byte
	machine string
	slots   chan struct{}

	// minting is held while a token is fetched, so calls made together ask once.
	minting   sync.Mutex
	client    *client.Client
	token     string
	expiresAt time.Time

	mu       sync.Mutex
	protocol string
	calls    map[string]context.CancelFunc

	// out keeps what is written, to either output, one whole line at a time.
	out sync.Mutex
}

// rpcMessage is what the bridge reads of a message it otherwise passes on as it
// came.
type rpcMessage struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type rpcParams struct {
	Name      string          `json:"name"`
	URI       string          `json:"uri"`
	RequestID json.RawMessage `json:"requestId"`
	Meta      struct {
		ProtocolVersion string `json:"io.modelcontextprotocol/protocolVersion"`
	} `json:"_meta"`
}

// run passes messages until the assistant closes its end, then waits for the
// answers still on their way.
func (b *bridge) run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	lines, failed := make(chan []byte), make(chan error, 1)
	// Reading cannot be interrupted, so it is done apart from the wait.
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(b.app.stdin)
		scanner.Buffer(make([]byte, 64<<10), maxBridgeLine)
		for scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			select {
			case lines <- bytes.Clone(line):
			case <-ctx.Done():
				return
			}
		}
		failed <- scanner.Err()
	}()

	var pending sync.WaitGroup
	for {
		select {
		case <-ctx.Done():
			return nil
		case line, open := <-lines:
			if !open {
				pending.Wait()
				if err := <-failed; err != nil {
					return fmt.Errorf("read from the assistant: %w", err)
				}
				return nil
			}
			b.accept(ctx, line, &pending)
		}
	}
}

// accept starts one message on its way, without waiting for it: an assistant
// asks several things at once, and may take one back.
func (b *bridge) accept(ctx context.Context, line []byte, pending *sync.WaitGroup) {
	var message rpcMessage
	if err := json.Unmarshal(line, &message); err != nil {
		code, text := -32700, "this is not JSON"
		if json.Valid(line) {
			code, text = -32600, "a message must be one JSON object"
		}
		b.reply(json.RawMessage("null"), "error", map[string]any{"code": code, "message": text})
		return
	}
	var params rpcParams
	_ = json.Unmarshal(message.Params, &params)
	if message.Method == "notifications/cancelled" {
		// The server keeps nothing between messages. Dropping the request is how
		// it learns that nobody is waiting.
		b.mu.Lock()
		stop := b.calls[string(params.RequestID)]
		b.mu.Unlock()
		if stop != nil {
			stop()
		}
		return
	}
	ctx, stop := context.WithCancel(ctx)
	id := string(message.ID)
	if message.isCall() {
		b.mu.Lock()
		b.calls[id] = stop
		b.mu.Unlock()
	}
	pending.Add(1)
	go func() {
		defer pending.Done()
		defer stop()
		select {
		case b.slots <- struct{}{}:
			b.pass(ctx, line, message, params)
			<-b.slots
		case <-ctx.Done():
		}
		if message.isCall() {
			b.mu.Lock()
			delete(b.calls, id)
			b.mu.Unlock()
		}
	}()
}

func (m rpcMessage) isCall() bool {
	return m.Method != "" && len(m.ID) > 0 && string(m.ID) != "null"
}

// pass sends one message and writes what came back.
func (b *bridge) pass(ctx context.Context, line []byte, message rpcMessage, params rpcParams) {
	status, body, err := b.post(ctx, line, b.headers(message, params))
	if ctx.Err() != nil {
		return // taken back, or the assistant is gone: no answer is wanted
	}
	if err == nil && !message.isCall() {
		if status >= 300 {
			err = errors.New(refusal(status, body))
		}
	} else if err == nil {
		var answer struct {
			JSONRPC string `json:"jsonrpc"`
			Result  struct {
				ProtocolVersion string `json:"protocolVersion"`
			} `json:"result"`
		}
		if decodeErr := json.Unmarshal(body, &answer); answer.JSONRPC != "" {
			if message.Method == "initialize" && decodeErr == nil {
				b.mu.Lock()
				b.protocol = answer.Result.ProtocolVersion
				b.mu.Unlock()
			}
			b.write(body)
			return
		}
		err = errors.New(refusal(status, body))
	}
	if err == nil {
		return
	}
	b.out.Lock()
	fmt.Fprintf(b.app.stderr, "kubemg: %s: %v\n", message.Method, err)
	b.out.Unlock()
	if message.isCall() {
		b.fail(message, params, err)
	}
}

// headers repeats in the HTTP request what the protocol wants readable without
// opening the body.
func (b *bridge) headers(message rpcMessage, params rpcParams) http.Header {
	header := http.Header{}
	version := params.Meta.ProtocolVersion
	if version == "" && message.Method != "initialize" {
		b.mu.Lock()
		version = b.protocol
		b.mu.Unlock()
	}
	if version != "" {
		header.Set("Mcp-Protocol-Version", headerValue(version))
	}
	if message.Method != "" {
		header.Set("Mcp-Method", headerValue(message.Method))
	}
	switch message.Method {
	case "tools/call", "prompts/get":
		header.Set("Mcp-Name", headerValue(params.Name))
	case "resources/read":
		header.Set("Mcp-Name", headerValue(params.URI))
	}
	return header
}

// headerValue writes a value a header cannot hold the way the protocol does.
func headerValue(value string) string {
	plain := strings.TrimSpace(value) == value && !strings.HasPrefix(value, "=?base64?")
	for _, r := range value {
		plain = plain && r >= 0x20 && r < 0x7f
	}
	if plain {
		return value
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(value)) + "?="
}

// post sends a message with a live token, and once more with a new one when the
// server refuses it: a session can end and be replaced while this runs.
func (b *bridge) post(ctx context.Context, line []byte, header http.Header) (int, []byte, error) {
	refused := ""
	for {
		c, token, err := b.credential(ctx, refused)
		if err != nil {
			return 0, nil, err
		}
		status, body, err := c.PostMCP(ctx, token, header, line)
		if err != nil || status != http.StatusUnauthorized {
			return status, body, err
		}
		if b.machine != "" {
			return 0, nil, fmt.Errorf("the server refused KUBEMG_TOKEN: %s", refusal(status, body))
		}
		if refused != "" {
			return 0, nil, errors.New(refusal(status, body))
		}
		refused = token
	}
}

// credential is the client and token to send with: the machine token, or one
// minted from the session on disk and kept until a minute before it ends.
func (b *bridge) credential(ctx context.Context, refused string) (*client.Client, string, error) {
	b.minting.Lock()
	defer b.minting.Unlock()
	if b.client != nil && b.token != refused &&
		(b.machine != "" || b.expiresAt.Sub(b.app.now()) > refreshAhead) {
		return b.client, b.token, nil
	}
	b.client = nil
	server, err := b.app.resolveServer(b.server)
	if err != nil {
		return nil, "", err
	}
	if b.machine != "" {
		c, err := b.app.newClient(server, b.caPEM)
		if err != nil {
			return nil, "", err
		}
		b.client, b.token = c, b.machine
		return c, b.token, nil
	}
	session, c, err := b.app.session(server)
	if err != nil {
		return nil, "", err
	}
	minted, err := c.MCPToken(ctx, session.RefreshToken)
	if err != nil {
		return nil, "", b.app.explain(server, err)
	}
	b.client, b.token, b.expiresAt = c, minted.Token, minted.ExpiresAt
	return c, b.token, nil
}

// refusal is the server's own sentence, or its status when it gave none.
func refusal(status int, body []byte) string {
	var said struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &said) == nil && said.Error != "" {
		return said.Error
	}
	return fmt.Sprintf("the server answered %d", status)
}

// fail answers a call that could not be made. For a tool it is the tool's own
// answer, which the assistant reads and can repeat; a protocol error would stop
// at the client.
func (b *bridge) fail(message rpcMessage, params rpcParams, err error) {
	text := "KubeMG could not be asked: " + err.Error()
	if errors.Is(err, client.ErrStream) {
		b.reply(message.ID, "error", map[string]any{"code": -32601, "message": "this is not available through kubemg mcp"})
		return
	}
	if message.Method != "tools/call" {
		b.reply(message.ID, "error", map[string]any{"code": -32000, "message": text})
		return
	}
	result := map[string]any{"isError": true, "content": []map[string]string{{"type": "text", "text": text}}}
	if params.Meta.ProtocolVersion >= statelessProtocol {
		result["resultType"] = "complete"
	}
	b.reply(message.ID, "result", result)
}

func (b *bridge) reply(id json.RawMessage, field string, value any) {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, field: value})
	if err == nil {
		b.write(body)
	}
}

// write puts one message on one line.
func (b *bridge) write(body []byte) {
	var line bytes.Buffer
	if json.Compact(&line, body) != nil {
		return
	}
	line.WriteByte('\n')
	b.out.Lock()
	defer b.out.Unlock()
	_, _ = b.app.stdout.Write(line.Bytes())
}
