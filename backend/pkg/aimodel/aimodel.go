// Package aimodel talks to the one language model an administrator connected.
//
// It speaks two wire protocols, Anthropic Messages and OpenAI Chat Completions,
// because every provider worth connecting serves one of them: a provider is a
// base address, a key and a model name, never an integration of its own.
//
// A conversation is append-only. What the model answered is kept exactly as it
// arrived and is sent back unchanged: current Claude models tie their thinking
// to the conversation that produced it and refuse an edited one.
package aimodel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// The protocols an address may speak.
const (
	ProtocolAnthropic = "anthropic"
	ProtocolOpenAI    = "openai"
)

// Config is where the model is and how it is reached.
type Config struct {
	Protocol string
	// BaseURL is what the protocol's own path is added to: see NormalizeURL.
	BaseURL string
	Model   string
	// Key may be empty: a model served inside the network often asks for none.
	Key string
	// CABundle, when set, replaces the system's roots.
	CABundle string
	// AllowHTTP permits plain http to somewhere other than this host.
	AllowHTTP bool
}

// ErrPlainHTTP refuses an address that would carry the key and the cluster's
// logs unencrypted, until an administrator says that is intended.
var ErrPlainHTTP = errors.New("this address is plain http, so the key and everything sent to the model would cross the network unencrypted")

// NormalizeURL reduces what an administrator pasted to the base address.
// Providers show the full request address, so the protocol's own path is taken
// off the end rather than asked twice.
func NormalizeURL(protocol, raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", errors.New("the address must start with https:// or http://, for example https://api.anthropic.com")
	}
	if u.User != nil {
		return "", errors.New("leave the login out of the address; the key has a field of its own")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("leave out everything after the ? in the address; an Azure OpenAI address ends in /openai/v1")
	}
	path := strings.TrimRight(u.Path, "/")
	if protocol == ProtocolAnthropic {
		path = strings.TrimSuffix(path, "/messages")
		path = strings.TrimSuffix(path, "/v1")
	} else {
		path = strings.TrimSuffix(path, "/chat/completions")
	}
	u.Path, u.RawPath = strings.TrimRight(path, "/"), ""
	return u.String(), nil
}

// Validate checks everything that can be checked without dialling.
func (c Config) Validate() error {
	if c.Protocol != ProtocolAnthropic && c.Protocol != ProtocolOpenAI {
		return errors.New("protocol must be anthropic or openai")
	}
	if strings.TrimSpace(c.Model) == "" {
		return errors.New("name the model, or the deployment it runs under")
	}
	normal, err := NormalizeURL(c.Protocol, c.BaseURL)
	if err != nil {
		return err
	}
	if strings.ContainsFunc(c.Key, func(r rune) bool { return r < ' ' || r > '~' }) {
		return errors.New("the key has a character no key has; copy it again")
	}
	if u, _ := url.Parse(normal); u.Scheme == "http" && !c.AllowHTTP && !isLoopback(u.Hostname()) {
		return ErrPlainHTTP
	}
	_, err = c.tlsConfig()
	return err
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c Config) tlsConfig() (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	bundle := strings.TrimSpace(c.CABundle)
	if bundle == "" {
		return config, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(bundle)) {
		// Never the system roots instead: whoever named a private CA would get a
		// connection that trusts everybody else's.
		return nil, errors.New("the CA bundle contains no certificate")
	}
	config.RootCAs = pool
	return config, nil
}

// Host is where questions go, for saying so.
func (c Config) Host() string {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return ""
	}
	return u.Host
}

// Tool is something the model may ask for. Schema is its arguments as JSON
// Schema.
type Tool struct {
	Name        string
	Description string
	Schema      map[string]any
}

// Call is the model asking for a tool. Arguments are as it wrote them, which
// may not be JSON at all; whoever runs the tool checks them.
type Call struct {
	ID        string
	Name      string
	Arguments []byte
}

// ToolResult answers one Call.
type ToolResult struct {
	CallID string
	Text   string
	Failed bool
}

// Turn is one step of a conversation. Make one with Question, Said or Results,
// or take a Reply's.
type Turn struct {
	question string
	results  []ToolResult
	// answer is the model's own message as its protocol sends it back.
	answer any
	said   string
}

// Question is the person speaking.
func Question(text string) Turn { return Turn{question: text} }

// Said is an earlier answer carried over as text alone, without the thinking
// and the calls behind it.
func Said(text string) Turn { return Turn{said: text} }

// Results answers every call of the reply before it, in one turn.
func Results(results []ToolResult) Turn { return Turn{results: results} }

// Request is one call to the model.
type Request struct {
	System string
	Tools  []Tool
	Turns  []Turn
	// MaxOutput bounds what it may write, thinking included.
	MaxOutput int
}

// Stop is why the model stopped.
type Stop string

const (
	// StopDone is a finished answer.
	StopDone Stop = "done"
	// StopTools waits for the results of Reply.Calls.
	StopTools Stop = "tools"
	// StopLength ran out of room. Its calls may be cut short and are not given.
	StopLength Stop = "length"
	// StopRefused is the provider declining to answer.
	StopRefused Stop = "refused"
)

// Usage is what the provider counted, zero where it did not say.
type Usage struct {
	Input  int64
	Output int64
}

// Reply is one finished answer.
type Reply struct {
	Turn  Turn
	Text  string
	Calls []Call
	Stop  Stop
	// Refusal is the provider's reason, when it gave one.
	Refusal string
	Usage   Usage
}

// Error is a provider that did not answer, in its own words.
type Error struct {
	Status     int
	Message    string
	retryAfter time.Duration
}

func (e *Error) Error() string {
	if e.Status < 400 {
		return e.Message
	}
	return fmt.Sprintf("the model's address answered %d: %s", e.Status, e.Message)
}

// ErrCutOff is an answer that stopped arriving before it ended.
var ErrCutOff = errors.New("the model's answer was cut off before it ended")

// Client asks one model. It serves one conversation at a time: what it learns
// about the address on the way is kept without a lock.
type Client struct {
	config Config
	http   *http.Client
	ask    func(ctx context.Context, request Request, onText func(string)) (Reply, error)
}

// New builds a client for a configuration that passes Validate.
func New(config Config) (*Client, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	config.BaseURL, _ = NormalizeURL(config.Protocol, config.BaseURL)
	config.Model = strings.TrimSpace(config.Model)
	trust, err := config.tlsConfig()
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = trust
	client := &Client{config: config, http: &http.Client{
		Transport: boundedTransport{transport},
		// A redirect would take the key, and the question with it, to an address
		// nobody entered.
		CheckRedirect: func(next *http.Request, _ []*http.Request) error {
			return fmt.Errorf("it redirects to %s://%s; enter that address instead", next.URL.Scheme, next.URL.Host)
		},
	}}
	if config.Protocol == ProtocolAnthropic {
		client.ask = newAnthropic(client).ask
	} else {
		client.ask = (&openAI{client: client}).ask
	}
	return client, nil
}

// Close lets go of the connections.
func (c *Client) Close() { c.http.CloseIdleConnections() }

// CloseIdleConnections is what http.Client looks for on its transport.
func (t boundedTransport) CloseIdleConnections() { t.next.CloseIdleConnections() }

const (
	maxAttempts = 3
	// maxRetryWait is the longest a person is kept waiting on a busy provider.
	maxRetryWait = 10 * time.Second
	// maxReplyBytes bounds one answer on the wire, whatever the provider does
	// with the limit it was given.
	maxReplyBytes = 16 << 20
)

// Ask sends the conversation and reads the answer, handing its text to onText
// as it arrives. A busy provider is asked again, but never once text has been
// handed over: the person would read it twice.
func (c *Client) Ask(ctx context.Context, request Request, onText func(string)) (Reply, error) {
	begun := false
	emit := func(text string) {
		if text == "" {
			return
		}
		begun = true
		if onText != nil {
			onText(text)
		}
	}
	for attempt := 1; ; attempt++ {
		reply, err := c.ask(ctx, request, emit)
		if err == nil {
			return reply, nil
		}
		if ctx.Err() != nil {
			return Reply{}, ctx.Err()
		}
		wait, again := retryWait(err, attempt)
		if begun || attempt == maxAttempts || !again {
			return Reply{}, c.clean(err)
		}
		select {
		case <-ctx.Done():
			return Reply{}, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// retryWait says whether the same question may be answered in a moment.
func retryWait(err error, attempt int) (time.Duration, bool) {
	var refused *Error
	if !errors.As(err, &refused) {
		return 0, false
	}
	switch refused.Status {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout, 529:
	default:
		return 0, false
	}
	wait := time.Duration(attempt) * 500 * time.Millisecond
	if refused.retryAfter > 0 {
		wait = refused.retryAfter
	}
	return wait, wait <= maxRetryWait
}

// clean rewrites an error for a person: the key never in it, and a connection
// that failed described by its host and its reason.
func (c *Client) clean(err error) error {
	var refused *Error
	if errors.As(err, &refused) {
		message := refused.Message
		// A server that wants no key is often given one letter, and taking that out
		// would garble the sentence.
		if len(c.config.Key) >= 8 {
			message = strings.ReplaceAll(message, c.config.Key, "[key]")
		}
		return &Error{Status: refused.Status, Message: short(message), retryAfter: refused.retryAfter}
	}
	if errors.Is(err, ErrCutOff) {
		return err
	}
	var dial *url.Error
	if errors.As(err, &dial) {
		return fmt.Errorf("could not reach %s: %w", c.config.Host(), dial.Err)
	}
	return fmt.Errorf("could not read the answer from %s: %w", c.config.Host(), err)
}

const maxMessage = 600

// short bounds a provider's words: an address that is not a model's answers
// with a page.
func short(message string) string {
	message = strings.Join(strings.Fields(strings.ToValidUTF8(message, "")), " ")
	if message == "" {
		return "no reason given"
	}
	if len(message) <= maxMessage {
		return message
	}
	cut := maxMessage
	for cut > 0 && !utf8.RuneStart(message[cut]) {
		cut--
	}
	return message[:cut] + "…"
}

// boundedTransport cuts an answer that will not end.
type boundedTransport struct{ next *http.Transport }

func (t boundedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.next.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	response.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(response.Body, maxReplyBytes), response.Body}
	return response, nil
}

func retryAfter(header http.Header) time.Duration {
	value := strings.TrimSpace(header.Get("Retry-After"))
	if value == "" {
		return 0
	}
	if seconds, err := time.ParseDuration(value + "s"); err == nil {
		return max(seconds, 0)
	}
	if at, err := http.ParseTime(value); err == nil {
		return max(time.Until(at), 0)
	}
	return 0
}
