package aimodel

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// openAI speaks Chat Completions, the one protocol every other server has. It
// is written out rather than taken from a library: the request is a dozen
// fields, and what matters is being forgiving about the servers that are only
// nearly compatible.
type openAI struct {
	client *Client
	// oldLimit is set once the server has refused the current name of the
	// output limit.
	oldLimit bool
}

type chatMessage struct {
	Role string `json:"role"`
	// Content is null on an answer that was only calls, and some servers insist
	// on seeing that.
	Content    *string    `json:"content"`
	ToolCalls  []chatCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

type chatCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type chatTool struct {
	Type     string `json:"type"`
	Function struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		Parameters  map[string]any `json:"parameters"`
	} `json:"function"`
}

type chatRequest struct {
	Model         string          `json:"model"`
	Messages      []chatMessage   `json:"messages"`
	Tools         []chatTool      `json:"tools,omitempty"`
	MaxCompletion int             `json:"max_completion_tokens,omitempty"`
	MaxTokens     int             `json:"max_tokens,omitempty"`
	Stream        bool            `json:"stream"`
	StreamOptions map[string]bool `json:"stream_options"`
}

type chatChunk struct {
	Choices []struct {
		Delta struct {
			Content   string `json:"content"`
			Refusal   string `json:"refusal"`
			ToolCalls []struct {
				Index    *int   `json:"index"`
				ID       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"delta"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens     int64 `json:"prompt_tokens"`
		CompletionTokens int64 `json:"completion_tokens"`
	} `json:"usage"`
	Error json.RawMessage `json:"error"`
}

func (o *openAI) ask(ctx context.Context, request Request, onText func(string)) (Reply, error) {
	reply, err := o.stream(ctx, request, onText)
	var refused *Error
	if !o.oldLimit && errors.As(err, &refused) && refused.Status/100 == 4 &&
		strings.Contains(refused.Message, "max_completion_tokens") {
		o.oldLimit = true
		return o.stream(ctx, request, onText)
	}
	return reply, err
}

func (o *openAI) body(request Request) chatRequest {
	body := chatRequest{
		Model:         o.client.config.Model,
		Stream:        true,
		StreamOptions: map[string]bool{"include_usage": true},
	}
	if o.oldLimit {
		body.MaxTokens = request.MaxOutput
	} else {
		body.MaxCompletion = request.MaxOutput
	}
	say := func(role, text string) {
		body.Messages = append(body.Messages, chatMessage{Role: role, Content: &text})
	}
	if request.System != "" {
		say("system", request.System)
	}
	for _, tool := range request.Tools {
		entry := chatTool{Type: "function"}
		entry.Function.Name, entry.Function.Description = tool.Name, tool.Description
		entry.Function.Parameters = tool.Schema
		body.Tools = append(body.Tools, entry)
	}
	for _, turn := range request.Turns {
		switch {
		case turn.answer != nil:
			if message, ok := turn.answer.(chatMessage); ok {
				body.Messages = append(body.Messages, message)
			}
		case turn.said != "":
			say("assistant", turn.said)
		case turn.results != nil:
			for _, result := range turn.results {
				text := result.Text
				if result.Failed {
					// The protocol has no mark for it.
					text = "Error: " + text
				}
				body.Messages = append(body.Messages, chatMessage{Role: "tool", ToolCallID: result.CallID, Content: &text})
			}
		default:
			say("user", turn.question)
		}
	}
	return body
}

func (o *openAI) stream(ctx context.Context, request Request, onText func(string)) (Reply, error) {
	payload, err := json.Marshal(o.body(request))
	if err != nil {
		return Reply{}, err
	}
	post, err := http.NewRequestWithContext(ctx, http.MethodPost,
		o.client.config.BaseURL+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return Reply{}, err
	}
	post.Header.Set("Content-Type", "application/json")
	post.Header.Set("Accept", "text/event-stream")
	if o.client.config.Key != "" {
		post.Header.Set("Authorization", "Bearer "+o.client.config.Key)
	}
	response, err := o.client.http.Do(post)
	if err != nil {
		return Reply{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		words, _ := io.ReadAll(io.LimitReader(response.Body, 64<<10))
		return Reply{}, &Error{Status: response.StatusCode, Message: errorWords(words),
			retryAfter: retryAfter(response.Header)}
	}
	if kind := response.Header.Get("Content-Type"); strings.HasPrefix(kind, "text/html") {
		return Reply{}, &Error{Message: "that address answers with a web page, not a model; check the end of the address"}
	}

	var (
		answer   chatAnswer
		finished bool
	)
	lines := bufio.NewScanner(response.Body)
	lines.Buffer(nil, 4<<20)
	for lines.Scan() {
		data, ok := strings.CutPrefix(lines.Text(), "data:")
		if !ok {
			continue
		}
		data = strings.TrimSpace(data)
		if data == "[DONE]" {
			finished = true
			break
		}
		if data == "" {
			continue
		}
		var chunk chatChunk
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			return Reply{}, &Error{Message: "the answer could not be read: " + short(data)}
		}
		if len(chunk.Error) > 0 && string(chunk.Error) != "null" {
			return Reply{}, &Error{Message: errorWords([]byte(data))}
		}
		answer.add(chunk, onText)
	}
	if err := lines.Err(); err != nil {
		if ctx.Err() != nil {
			return Reply{}, ctx.Err()
		}
		return Reply{}, ErrCutOff
	}
	// Either end will do: some servers leave out the closing line, and a few the
	// reason.
	if answer.finish == "" && !finished {
		return Reply{}, ErrCutOff
	}
	if answer.finish == "" && answer.text.Len() == 0 && len(answer.calls) == 0 {
		return Reply{}, &Error{Message: "the model answered with nothing"}
	}
	return answer.reply(len(request.Turns)), nil
}

// chatAnswer puts an answer back together from its pieces.
type chatAnswer struct {
	text    strings.Builder
	refusal strings.Builder
	calls   []chatCall
	// at maps a server's index for a call to its place in calls.
	at     map[int]int
	finish string
	usage  Usage
}

func (a *chatAnswer) add(chunk chatChunk, onText func(string)) {
	if chunk.Usage != nil {
		a.usage = Usage{Input: chunk.Usage.PromptTokens, Output: chunk.Usage.CompletionTokens}
	}
	if len(chunk.Choices) == 0 {
		return
	}
	choice := chunk.Choices[0]
	a.text.WriteString(choice.Delta.Content)
	onText(choice.Delta.Content)
	a.refusal.WriteString(choice.Delta.Refusal)
	for _, piece := range choice.Delta.ToolCalls {
		index := len(a.calls)
		if piece.Index != nil {
			index = *piece.Index
		}
		place, known := a.at[index]
		// Some servers send several whole calls under one index, told apart only
		// by their ids.
		if !known || (piece.ID != "" && a.calls[place].ID != "" && a.calls[place].ID != piece.ID) {
			place = len(a.calls)
			a.calls = append(a.calls, chatCall{Type: "function"})
			if a.at == nil {
				a.at = map[int]int{}
			}
			a.at[index] = place
		}
		call := &a.calls[place]
		if piece.ID != "" {
			call.ID = piece.ID
		}
		if piece.Function.Name != "" {
			call.Function.Name = piece.Function.Name
		}
		call.Function.Arguments += piece.Function.Arguments
	}
	if choice.FinishReason != "" {
		a.finish = choice.FinishReason
	}
}

// reply finishes the answer. turn numbers the calls of a server that does not.
func (a *chatAnswer) reply(turn int) Reply {
	reply := Reply{Text: a.text.String(), Usage: a.usage, Stop: StopDone}
	switch {
	case a.refusal.Len() > 0 || a.finish == "content_filter":
		reply.Stop, reply.Refusal = StopRefused, a.refusal.String()
		return reply
	case a.finish == "length":
		reply.Stop = StopLength
		return reply
	case len(a.calls) > 0:
		// Whatever reason was given: several servers say "stop" here.
		reply.Stop = StopTools
	}
	message := chatMessage{Role: "assistant", ToolCalls: a.calls}
	if reply.Text != "" || len(a.calls) == 0 {
		message.Content = &reply.Text
	}
	for i := range a.calls {
		call := &a.calls[i]
		if call.ID == "" {
			call.ID = fmt.Sprintf("call_%d_%d", turn, i+1)
		}
		if strings.TrimSpace(call.Function.Arguments) == "" {
			call.Function.Arguments = "{}"
		}
		reply.Calls = append(reply.Calls, Call{
			ID: call.ID, Name: call.Function.Name, Arguments: []byte(call.Function.Arguments),
		})
	}
	reply.Turn = Turn{answer: message}
	return reply
}

// errorWords finds the sentence in an error body, whichever of the usual shapes
// it has, or gives the body back.
func errorWords(body []byte) string {
	var shape struct {
		Error   json.RawMessage `json:"error"`
		Message string          `json:"message"`
		Detail  json.RawMessage `json:"detail"`
	}
	if json.Unmarshal(body, &shape) != nil {
		return string(body)
	}
	for _, raw := range []json.RawMessage{shape.Error, shape.Detail} {
		var text string
		if json.Unmarshal(raw, &text) == nil && text != "" {
			return text
		}
		var nested struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &nested) == nil && nested.Message != "" {
			return nested.Message
		}
	}
	if shape.Message != "" {
		return shape.Message
	}
	return string(body)
}
