package aimodel

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

// olderVersion is the API version Amazon Bedrock takes for the Claude models
// that came before the one the SDK sends.
const olderVersion = "2023-06-01"

type anthropicModel struct {
	client  anthropic.Client
	model   string
	bedrock bool
	// older is set once the address has only answered olderVersion.
	older bool
}

func newAnthropic(c *Client) *anthropicModel {
	options := []option.RequestOption{
		// The server's own environment has no say in which account is billed, or
		// where a question goes.
		option.WithoutEnvironmentDefaults(),
		option.WithBaseURL(c.config.BaseURL),
		option.WithHTTPClient(c.http),
		// Ask retries, for both protocols alike.
		option.WithMaxRetries(0),
	}
	if c.config.Key != "" {
		// The one header every address takes a key in. The SDK's own choice is a
		// bearer token, which Microsoft Foundry reads as a sign-in instead.
		options = append(options, option.WithHeader("X-Api-Key", c.config.Key))
	}
	return &anthropicModel{
		client:  anthropic.NewClient(options...),
		model:   c.config.Model,
		bedrock: isBedrock(c.config.BaseURL),
	}
}

func isBedrock(base string) bool {
	u, err := url.Parse(base)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return strings.HasPrefix(host, "bedrock-") &&
		(strings.HasSuffix(host, ".amazonaws.com") || strings.HasSuffix(host, ".amazonaws.com.cn") ||
			strings.HasSuffix(host, ".api.aws"))
}

func (a *anthropicModel) ask(ctx context.Context, request Request, onText func(string)) (Reply, error) {
	params := a.params(request)
	if a.older {
		return a.stream(ctx, params, onText, option.WithHeader("anthropic-version", olderVersion))
	}
	reply, err := a.stream(ctx, params, onText)
	var refused *Error
	if a.bedrock && errors.As(err, &refused) && refused.Status == http.StatusBadRequest {
		older, olderErr := a.stream(ctx, params, onText, option.WithHeader("anthropic-version", olderVersion))
		if olderErr == nil {
			a.older = true
			return older, nil
		}
	}
	return reply, err
}

// params carries no thinking, effort or sampling settings: each is refused by
// some Claude model, and every model has a sensible default.
func (a *anthropicModel) params(request Request) anthropic.MessageNewParams {
	params := anthropic.MessageNewParams{
		Model:     a.model,
		MaxTokens: int64(request.MaxOutput),
		Messages:  make([]anthropic.MessageParam, 0, len(request.Turns)),
	}
	for _, tool := range request.Tools {
		schema := anthropic.ToolInputSchemaParam{Properties: tool.Schema["properties"], ExtraFields: map[string]any{}}
		for name, value := range tool.Schema {
			switch name {
			case "type", "properties":
			case "required":
				schema.Required, _ = value.([]string)
			default:
				schema.ExtraFields[name] = value
			}
		}
		params.Tools = append(params.Tools, anthropic.ToolUnionParam{OfTool: &anthropic.ToolParam{
			Name: tool.Name, Description: anthropic.String(tool.Description), InputSchema: schema,
		}})
	}
	if request.System != "" {
		// The tools come before this in what is cached, so one mark covers both.
		params.System = []anthropic.TextBlockParam{{
			Text: request.System, CacheControl: anthropic.NewCacheControlEphemeralParam(),
		}}
	}
	for i, turn := range request.Turns {
		switch {
		case turn.answer != nil:
			if message, ok := turn.answer.(anthropic.MessageParam); ok {
				params.Messages = append(params.Messages, message)
			}
		case turn.said != "":
			params.Messages = append(params.Messages, anthropic.NewAssistantMessage(anthropic.NewTextBlock(turn.said)))
		case turn.results != nil:
			blocks := make([]anthropic.ContentBlockParamUnion, 0, len(turn.results))
			for _, result := range turn.results {
				blocks = append(blocks, anthropic.NewToolResultBlock(result.CallID, result.Text, result.Failed))
			}
			// Each round resends everything before it; the mark on the newest
			// results is what lets the next round read that at the cached price.
			if last := len(blocks) - 1; i == len(request.Turns)-1 && last >= 0 {
				blocks[last].OfToolResult.CacheControl = anthropic.NewCacheControlEphemeralParam()
			}
			params.Messages = append(params.Messages, anthropic.NewUserMessage(blocks...))
		default:
			params.Messages = append(params.Messages, anthropic.NewUserMessage(anthropic.NewTextBlock(turn.question)))
		}
	}
	return params
}

func (a *anthropicModel) stream(ctx context.Context, params anthropic.MessageNewParams, onText func(string),
	options ...option.RequestOption,
) (Reply, error) {
	stream := a.client.Messages.NewStreaming(ctx, params, options...)
	defer stream.Close()
	var message anthropic.Message
	ended := false
	for stream.Next() {
		event := stream.Current()
		if err := message.Accumulate(event); err != nil {
			return Reply{}, &Error{Message: "the answer could not be read: " + err.Error()}
		}
		switch event.Type {
		case "content_block_delta":
			if event.Delta.Type == "text_delta" {
				onText(event.Delta.Text)
			}
		case "message_stop":
			ended = true
		}
	}
	if err := stream.Err(); err != nil {
		return Reply{}, anthropicError(err)
	}
	if !ended {
		return Reply{}, ErrCutOff
	}

	reply := Reply{Usage: Usage{
		Input:  message.Usage.InputTokens + message.Usage.CacheCreationInputTokens + message.Usage.CacheReadInputTokens,
		Output: message.Usage.OutputTokens,
	}}
	var text strings.Builder
	for _, block := range message.Content {
		switch block.Type {
		case "text":
			text.WriteString(block.Text)
		case "tool_use":
			reply.Calls = append(reply.Calls, Call{ID: block.ID, Name: block.Name, Arguments: block.Input})
		}
	}
	reply.Text = text.String()
	switch message.StopReason {
	case anthropic.StopReasonToolUse:
		reply.Stop = StopTools
	case anthropic.StopReasonMaxTokens, anthropic.StopReasonModelContextWindowExceeded:
		reply.Stop, reply.Calls = StopLength, nil
	case anthropic.StopReasonRefusal:
		// What came before a refusal is incomplete and is not an answer.
		reply.Stop, reply.Calls, reply.Refusal = StopRefused, nil, message.StopDetails.Explanation
	default:
		reply.Stop = StopDone
	}
	reply.Turn = Turn{answer: message.ToParam()}
	return reply, nil
}

func anthropicError(err error) error {
	var api *anthropic.Error
	if !errors.As(err, &api) {
		return err
	}
	refused := &Error{Status: api.StatusCode, Message: api.Message}
	if refused.Message == "" {
		refused.Message = errorWords([]byte(api.RawJSON()))
	}
	if api.Response != nil {
		refused.retryAfter = retryAfter(api.Response.Header)
	}
	if api.StatusCode < 400 {
		// An error event in the middle of a stream arrives under the stream's 200.
		refused.Status = 0
		if api.Type() == "overloaded_error" {
			refused.Status = 529
		}
	}
	return refused
}
