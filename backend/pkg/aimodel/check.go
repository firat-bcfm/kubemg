package aimodel

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// checkTool is what Check asks the model to call. It reads nothing.
var checkTool = Tool{
	Name:        "connection_check",
	Description: "Reports whether the connection to KubeMG works.",
	Schema: map[string]any{
		"type": "object",
		"properties": map[string]any{
			"word": map[string]any{"type": "string", "description": "The word you were asked to pass on."},
		},
		"required":             []string{"word"},
		"additionalProperties": false,
	},
}

const (
	checkQuestion = `This is a connection test. Call the tool connection_check with word set to "ready". When it has answered, say in one short sentence what it said.`
	// checkOutput leaves room for a model that thinks first.
	checkOutput = 4096
)

// Check proves the model can do the one thing Investigate needs: call a tool
// and go on from its answer. A greeting would pass for a model that cannot, and
// many small ones cannot. It returns what the model said at the end.
func (c *Client) Check(ctx context.Context) (string, error) {
	request := Request{Tools: []Tool{checkTool}, Turns: []Turn{Question(checkQuestion)}, MaxOutput: checkOutput}
	first, err := c.Ask(ctx, request, nil)
	if err != nil {
		return "", err
	}
	if err := unfinished(first); err != nil {
		return "", err
	}
	if len(first.Calls) == 0 {
		said := ""
		if text := strings.TrimSpace(first.Text); text != "" {
			said = ` It said: "` + short(text) + `"`
		}
		return "", errors.New("the model answered without calling the tool it was asked to call, so it cannot read a cluster. Pick a model that supports tool calling." + said)
	}

	results := make([]ToolResult, 0, len(first.Calls))
	for _, call := range first.Calls {
		results = append(results, ToolResult{CallID: call.ID, Text: "The connection works.", Failed: call.Name != checkTool.Name})
	}
	request.Turns = append(request.Turns, first.Turn, Results(results))
	second, err := c.Ask(ctx, request, nil)
	if err != nil {
		return "", fmt.Errorf("the model called the tool, but did not accept its answer: %w", err)
	}
	if err := unfinished(second); err != nil {
		return "", err
	}
	return short(second.Text), nil
}

func unfinished(reply Reply) error {
	switch reply.Stop {
	case StopLength:
		return fmt.Errorf("the model used up %d tokens before it finished a one-line test", checkOutput)
	case StopRefused:
		reason := reply.Refusal
		if reason == "" {
			reason = "no reason given"
		}
		return errors.New("the provider declined to answer: " + short(reason))
	}
	return nil
}
