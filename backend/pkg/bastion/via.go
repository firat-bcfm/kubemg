package bastion

import "context"

/*
 * What made a call on somebody's behalf.
 *
 * An assistant reads as the person who started it, so its rows carry that
 * person's name and role and would otherwise look exactly like their own work.
 * Via is the one field that separates them. It travels on the context for
 * RequestSource's reason: the row for a tool call is written in one place, but
 * the proxied reads beneath it are recorded wherever such reads always are, and
 * a field each of those sites had to remember would be missing from the first
 * one written after it.
 */

// The surfaces that act for a person. Empty is the person themselves, from the
// console, kubectl or the CLI.
const (
	// ViaMCP is an assistant connected through the MCP endpoint.
	ViaMCP = "mcp"
	// ViaConsoleAssistant is the console's own assistant.
	ViaConsoleAssistant = "console-assistant"
)

// ViaValues is the closed set, for the audit filter.
var ViaValues = []string{ViaMCP, ViaConsoleAssistant}

type viaKey struct{}

// WithVia marks everything recorded under this context as made through via.
func WithVia(ctx context.Context, via string) context.Context {
	if via == "" {
		return ctx
	}
	return context.WithValue(ctx, viaKey{}, via)
}

// ViaFrom reads the surface a call was made through, or "".
func ViaFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	via, _ := ctx.Value(viaKey{}).(string)
	return via
}
