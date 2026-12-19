package aitools

import (
	"regexp"
	"strings"
)

/*
 * Keeping credentials out of an answer.
 *
 * A Secret's values never reach this package: the routes behind it do not return
 * them. What can reach it is a credential somebody wrote where it does not
 * belong - an environment value in a Deployment, a connection string in a
 * ConfigMap, a token a program printed into its log. Those leave this server for
 * a model somewhere else, so they are looked for here.
 *
 * It is a best effort and the manual says so. It knows the shapes of common
 * tokens and the names people give credentials; a password in a sentence, or
 * under a name that does not say so, passes through. Where the two errors trade
 * off it prefers to remove too much: an assistant told "[removed by KubeMG]"
 * loses a word, and a credential sent out cannot be called back.
 */

const removed = "[removed by KubeMG]"

// credentialWord ends the name of something that holds a credential.
// DB_PASSWORD, clientSecret and AWS_SECRET_ACCESS_KEY do; secretName,
// TOKEN_URL and tokenExpirationSeconds do not.
const credentialWord = `(?:password|passwd|passphrase|[a-z0-9_]pwd|secret|token|credentials?|(?:api|access|secret|private|signing|encryption|account|license|master)[_.-]?key)`

var (
	credentialName = regexp.MustCompile(`(?i)^[\w./-]*` + credentialWord + `$`)

	// A private key, whole. One with no end - a log cut in the middle - takes the
	// rest of the text with it, and one with no beginning takes the lines before.
	privateKey     = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)`)
	privateKeyTail = regexp.MustCompile(`(?:[A-Za-z0-9+/=]{16,}(?:\s|\\n)+)+-----END [A-Z0-9 ]*PRIVATE KEY-----`)

	// knownTokens are credentials recognisable by their own shape, whatever
	// surrounds them.
	knownTokens = regexp.MustCompile(strings.Join([]string{
		`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`,                                  // AWS access key id
		`\bgh[pousr]_[A-Za-z0-9]{30,}`,                                   // GitHub
		`\bgithub_pat_[A-Za-z0-9_]{30,}`,                                 // GitHub, fine-grained
		`\bglpat-[A-Za-z0-9_-]{16,}`,                                     // GitLab
		`\bxox[abeoprs]-[A-Za-z0-9-]{10,}`,                               // Slack
		`\bhooks\.slack\.com/(?:services|workflows)/[A-Za-z0-9/_-]+`,     // Slack webhook
		`\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}`,                         // Stripe
		`\bsk-[A-Za-z0-9_-]{20,}`,                                        // Anthropic, OpenAI
		`\bAIza[A-Za-z0-9_-]{35}`,                                        // Google API key
		`\bya29\.[A-Za-z0-9_-]{20,}`,                                     // Google OAuth
		`\bhvs\.[A-Za-z0-9_-]{20,}`,                                      // Vault
		`\bnpm_[A-Za-z0-9]{30,}`,                                         // npm
		`\bdckr_pat_[A-Za-z0-9_-]{20,}`,                                  // Docker Hub
		`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}`,                   // SendGrid
		`\bkmg[a-z]?_[A-Za-z0-9_-]{16,}`,                                 // KubeMG's own
		`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?`, // JWT
	}, "|"))

	// scheme://user:password@host
	urlPassword = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@"']*):([^\s@/"']+)@`)

	// Authorization: Bearer …
	authHeader = regexp.MustCompile(`(?i)\b(bearer|basic)(\s+)([A-Za-z0-9._~+/=-]{12,})`)

	// NAME=value, in an environment dump, a command line or a URL's query.
	assignment = regexp.MustCompile(`(?i)([\w.-]*` + credentialWord + `)(["']?[ \t]?=[ \t]?)("[^"\n]*"|'[^'\n]*'|[^\s,;&"'}\]]+)`)

	// "name": "value", and the same inside a JSON string.
	jsonField        = regexp.MustCompile(`(?i)("[\w.-]*` + credentialWord + `"\s*:\s*")((?:[^"\\\n]|\\.)*)"`)
	jsonFieldEscaped = regexp.MustCompile(`(?i)(\\"[\w.-]*` + credentialWord + `\\"\s*:\s*\\")((?:[^"\\\n]|\\[^"])*)\\"`)

	// password: value anywhere in a line, and any other credential's name
	// followed by something long with a digit in it. "invalid token: expired"
	// is an explanation, and stays.
	passwordColon = regexp.MustCompile(`(?i)\b([\w.-]*(?:password|passwd|passphrase)["']?:[ \t]*)("[^"\n]*"|'[^'\n]*'|[^\s,;"'}\]]+)`)
	tokenColon    = regexp.MustCompile(`(?i)\b([\w.-]*` + credentialWord + `["']?:[ \t]*)([A-Za-z0-9+/_=.~-]{16,})`)

	// One line of YAML: indentation, a list dash, the key, the value.
	yamlLine = regexp.MustCompile(`^([ \t]*(?:- )*)["']?([\w./-]+)["']?:[ \t]+(\S.*)$`)
	yamlKey  = regexp.MustCompile(`^[ \t]*(?:- )*["']?[\w./-]+["']?:`)
)

// Scrub removes what looks like a credential from free text: a log, a manifest,
// an event's message.
func Scrub(text string) string {
	if len(text) < 6 {
		return text
	}
	text = privateKey.ReplaceAllString(text, removed)
	text = privateKeyTail.ReplaceAllString(text, removed)
	text = scrubYAML(text)
	text = knownTokens.ReplaceAllString(text, removed)
	text = urlPassword.ReplaceAllString(text, "${1}:"+removed+"@")
	text = replaceValue(authHeader, text, 3, func(value string) bool { return strings.ContainsAny(value, "0123456789") })
	text = replaceValue(jsonField, text, 2, holdsValue)
	text = replaceValue(jsonFieldEscaped, text, 2, holdsValue)
	text = replaceValue(assignment, text, 3, holdsValue)
	text = replaceValue(passwordColon, text, 2, holdsValue)
	text = replaceValue(tokenColon, text, 2, func(value string) bool {
		return holdsValue(value) && strings.ContainsAny(value, "0123456789")
	})
	return text
}

// replaceValue replaces one group of every match that remove agrees to.
func replaceValue(pattern *regexp.Regexp, text string, group int, remove func(string) bool) string {
	var out strings.Builder
	last := 0
	for _, at := range pattern.FindAllStringSubmatchIndex(text, -1) {
		start, end := at[2*group], at[2*group+1]
		if start < last || !remove(text[start:end]) {
			continue
		}
		out.WriteString(text[last:start])
		out.WriteString(removed)
		last = end
	}
	if last == 0 {
		return text
	}
	out.WriteString(text[last:])
	return out.String()
}

// holdsValue says whether what stands after a credential's name could be one. A
// reference to a value, a placeholder for one and a switch are not, and they are
// often the answer somebody is looking for.
func holdsValue(value string) bool {
	value = strings.Trim(strings.TrimSpace(value), `"'`)
	switch strings.ToLower(value) {
	case "", "true", "false", "null", "nil", "none", "~", "{}", "[]":
		return false
	}
	for _, prefix := range []string{"$(", "${", "{{", "<", "***", removed[:len("[removed")]} {
		if strings.HasPrefix(value, prefix) {
			return false
		}
	}
	return true
}

// scrubYAML handles the two shapes a manifest writes a credential in that a
// pattern over one line cannot: an environment entry, whose name and value are
// on different lines, and a block scalar, whose value is on the lines below.
func scrubYAML(text string) string {
	if !strings.Contains(text, ":") {
		return text
	}
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines))
	envColumn := -1 // column of the `name:` whose `value:` is a credential
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		match := yamlLine.FindStringSubmatch(line)
		if match == nil {
			if yamlKey.MatchString(line) {
				envColumn = -1
			}
			out = append(out, line)
			continue
		}
		column, key, value := len(match[1]), match[2], match[3]
		secret := credentialName.MatchString(key) || (key == "value" && column == envColumn)
		switch {
		case key == "name" && credentialName.MatchString(strings.Trim(value, `"'`)):
			envColumn = column
		case key != "value":
			envColumn = -1
		}
		if !secret || !holdsValue(value) {
			out = append(out, line)
			continue
		}
		out = append(out, line[:len(line)-len(value)]+removed)
		// The lines a block scalar or an open quote continues on are indented past
		// the key.
		for spansLines(value) && i+1 < len(lines) && strings.TrimSpace(lines[i+1]) != "" && indentation(lines[i+1]) > column {
			i++
		}
	}
	return strings.Join(out, "\n")
}

func spansLines(value string) bool {
	switch quote := value[0]; quote {
	case '|', '>':
		return true
	case '"', '\'':
		return len(value) == 1 || value[len(value)-1] != quote
	}
	return false
}

func indentation(line string) int { return len(line) - len(strings.TrimLeft(line, " \t")) }

// scrubTree applies Scrub to every string of a decoded answer, and removes a
// value whose own name says it is a credential.
func scrubTree(value any) any {
	switch value := value.(type) {
	case string:
		return Scrub(value)
	case []any:
		scrubFields(value)
		for i := range value {
			value[i] = scrubTree(value[i])
		}
	case map[string]any:
		// {name, value} is an environment entry, {path, value} a described field.
		for _, label := range []string{"name", "path"} {
			name, _ := value[label].(string)
			if held, ok := value["value"].(string); ok && credentialName.MatchString(name) && holdsValue(held) {
				value["value"] = removed
			}
		}
		for key, held := range value {
			if text, ok := held.(string); ok && credentialName.MatchString(key) && holdsValue(text) {
				value[key] = removed
				continue
			}
			value[key] = scrubTree(held)
		}
	}
	return value
}

// scrubFields handles an environment entry as describe writes it: one row of
// {path, value} pairs, where the entry's name is one pair and its value another.
func scrubFields(row []any) {
	field := func(item any, path string) (map[string]any, string, bool) {
		pair, ok := item.(map[string]any)
		if !ok || pair["path"] != path {
			return nil, "", false
		}
		text, ok := pair["value"].(string)
		return pair, text, ok
	}
	named := false
	for _, item := range row {
		if _, name, ok := field(item, "name"); ok && credentialName.MatchString(name) {
			named = true
		}
	}
	if !named {
		return
	}
	for _, item := range row {
		if pair, text, ok := field(item, "value"); ok && holdsValue(text) {
			pair["value"] = removed
		}
	}
}
