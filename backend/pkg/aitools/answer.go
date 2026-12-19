package aitools

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// maxAnswer bounds one answer in bytes. Claude Code warns above 10,000 tokens
// and cuts above 25,000; JSON runs near three bytes a token, so this is about
// two thirds of the first number.
const maxAnswer = 20_000

// render turns a tool's answer into what the assistant reads: scrubbed, pruned,
// cut to maxAnswer, compact JSON.
func render(value any) (string, error) {
	tree, err := treeOf(value)
	if err != nil {
		return "", err
	}
	root, ok := scrubTree(tree).(map[string]any)
	if !ok {
		return "", fmt.Errorf("a tool answered with something other than an object")
	}
	for key, held := range root {
		if held = prune(held); held == nil || held == "" {
			delete(root, key)
		} else {
			root[key] = held
		}
	}
	fit(root, maxAnswer)
	text := encode(root)
	if len(text) > 2*maxAnswer {
		// Nothing left that can be cut and still mean something.
		return "", &readError{status: http.StatusRequestEntityTooLarge, by: RefusedByKubeMG,
			message: "the answer is too large to send; ask for less, by namespace or by name"}
	}
	return text, nil
}

// treeOf makes sure an answer is the plain maps and slices the rest walks, and
// that nothing in it is shared with whatever the tool read it from.
func treeOf(value any) (any, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var tree any
	return tree, decoder.Decode(&tree)
}

func encode(value any) string {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	// The reader is a model, not a page: `<none>` stays `<none>`.
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return ""
	}
	return strings.TrimRight(out.String(), "\n")
}

// prune drops what says nothing: null, "" and empty collections below the top
// level, where an empty list is itself the answer. False and zero stay - "not
// ready" and "no replicas" are the two things most often being looked for.
func prune(value any) any {
	switch value := value.(type) {
	case map[string]any:
		for key, held := range value {
			if held = prune(held); empty(held) {
				delete(value, key)
			} else {
				value[key] = held
			}
		}
	case []any:
		for i := range value {
			value[i] = prune(value[i])
		}
	}
	return value
}

func empty(value any) bool {
	switch value := value.(type) {
	case nil:
		return true
	case string:
		return value == ""
	case []any:
		return len(value) == 0
	case map[string]any:
		return len(value) == 0
	}
	return false
}

// without deletes keys wherever they appear in a decoded answer.
func without(value any, keys ...string) any {
	switch value := value.(type) {
	case map[string]any:
		for _, key := range keys {
			delete(value, key)
		}
		for _, held := range value {
			without(held, keys...)
		}
	case []any:
		for _, held := range value {
			without(held, keys...)
		}
	}
	return value
}

// minText is the shortest a long string is cut to.
const minText = 400

// fit cuts an answer down to budget without ever breaking its structure: the
// largest list loses rows from its end, and says how many, until the whole fits;
// when no list can give more, the longest text is cut. Whatever was cut,
// `truncated` is set beside it - a short list that looks complete is the one
// mistake an assistant cannot notice.
func fit(root map[string]any, budget int) {
	for range 200 {
		excess := sizeOf(root) - budget
		if excess <= 0 {
			return
		}
		cut := largest(root, nil)
		if cut == nil {
			return
		}
		root["truncated"] = true
		// The marks this leaves behind take room too.
		cut.shrink(excess + 64)
	}
}

// cuttable is one value of one object that can be made smaller.
type cuttable struct {
	parent map[string]any
	key    string
	size   int
}

func largest(value any, best *cuttable) *cuttable {
	switch value := value.(type) {
	case map[string]any:
		for key, held := range value {
			size := 0
			switch held := held.(type) {
			case []any:
				if len(held) > 1 {
					size = sizeOf(held)
				}
			case string:
				if len(held) > minText+len(cutMark) {
					size = sizeOf(held)
				}
			}
			// The key breaks a tie, so one answer is always cut the same way.
			if size > 0 && (best == nil || size > best.size || (size == best.size && key < best.key)) {
				best = &cuttable{parent: value, key: key, size: size}
			}
			best = largest(held, best)
		}
	case []any:
		for _, held := range value {
			best = largest(held, best)
		}
	}
	return best
}

const cutMark = " … [cut here]"

func (c *cuttable) shrink(excess int) {
	switch held := c.parent[c.key].(type) {
	case []any:
		keep, dropped := len(held), 0
		for keep > 1 && dropped < excess {
			keep--
			dropped += sizeOf(held[keep]) + 1
		}
		note := c.key + "_omitted"
		// The tool may have left rows out already, and the count is of both.
		c.parent[note] = number(c.parent[note]) + len(held) - keep
		c.parent[c.key] = held[:keep:keep]
	case string:
		held = strings.TrimSuffix(held, cutMark)
		// Escaping makes the encoded text longer than the string, so the cut is
		// scaled rather than subtracted.
		keep := len(held) * max(c.size-excess, 0) / c.size
		keep = min(max(keep, minText), len(held)-1)
		c.parent[c.key] = strings.ToValidUTF8(held[:keep], "") + cutMark
	}
}

// sizeOf is the encoded length of a decoded value.
func sizeOf(value any) int {
	switch value := value.(type) {
	case map[string]any:
		size := 2
		for key, held := range value {
			size += len(key) + 4 + sizeOf(held)
		}
		return size
	case []any:
		size := 2
		for _, held := range value {
			size += sizeOf(held) + 1
		}
		return size
	case string:
		size := len(value) + 2
		for i := range len(value) {
			if c := value[i]; c == '"' || c == '\\' || c == '\n' || c == '\t' || c == '\r' {
				size++
			} else if c < 0x20 {
				size += 5
			}
		}
		return size
	case json.Number:
		return len(value)
	case nil:
		return 4
	default:
		return len(fmt.Sprint(value))
	}
}
