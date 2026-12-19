package bastion

import (
	"net/http"
	"strings"

	"github.com/kubemg/kubemg/backend/pkg/db"
)

// The gateway's own half of read-only mode.
//
// The grant is already lowered to view by the time a call gets here
// (db.EffectiveGrant), and the cluster's RBAC refuses a write from it. That is
// not enough by itself. RBAC adds up: a RoleBinding to the person
// (`kubemg:u:<name>`) still holds, and it may allow a write, or a Secret. So
// the gateway refuses by itself anything that is not a read, and any read of a
// Secret, before the cluster is asked.

// selfAccessReview is `kubectl auth can-i`: the one POST that only asks.
const selfAccessReview = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"

// notReads are the subresources that arrive as a GET and are not a read: each
// opens a channel into a container, a node or whatever a Service fronts.
var notReads = map[string]string{
	"exec":        "exec opens a session in a container",
	"attach":      "attach opens a session in a container",
	"portforward": "port-forward opens a connection into a pod",
	"proxy":       "a proxied request can change what it reaches",
}

// readOnlyRefusal names why a call may not be made on a grant that has been
// lowered to reading, or "" when it may. A grant with no limit on it is never
// refused here, which is what leaves KubeMG's own reads alone.
func readOnlyRefusal(grant db.UserClusterAccess, method, path string) string {
	if grant.ReadOnly == nil {
		return ""
	}
	why := notARead(method, path)
	if why == "" {
		return ""
	}
	return ReadOnlyNotice(grant.ReadOnly) + " KubeMG refused this call: " + why + "."
}

// notARead says what makes a call more than a read, or "" for a read.
func notARead(method, path string) string {
	bare, _, _ := strings.Cut(path, "?")
	switch method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost:
		if bare == selfAccessReview {
			return ""
		}
		fallthrough
	default:
		return method + " is not a read"
	}

	parsed, core := readTarget(bare)
	if why, refused := notReads[parsed.Subresource]; refused {
		return why
	}
	// The form the API server used before proxy became a subresource.
	if parsed.Resource == "proxy" {
		return notReads["proxy"]
	}
	if core && parsed.Resource == "secrets" {
		return "Secrets cannot be read"
	}
	return ""
}

// readTarget is ParsePath for this decision, with the older `/watch/` spelling
// of a watch (`/api/v1/watch/namespaces/<ns>/secrets`) read as the collection
// it watches. core reports the core group, the only one whose `secrets` are
// Kubernetes Secrets.
func readTarget(path string) (parsed APIPath, core bool) {
	segments := strings.Split(strings.Trim(path, "/"), "/")
	core = segments[0] == "api"
	// Where the group and version end: /api/<v> or /apis/<g>/<v>.
	root := 3
	if core {
		root = 2
	}
	if len(segments) > root && segments[root] == "watch" {
		path = "/" + strings.Join(append(segments[:root:root], segments[root+1:]...), "/")
	}
	return ParsePath(path), core
}

// ReadOnlyNotice is the sentence every read-only refusal starts with: which
// limit holds, when it ends, and who can end it. An assistant reads it, so it
// offers no way round.
func ReadOnlyNotice(limit *db.ReadOnlyLimit) string {
	if !limit.Mode {
		return "This credential is read-only, and it cannot be widened."
	}
	until := "until it is turned off"
	if limit.Until != nil {
		until = "until " + limit.Until.UTC().Format("2006-01-02 15:04 UTC")
	}
	return "Read-only mode is on for this account " + until +
		", and only the KubeMG console, in a browser, can end it early."
}
