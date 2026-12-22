package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/kubemg/kubemg/backend/pkg/bastion"
	"github.com/kubemg/kubemg/backend/pkg/db"
)

/*
 * Reading a list without reading all of it at once.
 *
 * Kubernetes has no count and no bounded list: a LIST returns every object, in
 * full, and the only lever a client has is `limit` plus the `continue` token the
 * API server hands back. That lever is not optional here, for a reason that is
 * specific to this product rather than general good practice.
 *
 * A read travels through the agent, and the agent caps what it will carry back
 * from the API server at 8 MB (`maxResponseBody` in agent/internal/kube). A pod
 * object is roughly 8-15 KB once managedFields and containerStatuses are in it,
 * so a thousand-pod cluster answers an all-namespaces pod list with something in
 * the region of 10 MB — which the agent refuses outright, with a message about
 * the response being too large to tunnel. Unpaginated, a list view is not slow
 * on a real cluster; it is broken, and broken non-deterministically, because the
 * threshold moves as the pods do.
 *
 * So every list read here pages, and the two bounds are chosen against different
 * failures:
 *
 *   - listPageSize bounds one *frame*. It exists to stay under the agent's
 *     ceiling with room to spare, and the cost of setting it low is round trips
 *     rather than a refusal.
 *   - maxListItems bounds the whole *read*. Paging alone would happily pull a
 *     hundred megabytes through the tunnel one safe frame at a time, which is
 *     the same problem arriving more politely. Past this bound the read stops
 *     and says so — `truncated` travels in the response and the console states
 *     it, because a list showing 2000 of 12000 rows with nothing to mark the
 *     difference is worse than one that refuses.
 *
 * A `limit` on a LIST also means the API server serves it from etcd rather than
 * from its watch cache. That is a real cost on the control plane and it is the
 * reason counts below are read at limit=1 and never put on a timer.
 */

const (
	// listPageSize is how many objects one page of a list read asks for. Pods
	// are the largest object commonly listed here, so 250 of them is roughly
	// 2.5 MB — comfortably inside the agent's 8 MB ceiling even for a cluster
	// whose pods are unusually fat.
	listPageSize = 250

	// maxListItems is the most one list read will collect across all its pages
	// and, for an all-namespaces read on a scoped grant, across all of its
	// namespaces. A console list nobody scrolls to the end of does not justify
	// pulling an unbounded number of objects through the tunnel.
	maxListItems = 2000

	// smallPageSize opens a read of Secrets or ConfigMaps. Either can hold up to
	// about 1 MiB of data, so 250 of them can be far past the ceiling where 250
	// pods are not (#401).
	smallPageSize = 50

	// helmPageSize opens a read of Helm release records: Secrets that each carry
	// a whole gzipped chart and manifest, often hundreds of KB.
	helmPageSize = 10

	// countPageSize is what a count read asks for. It cannot be zero: the API
	// server only reports remainingItemCount on a response it actually
	// paginated, so asking for one object is what makes it report the rest.
	countPageSize = 1
)

// truncatedKey marks a request whose list read stopped short of the cluster's
// full answer. It rides the context rather than being threaded back through
// twenty handlers' own normalisation, because it is a fact about the read rather
// than about any particular list's shape.
const truncatedKey = "kubemg_list_truncated"

// listPage is one page of any Kubernetes list: its items, plus the two metadata
// fields paging and counting are built on.
type listPage[T any] struct {
	Items    []T `json:"items"`
	Metadata struct {
		// Continue is the token for the next page, empty on the last one.
		Continue string `json:"continue"`
		// RemainingItemCount is how many objects the API server says are left
		// after this page. It is a pointer because absent and zero are
		// different answers, and the API server only sets it when it knows.
		RemainingItemCount *int64 `json:"remainingItemCount"`
	} `json:"metadata"`
}

// pagedPath adds paging parameters to a list path. The path is built by this
// package from the fixed inventory, never taken from a caller, so appending to
// its query is safe; a path that already carries one keeps it.
func pagedPath(path string, limit int, cont string) string {
	params := url.Values{}
	params.Set("limit", strconv.Itoa(limit))
	if cont != "" {
		params.Set("continue", cont)
	}

	separator := "?"
	if strings.Contains(path, "?") {
		separator = "&"
	}
	return path + separator + params.Encode()
}

// noteTruncated records that this request's answer is short of the cluster's.
func noteTruncated(c *gin.Context) {
	c.Set(truncatedKey, true)
}

// listTruncated reports whether any read behind this request stopped short.
func listTruncated(c *gin.Context) bool {
	value, ok := c.Get(truncatedKey)
	if !ok {
		return false
	}
	truncated, _ := value.(bool)
	return truncated
}

// listResponse writes a list payload, adding the truncation note when a read
// behind it stopped short. Every list handler answers through this rather than
// c.JSON directly, so a list that grows past the bound cannot quietly present
// itself as complete.
func listResponse(c *gin.Context, payload gin.H) {
	if listTruncated(c) {
		payload["truncated"] = true
		payload["truncated_at"] = maxListItems
	}
	c.JSON(http.StatusOK, payload)
}

/*
 * walkListPages is the paging loop, and it is a free function over a fetcher
 * seam for the same reason walkEventPages is: its contract can then be pinned
 * without a cluster, and this loop has two rules that are quiet when wrong.
 *
 * An **empty page carrying a continue token is not the end of the list** — the
 * API server returns one whenever its scan skipped a whole page's worth — and
 * treating it as the end produces a confident "nothing here" rather than an
 * error, on exactly the clusters large enough that nobody sees it first.
 *
 * A `continue` token the cluster has since compacted answers **410 Gone**, and
 * that is truncation rather than failure: the pages already read are a real, if
 * partial, answer, and turning a mostly-successful read into an error because
 * its tail expired would be the worst of both. Only a continuation can expire,
 * so a 410 on the opening page is a real error and is handed back as itself.
 *
 * `cont` is empty for a read starting at the first page, and carries a token for
 * one resuming after a caller has already read the opening page. A refusal of
 * the opening page is marked as such, which is what lets the optional-resource
 * and degrading reads below tell a 404 or a 403 there from one further on.
 *
 * A page refused **for its size** (pageTooLarge) is asked again with half the
 * limit, and the smaller size is kept for the pages after it. The API server
 * honours any limit with the same continue token, and nothing was read from a
 * refused page, so nothing is lost or repeated. Only a single object too large
 * to carry ends the read, and it says so.
 */
func walkListPages[T any](fetch listPageFetcher, cont string, out *[]T) (pageWalk, bool) {
	return walkListPagesFrom(fetch, cont, listPageSize, out)
}

// walkListPagesFrom is walkListPages opening at pageSize objects a page.
func walkListPagesFrom[T any](fetch listPageFetcher, cont string, pageSize int, out *[]T) (pageWalk, bool) {
	first := cont == ""
	for {
		remaining := maxListItems - len(*out)
		if remaining <= 0 {
			return pageWalk{truncated: true}, true
		}

		limit := pageSize
		if remaining < limit {
			limit = remaining
		}

		status, body, ok := fetch(limit, cont)
		if !ok {
			return pageWalk{}, false
		}
		if status == pageTooLarge {
			if limit <= 1 {
				return pageWalk{tooLarge: true}, true
			}
			pageSize = limit / 2
			continue
		}
		if status == http.StatusGone && !first {
			return pageWalk{truncated: true}, true
		}
		if status < 200 || status >= 300 {
			return pageWalk{status: status, body: body, opening: first}, true
		}

		var page listPage[T]
		if err := json.Unmarshal(body, &page); err != nil {
			return pageWalk{unreadable: true}, true
		}
		*out = append(*out, page.Items...)

		cont = page.Metadata.Continue
		first = false
		if cont == "" {
			return pageWalk{}, true
		}
	}
}

// listPageFetcher fetches one page of a list. `ok=false` means the fetch already
// answered the HTTP request and the caller must simply return. A page refused
// for its size comes back as status pageTooLarge, with the request unanswered.
type listPageFetcher func(limit int, cont string) (status int, body []byte, ok bool)

// pageTooLarge is the status a fetcher reports for a page the tunnel refused
// for its size. It is not an HTTP status, so it cannot be mistaken for one the
// cluster sent.
const pageTooLarge = -1

// tooLargeMessage is the answer when even one object is too big to carry.
const tooLargeMessage = "even one object of this list is larger than the agent can carry (8 MiB), " +
	"so the list cannot be read through the tunnel"

// pageWalk is what a completed walk has to report back to the HTTP layer: the
// cluster's own refusal if it gave one, an unreadable body if it gave that, and
// whether the answer stopped short of the cluster's.
type pageWalk struct {
	truncated  bool
	unreadable bool
	tooLarge   bool
	status     int
	body       []byte
	// opening is whether status answered the first page. A list that cannot be
	// read at all is a different answer from one that broke off part way.
	opening bool
}

// render writes whatever a walk found that the caller cannot ignore, and reports
// whether the read succeeded.
func (w pageWalk) render(c *gin.Context) bool {
	if w.truncated {
		noteTruncated(c)
	}
	switch {
	case w.status != 0:
		// The API server's own explanation, exactly as decodeResource hands it
		// back: "forbidden: pods is forbidden for user X" beats anything we
		// would invent.
		c.JSON(w.status, gin.H{"error": kubeErrorMessage(w.body, w.status)})
		return false
	case w.unreadable:
		c.JSON(http.StatusBadGateway, gin.H{"error": "the cluster returned an unreadable response"})
		return false
	case w.tooLarge:
		c.JSON(http.StatusBadGateway, gin.H{"error": tooLargeMessage})
		return false
	}
	return true
}

// pageFetcher wires walkListPages to one proxied path.
func pageFetcher(s *server, c *gin.Context, user *db.User, cluster *db.Cluster,
	grant db.UserClusterAccess, path string,
) listPageFetcher {
	return func(limit int, cont string) (int, []byte, bool) {
		resp, err := s.proxy.Call(c.Request.Context(), user, cluster, grant,
			http.MethodGet, pagedPath(path, limit, cont), nil, nil)
		if err != nil {
			if bastion.IsResponseTooLarge(err) {
				return pageTooLarge, nil, true
			}
			writeCallError(c, err, "could not read from the cluster")
			return 0, nil, false
		}
		return resp.Status, resp.Body, true
	}
}

// pageSizeFor is the page a list read opens with. Most kinds are small enough
// for listPageSize; Secrets and ConfigMaps can each be a megabyte, and a Helm
// release record usually is. A wrong guess costs a halving, never the read.
func pageSizeFor(path string) int {
	resource, query, _ := strings.Cut(path, "?")
	switch {
	case strings.HasSuffix(resource, "/secrets") &&
		strings.Contains(query, url.QueryEscape(helmOwnerSelector)):
		return helmPageSize
	case strings.HasSuffix(resource, "/secrets"), strings.HasSuffix(resource, "/configmaps"):
		return smallPageSize
	}
	return listPageSize
}

/*
 * fetchList reads every page of one list path into out, up to maxListItems.
 *
 * It appends rather than assigning, because an all-namespaces read on a scoped
 * grant calls it once per namespace and the results are one list. That also
 * means the bound is on the whole read: a grant covering twenty namespaces does
 * not get twenty times the budget.
 */
func fetchList[T any](s *server, c *gin.Context, user *db.User, cluster *db.Cluster,
	grant db.UserClusterAccess, path string, out *[]T,
) bool {
	walk, ok := walkListPagesFrom(pageFetcher(s, c, user, cluster, grant, path), "", pageSizeFor(path), out)
	if !ok {
		return false
	}
	return walk.render(c)
}

/*
 * fetchOptionalList reads the first candidate path that answers, then pages it.
 *
 * A 404 from every candidate means the cluster does not serve this resource at
 * all — an uninstalled Gateway API or Istio — which is an answer rather than a
 * failure: the caller reports it as an empty list the UI can label. The version
 * fallback is settled by the *first* page: once a candidate has answered, its
 * continue tokens belong to that version and no other.
 */
func fetchOptionalList[T any](s *server, c *gin.Context, user *db.User, cluster *db.Cluster,
	grant db.UserClusterAccess, paths []string, out *[]T,
) (found bool, ok bool) {
	for _, path := range paths {
		walk, walkOK := walkListPagesFrom(
			pageFetcher(s, c, user, cluster, grant, path), "", pageSizeFor(path), out)
		if walkOK && walk.opening && walk.status == http.StatusNotFound {
			continue
		}
		if !walkOK || !walk.render(c) {
			return false, false
		}
		return true, true
	}
	return false, true
}

/*
 * fetchDegradingList is fetchList over fetchDegrading's contract: a refusal from
 * the cluster's own RBAC narrows the answer rather than failing the request,
 * while anything else is the hard failure it is. Only the opening page can be
 * refused that way — a continuation is reached with the same identity that was
 * already allowed — so the refusal check belongs on that page alone.
 */
func fetchDegradingList[T any](s *server, c *gin.Context, user *db.User, cluster *db.Cluster,
	grant db.UserClusterAccess, path string, out *[]T,
) (available bool, reason string, ok bool) {
	walk, walkOK := walkListPagesFrom(
		pageFetcher(s, c, user, cluster, grant, path), "", pageSizeFor(path), out)
	if walkOK && walk.opening && walk.status == http.StatusForbidden {
		return false, kubeErrorMessage(walk.body, walk.status), true
	}
	if !walkOK || !walk.render(c) {
		return false, "", false
	}
	return true, "", true
}
