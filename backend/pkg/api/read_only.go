package api

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/kubemg/kubemg/backend/pkg/bastion"
	"github.com/kubemg/kubemg/backend/pkg/db"
)

/*
 * Read-only mode: a person lowers their own access for a while.
 *
 * What the mode does to a call is db.EffectiveGrant's and the proxy's; this is
 * how it is turned on and off. The rule here is that the two are not equally
 * easy. Turning it on, or making it last longer or cover more, asks for nothing.
 * Ending it early is done in the console only, with the second factor where the
 * account has one — because what it is for is an assistant holding the person's
 * terminal, and whatever the terminal can end, the assistant can.
 *
 * So the CLI's route shares setReadOnlyFor with the console's and neither will
 * narrow a mode that is on: an earlier end or fewer clusters is an ending by
 * another name. There is one way back, endReadOnly.
 */

const (
	verbReadOnlyOn  = "read-only-on"
	verbReadOnlyOff = "read-only-off"
)

// readOnlyHours are the lengths the mode may be asked for.
var readOnlyHours = []int{1, 4, 8}

// readOnlyView is the mode while it is on. No end means until it is turned off.
type readOnlyView struct {
	Until *time.Time `json:"until,omitempty"`
	Scope string     `json:"scope"`
}

func readOnlyViewOf(user *db.User, now time.Time) *readOnlyView {
	mode := user.ReadOnly()
	if !mode.Active(now) {
		return nil
	}
	// A scope this build does not know is enforced on every cluster, so that is
	// what is said about it.
	scope := mode.Scope
	if scope != db.ReadOnlyScopeProduction {
		scope = db.ReadOnlyScopeAll
	}
	return &readOnlyView{Until: mode.Until, Scope: scope}
}

type readOnlyResponse struct {
	ReadOnly *readOnlyView `json:"read_only"`
	// OpenSessions is how many sessions on the covered clusters were open
	// already. They stay open: nothing can end one person's.
	OpenSessions int `json:"open_sessions"`
}

type readOnlyRequest struct {
	// Hours is one of readOnlyHours; UntilTurnedOff asks for no end. One of the
	// two, so that a request that names neither is not read as the longer.
	Hours          int    `json:"hours"`
	UntilTurnedOff bool   `json:"until_turned_off"`
	Scope          string `json:"scope"`
}

// showReadOnly reports the caller's mode.
func (s *server) showReadOnly(c *gin.Context) {
	user, ok := s.currentUser(c)
	if !ok {
		return
	}
	s.answerReadOnly(c, user)
}

// setReadOnly turns the mode on from the console.
func (s *server) setReadOnly(c *gin.Context) {
	user, ok := s.currentUser(c)
	if !ok {
		return
	}
	s.setReadOnlyFor(c, user)
}

// cliSetReadOnly turns the mode on from a terminal.
func (s *server) cliSetReadOnly(c *gin.Context) {
	_, user := cliFrom(c)
	s.setReadOnlyFor(c, user)
}

func (s *server) setReadOnlyFor(c *gin.Context, user *db.User) {
	if user.IsMachine() {
		c.JSON(http.StatusConflict, gin.H{
			"error": "read-only mode is for people - give a machine account a view grant instead",
		})
		return
	}
	var req readOnlyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "the request body is not valid JSON"})
		return
	}
	if req.UntilTurnedOff == (req.Hours != 0) || (req.Hours != 0 && !slices.Contains(readOnlyHours, req.Hours)) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ask for 1, 4 or 8 hours, or until it is turned off"})
		return
	}
	next := db.ReadOnlyState{Scope: req.Scope}
	if next.Scope == "" {
		next.Scope = db.ReadOnlyScopeProduction
	}
	if !db.ValidReadOnlyScope(next.Scope) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "the clusters must be production or all"})
		return
	}
	now := time.Now().UTC()
	if !req.UntilTurnedOff {
		// Whole seconds: the end that is shown, recorded and enforced is one value.
		until := now.Add(time.Duration(req.Hours) * time.Hour).Truncate(time.Second)
		next.Until = &until
	}

	updated, err := s.store.SetReadOnly(c.Request.Context(), user.ID, next, now)
	if errors.Is(err, db.ErrReadOnlyNarrower) {
		const refusal = "read-only mode already lasts longer or covers more than that - " +
			"only the KubeMG console, in a browser, can end it early"
		s.recordReadOnly(c, user, verbReadOnlyOn, next, http.StatusConflict, refusal)
		c.JSON(http.StatusConflict, gin.H{"error": refusal})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not turn read-only mode on"})
		return
	}
	s.recordReadOnly(c, user, verbReadOnlyOn, next, http.StatusOK, "")
	s.answerReadOnly(c, updated)
}

// endReadOnly ends the mode before its time. It is reached with a console
// session only, and a stolen or borrowed session must not be enough: the factor
// is proved again, as it is for a change to the factors themselves.
func (s *server) endReadOnly(c *gin.Context) {
	user, ok := s.currentUser(c)
	if !ok {
		return
	}
	var req mfaCodeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "the request body is not valid JSON"})
		return
	}
	mode := user.ReadOnly()
	if !mode.Active(time.Now()) {
		s.answerReadOnly(c, user)
		return
	}
	ctx := c.Request.Context()
	if user.MFAApplies() {
		state, err := s.store.MFAState(ctx, user.ID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "could not read the second factor"})
			return
		}
		if state.Enrolled() &&
			!s.requireCurrentFactor(c, user, state, req.factorProof(), "ending read-only mode needs a current code") {
			return
		}
	}
	if err := s.store.EndReadOnly(ctx, user.ID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not end read-only mode"})
		return
	}
	s.recordReadOnly(c, user, verbReadOnlyOff, mode, http.StatusOK, "")
	c.JSON(http.StatusOK, readOnlyResponse{})
}

// answerReadOnly reports an account's mode, with the sessions it does not reach.
func (s *server) answerReadOnly(c *gin.Context, user *db.User) {
	now := time.Now()
	out := readOnlyResponse{ReadOnly: readOnlyViewOf(user, now)}
	if out.ReadOnly != nil && s.proxy != nil {
		mode := user.ReadOnly()
		for clusterID, count := range s.proxy.OpenSessions(user.ID) {
			cluster, err := s.store.ClusterByID(c.Request.Context(), clusterID)
			// A cluster that cannot be read is counted: too many is the error
			// that costs the reader nothing.
			if err != nil || mode.Covers(cluster, now) {
				out.OpenSessions += count
			}
		}
	}
	c.JSON(http.StatusOK, out)
}

// recordReadOnly puts either end of the window in the trail. What has no column
// of its own, the clusters and the end, goes in the path's query, cli-login's
// convention, so an alarm and the SIEM forward carry it too.
func (s *server) recordReadOnly(
	c *gin.Context, user *db.User, verb string, mode db.ReadOnlyState, status int, refusal string,
) {
	if s.auditor == nil {
		return
	}
	query := url.Values{}
	query.Set("scope", mode.Scope)
	query.Set("until", "turned-off")
	if mode.Until != nil {
		query.Set("until", mode.Until.UTC().Format(time.RFC3339))
	}
	event := bastion.Event{
		At:       time.Now().UTC(),
		UserID:   user.ID,
		Username: user.Username,
		Verb:     verb,
		Method:   c.Request.Method,
		Path:     c.Request.URL.Path + "?" + query.Encode(),
		Resource: "users",
		Status:   status,
		Error:    refusal,
	}
	if refusal != "" {
		event.RefusedBy = bastion.RefusedByKubeMG
	}
	s.auditor.Record(c.Request.Context(), event)
}
