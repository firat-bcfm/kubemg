package api

import (
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/kubemg/kubemg/backend/pkg/auth"
	"github.com/kubemg/kubemg/backend/pkg/db"
)

// dummyPasswordHash is compared against on a login that can never succeed —
// an unknown username, or a federated account with no local password at all
// — so that branch spends roughly the same time as a real bcrypt check
// rather than returning in the time a map lookup takes. It is not a defense
// against enumeration by itself (see loginErrorAndStatus below, which is
// the actual fix), but a visibly-faster wrong-form branch would be a second,
// independent oracle next to the one being closed here.
const dummyPasswordHash = "$2a$10$65SBH3Wtnxyg/qRrfasRcu7FIZ9EMIHYWAMdJZh5NFfyiuRI4Isqm"

type loginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

type userResponse struct {
	ID         uint   `json:"id"`
	Username   string `json:"username"`
	Email      string `json:"email,omitempty"`
	Role       string `json:"role"`
	SystemRole string `json:"system_role"`
	IsActive   bool   `json:"is_active"`
	// CanViewRecordings is the recording-viewer capability, reported as the
	// server resolves it: a super admin holds it implicitly. The console reads it
	// to decide which affordances to draw, and the server still decides what a
	// request may see.
	CanViewRecordings bool `json:"can_view_recordings"`
	// CanRevealSecrets is the secret-reveal capability, likewise resolved: a
	// super admin holds it implicitly. The console reads it to decide whether to
	// draw the reveal control at all; the server still decides every request.
	CanRevealSecrets bool `json:"can_reveal_secrets"`
	// AuthSource says where this account's credentials live. The console reads
	// it to stop offering a password field for an account that has none.
	AuthSource string `json:"auth_source"`
	// AccountType separates a person from a programmatic caller. The console
	// reads it to stop offering a person's affordances to a machine.
	AccountType string     `json:"account_type"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
	// SlackUserID is the Slack member ID linked for access-request decisions.
	SlackUserID string `json:"slack_user_id,omitempty"`
	// LastLoginAddr is where the most recent sign-in came from. Empty for an
	// account that has never signed in and for every sign-in older than the
	// column — the console says which rather than drawing a blank.
	LastLoginAddr string `json:"last_login_addr,omitempty"`
	// PasswordChangedAt is when a password held here was last set. Absent for
	// an account whose password is not held here.
	PasswordChangedAt *time.Time `json:"password_changed_at,omitempty"`
	// PasswordExpiresAt is when the password age policy, or an administrator,
	// makes it due; absent when nothing does. PasswordChangeRequired is that
	// moment having passed — the console's cue to show its change screen.
	PasswordExpiresAt      *time.Time `json:"password_expires_at,omitempty"`
	PasswordChangeRequired bool       `json:"password_change_required,omitempty"`
	// ReadOnly is read-only mode while it is on, absent otherwise.
	ReadOnly  *readOnlyView `json:"read_only,omitempty"`
	CreatedAt time.Time     `json:"created_at"`
}

type loginResponse struct {
	Token     string       `json:"token"`
	ExpiresAt time.Time    `json:"expires_at"`
	User      userResponse `json:"user"`
}

func toUserResponse(u *db.User) userResponse {
	// Copy so the derived system role never depends on migration order for
	// accounts created before the IAM schema landed.
	normalized := *u
	normalized.Normalize()
	return userResponse{
		ID:                normalized.ID,
		Username:          normalized.Username,
		Email:             normalized.Email,
		Role:              normalized.Role,
		SystemRole:        normalized.SystemRole,
		IsActive:          normalized.IsActive,
		CanViewRecordings: normalized.MayViewAllRecordings(),
		CanRevealSecrets:  normalized.MayRevealSecrets(),
		AuthSource:        authSourceOf(normalized),
		AccountType:       accountTypeOf(normalized),
		LastLoginAt:       normalized.LastLoginAt,
		SlackUserID:       normalized.SlackUserID,
		LastLoginAddr:     normalized.LastLoginAddr,
		PasswordChangedAt: passwordChangedAt(normalized),
		ReadOnly:          readOnlyViewOf(&normalized, time.Now()),
		CreatedAt:         normalized.CreatedAt,
	}
}

// passwordChangedAt is reported only for a password held here.
func passwordChangedAt(user db.User) *time.Time {
	if user.IsMachine() || user.IsFederated() {
		return nil
	}
	return user.PasswordChangedAt
}

// accountTypeOf reads a row written before machine accounts existed as the
// person it is.
func accountTypeOf(user db.User) string {
	if user.AccountType == db.AccountTypeMachine {
		return db.AccountTypeMachine
	}
	return db.AccountTypeUser
}

// authSourceOf renders an account's credential source, reading a row written
// before federation existed as the local account it is.
func authSourceOf(user db.User) string {
	if strings.TrimSpace(user.AuthSource) == "" {
		return db.AuthSourceLocal
	}
	return user.AuthSource
}

// login exchanges username/password credentials for a JWT.
func (s *server) login(c *gin.Context) {
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username and password are required"})
		return
	}

	attempt, ok := s.beginSignIn(c, signInAccount("local", req.Username))
	if !ok {
		return
	}
	defer attempt.Release()

	user, err := s.store.UserByUsername(c.Request.Context(), req.Username)
	if errors.Is(err, db.ErrNotFound) {
		// Spend the time a real check would, so this branch is not a visibly
		// faster oracle for "no such account" next to the ones below.
		auth.CheckPassword(dummyPasswordHash, req.Password)
		s.signInFailed(c, attempt)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid credentials"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not verify credentials"})
		return
	}

	// A federated account has no password here at all, so a submitted one is
	// never the right password rather than the wrong one — but saying so up
	// front, before any password is checked, let an unauthenticated caller
	// enumerate which usernames exist and are federated (any password gets a
	// distinct 403 with zero attempts). This answers the same as an unknown
	// username or a wrong local password: a federated account never signs in
	// here, so from the caller's side it is exactly that.
	//
	// A machine account is the same shape of answer for a different reason: it
	// holds no password at all, and authenticates only with a stored token
	// against one cluster's proxy.
	if user.IsMachine() || user.IsFederated() {
		auth.CheckPassword(dummyPasswordHash, req.Password)
		s.signInFailed(c, attempt)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid credentials"})
		return
	}

	if !auth.CheckPassword(user.PasswordHash, req.Password) {
		s.signInFailed(c, attempt)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid credentials"})
		return
	}
	// The password was right, so the count goes — before the disabled check,
	// which is a refusal of the account rather than of the guess.
	attempt.Succeed()

	// A disabled account keeps its grants but must not be able to sign in.
	if !user.IsActive {
		c.JSON(http.StatusForbidden, gin.H{"error": "this account is disabled"})
		return
	}

	user.Normalize()
	// A right password is the whole sign-in only when no second factor is owed.
	if s.challengeSignIn(c, user) {
		return
	}
	s.issueSession(c, user, false)
}

// issueSession answers a finished sign-in with a session. mfa records that a
// second factor was proved on the way, which the token carries.
func (s *server) issueSession(c *gin.Context, user *db.User, mfa bool) {
	session, ok := s.newSession(c, user, mfa)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, session)
}

// newSession mints a session and stamps the sign-in, writing the error itself
// when it cannot.
func (s *server) newSession(c *gin.Context, user *db.User, mfa bool) (loginResponse, bool) {
	generate := s.jwt.Generate
	if mfa {
		generate = s.jwt.GenerateWithMFA
	}
	token, expiresAt, err := generate(user.ID, user.Username, user.Role)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not issue token"})
		return loginResponse{}, false
	}
	s.recordLogin(c, user.ID)
	out := toUserResponse(user)
	s.annotatePassword(&out)
	return loginResponse{Token: token, ExpiresAt: expiresAt, User: out}, true
}

// signInAccount is the account side of the throttle's key: the route, so a
// directory and the local table never share a count, and the name as typed,
// folded, so a case variant is not a fresh budget. It is deliberately not a
// row id — an unknown name has to count exactly like a known one.
func signInAccount(route, username string) string {
	return route + ":" + strings.ToLower(strings.TrimSpace(username))
}

// beginSignIn reserves a password check for account from the caller's address,
// or answers 429 when either is still locked — before any password is checked.
// The answer is the same for an account that does not exist, so it tells a
// guesser nothing a 401 would not. The caller settles the attempt it gets back
// (and defers Release, so a path that never reached a verdict counts nothing).
func (s *server) beginSignIn(c *gin.Context, account string) (*auth.Attempt, bool) {
	attempt, wait := s.signIns.Begin(account, c.ClientIP())
	if wait <= 0 {
		return attempt, true
	}
	seconds := int(math.Ceil(wait.Seconds()))
	c.Header("Retry-After", strconv.Itoa(seconds))
	c.JSON(http.StatusTooManyRequests, gin.H{
		"error":               "too many failed attempts; wait before trying again",
		"retry_after_seconds": seconds,
	})
	return nil, false
}

// signInFailed settles an attempt as a wrong password, and says so in the log
// on a failure that starts a lock — the moment an operator watching for
// guessing wants to hear about.
func (s *server) signInFailed(c *gin.Context, attempt *auth.Attempt) {
	if lock := attempt.Fail(); lock > 0 && s.logger != nil {
		s.logger.Warn("repeated failed password checks; throttling",
			slog.String("account", attempt.Account()),
			slog.String("source", c.ClientIP()),
			slog.String("retry_after", lock.Round(time.Second).String()))
	}
}

// me returns the authenticated user's details.
func (s *server) me(c *gin.Context) {
	user, ok := s.currentUser(c)
	if !ok {
		return
	}
	out := toUserResponse(user)
	s.annotatePassword(&out)
	c.JSON(http.StatusOK, out)
}

type wsTicketResponse struct {
	Ticket string `json:"ticket"`
}

// mintWSTicket exchanges the caller's already-verified credential for a
// short-lived, single-use ticket to open a WebSocket with.
//
// It is reached the ordinary way, with the caller's bearer token in the
// Authorization header — the console already holds that token and can set a
// header on a plain request, it just cannot on the WebSocket upgrade that
// follows. See auth.Manager.IssueWSTicket for why the ticket exists at all.
func (s *server) mintWSTicket(c *gin.Context) {
	claims, ok := auth.ClaimsFrom(c)
	if !ok {
		auth.RefuseSession(c, "missing bearer token")
		return
	}

	ticket, err := s.jwt.IssueWSTicket(c.Request.Context(), claims)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not issue websocket ticket"})
		return
	}
	c.JSON(http.StatusOK, wsTicketResponse{Ticket: ticket})
}

// requireAdmin admits a request only for an account that is an administrator
// now. It reads the account rather than the token's role claim, which is the
// role at sign-in: a demoted or disabled administrator's token still says
// admin for up to the session's lifetime, and with it they could mint a new
// admin account or point an identity provider at their own IdP. currentUser
// has already refused a disabled or deleted account. Chained after
// RequireAuth.
func (s *server) requireAdmin(c *gin.Context) {
	user, ok := s.currentUser(c)
	if !ok {
		return
	}
	if !user.IsAdmin() {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "insufficient privileges"})
		return
	}
	c.Next()
}

// userCtxKey is the gin context key for the resolved and cached user row.
const userCtxKey = "kubemg_user"

// currentUser resolves the JWT subject against the database, writing the error
// response itself when resolution fails. The result is cached in the gin
// context so that handlers which call it more than once per request pay the
// database round-trip only on the first call.
func (s *server) currentUser(c *gin.Context) (*db.User, bool) {
	if cached, ok := c.Get(userCtxKey); ok {
		return cached.(*db.User), true
	}

	claims, ok := auth.ClaimsFrom(c)
	if !ok {
		auth.RefuseSession(c, "missing bearer token")
		return nil, false
	}

	user, err := s.store.UserByID(c.Request.Context(), claims.UserID)
	if errors.Is(err, db.ErrNotFound) {
		auth.RefuseSession(c, "user no longer exists")
		return nil, false
	}
	if err != nil {
		c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "could not load user"})
		return nil, false
	}

	// Disabling an account has to take effect immediately, not when its
	// already-issued token happens to expire.
	if !user.IsActive {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "this account is disabled"})
		return nil, false
	}

	user.Normalize()
	c.Set(userCtxKey, user)
	return user, true
}
