package auth

import (
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// ErrInvalidToken is returned for malformed, expired, or wrongly signed tokens.
var ErrInvalidToken = errors.New("invalid token")

const issuer = "kubemg"

// ScopeProxy marks a token that may only be replayed against one cluster's
// kubectl proxy. It is what generated kubeconfigs carry in agent mode: the file
// lands on a laptop, so it must not also open the rest of the KubeMG API.
const ScopeProxy = "proxy"

// ScopeMCP marks a token that opens the assistant endpoint (MCPRoute) and
// nothing else. It is minted from a CLI session for the bridge an assistant
// starts, so it is handed to a process the person did not write: it must not
// also open the console's API, or any cluster's proxy.
const ScopeMCP = "mcp"

// Claims is the KubeMG JWT payload.
type Claims struct {
	UserID   uint   `json:"uid"`
	Username string `json:"username"`
	Role     string `json:"role"`
	// Scope narrows what the token may do. Empty is a full session token;
	// ScopeProxy is confined to ClusterID's proxy routes and ScopeMCP to the
	// assistant endpoint. A scope this build does not know opens nothing.
	Scope string `json:"scope,omitempty"`
	// ClusterID is the only cluster a scoped token may address.
	ClusterID uint `json:"cid,omitempty"`
	// MFA records that this session was opened with a second factor. It is a
	// fact about how the session began, not a permission: nothing in the API
	// is unlocked by it today, and a session minted before an account had to
	// have a factor reads false rather than pretending otherwise.
	MFA bool `json:"mfa,omitempty"`
	// ReadOnly lowers every call made with this token to reading, whatever the
	// account may do. It is carried by a proxy token and nothing clears it.
	ReadOnly bool `json:"ro,omitempty"`
	jwt.RegisteredClaims
}

// Manager signs and verifies KubeMG access tokens.
type Manager struct {
	secret []byte
	ttl    time.Duration
	// wsTickets backs IssueWSTicket / redeemWSTicket. See wsticket.go.
	wsTickets WSTicketStore
	// ticketRoutes are the routes (gin's FullPath) a ticket may authenticate.
	// Empty means any GET WebSocket upgrade; the server names its two.
	ticketRoutes []string
}

// AcceptWSTicketsOn confines ticket sign-in to the named routes, as gin spells
// them (c.FullPath()). A ticket is for opening one terminal; anywhere else it
// is a stolen credential, however briefly.
func (m *Manager) AcceptWSTicketsOn(routes ...string) {
	m.ticketRoutes = append([]string(nil), routes...)
}

// NewManager builds a token manager with an HMAC secret and token lifetime.
func NewManager(secret string, ttl time.Duration) *Manager {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	return &Manager{secret: []byte(secret), ttl: ttl, wsTickets: newMemoryWSTickets()}
}

// TTL is the configured token lifetime.
func (m *Manager) TTL() time.Duration { return m.ttl }

// Generate issues a signed token for the given identity and returns it with its
// expiry time.
func (m *Manager) Generate(userID uint, username, role string) (string, time.Time, error) {
	return m.sign(Claims{UserID: userID, Username: username, Role: role}, m.ttl)
}

// GenerateWithMFA issues a session token for a sign-in that proved a second
// factor.
func (m *Manager) GenerateWithMFA(userID uint, username, role string) (string, time.Time, error) {
	return m.sign(Claims{UserID: userID, Username: username, Role: role, MFA: true}, m.ttl)
}

// GenerateProxyToken issues a credential that only works against one cluster's
// kubectl proxy, for the given lifetime. This is the token a generated
// kubeconfig carries when KubeMG reaches the cluster through an agent tunnel
// and therefore has no API server to mint a service account token on.
//
// It returns the token's own id alongside it. A JWT is stateless and cannot be
// withdrawn by its own means, so the id is what a register row is keyed on and
// what the gateway matches a revocation against — see pkg/credentials. It is
// minted here rather than by the caller because it is a property of the token:
// nothing else can guarantee that what was signed and what was recorded are the
// same string.
//
// readOnly makes it a credential that only reads, for as long as it lives: the
// gateway lowers every call made with it, and no other token can lift that.
func (m *Manager) GenerateProxyToken(
	userID uint, username, role string, clusterID uint, ttl time.Duration, readOnly bool,
) (token string, tokenID string, expiresAt time.Time, err error) {
	tokenID = uuid.NewString()
	token, expiresAt, err = m.GenerateProxyTokenWithID(userID, username, role, clusterID, ttl, tokenID, readOnly)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return token, tokenID, expiresAt, nil
}

// GenerateProxyTokenWithID is GenerateProxyToken with the id chosen by the
// caller. The CLI is its one user: every short-lived token a CLI session mints
// carries the session's own id, so withdrawing the session in the register
// withdraws every token it ever minted through the snapshot the gateway already
// consults — one row, one id, no second question on the hot path.
func (m *Manager) GenerateProxyTokenWithID(
	userID uint, username, role string, clusterID uint, ttl time.Duration, tokenID string, readOnly bool,
) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = m.ttl
	}
	claims := Claims{
		UserID:    userID,
		Username:  username,
		Role:      role,
		Scope:     ScopeProxy,
		ClusterID: clusterID,
		ReadOnly:  readOnly,
	}
	// A promoted field cannot be set in a composite literal, and sign rebuilds
	// the registered claims from this one anyway.
	claims.ID = tokenID
	return m.sign(claims, ttl)
}

// GenerateMCPToken signs a token for the assistant endpoint. It names no
// cluster: which ones it reaches is the account's grants, resolved on each
// read. tokenID is the CLI session's own id, for GenerateProxyTokenWithID's
// reason - ending the session ends every token it minted.
func (m *Manager) GenerateMCPToken(
	userID uint, username, role string, ttl time.Duration, tokenID string,
) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = m.ttl
	}
	claims := Claims{UserID: userID, Username: username, Role: role, Scope: ScopeMCP}
	claims.ID = tokenID
	return m.sign(claims, ttl)
}

func (m *Manager) sign(claims Claims, ttl time.Duration) (string, time.Time, error) {
	now := time.Now()
	expiresAt := now.Add(ttl)

	claims.RegisteredClaims = jwt.RegisteredClaims{
		Issuer:    issuer,
		Subject:   fmt.Sprint(claims.UserID),
		// ID carries whatever the caller minted, so a token that is registered
		// keeps its identity through signing. A session token has none: it is
		// short-lived, it is not a file on a laptop, and nothing revokes one.
		ID:        claims.ID,
		IssuedAt:  jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(expiresAt),
	}

	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(m.secret)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("sign token: %w", err)
	}
	return signed, expiresAt, nil
}

// Parse verifies a token and returns its claims.
func (m *Manager) Parse(token string) (*Claims, error) {
	claims := &Claims{}
	parsed, err := jwt.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method %q", t.Method.Alg())
		}
		return m.secret, nil
	}, jwt.WithIssuer(issuer), jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}))
	if err != nil || !parsed.Valid {
		return nil, ErrInvalidToken
	}
	return claims, nil
}
