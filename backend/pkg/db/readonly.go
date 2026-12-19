package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

/*
 * Read-only mode: a person lowers their own access for a while.
 *
 * It exists for the assistant on somebody's laptop, which has their kubectl and
 * therefore everything they may do. Two things can lower a call. The *mode* is
 * two columns on the account and covers every path the person has: kubectl, a
 * kubeconfig already on a disk, the console, the browser shell. A *read-only
 * credential* is one claim in one token and covers that token alone.
 *
 * Both only ever lower. EffectiveGrant is the one place either is applied, and
 * every reader of a grant goes through it.
 */

// The clusters the mode can cover.
const (
	ReadOnlyScopeProduction = "production"
	ReadOnlyScopeAll        = "all"
)

// ValidReadOnlyScope reports whether a scope may be asked for. Reading a stored
// one is the opposite rule: see ReadOnlyCovers.
func ValidReadOnlyScope(scope string) bool {
	return scope == ReadOnlyScopeProduction || scope == ReadOnlyScopeAll
}

// ReadOnlyState is the mode as an account row holds it. The zero value is off.
// A scope with no end runs until somebody turns it off.
type ReadOnlyState struct {
	Until *time.Time
	Scope string
}

// ReadOnly is the account's mode as stored, which may already have ended.
func (u User) ReadOnly() ReadOnlyState {
	return ReadOnlyState{Until: u.ReadOnlyUntil, Scope: u.ReadOnlyScope}
}

// Active reports whether the mode is on at an instant.
func (r ReadOnlyState) Active(now time.Time) bool {
	if r.Until != nil {
		return now.Before(*r.Until)
	}
	return r.Scope != ""
}

// Covers reports whether the mode, at an instant, holds on a cluster. A scope
// this build does not know covers every cluster: the person asked for less
// access, and reading it as none would answer that with more.
func (r ReadOnlyState) Covers(cluster *Cluster, now time.Time) bool {
	if !r.Active(now) {
		return false
	}
	return r.Scope != ReadOnlyScopeProduction || cluster.Environment == EnvProd
}

// widest is whether the scope covers every cluster, an unknown one included.
func (r ReadOnlyState) widest() bool { return r.Scope != ReadOnlyScopeProduction }

// Narrower reports whether r, set in place of a mode that is on, would give any
// access back: an earlier end, or fewer clusters. Setting the mode is free and
// ending it is not, so a change that does this is an ending by another name.
func (r ReadOnlyState) Narrower(current ReadOnlyState, now time.Time) bool {
	if !current.Active(now) {
		return false
	}
	if current.widest() && !r.widest() {
		return true
	}
	if r.Until == nil {
		return false
	}
	return current.Until == nil || r.Until.Before(*current.Until)
}

// ReadOnlyLimit is carried on a grant that has been lowered, and says why. It is
// on the grant and not read off the user again downstream, because KubeMG makes
// calls of its own in a person's name (the metrics hop) with a grant it built:
// those are not the person's to lower.
type ReadOnlyLimit struct {
	// Credential is set when the token itself was issued read-only.
	Credential bool
	// Mode is set when the account's mode covers the cluster, and Until is when
	// it ends; nil runs until it is turned off.
	Mode  bool
	Until *time.Time
	// HeldRole is the role before it was lowered.
	HeldRole string
	// TeamsWithheld keeps the grant's team groups off the call: each may be
	// bound in the cluster to more than view.
	TeamsWithheld bool
}

// HeldRole is the role a grant would carry with no read-only limit on it.
func (a UserClusterAccess) HeldRole() string {
	if a.ReadOnly != nil {
		return a.ReadOnly.HeldRole
	}
	return a.K8sRole
}

// ReadsClusterScope reports whether a lowered grant may still be shown the
// cluster's nodes and storage, which view does not cover. Only for somebody who
// could see them before: cluster-admin is the one role that does, over the whole
// cluster. For anybody else it would be access the limit gave them.
func (a UserClusterAccess) ReadsClusterScope() bool {
	return a.ReadOnly != nil && a.ReadOnly.HeldRole == K8sRoleClusterAdmin && len(a.NamespaceList()) == 0
}

// ReadOnlyRole is the weaker of a role and view.
func ReadOnlyRole(role string) string {
	if k8sRoleRank(role) > k8sRoleRank(K8sRoleView) {
		return K8sRoleView
	}
	return role
}

// EffectiveGrant is what a person may do on a cluster right now. The proxy and
// the API both ask here, so the console and kubectl cannot disagree.
//
// An administrator holds cluster-admin on every cluster and has no stored grant;
// for anybody else grants is AccessForUser's answer, and false means no access.
// The read-only limit is applied last, to the merged result, so nothing merged
// into it (a live JIT elevation, a group, the administrator's own role) lifts it.
func EffectiveGrant(
	user *User, cluster *Cluster, grants map[uint]UserClusterAccess, readOnlyCredential bool, now time.Time,
) (UserClusterAccess, bool) {
	grant, ok := grants[cluster.ID]
	if user.IsAdmin() {
		grant, ok = UserClusterAccess{
			UserID:    user.ID,
			ClusterID: cluster.ID,
			K8sRole:   K8sRoleClusterAdmin,
		}, true
	}
	if !ok {
		return UserClusterAccess{}, false
	}

	limit := ReadOnlyLimit{Credential: readOnlyCredential, HeldRole: grant.K8sRole}
	if mode := user.ReadOnly(); mode.Covers(cluster, now) {
		limit.Mode, limit.Until = true, mode.Until
	}
	if !limit.Credential && !limit.Mode {
		return grant, true
	}

	// The weaker of the two, never view outright: a role that ranks below view
	// must not be raised to it. Such a role reads only through its team groups,
	// so those stay, and the proxy's own refusal of writes does the work.
	if grant.K8sRole != "" && k8sRoleRank(grant.K8sRole) < k8sRoleRank(K8sRoleView) {
		grant.ReadOnly = &limit
		return grant, true
	}
	grant.K8sRole = ReadOnlyRole(grant.K8sRole)
	limit.TeamsWithheld = true
	grant.ReadOnly = &limit
	return grant, true
}

// ErrReadOnlyNarrower refuses a change to the mode that would give access back.
var ErrReadOnlyNarrower = errors.New("read-only mode would cover less than it does now")

// SetReadOnly turns the mode on, or widens one that is on, and answers the
// account as it then stands. A state narrower than the one held is
// ErrReadOnlyNarrower, with the account unchanged.
//
// The row is locked across the comparison and the write: two requests that each
// compared against the same old state could otherwise land in the order that
// gives access back.
func (s *Store) SetReadOnly(ctx context.Context, id uint, next ReadOnlyState, now time.Time) (*User, error) {
	var narrower bool
	err := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var user User
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Select("id", "read_only_until", "read_only_scope").First(&user, id).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("set read-only mode: %w", err)
		}
		if next.Narrower(user.ReadOnly(), now) {
			narrower = true
			return nil
		}
		return writeReadOnly(tx, id, next)
	})
	if err != nil {
		return nil, err
	}
	user, err := s.UserByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if narrower {
		return user, ErrReadOnlyNarrower
	}
	return user, nil
}

// EndReadOnly turns the mode off. Who may ask for that is the caller's to
// decide before this is reached.
func (s *Store) EndReadOnly(ctx context.Context, id uint) error {
	return writeReadOnly(s.gdb.WithContext(ctx), id, ReadOnlyState{})
}

func writeReadOnly(tx *gorm.DB, id uint, state ReadOnlyState) error {
	if err := tx.Model(&User{}).Where("id = ?", id).Updates(map[string]any{
		"read_only_until": state.Until,
		"read_only_scope": state.Scope,
	}).Error; err != nil {
		return fmt.Errorf("write read-only mode: %w", err)
	}
	return nil
}
