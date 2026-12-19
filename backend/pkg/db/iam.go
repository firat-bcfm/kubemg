package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ListUsers returns every local account, ordered by username.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	users := []User{}
	if err := s.gdb.WithContext(ctx).Order("username asc").Find(&users).Error; err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	return users, nil
}

// UserUpdate carries the mutable fields of an account. Nil fields are left
// untouched, which is what distinguishes "clear the email" from "do not change
// the email".
type UserUpdate struct {
	Username     *string
	Email        *string
	SystemRole   *string
	PasswordHash *string
	// CanViewRecordings is the recording-viewer capability. Only a super admin
	// may set it; the handler enforces that, because it is an authorization rule
	// rather than a storage one.
	CanViewRecordings *bool
	// CanRevealSecrets is the secret-reveal capability, on the same terms.
	CanRevealSecrets *bool
	// SlackUserID links a Slack member ID to the account; "" unlinks it.
	SlackUserID *string
	// ClearPasswordExpiry lifts an administrator's forced expiry. Only the
	// account's own change sets it — see User.PasswordExpiredAt.
	ClearPasswordExpiry bool
}

// UpdateUser applies a partial update and returns the stored record.
func (s *Store) UpdateUser(ctx context.Context, id uint, update UserUpdate) (*User, error) {
	fields := map[string]any{}
	if update.Username != nil {
		if err := CheckUsername(*update.Username); err != nil {
			return nil, err
		}
		fields["username"] = *update.Username
	}
	if update.Email != nil {
		fields["email"] = *update.Email
	}
	if update.SystemRole != nil {
		fields["system_role"] = *update.SystemRole
		// Keep the coarse role the JWT carries in step with the system role.
		fields["role"] = LegacyRoleFor(*update.SystemRole)
	}
	if update.CanViewRecordings != nil {
		fields["can_view_recordings"] = *update.CanViewRecordings
	}
	if update.CanRevealSecrets != nil {
		fields["can_reveal_secrets"] = *update.CanRevealSecrets
	}
	if update.SlackUserID != nil {
		fields["slack_user_id"] = *update.SlackUserID
	}
	now := time.Now().UTC()
	if update.PasswordHash != nil {
		fields["password_hash"] = *update.PasswordHash
		fields["password_changed_at"] = now
	}
	if update.ClearPasswordExpiry {
		fields["password_expired_at"] = nil
	}
	if len(fields) == 0 {
		return s.UserByID(ctx, id)
	}
	fields["updated_at"] = now

	res := s.gdb.WithContext(ctx).Model(&User{}).Where("id = ?", id).Updates(fields)
	if errors.Is(res.Error, gorm.ErrDuplicatedKey) {
		return nil, ErrConflict
	}
	if res.Error != nil {
		return nil, fmt.Errorf("update user: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return nil, ErrNotFound
	}
	return s.UserByID(ctx, id)
}

// SetUserActive enables or disables sign-in for an account without touching its
// grants, so a suspension can be reversed.
func (s *Store) SetUserActive(ctx context.Context, id uint, active bool) (*User, error) {
	res := s.gdb.WithContext(ctx).Model(&User{}).Where("id = ?", id).Updates(map[string]any{
		"is_active":  active,
		"updated_at": time.Now().UTC(),
	})
	if res.Error != nil {
		return nil, fmt.Errorf("set user active: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return nil, ErrNotFound
	}
	return s.UserByID(ctx, id)
}

// DeleteUser removes an account along with its grants and group memberships.
func (s *Store) DeleteUser(ctx context.Context, id uint) error {
	return s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Delete(&User{}, id)
		if res.Error != nil {
			return fmt.Errorf("delete user: %w", res.Error)
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		if err := tx.Where("user_id = ?", id).Delete(&UserClusterAccess{}).Error; err != nil {
			return fmt.Errorf("delete user cluster access: %w", err)
		}
		if err := tx.Where("user_id = ?", id).Delete(&UserGroup{}).Error; err != nil {
			return fmt.Errorf("delete user group memberships: %w", err)
		}
		// A machine account's tokens go with it. Leaving them would leave rows
		// whose hash still matches a secret in somebody's CI store, pointing at a
		// user id nothing resolves — which is a credential nobody can find and
		// nobody can revoke.
		if err := tx.Where("user_id = ?", id).Delete(&MachineToken{}).Error; err != nil {
			return fmt.Errorf("delete service tokens: %w", err)
		}
		// Their access requests go too, for the same reason the grants do: what is
		// left otherwise is a queue holding decisions to make about an account that
		// no longer exists.
		if err := tx.Where("requester_id = ?", id).Delete(&JitRequest{}).Error; err != nil {
			return fmt.Errorf("delete jit requests: %w", err)
		}
		if err := tx.Where("user_id = ?", id).Delete(&AIUsage{}).Error; err != nil {
			return fmt.Errorf("delete ai usage: %w", err)
		}
		// The second factor goes with the account: a factor row whose user id a
		// later account could be given is a secret waiting for the wrong owner.
		if err := deleteMFA(tx, id); err != nil {
			return err
		}
		return nil
	})
}

// TouchLastLogin records a successful sign-in.
func (s *Store) TouchLastLogin(ctx context.Context, id uint, at time.Time, addr string) error {
	err := s.gdb.WithContext(ctx).Model(&User{}).Where("id = ?", id).
		Updates(map[string]any{"last_login_at": at, "last_login_addr": addr}).Error
	if err != nil {
		return fmt.Errorf("touch last login: %w", err)
	}
	return nil
}

// GroupSummary is a group plus the members it currently holds.
type GroupSummary struct {
	Group
	MemberIDs []uint `json:"member_ids"`
}

// ListGroups returns every local group with its membership.
func (s *Store) ListGroups(ctx context.Context) ([]GroupSummary, error) {
	groups := []Group{}
	if err := s.gdb.WithContext(ctx).Order("name asc").Find(&groups).Error; err != nil {
		return nil, fmt.Errorf("list groups: %w", err)
	}

	memberships := []UserGroup{}
	if err := s.gdb.WithContext(ctx).Find(&memberships).Error; err != nil {
		return nil, fmt.Errorf("list group memberships: %w", err)
	}
	byGroup := map[uint][]uint{}
	for _, m := range memberships {
		byGroup[m.GroupID] = append(byGroup[m.GroupID], m.UserID)
	}

	out := make([]GroupSummary, 0, len(groups))
	for _, g := range groups {
		members := byGroup[g.ID]
		if members == nil {
			members = []uint{}
		}
		out = append(out, GroupSummary{Group: g, MemberIDs: members})
	}
	return out, nil
}

// GroupMembershipsForUser returns the memberships one person holds, with the
// source of each.
//
// ListGroups already reads every membership and throws the source away, which is
// fine for the matrix — a matrix asks who is in what. A review asks something
// else: whether a membership is a standing decision somebody made, or a mirror
// of a directory this installation does not control. Only the derived ones are
// reconciled away when the IdP stops asserting the group, so the two are
// different facts about how long the access will last, and an access review that
// showed them identically would be hiding the more perishable one.
func (s *Store) GroupMembershipsForUser(ctx context.Context, userID uint) ([]UserGroup, error) {
	memberships := []UserGroup{}
	err := s.gdb.WithContext(ctx).
		Where("user_id = ?", userID).
		Order("group_id asc").
		Find(&memberships).Error
	if err != nil {
		return nil, fmt.Errorf("group memberships for user: %w", err)
	}
	return memberships, nil
}

// GroupByID loads a single group.
func (s *Store) GroupByID(ctx context.Context, id uint) (*Group, error) {
	var group Group
	err := s.gdb.WithContext(ctx).First(&group, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("group by id: %w", err)
	}
	return &group, nil
}

// CreateGroup inserts a new local group.
func (s *Store) CreateGroup(ctx context.Context, group *Group) error {
	if err := s.gdb.WithContext(ctx).Create(group).Error; err != nil {
		if errors.Is(err, gorm.ErrDuplicatedKey) {
			return ErrConflict
		}
		return fmt.Errorf("create group: %w", err)
	}
	return nil
}

// ErrNameLocked is a group's Kubernetes name being changed after it was
// confirmed on a cluster.
var ErrNameLocked = errors.New("the group's Kubernetes name is fixed")

// SetGroupK8sName sets a group's Kubernetes name, and returns the one it had. It
// refuses once the name has been confirmed on any cluster (ErrNameLocked), under
// the row lock a confirmation takes, so a confirmation and a rename are applied
// one after the other.
func (s *Store) SetGroupK8sName(ctx context.Context, id uint, name string) (string, error) {
	var previous string
	err := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var group Group
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&group, id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNotFound
			}
			return fmt.Errorf("load group: %w", err)
		}
		previous = group.K8sName
		if group.K8sNameLocked && name != group.K8sName {
			return ErrNameLocked
		}
		if err := tx.Model(&Group{}).Where("id = ?", id).Update("k8s_name", name).Error; err != nil {
			if errors.Is(err, gorm.ErrDuplicatedKey) {
				return ErrConflict
			}
			return fmt.Errorf("set the group's Kubernetes name: %w", err)
		}
		return nil
	})
	return previous, err
}

// DeleteGroup removes a group along with its memberships and cluster grants.
func (s *Store) DeleteGroup(ctx context.Context, id uint) error {
	return s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var group Group
		if err := tx.Select("id", "k8s_name").First(&group, id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNotFound
			}
			return fmt.Errorf("load group: %w", err)
		}
		clusterIDs := []uint{}
		if err := tx.Model(&GroupClusterAccess{}).Where("group_id = ?", id).
			Pluck("cluster_id", &clusterIDs).Error; err != nil {
			return fmt.Errorf("group cluster access: %w", err)
		}
		for _, clusterID := range clusterIDs {
			if _, err := forgetAgentTeamGroup(tx, clusterID, group.K8sName); err != nil {
				return err
			}
		}
		res := tx.Delete(&Group{}, id)
		if res.Error != nil {
			return fmt.Errorf("delete group: %w", res.Error)
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		if err := tx.Where("group_id = ?", id).Delete(&UserGroup{}).Error; err != nil {
			return fmt.Errorf("delete group memberships: %w", err)
		}
		if err := tx.Where("group_id = ?", id).Delete(&GroupClusterAccess{}).Error; err != nil {
			return fmt.Errorf("delete group cluster access: %w", err)
		}
		return nil
	})
}

// AddGroupMember puts a user into a group. Re-adding an existing member is a
// no-op rather than an error.
func (s *Store) AddGroupMember(ctx context.Context, groupID, userID uint) error {
	member := UserGroup{GroupID: groupID, UserID: userID, Source: GrantSourceLocal}
	err := s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "user_id"}, {Name: "group_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"source"}),
		}).
		Create(&member).Error
	if err != nil {
		return fmt.Errorf("add group member: %w", err)
	}
	return nil
}

// RemoveGroupMember takes a user out of a group.
func (s *Store) RemoveGroupMember(ctx context.Context, groupID, userID uint) error {
	res := s.gdb.WithContext(ctx).
		Where("group_id = ? AND user_id = ?", groupID, userID).
		Delete(&UserGroup{})
	if res.Error != nil {
		return fmt.Errorf("remove group member: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// ListUserAccess returns every direct user grant.
func (s *Store) ListUserAccess(ctx context.Context) ([]UserClusterAccess, error) {
	grants := []UserClusterAccess{}
	err := s.gdb.WithContext(ctx).Order("user_id asc, cluster_id asc").Find(&grants).Error
	if err != nil {
		return nil, fmt.Errorf("list user access: %w", err)
	}
	return grants, nil
}

// ListGroupAccess returns every group grant.
func (s *Store) ListGroupAccess(ctx context.Context) ([]GroupClusterAccess, error) {
	grants := []GroupClusterAccess{}
	err := s.gdb.WithContext(ctx).Order("group_id asc, cluster_id asc").Find(&grants).Error
	if err != nil {
		return nil, fmt.Errorf("list group access: %w", err)
	}
	return grants, nil
}

// AssignUserAccess grants a user access to a cluster, replacing any existing
// grant of the same provenance for that pair.
// A grant written through this path is an administrator's decision, so it is
// stamped local — which is what takes it out of the federation sync's reach,
// including a row that sync had previously derived.
//
// It replaces the *local* row and not the others: a standing decision must not
// silently absorb a directory-derived grant (which the sync would then reconcile
// away) and must not extend or erase a live JIT elevation, which has an approver
// and a clock behind it.
func (s *Store) AssignUserAccess(ctx context.Context, grant *UserClusterAccess) error {
	if grant.Source == "" {
		grant.Source = GrantSourceLocal
	}
	err := s.gdb.WithContext(ctx).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "user_id"}, {Name: "cluster_id"}, {Name: "source"}},
		DoUpdates: clause.AssignmentColumns([]string{
			"k8s_role", "namespaces", "expires_at",
		}),
	}).Create(grant).Error
	if err != nil {
		return fmt.Errorf("assign user access: %w", err)
	}
	return nil
}

// AssignGroupAccess grants a group access to a cluster, replacing any existing
// grant for that pair.
func (s *Store) AssignGroupAccess(ctx context.Context, grant *GroupClusterAccess) error {
	err := s.gdb.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "group_id"}, {Name: "cluster_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"k8s_role", "namespaces"}),
	}).Create(grant).Error
	if err != nil {
		return fmt.Errorf("assign group access: %w", err)
	}
	return nil
}

// RevokeUserAccess drops a user's direct grant on a cluster.
func (s *Store) RevokeUserAccess(ctx context.Context, userID, clusterID uint) error {
	res := s.gdb.WithContext(ctx).
		Where("user_id = ? AND cluster_id = ?", userID, clusterID).
		Delete(&UserClusterAccess{})
	if res.Error != nil {
		return fmt.Errorf("revoke user access: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// RevokeGroupAccess drops a group's grant on a cluster.
//
// The group's team confirmation on that cluster goes with it. The agent package
// applied there still names the group until the next re-apply, but nothing says
// the *next* package will: were the confirmation kept, a later grant would be
// asserted at once against an agent that may no longer allow it, and the
// cluster would refuse every call its members make. A later grant waits for a
// fresh confirmation instead.
func (s *Store) RevokeGroupAccess(ctx context.Context, groupID, clusterID uint) error {
	return s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Where("group_id = ? AND cluster_id = ?", groupID, clusterID).
			Delete(&GroupClusterAccess{})
		if res.Error != nil {
			return fmt.Errorf("revoke group access: %w", res.Error)
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		var group Group
		if err := tx.Select("id", "k8s_name").First(&group, groupID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return fmt.Errorf("load group: %w", err)
		}
		_, err := forgetAgentTeamGroup(tx, clusterID, group.K8sName)
		return err
	})
}

// ForgetAgentTeamGroup withdraws the confirmation of one team group on one
// cluster. The proxy calls it when the cluster itself shows the confirmation was
// wrong: its agent refused to assert the group, so the package applied there
// does not name it. The group then waits again until an administrator confirms
// a re-apply. It reports whether it changed anything: a group that was not
// confirmed is left alone, and so is a cluster that no longer exists.
func (s *Store) ForgetAgentTeamGroup(ctx context.Context, clusterID uint, name string) (bool, error) {
	changed := false
	err := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		changed, err = forgetAgentTeamGroup(tx, clusterID, name)
		return err
	})
	return changed, err
}

// ForgetAgentReadOnlyGroup is ForgetAgentTeamGroup for `kubemg:readonly`.
func (s *Store) ForgetAgentReadOnlyGroup(ctx context.Context, clusterID uint) (bool, error) {
	res := s.gdb.WithContext(ctx).Model(&Cluster{}).
		Where("id = ? AND agent_read_only_group", clusterID).
		Update("agent_read_only_group", false)
	if res.Error != nil {
		return false, fmt.Errorf("forget agent read-only group: %w", res.Error)
	}
	return res.RowsAffected > 0, nil
}

// forgetAgentTeamGroup drops a group from a cluster's confirmed team groups.
//
// The list is read and written back under a lock on the cluster's row, as
// ConfirmAgentTeamGroups does, so two writers cannot each start from the same
// list and one undo the other: a confirmation that lands between the read and
// the write would otherwise be dropped, and a withdrawal resurrected.
func forgetAgentTeamGroup(tx *gorm.DB, clusterID uint, name string) (bool, error) {
	var cluster Cluster
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
		Select("id", "agent_team_groups").First(&cluster, clusterID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("load cluster team groups: %w", err)
	}
	kept := WithoutTeamGroup(cluster.AgentTeamGroups, name)
	if kept == cluster.AgentTeamGroups {
		return false, nil
	}
	if err := tx.Model(&Cluster{}).Where("id = ?", clusterID).
		Update("agent_team_groups", kept).Error; err != nil {
		return false, fmt.Errorf("forget agent team group: %w", err)
	}
	return true, nil
}

// Clusters returns every registered cluster, for admin views that must show the
// full inventory regardless of grants.
func (s *Store) Clusters(ctx context.Context) ([]Cluster, error) {
	clusters := []Cluster{}
	if err := s.gdb.WithContext(ctx).Order("name asc").Find(&clusters).Error; err != nil {
		return nil, fmt.Errorf("list clusters: %w", err)
	}
	return clusters, nil
}
