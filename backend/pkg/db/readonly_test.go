package db

import (
	"slices"
	"testing"
	"time"
)

func at(t time.Time) *time.Time { return &t }

// The rule the whole feature rests on: the mode and the credential only lower.
func TestEffectiveGrantOnlyLowers(t *testing.T) {
	now := time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)
	prod := &Cluster{ID: 1, Environment: EnvProd}

	cases := []struct {
		name        string
		systemRole  string
		grant       *UserClusterAccess
		wantRole    string
		wantTeams   bool // the team groups stay on the call
		wantNoGrant bool
	}{
		{name: "administrator, who has no stored grant", systemRole: SystemRoleAdmin, wantRole: K8sRoleView},
		{name: "super admin", systemRole: SystemRoleSuperAdmin, wantRole: K8sRoleView},
		{name: "edit grant", grant: &UserClusterAccess{K8sRole: K8sRoleEdit}, wantRole: K8sRoleView},
		{name: "cluster-admin grant", grant: &UserClusterAccess{K8sRole: K8sRoleClusterAdmin}, wantRole: K8sRoleView},
		{name: "view grant stays view", grant: &UserClusterAccess{K8sRole: K8sRoleView}, wantRole: K8sRoleView},
		{name: "empty role is read as view already", grant: &UserClusterAccess{}, wantRole: ""},
		// A level below view must not be raised to it, and reads only through
		// its team groups.
		{name: "a role below view", grant: &UserClusterAccess{K8sRole: "custom"}, wantRole: "custom", wantTeams: true},
		{name: "no access stays no access", wantNoGrant: true},
	}
	lowered := []struct {
		name       string
		mode       ReadOnlyState
		credential bool
	}{
		{"mode", ReadOnlyState{Until: at(now.Add(time.Hour)), Scope: ReadOnlyScopeProduction}, false},
		{"credential", ReadOnlyState{}, true},
		{"both", ReadOnlyState{Scope: ReadOnlyScopeAll}, true},
	}
	for _, tc := range cases {
		for _, by := range lowered {
			t.Run(tc.name+" by "+by.name, func(t *testing.T) {
				user := &User{ID: 7, SystemRole: tc.systemRole, ReadOnlyUntil: by.mode.Until, ReadOnlyScope: by.mode.Scope}
				user.Normalize()
				grants := map[uint]UserClusterAccess{}
				if tc.grant != nil {
					grant := *tc.grant
					grant.Namespaces = "team-a"
					grant.TeamGroups = []string{"payments"}
					grants[1] = grant
				}
				got, ok := EffectiveGrant(user, prod, grants, by.credential, now)
				if ok == tc.wantNoGrant {
					t.Fatalf("access = %v, want %v", ok, !tc.wantNoGrant)
				}
				if tc.wantNoGrant {
					return
				}
				if got.K8sRole != tc.wantRole {
					t.Fatalf("role = %q, want %q", got.K8sRole, tc.wantRole)
				}
				if got.ReadOnly == nil || got.ReadOnly.Credential != by.credential {
					t.Fatalf("limit = %+v, want it to say what lowered the grant", got.ReadOnly)
				}
				if got.ReadOnly.TeamsWithheld == tc.wantTeams {
					t.Fatalf("teams withheld = %v", got.ReadOnly.TeamsWithheld)
				}
				if tc.grant != nil {
					if got.HeldRole() != tc.grant.K8sRole {
						t.Fatalf("held role = %q, want %q", got.HeldRole(), tc.grant.K8sRole)
					}
					if !slices.Equal(got.NamespaceList(), []string{"team-a"}) {
						t.Fatalf("namespaces = %v, want the grant's own", got.NamespaceList())
					}
				}
			})
		}
	}
}

// A live elevation is merged into the grant before the limit is applied, so it
// does not lift it.
func TestEffectiveGrantCapsALiveElevation(t *testing.T) {
	now := time.Now()
	standing := UserClusterAccess{K8sRole: K8sRoleView}
	elevation := UserClusterAccess{K8sRole: K8sRoleClusterAdmin, Source: GrantSourceJIT, ExpiresAt: at(now.Add(time.Hour))}
	grants := map[uint]UserClusterAccess{1: MergeAccess(standing, elevation)}
	cluster := &Cluster{ID: 1, Environment: EnvProd}

	user := &User{ID: 7, SystemRole: SystemRoleUser}
	if got, _ := EffectiveGrant(user, cluster, grants, false, now); got.K8sRole != K8sRoleClusterAdmin || got.ReadOnly != nil {
		t.Fatalf("with the mode off the elevation should hold: %+v", got)
	}
	user.ReadOnlyScope = ReadOnlyScopeProduction
	if got, _ := EffectiveGrant(user, cluster, grants, false, now); got.K8sRole != K8sRoleView {
		t.Fatalf("role = %q under the mode, want view", got.K8sRole)
	}
}

func TestReadOnlyScopeAndExpiry(t *testing.T) {
	end := time.Date(2026, 12, 19, 18, 0, 0, 0, time.UTC)
	prod, staging := &Cluster{Environment: EnvProd}, &Cluster{Environment: EnvStaging}
	cases := []struct {
		name          string
		state         ReadOnlyState
		now           time.Time
		prod, staging bool
	}{
		{"off", ReadOnlyState{}, end, false, false},
		{"production", ReadOnlyState{Until: &end, Scope: ReadOnlyScopeProduction}, end.Add(-time.Hour), true, false},
		{"all", ReadOnlyState{Until: &end, Scope: ReadOnlyScopeAll}, end.Add(-time.Hour), true, true},
		{"a scope this build does not know", ReadOnlyState{Until: &end, Scope: "team"}, end.Add(-time.Hour), true, true},
		{"an end with no scope", ReadOnlyState{Until: &end}, end.Add(-time.Hour), true, true},
		{"the last moment", ReadOnlyState{Until: &end, Scope: ReadOnlyScopeAll}, end.Add(-time.Nanosecond), true, true},
		{"the end itself", ReadOnlyState{Until: &end, Scope: ReadOnlyScopeAll}, end, false, false},
		{"until turned off", ReadOnlyState{Scope: ReadOnlyScopeProduction}, end.AddDate(1, 0, 0), true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.state.Covers(prod, tc.now); got != tc.prod {
				t.Errorf("production covered = %v, want %v", got, tc.prod)
			}
			if got := tc.state.Covers(staging, tc.now); got != tc.staging {
				t.Errorf("staging covered = %v, want %v", got, tc.staging)
			}
		})
	}
}

func TestReadOnlyNarrower(t *testing.T) {
	now := time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)
	in := func(h int, scope string) ReadOnlyState {
		return ReadOnlyState{Until: at(now.Add(time.Duration(h) * time.Hour)), Scope: scope}
	}
	const production, all = ReadOnlyScopeProduction, ReadOnlyScopeAll
	cases := []struct {
		name          string
		current, next ReadOnlyState
		want          bool
	}{
		{"nothing on", ReadOnlyState{}, in(1, production), false},
		{"ended already", in(-1, all), in(1, production), false},
		{"later end", in(1, production), in(4, production), false},
		{"wider scope", in(4, production), in(4, all), false},
		{"no end at all", in(4, production), ReadOnlyState{Scope: production}, false},
		{"the same again", in(4, all), in(4, all), false},
		{"earlier end", in(4, production), in(1, production), true},
		{"fewer clusters", in(4, all), in(8, production), true},
		{"wider but sooner", in(4, production), in(1, all), true},
		{"an end where there was none", ReadOnlyState{Scope: production}, in(8, production), true},
		{"fewer than an unknown scope", in(4, "team"), in(8, production), true},
	}
	for _, tc := range cases {
		if got := tc.next.Narrower(tc.current, now); got != tc.want {
			t.Errorf("%s: narrower = %v, want %v", tc.name, got, tc.want)
		}
	}
}
