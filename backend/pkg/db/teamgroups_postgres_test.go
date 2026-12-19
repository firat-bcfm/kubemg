package db

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/kubemg/kubemg/backend/pkg/config"
)

// These tests run the queries team groups depend on against a real PostgreSQL:
// the JOIN AccessForUser scans into an embedded struct, the confirmation that a
// revoked grant or a deleted group must clear, the row lock two writers of the
// confirmed list share, and the backfill of Kubernetes names. A fake cannot say
// whether the SQL is right.
//
// They need a server and skip without one. Point KUBEMG_TEST_POSTGRES_DSN at a
// database you do not mind a schema being created and dropped in, for instance
//
//	docker run --rm -e POSTGRES_PASSWORD=x -p 5432:5432 postgres:16-alpine
//	KUBEMG_TEST_POSTGRES_DSN='host=localhost user=postgres password=x dbname=postgres sslmode=disable'
//
// Each test works in a schema of its own, dropped afterwards.
func postgresStore(t *testing.T) (*Store, *gorm.DB) {
	t.Helper()
	dsn := os.Getenv("KUBEMG_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("KUBEMG_TEST_POSTGRES_DSN is not set; skipping the PostgreSQL-backed team group tests")
	}
	cfg := config.DB{MaxOpenConns: 8, MaxIdleConns: 4, ConnMaxLifetime: time.Hour}

	admin, err := open(postgres.Open(dsn), cfg)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	schema := fmt.Sprintf("tg_test_%d", time.Now().UnixNano())
	if err := admin.Exec("CREATE SCHEMA " + schema).Error; err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_ = admin.Exec("DROP SCHEMA " + schema + " CASCADE").Error
		if pool, err := admin.DB(); err == nil {
			_ = pool.Close()
		}
	})

	gdb, err := open(postgres.Open(dsn+" search_path="+schema), cfg)
	if err != nil {
		t.Fatalf("connect to the schema: %v", err)
	}
	t.Cleanup(func() {
		if pool, err := gdb.DB(); err == nil {
			_ = pool.Close()
		}
	})
	if err := Migrate(gdb); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return NewStore(gdb), gdb
}

func seedTeam(t *testing.T, gdb *gorm.DB) (user User, clusters [2]Cluster) {
	t.Helper()
	user = User{Username: "bob", PasswordHash: "x"}
	if err := gdb.Create(&user).Error; err != nil {
		t.Fatalf("user: %v", err)
	}
	for i := range clusters {
		clusters[i] = Cluster{Name: fmt.Sprintf("edge-%d", i+1), APIURL: "https://example.invalid"}
		if err := gdb.Create(&clusters[i]).Error; err != nil {
			t.Fatalf("cluster: %v", err)
		}
	}
	return user, clusters
}

func seedGroup(t *testing.T, store *Store, gdb *gorm.DB, display, k8s string, user User, grants ...Cluster) Group {
	t.Helper()
	ctx := context.Background()
	group := Group{Name: display, K8sName: k8s}
	if err := store.CreateGroup(ctx, &group); err != nil {
		t.Fatalf("create group %q: %v", display, err)
	}
	if err := gdb.Create(&UserGroup{UserID: user.ID, GroupID: group.ID}).Error; err != nil {
		t.Fatalf("membership: %v", err)
	}
	for _, cluster := range grants {
		if err := store.AssignGroupAccess(ctx, &GroupClusterAccess{GroupID: group.ID, ClusterID: cluster.ID, K8sRole: K8sRoleView}); err != nil {
			t.Fatalf("grant: %v", err)
		}
	}
	return group
}

// The access a person holds on a cluster carries the Kubernetes name of each
// group whose grant is on *that* cluster, whatever the display name is.
func TestAccessForUserCarriesTheKubernetesNameOfEachGrantsGroup(t *testing.T) {
	store, gdb := postgresStore(t)
	user, clusters := seedTeam(t, gdb)
	seedGroup(t, store, gdb, "Payments Team", "payments", user, clusters[0])
	seedGroup(t, store, gdb, "SRE (EU)", "sre", user, clusters[0], clusters[1])
	// A group the person is in with no grant on any cluster is carried nowhere.
	seedGroup(t, store, gdb, "Bystanders", "bystanders", user)

	access, err := store.AccessForUser(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("access: %v", err)
	}
	if got := access[clusters[0].ID].TeamGroups; !slices.Equal(got, []string{"payments", "sre"}) {
		t.Fatalf("cluster 1 team groups = %v, want payments and sre", got)
	}
	if got := access[clusters[1].ID].TeamGroups; !slices.Equal(got, []string{"sre"}) {
		t.Fatalf("cluster 2 team groups = %v, want sre only", got)
	}
}

// What the agent package lists and what an administrator confirms is the
// Kubernetes name of the groups granted the cluster, sorted.
func TestTeamGroupsForClusterListsKubernetesNames(t *testing.T) {
	store, gdb := postgresStore(t)
	user, clusters := seedTeam(t, gdb)
	seedGroup(t, store, gdb, "Zeta Team", "zeta", user, clusters[0])
	seedGroup(t, store, gdb, "Alpha Team", "alpha", user, clusters[0])
	seedGroup(t, store, gdb, "Elsewhere", "elsewhere", user, clusters[1])

	got, err := store.TeamGroupsForCluster(context.Background(), clusters[0].ID)
	if err != nil || !slices.Equal(got, []string{"alpha", "zeta"}) {
		t.Fatalf("team groups = %v, %v; want alpha and zeta", got, err)
	}
}

// Taking a grant away, or deleting the group, forgets the confirmation on the
// cluster it was granted — and only that group's.
func TestRevokingOrDeletingAGroupClearsItsConfirmation(t *testing.T) {
	store, gdb := postgresStore(t)
	ctx := context.Background()
	user, clusters := seedTeam(t, gdb)
	a := seedGroup(t, store, gdb, "Team A", "a", user, clusters[0])
	b := seedGroup(t, store, gdb, "Team B", "b", user, clusters[0])
	if err := store.ConfirmAgentTeamGroups(ctx, clusters[0].ID, []string{"a", "b"}, false); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	confirmed := func() string {
		got, err := store.ClusterByID(ctx, clusters[0].ID)
		if err != nil {
			t.Fatalf("cluster: %v", err)
		}
		return got.AgentTeamGroups
	}

	if err := store.RevokeGroupAccess(ctx, a.ID, clusters[0].ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if got := confirmed(); got != "b" {
		t.Fatalf("after the revoke the confirmed list is %q, want b", got)
	}
	if err := store.DeleteGroup(ctx, b.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if got := confirmed(); got != "" {
		t.Fatalf("after the delete the confirmed list is %q, want none", got)
	}
}

// A Kubernetes name is unique among the groups that have one, so two teams can
// never be bound to the same RBAC subject; a display name stays free.
func TestKubernetesNameIsUnique(t *testing.T) {
	store, _ := postgresStore(t)
	ctx := context.Background()
	if err := store.CreateGroup(ctx, &Group{Name: "SRE", K8sName: "sre"}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateGroup(ctx, &Group{Name: "S.R.E.", K8sName: "sre"}); err == nil {
		t.Fatal("two groups were given the Kubernetes name sre")
	}
	if err := store.CreateGroup(ctx, &Group{Name: "SRE (EU)", K8sName: "sre-eu"}); err != nil {
		t.Fatalf("a distinct Kubernetes name was refused: %v", err)
	}
}

// Writers of the confirmed list take the cluster's row in turn. Withdrawing
// every name from separate connections at once must leave none behind: without
// the lock two of them read the same list and the later write brings back what
// the earlier one removed.
func TestConcurrentWithdrawalsDoNotResurrectAName(t *testing.T) {
	store, gdb := postgresStore(t)
	ctx := context.Background()
	_, clusters := seedTeam(t, gdb)
	names := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	if err := store.ConfirmAgentTeamGroups(ctx, clusters[0].ID, names, false); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, len(names))
	for _, name := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := store.ForgetAgentTeamGroup(ctx, clusters[0].ID, name); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("withdraw: %v", err)
	}
	got, err := store.ClusterByID(ctx, clusters[0].ID)
	if err != nil || got.AgentTeamGroups != "" {
		t.Fatalf("confirmed list = %q (%v), want every name withdrawn", got.AgentTeamGroups, err)
	}
}

// Groups that predate Kubernetes names get the slug of their display name when
// the schema is migrated, and a name set by hand is kept.
func TestMigrateBackfillsKubernetesNames(t *testing.T) {
	store, gdb := postgresStore(t)
	ctx := context.Background()
	for _, g := range []Group{
		{Name: "Platform Team"}, {Name: "SRE"}, {Name: "Chosen By Hand", K8sName: "my-pick"},
	} {
		if err := gdb.Select("Name", "K8sName").Create(&g).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := Migrate(gdb); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	groups, err := store.ListGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, g := range groups {
		got[g.Name] = g.K8sName
	}
	want := map[string]string{"Platform Team": "platform-team", "SRE": "sre", "Chosen By Hand": "my-pick"}
	for name, k8s := range want {
		if got[name] != k8s {
			t.Fatalf("%q: Kubernetes name %q, want %q (all: %v)", name, got[name], k8s, got)
		}
	}
}

// The migration never stops the gateway and never chooses between groups. A
// group whose name slugs to nothing, and every group that shares a slug, is left
// without a Kubernetes name, with a warning naming each; the rest are named.
func TestMigrateLeavesCollidingAndUnusableNamesEmpty(t *testing.T) {
	store, gdb := postgresStore(t)
	ctx := context.Background()
	for _, name := range []string{"Platform Team", "platform-team", "Fine", "\u958b\u767a", "Taken"} {
		if err := gdb.Select("Name", "K8sName").Create(&Group{Name: name}).Error; err != nil {
			t.Fatal(err)
		}
	}
	// A name already chosen by hand, which a group slugging to it must not take.
	if err := gdb.Select("Name", "K8sName").Create(&Group{Name: "Chosen", K8sName: "taken"}).Error; err != nil {
		t.Fatal(err)
	}

	warnings, err := backfillGroupK8sNames(gdb)
	if err != nil {
		t.Fatalf("the backfill must not refuse: %v", err)
	}
	if err := Migrate(gdb); err != nil {
		t.Fatalf("migrate must still start: %v", err)
	}
	for _, want := range []string{"Platform Team", "platform-team", "\u958b\u767a", "Taken"} {
		if !strings.Contains(strings.Join(warnings, "\n"), want) {
			t.Errorf("no warning names %q: %v", want, warnings)
		}
	}
	groups, err := store.ListGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, g := range groups {
		got[g.Name] = g.K8sName
	}
	want := map[string]string{
		"Platform Team": "", "platform-team": "", // both share a slug, so neither is given it
		"\u958b\u767a": "", "Taken": "", // no usable slug; its slug belongs to another group
		"Fine": "fine", "Chosen": "taken",
	}
	for name, k8s := range want {
		if got[name] != k8s {
			t.Errorf("%q: Kubernetes name %q, want %q (all: %v)", name, got[name], k8s, got)
		}
	}
}

// A name can be set until a cluster confirms it. Once confirmed it is fixed, and
// stays fixed when the confirmation is later withdrawn.
func TestKubernetesNameIsEditableUntilConfirmed(t *testing.T) {
	store, gdb := postgresStore(t)
	ctx := context.Background()
	user, clusters := seedTeam(t, gdb)
	group := seedGroup(t, store, gdb, "Ödeme Ekibi", "", user, clusters[0])

	if _, err := store.SetGroupK8sName(ctx, group.ID, "payments"); err != nil {
		t.Fatalf("naming an unconfirmed group: %v", err)
	}
	if _, err := store.SetGroupK8sName(ctx, group.ID, "payments-eu"); err != nil {
		t.Fatalf("renaming before any confirmation: %v", err)
	}
	if err := store.ConfirmAgentTeamGroups(ctx, clusters[0].ID, []string{"payments-eu"}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetGroupK8sName(ctx, group.ID, "payments"); !errors.Is(err, ErrNameLocked) {
		t.Fatalf("renaming a confirmed name: %v, want ErrNameLocked", err)
	}
	// Setting the same name again changes nothing and is not refused.
	if _, err := store.SetGroupK8sName(ctx, group.ID, "payments-eu"); err != nil {
		t.Fatalf("setting the same name: %v", err)
	}

	// The confirmation is withdrawn; the name stays fixed.
	if _, err := store.ForgetAgentTeamGroup(ctx, clusters[0].ID, "payments-eu"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetGroupK8sName(ctx, group.ID, "other"); !errors.Is(err, ErrNameLocked) {
		t.Fatalf("renaming after the confirmation was withdrawn: %v, want ErrNameLocked", err)
	}
}

// A name another group has is refused, and an unknown group is not found.
func TestSetKubernetesNameRefusesADuplicate(t *testing.T) {
	store, gdb := postgresStore(t)
	ctx := context.Background()
	user, _ := seedTeam(t, gdb)
	a := seedGroup(t, store, gdb, "A", "alpha", user)
	b := seedGroup(t, store, gdb, "B", "beta", user)
	if _, err := store.SetGroupK8sName(ctx, b.ID, "alpha"); !errors.Is(err, ErrConflict) {
		t.Fatalf("a duplicate name: %v, want ErrConflict", err)
	}
	if _, err := store.SetGroupK8sName(ctx, 9999, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown group: %v, want ErrNotFound", err)
	}
	_ = a
}

// An install that confirmed names before the lock existed has them locked by the
// migration, so the rule holds after an upgrade.
func TestMigrateLocksNamesAlreadyConfirmed(t *testing.T) {
	store, gdb := postgresStore(t)
	ctx := context.Background()
	user, clusters := seedTeam(t, gdb)
	confirmed := seedGroup(t, store, gdb, "Confirmed", "conf", user, clusters[0])
	free := seedGroup(t, store, gdb, "Free", "free", user, clusters[0])
	if err := gdb.Model(&Cluster{}).Where("id = ?", clusters[0].ID).Update("agent_team_groups", "conf").Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Model(&Group{}).Where("1 = 1").Update("k8s_name_locked", false).Error; err != nil {
		t.Fatal(err)
	}
	if err := Migrate(gdb); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetGroupK8sName(ctx, confirmed.ID, "renamed"); !errors.Is(err, ErrNameLocked) {
		t.Fatalf("a name confirmed before the lock existed: %v, want ErrNameLocked", err)
	}
	if _, err := store.SetGroupK8sName(ctx, free.ID, "renamed"); err != nil {
		t.Fatalf("an unconfirmed name: %v", err)
	}
}

// The confirmation of kubemg:readonly is set only when the request says so, kept
// by one that does not, and withdrawn once.
func TestPostgresReadOnlyGroupConfirmation(t *testing.T) {
	store, gdb := postgresStore(t)
	ctx := context.Background()
	cluster := Cluster{Name: "ro", ConnectionMode: ModeAgent}
	if err := gdb.Create(&cluster).Error; err != nil {
		t.Fatalf("create cluster: %v", err)
	}
	for i, step := range []struct{ send, want bool }{{false, false}, {true, true}, {false, true}} {
		if err := store.ConfirmAgentTeamGroups(ctx, cluster.ID, nil, step.send); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		got, err := store.ClusterByID(ctx, cluster.ID)
		if err != nil || got.AgentReadOnlyGroup != step.want {
			t.Fatalf("step %d: confirmed = %v (%v), want %v", i, got.AgentReadOnlyGroup, err, step.want)
		}
	}
	for i, want := range []bool{true, false} {
		changed, err := store.ForgetAgentReadOnlyGroup(ctx, cluster.ID)
		if err != nil || changed != want {
			t.Fatalf("withdrawal %d: changed = %v (%v), want %v", i, changed, err, want)
		}
	}
}
