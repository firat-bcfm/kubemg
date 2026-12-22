package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/kubemg/kubemg/backend/pkg/auth"
	"github.com/kubemg/kubemg/backend/pkg/bastion"
	"github.com/kubemg/kubemg/backend/pkg/credentials"
	"github.com/kubemg/kubemg/backend/pkg/db"
	"github.com/kubemg/kubemg/backend/pkg/guardrails"
	"github.com/kubemg/kubemg/backend/pkg/k8s"
)

func TestMain(m *testing.M) {
	gin.SetMode(gin.TestMode)
	m.Run()
}

// fakeStore is an in-memory Store used to exercise the HTTP layer without a
// live PostgreSQL instance.
// fakeStore is the database as the handlers see it. Agents, audit writers and
// background jobs reach it from goroutines of their own, so a method that
// touches a row they share takes mu, and hands out a copy of a user or cluster
// the way a query does, never the row itself.
type fakeStore struct {
	mu sync.Mutex

	users        map[uint]*db.User
	clusters     map[uint]*db.Cluster
	access       map[uint]map[uint]db.UserClusterAccess // userID -> clusterID -> grant
	groups       map[uint]*db.Group
	members      map[uint]map[uint]bool                  // groupID -> userID -> member
	memberSource map[uint]map[uint]string                // groupID -> userID -> local|sso
	groupAccess  map[uint]map[uint]db.GroupClusterAccess // groupID -> clusterID -> grant
	audit        []db.AuditEvent
	// recordings stands in for the terminal_sessions table.
	recordings []db.TerminalSession
	// machineTokens stands in for the machine_tokens table; see
	// machine_fake_test.go.
	machineTokens []*db.MachineToken
	// issuances stands in for the kubeconfig_issuances table; see
	// kubeconfig_fake_test.go. issuanceErr and revokedIDsErr make the register
	// unreadable, which is the case the fail-open rule is about.
	issuances []*db.KubeconfigIssuance
	// installTickets stands in for agent_install_tickets, keyed by hash; see
	// agent_install_test.go. installTicketErr makes it unreadable.
	installTickets   map[string]fakeInstallTicket
	installTicketErr error
	issuanceErr      error
	revokedIDsErr    error
	settings         map[string]string
	// sources holds the observability datasources, keyed the way the table is:
	// one per cluster per kind.
	sources map[uint]map[string]db.ObservabilitySource
	// helmRepos stands in for helm_repositories, keyed by name the way the
	// table's unique index is; helmCharts is that repository's catalogue, keyed
	// by repository id.
	helmRepos  map[string]*db.HelmRepository
	helmCharts map[uint][]db.HelmChart
	// appTemplates stands in for app_templates, keyed by name the way the
	// table's unique index is; see app_templates_fake_test.go.
	appTemplates map[string]*db.AppTemplate
	// consoles holds the external console links, keyed the same way.
	consoles map[uint]map[string]db.ClusterConsole
	// costRates holds each cluster's unit prices; costRatesErr fails every read.
	costRates    map[uint]db.ClusterCostRates
	vulnScanning map[uint]db.ClusterVulnScanning
	vulnSummaries map[uint][]db.VulnWorkloadSummary
	// vulnIntel holds the KEV/EPSS state; nil maps read as never configured.
	vulnIntel       map[string]db.VulnIntelSource
	vulnKEV         map[string]db.VulnKEVEntry
	vulnEPSS        map[string]db.VulnEPSSEntry
	vulnAcceptances []db.VulnAcceptance
	costRatesErr error
	// teamGroupsErr makes the groups granted a cluster unreadable, for the
	// fail-closed render and confirmation.
	teamGroupsErr error
	// hiddenCRDs is each cluster's sidebar curation: the resources an admin
	// took off the list, keyed plural.group.
	hiddenCRDs map[uint][]string
	// Federation: the providers and the rules that say what an external group is
	// worth. Keyed by id like the tables they stand in for.
	providers   map[uint]*db.SSOProviderConfig
	mappings    map[uint]*db.SSOGroupMapping
	syncResults map[string]*db.SSOSyncResult
	syncErr     error
	// syncedIdentities records what the handlers passed down, so a test can
	// assert on the identity a protocol engine resolved rather than only on the
	// session that came back.
	syncedIdentities []db.SSOIdentity
	nextID           uint
	// leases stands in for the leases table: name -> holder. A background job's
	// fake acquisition is decided from here, so a test can put a *different*
	// holder in and assert the job stays put.
	leases     map[string]string
	leaseErr   error
	leaseCalls int
	createErr  error
	// pruned records the cutoff of every retention pass, so a test can assert
	// on the window the pruner chose rather than only on what survived.
	pruned   []time.Time
	pruneErr error
	// recordingPruneErr fails a recording prune after it has removed rows, the
	// way a batch failing after earlier ones committed does.
	recordingPruneErr error
	// alarms holds the channel and rule tables; see alarms_fake_test.go.
	alarms *alarmTables

	forwarders   map[uint]*db.AuditForwarder
	forwarderErr error
	// guardrails stands in for the guardrail_policies table; see
	// guardrails_fake_test.go.
	guardrails map[uint]*db.GuardrailPolicy
	// jit stands in for the jit_requests table, and jitGrants for the temporary
	// rows of user_cluster_access an approval writes — a second dimension because
	// `access` above cannot hold two provenances for one (user, cluster), which is
	// exactly the shape the real table gained. See jit_fake_test.go.
	jit       map[string]*db.JitRequest
	jitGrants map[uint]map[uint]db.UserClusterAccess
	// postureAcks stands in for the posture_acknowledgements table, keyed by its
	// natural key; see posture_fake_test.go.
	postureAcks map[string]*db.PostureAcknowledgement
	// mfa stands in for the second-factor tables; see mfa_fake_test.go.
	// mfaErr makes every one of them unreadable.
	mfa    *mfaTables
	mfaErr error
	// cli stands in for cli_device_codes and cli_sessions; see
	// cli_fake_test.go. cliErr makes the session reads fail.
	cli    *cliTables
	cliErr error
	// now is the clock the fake resolves expiring grants against. A test that
	// moves an elevation past its window sets it, so the fake and the workflow
	// engine agree about what time it is — two clocks would make the expiry
	// assertions depend on how long the test took to run.
	now func() time.Time
	// smtp stands in for smtp_configs; see password_policy_test.go.
	smtp *db.SMTPConfig
	// aiModel stands in for ai_model_configs; see ai_model_test.go.
	aiModel     *db.AIModelConfig
	aiQuestions map[uint]int
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		users:        map[uint]*db.User{},
		clusters:     map[uint]*db.Cluster{},
		access:       map[uint]map[uint]db.UserClusterAccess{},
		groups:       map[uint]*db.Group{},
		members:      map[uint]map[uint]bool{},
		memberSource: map[uint]map[uint]string{},
		groupAccess:  map[uint]map[uint]db.GroupClusterAccess{},
		settings:     map[string]string{},
		sources:      map[uint]map[string]db.ObservabilitySource{},
		helmRepos:    map[string]*db.HelmRepository{},
		helmCharts:   map[uint][]db.HelmChart{},
		appTemplates: map[string]*db.AppTemplate{},
		consoles:     map[uint]map[string]db.ClusterConsole{},
		costRates:    map[uint]db.ClusterCostRates{},
		vulnScanning: map[uint]db.ClusterVulnScanning{},
		vulnSummaries: map[uint][]db.VulnWorkloadSummary{},
		hiddenCRDs:   map[uint][]string{},
		providers:    map[uint]*db.SSOProviderConfig{},
		mappings:     map[uint]*db.SSOGroupMapping{},
		syncResults:  map[string]*db.SSOSyncResult{},
		leases:       map[string]string{},
		nextID:       1,
	}
}

func (f *fakeStore) addUser(username, password, role string) *db.User {
	hash, err := auth.HashPassword(password)
	if err != nil {
		panic(err)
	}
	user := &db.User{
		ID:           f.nextID,
		Username:     username,
		PasswordHash: hash,
		Role:         role,
		SystemRole:   role,
		IsActive:     true,
		CreatedAt:    time.Now(),
	}
	f.nextID++
	f.users[user.ID] = user
	return user
}

// addSuperAdmin is the protected top-level account. The legacy role column is
// what the JWT and the admin middleware read, so it stays "admin"; the system
// role is what the IAM rules reason about.
func (f *fakeStore) addSuperAdmin(username, password string) *db.User {
	user := f.addUser(username, password, db.RoleAdmin)
	user.SystemRole = db.SystemRoleSuperAdmin
	return user
}

// addRecordingViewer is an administrator who also holds the recording-viewer
// capability — the account that may replay somebody else's session. The two are
// separate on purpose, so a test that only needs an admin does not accidentally
// assert that every admin can watch recordings.
func (f *fakeStore) addRecordingViewer(username, password string) *db.User {
	user := f.addUser(username, password, db.RoleAdmin)
	user.CanViewRecordings = true
	return user
}

func (f *fakeStore) addGroup(name string) *db.Group {
	group := &db.Group{ID: f.nextID, Name: name, K8sName: db.TeamGroupSlug(name), CreatedAt: time.Now()}
	f.nextID++
	f.groups[group.ID] = group
	return group
}

func (f *fakeStore) addCluster(name, environment string) *db.Cluster {
	cluster := &db.Cluster{
		ID:                  f.nextID,
		Name:                name,
		Environment:         environment,
		APIURL:              "https://" + name + ".example.com:6443",
		ServiceAccountToken: "secret-token",
		CACertData:          base64.StdEncoding.EncodeToString([]byte(testPEM)),
		Status:              db.StatusPending,
		ConnectionMode:      db.ModeDirect,
		CreatedAt:           time.Now(),
	}
	f.nextID++
	f.clusters[cluster.ID] = cluster
	return cluster
}

// addAgentCluster registers a cluster that is reached through a tunnel rather
// than by dialling its API server.
func (f *fakeStore) addAgentCluster(name, environment, token string) *db.Cluster {
	cluster := &db.Cluster{
		ID:             f.nextID,
		Name:           name,
		Environment:    environment,
		Status:         db.StatusPending,
		ConnectionMode: db.ModeAgent,
		AgentToken:     token,
		CreatedAt:      time.Now(),
	}
	f.nextID++
	f.clusters[cluster.ID] = cluster
	return cluster
}

func (f *fakeStore) grant(userID, clusterID uint, role string, namespaces []string) {
	if f.access[userID] == nil {
		f.access[userID] = map[uint]db.UserClusterAccess{}
	}
	f.access[userID][clusterID] = db.UserClusterAccess{
		ID:         f.nextID,
		UserID:     userID,
		ClusterID:  clusterID,
		K8sRole:    role,
		Namespaces: db.JoinNamespaces(namespaces),
	}
	f.nextID++
}

func (f *fakeStore) UserByUsername(_ context.Context, username string) (*db.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.Username == username {
			out := *u
			return &out, nil
		}
	}
	return nil, db.ErrNotFound
}

func (f *fakeStore) UserByID(_ context.Context, id uint) (*db.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, ok := f.users[id]; ok {
		out := *u
		return &out, nil
	}
	return nil, db.ErrNotFound
}

func (f *fakeStore) ClustersForUser(_ context.Context, user *db.User) ([]db.Cluster, error) {
	effective, _ := f.AccessForUser(context.Background(), user.ID)
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []db.Cluster{}
	for id, cluster := range f.clusters {
		if !user.IsAdmin() {
			if _, ok := effective[id]; !ok {
				continue
			}
		}
		out = append(out, *cluster)
	}
	return out, nil
}

func (f *fakeStore) AccessForUser(_ context.Context, userID uint) (map[uint]db.UserClusterAccess, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[uint]db.UserClusterAccess{}
	for clusterID, grant := range f.access[userID] {
		out[clusterID] = grant
	}
	// Live temporary elevations, merged on top exactly as the store does it: an
	// expired one is dropped here rather than waiting for a sweeper, because that
	// is the behaviour the proxy depends on.
	now := f.clock()
	for clusterID, grant := range f.jitGrants[userID] {
		if grant.ExpiresAt != nil && !grant.ExpiresAt.After(now) {
			continue
		}
		if existing, ok := out[clusterID]; ok {
			out[clusterID] = db.MergeAccess(existing, grant)
			continue
		}
		out[clusterID] = grant
	}
	for groupID, users := range f.members {
		if !users[userID] {
			continue
		}
		for clusterID, grant := range f.groupAccess[groupID] {
			candidate := db.UserClusterAccess{
				UserID:     userID,
				ClusterID:  clusterID,
				K8sRole:    grant.K8sRole,
				Namespaces: grant.Namespaces,
			}
			// The group's name rides on the grant it came from, as the store
			// resolves it.
			if group, ok := f.groups[groupID]; ok {
				candidate.TeamGroups = []string{group.K8sName}
			}
			if existing, ok := out[clusterID]; ok {
				out[clusterID] = db.MergeAccess(existing, candidate)
				continue
			}
			out[clusterID] = candidate
		}
	}
	return out, nil
}

// TeamGroupsForCluster mirrors the store: the valid names of the groups granted
// the cluster, sorted. teamGroupsErr makes it unreadable.
func (f *fakeStore) TeamGroupsForCluster(_ context.Context, clusterID uint) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.teamGroupsErr != nil {
		return nil, f.teamGroupsErr
	}
	out := []string{}
	for groupID, grants := range f.groupAccess {
		if _, ok := grants[clusterID]; !ok {
			continue
		}
		if group, ok := f.groups[groupID]; ok && db.ValidTeamGroupName(group.K8sName) {
			out = append(out, group.K8sName)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (f *fakeStore) ConfirmAgentTeamGroups(_ context.Context, clusterID uint, names []string, readOnlyGroup bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cluster, ok := f.clusters[clusterID]
	if !ok {
		return db.ErrNotFound
	}
	cluster.AgentTeamGroups = db.JoinNamespaces(names)
	cluster.AgentReadOnlyGroup = cluster.AgentReadOnlyGroup || readOnlyGroup
	for _, group := range f.groups {
		if slices.Contains(names, group.K8sName) {
			group.K8sNameLocked = true
		}
	}
	return nil
}

func (f *fakeStore) SetGroupK8sName(_ context.Context, id uint, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	group, ok := f.groups[id]
	if !ok {
		return "", db.ErrNotFound
	}
	if group.K8sNameLocked && name != group.K8sName {
		return group.K8sName, db.ErrNameLocked
	}
	for _, other := range f.groups {
		if other.ID != id && name != "" && other.K8sName == name {
			return group.K8sName, db.ErrConflict
		}
	}
	previous := group.K8sName
	group.K8sName = name
	return previous, nil
}

func (f *fakeStore) ForgetAgentTeamGroup(_ context.Context, clusterID uint, name string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cluster, ok := f.clusters[clusterID]
	if !ok {
		return false, nil
	}
	kept := db.WithoutTeamGroup(cluster.AgentTeamGroups, name)
	changed := kept != cluster.AgentTeamGroups
	cluster.AgentTeamGroups = kept
	return changed, nil
}

func (f *fakeStore) ForgetAgentReadOnlyGroup(_ context.Context, clusterID uint) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cluster, ok := f.clusters[clusterID]
	if !ok {
		return false, nil
	}
	changed := cluster.AgentReadOnlyGroup
	cluster.AgentReadOnlyGroup = false
	return changed, nil
}

func (f *fakeStore) Clusters(_ context.Context) ([]db.Cluster, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []db.Cluster{}
	for _, cluster := range f.clusters {
		out = append(out, *cluster)
	}
	return out, nil
}

func (f *fakeStore) ClusterByID(_ context.Context, id uint) (*db.Cluster, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cluster, ok := f.clusters[id]; ok {
		out := *cluster
		return &out, nil
	}
	return nil, db.ErrNotFound
}

func (f *fakeStore) ClusterByAgentToken(_ context.Context, token string) (*db.Cluster, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if token == "" {
		return nil, db.ErrNotFound
	}
	for _, cluster := range f.clusters {
		if cluster.AgentToken == token {
			out := *cluster
			return &out, nil
		}
	}
	return nil, db.ErrNotFound
}

func (f *fakeStore) UpdateClusterAgent(_ context.Context, id uint, state db.AgentState) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cluster, ok := f.clusters[id]
	if !ok {
		return db.ErrNotFound
	}
	at := state.At
	cluster.LastCheckedAt = &at
	if state.Connected {
		cluster.Status = db.StatusHealthy
		cluster.StatusMessage = ""
		cluster.AgentConnectedAt = &at
		if state.AgentVersion != "" {
			cluster.AgentVersion = state.AgentVersion
		}
		if state.KubernetesVersion != "" {
			cluster.KubernetesVersion = state.KubernetesVersion
		}
		return nil
	}
	cluster.Status = db.StatusUnhealthy
	cluster.StatusMessage = state.StatusMessage
	cluster.AgentConnectedAt = nil
	return nil
}

func (f *fakeStore) CreateCluster(_ context.Context, cluster *db.Cluster) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return f.createErr
	}
	for _, existing := range f.clusters {
		if existing.Name == cluster.Name {
			return db.ErrConflict
		}
	}
	cluster.ID = f.nextID
	cluster.CreatedAt = time.Now()
	f.nextID++
	stored := *cluster
	f.clusters[cluster.ID] = &stored
	return nil
}

func (f *fakeStore) UpdateClusterHealth(_ context.Context, id uint, health db.ClusterHealth) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cluster, ok := f.clusters[id]
	if !ok {
		return db.ErrNotFound
	}
	checkedAt := health.CheckedAt
	cluster.Status = health.Status
	cluster.StatusMessage = health.StatusMessage
	cluster.KubernetesVersion = health.KubernetesVersion
	cluster.LastCheckedAt = &checkedAt
	return nil
}

func (f *fakeStore) UpdateClusterLabels(_ context.Context, id uint, labels db.ClusterLabels) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cluster, ok := f.clusters[id]
	if !ok {
		return db.ErrNotFound
	}
	cluster.ShortName = labels.ShortName
	cluster.Environment = labels.Environment
	cluster.Description = labels.Description
	return nil
}

func (f *fakeStore) DeleteCluster(_ context.Context, id uint) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.clusters[id]; !ok {
		return db.ErrNotFound
	}
	delete(f.clusters, id)
	for _, grants := range f.access {
		delete(grants, id)
	}
	delete(f.costRates, id)
	return nil
}

func (f *fakeStore) ListUsers(_ context.Context) ([]db.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []db.User{}
	for _, user := range f.users {
		out = append(out, *user)
	}
	slices.SortFunc(out, func(a, b db.User) int { return strings.Compare(a.Username, b.Username) })
	return out, nil
}

func (f *fakeStore) CreateUser(_ context.Context, user *db.User) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, existing := range f.users {
		if existing.Username == user.Username {
			return db.ErrConflict
		}
	}
	user.Normalize()
	user.ID = f.nextID
	user.CreatedAt = time.Now()
	if user.PasswordHash != "" && user.PasswordChangedAt == nil {
		changed := user.CreatedAt
		user.PasswordChangedAt = &changed
	}
	f.nextID++
	stored := *user
	f.users[user.ID] = &stored
	return nil
}

func (f *fakeStore) UpdateUser(_ context.Context, id uint, update db.UserUpdate) (*db.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	user, ok := f.users[id]
	if !ok {
		return nil, db.ErrNotFound
	}
	if update.Username != nil {
		for otherID, other := range f.users {
			if otherID != id && other.Username == *update.Username {
				return nil, db.ErrConflict
			}
		}
		user.Username = *update.Username
	}
	if update.Email != nil {
		user.Email = *update.Email
	}
	if update.PasswordHash != nil {
		user.PasswordHash = *update.PasswordHash
		changed := time.Now().UTC()
		user.PasswordChangedAt = &changed
	}
	if update.ClearPasswordExpiry {
		user.PasswordExpiredAt = nil
	}
	if update.SystemRole != nil {
		user.SystemRole = *update.SystemRole
		user.Role = db.LegacyRoleFor(*update.SystemRole)
	}
	if update.CanViewRecordings != nil {
		user.CanViewRecordings = *update.CanViewRecordings
	}
	if update.CanRevealSecrets != nil {
		user.CanRevealSecrets = *update.CanRevealSecrets
	}
	if update.SlackUserID != nil {
		user.SlackUserID = *update.SlackUserID
	}
	return user, nil
}

func (f *fakeStore) UserBySlackID(_ context.Context, slackUserID string) (*db.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var found *db.User
	for _, user := range f.users {
		if slackUserID != "" && user.SlackUserID == slackUserID {
			if found != nil {
				return nil, db.ErrConflict
			}
			found = user
		}
	}
	if found == nil {
		return nil, db.ErrNotFound
	}
	return found, nil
}

func (f *fakeStore) SetUserActive(_ context.Context, id uint, active bool) (*db.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	user, ok := f.users[id]
	if !ok {
		return nil, db.ErrNotFound
	}
	user.IsActive = active
	return user, nil
}

func (f *fakeStore) DeleteUser(_ context.Context, id uint) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.users[id]; !ok {
		return db.ErrNotFound
	}
	delete(f.users, id)
	delete(f.access, id)
	for _, users := range f.members {
		delete(users, id)
	}
	return nil
}

func (f *fakeStore) TouchLastLogin(_ context.Context, id uint, at time.Time, addr string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	user, ok := f.users[id]
	if !ok {
		return db.ErrNotFound
	}
	user.LastLoginAt = &at
	user.LastLoginAddr = addr
	return nil
}

func (f *fakeStore) ListGroups(_ context.Context) ([]db.GroupSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []db.GroupSummary{}
	for _, group := range f.groups {
		members := []uint{}
		for userID, in := range f.members[group.ID] {
			if in {
				members = append(members, userID)
			}
		}
		slices.Sort(members)
		out = append(out, db.GroupSummary{Group: *group, MemberIDs: members})
	}
	slices.SortFunc(out, func(a, b db.GroupSummary) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func (f *fakeStore) GroupMembershipsForUser(_ context.Context, userID uint) ([]db.UserGroup, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []db.UserGroup{}
	for groupID, members := range f.members {
		if !members[userID] {
			continue
		}
		source := f.memberSource[groupID][userID]
		if source == "" {
			source = "local"
		}
		out = append(out, db.UserGroup{UserID: userID, GroupID: groupID, Source: source})
	}
	slices.SortFunc(out, func(a, b db.UserGroup) int { return int(a.GroupID) - int(b.GroupID) })
	return out, nil
}

func (f *fakeStore) GroupByID(_ context.Context, id uint) (*db.Group, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if group, ok := f.groups[id]; ok {
		return group, nil
	}
	return nil, db.ErrNotFound
}

func (f *fakeStore) CreateGroup(_ context.Context, group *db.Group) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, existing := range f.groups {
		if existing.Name == group.Name || (group.K8sName != "" && existing.K8sName == group.K8sName) {
			return db.ErrConflict
		}
	}
	group.ID = f.nextID
	group.CreatedAt = time.Now()
	f.nextID++
	stored := *group
	f.groups[group.ID] = &stored
	return nil
}

func (f *fakeStore) DeleteGroup(_ context.Context, id uint) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	group, ok := f.groups[id]
	if !ok {
		return db.ErrNotFound
	}
	// The store forgets the group's team confirmation on every cluster it was
	// granted, with the grants.
	for clusterID := range f.groupAccess[id] {
		if cluster, ok := f.clusters[clusterID]; ok {
			cluster.AgentTeamGroups = db.WithoutTeamGroup(cluster.AgentTeamGroups, group.K8sName)
		}
	}
	delete(f.groups, id)
	delete(f.members, id)
	delete(f.groupAccess, id)
	return nil
}

func (f *fakeStore) AddGroupMember(_ context.Context, groupID, userID uint) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.members[groupID] == nil {
		f.members[groupID] = map[uint]bool{}
	}
	f.members[groupID][userID] = true
	return nil
}

func (f *fakeStore) RemoveGroupMember(_ context.Context, groupID, userID uint) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.members[groupID][userID] {
		return db.ErrNotFound
	}
	delete(f.members[groupID], userID)
	return nil
}

func (f *fakeStore) ListUserAccess(_ context.Context) ([]db.UserClusterAccess, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []db.UserClusterAccess{}
	for _, grants := range f.access {
		for _, grant := range grants {
			out = append(out, grant)
		}
	}
	return out, nil
}

func (f *fakeStore) ListGroupAccess(_ context.Context) ([]db.GroupClusterAccess, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []db.GroupClusterAccess{}
	for _, grants := range f.groupAccess {
		for _, grant := range grants {
			out = append(out, grant)
		}
	}
	return out, nil
}

func (f *fakeStore) AssignUserAccess(_ context.Context, grant *db.UserClusterAccess) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.access[grant.UserID] == nil {
		f.access[grant.UserID] = map[uint]db.UserClusterAccess{}
	}
	grant.ID = f.nextID
	f.nextID++
	f.access[grant.UserID][grant.ClusterID] = *grant
	return nil
}

func (f *fakeStore) AssignGroupAccess(_ context.Context, grant *db.GroupClusterAccess) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.groupAccess[grant.GroupID] == nil {
		f.groupAccess[grant.GroupID] = map[uint]db.GroupClusterAccess{}
	}
	grant.ID = f.nextID
	f.nextID++
	f.groupAccess[grant.GroupID][grant.ClusterID] = *grant
	return nil
}

func (f *fakeStore) RevokeUserAccess(_ context.Context, userID, clusterID uint) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.access[userID][clusterID]; !ok {
		return db.ErrNotFound
	}
	delete(f.access[userID], clusterID)
	return nil
}

func (f *fakeStore) RevokeGroupAccess(_ context.Context, groupID, clusterID uint) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.groupAccess[groupID][clusterID]; !ok {
		return db.ErrNotFound
	}
	delete(f.groupAccess[groupID], clusterID)
	if group, ok := f.groups[groupID]; ok {
		if cluster, ok := f.clusters[clusterID]; ok {
			cluster.AgentTeamGroups = db.WithoutTeamGroup(cluster.AgentTeamGroups, group.K8sName)
		}
	}
	return nil
}

func (f *fakeStore) AppendAuditEvents(_ context.Context, events []db.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, event := range events {
		event.ID = f.nextID
		f.nextID++
		f.audit = append(f.audit, event)
	}
	return nil
}

func (f *fakeStore) ListAuditEvents(_ context.Context, filter db.AuditFilter) ([]db.AuditEvent, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	matched := []db.AuditEvent{}
	for _, event := range f.audit {
		if filter.UserID != 0 && event.UserID != filter.UserID {
			continue
		}
		if filter.ClusterID != 0 && event.ClusterID != filter.ClusterID {
			continue
		}
		if filter.Verb != "" && event.Verb != filter.Verb {
			continue
		}
		if len(filter.Verbs) > 0 && !slices.Contains(filter.Verbs, event.Verb) {
			continue
		}
		if filter.Status != 0 && event.Status != filter.Status {
			continue
		}
		if filter.Since != nil && event.At.Before(*filter.Since) {
			continue
		}
		if filter.Until != nil && event.At.After(*filter.Until) {
			continue
		}
		if filter.Namespace != "" && event.Namespace != filter.Namespace {
			continue
		}
		if filter.Resource != "" && event.Resource != filter.Resource {
			continue
		}
		if filter.Name != "" && event.Name != filter.Name {
			continue
		}
		if filter.Via != "" && event.Via != filter.Via {
			continue
		}
		if filter.SucceededOnly && (event.Error != "" || event.Status <= 0 || event.Status >= 400) {
			continue
		}
		if filter.Streaming && !event.Streaming {
			continue
		}
		if filter.FailedOnly && event.Error == "" && event.Status < 400 {
			continue
		}
		if filter.Search != "" && !strings.Contains(
			strings.ToLower(event.Path+event.Username+event.Resource+event.Namespace+event.Name),
			strings.ToLower(filter.Search),
		) {
			continue
		}
		matched = append(matched, event)
	}

	// Newest first, matching the store.
	slices.SortFunc(matched, func(a, b db.AuditEvent) int { return b.At.Compare(a.At) })

	total := int64(len(matched))
	if filter.Offset > 0 {
		if filter.Offset >= len(matched) {
			return []db.AuditEvent{}, total, nil
		}
		matched = matched[filter.Offset:]
	}
	if filter.Limit > 0 && filter.Limit < len(matched) {
		matched = matched[:filter.Limit]
	}
	return matched, total, nil
}

// ExportAuditEvents answers the same filter as the page, unpaged — which is the
// property the handler's test is actually about, so the fake reuses the list
// rather than reimplementing the predicates beside it.
func (f *fakeStore) ExportAuditEvents(
	ctx context.Context, filter db.AuditFilter,
) ([]db.AuditEvent, bool, error) {
	filter.Limit = 0
	filter.Offset = 0
	events, _, err := f.ListAuditEvents(ctx, filter)
	if err != nil {
		return nil, false, err
	}
	if len(events) > db.AuditExportLimit {
		return events[:db.AuditExportLimit], true, nil
	}
	return events, false, nil
}

func (f *fakeStore) AuditSummary(_ context.Context, since time.Time) (db.AuditStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	stats := db.AuditStats{Recorded: len(f.audit) > 0}
	for _, event := range f.audit {
		if event.At.Before(since) {
			continue
		}
		stats.Total++
		if event.Error != "" || event.Status >= 400 {
			stats.Failed++
		}
		if event.Streaming && event.Phase == "open" {
			stats.Streams++
		}
	}
	return stats, nil
}

// auditCount is the size of the trail, for a test waiting on a background job.
func (f *fakeStore) auditCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.audit)
}

func (f *fakeStore) PruneAuditEvents(_ context.Context, before time.Time) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pruneErr != nil {
		return 0, f.pruneErr
	}

	kept := make([]db.AuditEvent, 0, len(f.audit))
	for _, event := range f.audit {
		if event.At.Before(before) {
			continue
		}
		kept = append(kept, event)
	}

	removed := int64(len(f.audit) - len(kept))
	f.audit = kept
	f.pruned = append(f.pruned, before)
	return removed, nil
}

func (f *fakeStore) addTerminalSession(session db.TerminalSession) db.TerminalSession {
	if session.StartedAt.IsZero() {
		session.StartedAt = time.Now()
	}
	if session.SessionID == "" {
		session.SessionID = "session-" + itoa(f.nextID)
	}
	session.ID = f.nextID
	f.nextID++
	f.recordings = append(f.recordings, session)
	return session
}

func (f *fakeStore) ListTerminalSessions(
	_ context.Context, filter db.TerminalSessionFilter,
) ([]db.TerminalSession, int64, error) {
	matched := []db.TerminalSession{}
	for _, session := range f.recordings {
		if filter.UserID != 0 && session.UserID != filter.UserID {
			continue
		}
		if filter.ClusterID != 0 && session.ClusterID != filter.ClusterID {
			continue
		}
		if filter.Namespace != "" && session.Namespace != filter.Namespace {
			continue
		}
		if filter.Pod != "" && session.PodName != filter.Pod {
			continue
		}
		if filter.SessionID != "" && session.SessionID != filter.SessionID {
			continue
		}
		if filter.OpenOnly && !session.IsOpen() {
			continue
		}
		if filter.Search != "" && !strings.Contains(
			strings.ToLower(session.PodName+session.ContainerName+session.Username+session.Namespace),
			strings.ToLower(filter.Search),
		) {
			continue
		}
		matched = append(matched, session)
	}

	slices.SortFunc(matched, func(a, b db.TerminalSession) int {
		return b.StartedAt.Compare(a.StartedAt)
	})
	return matched, int64(len(matched)), nil
}

func (f *fakeStore) TerminalSessionByID(_ context.Context, id uint) (*db.TerminalSession, error) {
	for i := range f.recordings {
		if f.recordings[i].ID == id {
			session := f.recordings[i]
			return &session, nil
		}
	}
	return nil, db.ErrNotFound
}

func (f *fakeStore) DeleteTerminalSession(_ context.Context, id uint) error {
	for i := range f.recordings {
		if f.recordings[i].ID == id {
			f.recordings = slices.Delete(f.recordings, i, i+1)
			return nil
		}
	}
	return db.ErrNotFound
}

func (f *fakeStore) PruneTerminalSessions(
	_ context.Context, before time.Time,
) ([]db.TerminalSession, error) {
	if f.pruneErr != nil {
		return nil, f.pruneErr
	}

	stale := []db.TerminalSession{}
	kept := make([]db.TerminalSession, 0, len(f.recordings))
	for _, session := range f.recordings {
		if session.StartedAt.Before(before) {
			stale = append(stale, session)
			continue
		}
		kept = append(kept, session)
	}
	f.recordings = kept
	return stale, f.recordingPruneErr
}

func (f *fakeStore) Settings(_ context.Context) (map[string]string, error) {
	out := make(map[string]string, len(f.settings))
	for key, value := range f.settings {
		if key == db.SettingOrganisationMark {
			continue
		}
		out[key] = value
	}
	return out, nil
}

func (f *fakeStore) OrgMark(_ context.Context) (string, error) {
	return f.settings[db.SettingOrganisationMark], nil
}

func (f *fakeStore) PutSettings(_ context.Context, values map[string]string, _ uint) error {
	for key, value := range values {
		f.settings[key] = value
	}
	return nil
}

func (f *fakeStore) ObservabilitySources(_ context.Context, clusterID uint) ([]db.ObservabilitySource, error) {
	out := []db.ObservabilitySource{}
	for _, kind := range db.SourceKinds {
		if source, ok := f.sources[clusterID][kind]; ok {
			out = append(out, source)
		}
	}
	return out, nil
}

func (f *fakeStore) ObservabilitySource(
	_ context.Context, clusterID uint, kind string,
) (*db.ObservabilitySource, error) {
	source, ok := f.sources[clusterID][kind]
	if !ok {
		return nil, db.ErrNotFound
	}
	return &source, nil
}

func (f *fakeStore) PutObservabilitySource(_ context.Context, source *db.ObservabilitySource) error {
	if f.sources[source.ClusterID] == nil {
		f.sources[source.ClusterID] = map[string]db.ObservabilitySource{}
	}
	if source.ID == 0 {
		source.ID = f.nextID
		f.nextID++
	}
	source.UpdatedAt = time.Now()
	f.sources[source.ClusterID][source.Kind] = *source
	return nil
}

func (f *fakeStore) UpdateSourceHealth(_ context.Context, id uint, health db.SourceHealth) error {
	for clusterID, byKind := range f.sources {
		for kind, source := range byKind {
			if source.ID != id {
				continue
			}
			source.LastStatus = health.Status
			source.LastMessage = health.Message
			source.DetectedVersion = health.DetectedVersion
			source.LastCheckedAt = &health.CheckedAt
			f.sources[clusterID][kind] = source
			return nil
		}
	}
	return db.ErrNotFound
}

func (f *fakeStore) DeleteObservabilitySource(_ context.Context, clusterID uint, kind string) error {
	if _, ok := f.sources[clusterID][kind]; !ok {
		return db.ErrNotFound
	}
	delete(f.sources[clusterID], kind)
	return nil
}

func (f *fakeStore) HelmRepositories(_ context.Context) ([]db.HelmRepository, error) {
	out := make([]db.HelmRepository, 0, len(f.helmRepos))
	for _, repository := range f.helmRepos {
		out = append(out, *repository)
	}
	slices.SortFunc(out, func(a, b db.HelmRepository) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func (f *fakeStore) HelmRepository(_ context.Context, name string) (*db.HelmRepository, error) {
	repository, ok := f.helmRepos[name]
	if !ok {
		return nil, db.ErrNotFound
	}
	copied := *repository
	return &copied, nil
}

func (f *fakeStore) PutHelmRepository(_ context.Context, repository *db.HelmRepository) error {
	if repository.ID == 0 {
		repository.ID = f.nextID
		f.nextID++
	}
	repository.UpdatedAt = time.Now()
	copied := *repository
	f.helmRepos[repository.Name] = &copied
	return nil
}

func (f *fakeStore) DeleteHelmRepository(_ context.Context, name string) error {
	repository, ok := f.helmRepos[name]
	if !ok {
		return db.ErrNotFound
	}
	delete(f.helmCharts, repository.ID)
	delete(f.helmRepos, name)
	return nil
}

func (f *fakeStore) UpdateHelmRepositoryHealth(_ context.Context, id uint,
	status, message string, charts int, syncedAt *time.Time,
) error {
	for name, repository := range f.helmRepos {
		if repository.ID != id {
			continue
		}
		repository.Status = status
		repository.StatusMessage = message
		repository.ChartCount = charts
		repository.SyncedAt = syncedAt
		f.helmRepos[name] = repository
		return nil
	}
	return db.ErrNotFound
}

func (f *fakeStore) ReplaceHelmCharts(_ context.Context, repositoryID uint, charts []db.HelmChart) error {
	f.helmCharts[repositoryID] = slices.Clone(charts)
	return nil
}

func (f *fakeStore) HelmCharts(
	_ context.Context, repositoryID uint, search string, limit int,
) ([]db.HelmChart, error) {
	out := []db.HelmChart{}
	for _, chart := range f.helmCharts[repositoryID] {
		term := strings.ToLower(strings.TrimSpace(search))
		if term != "" && !strings.Contains(strings.ToLower(chart.Name), term) &&
			!strings.Contains(strings.ToLower(chart.Description), term) {
			continue
		}
		out = append(out, chart)
	}
	slices.SortFunc(out, func(a, b db.HelmChart) int { return strings.Compare(a.Name, b.Name) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeStore) HelmChart(
	_ context.Context, repositoryID uint, name string,
) (*db.HelmChart, error) {
	for _, chart := range f.helmCharts[repositoryID] {
		if chart.Name == name {
			copied := chart
			return &copied, nil
		}
	}
	return nil, db.ErrNotFound
}

func (f *fakeStore) HiddenCRDs(_ context.Context, clusterID uint) ([]string, error) {
	return append([]string{}, f.hiddenCRDs[clusterID]...), nil
}

func (f *fakeStore) SetHiddenCRDs(
	_ context.Context, clusterID uint, resources []string, _ uint,
) error {
	f.hiddenCRDs[clusterID] = append([]string{}, resources...)
	return nil
}

func (f *fakeStore) ClusterConsoles(_ context.Context, clusterID uint) ([]db.ClusterConsole, error) {
	out := []db.ClusterConsole{}
	for _, kind := range db.ConsoleKinds {
		if console, ok := f.consoles[clusterID][kind]; ok {
			out = append(out, console)
		}
	}
	return out, nil
}

func (f *fakeStore) PutClusterConsole(_ context.Context, console *db.ClusterConsole) error {
	if f.consoles[console.ClusterID] == nil {
		f.consoles[console.ClusterID] = map[string]db.ClusterConsole{}
	}
	if console.ID == 0 {
		console.ID = f.nextID
		f.nextID++
	}
	console.UpdatedAt = time.Now()
	f.consoles[console.ClusterID][console.Kind] = *console
	return nil
}

func (f *fakeStore) DeleteClusterConsole(_ context.Context, clusterID uint, kind string) error {
	if _, ok := f.consoles[clusterID][kind]; !ok {
		return db.ErrNotFound
	}
	delete(f.consoles[clusterID], kind)
	return nil
}

func (f *fakeStore) ClusterCostRates(_ context.Context, clusterID uint) (*db.ClusterCostRates, error) {
	if f.costRatesErr != nil {
		return nil, f.costRatesErr
	}
	rates, ok := f.costRates[clusterID]
	if !ok {
		return nil, db.ErrNotFound
	}
	return &rates, nil
}

func (f *fakeStore) PutClusterCostRates(_ context.Context, rates *db.ClusterCostRates) error {
	rates.UpdatedAt = time.Now()
	f.costRates[rates.ClusterID] = *rates
	return nil
}

func (f *fakeStore) DeleteClusterCostRates(_ context.Context, clusterID uint) error {
	if _, ok := f.costRates[clusterID]; !ok {
		return db.ErrNotFound
	}
	delete(f.costRates, clusterID)
	return nil
}

func (f *fakeStore) ClusterVulnScanning(_ context.Context, clusterID uint) (*db.ClusterVulnScanning, error) {
	row, ok := f.vulnScanning[clusterID]
	if !ok {
		return nil, db.ErrNotFound
	}
	return &row, nil
}

func (f *fakeStore) PutClusterVulnScanning(_ context.Context, row *db.ClusterVulnScanning) error {
	row.UpdatedAt = time.Now()
	f.vulnScanning[row.ClusterID] = *row
	return nil
}

func (f *fakeStore) UpdateClusterVulnScanningHealth(_ context.Context, clusterID uint, health db.SourceHealth) error {
	row, ok := f.vulnScanning[clusterID]
	if !ok {
		return db.ErrNotFound
	}
	checked := health.CheckedAt
	row.LastStatus, row.LastMessage, row.DetectedVersion, row.LastCheckedAt =
		health.Status, health.Message, health.DetectedVersion, &checked
	f.vulnScanning[clusterID] = row
	return nil
}

func (f *fakeStore) DeleteClusterVulnScanning(_ context.Context, clusterID uint) error {
	if _, ok := f.vulnScanning[clusterID]; !ok {
		return db.ErrNotFound
	}
	delete(f.vulnScanning, clusterID)
	delete(f.vulnSummaries, clusterID)
	return nil
}

func (f *fakeStore) ReplaceVulnSummaries(_ context.Context, clusterID uint, pass db.VulnSummaryPass) error {
	row, ok := f.vulnScanning[clusterID]
	if !ok {
		return db.ErrNotFound
	}
	at := pass.At
	row.SummarizedAt, row.SummaryMessage, row.SummaryTruncated = &at, pass.Message, pass.Truncated
	row.KEVWatermark = pass.KEVKnown
	f.vulnScanning[clusterID] = row
	f.vulnSummaries[clusterID] = append([]db.VulnWorkloadSummary(nil), pass.Rows...)
	return nil
}

func (f *fakeStore) RecordVulnSummaryFailure(_ context.Context, clusterID uint, message string) error {
	if row, ok := f.vulnScanning[clusterID]; ok {
		row.SummaryMessage = message
		f.vulnScanning[clusterID] = row
	}
	return nil
}

func (f *fakeStore) VulnSummaries(_ context.Context, clusterID uint) ([]db.VulnWorkloadSummary, error) {
	return append([]db.VulnWorkloadSummary(nil), f.vulnSummaries[clusterID]...), nil
}

func (f *fakeStore) VulnWorkloadSummaryFor(
	_ context.Context, clusterID uint, namespace, kind, name string,
) (*db.VulnWorkloadSummary, error) {
	for _, row := range f.vulnSummaries[clusterID] {
		if row.Namespace == namespace && row.Kind == kind && row.Name == name {
			return &row, nil
		}
	}
	return nil, db.ErrNotFound
}

func (f *fakeStore) VulnCountsByCluster(_ context.Context) ([]db.VulnClusterCounts, error) {
	out := []db.VulnClusterCounts{}
	for id := uint(1); id <= 64; id++ {
		row, ok := f.vulnScanning[id]
		if !ok || !row.Enabled {
			continue
		}
		count := db.VulnClusterCounts{ClusterID: id}
		for _, summary := range f.vulnSummaries[id] {
			switch summary.Level {
			case db.VulnLevelDanger:
				count.Danger++
			case db.VulnLevelWarn:
				count.Warn++
			}
		}
		out = append(out, count)
	}
	return out, nil
}

func (f *fakeStore) VulnIntelSources(_ context.Context) ([]db.VulnIntelSource, error) {
	out := []db.VulnIntelSource{}
	for _, kind := range []string{db.IntelKEV, db.IntelEPSS} {
		row, ok := f.vulnIntel[kind]
		if !ok {
			row = db.VulnIntelSource{Kind: kind, URL: db.DefaultIntelURL(kind), Status: db.StatusPending}
		}
		out = append(out, row)
	}
	return out, nil
}

func (f *fakeStore) PutVulnIntelSource(_ context.Context, kind string, enabled bool, url string) error {
	if f.vulnIntel == nil {
		f.vulnIntel = map[string]db.VulnIntelSource{}
	}
	row := f.vulnIntel[kind]
	row.Kind, row.Enabled, row.URL = kind, enabled, url
	f.vulnIntel[kind] = row
	return nil
}

func (f *fakeStore) RecordVulnIntelFailure(_ context.Context, kind, message string) error {
	if f.vulnIntel == nil {
		f.vulnIntel = map[string]db.VulnIntelSource{}
	}
	row := f.vulnIntel[kind]
	row.Kind, row.Status, row.Message = kind, db.StatusUnhealthy, message
	f.vulnIntel[kind] = row
	return nil
}

func (f *fakeStore) putIntelOutcome(kind string, count int, outcome db.IntelOutcome) {
	if f.vulnIntel == nil {
		f.vulnIntel = map[string]db.VulnIntelSource{}
	}
	row := f.vulnIntel[kind]
	at := outcome.At
	row.Kind, row.Status, row.Message, row.Entries = kind, db.StatusHealthy, outcome.Message, count
	row.SyncedAt, row.Origin, row.Version = &at, outcome.Origin, outcome.Version
	f.vulnIntel[kind] = row
}

func (f *fakeStore) ReplaceKEV(_ context.Context, entries []db.VulnKEVEntry, outcome db.IntelOutcome) error {
	f.vulnKEV = map[string]db.VulnKEVEntry{}
	for _, e := range entries {
		f.vulnKEV[e.CVE] = e
	}
	f.putIntelOutcome(db.IntelKEV, len(entries), outcome)
	return nil
}

func (f *fakeStore) ReplaceEPSS(_ context.Context, entries []db.VulnEPSSEntry, outcome db.IntelOutcome) error {
	f.vulnEPSS = map[string]db.VulnEPSSEntry{}
	for _, e := range entries {
		f.vulnEPSS[e.CVE] = e
	}
	f.putIntelOutcome(db.IntelEPSS, len(entries), outcome)
	return nil
}

func (f *fakeStore) KEVCatalogue(_ context.Context) (map[string]db.VulnKEVEntry, error) {
	out := map[string]db.VulnKEVEntry{}
	for k, v := range f.vulnKEV {
		out[k] = v
	}
	return out, nil
}

func (f *fakeStore) EPSSFor(_ context.Context, cves []string) (map[string]db.VulnEPSSEntry, error) {
	out := map[string]db.VulnEPSSEntry{}
	for _, id := range cves {
		if e, ok := f.vulnEPSS[id]; ok {
			out[id] = e
		}
	}
	return out, nil
}

func (f *fakeStore) EnabledVulnIntel(_ context.Context) ([]db.VulnIntelSource, error) {
	out := []db.VulnIntelSource{}
	for _, kind := range []string{db.IntelEPSS, db.IntelKEV} {
		if row, ok := f.vulnIntel[kind]; ok && row.Enabled {
			out = append(out, row)
		}
	}
	return out, nil
}

func (f *fakeStore) PutVulnAcceptance(_ context.Context, row *db.VulnAcceptance) error {
	for i, a := range f.vulnAcceptances {
		if a.ClusterID == row.ClusterID && a.Namespace == row.Namespace && a.Kind == row.Kind && a.Name == row.Name && a.CVE == row.CVE {
			f.vulnAcceptances[i] = *row
			return nil
		}
	}
	row.ID = uint(len(f.vulnAcceptances) + 1)
	f.vulnAcceptances = append(f.vulnAcceptances, *row)
	return nil
}

func (f *fakeStore) DeleteVulnAcceptance(_ context.Context, clusterID uint, namespace, kind, name, cve string) error {
	for i, a := range f.vulnAcceptances {
		if a.ClusterID == clusterID && a.Namespace == namespace && a.Kind == kind && a.Name == name && a.CVE == cve {
			f.vulnAcceptances = append(f.vulnAcceptances[:i], f.vulnAcceptances[i+1:]...)
			return nil
		}
	}
	return db.ErrNotFound
}

func (f *fakeStore) VulnAcceptances(_ context.Context, clusterID uint) ([]db.VulnAcceptance, error) {
	out := []db.VulnAcceptance{}
	for _, a := range f.vulnAcceptances {
		if a.ClusterID == clusterID {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *fakeStore) EnabledVulnScanning(_ context.Context) ([]db.ClusterVulnScanning, error) {
	out := []db.ClusterVulnScanning{}
	for id := uint(1); id <= 64; id++ {
		if row, ok := f.vulnScanning[id]; ok && row.Enabled {
			out = append(out, row)
		}
	}
	return out, nil
}

// fakeIssuer stands in for a target Kubernetes cluster's TokenRequest API. Like
// a real one it grants what was asked for unless capTTL says this cluster
// enforces a shorter ceiling, which is what --service-account-max-token-expiration
// does in the field.
type fakeIssuer struct {
	calls       int
	lastCluster *db.Cluster
	lastRequest k8s.TokenRequest
	token       string
	capTTL      time.Duration
	err         error
}

func (f *fakeIssuer) IssueToken(_ context.Context, cluster *db.Cluster, req k8s.TokenRequest) (*k8s.IssuedToken, error) {
	f.calls++
	f.lastCluster = cluster
	f.lastRequest = req
	if f.err != nil {
		return nil, f.err
	}
	granted := req.TTL
	if f.capTTL > 0 && f.capTTL < granted {
		granted = f.capTTL
	}
	expiresAt := time.Now().Add(granted).UTC().Truncate(time.Second)
	return &k8s.IssuedToken{Token: f.token, ExpiresAt: expiresAt}, nil
}

// fakeChecker stands in for probing a target cluster.
type fakeChecker struct {
	calls  int
	report k8s.HealthReport
}

func (f *fakeChecker) CheckHealth(_ context.Context, _ *db.Cluster) k8s.HealthReport {
	f.calls++
	return f.report
}

type testEnv struct {
	router   *gin.Engine
	store    *fakeStore
	jwt      *auth.Manager
	tokens   *fakeIssuer
	health   *fakeChecker
	gateway  *bastion.Server
	registry *bastion.Registry
	// guard is the engine both the router and the gateway share, so a test can
	// assert on what is actually enforced rather than only on what was stored.
	guard *guardrails.Engine
	// issued is the credential register both halves share, for the same reason:
	// a revoke is only real if the gateway refuses the next call made with it.
	issued *credentials.Register
}

// recordingAuditor captures the audit records the API writes about itself, which
// is how the tests assert that watching a recording leaves a trail.
type recordingAuditor struct {
	mu     sync.Mutex
	events []bastion.Event
	// sources is what the *context* carried alongside each record — where the
	// caller was. It is captured beside the events rather than on them because
	// that is exactly where the real auditors read it from, so a middleware that
	// stopped stamping it would fail here rather than in production.
	sources []bastion.RequestSource
	// via is read off the context for the same reason.
	via []string
}

func (a *recordingAuditor) Record(ctx context.Context, event bastion.Event) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, event)
	a.sources = append(a.sources, bastion.SourceFrom(ctx))
	a.via = append(a.via, bastion.ViaFrom(ctx))
}

func (a *recordingAuditor) allVia() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.via...)
}

func (a *recordingAuditor) allSources() []bastion.RequestSource {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]bastion.RequestSource(nil), a.sources...)
}

func (a *recordingAuditor) all() []bastion.Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]bastion.Event(nil), a.events...)
}

func authManagerForTest() *auth.Manager {
	return auth.NewManager("test-secret", time.Hour)
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnvWith(t, nil)
}

// newTestEnvWith is newTestEnv with the router options adjusted, for the cases
// that turn on a dependency the default stack leaves off.
func newTestEnvWith(t *testing.T, adjust func(*Options)) *testEnv {
	t.Helper()
	store := newFakeStore()
	manager := authManagerForTest()
	issuer := &fakeIssuer{token: "issued-token"}
	checker := &fakeChecker{report: k8s.HealthReport{Reachable: true, Version: "v1.31.4"}}
	gateway := bastion.NewServer(bastion.ServerOptions{Store: store})
	// The guardrail engine is wired into both halves by default, exactly as the
	// server wires it: the router publishes the rules and the gateway enforces
	// them, and a test that seeds a rule needs both ends to agree.
	guard := guardrails.New()
	// The credential register is wired into both halves the same way, so a test
	// that revokes a kubeconfig can assert the gateway then refuses it.
	issued := credentials.New()
	proxy := bastion.NewProxy(bastion.ProxyOptions{
		Store:       store,
		Registry:    gateway.Registry(),
		Guard:       guard,
		Credentials: issued,
	})

	opts := Options{
		Store:          store,
		JWT:            manager,
		Tokens:         issuer,
		Health:         checker,
		SANamespace:    "kubemg-system",
		Bastion:        gateway,
		Proxy:          proxy,
		PublicURL:      "https://kubemg.example.com",
		AgentImage:     "ghcr.io/kubemg/kubemg-agent:test",
		AgentNamespace: "kubemg-system",
		Guardrails:     guard,
		Credentials:    issued,
	}
	if adjust != nil {
		adjust(&opts)
	}

	return &testEnv{
		router:   NewRouter(opts),
		store:    store,
		jwt:      manager,
		tokens:   issuer,
		health:   checker,
		gateway:  gateway,
		registry: gateway.Registry(),
		guard:    guard,
		issued:   issued,
	}
}

func (e *testEnv) do(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()

	var reader io.Reader = bytes.NewReader(nil)
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		reader = bytes.NewReader(payload)
	}

	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) tokenFor(t *testing.T, user *db.User) string {
	t.Helper()
	token, _, err := e.jwt.Generate(user.ID, user.Username, user.Role)
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	return token
}

func itoa(id uint) string { return strconv.FormatUint(uint64(id), 10) }

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("invalid JSON response %q: %v", rec.Body.String(), err)
	}
	return out
}

func TestHealthEndpoint(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodGet, "/health", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, rec.Code)
	}

	body := decode[map[string]string](t, rec)
	if body["status"] != "ok" {
		t.Fatalf("expected status \"ok\", got %q", body["status"])
	}
}

func TestUnknownRouteReturns404(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodGet, "/does-not-exist", "", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected status %d, got %d", http.StatusNotFound, rec.Code)
	}
}

func TestHealthCORSHeader(t *testing.T) {
	env := newTestEnv(t)

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set("Origin", "http://localhost:5173")
	rec := httptest.NewRecorder()
	env.router.ServeHTTP(rec, req)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got == "" {
		t.Fatal("expected Access-Control-Allow-Origin header to be set")
	}
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodGet, "/health", "", nil)

	cases := map[string]string{
		"Content-Security-Policy":      "default-src 'self'",
		"X-Frame-Options":              "DENY",
		"X-Content-Type-Options":       "nosniff",
		"Referrer-Policy":              "same-origin",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
	}
	for header, wantPrefix := range cases {
		got := rec.Header().Get(header)
		if got == "" || !strings.Contains(got, wantPrefix) {
			t.Errorf("%s = %q, want it to contain %q", header, got, wantPrefix)
		}
	}
	if rec.Header().Get("Permissions-Policy") == "" {
		t.Error("expected a Permissions-Policy header")
	}
	// TLS is off in this test env, so HSTS — a promise this process cannot back
	// with plaintext — must not be sent.
	if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Errorf("expected no HSTS header without TLS, got %q", got)
	}
}

func TestSecurityHeadersIncludeHSTSWhenTLSIsEnabled(t *testing.T) {
	env := newTestEnvWith(t, func(o *Options) {
		o.Deployment = Deployment{TLSEnabled: true}
	})

	rec := env.do(t, http.MethodGet, "/health", "", nil)
	if got := rec.Header().Get("Strict-Transport-Security"); got == "" {
		t.Error("expected an HSTS header when this process terminates TLS")
	}
}

func TestRouterWithoutDependenciesServesHealthOnly(t *testing.T) {
	router := NewRouter(Options{})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected health status %d, got %d", http.StatusOK, rec.Code)
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/clusters", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected status %d for unwired API route, got %d", http.StatusNotFound, rec.Code)
	}
}
