package db

import (
	"errors"
	"fmt"
	"log/slog"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/kubemg/kubemg/backend/pkg/config"
)

var (
	// ErrNotFound is returned when a requested record does not exist.
	ErrNotFound = errors.New("record not found")
	// ErrConflict is returned when a record violates a unique constraint.
	ErrConflict = errors.New("record already exists")
)

// Open dials PostgreSQL using the supplied settings.
func Open(cfg config.DB) (*gorm.DB, error) {
	return open(postgres.Open(cfg.DSN()), cfg)
}

// open is Open with the dialector passed in, so a test can hand it a pool that
// needs no server and read back what was set on it.
func open(dialector gorm.Dialector, cfg config.DB) (*gorm.DB, error) {
	gdb, err := gorm.Open(dialector, &gorm.Config{
		Logger:         logger.Default.LogMode(logger.Warn),
		TranslateError: true,
	})
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	// database/sql's own defaults are no cap on open connections and 2 idle,
	// which under a console's parallel reads means dialling and closing a
	// connection for nearly every query.
	pool, err := gdb.DB()
	if err != nil {
		return nil, fmt.Errorf("connection pool: %w", err)
	}
	pool.SetMaxOpenConns(cfg.MaxOpenConns)
	pool.SetMaxIdleConns(cfg.MaxIdleConns)
	pool.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	if err := registerSecretCallbacks(gdb); err != nil {
		return nil, fmt.Errorf("register secret callbacks: %w", err)
	}
	return gdb, nil
}

// Migrate applies the KubeMG schema.
func Migrate(gdb *gorm.DB) error {
	if err := gdb.AutoMigrate(
		&User{},
		&Cluster{},
		&UserClusterAccess{},
		&Group{},
		&UserGroup{},
		&GroupClusterAccess{},
		&AuditEvent{},
		&TerminalSession{},
		&MachineToken{},
		&Setting{},
		&ServerSecret{},
		&ObservabilitySource{},
		&ClusterConsole{},
		&ClusterCostRates{},
		&ClusterVulnScanning{},
		&VulnWorkloadSummary{},
		&VulnIntelSource{},
		&VulnAcceptance{},
		&VulnKEVEntry{},
		&VulnEPSSEntry{},
		&SSOProviderConfig{},
		&SSOGroupMapping{},
		&AlarmChannel{},
		&AlarmRule{},
		&GuardrailPolicy{},
		&JitRequest{},
		&Lease{},
		&PostureAcknowledgement{},
		&ClusterCRDVisibility{},
		&HelmRepository{},
		&HelmChart{},
		&KubeconfigIssuance{},
		&AppTemplate{},
		&AuditForwarder{},
		&WSTicket{},
		&AgentInstallTicket{},
		&MFAFactor{},
		&MFARecoveryCode{},
		&MFAChallenge{},
		&CLIDeviceCode{},
		&CLISession{},
		&SMTPConfig{},
		&AIModelConfig{},
		&AIUsage{},
	); err != nil {
		return fmt.Errorf("automigrate: %w", err)
	}

	if err := widenUserAccessUniqueness(gdb); err != nil {
		return err
	}
	warnings, err := backfillGroupK8sNames(gdb)
	if err != nil {
		return err
	}
	// A group left without a name is not an error: it is not asserted to any
	// cluster until an administrator names it, and the gateway must still start.
	for _, warning := range warnings {
		slog.Warn("team group name", slog.String("detail", warning))
	}

	// AutoMigrate creates the audit indexes it is given and never drops the ones
	// it no longer is. These are maintained on every proxied call and serve no
	// read: user_id and cluster_id alone are the leading columns of
	// idx_audit_user_at and idx_audit_cluster_at, which AutoMigrate has just
	// made, and nothing filters on the other three.
	for _, index := range obsoleteAuditIndexes {
		if err := gdb.Exec(`DROP INDEX IF EXISTS ` + index).Error; err != nil {
			return fmt.Errorf("drop %s: %w", index, err)
		}
	}

	// The tunnel credential used to be looked up by its own value through this
	// index. It is ciphertext now and found by agent_token_hash, so an index over
	// it serves nothing.
	if err := gdb.Exec(`DROP INDEX IF EXISTS idx_clusters_agent_token`).Error; err != nil {
		return fmt.Errorf("drop agent token index: %w", err)
	}

	// Every account predating federation is a local one, and every grant and
	// membership predating it was written by an administrator. Saying so
	// explicitly matters more here than elsewhere: the federation sync deletes
	// the rows it considers its own, and a blank provenance it read as "mine"
	// would revoke access nobody asked it to touch.
	if err := gdb.Model(&User{}).
		Where("auth_source IS NULL OR auth_source = ''").
		Update("auth_source", AuthSourceLocal).Error; err != nil {
		return fmt.Errorf("backfill auth_source: %w", err)
	}
	if err := gdb.Model(&UserClusterAccess{}).
		Where("source IS NULL OR source = ''").
		Update("source", GrantSourceLocal).Error; err != nil {
		return fmt.Errorf("backfill user access source: %w", err)
	}
	if err := gdb.Model(&UserGroup{}).
		Where("source IS NULL OR source = ''").
		Update("source", GrantSourceLocal).Error; err != nil {
		return fmt.Errorf("backfill membership source: %w", err)
	}

	// A password set before the age policy existed has no recorded age. It
	// starts counting from the upgrade rather than from the account's creation:
	// an install that turns the policy on must not find every old account
	// already expired, with no reminder ever sent.
	if err := gdb.Model(&User{}).
		Where("password_changed_at IS NULL AND password_hash <> ''").
		UpdateColumn("password_changed_at", time.Now().UTC()).Error; err != nil {
		return fmt.Errorf("backfill password_changed_at: %w", err)
	}

	// Accounts predating the IAM schema have an empty system_role. Derive it
	// from the legacy role column so they stay usable.
	if err := gdb.Model(&User{}).
		Where("system_role IS NULL OR system_role = ''").
		Update("system_role", gorm.Expr("role")).Error; err != nil {
		return fmt.Errorf("backfill system_role: %w", err)
	}

	// Clusters registered before Phase 2 predate the connection mode column and
	// are all direct-mode by definition: they were registered with a stored API
	// URL and service account token.
	if err := gdb.Model(&Cluster{}).
		Where("connection_mode IS NULL OR connection_mode = ''").
		Update("connection_mode", ModeDirect).Error; err != nil {
		return fmt.Errorf("backfill connection_mode: %w", err)
	}

	// AutoMigrate fills the new column with its default instead of leaving it
	// empty, so a pre-IAM admin lands here as role=admin/system_role=user and
	// Normalize then demotes it on read. Every row written through Normalize
	// derives role *from* system_role, so that pairing can only come from the
	// backfill — repair it rather than silently stripping the account's access.
	if err := gdb.Model(&User{}).
		Where("role = ? AND system_role = ?", RoleAdmin, SystemRoleUser).
		Update("system_role", SystemRoleAdmin).Error; err != nil {
		return fmt.Errorf("repair backfilled system_role: %w", err)
	}

	if err := backfillRecordingAccess(gdb); err != nil {
		return err
	}
	// The preset guardrails, stored disabled. See SeedGuardrailPolicies: a rule
	// that refuses what RBAC permits must never arrive armed by way of an upgrade.
	if err := SeedGuardrailPolicies(gdb); err != nil {
		return err
	}
	// The starter chart repositories, stored as ordinary rows. See
	// SeedHelmRepositories: a catalogue an operator cannot edit is one that is
	// wrong the moment they mirror it internally.
	if err := SeedHelmRepositories(gdb); err != nil {
		return err
	}
	// The starter template catalogue, stored as ordinary rows. See
	// SeedAppTemplates: the same reasoning as the chart repositories above —
	// a catalogue an administrator cannot edit is wrong the moment their
	// fleet's conventions diverge from it.
	if err := SeedAppTemplates(gdb); err != nil {
		return err
	}
	return nil
}

// obsoleteAuditIndexes are the audit_events indexes Migrate drops. See
// migrations/029_audit_indexes.sql.
var obsoleteAuditIndexes = []string{
	"idx_audit_events_user_id",
	"idx_audit_events_cluster_id",
	"idx_audit_events_streaming",
	"idx_audit_events_guardrail_policy",
	"idx_audit_events_source_addr",
}

// legacyUserAccessIndex is the unique index that used to hold one grant per
// (user, cluster). AutoMigrate creates the wider one beside it but never removes
// this, and while it exists a time-bound elevation cannot be inserted next to the
// standing grant it elevates — the insert collides and the approval fails.
const legacyUserAccessIndex = "idx_user_cluster"

// widenUserAccessUniqueness drops that index once the wider one exists.
//
// It runs after AutoMigrate on purpose: the window in which neither index exists
// has to be zero, because the constraint is what stops two rows of the same
// provenance from being two answers to one question. Dropping an index that is
// already gone is not an error, so this is safe on every boot after the first.
func widenUserAccessUniqueness(gdb *gorm.DB) error {
	migrator := gdb.Migrator()
	if !migrator.HasIndex(&UserClusterAccess{}, legacyUserAccessIndex) {
		return nil
	}
	if !migrator.HasIndex(&UserClusterAccess{}, "idx_user_cluster_source") {
		// The replacement is missing, so dropping this would leave the table with
		// no uniqueness at all. Refusing is right: it means AutoMigrate did not do
		// what this function assumes, and guessing would be worse than stopping.
		return fmt.Errorf("cannot drop %s: the replacement index is missing", legacyUserAccessIndex)
	}
	if err := migrator.DropIndex(&UserClusterAccess{}, legacyUserAccessIndex); err != nil {
		return fmt.Errorf("drop legacy user access index: %w", err)
	}
	return nil
}

// recordingAccessBackfilled marks the one-time grant below as done. It has to be
// recorded, and the settings table is where this schema already keeps facts about
// itself: without a marker the backfill would run on every boot and re-grant a
// capability an administrator had deliberately revoked, which would make the
// whole control decorative.
const recordingAccessBackfilled = "recording_access_backfilled"

// backfillRecordingAccess grandfathers existing administrators into the
// recording-viewer capability.
//
// The capability is new and defaults to off, so introducing it would otherwise
// silently take the recordings page away from every admin of a running install —
// an upgrade must not quietly remove access somebody had yesterday. New accounts
// start without it, so the default for anything created from here on is the
// restrictive one.
func backfillRecordingAccess(gdb *gorm.DB) error {
	var marked int64
	if err := gdb.Model(&Setting{}).
		Where("key = ?", recordingAccessBackfilled).
		Count(&marked).Error; err != nil {
		return fmt.Errorf("read recording access marker: %w", err)
	}
	if marked > 0 {
		return nil
	}

	if err := gdb.Model(&User{}).
		Where("system_role IN ?", []string{SystemRoleAdmin, SystemRoleSuperAdmin}).
		Update("can_view_recordings", true).Error; err != nil {
		return fmt.Errorf("backfill recording access: %w", err)
	}
	if err := gdb.Save(&Setting{
		Key:   recordingAccessBackfilled,
		Value: "1",
	}).Error; err != nil {
		return fmt.Errorf("mark recording access backfill: %w", err)
	}
	return nil
}
