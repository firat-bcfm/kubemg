package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm/clause"
)

// Setting keys. Each one shadows the environment variable of the same meaning:
// the environment supplies the boot-time default, a stored value overrides it
// at runtime so an operator can fix the address without a redeploy.
const (
	SettingPublicURL      = "public_url"
	SettingAgentImage     = "agent_image"
	SettingAgentNamespace = "agent_namespace"
	// SettingAgentImagePullSecret names the Secret, in the agent namespace, the
	// kubelet pulls the agent and browser shell images with — for a mirror that
	// requires authentication. Only the name is stored: the credentials behind
	// it are the cluster operator's and never pass through KubeMG.
	SettingAgentImagePullSecret = "agent_image_pull_secret"
	// SettingAuditRetentionDays is how long a proxied call stays in the audit
	// table. It is stored as a decimal string like every other setting so the
	// key/value table needs no second column.
	SettingAuditRetentionDays = "audit_retention_days"
	// SettingSessionRecordingRetentionDays is how long a terminal recording is
	// kept. It defaults to the audit window and may only be *shorter*: a replay
	// of a shell outliving the trail that says the shell was opened would be the
	// wrong way round, and it is the heavier artefact of the two.
	SettingSessionRecordingRetentionDays = "session_recording_retention_days"
	// SettingAuditVerbs is the comma-separated list of verbs that reach the audit
	// table. Empty means every verb, which is the default and the only setting
	// value that cannot lose information.
	SettingAuditVerbs = "audit_verbs"
	// SettingRecordExecSessions turns interactive session recording on or off at
	// runtime, within what the process was started able to do — a server with no
	// recording directory cannot be talked into recording by a database row.
	SettingRecordExecSessions = "record_exec_sessions"
	// SettingKubeconfigMaxTTLHours is the longest a generated kubeconfig may be
	// asked to live, in hours. Unset takes k8s.DefaultMaxTTL, and no value can
	// raise it past k8s.MaxTTL — this setting moves the ceiling within a bound
	// the build fixes, it does not remove one.
	//
	// Hours rather than days because the setting has to be able to move in both
	// directions: an install handing out three-month credentials and one that
	// refuses anything over an eight-hour shift are the same decision, and days
	// cannot express the second.
	SettingKubeconfigMaxTTLHours = "kubeconfig_max_ttl_hours"
	// SettingRecordManifestDiffs turns on storing the field-level diff of a
	// manifest write on its audit row. It defaults OFF, unlike the trail's
	// other switches: a manifest body can carry values as sensitive as a
	// Secret's without being a Secret — an inlined token in a ConfigMap or a
	// Deployment's env — so this is a new class of retained data that an
	// operator opts into rather than one that quietly starts happening.
	SettingRecordManifestDiffs = "record_manifest_diffs"
	// SettingShellEnabled is the operator's switch on the browser shell. It
	// defaults on, and turning it off refuses new shells rather than reaping the
	// ones already open — a session somebody is mid-command in is not a setting.
	SettingShellEnabled = "shell_enabled"
	// SettingShellImage is the image a shell pod runs. It shadows
	// KUBEMG_SHELL_IMAGE, which is what an air-gapped site points at its mirror.
	SettingShellImage = "shell_image"
	// SettingShellIdleTimeoutMinutes is how long a shell may go without a
	// keystroke before it is reclaimed. Minutes rather than hours because the
	// interesting range is a coffee break to a working day.
	SettingShellIdleTimeoutMinutes = "shell_idle_timeout_minutes"
	// SettingShellMaxLifetimeHours is the absolute deadline written into the pod
	// itself. It is capped by the kubeconfig ceiling at the point of use: a shell
	// must not outlive the credential inside it.
	SettingShellMaxLifetimeHours = "shell_max_lifetime_hours"
	// SettingDebugImage is the image an ephemeral debug container runs. It
	// shadows KUBEMG_DEBUG_IMAGE, which is what an air-gapped site points at
	// its mirror — the same reason SettingShellImage exists.
	SettingDebugImage = "debug_image"
	// SettingMFAEnforcement says whose sign-in needs a second factor: "off"
	// (the default — a factor is the person's choice), "admins" or "all". It
	// governs only the accounts KubeMG's factor applies to (see
	// User.MFAApplies); an OIDC or SAML account's factor is its provider's.
	SettingMFAEnforcement = "mfa_enforcement"
	// SettingCLISessionMaxHours is how long a `kubemg login` lasts before it has
	// to be done again — and with it the second factor. It is clamped at the
	// point of use to the kubeconfig ceiling: a CLI session must never outlive
	// what a downloaded file could.
	SettingCLISessionMaxHours = "cli_session_max_hours"
	// SettingKubeconfigIssuance is "allowed" (the default) or "cli_only". Under
	// cli_only no agent-mode kubeconfig carrying a long-lived token is handed
	// out: the CLI's short-lived credentials are the only way kubectl reaches an
	// agent-mode cluster.
	SettingKubeconfigIssuance = "kubeconfig_issuance"

	// SettingMCPEnabled is whether assistants may connect through the MCP
	// endpoint: "true" (the default, unset) or "false". Anything else reads as
	// off - a switch nobody can read is not permission.
	SettingMCPEnabled = "mcp_enabled"
	// SettingPasswordMaxAgeDays is how many days a local password lives before
	// its owner must change it. Unset (the default) is no expiry. It governs only
	// the passwords held here — a federated account's is its provider's.
	SettingPasswordMaxAgeDays = "password_max_age_days"
	// SettingProxyRateLimitPerSecond and SettingProxyRateLimitBurst are the call
	// budget one identity has against one cluster through the gateway. Unset is
	// the build's default, which is on: a ceiling nobody enabled protects nobody,
	// so there is no value that means "off".
	SettingProxyRateLimitPerSecond = "proxy_rate_limit_per_second"
	SettingProxyRateLimitBurst     = "proxy_rate_limit_burst"
	// The console's own identity — see pkg/api/branding.go for what each one is
	// for and why the mark is stored inline rather than linked.
	//
	// These six are deliberately **not** in SettingKeys and not in the settings
	// API's runtimeSettings. Every setting there is a knob on how this server
	// behaves, resolved from an environment default the process was started
	// with, and readable only by an administrator. Branding is none of those: it
	// has no environment default (there is nothing sensible for a boot flag to
	// say about a customer's logo), it changes nothing the server does, and it
	// has to be readable by a stranger on the sign-in page — which is the one
	// property that makes mixing it into the admin-only shape a mistake waiting
	// to be made.
	SettingOrganisationName = "organisation_name"
	// SettingOrganisationMark holds a bounded base64 data: URI rather than a
	// URL. An air-gapped console cannot fetch an external image, and one that
	// can turns its own sign-in page into a beacon for whoever hosts it.
	SettingOrganisationMark      = "organisation_mark"
	SettingEnvironmentBannerText = "environment_banner_text"
	SettingEnvironmentBannerTone = "environment_banner_tone"
	SettingFooterNotice          = "footer_notice"
	// SettingFeedbackHidden hides the footer's Feedback link, which opens a
	// public GitHub discussion. "1" hides it; unset shows it. A regulated
	// install, or one with a handling caveat in its footer, should not invite
	// its users to write to a public repository from inside the console.
	SettingFeedbackHidden = "feedback_hidden"
	// SettingSetupCompletedAt stamps the moment first-run setup finished, as an
	// RFC 3339 timestamp. Its presence is the whole signal — the console shows
	// the install wizard until it is set, and never again afterwards.
	//
	// It is deliberately absent from SettingKeys and from the settings API: this
	// is a fact about the install's lifecycle rather than a knob an operator
	// turns, and re-running setup on a configured bastion would mean walking an
	// administrator back through decisions their fleet is already relying on.
	SettingSetupCompletedAt = "setup_completed_at"
	// SettingSetupStartedAt stamps the boot that seeded this database, which is
	// what marks it as an install that has been offered the wizard.
	//
	// It exists to tell two states apart that otherwise look identical from a
	// later boot: a database created by this version and still waiting for
	// somebody to finish setup, and one that predates the wizard entirely. Both
	// have users and no completion stamp. Deriving the difference from the user
	// count would be wrong on the second boot of every fresh install — which is
	// the boot that would then silently stamp setup as finished and hide the
	// wizard from an operator who never saw it.
	SettingSetupStartedAt = "setup_started_at"
	// SettingBootstrapAdminID names the administrator seeded on first boot, for
	// exactly as long as that account still holds the password it was seeded
	// with. Changing that password clears it, and deleting the account clears it
	// too — so its presence means "somebody could still sign in with the password
	// printed in the boot log", which is the one thing setup must not be allowed
	// to finish while it is true.
	//
	// Like SettingSetupCompletedAt this is lifecycle state rather than a setting,
	// and is kept out of SettingKeys and the settings API for the same reason.
	SettingBootstrapAdminID = "bootstrap_admin_id"
)

// SettingKeys enumerates the runtime-configurable settings.
var SettingKeys = []string{
	SettingPublicURL,
	SettingAgentImage,
	SettingAgentNamespace,
	SettingAgentImagePullSecret,
	SettingAuditRetentionDays,
	SettingSessionRecordingRetentionDays,
	SettingAuditVerbs,
	SettingRecordExecSessions,
	SettingRecordManifestDiffs,
	SettingKubeconfigMaxTTLHours,
	SettingShellEnabled,
	SettingShellImage,
	SettingShellIdleTimeoutMinutes,
	SettingShellMaxLifetimeHours,
	SettingDebugImage,
	SettingMFAEnforcement,
	SettingCLISessionMaxHours,
	SettingKubeconfigIssuance,
	SettingMCPEnabled,
	SettingPasswordMaxAgeDays,
	SettingProxyRateLimitPerSecond,
	SettingProxyRateLimitBurst,
}

// Setting is one operator-configurable value. An empty Value means "unset" and
// reads as the configured default rather than as an empty string — that is how
// a setting is cleared without deleting the row.
type Setting struct {
	Key       string    `gorm:"primaryKey;size:64" json:"key"`
	Value     string    `gorm:"type:text" json:"value"`
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy uint      `json:"updated_by"`
}

// Settings returns every stored override keyed by setting name, excluding
// organisation_mark. The mark can be up to 64 KB of base64 and is not needed
// on any hot or unauthenticated route that calls Settings; callers that
// need it use OrgMark.
func (s *Store) Settings(ctx context.Context) (map[string]string, error) {
	var rows []Setting
	if err := s.gdb.WithContext(ctx).Where("key <> ?", SettingOrganisationMark).Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("list settings: %w", err)
	}
	out := make(map[string]string, len(rows))
	for _, row := range rows {
		out[row.Key] = row.Value
	}
	return out, nil
}

// OrgMark returns the stored organisation_mark, or empty string if not set.
func (s *Store) OrgMark(ctx context.Context) (string, error) {
	var row Setting
	err := s.gdb.WithContext(ctx).Where("key = ?", SettingOrganisationMark).First(&row).Error
	if errors.Is(err, ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get organisation mark: %w", err)
	}
	return row.Value, nil
}

// PutSettings upserts the supplied overrides. Keys absent from the map are left
// alone, so a caller can write one setting without reading the others first.
func (s *Store) PutSettings(ctx context.Context, values map[string]string, updatedBy uint) error {
	if len(values) == 0 {
		return nil
	}
	now := time.Now().UTC()
	rows := make([]Setting, 0, len(values))
	for key, value := range values {
		rows = append(rows, Setting{Key: key, Value: value, UpdatedAt: now, UpdatedBy: updatedBy})
	}

	err := s.gdb.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "key"}},
		DoUpdates: clause.AssignmentColumns([]string{"value", "updated_at", "updated_by"}),
	}).Create(&rows).Error
	if err != nil {
		return fmt.Errorf("put settings: %w", err)
	}
	return nil
}
