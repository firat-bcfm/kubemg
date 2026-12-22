import type { TimeRangeId } from '../lib/timerange'
import type { CreationOptionsJSON, RequestOptionsJSON } from '../lib/webauthn'

export type Role = 'admin' | 'user'

/** The administrative tier shown in the IAM screens. */
export type SystemRole = 'superadmin' | 'admin' | 'user'

export type Environment = 'prod' | 'staging' | 'dev'

export type ReadOnlyScope = 'production' | 'all'

/** Read-only mode while it is on. No `until` means until it is turned off. */
export interface ReadOnlyMode {
  until?: string
  scope: ReadOnlyScope
}

export interface ReadOnlyAnswer {
  read_only: ReadOnlyMode | null
  /** Sessions on the covered clusters that were open already, and stay open. */
  open_sessions: number
}

export interface User {
  id: number
  username: string
  email?: string
  /** Coarse privilege carried in the JWT; derived from system_role. */
  role: Role
  system_role: SystemRole
  is_active: boolean
  /**
   * Where this account's credentials live: `local` for a password stored by
   * KubeMG, or the protocol of the identity provider that vouches for it. A
   * federated account has no password here, so the editor offers none.
   */
  auth_source: AuthSource
  /**
   * Whether this account may replay *other people's* terminal recordings. It is
   * a capability of its own rather than part of the admin role: a recording holds
   * everything that crossed a production shell, so "may administer KubeMG" is not
   * the same claim as "may watch what a colleague typed". Own sessions are always
   * readable and are not governed by it, a super admin holds it implicitly, and
   * only a super admin may grant it.
   */
  can_view_recordings: boolean
  /** Absent unless the person has lowered their own access for now. */
  read_only?: ReadOnlyMode
  /**
   * Whether this account may reveal one Secret value at a time in the console.
   * It is a capability of its own for the same reason the one above is: a value
   * is the thing this product has always kept out of a response, and "may edit
   * this namespace" is not the same claim as "may read every credential in it".
   * Unlike recordings it does **not** require the admin role — the impersonated
   * read is still answered by the cluster's own RBAC, which is the half that
   * knows which secrets this identity may read at all. A super admin holds it
   * implicitly, and only a super admin may grant it.
   */
  can_reveal_secrets: boolean
  /**
   * The Slack member ID whose clicks on an access-request message count as
   * this account's. Linked by an administrator; absent when none is.
   */
  slack_user_id?: string
  /**
   * Whether this row is a person or a machine. A machine account — a CI
   * pipeline's release stage, a release bot — is a User because every grant,
   * every namespace scope and the audit trail are keyed on a user id; what
   * differs is that it holds no password and can never be an administrator.
   */
  account_type: AccountType
  last_login_at?: string
  /** Where the most recent sign-in came from. Absent for an account that has
      never signed in, and for every sign-in older than the column — the console
      says which rather than drawing a blank that reads as an unknown host. */
  last_login_addr?: string
  /** When a password held here was last set. Absent for an account whose
      password is not held here. */
  password_changed_at?: string
  /** When the password age policy, or an administrator, makes the password
      due. Absent when nothing does. */
  password_expires_at?: string
  /** That moment has passed: the session reaches nothing but the change
      screen until the password is changed. */
  password_change_required?: boolean
  created_at: string
}

export type AccountType = 'user' | 'machine'

/** `local`, or the federation protocol that authenticates the account. */
export type AuthSource = 'local' | SSOProtocol

export interface NewUser {
  username: string
  email: string
  password: string
  system_role: SystemRole
  /** Super-admin-only, like every other way of setting it. */
  can_view_recordings?: boolean
  can_reveal_secrets?: boolean
}

export interface UserPatch {
  username?: string
  email?: string
  password?: string
  system_role?: SystemRole
  can_view_recordings?: boolean
  can_reveal_secrets?: boolean
  /** A Slack member ID (U…/W…) to link; `''` unlinks. */
  slack_user_id?: string
}

/** A machine account as the console lists it: the account, what it can reach,
    and enough about its credentials to decide whether it is still in use. */
export interface MachineAccount extends User {
  token_count: number
  active_tokens: number
  /** The newest use across every credential the account holds. It is what
      replaces an expiry as a control for a token that has none. */
  last_used_at?: string
  access: MachineAccountAccess[]
}

export interface MachineAccountAccess {
  cluster_id: number
  cluster_name: string
  k8s_role: K8sRole
  namespaces: string[]
}

/** One issued credential, as it reads back. The secret is never here — it is
    returned once, on the response that created it. */
export interface MachineToken {
  id: number
  user_id: number
  name: string
  /** The token's opening characters, which is what matches a row to a value in
      a CI secret store. */
  hint: string
  cluster_id: number
  cluster_name?: string
  namespace?: string
  expires_at?: string
  revoked_at?: string
  last_used_at?: string
  created_at: string
  status: MachineTokenStatus
}

export type MachineTokenStatus = 'active' | 'expired' | 'revoked'

export interface NewMachineToken {
  name: string
  cluster_id: number
  namespace?: string
  ttl_seconds?: number
  /** A credential with no expiry. Separate from ttl_seconds so a client that
      omits everything cannot produce one by accident. */
  never_expires?: boolean
}

export interface IssuedMachineToken {
  token: MachineToken
  /** Shown once and never again: what is stored is a hash. */
  secret: string
  kubeconfig: string
  filename: string
  context: string
  server: string
  k8s_role: string
  /** States what cannot be read off the file — that it never expires, or that
      this server is not on TLS. */
  warning?: string
}

/**
 * IssuedKubeconfig is one row of the credential register: a kubeconfig this
 * console handed out, and whether it still works.
 *
 * Generating a kubeconfig used to write nothing down, which meant nobody could
 * answer "who holds access to production right now, and since when" — and
 * revocation was impossible for the same reason, since you cannot withdraw what
 * was never recorded.
 */
export interface IssuedKubeconfig {
  id: number
  user_id: number
  username: string
  cluster_id: number
  cluster_name: string
  connection_mode: ConnectionMode
  namespace?: string
  k8s_role?: K8sRole
  /** Set when the credential's own token only reads. */
  read_only?: boolean
  /** The in-cluster identity a direct-mode token authenticates as. Deleting it
      on the cluster is the only thing that withdraws such a token. */
  service_account?: string
  issued_by?: number
  issued_by_username?: string
  expires_at: string
  revoked_at?: string
  revoked_by_username?: string
  last_used_at?: string
  created_at: string
  status: IssuedKubeconfigStatus
  /** Whether Revoke on this row actually stops the credential, and why it does
      not when it cannot. Only agent mode can answer yes: a direct-mode token is
      the cluster's own and stays valid until it expires. */
  revocable: boolean
  explanation?: string
}

export type IssuedKubeconfigStatus = 'active' | 'expired' | 'revoked'

/** What a blanket revoke actually reached. The second half is the honest half. */
export interface KubeconfigRevokeAllResult {
  revoked: number
  /** Signed-in kubemg CLIs the blanket revoke ended. */
  cli_sessions_revoked?: number
  still_valid: number
  clusters_not_reached?: string[]
  explanation?: string
}

/**
 * Rotating your own password. The current one is required and is not a
 * formality: a stolen session is exactly the case the route must not serve, and
 * re-authenticating is the one thing a session cannot do on its holder's behalf.
 */
/**
 * Editing your own account. Only the email: the username is the identity the
 * gateway impersonates and every audit record's name, so renaming it stays an
 * administrator's act.
 */
export interface ProfileUpdate {
  email?: string
}

/** How the mail relay is reached. STARTTLS on 587 is what most relays want;
    `tls` is implicit TLS (465); `none` is plain text and never carries a login
    to anything but this host. */
export type SMTPSecurity = 'starttls' | 'tls' | 'none'

/** The relay KubeMG's own mail — password expiry reminders — goes through.
    The password is write-only: it reads back as `has_password`. */
export interface SMTPRelay {
  configured: boolean
  host?: string
  port?: number
  security?: SMTPSecurity
  username?: string
  has_password: boolean
  from?: string
  updated_at?: string
}

export interface SMTPRelayInput {
  host: string
  port: number
  security: SMTPSecurity
  username: string
  /** Omitted keeps the stored password; `''` clears it. */
  password?: string
  from: string
}

export type AIProtocol = 'anthropic' | 'openai'

/** The model the console's own assistant asks. The key is write-only: it reads
    back as `has_key`. The limits are there with or without a model. */
export interface AIModel {
  configured: boolean
  protocol?: AIProtocol
  base_url?: string
  model?: string
  has_key: boolean
  ca_bundle?: string
  allow_http: boolean
  questions_per_day: number
  max_rounds: number
  max_output_tokens: number
  updated_at?: string
}

export interface AIModelInput {
  protocol: AIProtocol
  base_url: string
  model: string
  /** Omitted keeps the stored key; `''` clears it. */
  key?: string
  ca_bundle: string
  /** Somebody confirmed an address that is not encrypted. */
  allow_http: boolean
  questions_per_day: number
  max_rounds: number
  max_output_tokens: number
}

export interface PasswordChange {
  current_password: string
  new_password: string
  /** Take this account's issued kubeconfigs with the rotation. Offered, never silent. */
  revoke_kubeconfigs?: boolean
}

export interface PasswordChangeResult {
  changed: boolean
  /** Present only when the rotation was asked to revoke; the register's own summary. */
  credentials?: KubeconfigRevokeAllResult
}

export interface Group {
  id: number
  name: string
  description?: string
  member_ids: number[]
  created_at: string
  /** The name clusters know the group by. It can be set or changed until a
      cluster has confirmed it (k8s_name_locked), and not after: Role bindings on
      the clusters are bound to it. Empty for a group that has none yet. */
  k8s_name: string
  /** True once a cluster has confirmed the name, even if that confirmation was
      withdrawn since. The name is fixed from then on. */
  k8s_name_locked: boolean
  /** The Kubernetes group this group is asserted as on the agent clusters it
      is granted (kubemg:g:<k8s_name>), or empty before it has a name. */
  team_group: string
}

/** A permission targets either one account or every member of a group. */
export type SubjectType = 'user' | 'group'

export type K8sRole = 'cluster-admin' | 'edit' | 'view'

export interface Permission {
  subject_type: SubjectType
  subject_id: number
  subject_name: string
  cluster_id: number
  cluster_name: string
  k8s_role: string
  namespaces: string[]
  /** Where the grant came from: `local` an administrator wrote it, `sso` a
      directory derives it, `jit` an approved request activated it. */
  source?: 'local' | 'sso' | 'jit'
  /** Set only on a temporary grant. The matrix has to show it, because a row that
      ends in forty minutes reviewed as though it were permanent is worse than not
      seeing it. */
  expires_at?: string
}

export interface PermissionMatrix {
  user_permissions: Permission[]
  group_permissions: Permission[]
}

export interface PermissionGrant {
  subject_type: SubjectType
  subject_id: number
  cluster_id: number
  k8s_role: K8sRole
  namespaces: string[]
}

export type ClusterStatus = 'healthy' | 'unhealthy' | 'pending'

/** How KubeMG reaches a cluster: through an in-cluster agent, or by dialling it. */
export type ConnectionMode = 'agent' | 'direct'

export interface Cluster {
  id: number
  name: string
  environment: Environment
  /** What the rail's chip says. Absent means no operator has chosen one, which
      the console answers by deriving an abbreviation from the name the way it
      always did — so a fleet registered before this field existed looks
      unchanged. It is not unique: two clusters sharing a chip is a mistake to
      see and fix, not one to refuse a registration over. */
  short_name?: string
  description?: string
  api_url: string
  status: ClusterStatus
  /** Why the cluster is not healthy. Absent when it is. */
  status_message?: string
  /** Version the API server reported at the last check. */
  kubernetes_version?: string
  last_checked_at?: string
  created_at: string
  k8s_role: string
  namespaces: string[]
  connection_mode: ConnectionMode
  agent_version?: string
  agent_connected_at?: string
  /** Live tunnel state, not the stored status: is an agent talking to us now. */
  agent_attached: boolean
}

export interface LoginResponse {
  token: string
  expires_at: string
  user: User
}

/**
 * What a right password is answered with when a second factor is still owed:
 * a challenge and no token. `mfa_required` means prove a factor the account
 * holds; `mfa_enrollment_required` means the account must hold one and does
 * not, so the challenge opens enrolment and nothing else.
 */
export interface MFAChallenge {
  mfa_required?: boolean
  mfa_enrollment_required?: boolean
  challenge: string
  challenge_expires_at: string
  /**
   * What the step accepts. For a verify challenge, the factors the account
   * holds — `webauthn` first when a key works here, then `totp` — and
   * `recovery` when codes are left. For an enrolment, the kinds that can be set
   * up: `totp`, and `webauthn` when this install can use a key.
   */
  methods?: string[]
}

/** Either half of a password sign-in's answer. */
export type SignInResult = LoginResponse | MFAChallenge

/** A session finished by a second factor. The count is there only when a
    recovery code did it, so the person knows how close they are to a reset. */
export interface MFASessionResponse extends LoginResponse {
  recovery_codes_remaining?: number
}

export interface MFAFactor {
  id: number
  kind: 'totp' | 'webauthn' | string
  name: string
  /** A key's: the host it was registered for. It answers nowhere else. */
  rp_id?: string
  confirmed_at?: string
  last_used_at?: string
  created_at: string
}

/** An account's second factor. `applies` is false for an account whose factor
    is its identity provider's (OIDC, SAML) or that has none by construction
    (a machine account). */
export interface MFAStatus {
  applies: boolean
  required: boolean
  enrolled: boolean
  factors: MFAFactor[]
  recovery_codes_remaining: number
  /** Whether a security key can be added and used here, and the host keys
      are bound to. Absent from a server older than security keys. */
  webauthn?: WebAuthnAvailability
}

export interface WebAuthnAvailability {
  available: boolean
  rp_id?: string
  /** Why not, when not. */
  reason?: string
}

export interface MFAEnrollment {
  factor_id: number
  kind?: 'totp' | 'webauthn'
  /** An app's: Base32, for typing in by hand when the QR code cannot be scanned. */
  secret?: string
  otpauth_uri?: string
  /** An app's: a PNG data: URI, drawn by the server. */
  qr?: string
  /** A key's: the options the browser makes a credential with. */
  webauthn?: { publicKey: CreationOptionsJSON }
}

/** A security key's answer to a ceremony the server opened. */
export interface WebAuthnProof {
  ceremony: string
  credential: Record<string, unknown>
}

/** A ceremony opened for a key to sign. */
export interface WebAuthnCeremony {
  ceremony: string
  expires_at: string
  options: { publicKey: RequestOptionsJSON }
}

/** What a change to the factors is proved with: a code, or a key. */
export interface FactorProof {
  code?: string
  webauthn?: WebAuthnProof
}

export interface MFAConfirmResult {
  /** Present only for an account's first factor — shown once. */
  recovery_codes?: string[]
  /** Present when the enrolment finished a sign-in. */
  session?: MFASessionResponse
}

export type MFAEnforcement = 'off' | 'admins' | 'all'

export interface ClusterListResponse {
  clusters: Cluster[]
}

export interface NewCluster {
  name: string
  environment: Environment
  /** Optional at registration. The server folds it to the four upper-case
      characters the chip can draw, so what is typed here need not already be
      one — `eu-west-1` is stored as `EUWE`. */
  short_name?: string
  description?: string
  connection_mode: ConnectionMode
  /** Required for a direct connection, omitted for an agent-based one. */
  api_url?: string
  ca_cert_data?: string
  service_account_token?: string
}

/** What a cluster is *called*, as opposed to how it is reached. A connection is
    deliberately not editable in place — every kubeconfig, grant and audit record
    already pointing at the row would be silently re-aimed — so this is the whole
    of what a registered cluster can be edited into.

    Every field is optional and means "leave it alone"; sending one empty clears
    it, which is how a chip is taken back off. */
export interface ClusterLabels {
  short_name?: string
  environment?: Environment
  description?: string
}

/** The customer's own identity on their console. Read by anybody, including
    before sign-in: an environment banner that only appears after you have typed
    your password warns you about a console you are already inside. Written by an
    administrator. */
export interface Branding {
  organisation_name?: string
  /** A bounded inline data: URI, never a link — an air-gapped console cannot
      fetch a remote image, and one that can turns its sign-in page into a
      beacon for whoever hosts it. */
  organisation_mark?: string
  banner_text?: string
  banner_tone?: BannerTone
  footer_notice?: string
  /** Hides the footer's Feedback link, which opens a public GitHub discussion. */
  feedback_hidden?: boolean
}

/** How loudly a banner is drawn. The deck's semantic three, never the accent:
    lime means "you can press this", and a banner is not pressable. */
export type BannerTone = 'neutral' | 'caution' | 'critical'

/** One reason somebody can reach a cluster. Several of these merge into the
    effective answer; this is not that answer. */
export interface ContributingGrant {
  /** `direct` is a row written against the user — by an administrator, by the
      federation sync, or by an approved elevation. `group` is inherited. */
  origin: 'direct' | 'group'
  /** A direct row's own provenance: `local`, `sso` or `jit`. Absent on an
      inherited row, whose provenance is the group. */
  source?: string
  group?: string
  group_id?: number
  k8s_role: string
  /** Empty means cluster-wide, exactly as it does on the grant. */
  namespaces: string[]
  expires_at?: string
}

/** What one person can reach on one cluster, and why. */
export interface ClusterAccess {
  cluster_id: number
  cluster: string
  environment: Environment
  short_name?: string
  /** The *effective* answer — what the proxy will actually allow, resolved
      server-side with the same merge the gateway uses. It is deliberately not
      recomputed here: a page that said `view` while the proxy granted `edit`
      would be worse than no page. */
  k8s_role: string
  namespaces: string[]
  expires_at?: string
  grants: ContributingGrant[]
}

export interface GroupMembership {
  id: number
  name: string
  /** `local` for a membership an administrator wrote, `sso` for one the
      federation sync derived — only the derived ones are reconciled away when
      the directory stops asserting the group. */
  source?: string
}

/** The access review: everything kubemg's own records say about what one person
    can reach. Issued kubeconfigs and recent sessions are read separately, from
    the endpoints that already narrow by user. */
export interface UserAccessReview {
  user: User
  /** The identity provider a federated account signs in through. Absent for a
      local account, and for a federated one whose provider has since been
      deleted — the account is still exactly as federated either way. */
  provider?: string
  groups: GroupMembership[]
  clusters: ClusterAccess[]
}

export interface AuditEvent {
  id: number
  at: string
  user_id: number
  username: string
  cluster_id: number
  cluster: string
  verb: string
  method: string
  path: string
  namespace?: string
  resource?: string
  /**
   * The object the call addressed. Read off the path for every verb that names
   * one there; a `create` posts to the collection, so its name comes from the
   * cluster's answer and is absent when the create was refused.
   */
  name?: string
  impersonated_user?: string
  impersonated_groups: string[]
  /** Team groups the caller's grant named that KubeMG did not assert, because
      the cluster's agent was not yet confirmed to allow them. */
  withheld_team_groups?: string[]
  status: number
  duration_ms: number
  /** A long-lived call: exec, attach, watch, logs -f. Recorded on open and close. */
  streaming: boolean
  phase?: 'open' | 'close'
  bytes_out?: number
  bytes_in?: number
  /** Set on an interactive session; a recorded one is replayable by this id. */
  session_id?: string
  error?: string
  /**
   * The safety policy this call matched and what the match did — `block` or
   * `warn`. Both are empty on the overwhelming majority of records; together
   * they are what makes a rule's warn-only rollout readable.
   */
  guardrail_policy?: string
  guardrail_action?: string
  /**
   * `kubemg` when KubeMG refused the call itself — before the tunnel, or a
   * guardrail — rather than the cluster. Absent when the cluster answered, and
   * on every row written before the field existed.
   */
  refused_by?: string
  /** `mcp` or `console-assistant` when an assistant made the call in this
      person's name. Absent when a person's own client did. */
  via?: string
  /**
   * Where the call came from, as the server saw it. Both are absent on a record
   * with no caller (something this server did on its own) and on every row
   * written before the columns existed — which is a real state and reads as
   * "not recorded", never as an unknown host.
   */
  source_addr?: string
  user_agent?: string
  /**
   * The field-level diff of a manifest write (see ManifestDiff), present only
   * on an `update` row written while "record manifest diffs" was on for a
   * non-redacted kind. Its absence is not itself informative: it also means
   * the write was refused, the kind is redacted, or the setting was off —
   * see db.AuditEvent.Diff on the backend for the one place all of that is
   * decided.
   */
  diff?: ManifestDiff
}

/**
 * A recorded interactive session. The row is the index — who ran a shell where,
 * and for how long — and the recording itself is fetched separately, because a
 * list of sessions must not drag a megabyte of terminal output with it.
 */
export interface TerminalSession {
  id: number
  session_id: string
  user_id: number
  username: string
  cluster_id: number
  cluster: string
  namespace?: string
  pod_name?: string
  container_name?: string
  shell?: string
  verb?: string
  started_at: string
  ended_at?: string
  duration_seconds: number
  byte_count: number
  /** The session outgrew the per-recording cap; the replay stops before it did. */
  truncated: boolean
  /**
   * How this file was written, not how the server is configured now: a key can be
   * added to a server that already holds plain recordings, and keystroke
   * collection can be switched off. `input_recorded: false` is why an empty
   * keystroke view is not the same as a session in which nothing was typed.
   */
  encrypted: boolean
  input_recorded: boolean
  /** Still running: a shell somebody is in right now. */
  open: boolean
  error?: string
}

export interface TerminalSessionPage {
  sessions: TerminalSession[]
  total: number
  limit: number
  offset: number
  /**
   * Whether this server records sessions at all. Without it an empty list is
   * ambiguous — nobody opened a shell, or nobody was recording when they did.
   */
  recording_enabled: boolean
  scoped_to_self: boolean
}

/**
 * What this server captures. Readable by anyone, because anyone might be
 * recorded — a console that opens a shell has to be able to say what is kept
 * before a keystroke is typed into it.
 */
export interface RecordingPolicy {
  enabled: boolean
  input_recorded: boolean
  encrypted: boolean
  retention_days: number
}

/*
 * The browser shell.
 *
 * `enabled` is the operator's switch, `available` is whether *this* cluster can
 * carry one — a directly-connected cluster cannot, since the pod reaches back
 * through KubeMG's proxy and there is no proxy route to reach. They are two
 * facts rather than one because a console that collapsed them could only say
 * "no shell here" and never why.
 */
export interface ShellState {
  enabled: boolean
  available: boolean
  reason?: string
  image?: string
  /** Where the pod runs: KubeMG's namespace on the cluster, not a working one. */
  namespace?: string
  /** The namespace the shell's kubectl defaults to, which is the caller's. */
  kube_namespace?: string
  idle_timeout_seconds: number
  max_lifetime_seconds: number
  /** What the credential inside the shell can do — the caller's own grant. */
  k8s_role?: string
  namespaces?: string[]
  /** Whether the session is captured for replay. Said before the first keystroke. */
  recorded: boolean
  /**
   * Where the shell's kubectl dials back to KubeMG, sent only when agents are
   * given a separate address: the cluster has to reach this one too, or kubectl
   * in the shell times out.
   */
  kubectl_url?: string
  status: ShellPodStatus
}

export interface ShellPodStatus {
  exists: boolean
  name?: string
  phase?: string
  ready: boolean
  image?: string
  created_at?: string
  last_activity?: string
  expires_at?: string
  credential_expires_at?: string
  /** Why a pod is not going to become a terminal — ImagePullBackOff and friends. */
  message?: string
}

export interface TerminalSessionQuery {
  cluster_id?: number
  user_id?: number
  namespace?: string
  pod?: string
  /** The correlation id an audit row carries, which is how a row finds its replay. */
  session_id?: string
  open?: boolean
  q?: string
  limit?: number
  offset?: number
}

export interface AuditPage {
  events: AuditEvent[]
  total: number
  limit: number
  offset: number
  /** True when the caller is not an admin and is seeing only their own actions. */
  scoped_to_self: boolean
}

export interface AuditSummary {
  total: number
  failed: number
  streams: number
  /** Whether the trail holds anything at all, in the window or not. Absent
      from a server that predates it. */
  recorded?: boolean
  window_hours: number
}

/** The trail's window. It is the console's shared vocabulary rather than a set
    of its own — the whole point of resolving a preset server-side is that "the
    last hour" means one span in the trail, in a chart and in a pasted link, and
    two tables that agree by coincidence is how that stops being true. `all`
    clears the lower bound here. */
export type AuditRange = TimeRangeId

export interface AuditQuery {
  cluster_id?: number
  user_id?: number
  /** One verb, or several — the API accepts a comma-separated set. */
  verb?: string | string[]
  namespace?: string
  /** One exact HTTP status. `failed` is the broader "anything that went wrong". */
  status?: number
  streaming?: boolean
  failed?: boolean
  via?: string
  q?: string
  /** RFC 3339 bounds. An explicit `from` beats `range`. */
  from?: string
  to?: string
  range?: AuditRange
  limit?: number
  offset?: number
}

/** Live cluster state, read on demand through the agent tunnel. */
export interface Namespace {
  name: string
  status: string
  created_at?: string
  granted: boolean
}

/**
 * What reconciles an object besides the people editing it, read server-side off
 * the object's own tracking metadata: a controlling owner (an operator's custom
 * resource, a ReplicaSet's Deployment), an Argo CD application, a Flux
 * Kustomization or HelmRelease, or a Helm release. Absent when nothing does.
 * `reverts` is true only where a hand edit is certain to be undone; otherwise it
 * depends on a setting on an object the server did not read (Argo CD's
 * self-heal, Flux helm-controller's drift detection) or on the next upgrade.
 */
export interface ManagedBy {
  manager: 'controller' | 'argocd' | 'flux' | 'helm'
  /** The owner's Kind for a controller; Kustomization or HelmRelease for Flux. */
  kind?: string
  name: string
  /** Where the managing object lives, when its tracking metadata says so. */
  namespace?: string
  reverts: boolean
}

export interface Workload {
  kind: 'Deployment' | 'StatefulSet' | 'DaemonSet'
  name: string
  namespace: string
  ready: number
  desired: number
  images: string[]
  created_at: string
  managed_by?: ManagedBy
}

export interface PodContainer {
  name: string
  image: string
  ready: boolean
  restarts: number
  state: string
  /**
   * The container's declared resource contract, in the same units as the
   * metrics endpoints. Zero means the container declares none — a real answer,
   * and the reason a usage bar sometimes has no denominator to draw against.
   */
  cpu_request_millicores: number
  cpu_limit_millicores: number
  memory_request_bytes: number
  memory_limit_bytes: number
  /** Why the previous run ended (`OOMKilled`, `Error`…); absent for a container
      that has never restarted. A memory limit is enforced by the kernel killing
      the process, so this is where "reached its limit" is read from. */
  last_termination_reason?: string
  /** The resources ("cpu", "memory") whose change restarts this container, off
      its own resizePolicy. Absent when neither does. */
  resize_restarts?: string[]
}

/**
 * One debug container's state — see DebugContainerSheet, which polls this
 * after adding one rather than exec'ing in before it can answer. Kubernetes
 * carries at most one of running/waiting/terminated at a time; `reason` and
 * `message` come off the waiting state, which is where "still pulling the
 * image" and "no such image" both show up.
 */
export interface EphemeralContainerStatus {
  name: string
  running: boolean
  reason?: string
  message?: string
}

export interface Pod {
  name: string
  namespace: string
  phase: string
  node: string
  pod_ip?: string
  ready: number
  total: number
  restarts: number
  created_at: string
  containers: PodContainer[]
  /** Every debug container ever added to this pod, in whatever state it is
      currently in. Always present, empty for a pod with none. */
  ephemeral_containers: EphemeralContainerStatus[]
  /** The controlling workload, absent for a bare pod. A Deployment's
      ReplicaSet is resolved up to the Deployment by the server. */
  owner?: PodOwner
  /** A change of CPU or memory the node has not finished applying. */
  resize?: PodResize
}

export interface PodResize {
  /** `deferred` waits for room, `infeasible` will never fit on this node. */
  state: 'in_progress' | 'deferred' | 'infeasible' | 'failed'
  message?: string
}

/** What this cluster's API server can do to a running pod, off its discovery. */
export interface PodOperations {
  resize: boolean
  /** Adding and removing containers: Kubernetes 1.38's alpha, where it is on
      and this caller is a cluster-admin. */
  containers: boolean
}

/** One container to add to a running pod. Quantities are written as a manifest
    writes them; a command is one argument per entry. */
export interface PodContainerDraft {
  container: string
  image: string
  command?: string[]
  cpu_request?: string
  cpu_limit?: string
  memory_request?: string
  memory_limit?: string
}

export interface PodContainerResult {
  pod: string
  namespace: string
  container: string
  message: string
}

export interface PodResizeResult {
  pod: string
  namespace: string
  container: string
  changed: boolean
  message: string
}

export interface PodOwner {
  kind: string
  name: string
}

/**
 * The pods one workload owns, resolved from the workload's own selector. It is
 * what turns "this Deployment's logs" into a set of per-pod reads: the log itself
 * is still read one pod at a time, which is why this carries whole `Pod` rows
 * rather than names — a log view needs the containers too.
 */
export interface WorkloadPods {
  pods: Pod[]
  namespace: string
  kind: string
  /** The label selector the backend derived, so the read is explainable. */
  selector: string
  /** Every container name appearing in any of the pods. */
  containers: string[]
  /** Set when the workload has more pods than one read answers with. */
  truncated: boolean
}

/*
 * The rest of the inventory the Explore sidebar browses. Every list is
 * normalised by the backend into the columns a list view shows — the browser
 * never parses a raw Kubernetes object — so these are the response shapes, not
 * the cluster's.
 */

export interface Job {
  name: string
  namespace: string
  created_at: string
  completions: number
  succeeded: number
  failed: number
  active: number
  state: string
  images: string[]
  managed_by?: ManagedBy
}

/** What firing a CronJob by hand answers with: the Job the cluster named, so
    the console can take the operator straight to it. */
export interface CronJobRunResult {
  name: string
  namespace: string
  cronjob: string
  message: string
}

export interface CronJob {
  name: string
  namespace: string
  created_at: string
  schedule: string
  suspended: boolean
  active: number
  last_schedule_at?: string
  /**
   * When the schedule fires next, derived server-side because no Kubernetes
   * field reports it. It is absent for three distinct reasons and the row says
   * which: the CronJob is suspended, `schedule_error` names an expression this
   * build cannot read, or the schedule has no firing left at all.
   */
  next_schedule_at?: string
  /** `spec.timeZone`, shown beside the expression because it is what the expression means. */
  time_zone?: string
  schedule_error?: string
  managed_by?: ManagedBy
}

export interface Service {
  name: string
  namespace: string
  created_at: string
  type: string
  cluster_ip: string
  external_ips: string[]
  ports: string[]
}

export interface Ingress {
  name: string
  namespace: string
  created_at: string
  class: string
  hosts: string[]
  addresses: string[]
  rules: number
}

/**
 * Where a hop on a traffic map stands. `unchecked` with no problem is a node
 * drawn without reading it (a mesh, an external host) and reads as neutral.
 */
export type TrafficState = 'ok' | 'warn' | 'bad' | 'unchecked' | 'denied' | 'outside'

/** One hop: a host, a route, a Service, a workload, a pod. */
export interface TrafficNode {
  id: string
  kind: string
  /** The inventory key to open it with; absent when there is nothing to open. */
  resource?: string
  /** Set for a custom resource outside the fixed inventory; the served version
      comes from the cluster's own CRD list. */
  api_group?: string
  namespace?: string
  name: string
  /** 0 entry · 1 route · 2 Service · 3 workload · 4 pod. */
  column: number
  detail: string[]
  state: TrafficState
  problem?: string
  /** The row, for a pod, so it opens on the full pod drawer. */
  pod?: Pod
}

export interface TrafficEdge {
  from: string
  to: string
  /** The matches that send traffic down it — host and path, weight, port. */
  labels: string[]
  state: TrafficState
  problem?: string
}

/** A route followed to its pods, or a Service followed back to its routes. */
export interface TrafficMap {
  root: string
  /** Titles of the columns `column` indexes. A traffic map's are entry →
      pods; a dependency map's are workload → bound volume. */
  columns?: string[]
  nodes: TrafficNode[]
  edges: TrafficEdge[]
  /** What the map did not look at. */
  notes: string[]
}

/** A Gateway API HTTPRoute or an Istio VirtualService, which read the same way. */
export interface Route {
  name: string
  namespace: string
  created_at: string
  hostnames: string[]
  /** The gateways the route attaches to. */
  parents: string[]
  rules: number
}

/**
 * An optional list: the resource is a CRD that may not be installed, so the
 * response says whether the cluster serves it at all.
 */
export interface OptionalList<T> {
  items: T[]
  available: boolean
  reason?: string
}

/**
 * A NetworkPolicy, reduced to what a list row can show. There is no single axis
 * like a Role's verbs-and-resources union — a peer list has no such summary —
 * so the rule counts are what the row states and the reachability view is
 * where a rule is actually worth reading.
 */
/**
 * One ReplicaSet. It carries two columns the workload list cannot: the
 * controller that owns it, so a namespace holding forty of them is readable,
 * and the revision — the number `kubectl rollout undo --to-revision` takes, and
 * the only thing that orders one ReplicaSet against another.
 */
export interface ReplicaSet {
  name: string
  namespace: string
  created_at: string
  desired: number
  current: number
  ready: number
  /** Absent for a ReplicaSet somebody created directly, which is unusual enough to show as a blank. */
  owner?: string
  owner_kind?: string
  revision?: string
  images?: string[]
  managed_by?: ManagedBy
}

/** One resource a quota bounds, with what has been taken of it. `used` is
    absent — not zero — until the quota controller has counted once. */
export interface QuotaEntry {
  resource: string
  hard: string
  used?: string
}

export interface ResourceQuota {
  name: string
  namespace: string
  created_at: string
  /** A quota with scopes does not bound everything in the namespace. */
  scopes?: string[]
  entries: QuotaEntry[]
}

/** One (type, resource) pair of a LimitRange. Every bound is optional, and an
    absent one is absent rather than zero: `min: 0` and "no minimum" are
    different statements. */
export interface LimitRangeEntry {
  type: string
  resource: string
  min?: string
  max?: string
  default?: string
  default_request?: string
  max_limit_request_ratio?: string
}

export interface LimitRange {
  name: string
  namespace: string
  created_at: string
  entries: LimitRangeEntry[]
}

/**
 * One PodDisruptionBudget. `disruptions_allowed: 0` is the column the list is
 * for: it is the state a drain hangs on forever while every other list looks
 * healthy, because the pods are running and simply not allowed to stop.
 */
export interface PodDisruptionBudget {
  name: string
  namespace: string
  created_at: string
  /** Empty for a budget that selects nothing — a real and broken state. */
  selector: string
  /** Kept as written: `2` and `50%` are different budgets. */
  min_available?: string
  max_unavailable?: string
  current_healthy: number
  desired_healthy: number
  disruptions_allowed: number
  expected_pods: number
}

/** One metric an autoscaler scales on. Both sides are strings because a target
    is a percentage, a quantity or a raw value depending on its type. `current`
    is absent where the HPA has not scraped once — which is not zero. */
export interface AutoscalerMetric {
  name: string
  target: string
  current?: string
}

export interface HorizontalPodAutoscaler {
  name: string
  namespace: string
  created_at: string
  target_kind: string
  target_name: string
  min_replicas: number
  max_replicas: number
  current_replicas: number
  desired_replicas: number
  metrics: AutoscalerMetric[]
  /** The autoscaler's own account of itself when `ScalingActive` is false —
      the state that looks identical to a healthy one on a table of counts. */
  reason?: string
}

/**
 * The answer to "is something else deciding this replica count". `autoscaler`
 * is null for most workloads, which is a real answer rather than a miss.
 */
export interface WorkloadAutoscaler {
  kind: string
  name: string
  namespace: string
  autoscaler: HorizontalPodAutoscaler | null
  /** The sentence the scale control carries when an HPA owns the number. */
  notice?: string
}

export interface NetworkPolicy {
  name: string
  namespace: string
  created_at: string
  pod_selector: string
  policy_types: string[]
  ingress_rules: number
  egress_rules: number
}

/**
 * One source (ingress) or destination (egress) a NetworkPolicy rule names.
 * `pod_selector`/`namespace_selector` are the selector text, and an *empty*
 * string is a real answer — an empty LabelSelector matches every pod or every
 * namespace — never a missing one.
 */
export interface NetworkPolicyPeer {
  kind: 'all' | 'namespace' | 'pod' | 'ip_block'
  pod_selector?: string
  namespace_selector?: string
  /** Set only for a bare podSelector, which is scoped to the policy's own namespace. */
  namespace?: string
  cidr?: string
  except?: string[]
}

/**
 * A workload's own view of the policies that select it — what may reach it,
 * what it may reach, and whether nothing selects it at all. This is a
 * derivation from the NetworkPolicy objects alone: `disclaimer` carries the
 * statement that it is not what the cluster's CNI enforces and does not trace
 * a live connection, and the console renders it rather than only the backend
 * knowing it.
 */
export interface NetworkPolicyReachability {
  kind: string
  name: string
  namespace: string
  pod_labels: Record<string, string>
  /** Whether `pod_labels` came off the object itself (a Pod) or its pod template. */
  label_source: 'pod' | 'pod template'

  ingress_covered: boolean
  ingress_policies: string[]
  ingress_peers: NetworkPolicyPeer[]
  /**
   * True when *some* policy in this namespace declares Ingress, whether or not
   * it selects this workload — what turns "not covered" into "wide open by
   * omission" rather than "nobody here uses NetworkPolicy at all".
   */
  namespace_has_ingress_policies: boolean

  egress_covered: boolean
  egress_policies: string[]
  egress_peers: NetworkPolicyPeer[]
  namespace_has_egress_policies: boolean

  /** False when the policy list itself could not be read — everything above is
      then unknown rather than "no policies", and `unavailable_reason` says why. */
  policies_available: boolean
  unavailable_reason?: string
  disclaimer: string
}

/** The namespace-level summary of what is and is not covered by a NetworkPolicy. */
export interface NetworkPolicyCoverage {
  namespace: string
  policy_count: number
  pod_count: number
  ingress_covered_pods: number
  ingress_uncovered_pods: number
  ingress_uncovered_examples?: string[]
  egress_covered_pods: number
  egress_uncovered_pods: number
  egress_uncovered_examples?: string[]
  available: boolean
  unavailable_reason?: string
  disclaimer: string
}

/**
 * One of the seven workload security posture rules. There is no eighth —
 * see the backend's postureRules for what each one means and why it ranks
 * where it does.
 */
export type PostureRule =
  | 'privileged_container'
  | 'host_namespace'
  | 'hostpath_volume'
  | 'namespace_no_network_policy'
  | 'automount_default_service_account'
  | 'no_nonroot_declaration'
  | 'no_resource_limits'

/**
 * One rule firing on one object (or, for the namespace rule, on the namespace
 * itself). `field` names the manifest path that produced it; `permits` is the
 * server's own ranking of what the finding permits, which is the order the
 * list sorts on rather than a count of how many fired.
 *
 * `pss_covered` says, unambiguously, whether this finding is a named
 * Kubernetes Pod Security Standards control: when true, `pss_profile` and
 * `pss_control` carry the citation; when false, `pss_note` carries the
 * one-line reason PSS does not govern this rule at all. Never infer either
 * state from a field being present or absent — read `pss_covered` itself.
 */
export interface PostureFinding {
  rule: PostureRule
  title: string
  permits: number

  kind: string
  name: string
  namespace?: string
  container?: string

  field: string
  message: string

  pss_covered: boolean
  pss_profile?: 'baseline' | 'restricted'
  pss_control?: string
  pss_note?: string

  acknowledged: boolean
  ack_reason?: string
  ack_by?: string
  ack_at?: string
}

export interface PostureReadGap {
  resource: string
  reason: string
}

/** The whole answer for one cluster or one namespace, ordered by permits. */
export interface PostureScan {
  namespace: string
  all_namespaces: boolean

  findings: PostureFinding[]

  scanned_workloads: number
  scanned_pods: number
  truncated: boolean
  findings_capped?: boolean

  unavailable?: PostureReadGap[]

  disclaimer: string
  non_goal_notice: string

  // pss_notice and pss_unchecked state, in the same register as
  // non_goal_notice, that citing Pod Security Standards on four of the seven
  // rules is not a claim of baseline or restricted compliance — pss_unchecked
  // is the list of baseline/restricted controls this scan does not evaluate
  // at all. See the backend's postureUncheckedPSSControls.
  pss_notice: string
  pss_unchecked: string[]
}

/** The stored record of one acknowledged finding, as the server returns it. */
export interface PostureAcknowledgement {
  id: number
  cluster_id: number
  kind: string
  namespace?: string
  name: string
  rule: PostureRule
  reason: string
  acked_by_id: number
  acked_by: string
  created_at: string
  updated_at: string
}

export interface PersistentVolume {
  name: string
  created_at: string
  capacity: string
  access_modes: string[]
  reclaim_policy: string
  status: string
  claim?: string
  storage_class?: string
}

export interface PersistentVolumeClaim {
  name: string
  namespace: string
  created_at: string
  status: string
  capacity: string
  access_modes: string[]
  storage_class?: string
  volume?: string
}

export interface StorageClass {
  name: string
  created_at: string
  provisioner: string
  reclaim_policy: string
  binding_mode: string
  default: boolean
}

/**
 * A ConfigMap or a Secret. Only the keys travel — a value is never in a
 * response, so no secret lands in a browser cache because someone opened a list.
 */
/** One key of a ConfigMap or Secret, as its own detail reads it. */
export interface DataEntry {
  key: string
  /** A ConfigMap's text value. Never present for a Secret, nor for binaryData. */
  value?: string
  bytes: number
  binary: boolean
  /** The value was cut at 64 KiB; the YAML tab has the whole object. */
  truncated?: boolean
}

/** What a ConfigMap or Secret holds. A Secret's entries carry no value —
    `values_shown` is false and a value comes only from the reveal route. */
export interface DataEntries {
  kind: 'ConfigMap' | 'Secret'
  type?: string
  immutable: boolean
  entries: DataEntry[]
  values_shown: boolean
}

export interface ConfigEntry {
  name: string
  namespace: string
  created_at: string
  /** Set for secrets: the Kubernetes secret type. */
  type?: string
  keys: string[]
  immutable?: boolean
}

/**
 * One key of one Secret, in the clear. It is the only shape in this file that
 * carries a secret value, it is never part of a list, and nothing caches it:
 * the response says `no-store` and the route sits outside the cached group.
 *
 * A value that is not valid UTF-8 arrives as `encoded` with `binary` set rather
 * than as a mangled string — a TLS key rendered as replacement characters
 * cannot answer the question a reveal is asked for.
 */
export interface SecretValue {
  namespace: string
  name: string
  key: string
  type?: string
  value?: string
  encoded?: string
  binary: boolean
  bytes: number
}

export interface CustomResourceDefinition {
  name: string
  created_at: string
  group: string
  kind: string
  plural: string
  scope: string
  versions: string[]
  /**
   * Whether an administrator has taken this kind off the cluster's sidebar. It
   * is only ever set for an administrator — everybody else is served the curated
   * list and never sees the row — so it doubles as "you may put this back".
   */
  hidden?: boolean
}

/**
 * Which of a cluster's custom resources its Explore sidebar offers.
 *
 * `hidden` is keyed `plural.group`, the way kubectl names a resource
 * unambiguously. It is the *hidden* set rather than the shown one, so a cluster
 * nobody has curated reads as empty and shows everything it serves — and an
 * operator installed tomorrow arrives in the sidebar rather than silently
 * missing from it.
 */
export interface CRDVisibility {
  hidden: string[]
  editable: boolean
}

/**
 * One object of a kind served by a CRD. A CRD's spec is whatever its author
 * decided, so the only fields that hold for all of them are the ones every
 * Kubernetes object carries — which is why this list has the columns it has.
 */
export interface CustomResource {
  name: string
  namespace: string
  created_at: string
  kind?: string
  api_version?: string
}

/*
 * The target cluster's own RBAC.
 *
 * Everything else under Access in the console describes *KubeMG's* permission
 * model — who may open which cluster, in which namespaces, with which role.
 * These describe the model that actually decides: the cluster's, read through
 * the same impersonated tunnel as every other list. The two are separate on
 * purpose and the console says so; this is what makes "the cluster decides"
 * checkable rather than a claim.
 */

/** One rule of a Role or ClusterRole, on RBAC's own three axes. */
export interface PolicyRule {
  verbs: string[]
  api_groups?: string[]
  resources?: string[]
  /** Narrows a rule to named objects — "may delete *one* pod". */
  resource_names?: string[]
  /** The other kind of rule entirely: `/healthz`, `/metrics`. ClusterRoles only. */
  non_resource_urls?: string[]
}

/**
 * A Role or a ClusterRole. They are one type here because they are one type in
 * every way that matters to a reader: the same rules, differing only in whether
 * a namespace bounds them.
 */
export interface ClusterRoleEntry {
  name: string
  /** Absent on a ClusterRole, which is how the two are told apart in a table. */
  namespace?: string
  created_at: string
  /** A bounded prefix of the policy; `rule_count` is how many there really are. */
  rules: PolicyRule[]
  rule_count: number
  /** The union across every rule, which is what a single row can show. */
  verbs: string[]
  resources: string[]
  /** Assembled by the aggregation controller, so its rules are an output. */
  aggregated?: boolean
  /** One of Kubernetes' own (`kubernetes.io/bootstrapping`). */
  builtin?: boolean
  /** Holds a rule granting `*` verbs or `*` resources. */
  wildcard?: boolean
}

/** Who a binding binds. `namespace` is meaningful for a ServiceAccount only. */
export interface BindingSubject {
  kind: string
  name: string
  namespace?: string
}

/**
 * A RoleBinding or ClusterRoleBinding, resolved the way the question is asked —
 * who gets what — rather than printed as a roleRef the reader then has to look
 * up in two other lists.
 */
export interface RoleBindingEntry {
  name: string
  namespace?: string
  created_at: string
  /** `Role` or `ClusterRole`: a RoleBinding may reference either. */
  role_kind: string
  role_name: string
  /** A ClusterRoleBinding's grant covers every namespace at once. */
  cluster_scoped?: boolean
  subjects: BindingSubject[]
  subject_count: number
  kinds?: string[]
}

/**
 * A ServiceAccount — an identity, which is why it is under Access rather than
 * with the workloads that run as it.
 */
export interface ServiceAccountEntry {
  name: string
  namespace: string
  created_at: string
  secrets: number
  image_pull_secrets: number
  /** The explicit setting only; absent means the pod spec decides. */
  automount_token?: boolean
  default?: boolean
}

/** A question for the cluster's authorizer, about somebody who is not you. */
export interface AccessReviewQuestion {
  subject: string
  groups?: string[]
  verb: string
  group?: string
  resource: string
  subresource?: string
  name?: string
  namespace?: string
}

/**
 * The authorizer's own verdict. It is asked rather than derived because reading
 * bindings and reasoning about them is KubeMG guessing at an answer the cluster
 * will state — aggregation, wildcards, several bindings reaching one subject, and
 * authorizers that are not RBAC at all are each a way for the guess to be wrong.
 */
export interface AccessReviewResult {
  allowed: boolean
  /**
   * Not merely "not allowed": an explicit deny that no later authorizer can
   * overturn. It is the difference between "add a binding" and "that will not
   * help".
   */
  denied?: boolean
  /** The authorizer's own words, usually naming the binding that decided it. */
  reason?: string
  /** The authorizer could not finish. Not a denial, and never shown as one. */
  evaluation_error?: string
  subject: string
  verb: string
  resource: string
  namespace?: string
}

/** Who KubeMG impersonates for you on one cluster — the subject to ask about. */
export interface GrantIdentity {
  subject: string
  groups: string[]
  /** Team groups this caller's grant names that are not asserted yet, because
      the cluster's agent has not been re-applied with them. */
  withheld_team_groups?: string[]
  k8s_role: string
  namespaces: string[]
  cluster: string
}

/**
 * One Kubernetes Event recorded against an object. This is the part of describe
 * that neither a list nor a manifest has: a spec is what was asked for, and only
 * an event says why it did not happen.
 */
export interface K8sEvent {
  type: string
  reason: string
  message: string
  count: number
  /** What reported it — the scheduler, a kubelet on a named node, a controller. */
  source?: string
  first_seen?: string
  last_seen?: string
}

/*
 * The cluster-wide events timeline.
 *
 * The same events the describe tab reads, without an object to ask about. What
 * makes it a timeline rather than a second table is the grouping, which has two
 * levels: one **group** per involved object, and one **entry** per reason inside
 * it. A failing Deployment emits events from the deployment controller, the
 * replica set and every pod it owns — as rows that is forty lines describing one
 * problem, and as a group it is one problem to open.
 */

/** One reason that fired against an object, with every firing folded together. */
export interface EventEntry {
  type: string
  reason: string
  /** The newest message for this reason — the one describing the state now. */
  message: string
  /** Every firing folded together, not the number of Event objects. */
  count: number
  source?: string
  first_seen?: string
  last_seen?: string
}

/** What an event was about. */
export interface EventObjectRef {
  kind: string
  name: string
  namespace?: string
}

/** One row of the timeline: everything the cluster has said about one object. */
export interface EventGroup {
  /** Stable across refreshes, so an expanded row stays expanded on a re-read. */
  key: string
  object: EventObjectRef
  /** The worst type in the group: one Warning among ten Normals is a warning. */
  type: string
  /** The newest entry's, which is what the collapsed row shows. */
  reason: string
  message: string
  /** Totals rather than row counts: 41 means the cluster said it 41 times. */
  count: number
  warnings: number
  first_seen?: string
  last_seen?: string
  entries: EventEntry[]
  entries_truncated?: boolean
}

export interface EventTimeline {
  groups: EventGroup[]
  namespace?: string
  all_namespaces: boolean
  /**
   * Events are their own resource with their own RBAC, so a refusal narrows the
   * answer rather than failing it. False means nothing could be read at all.
   */
  events_available: boolean
  reason?: string
  /**
   * The other half of that, and why the flag above is not enough: an
   * all-namespaces read is many reads, and some of them refusing is neither
   * available nor unavailable. Naming them stops a partial cluster being
   * presented as the whole one.
   */
  unreadable_namespaces?: string[]
  /**
   * The cluster had more to say than was read.
   *
   * This carries more weight than it looks. The API server pages a list in **key
   * order** — and an Event's name is `<object>.<hex>`, so a page is an
   * alphabetical slice by involved object, not the newest anything. Sorting that
   * slice by time gives the newest *of the sample*. So on a truncated answer,
   * "newest first" is a claim about what was read rather than about the cluster,
   * and the page has to say so instead of presenting a slice as the whole.
   */
  truncated?: boolean
  /** How many events were actually read and folded. */
  scanned: number
  /**
   * The API server's own count of how many there were, or 0 where it did not
   * offer one — it omits the count for a filtered list, so a narrowed timeline
   * has no honest denominator to show.
   */
  available?: number
  /**
   * The answer came from the cluster's own watch-fed buffer rather than from a
   * list. It is surfaced rather than kept as an implementation detail because it
   * is the difference between "newest first" being a fact about the cluster and
   * a claim about a sample — and because an operator comparing two clusters
   * deserves to know why one page is complete and the other says it is partial.
   */
  buffered?: boolean
  buffered_at?: string
  total_groups: number
}

/** One entry of an object's `status.conditions`. */
export interface ResourceCondition {
  type: string
  status: string
  reason?: string
  message?: string
  last_transition_at?: string
}

/** One line of a flattened spec or status: a dotted path and its value. */
export interface ResourceField {
  path: string
  value: string
}

/** `rows` is cut on a long list; `total` is how many the object has. */
export interface ResourceList {
  path: string
  rows: ResourceField[][]
  total: number
}

/**
 * `kubectl describe`, generically. KubeMG has no per-kind describer — kubectl
 * hand-writes one for every kind, which would be the wrong shape here and
 * impossible for a CRD nobody has heard of — so what comes back is the three
 * things that hold for every Kubernetes object: its metadata, its conditions,
 * and a bounded flatten of spec and status. The YAML tab is the complete view,
 * and `spec_truncated` / `status_truncated` say when the flatten stopped short.
 */
export interface ResourceDescribeResult {
  kind: string
  api_version?: string
  name: string
  namespace?: string
  created_at: string
  labels?: Record<string, string>
  annotations?: Record<string, string>
  managed_by?: ManagedBy
  conditions: ResourceCondition[]
  spec_summary: ResourceField[]
  spec_truncated?: boolean
  /** The lists of objects `spec_summary` only counts, a row per entry. */
  spec_lists?: ResourceList[]
  status_summary: ResourceField[]
  status_truncated?: boolean
  events: K8sEvent[]
  /**
   * Events are their own resource with their own RBAC. A grant that can read a
   * Deployment but not the events in its namespace still gets the Deployment —
   * so a refusal narrows the answer and says so, rather than showing an empty
   * table that reads as "nothing happened".
   */
  events_available: boolean
  events_reason?: string
}

/**
 * One Helm release, at the revision that is current. Helm 3 has no API of its
 * own — a release is a labelled Secret holding a compressed blob — so this is
 * what the backend decoded out of that blob, never the blob itself: the release
 * object also carries the chart's rendered manifest, which for many charts holds
 * generated passwords, and it does not leave the cluster.
 */
export interface HelmRelease {
  name: string
  namespace: string
  chart_name: string
  chart_version: string
  app_version: string
  revision: number
  status: string
  description?: string
  updated_at: string
}

/**
 * A release's values, as `helm get values` shows them: what the operator
 * supplied, not the chart's defaults merged into it. This is what the read-only
 * `GET .../values` answers with; the write path answers with `HelmWriteResult`
 * instead, since a write now renders and applies a chart rather than only
 * recording a document.
 */
export interface HelmValues {
  release: HelmRelease
  yaml: string
  /** Absent for every release that carries its chart, which is every release
      Helm itself wrote. It is present only for one written by something that
      stripped the chart, where a values write can still record a revision but
      cannot re-render — so a surface offering the action states that limit
      before the click rather than in the receipt. */
  warning?: string
}

/**
 * Every revision Helm has stored for one release, newest first — `helm history`.
 * The list route shows one row per release because that answers "what is
 * installed"; this is the other half of the same Secrets and a different
 * question: what this release has been, and what a rollback would go back to.
 */
export interface HelmHistory {
  release: HelmRelease
  history: HelmRelease[]
  /** The values read's warning, in its rollback wording, and absent for the
      same reason: a rollback re-applies the target revision's manifest unless
      the release does not carry its chart. */
  warning?: string
}

/**
 * What Helm actually did to one object during an install, an upgrade or a
 * rollback — the line `helm install`/`helm upgrade` prints per resource, named
 * in the cluster's own vocabulary. `message` carries the cluster's refusal when
 * `action` is `failed`, and why the object was left in place when it is `kept`.
 */
export interface HelmObjectReport {
  kind: string
  name: string
  namespace?: string
  source?: string
  action: 'created' | 'configured' | 'unchanged' | 'deleted' | 'kept' | 'failed' | 'skipped'
  hook?: boolean
  message?: string
}

/**
 * What an install, an upgrade, a values write or a rollback answers with.
 *
 * `objects`/`applied` are present on every write that could render a chart —
 * which is every install and upgrade, and every values write or rollback for a
 * release Helm itself wrote, since the chart travels with the release. They are
 * absent for the one case nothing can render: a release whose stored Secret was
 * written by something that stripped its chart. That case still records the
 * values as a new revision, and says so through `warning` instead.
 */
export interface HelmWriteResult {
  release: HelmRelease
  objects?: HelmObjectReport[]
  yaml: string
  applied?: boolean
  /** The chart's rendered NOTES.txt, when it has one. */
  notes?: string
  /** Present when the chart declares hooks — see the note it carries. */
  hook_notice?: string
  /** Present when `applied` is false: which object was refused, and why. */
  error?: string
  /** Present only on the unrenderable-release fallback described above. */
  warning?: string
}

/**
 * What an uninstall answers with. `objects` is the same per-object report an
 * install and an upgrade carry, walked in reverse of install order; `removed`
 * is false when something could not be deleted, in which case the release's own
 * Secrets were deliberately kept so it still describes what is there.
 */
export interface HelmUninstallResult {
  release: string
  namespace: string
  objects?: HelmObjectReport[]
  removed: boolean
  message: string
  /** Always present: delete hooks are never run, and what stays behind. */
  hook_notice: string
  /** Present when `removed` is false: the first object left behind, and why. */
  error?: string
}

/** One repository charts can be installed from — see `HelmRepositoriesPanel`.
    Server-wide rather than per-cluster: what this installation may reach out to
    and download templates from is a fact about the installation, not about any
    one cluster. */
export interface HelmRepository {
  name: string
  url: string
  description?: string
  username?: string
  has_credential: boolean
  seeded: boolean
  status: 'pending' | 'ok' | 'error'
  status_message?: string
  chart_count: number
  synced_at?: string
}

export interface HelmRepositoryList {
  repositories: HelmRepository[]
}

/**
 * What an admin submits to declare or edit a repository. `credential` follows
 * the observability-source rule: omitted keeps the stored one, `''` clears it,
 * anything else replaces it — which is why it is optional rather than always a
 * string.
 */
export interface HelmRepositoryInput {
  url: string
  description: string
  username: string
  credential?: string
}

/** One published version of a chart, as the repository's index named it. */
export interface HelmChartVersion {
  version: string
  app_version?: string
  created?: string
  digest?: string
  deprecated?: boolean
  urls?: string[]
}

/** One chart in a repository's catalogue. */
export interface HelmChart {
  repository: string
  name: string
  description?: string
  icon?: string
  home?: string
  deprecated?: boolean
  latest_version?: string
  versions: HelmChartVersion[]
}

export interface HelmChartList {
  repository: HelmRepository
  charts: HelmChart[]
  /** The search was cut off before it reached the end of the catalogue — a
      narrower query is the way to reach what did not come back. */
  truncated: boolean
}

/**
 * One stored revision of a workload's pod template — `kubectl rollout history`.
 * kube-controller-manager keeps one ReplicaSet per Deployment revision and one
 * ControllerRevision per StatefulSet/DaemonSet revision; this is that list,
 * decoded and ordered newest first. `replicas`/`ready` are absent rather than
 * zero when the cluster has already garbage-collected the object that would
 * answer them — a revision can outlive the ReplicaSet it counts.
 */
export interface WorkloadRevision {
  revision: number
  name: string
  created_at: string
  images: string[]
  change_cause: string
  replicas?: number
  ready?: number
  current: boolean
}

/**
 * Every revision the cluster still has for one workload, newest first — the
 * Deployment/StatefulSet/DaemonSet equivalent of `HelmHistory`, and read by the
 * same tab for the same reason: what this workload has been, and what a
 * rollback would go back to.
 */
export interface WorkloadHistory {
  kind: string
  name: string
  namespace: string
  revisions: WorkloadRevision[]
  truncated: boolean
}

/**
 * What a rollback did. It is the scale/restart/suspend read-modify-write
 * again: the target revision's pod template is written back with the live
 * object's `resourceVersion`, so the controller — not kubemg — performs the
 * rollout, and a concurrent change is the API server's own 409.
 */
export interface WorkloadRollbackResult {
  message: string
  revision: number
  kind?: string
  name?: string
  namespace?: string
}

export interface ClusterNode {
  name: string
  created_at: string
  ready: boolean
  status: string
  roles: string[]
  version: string
  internal_ip?: string
  os_image?: string
  cpu?: string
  memory?: string
  unschedulable?: boolean
}

/*
 * Live utilisation, read from the cluster's own Metrics API through the same
 * tunnel as everything else. metrics-server is optional, so every metrics
 * response says whether the cluster serves it at all — `available: false` with
 * a reason is an answer, not a failure.
 */

export interface ContainerUsage {
  name: string
  cpu_millicores: number
  memory_bytes: number
}

export interface PodUsage {
  name: string
  namespace: string
  cpu_millicores: number
  memory_bytes: number
  containers: ContainerUsage[]
}

export interface NodeUsage {
  name: string
  cpu_millicores: number
  cpu_capacity_millicores: number
  cpu_percent: number
  memory_bytes: number
  memory_capacity_bytes: number
  memory_percent: number
}

/** One cluster's total consumption against its total allocatable capacity. */
export interface UsageSummary {
  nodes: number
  cpu_millicores: number
  cpu_capacity_millicores: number
  cpu_percent: number
  memory_bytes: number
  memory_capacity_bytes: number
  memory_percent: number
}

export interface NodeMetrics {
  available: boolean
  reason?: string
  nodes: NodeUsage[]
  summary: UsageSummary
}

export interface PodMetrics {
  available: boolean
  reason?: string
  pod: PodUsage | null
}

/**
 * Every pod in a scope, which is what a list view needs: reading one pod at a
 * time would be a call per row. Same scope rules as the pod list beside it, so
 * the two answer for the same set of namespaces.
 */
export interface PodListMetrics {
  available: boolean
  reason?: string
  pods: PodUsage[]
}

/*
 * Allocation, which is a different question from consumption and has a
 * different answer. The metrics above say what a node is *using*; these say
 * what has already been promised away. A node can be idle and still refuse to
 * take another pod, because the scheduler places work against requests.
 *
 * `used` is the only part that needs metrics-server. A cluster without one
 * still gets the two numbers scheduling actually turns on, and `available`
 * marks which column is missing rather than failing the page.
 */

/** One resource on one node: millicores for CPU, bytes for memory. */
export interface CapacityDimension {
  allocatable: number
  requested: number
  limited: number
  used: number
  requested_percent: number
  limited_percent: number
  used_percent: number
  /**
   * Containers here declaring no limit for this resource. It travels with the
   * limit because it is what the limit means: a node whose containers mostly
   * declare nothing has a limit figure describing a minority of what runs.
   */
  unlimited_containers: number
}

/** The kubelet's own ceiling — the one nobody remembers until it binds. */
export interface PodSlots {
  allocatable: number
  scheduled: number
  percent: number
  without_requests: number
}

export type CapacitySeverity = 'ok' | 'note' | 'warn' | 'danger'

/** One thing a node's numbers say, in the words the server wrote for it. */
export interface CapacityConcern {
  code: string
  severity: CapacitySeverity
  title: string
  detail: string
}

/** A pod's share of the node it sits on — why that node reads as it does. */
export interface PodRequest {
  name: string
  namespace: string
  cpu_millicores: number
  memory_bytes: number
  share_percent: number
}

/** How a node's pods split across QoS classes, as the API server wrote them. */
export interface QOSCounts {
  guaranteed: number
  burstable: number
  best_effort: number
}

/** What a node has not yet promised away: allocatable less requested, and free slots. */
export interface NodeHeadroom {
  cpu: number
  memory: number
  pods: number
}

/**
 * A pod using more than it reserved — a noisy neighbour, and under memory
 * pressure among the first the kubelet evicts. Excess is against the node's
 * allocatable, so pods on different nodes compare on one scale.
 */
export interface PodBorrow {
  name: string
  namespace: string
  qos: string
  cpu_used: number
  cpu_request: number
  memory_used: number
  memory_request: number
  excess_percent: number
}

export interface NodeCapacity {
  name: string
  roles: string[]
  ready: boolean
  schedulable: boolean
  /** Written as kubectl writes them, `key=value:Effect`. */
  taints: string[]
  /** Ready, not cordoned, and no NoSchedule/NoExecute taint: an ordinary pod could land here. */
  placeable: boolean
  cpu: CapacityDimension
  memory: CapacityDimension
  pods: PodSlots
  qos: QOSCounts
  headroom: NodeHeadroom
  concerns: CapacityConcern[]
  severity: CapacitySeverity
  top_requests: PodRequest[]
  borrowing_pods: number
  top_borrowers: PodBorrow[]
}

/** The most one placeable node can still take of a resource, with what it has of the other. */
export interface PlacementSlot {
  node: string
  cpu: number
  memory: number
}

/**
 * Unreserved capacity across every node an ordinary pod could land on, beside
 * the most any one of them can take. The slots are null when no node is
 * placeable — a different answer from a slot of zero.
 */
export interface PlacementSummary {
  placeable_nodes: number
  free: NodeHeadroom
  largest_cpu: PlacementSlot | null
  largest_memory: PlacementSlot | null
}

export interface CapacitySummary {
  nodes: number
  ready: number
  schedulable: number
  cpu: CapacityDimension
  memory: CapacityDimension
  pods: PodSlots
  qos: QOSCounts
  severity_counts: Partial<Record<CapacitySeverity, number>>
  placement: PlacementSummary
}

/** A pod the scheduler has not placed, with its own explanation of why. */
export interface UnscheduledPod {
  name: string
  namespace: string
  reason?: string
}

export interface ClusterCapacity {
  /** Whether live usage could be read; the rest of the report never depends on it. */
  available: boolean
  reason?: string
  /** Whether per-pod usage could be read; borrowers are empty, not zero, without it. */
  pod_usage_available: boolean
  pod_usage_reason?: string
  nodes: NodeCapacity[]
  summary: CapacitySummary
  /** A sample — the count beside it is exact. */
  unscheduled: UnscheduledPod[]
  unscheduled_pods: number
}

/** Everything needed to install the agent into a freshly registered cluster. */
export interface AgentInstall {
  cluster_id: number
  cluster: string
  namespace: string
  image: string
  bastion_url: string
  package_dir: string
  agent_token: string
  /** Both URLs carry one single-use download ticket; the first fetch spends it. */
  manifest_url: string
  archive_url: string
  /** When that ticket dies if neither URL has been fetched. */
  download_expires_at: string
  apply_command: string
  kustomize_command: string
  manifest: string
  files: Record<string, string>
  /** The Secret the package pulls the agent image with, and the command that
      creates it — both absent unless a pull secret is configured. The command
      reads the registry's credentials from the operator's shell; KubeMG holds
      none. */
  image_pull_secret?: string
  pull_secret_command?: string
  /** The KubeMG groups this package lets the agent assert as kubemg:g:<name>:
      every group granted the cluster whose name is a valid team group. */
  team_groups: string[]
  /** Those an administrator confirmed the applied agent allows. Only these are
      asserted on calls to the cluster. */
  confirmed_team_groups: string[]
  /** The rest: granted, in this package, but not asserted until the package is
      re-applied and the re-apply confirmed. */
  waiting_team_groups: string[]
  /** Whether an administrator confirmed the applied agent may assert
      kubemg:readonly. Every package names it. */
  read_only_group_confirmed: boolean
}

/** The team group state of a cluster after a re-apply was confirmed. */
export interface AgentTeamGroups {
  team_groups: string[]
  confirmed_team_groups: string[]
  waiting_team_groups: string[]
  read_only_group_confirmed: boolean
}

/** A rotated agent credential: the package the agent now needs, and whether
    the tunnel attached to this replica was cut off. */
export interface AgentTokenRotation {
  install: AgentInstall
  disconnected: boolean
}

export interface Kubeconfig {
  cluster: string
  context: string
  namespace: string
  ttl_seconds: number
  expires_at: string
  filename: string
  kubeconfig: string
  k8s_role: string
  /** Empty in agent mode: the bastion impersonates the caller instead. */
  service_account: string
  connection_mode: ConnectionMode
  /** What kubectl dials — the API server directly, or KubeMG's proxy. */
  server: string
  /** Set when the token itself only reads. */
  read_only?: boolean
  /** Set when the kubeconfig is valid but cannot work as configured, or when
      the cluster's own API server granted less time than was asked for. */
  warning?: string
}

/** Which release this console is talking to, and the manual that describes it.
    Both come from the server rather than from the console's own build: an
    install serves the console out of the same binary, and a link to
    documentation for a different release is worse than no link. */
export interface ServerVersion {
  version: string
  docs_url: string
}

/** The window a caller may ask a kubeconfig to live for. Readable by anyone who
    may generate one, so the form offering the choice does not have to discover
    the ceiling by being refused. */
export interface KubeconfigPolicy {
  min_ttl_seconds: number
  default_ttl_seconds: number
  max_ttl_seconds: number
  /** `cli_only` means no agent-mode kubeconfig file is handed out: kubectl
      reaches an agent-mode cluster through the kubemg CLI's short-lived
      credentials only. */
  issuance?: KubeconfigIssuance
  /** How long a `kubemg login` lasts. */
  cli_session_max_hours?: number
  /** What `kubemg login --server` takes. */
  server_url?: string
  /** SHA-256s of the certificate kubemg serves when it is one of its own
      (self-signed or a pinned bundle) — what the first `kubemg login` shows
      before asking to trust it. Empty when the certificate is publicly
      trusted. */
  tls_fingerprints?: string[]
  /** Whether an assistant may connect to this server. */
  mcp_enabled?: boolean
}

export type KubeconfigIssuance = 'allowed' | 'cli_only'

/** The kubemg CLI binaries this server carries, for an air-gapped site. */
export interface CLIDownloads {
  /** False on a server built without them; `releases_url` is the fallback. */
  available: boolean
  downloads: { os: string; arch: string; path: string; size: number; sha256: string }[]
  releases_url: string
  /** The Claude Desktop extension, where this server carries it. */
  desktop_extension?: { path: string; size: number; sha256: string }
}

/** One `kubemg login` waiting for approval, as the approval page shows it. */
export interface CLIDeviceRequest {
  user_code: string
  client_name?: string
  client_host?: string
  client_os?: string
  client_version?: string
  source_ip: string
  /** Whether the request came from the address this browser is at. */
  same_address: boolean
  status: 'pending' | 'approved' | 'denied'
  created_at: string
  expires_at: string
  session_hours: number
}

/** A signed-in kubemg CLI, in the credential register. */
export interface CLISession {
  id: string
  user_id: number
  username: string
  client_name?: string
  client_host?: string
  client_os?: string
  client_version?: string
  source_ip?: string
  expires_at: string
  revoked_at?: string
  revoked_by_username?: string
  last_used_at?: string
  created_at: string
  status: 'active' | 'expired' | 'revoked'
}

/**
 * Server-wide settings. `effective` is what the backend uses right now,
 * `overrides` is what is stored, and `defaults` is the environment behind it —
 * clearing a field restores the default rather than emptying it.
 */
export interface RuntimeSettings {
  /** Whose password sign-in also needs a second factor. Empty in `overrides`
      means unset, which is off. */
  mfa_enforcement: MFAEnforcement | ''
  /** How long a `kubemg login` lasts. 0 in `overrides` means unset. */
  cli_session_max_hours: number
  /** Empty in `overrides` means unset, which is allowed. */
  kubeconfig_issuance: KubeconfigIssuance | ''
  /** Whether assistants may connect through the MCP endpoint. */
  mcp_enabled: boolean
  public_url: string
  agent_image: string
  agent_namespace: string
  /** The Secret, in the agent namespace, the agent and browser shell images
      are pulled with — for a mirror that requires authentication. Only its
      name: the Secret is the cluster operator's to create. Empty names none. */
  agent_image_pull_secret: string
  /** Retention window for the audit trail. 0 in `overrides` means unset. */
  audit_retention_days: number
  /** Retention window for terminal recordings. 0 means "follow the audit
      window", which is also its ceiling — a replay must not outlive the trail
      saying the shell was opened. */
  session_recording_retention_days: number
  /** The verbs that reach the audit table. Empty with `audit_verbs_selected`
      false means every verb, which is the default. */
  audit_verbs: string[]
  audit_verbs_selected: boolean
  /** Whether interactive sessions are being recorded right now. */
  record_exec_sessions: boolean
  /** Whether this server *can* record at all. Without a recording directory the
      switch above can only ever be off. */
  recording_available: boolean
  /** Whether an `update` audit row carries the manifest diff it wrote. Off by
      default, unlike every other switch on this page: a manifest body can
      hold values as sensitive as a Secret's without the object being one, so
      this is a new class of retained data an operator opts into rather than
      one that starts happening quietly. There is no environment default for
      it — `defaults.record_manifest_diffs` is always false. */
  record_manifest_diffs: boolean
  /** The longest a generated kubeconfig may be asked to live, in hours. 0 in
      `overrides` means unset, which takes the build's own default of a day. It
      is hours rather than days because the setting has to move both ways: an
      install that hands out a quarter and one that refuses anything past a
      shift are the same decision. */
  kubeconfig_max_ttl_hours: number
  /** Whether the browser shell is offered. A stored value can only ever turn it
      off: a server with no shell image has nothing to run, and a switch that
      silently does nothing is worse than one that says why. */
  shell_enabled: boolean
  /** The image a shell pod runs — KubeMG's own, pinned and minimal. An
      air-gapped site points this at its mirror. */
  shell_image: string
  /** How long a shell may go without a keystroke before it is reclaimed. */
  shell_idle_timeout_minutes: number
  /** The absolute deadline written into the pod itself, capped at the point of
      use by the kubeconfig ceiling — a shell must not outlive the credential
      inside it. */
  shell_max_lifetime_hours: number
  /** The image an ephemeral debug container runs, for a pod whose own
      containers have no shell to exec into. Unlike the shell there is no
      matching enable switch — any grant that can already exec into a pod can
      already ask for one. */
  debug_image: string
  /** Days a local password lives before its owner must change it. 0 is off —
      the default, and the override's "unset". Federated accounts' passwords
      are their provider's and are never governed by it. */
  password_max_age_days: number
  /** The call budget one account has against one cluster through kubemg, per
      second and as a burst. 0 in `overrides` means unset, which is the build's
      default — the limit is never off. */
  proxy_rate_limit_per_second: number
  proxy_rate_limit_burst: number
}

export interface SettingsResponse {
  effective: RuntimeSettings
  overrides: RuntimeSettings
  defaults: RuntimeSettings
  warnings: string[]
}

export type SettingsPatch = Partial<RuntimeSettings>

/* -------------------------------------------------------------- setup --- */

/** Whether this server still needs first-run setup. The sign-in page reads it
    before anybody has a session, so the server answers this and nothing else —
    a configuration description served to a stranger would be reconnaissance. */
export interface SetupState {
  required: boolean
}

/** How loudly the wizard paints one preflight check. `blocked` is reserved for a
    state in which a documented feature cannot work at all, as opposed to one
    that works less safely. */
export type SetupCheckSeverity = 'ok' | 'warn' | 'blocked'

/** One thing about this install that no form can change: TLS material read off
    a volume at boot, the origin of the signing key, whether recordings are
    encrypted. `fix` is the literal line to set somewhere outside the console —
    a warning that does not say what to type is a warning somebody closes. */
export interface SetupCheck {
  key: string
  title: string
  severity: SetupCheckSeverity
  detail: string
  fix?: string
}

export interface SetupPreflight {
  /** The administrator seeded on first boot still has the password it was
      created with. Setup will not finish while this is true. */
  admin_password_pristine: boolean
  checks: SetupCheck[]
  /** The settings-level warnings, reused verbatim from the settings API so the
      two surfaces cannot drift into saying different things about one address. */
  warnings: string[]
}

/** The same reading of this install the wizard's last step shows, served to a
    console that has no wizard left: setup runs once, and a self-signed
    certificate or an unencrypted recording directory does not stop being true
    when it finishes. */
export interface DeploymentPosture {
  checks: SetupCheck[]
  /** How many checks are not `ok`, so a tab can carry a badge without
      re-deriving what that means. */
  attention: number
}

/* ------------------------------------------------------------- alarms --- */

export type AlarmChannelKind =
  | 'alertmanager'
  | 'slack'
  /** Teams takes an Adaptive Card inside an attachment envelope, which is neither
      Slack's blocks nor its attachments — hence a kind of its own. */
  | 'teams'
  | 'pagerduty'
  | 'servicenow'
  | 'webhook'

export type AlarmAuthMode = 'none' | 'bearer' | 'basic' | 'key'

export type AlarmTrigger = 'cluster_event' | 'audit' | 'gitops_drift' | 'vulnerability_kev'

export type AlarmSeverity = 'info' | 'warning' | 'critical'

/** One destination alarms are delivered to. The credential is never read back:
    `has_secret` is what stands in for it, which is what makes an empty token box
    mean "keep what is stored" rather than "there is nothing stored". */
export interface AlarmChannel {
  id: number
  name: string
  kind: AlarmChannelKind
  /** The URL's scheme and host, `/…` for the rest. The path and query are never
      read back: a Slack or Teams webhook's path is its credential. */
  url_masked: string
  auth_mode: AlarmAuthMode
  username?: string
  enabled: boolean
  has_secret: boolean
  /** The extra headers by name. Their values are never read back. */
  header_names?: string[]
  last_status?: string
  last_message?: string
  last_attempt_at?: string
  created_at: string
  updated_at: string
}

export interface AlarmChannelInput {
  name: string
  kind: AlarmChannelKind
  /** Required on create; omit on an update to keep the stored URL. */
  url?: string
  auth_mode: AlarmAuthMode
  username?: string
  /** Omit to keep the stored credential. */
  secret?: string
  /** Omit to keep the stored headers, `''` to clear them, a JSON object to
      replace them all. */
  headers?: string
  enabled?: boolean
}

export interface AlarmChannelList {
  channels: AlarmChannel[]
  kinds: AlarmChannelKind[]
}

/** One condition worth sending somewhere. The matcher fields are stored as
    comma-separated lists, which is what the API returns. */
export interface AlarmRule {
  id: number
  name: string
  description?: string
  channel_id: number
  enabled: boolean
  trigger: AlarmTrigger
  /** 0 means every cluster, including ones registered later. */
  cluster_id: number
  namespaces?: string
  event_reasons?: string
  event_type?: string
  verbs?: string
  denied_only: boolean
  min_status?: number
  /** gitops_drift only: tools and application names, comma-separated. */
  gitops_tools?: string
  gitops_apps?: string
  severity: AlarmSeverity
  cooloff_seconds?: number
  last_fired_at?: string
  fire_count: number
  created_at: string
  updated_at: string
}

export interface AlarmRuleInput {
  name: string
  description?: string
  channel_id: number
  enabled?: boolean
  trigger: AlarmTrigger
  cluster_id?: number
  namespaces?: string[]
  event_reasons?: string[]
  event_type?: string
  verbs?: string[]
  denied_only?: boolean
  min_status?: number
  gitops_tools?: string[]
  gitops_apps?: string[]
  severity: AlarmSeverity
  cooloff_seconds?: number
}

export interface AlarmRuleList {
  rules: AlarmRule[]
  triggers: AlarmTrigger[]
  severities: AlarmSeverity[]
  suggested_reasons: string[]
  /** False when this server has no proxy, so no tunnel to read events down. */
  cluster_events_available: boolean
  /** The tools a gitops_drift rule may name. */
  gitops_tools?: string[]
  /** False when no dispatcher is running: rules would never fire, and the panel
      says so rather than looking configured. */
  dispatcher_running: boolean
}

export interface AlarmChannelTest {
  ok: boolean
  message: string
}

/**
 * One object in full, as the YAML an operator already knows how to read.
 * `editable` says whether KubeMG will write the manifest back — it is not a
 * statement about the caller's cluster RBAC, which is only settled by trying.
 */
export interface ResourceManifest {
  yaml: string
  kind: string
  api_version: string
  name: string
  namespace?: string
  resource_version?: string
  editable: boolean
  reason?: string
}

/**
 * One field-level difference between two decoded objects, mirroring the
 * backend's pkg/objdiff.Change. `old`/`new` are the decoded value on each
 * side — absent rather than null on the side that does not apply, so an
 * "added" change carries no `old` at all instead of an explicit null that
 * would read as though the field used to hold one.
 */
export interface ManifestDiffChange {
  path: string
  kind: 'added' | 'removed' | 'changed'
  old?: unknown
  new?: unknown
  /** Set when a giant value was clipped to fit the diff's own size cap. */
  truncated?: boolean
}

/**
 * A complete structural diff — the confirmation step's payload before a write,
 * and what an `update` audit row carries when the setting to store one is on.
 * One shape, one renderer, for both.
 */
export interface ManifestDiff {
  changes: ManifestDiffChange[]
  /** The object carried more differences than the diff's own cap; what is
      here is a prefix of the real diff, not a sample of it. */
  truncated: boolean
}

/**
 * What a workload action did. Both routes are read-modify-writes down the same
 * impersonated tunnel as every other call, so a refusal here is the cluster's
 * own RBAC answering — and `message` is what the console says afterwards, in the
 * cluster's terms rather than in HTTP's.
 */
export interface WorkloadActionResult {
  kind: string
  name: string
  namespace: string
  replicas?: number
  restarted_at?: string
  /** The state a schedule was left in. Absent for every action but suspend. */
  suspended?: boolean
  message: string
}

/**
 * What a cordon or uncordon did. A node already in the requested state is
 * answered rather than written — `changed: false` — the same rule
 * `WorkloadActionResult.suspended` follows for a CronJob.
 */
export interface NodeSchedulableResult {
  name: string
  unschedulable: boolean
  changed: boolean
  message: string
}

/**
 * What the Debug action did: an ephemeral container written onto a pod
 * that had none of its own to exec into. `container` is the ephemeral
 * container's own generated name — what a terminal addresses next — never
 * `target_container`, the existing one whose process namespace it shares.
 */
export interface DebugContainerResult {
  pod: string
  namespace: string
  container: string
  target_container: string
  image: string
  message: string
}

/**
 * What a delete did — or rather asked for. A delete is a request for removal,
 * not the removal itself: a pod with a termination grace period, or anything
 * carrying a finalizer, is still in the list when this comes back, which is why
 * `message` says "marked for deletion" rather than "deleted".
 */
export interface DeleteResult {
  kind: string
  name: string
  namespace?: string
  message: string
}

/* ------------------------------------------------ observability queries --- */

/**
 * The charts KubeMG can draw. It is a closed set because each one is a
 * hand-written PromQL template on the server — the browser never sends a query,
 * because a metrics backend has never heard of the caller and would answer
 * anything it was asked, so the namespace scope has to be enforced by KubeMG
 * being the one that writes the query.
 */
export type MetricKind =
  | 'pod_cpu'
  | 'pod_memory'
  | 'namespace_cpu'
  | 'namespace_memory'
  | 'cluster_cpu'
  | 'cluster_memory'
  /* Broken down per namespace rather than per pod: the useful shape for a
     cluster's comparison table, where the top five pods out of thousands is a
     list of five strangers. */
  | 'cluster_cpu_by_namespace'
  | 'cluster_memory_by_namespace'
  /* The three readings that say something went wrong rather than what something
     costs. They are the reason the delta column exists. */
  | 'pod_restarts'
  | 'containers_not_ready'
  | 'cpu_throttling'

/** The units the server normalises to. `ratio` is a fraction of one, rendered
    here as a percentage — the backend sends the fraction because rounding it
    twice loses the small values that matter most. */
export type MetricUnit = 'millicores' | 'bytes' | 'count' | 'ratio'

/** Whether a rise in a reading means something got worse. It comes from the
    catalogue rather than being decided here: a namespace burning more CPU is a
    fact, a pod restarting more is a problem — and that is what decides whether
    a delta is allowed to spend colour. */
export type MetricTrend = 'neutral' | 'worse'

export interface MetricPoint {
  at: string
  value: number
}

export interface MetricSeries {
  name: string
  labels?: Record<string, string>
  points: MetricPoint[]
}

export interface MetricResult {
  kind: MetricKind
  unit: MetricUnit
  series: MetricSeries[]
  start: string
  end: string
  step_seconds: number
  /** More series existed than were sent; the chart says so rather than lying. */
  truncated?: boolean
  /**
   * The PromQL KubeMG built. An empty chart is almost always a backend that
   * labels its series differently, and there is no way to see that without
   * seeing the query — so it is shown rather than hidden.
   */
  query: string
  description?: string
}

export interface MetricQueryResponse {
  result: MetricResult
  provider: MetricsProvider
  endpoint: string
  /**
   * The same query, in the cluster's registered Grafana, over the same window.
   * It is built by the server for the same reason the query is: a browser
   * assembling its own Explore link would be a browser writing a query. Absent
   * when there is no Grafana registered or the datasource has no uid in it.
   */
  grafana_explore?: string
}

/** One ranked entity across two windows. `previous` is absent when the entity
    had no reading in the window before this one at all — which is "new", a
    different fact from "was zero", and never rendered as an increase. */
export interface CompareRow {
  name: string
  labels?: Record<string, string>
  current: number
  previous?: number
  delta?: number
  /** Absent when the previous reading was zero: everything is an infinite
      increase over nothing. */
  delta_ratio?: number
}

export interface CompareResult {
  kind: MetricKind
  unit: MetricUnit
  rise: MetricTrend
  /** What a row *is* — pod, namespace, container — so the first column can be
      headed with it rather than with "name". */
  legend?: string
  rows: CompareRow[]
  topk: number
  start: string
  end: string
  compare_start: string
  compare_end: string
  query: string
  compare_query: string
  /** Set when the second query failed. The current window is still the answer;
      what is lost is the deltas, and saying so beats showing every row as new. */
  compare_unavailable?: string
  description?: string
}

export interface MetricCompareResponse {
  result: CompareResult
  provider: MetricsProvider
  endpoint: string
}

export interface LogEntry {
  at: string
  message: string
  namespace?: string
  pod?: string
  container?: string
  truncated?: boolean
}

export interface LogQueryResult {
  entries: LogEntry[]
  start: string
  end: string
  /** The page hit its limit — there is more inside this window, not none. */
  limited?: boolean
  query: string
}

export interface LogQueryResponse {
  result: LogQueryResult
  provider: LogsProvider
  endpoint: string
  /** The same search in the cluster's Grafana — see MetricQueryResponse. */
  grafana_explore?: string
}

/* ------------------------------------------------------- observability --- */

/**
 * Where a cluster's series actually live. The Metrics API read answers "right
 * now"; a datasource is what answers "since when", and it belongs to the
 * cluster rather than to the server — two clusters have two Prometheuses.
 */
export type DatasourceKind = 'metrics' | 'logs' | 'alerts' | 'gitops'

export type MetricsProvider = 'victoriametrics' | 'prometheus' | 'thanos' | 'mimir'
export type LogsProvider = 'victorialogs' | 'loki'
export type AlertsProvider = 'alertmanager'
export type GitopsProvider = 'argocd'
export type DatasourceProvider = MetricsProvider | LogsProvider | AlertsProvider | GitopsProvider

/** How KubeMG reaches it: down the agent tunnel, or dialled from here. */
export type DatasourceAccess = 'in-cluster' | 'direct'

export type DatasourceAuth = 'none' | 'bearer' | 'basic'

export interface ObservabilitySource {
  kind: DatasourceKind
  provider: DatasourceProvider
  provider_label: string
  access_mode: DatasourceAccess
  url?: string
  service_namespace?: string
  service_name?: string
  service_port?: string
  service_scheme?: string
  path_prefix?: string
  auth_mode: DatasourceAuth
  username?: string
  /** Whether a credential is stored. The value itself never leaves the server. */
  has_credential: boolean
  insecure_skip_verify: boolean
  enabled: boolean
  /** This backend's uid in the cluster's Grafana; what an Explore deep link
      cannot be built without. */
  grafana_datasource?: string
  /** The backend's *own* query UI, where it has one a browser can reach. An
      in-cluster source has none by construction — it is reached by asking the
      API server to proxy to a Service, not by opening a URL. */
  ui_url?: string
  /** An alerts source only: the labels an alarm's PrometheusRule carries so
      the cluster's Prometheus loads it. */
  rule_labels?: Record<string, string>
  /** The address this resolves to, rendered for display. */
  endpoint: string
  last_status: ClusterStatus
  last_message?: string
  detected_version?: string
  last_checked_at?: string
  updated_at: string
}

/**
 * The datasource form. `credential` omitted keeps the stored secret, so editing
 * a port does not mean re-typing a token; sent empty, it is cleared.
 */
export interface DatasourceInput {
  provider: DatasourceProvider
  access_mode: DatasourceAccess
  url?: string
  service_namespace?: string
  service_name?: string
  service_port?: string
  service_scheme?: string
  path_prefix?: string
  auth_mode?: DatasourceAuth
  username?: string
  credential?: string
  insecure_skip_verify?: boolean
  enabled?: boolean
  grafana_datasource?: string
  rule_labels?: Record<string, string>
}

/** The verdict of one datasource check, written for the person who typed it. */
export interface DatasourceCheck {
  reachable: boolean
  message: string
  version?: string
  endpoint: string
  path: string
}

export interface ObservabilityResponse {
  sources: ObservabilitySource[]
  agent_attached: boolean
  connection_mode: ConnectionMode
  editable: boolean
}

/*
 * The other consoles a cluster is operated from.
 *
 * Deliberately a link and not an embed: an iframe would inherit this console's
 * origin and its session, and proxying a whole Grafana through the agent tunnel
 * would mean carrying another application's routing and websockets inside a
 * transport built for the Kubernetes API. KubeMG stores an address, holds no
 * session for either tool, and the operator signs in to them as themselves.
 */
export type ConsoleKind = 'grafana' | 'argocd' | 'registry'

export interface ClusterConsole {
  kind: ConsoleKind
  url: string
  /** The one identifier that opens the target on the right thing rather than on
      its front page. Optional — a console without one still gets a bare link. */
  ref?: string
  updated_at: string
}

export interface ConsoleInput {
  url: string
  ref?: string
}

/** A datasource's own query UI, derived from the address the cluster already
    declared rather than stored a second time. */
export interface DatasourceUI {
  kind: DatasourceKind
  provider: DatasourceProvider
  url: string
}

export interface ClusterConsolesResponse {
  consoles: ClusterConsole[]
  datasource_uis: DatasourceUI[]
  editable: boolean
}

/** A datasource KubeMG believes is already running in the cluster. */
export interface DatasourceCandidate {
  kind: DatasourceKind
  provider: DatasourceProvider
  service_namespace: string
  service_name: string
  service_port: string
  service_scheme: string
  path_prefix?: string
  /** 2 when it matched on the provider's own port, 1 when only on its name. */
  score: number
  reason: string
}

/*
 * Enterprise sign-in.
 *
 * Two shapes, because the server has two: the public list a login page reads
 * before anyone is authenticated, which carries a name and nothing else, and the
 * administrative configuration behind it. No secret is ever in either — a stored
 * one is represented by its `has_*` flag, and sending the field back is how it is
 * changed.
 */

export type SSOProtocol = 'oidc' | 'saml' | 'ldap'

/** A directory KubeMG knows by name. Absent is a generic provider. */
export type SSOVendor = 'okta'

/** One provider as the login page sees it. */
export interface SSOProviderSummary {
  id: number
  name: string
  protocol: SSOProtocol
  /** False for LDAP, which takes credentials on KubeMG's own form. */
  interactive: boolean
}

/** One provider as an administrator sees it. */
export interface SSOProvider {
  id: number
  name: string
  protocol: SSOProtocol
  vendor?: SSOVendor
  enabled: boolean

  issuer_url?: string
  client_id?: string
  scopes?: string

  saml_metadata_url?: string
  saml_entity_id?: string

  ldap_host?: string
  ldap_port?: number
  ldap_use_tls: boolean
  ldap_start_tls: boolean
  ldap_skip_verify: boolean
  ldap_bind_dn?: string
  ldap_base_dn?: string
  ldap_user_filter?: string
  ldap_user_attribute?: string
  ldap_email_attribute?: string
  ldap_group_attribute?: string
  ldap_group_filter?: string
  ldap_group_base_dn?: string
  ldap_group_name_attribute?: string

  username_claim?: string
  email_claim?: string
  groups_claim?: string

  allow_jit: boolean
  default_system_role: 'user' | 'admin'

  last_status: 'pending' | 'healthy' | 'unhealthy'
  last_message?: string
  last_checked_at?: string

  has_client_secret: boolean
  has_bind_password: boolean

  /** What has to be registered in the IdP: redirect URI / assertion consumer. */
  redirect_url: string
  entity_id?: string
  metadata_url?: string
}

/**
 * The provider form. Every secret is optional on the way in: omitted keeps the
 * stored one, so changing a port never means re-typing a credential.
 */
export interface SSOProviderInput {
  name: string
  protocol: SSOProtocol
  vendor?: SSOVendor
  enabled?: boolean

  issuer_url?: string
  client_id?: string
  client_secret?: string
  scopes?: string

  saml_metadata_url?: string
  saml_metadata_xml?: string
  saml_entity_id?: string

  ldap_host?: string
  ldap_port?: number
  ldap_use_tls?: boolean
  ldap_start_tls?: boolean
  ldap_skip_verify?: boolean
  ldap_bind_dn?: string
  ldap_bind_password?: string
  ldap_base_dn?: string
  ldap_user_filter?: string
  ldap_user_attribute?: string
  ldap_email_attribute?: string
  ldap_group_attribute?: string
  ldap_group_filter?: string
  ldap_group_base_dn?: string
  ldap_group_name_attribute?: string

  username_claim?: string
  email_claim?: string
  groups_claim?: string

  allow_jit?: boolean
  default_system_role?: 'user' | 'admin'
}

export interface SSOProviderListResponse {
  providers: SSOProvider[]
  /** Origins the server will hand a finished sign-in back to. */
  console_origins: string[]
}

export interface SSOProviderCheck {
  status: 'healthy' | 'unhealthy'
  message: string
}

/**
 * What one external group is worth. A rule can put someone in a local group,
 * grant a Kubernetes role across an environment, or elevate the account itself —
 * and must do at least one of the three, since a rule that confers nothing looks
 * exactly like a rule whose pattern is wrong.
 */
export interface SSOGroupMapping {
  id: number
  provider_id: number
  external_group_pattern: string
  target_group_id?: number
  target_k8s_role?: K8sRole
  environment_filter?: Environment
  namespaces: string[]
  target_system_role?: 'user' | 'admin'
  created_at: string
  updated_at: string
}

export interface SSOGroupMappingInput {
  provider_id: number
  external_group_pattern: string
  target_group_id?: number
  target_k8s_role?: K8sRole | ''
  environment_filter?: Environment | ''
  namespaces?: string[]
  target_system_role?: 'user' | 'admin' | ''
}

/* ---------------------------------------------------- command guardrails --- */

/** Which subject a rule is matched against. `api_request` is "METHOD /path" on a
    proxied call; `terminal_exec` is a line typed into a container, or the argv of
    a non-interactive exec. */
export type GuardrailTarget = 'api_request' | 'terminal_exec' | 'both'

/** `warn` lets the call through and records the match, which is how a rule is
    rolled out before it is armed. */
export type GuardrailAction = 'block' | 'warn'

export interface GuardrailPolicy {
  id: number
  name: string
  description?: string
  /** 0 is fleet-wide, and covers clusters registered after the rule was written. */
  cluster_id: number
  /** Filled in for a cluster-scoped rule so a row can draw its badge without a
      second lookup. */
  cluster_name?: string
  pattern: string
  target: GuardrailTarget
  action: GuardrailAction
  enabled: boolean
  created_at: string
  updated_at: string
}

export interface GuardrailPolicyInput {
  name: string
  description?: string
  cluster_id: number
  pattern: string
  target: GuardrailTarget
  action: GuardrailAction
  enabled?: boolean
}

export interface GuardrailTemplate {
  key: string
  name: string
  description: string
  pattern: string
  target: GuardrailTarget
  action: GuardrailAction
}

export interface GuardrailPolicyList {
  policies: GuardrailPolicy[]
  targets: GuardrailTarget[]
  actions: GuardrailAction[]
  /** How many rules the gateway is actually enforcing. It can differ from the
      number of enabled rows — a pattern that stopped compiling is skipped — and
      an operator reading a list of armed rules deserves to know the count the
      gateway agrees with. */
  enforcing: number
}

/* ------------------------------------------- just-in-time elevated access --- */

/**
 * A request for a stronger Kubernetes role on one cluster, for a bounded window.
 *
 * `active` and `remaining_seconds` are resolved by the server rather than by the
 * browser: the countdown has to agree with the server that will refuse the call,
 * and a row whose status still reads `active` past its expiry is reported here as
 * inactive with nothing left — which is what the access resolver already believes.
 */
export interface JitRequest {
  id: string
  requester_id: number
  requester_username: string
  cluster_id: number
  cluster_name: string
  requested_role: K8sRole
  namespaces: string[]
  duration_minutes: number
  reason: string
  status: JitStatus
  approver_id?: number
  approver_username?: string
  approver_comment?: string
  approved_at?: string
  expires_at?: string
  active: boolean
  remaining_seconds: number
  created_at: string
  updated_at: string
}

/** `approved` and `active` are the same event in this build — an approval writes
    the grant in the same transaction — and both mean a live elevation. */
export type JitStatus = 'pending' | 'approved' | 'active' | 'rejected' | 'expired' | 'revoked'

export interface JitRequestInput {
  cluster_id: number
  requested_role: K8sRole
  namespaces: string[]
  duration_minutes: number
  reason: string
}

export interface JitRequestList {
  requests: JitRequest[]
  pending: number
  /** The windows the server offers, in minutes. Read from the API rather than
      hard-coded so a form can never offer one the API would refuse. */
  durations: number[]
  statuses: JitStatus[]
  roles: K8sRole[]
  /** Whether this caller may decide anything, answered by the server. */
  can_approve: boolean
  /** True when the list was narrowed to the caller's own requests. */
  scoped_to_me: boolean
}

/*
 * Application templates — a named bundle of manifests with a small declared
 * parameter set, standing in for the chart KubeMG deliberately does not have an
 * opinion about authoring. A template renders to YAML and then stops: filling
 * its parameters produces manifests, and creating them from there is the same
 * per-object create call every manifest editor already uses, so impersonation,
 * the namespace-as-address rule, the audit trail and the cluster's own RBAC are
 * all exactly what they are everywhere else in this console.
 */

/**
 * One value a template's manifests hold a placeholder for — `image` or
 * `replicas`, not a whole values file. `type` is only ever wide enough to pick
 * the input control: a `number` parameter still travels as a string in
 * `values`, the same as everything else, because the substitution is textual.
 */
export interface TemplateParameter {
  name: string
  label?: string
  description?: string
  type: 'string' | 'number'
  default?: string
  required: boolean
}

/**
 * A stored template. `seeded` marks one KubeMG shipped rather than one an
 * operator saved from an object already in the cluster — the point of this
 * feature — and a seeded row deletes like any other; nothing here is
 * protected.
 */
export interface AppTemplate {
  name: string
  title?: string
  description?: string
  manifests: string
  parameters: TemplateParameter[]
  seeded: boolean
  created_by?: string
  updated_at: string
}

export interface AppTemplateList {
  templates: AppTemplate[]
}

/** What an admin submits to declare a template, or edit one — the name is the
    address, so renaming one means writing a new one. */
export interface AppTemplateInput {
  name: string
  title?: string
  description?: string
  manifests: string
  parameters: TemplateParameter[]
}

/** One object a render produced, before anything has been created — the same
    shape `ResourceManifest` renders as, so it drops straight into a `YamlView`. */
export interface RenderedObject {
  api_version: string
  kind: string
  name: string
  namespace?: string
  yaml: string
}

/** What filling in a template's parameters answers with: the objects, each on
    its own, and the same set rendered as one multi-document file to copy out
    whole. */
export interface AppTemplateRenderResult {
  objects: RenderedObject[]
  manifests: string
}

/**
 * What drafting a template from an object already in the cluster answers
 * with — the manifest with the cluster's own bookkeeping stripped, and the
 * parameter set the server suggests standing in for what looks like a name, an
 * image or a replica count. Both travel back editable: the suggestion is a
 * starting point, not a verdict.
 */
export interface AppTemplateDraft {
  manifests: string
  parameters: TemplateParameter[]
}

/**
 * Where the complete audit trail is pushed.
 *
 * Not an alarm channel, even though both end in "send this somewhere". An alarm
 * is an alerting path — it deduplicates, holds a cool-off, and drops signals
 * when it backs up — and every one of those behaviours loses records, which is
 * exactly what a trail may not do. A forwarder ships every record.
 *
 * There is no `has_secret` here: syslog authenticates by network position or by
 * TLS, and the CA bundle is a public certificate, so the row reads back whole.
 */
export type AuditForwarderKind = 'syslog'

export type AuditForwarderProtocol = 'tcp' | 'udp' | 'tls'

export interface AuditForwarder {
  id: number
  name: string
  kind: AuditForwarderKind
  host: string
  port: number
  protocol: AuditForwarderProtocol
  /** The RFC 5424 facility, 0–23. 16 is local0. */
  facility: number
  /** The APP-NAME header field, which is what a SIEM filters this stream on. */
  app_name: string
  /** RFC 6587 length-prefix framing rather than a trailing newline. */
  octet_counting: boolean
  tls_ca_bundle?: string
  tls_insecure_skip_verify: boolean
  enabled: boolean
  last_status?: string
  last_message?: string
  last_attempt_at?: string
  created_at: string
  updated_at: string
}

export interface AuditForwarderInput {
  name: string
  kind: AuditForwarderKind
  host: string
  /** 0 asks the server for the protocol's default — 515 for tcp/tls, 514 for udp. */
  port: number
  protocol: AuditForwarderProtocol
  facility: number
  app_name: string
  octet_counting: boolean
  tls_ca_bundle?: string
  tls_insecure_skip_verify: boolean
  enabled: boolean
}

export interface AuditForwarderList {
  forwarders: AuditForwarder[]
  kinds: AuditForwarderKind[]
  protocols: AuditForwarderProtocol[]
}

/** The verdict of one test delivery. `note` carries what the test could not
    prove — a UDP datagram gets no answer, so a green tick there means only that
    the address resolved. */
export interface AuditForwarderTest {
  ok: boolean
  message: string
  note?: string
}

/* ------------------------------------------------------------- alerting --- */

/**
 * What the cluster's Alertmanager holds, narrowed by the server to the caller's
 * grant. `silenced` is a person's decision and `inhibited` another alert's —
 * Alertmanager calls both "suppressed", which hides the difference.
 */
export interface FiringAlert {
  fingerprint: string
  name: string
  namespace?: string
  severity?: string
  state: 'firing' | 'silenced' | 'inhibited'
  starts_at: string
  labels: Record<string, string>
  annotations: Record<string, string>
  silenced_by?: string[]
  /** Raised by a rule KubeMG wrote. */
  kubemg: boolean
  /** Whether this caller may mute it: an edit grant over its namespace. */
  can_silence: boolean
}

export interface FiringAlertsResponse {
  alerts: FiringAlert[]
  endpoint: string
  can_silence: boolean
}

export interface SilenceMatcher {
  name: string
  value: string
  isRegex: boolean
  isEqual?: boolean
}

export interface AlertSilence {
  id: string
  state: string
  namespace?: string
  matchers: SilenceMatcher[]
  starts_at: string
  ends_at: string
  created_by: string
  comment: string
  can_expire: boolean
}

export type SilenceDuration = '1h' | '4h' | '12h' | '1d' | '3d' | '7d'

export interface AlarmThreshold {
  label: string
  unit?: string
  default: number
  min: number
  max: number
}

/** One condition from the server's fixed catalogue. */
export interface AlarmCondition {
  key: string
  label: string
  description: string
  threshold?: AlarmThreshold
  default_for: string
  default_severity: AlarmSeverity
}

export interface AlarmCatalogue {
  /** By resource key: deployments, pods, persistentvolumeclaims… */
  conditions: Record<string, AlarmCondition[]>
  durations: string[]
  severities: AlarmSeverity[]
}

/** A PrometheusRule KubeMG wrote, read back from the cluster. */
export interface Alarm {
  namespace: string
  name: string
  kind: string
  target: string
  condition: string
  condition_label: string
  threshold?: number
  threshold_unit?: string
  for: string
  severity: AlarmSeverity
  expr: string
  note?: string
  created_by?: string
  updated_by?: string
  created_at: string
  resource_version?: string
}

export interface AlarmListResponse {
  items: Alarm[]
  available: boolean
  reason?: string
  namespace?: string
  all_namespaces?: boolean
}

export interface AlarmInput {
  namespace: string
  kind: string
  name: string
  condition: string
  threshold?: number
  for: string
  severity: AlarmSeverity
  note?: string
}

export interface AlarmUpdate {
  namespace: string
  /** The rule's own name. */
  name: string
  threshold?: number
  for: string
  severity: AlarmSeverity
  note?: string
}

/** One Prometheus CR's rule selector, for filling an alerts source's labels. */
export interface PrometheusRuleSelector {
  namespace: string
  name: string
  match_labels: Record<string, string>
  expressions: boolean
  rule_namespaces: 'all' | 'own' | 'selected'
}

/* Vulnerability alerts — the cluster's own scanner, connected (pkg/api/vuln_scanning.go). */

/** A cluster's vulnerability-alerts switch, as stored. */
export interface VulnScanning {
  cluster_id: number
  provider: string
  enabled: boolean
  last_checked_at?: string
  last_status: 'pending' | 'healthy' | 'unhealthy'
  last_message?: string
  detected_version?: string
  /** When the reports were last read and summarised; absent until the first. */
  summarized_at?: string
  /** The last pass's outcome in words, failed or not. */
  summary_message?: string
  summary_truncated?: boolean
  created_at: string
  updated_at: string
}

/**
 * How urgent a workload's findings are, decided on the server: `danger` is a
 * fixable critical on a workload reachable from outside the cluster, `warn` a
 * fixable critical or high, `none` everything else.
 */
export type VulnLevel = 'danger' | 'warn' | 'none'

/** One workload's findings, as of the last summary. */
export interface VulnWorkloadSummary {
  namespace: string
  kind: string
  name: string
  critical: number
  high: number
  medium: number
  low: number
  unknown: number
  fixable_critical: number
  fixable_high: number
  /** Distinct findings on CISA's Known Exploited Vulnerabilities catalogue. */
  kev: number
  kev_ids: string[]
  /** Findings accepted as a risk, left out of every other count. */
  accepted: number
  exposed: boolean
  level: VulnLevel
  images: string[]
  scanned_at?: string
}

export interface VulnTotals {
  workloads: number
  danger: number
  warn: number
  exposed: number
  critical: number
  high: number
  fixable: number
  /** Workloads running a known-exploited vulnerability. */
  kev: number
  accepted: number
}

/** A cluster's findings page. Only its audience ever receives one. */
export interface VulnFindings {
  connected: boolean
  enabled: boolean
  provider?: string
  summarized_at?: string
  summary_message?: string
  summary_truncated?: boolean
  workloads: VulnWorkloadSummary[]
  totals?: VulnTotals
  /** Whether a KEV / EPSS list is in hand on this server. */
  kev_known?: boolean
  epss_known?: boolean
}

export interface VulnFinding {
  id: string
  severity: string
  package: string
  installed: string
  fixed?: string
  title?: string
  link?: string
  score?: number
  published?: string
  kev?: { added?: string; due?: string; ransomware: boolean; name?: string }
  /** Probability of exploitation in the next 30 days (0-1), when at least 1%. */
  epss?: number
  epss_percentile?: number
  accepted?: VulnAcceptance
}

/** One CVE on one workload that somebody accepted as a risk. */
export interface VulnAcceptance {
  id: number
  cluster_id: number
  namespace: string
  kind: string
  name: string
  cve: string
  reason: string
  expires_at?: string
  accepted_by: string
  accepted_by_id: number
  created_at: string
  updated_at: string
  expired?: boolean
}

export type VulnIntelKind = 'kev' | 'epss'

/** A server-wide exploit-intelligence list and the outcome of its last refresh. */
export interface VulnIntelSource {
  kind: VulnIntelKind
  enabled: boolean
  url: string
  status: string
  message?: string
  entries: number
  synced_at?: string
  origin?: 'sync' | 'upload'
  version?: string
}

export interface VulnIntel {
  sources: VulnIntelSource[]
  epss_threshold: number
}

export interface VulnContainer {
  container: string
  image: string
  scanned_at?: string
  critical: number
  high: number
  medium: number
  low: number
  unknown: number
  total: number
  findings: VulnFinding[]
}

/** One workload's reports, read live when its drawer opens. */
export interface VulnWorkloadDetail {
  connected: boolean
  enabled: boolean
  found: boolean
  summary?: VulnWorkloadSummary
  summarized_at?: string
  containers?: VulnContainer[]
  missing?: number
  kev_known?: boolean
  epss_known?: boolean
}

/** Workloads per level on one cluster, for the sidebar and the rail. */
export interface VulnClusterCounts {
  cluster_id: number
  danger: number
  warn: number
}

/** One report kind the scanner can write, and whether this cluster serves it. */
export interface VulnReportKind {
  kind: string
  label: string
  covers: 'workloads' | 'kubernetes' | 'nodes'
  required: boolean
  served: boolean
  count?: number
  approximate?: boolean
  reason?: string
}

export interface TrivyOperatorInfo {
  namespace: string
  name: string
  version?: string
  replicas: number
  ready_replicas: number
  scanner_disabled: boolean
}

/** What a live look at the cluster found. */
export interface VulnDetection {
  provider: string
  installed: boolean
  reports: VulnReportKind[]
  operator: TrivyOperatorInfo | null
  operator_reason?: string
  status: 'healthy' | 'unhealthy'
  message: string
}

/** What the sheet offers when no scanner is installed. */
export interface VulnRecommendation {
  provider: string
  name: string
  license: string
  repository_name: string
  repository_url: string
  chart: string
  release: string
  namespace: string
  docs_url: string
  catalogue: { repository: string; status: string; chart_version?: string } | null
}

/** `available` is false when no model is connected, which is when nothing about
    it is drawn. */
export interface InvestigateOffer {
  available: boolean
  host?: string
  model?: string
}

export interface InvestigateRequest {
  kind: string
  namespace: string
  name: string
  question: string
  earlier: Array<{ question: string; answer: string }>
}

/**
 * One line of an answer as it is written. `note` says that the text since the
 * last read was a remark on the way and not the answer.
 */
export type InvestigateEvent =
  | { type: 'tool'; tool: string; title: string; kind?: string; namespace?: string; name?: string; error?: string }
  | { type: 'text'; text: string }
  | { type: 'note' }
  | { type: 'wait' }
  | { type: 'done'; outcome: 'answered' | 'refused' | 'cut_short'; text?: string }
  | { type: 'error'; error: string }
