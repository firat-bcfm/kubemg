import axios from 'axios'
import type { InternalAxiosRequestConfig } from 'axios'
import type { CustomResourceRef, ResourceKey } from '../lib/resources'
import { ALL_NAMESPACES } from '../lib/resources'
import type { TimeRangeId } from '../lib/timerange'
import type {
  AccessReviewQuestion,
  Alarm,
  AlarmCatalogue,
  AlarmInput,
  AlarmListResponse,
  AlarmUpdate,
  AlertSilence,
  FiringAlertsResponse,
  PrometheusRuleSelector,
  SilenceDuration,
  AccessReviewResult,
  AgentInstall,
  AgentTeamGroups,
  AgentTokenRotation,
  AlarmChannel,
  AlarmChannelInput,
  AlarmChannelList,
  AlarmChannelTest,
  AlarmRule,
  AlarmRuleInput,
  AlarmRuleList,
  AppTemplate,
  AppTemplateDraft,
  AppTemplateInput,
  AppTemplateRenderResult,
  AuditForwarder,
  AuditForwarderInput,
  AuditForwarderList,
  AuditForwarderTest,
  Branding,
  ClusterLabels,
  GuardrailPolicy,
  UserAccessReview,
  GuardrailPolicyInput,
  GuardrailPolicyList,
  GuardrailTemplate,
  AuditPage,
  AuditQuery,
  AuditSummary,
  Cluster,
  ClusterCapacity,
  ClusterListResponse,
  ClusterNode,
  ConfigEntry,
  DataEntries,
  CronJob,
  CronJobRunResult,
  CustomResource,
  CustomResourceDefinition,
  CRDVisibility,
  ClusterConsole,
  ClusterConsolesResponse,
  ConsoleInput,
  ConsoleKind,
  DatasourceCandidate,
  DatasourceCheck,
  DatasourceInput,
  DatasourceKind,
  DebugContainerResult,
  DeploymentPosture,
  ClusterRoleEntry,
  EventTimeline,
  GrantIdentity,
  Group,
  IssuedKubeconfig,
  IssuedMachineToken,
  KubeconfigRevokeAllResult,
  MachineAccount,
  MachineToken,
  NewMachineToken,
  PasswordChange,
  PasswordChangeResult,
  AIModel,
  AIModelInput,
  InvestigateEvent,
  InvestigateOffer,
  InvestigateRequest,
  SMTPRelay,
  SMTPRelayInput,
  ProfileUpdate,
  HelmChartList,
  HelmHistory,
  HelmRelease,
  HelmRepository,
  HelmRepositoryInput,
  HelmRepositoryList,
  HelmValues,
  HelmUninstallResult,
  HelmWriteResult,
  HorizontalPodAutoscaler,
  Ingress,
  LimitRange,
  JitRequest,
  JitRequestInput,
  JitRequestList,
  JitStatus,
  Job,
  Kubeconfig,
  KubeconfigPolicy,
  SecretValue,
  ShellState,
  ServerVersion,
  LogQueryResponse,
  CLIDeviceRequest,
  CLIDownloads,
  CLISession,
  FactorProof,
  MFAConfirmResult,
  MFAEnrollment,
  MFASessionResponse,
  MFAStatus,
  WebAuthnCeremony,
  WebAuthnProof,
  SignInResult,
  ManifestDiff,
  Namespace,
  NetworkPolicy,
  NetworkPolicyCoverage,
  NetworkPolicyReachability,
  NewCluster,
  ObservabilityResponse,
  ObservabilitySource,
  NewUser,
  NodeMetrics,
  OptionalList,
  MetricKind,
  MetricCompareResponse,
  MetricQueryResponse,
  Permission,
  PermissionGrant,
  PermissionMatrix,
  PersistentVolume,
  PersistentVolumeClaim,
  Pod,
  PodDisruptionBudget,
  PodListMetrics,
  PodContainerDraft,
  PodContainerResult,
  PodMetrics,
  PodOperations,
  PodResizeResult,
  PostureAcknowledgement,
  PostureRule,
  PostureScan,
  ReplicaSet,
  ResourceDescribeResult,
  ResourceManifest,
  ResourceQuota,
  RoleBindingEntry,
  Route,
  ServiceAccountEntry,
  Service,
  SettingsPatch,
  SettingsResponse,
  SetupPreflight,
  SetupState,
  SSOGroupMapping,
  SSOGroupMappingInput,
  SSOProvider,
  SSOProviderCheck,
  SSOProviderInput,
  SSOProviderListResponse,
  SSOProviderSummary,
  StorageClass,
  SubjectType,
  RecordingPolicy,
  TerminalSession,
  TerminalSessionPage,
  TrafficMap,
  TerminalSessionQuery,
  User,
  UserPatch,
  WorkloadAutoscaler,
  Workload,
  DeleteResult,
  NodeSchedulableResult,
  WorkloadActionResult,
  WorkloadHistory,
  WorkloadPods,
  WorkloadRollbackResult,
  VulnDetection,
  VulnRecommendation,
  VulnScanning,
  VulnClusterCounts,
  VulnFindings,
  VulnWorkloadDetail,
  VulnAcceptance,
  VulnIntel,
  VulnIntelKind,
  ReadOnlyAnswer,
  ReadOnlyScope,
} from './types'
import type { ResizeForm } from '../lib/podResize'
import { completeCapacity } from './capacity'
import { completeWaste, type ClusterWaste, type CostRates, type WasteSpan } from './waste'
import {
  completeGitopsDiff,
  completeGitopsObject,
  completeGitopsState,
  type GitopsDiff,
  type GitopsObject,
  type GitopsState,
} from './gitops'
import { ssoBinding } from '../lib/ssoBinding'

const TOKEN_KEY = 'kubemg.token'

/*
 * The API origin defaults to *this* page's origin, because a browser reaching
 * KubeMG from another machine cannot resolve the server's own loopback address.
 * Set VITE_API_BASE_URL only when the API genuinely lives on a different host;
 * left empty, requests stay same-origin and the dev server (or a reverse proxy
 * in front of the built assets) forwards /api to the backend.
 */
const apiOrigin = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/+$/, '')

const baseURL = `${apiOrigin}/api/v1`

export const http = axios.create({ baseURL })

export function readToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}

export function writeToken(token: string | null) {
  if (token === null) {
    localStorage.removeItem(TOKEN_KEY)
    return
  }
  localStorage.setItem(TOKEN_KEY, token)
}

// The provider registers a callback so an expired token drops the session
// instead of leaving the UI in a half-signed-in state.
let onUnauthorized: (() => void) | null = null

export function setUnauthorizedHandler(handler: (() => void) | null) {
  onUnauthorized = handler
}

/** The server's stable answer for a session whose password is due. */
export const PASSWORD_CHANGE_REQUIRED = 'password_change_required'

let onPasswordChangeRequired: (() => void) | null = null

/**
 * Called when the server holds this session until its password is changed —
 * the password fell due, or an administrator expired it, while it was open.
 * The handler re-reads the account, which carries the flag the gate reads.
 */
export function setPasswordChangeRequiredHandler(handler: (() => void) | null) {
  onPasswordChangeRequired = handler
}

/** Whether an API failure is the password gate's refusal. */
/**
 * The 401 that means the session itself is gone: no token, an expired or
 * revoked one, an account that no longer exists. Only this one signs out. A
 * wrong current password, a wrong code for a factor change, or a cluster
 * refusing what the tunnel carried is a 401 about that one request, and signing
 * out on it threw a good session away (a direct-mode cluster with a stale token
 * did it again on every live tick).
 */
export const SESSION_INVALID = 'session_invalid'

export function isSessionInvalid(error: unknown): boolean {
  if (!axios.isAxiosError(error) || error.response?.status !== 401) return false
  const code = (error.response.data as { code?: string } | undefined)?.code
  return code === SESSION_INVALID
}

export function isPasswordChangeRequired(error: unknown): boolean {
  if (!axios.isAxiosError(error) || error.response?.status !== 403) return false
  const code = (error.response.data as { code?: string } | undefined)?.code
  return code === PASSWORD_CHANGE_REQUIRED
}

/*
 * Asking the cluster rather than a cache.
 *
 * KubeMG holds a recently-answered read in memory on the server for a few
 * seconds, keyed to the caller, so the console's own navigation does not cost a
 * tunnel round trip per click. `Cache-Control: no-cache` is how a caller opts
 * out of that, and Refresh is what sends it: an operator asking again explicitly
 * is asking the cluster.
 *
 * It is a depth counter around a block rather than an argument on forty fetch
 * functions, because a refresh is usually several reads at once — a pod list and
 * its usage, a manifest and its events — and threading a flag through each of
 * them would be a change to every signature for one header. Anything else that
 * happens to be requested inside the block is sent uncached too; that costs one
 * round trip and cannot return anything wrong.
 */
let freshDepth = 0

export async function withFreshReads<T>(run: () => Promise<T>): Promise<T> {
  freshDepth += 1
  try {
    return await run()
  } finally {
    freshDepth -= 1
  }
}

/*
 * What a read could not finish.
 *
 * A list is paged and bounded on the server: past its budget the read stops and
 * the response carries `truncated`, because a table showing 2000 rows of a
 * cluster's 12000 with nothing to mark the difference is worse than one that
 * says so. That flag has to reach the surface rendering the rows.
 *
 * It is collected around a block rather than returned from each of forty list
 * functions, for the reason withFreshReads above is written the same way: a
 * loader often makes several reads for one view — a pod list and its usage, a
 * list and the CRDs behind it — and threading a second return value through
 * every signature would be a change to all of them for one field almost none of
 * them will ever set. The block reports the *largest* bound any read inside it
 * hit, which is the one the operator needs to know about.
 */
let readReport: { truncatedAt?: number } | null = null

export interface ReadReport {
  /**
   * The bound a read stopped at, absent when every read inside the block
   * returned the cluster's whole answer.
   */
  truncatedAt?: number
}

export async function withReadReport<T>(
  run: () => Promise<T>,
): Promise<{ value: T; report: ReadReport }> {
  const previous = readReport
  const report: { truncatedAt?: number } = {}
  let reading: Promise<T>
  readReport = report
  try {
    reading = run()
  } finally {
    // Put back before anything is awaited. Two pages' reads overlap, and one
    // left set would collect the other's answers. A request keeps the report it
    // was made under, so only the ones `run` makes before it awaits are counted.
    readReport = previous
  }
  return { value: await reading, report }
}

/** Which block asked for each request. */
const reportOf = new WeakMap<object, { truncatedAt?: number }>()

/** noteTruncation folds one response's bound into the block's report. */
function noteTruncation(request: object, body: unknown) {
  const report = reportOf.get(request)
  if (!report || typeof body !== 'object' || body === null) return
  const payload = body as { truncated?: boolean; truncated_at?: number }
  if (payload.truncated !== true) return
  const at = typeof payload.truncated_at === 'number' ? payload.truncated_at : 0
  report.truncatedAt = Math.max(report.truncatedAt ?? 0, at)
}

const prepareRequest = (config: InternalAxiosRequestConfig) => {
  const token = readToken()
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  if (freshDepth > 0) {
    config.headers['Cache-Control'] = 'no-cache'
  }
  if (readReport !== null) reportOf.set(config, readReport)
  return config
}
// Synchronous, so that a request is prepared inside the block that made it. By
// default it would run a moment later, when both blocks above are already over.
http.interceptors.request.use(prepareRequest, null, { synchronous: true })

http.interceptors.response.use(
  (response) => {
    noteTruncation(response.config, response.data)
    return response
  },
  (error: unknown) => {
    if (isSessionInvalid(error)) {
      onUnauthorized?.()
    } else if (isPasswordChangeRequired(error)) {
      onPasswordChangeRequired?.()
    }
    return Promise.reject(error)
  },
)

/** errorMessage turns an API failure into something worth showing a person. */
export function errorMessage(error: unknown, fallback: string): string {
  if (axios.isAxiosError(error)) {
    const detail = (error.response?.data as { error?: string } | undefined)?.error
    if (detail) return detail
    if (error.code === 'ERR_NETWORK') return 'Cannot reach the kubemg server.'
  }
  return fallback
}

/**
 * What a KubeMG guardrail said, as opposed to the cluster's own RBAC. The two
 * read identically as a bare 403 — both `guardAPIRequest` in the gateway and
 * the manifest write path stamp the same three fields on a refusal that came
 * from a policy rather than from the tunnel — so this is the one place that
 * tells them apart. `null` covers both "this was not a 403" and "it was a
 * 403 the cluster itself sent back", which the confirmation step treats the
 * same way: as the cluster's own answer, not KubeMG's.
 */
export interface GuardrailRefusal {
  message: string
  policy: string
  scope: string
}

export function guardrailRefusal(error: unknown): GuardrailRefusal | null {
  if (!axios.isAxiosError(error)) return null
  const data = error.response?.data as
    | { guardrail_blocked?: boolean; error?: string; policy?: string; scope?: string }
    | undefined
  if (!data?.guardrail_blocked) return null
  return { message: data.error ?? 'Blocked by a guardrail policy.', policy: data.policy ?? '', scope: data.scope ?? '' }
}

export async function login(username: string, password: string): Promise<SignInResult> {
  const { data } = await http.post<SignInResult>('/auth/login', { username, password })
  return data
}

/* ---------------------------------------------------------------- mfa --- */

/** The code step of a sign-in: a TOTP code or a recovery code, or a key's answer. */
export async function verifyMFA(
  challenge: string,
  code: string,
  webauthn?: WebAuthnProof,
): Promise<MFASessionResponse> {
  const body = webauthn ? { challenge, webauthn } : { challenge, code }
  const { data } = await http.post<MFASessionResponse>('/auth/mfa/verify', body)
  return data
}

/**
 * Opens a ceremony for a security key to sign. With a challenge it is a
 * sign-in's code step, on the unauthenticated route; without one the session
 * authorises it, for proving a change to the factors.
 */
export async function beginKeyCheck(challenge?: string): Promise<WebAuthnCeremony> {
  const path = challenge ? '/auth/mfa/challenge/webauthn' : '/auth/mfa/webauthn'
  const { data } = await http.post<WebAuthnCeremony>(path, challenge ? { challenge } : {})
  return data
}

export async function fetchMFA(): Promise<MFAStatus> {
  const { data } = await http.get<MFAStatus>('/auth/mfa')
  return { ...data, factors: data.factors ?? [] }
}

/**
 * Starts an enrolment. With a challenge it is a sign-in's — the account must
 * hold a factor and has no session yet — and goes to the unauthenticated route;
 * without one the session authorises it.
 */
export async function enrollMFA(input: {
  kind?: 'totp' | 'webauthn'
  name?: string
  challenge?: string
  current_code?: string
  current_webauthn?: WebAuthnProof
}): Promise<MFAEnrollment> {
  const path = input.challenge ? '/auth/mfa/challenge/enroll' : '/auth/mfa/enroll'
  const { data } = await http.post<MFAEnrollment>(path, input)
  return data
}

export async function confirmMFA(input: {
  factor_id: number
  /** An app's first code. */
  code?: string
  /** What a key made. */
  credential?: Record<string, unknown>
  challenge?: string
}): Promise<MFAConfirmResult> {
  const path = input.challenge ? '/auth/mfa/challenge/enroll/confirm' : '/auth/mfa/enroll/confirm'
  const { data } = await http.post<MFAConfirmResult>(path, input)
  return data
}

export async function removeMFAFactor(id: number, proof: FactorProof): Promise<MFAStatus> {
  const { data } = await http.delete<MFAStatus>(`/auth/mfa/factors/${id}`, { data: proof })
  return { ...data, factors: data.factors ?? [] }
}

export async function regenerateRecoveryCodes(proof: FactorProof): Promise<string[]> {
  const { data } = await http.post<{ recovery_codes: string[] }>('/auth/mfa/recovery-codes', proof)
  return data.recovery_codes
}

/** Somebody else's second factor, for the access review (admin). */
export async function fetchUserMFA(userId: number): Promise<MFAStatus> {
  const { data } = await http.get<MFAStatus>(`/users/${userId}/mfa`)
  return { ...data, factors: data.factors ?? [] }
}

/* ---------------------------------------------------------------- cli --- */

/** A `kubemg login` waiting for approval, by the code it showed. */
export async function fetchCLIDeviceRequest(code: string): Promise<CLIDeviceRequest> {
  const { data } = await http.get<CLIDeviceRequest>(`/auth/cli/device/${encodeURIComponent(code)}`)
  return data
}

export async function decideCLIDeviceRequest(code: string, decision: 'approve' | 'deny'): Promise<void> {
  await http.post(`/auth/cli/device/${encodeURIComponent(code)}/${decision}`)
}

/** The CLI binaries this server hands out. Unauthenticated on the server. */
export async function fetchCLIDownloads(): Promise<CLIDownloads> {
  const { data } = await axios.get<CLIDownloads>(`${apiOrigin}/downloads/cli`)
  return { ...data, downloads: data.downloads ?? [] }
}

export async function fetchCLISessions(input: { userId?: number; activeOnly?: boolean } = {}): Promise<CLISession[]> {
  const params: Record<string, string> = {}
  if (input.userId) params.user_id = String(input.userId)
  if (input.activeOnly) params.status = 'active'
  const { data } = await http.get<{ sessions: CLISession[] }>('/cli-sessions', { params })
  return data.sessions ?? []
}

export async function revokeCLISession(id: string): Promise<CLISession> {
  const { data } = await http.post<CLISession>(`/cli-sessions/${encodeURIComponent(id)}/revoke`)
  return data
}

export async function resetUserMFA(userId: number): Promise<{ factors_removed: number }> {
  const { data } = await http.post<{ factors_removed: number }>(`/users/${userId}/mfa/reset`)
  return data
}

/** "Change it at next sign-in" — and at the next call of a session already open. */
export async function expireUserPassword(userId: number): Promise<User> {
  const { data } = await http.post<User>(`/users/${userId}/password/expire`)
  return data
}

export async function fetchSMTPRelay(): Promise<SMTPRelay> {
  const { data } = await http.get<SMTPRelay>('/settings/smtp')
  return data
}

export async function saveSMTPRelay(body: SMTPRelayInput): Promise<SMTPRelay> {
  const { data } = await http.put<SMTPRelay>('/settings/smtp', body)
  return data
}

export async function deleteSMTPRelay(): Promise<void> {
  await http.delete('/settings/smtp')
}

/** Sends one message through the stored relay; `to` defaults to the caller. */
export async function testSMTPRelay(to?: string): Promise<{ sent: boolean; to: string }> {
  const { data } = await http.post<{ sent: boolean; to: string }>('/settings/smtp/test', to ? { to } : {})
  return data
}

export async function fetchAIModel(): Promise<AIModel> {
  const { data } = await http.get<AIModel>('/settings/ai')
  return data
}

export async function saveAIModel(body: AIModelInput): Promise<AIModel> {
  const { data } = await http.put<AIModel>('/settings/ai', body)
  return data
}

export async function deleteAIModel(): Promise<void> {
  await http.delete('/settings/ai')
}

/** Asks the stored model to call a tool; `said` is what it made of the answer. */
export async function testAIModel(): Promise<{ model: string; said: string }> {
  const { data } = await http.post<{ model: string; said: string }>('/settings/ai/test')
  return data
}

/** The save was refused only because the address is not encrypted. */
export function isPlainHTTPRefusal(error: unknown): boolean {
  return (
    axios.isAxiosError(error) &&
    (error.response?.data as { code?: string } | undefined)?.code === 'plain_http'
  )
}

/** Whether there is a model to ask, and the host a question goes to. */
export async function fetchInvestigateOffer(): Promise<InvestigateOffer> {
  const { data } = await http.get<InvestigateOffer>('/investigate')
  return data
}

/**
 * Asks one question about one object and hands over each event as it arrives.
 * It ends when the answer does; a stream that stops short of `done` throws.
 */
export async function streamInvestigation(
  clusterId: number,
  body: InvestigateRequest,
  signal: AbortSignal,
  onEvent: (event: InvestigateEvent) => void,
): Promise<void> {
  const origin = apiOrigin || window.location.origin
  const response = await fetch(`${origin}/api/v1/clusters/${clusterId}/investigate`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${readToken() ?? ''}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal,
  })
  if (!response.ok || !response.body) {
    const refusal = (await response.json().catch(() => null)) as { error?: string } | null
    throw new Error(refusal?.error || `The server answered ${response.status}.`)
  }
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  let partial = ''
  for (;;) {
    const { done, value } = await reader.read()
    partial += decoder.decode(value, { stream: !done })
    const lines = partial.split('\n')
    partial = lines.pop() ?? ''
    for (const line of lines) {
      if (!line) continue
      const event = JSON.parse(line) as InvestigateEvent
      if (event.type === 'error') throw new Error(event.error || 'The question failed.')
      onEvent(event)
      if (event.type === 'done') return
    }
    if (done) throw new Error('The connection closed before the answer was finished.')
  }
}

export async function fetchMe(): Promise<User> {
  const { data } = await http.get<User>('/auth/me')
  return data
}

export async function fetchReadOnlyMode(): Promise<ReadOnlyAnswer> {
  const { data } = await http.get<ReadOnlyAnswer>('/auth/me/read-only')
  return data
}

/** Turns read-only mode on, or makes it longer or wider. `null` hours has no end. */
export async function setReadOnlyMode(hours: number | null, scope: ReadOnlyScope): Promise<ReadOnlyAnswer> {
  const body = hours === null ? { until_turned_off: true, scope } : { hours, scope }
  const { data } = await http.post<ReadOnlyAnswer>('/auth/me/read-only', body)
  return data
}

export async function endReadOnlyMode(proof: FactorProof): Promise<void> {
  await http.post('/auth/me/read-only/end', proof)
}

/* ---------------------------------------------------------------- sso --- */

/**
 * The providers the login page offers. It is the one call made with no session
 * at all, so a failure here is not worth surfacing as an error: an install with
 * no identity provider configured answers an empty list, and one whose server is
 * unreachable will fail the sign-in itself a moment later with a better message.
 */
export async function fetchSSOProviders(): Promise<SSOProviderSummary[]> {
  const { data } = await http.get<{ providers: SSOProviderSummary[] }>('/auth/sso/providers')
  return data.providers ?? []
}

/**
 * Where the browser goes to start an interactive sign-in. The console's own
 * origin travels with it so the server knows where to hand the session back —
 * and refuses any origin it was not configured to trust. So does this tab's
 * binding, which the server hands back beside the session so the callback can
 * tell a sign-in this tab started from one it was sent (see lib/ssoBinding).
 */
export function ssoLoginURL(providerId: number): string {
  const redirect = encodeURIComponent(window.location.origin)
  const binding = ssoBinding()
  const bound = binding ? `&binding=${encodeURIComponent(binding)}` : ''
  return `${baseURL}/auth/sso/providers/${providerId}/login?redirect_uri=${redirect}${bound}`
}

/** LDAP has no redirect: the credentials are checked against the directory here. */
export async function ssoPasswordLogin(
  providerId: number,
  username: string,
  password: string,
): Promise<SignInResult> {
  const { data } = await http.post<SignInResult>(`/auth/sso/providers/${providerId}/login`, {
    username,
    password,
  })
  return data
}

export async function fetchSSOAdminProviders(): Promise<SSOProviderListResponse> {
  const { data } = await http.get<SSOProviderListResponse>('/admin/sso/providers')
  return { providers: data.providers ?? [], console_origins: data.console_origins ?? [] }
}

export async function createSSOProvider(input: SSOProviderInput): Promise<SSOProvider> {
  const { data } = await http.post<SSOProvider>('/admin/sso/providers', input)
  return data
}

export async function updateSSOProvider(
  id: number,
  input: SSOProviderInput,
): Promise<SSOProvider> {
  const { data } = await http.put<SSOProvider>(`/admin/sso/providers/${id}`, input)
  return data
}

export async function deleteSSOProvider(id: number): Promise<void> {
  await http.delete(`/admin/sso/providers/${id}`)
}

/** Proves the configuration reaches the directory, and records the verdict. */
export async function checkSSOProvider(id: number): Promise<SSOProviderCheck> {
  const { data } = await http.post<SSOProviderCheck>(`/admin/sso/providers/${id}/check`)
  return data
}

export async function fetchSSOMappings(providerId?: number): Promise<SSOGroupMapping[]> {
  const { data } = await http.get<{ mappings: SSOGroupMapping[] }>('/admin/sso/mappings', {
    params: providerId ? { provider_id: providerId } : undefined,
  })
  return (data.mappings ?? []).map((mapping) => ({ ...mapping, namespaces: mapping.namespaces ?? [] }))
}

export async function createSSOMapping(input: SSOGroupMappingInput): Promise<SSOGroupMapping> {
  const { data } = await http.post<SSOGroupMapping>('/admin/sso/mappings', input)
  return data
}

export async function updateSSOMapping(
  id: number,
  input: SSOGroupMappingInput,
): Promise<SSOGroupMapping> {
  const { data } = await http.put<SSOGroupMapping>(`/admin/sso/mappings/${id}`, input)
  return data
}

export async function deleteSSOMapping(id: number): Promise<void> {
  await http.delete(`/admin/sso/mappings/${id}`)
}

export async function fetchClusters(): Promise<Cluster[]> {
  const { data } = await http.get<ClusterListResponse>('/clusters')
  return data.clusters ?? []
}

export async function fetchCluster(id: number): Promise<Cluster> {
  const { data } = await http.get<Cluster>(`/clusters/${id}`)
  return data
}

/** checkCluster probes the target cluster and returns its refreshed record. */
export async function checkCluster(id: number): Promise<Cluster> {
  const { data } = await http.post<Cluster>(`/clusters/${id}/check`)
  return data
}

export async function createCluster(input: NewCluster): Promise<Cluster> {
  const { data } = await http.post<Cluster>('/clusters', input)
  return data
}

/** updateClusterLabels edits what a cluster is called. There is no route that
    edits how it is reached: see the backend's patchCluster. */
export async function updateClusterLabels(id: number, labels: ClusterLabels): Promise<Cluster> {
  const { data } = await http.patch<Cluster>(`/clusters/${id}`, labels)
  return data
}

export async function deleteCluster(id: number): Promise<void> {
  await http.delete(`/clusters/${id}`)
}

/** fetchAgentInstall returns the rendered agent installation package. Every
    call mints a fresh single-use download URL; none rotates the credential. */
export async function fetchAgentInstall(clusterId: number): Promise<AgentInstall> {
  const { data } = await http.get<AgentInstall>(`/clusters/${clusterId}/kustomize`)
  return data
}

/** confirmAgentTeamGroups records that the agent package naming these team
    groups, and kubemg:readonly, is applied on the cluster, so KubeMG starts
    asserting them. */
export async function confirmAgentTeamGroups(
  clusterId: number,
  teamGroups: string[],
): Promise<AgentTeamGroups> {
  const { data } = await http.post<AgentTeamGroups>(
    `/clusters/${clusterId}/agent-team-groups/confirm`,
    { team_groups: teamGroups, read_only_group: true },
  )
  return data
}

/** rotateAgentToken replaces a cluster's tunnel credential and cuts the attached
    agent off until the returned package is applied. */
export async function rotateAgentToken(clusterId: number): Promise<AgentTokenRotation> {
  const { data } = await http.post<AgentTokenRotation>(`/clusters/${clusterId}/agent-token/rotate`)
  return data
}

export async function fetchUsers(): Promise<User[]> {
  const { data } = await http.get<{ users: User[] }>('/users')
  return data.users ?? []
}

/** fetchUserAccess reads the access review for one person. Admin only — this is
    the surface for reading *about* somebody, which is the opposite of the rule
    the audit trail and the credential register follow. */
export async function fetchUserAccess(id: number): Promise<UserAccessReview> {
  const { data } = await http.get<UserAccessReview>(`/users/${id}/access`)
  return data
}

export async function createUser(input: NewUser): Promise<User> {
  const { data } = await http.post<User>('/users', input)
  return data
}

export async function updateUser(id: number, patch: UserPatch): Promise<User> {
  const { data } = await http.put<User>(`/users/${id}`, patch)
  return data
}

export async function setUserStatus(id: number, isActive: boolean): Promise<User> {
  const { data } = await http.patch<User>(`/users/${id}/status`, { is_active: isActive })
  return data
}

export async function deleteUser(id: number): Promise<void> {
  await http.delete(`/users/${id}`)
}

/* Programmatic access. A machine account's whole surface is administrative:
   creating one is creating an account, and issuing its credential is handing out
   standing access to a cluster. */

export async function fetchMachineAccounts(): Promise<MachineAccount[]> {
  const { data } = await http.get<{ machine_accounts: MachineAccount[] }>('/machine-accounts')
  return data.machine_accounts ?? []
}

export async function createMachineAccount(username: string, email: string): Promise<MachineAccount> {
  const { data } = await http.post<MachineAccount>('/machine-accounts', { username, email })
  return data
}

export async function setMachineAccountStatus(id: number, isActive: boolean): Promise<MachineAccount> {
  const { data } = await http.patch<MachineAccount>(`/machine-accounts/${id}/status`, {
    is_active: isActive,
  })
  return data
}

export async function deleteMachineAccount(id: number): Promise<void> {
  await http.delete(`/machine-accounts/${id}`)
}

export async function fetchMachineTokens(accountId: number): Promise<MachineToken[]> {
  const { data } = await http.get<{ tokens: MachineToken[] }>(`/machine-accounts/${accountId}/tokens`)
  return data.tokens ?? []
}

export async function issueMachineToken(
  accountId: number,
  input: NewMachineToken,
): Promise<IssuedMachineToken> {
  const { data } = await http.post<IssuedMachineToken>(
    `/machine-accounts/${accountId}/tokens`,
    input,
  )
  return data
}

export async function revokeMachineToken(accountId: number, tokenId: number): Promise<MachineToken> {
  const { data } = await http.delete<MachineToken>(
    `/machine-accounts/${accountId}/tokens/${tokenId}`,
  )
  return data
}

/* The credential register: every kubeconfig this console handed out, and
   withdrawing one.

   Reading follows the audit trail's rule — everybody may read, and the server
   narrows a non-admin to their own rows, so the same call serves the admin page
   and the operator's own. Revoking your own is never administrative; revoking
   somebody else's always is, and the server decides that, not this file. */

export async function fetchIssuedKubeconfigs(params?: {
  userId?: number
  clusterId?: number
  activeOnly?: boolean
  /** Only live credentials that run out within this window. */
  expiring?: TimeRangeId
}): Promise<IssuedKubeconfig[]> {
  const query = new URLSearchParams()
  if (params?.userId) query.set('user_id', String(params.userId))
  if (params?.clusterId) query.set('cluster_id', String(params.clusterId))
  if (params?.activeOnly) query.set('status', 'active')
  if (params?.expiring) query.set('expiring', params.expiring)
  const suffix = query.toString() ? `?${query.toString()}` : ''
  const { data } = await http.get<{ kubeconfigs: IssuedKubeconfig[] }>(`/kubeconfigs${suffix}`)
  return data.kubeconfigs ?? []
}

/**
 * How many live kubeconfigs run out within the window — the register's own
 * `total` at a page of one, so the count costs one indexed read however large
 * the register is. Narrowed to the caller's own rows for a non-admin, by the
 * server.
 */
export async function countExpiringKubeconfigs(within: TimeRangeId): Promise<number> {
  const { data } = await http.get<{ total?: number }>('/kubeconfigs', {
    params: { expiring: within, limit: 1 },
  })
  if (typeof data.total !== 'number') throw new Error('the register answered without a total')
  return data.total
}

export async function revokeIssuedKubeconfig(id: number): Promise<IssuedKubeconfig> {
  const { data } = await http.post<IssuedKubeconfig>(`/kubeconfigs/${id}/revoke`)
  return data
}

/** One action rather than a loop, because it is what an incident calls for. */
export async function revokeAllIssuedKubeconfigs(
  userId?: number,
): Promise<KubeconfigRevokeAllResult> {
  const { data } = await http.post<KubeconfigRevokeAllResult>(
    '/kubeconfigs/revoke-all',
    userId ? { user_id: userId } : {},
  )
  return data
}

/**
 * Rotate the signed-in account's own password. It is not under /users/:id
 * because that route is an administrator editing somebody else's account; this
 * one refuses without the current password, so a live session is not enough.
 */
/** Edits the caller's own account — not PUT /users/:id, which is an
    administrator editing somebody else's. */
export async function updateOwnProfile(body: ProfileUpdate): Promise<User> {
  const { data } = await http.patch<User>('/auth/me', body)
  return data
}

export async function changeOwnPassword(body: PasswordChange): Promise<PasswordChangeResult> {
  const { data } = await http.post<PasswordChangeResult>('/auth/password', body)
  return data
}

export async function fetchGroups(): Promise<Group[]> {
  const { data } = await http.get<{ groups: Group[] }>('/groups')
  return data.groups ?? []
}

/** Sets a group's Kubernetes name. Refused once a cluster has confirmed it. */
export async function updateGroupK8sName(id: number, k8sName: string): Promise<Group> {
  const { data } = await http.patch<Group>(`/groups/${id}`, { k8s_name: k8sName })
  return data
}

export async function createGroup(
  name: string,
  description: string,
  k8sName?: string,
): Promise<Group> {
  const { data } = await http.post<Group>('/groups', { name, description, k8s_name: k8sName })
  return data
}

export async function deleteGroup(id: number): Promise<void> {
  await http.delete(`/groups/${id}`)
}

export async function addGroupMember(groupId: number, userId: number): Promise<void> {
  await http.post(`/groups/${groupId}/members`, { user_id: userId })
}

export async function removeGroupMember(groupId: number, userId: number): Promise<void> {
  await http.delete(`/groups/${groupId}/members/${userId}`)
}

export async function fetchPermissions(): Promise<PermissionMatrix> {
  const { data } = await http.get<PermissionMatrix>('/permissions')
  return {
    user_permissions: data.user_permissions ?? [],
    group_permissions: data.group_permissions ?? [],
  }
}

export async function assignPermission(grant: PermissionGrant): Promise<Permission> {
  const { data } = await http.post<Permission>('/permissions/assign', grant)
  return data
}

export async function revokePermission(
  subjectType: SubjectType,
  subjectId: number,
  clusterId: number,
): Promise<void> {
  await http.post('/permissions/revoke', {
    subject_type: subjectType,
    subject_id: subjectId,
    cluster_id: clusterId,
  })
}

export async function fetchAudit(query: AuditQuery = {}): Promise<AuditPage> {
  const params: Record<string, string> = {}
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === '' || value === false) continue
    // A verb filter is a set as often as it is one value; the API reads both a
    // comma-separated list and repeated parameters, and a comma keeps the URL
    // short enough to still be a link somebody pastes into a ticket.
    if (Array.isArray(value)) {
      if (value.length === 0) continue
      params[key] = value.join(',')
      continue
    }
    params[key] = String(value)
  }
  const { data } = await http.get<AuditPage>('/audit', { params })
  return {
    events: data.events ?? [],
    total: data.total ?? 0,
    limit: data.limit ?? 0,
    offset: data.offset ?? 0,
    scoped_to_self: data.scoped_to_self ?? false,
  }
}

/**
 * The filtered trail as a file.
 *
 * It goes through axios rather than a plain link because the API is
 * bearer-authenticated: an `<a href>` sends no Authorization header, and making
 * the export readable without one would be a second, weaker way in to the audit
 * trail. So the file arrives as a blob and the page hands it to the browser.
 *
 * `truncated` is the row count the server stopped at, or null. It is read off a
 * header rather than out of the file, so the console can say the export was cut
 * *before* somebody files it as the whole story.
 */
export async function exportAudit(
  query: AuditQuery = {},
): Promise<{ blob: Blob; filename: string; truncated: number | null }> {
  const params: Record<string, string> = {}
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === '' || value === false) continue
    if (Array.isArray(value)) {
      if (value.length === 0) continue
      params[key] = value.join(',')
      continue
    }
    params[key] = String(value)
  }
  // Paging is the page's business, not the file's — the server ignores both, and
  // sending them would only make the URL misleading.
  delete params.limit
  delete params.offset

  const response = await http.get<Blob>('/audit/export', { params, responseType: 'blob' })
  const disposition = String(response.headers['content-disposition'] ?? '')
  const named = /filename="([^"]+)"/.exec(disposition)
  const cut = Number(response.headers['x-kubemg-export-truncated'])
  return {
    blob: response.data,
    filename: named?.[1] ?? 'kubemg-audit.csv',
    truncated: Number.isFinite(cut) && cut > 0 ? cut : null,
  }
}

export async function fetchAuditSummary(): Promise<AuditSummary> {
  const { data } = await http.get<AuditSummary>('/audit/summary')
  return data
}

export async function fetchTerminalSessions(
  query: TerminalSessionQuery = {},
): Promise<TerminalSessionPage> {
  const params: Record<string, string> = {}
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === '' || value === false) continue
    params[key] = String(value)
  }
  const { data } = await http.get<TerminalSessionPage>('/audit/terminal-sessions', { params })
  return {
    sessions: data.sessions ?? [],
    total: data.total ?? 0,
    limit: data.limit ?? 0,
    offset: data.offset ?? 0,
    recording_enabled: data.recording_enabled ?? false,
    scoped_to_self: data.scoped_to_self ?? false,
  }
}

/**
 * What this server records. It is a policy read, not a data read: it says whether
 * recording is on, whether keystrokes are part of it, whether files are encrypted
 * at rest and how long they are kept — which is what an operator is owed before
 * typing into a shell that is being captured.
 */
export async function fetchRecordingPolicy(): Promise<RecordingPolicy> {
  const { data } = await http.get<RecordingPolicy>('/audit/recording-policy')
  return data
}

export async function fetchTerminalSession(id: number): Promise<TerminalSession> {
  const { data } = await http.get<TerminalSession>(`/audit/terminal-sessions/${id}`)
  return data
}

/**
 * The recording itself, as an asciinema v2 stream: a header line followed by one
 * event per line. It comes back as text and is left untransformed — axios would
 * otherwise try to parse the first line as JSON and hand back an object.
 */
export async function fetchTerminalSessionCast(id: number): Promise<string> {
  const { data } = await http.get<string>(`/audit/terminal-sessions/${id}/stream`, {
    responseType: 'text',
    transformResponse: (raw: string) => raw,
  })
  return data
}

export async function deleteTerminalSession(id: number): Promise<void> {
  await http.delete(`/audit/terminal-sessions/${id}`)
}

export async function fetchNamespaces(
  clusterId: number,
): Promise<{ namespaces: Namespace[]; scoped: boolean }> {
  const { data } = await http.get<{ namespaces: Namespace[]; scoped: boolean }>(
    `/clusters/${clusterId}/resources/namespaces`,
  )
  return { namespaces: data.namespaces ?? [], scoped: data.scoped ?? false }
}

export function fetchWorkloads(clusterId: number, namespace: string): Promise<Workload[]> {
  return fetchList<Workload>(clusterId, 'workloads', 'workloads', namespace)
}

export function fetchPods(clusterId: number, namespace: string): Promise<Pod[]> {
  return fetchList<Pod>(clusterId, 'pods', 'pods', namespace)
}

/**
 * fetchPod reads one pod fresh, the same normalised shape fetchPods returns
 * for a list. Used to poll a debug container's status after adding one — see
 * DebugContainerSheet — rather than to browse a namespace.
 */
export async function fetchPod(clusterId: number, namespace: string, name: string): Promise<Pod> {
  const { data } = await http.get<Pod>(`${resourceURL(clusterId, 'pods')}/${encodeURIComponent(name)}`, {
    params: { namespace },
  })
  return data
}

/*
 * The inventory reads. Each one is a normalised list from the backend, read live
 * through the agent tunnel under the caller's own identity — a scoped grant gets
 * a refusal here exactly as it would from kubectl.
 */

/** resourceURL builds a path onto a cluster's on-demand resource surface. */
function resourceURL(clusterId: number, resource: string): string {
  return `/clusters/${clusterId}/resources/${resource}`
}

/**
 * scopeParams turns a namespace selection into query parameters. The
 * all-namespaces sentinel becomes a flag rather than a namespace, because the
 * backend resolves it against the caller's grant.
 */
function scopeParams(namespace: string | undefined): Record<string, string> | undefined {
  if (!namespace) return undefined
  if (namespace === ALL_NAMESPACES) return { all_namespaces: 'true' }
  return { namespace }
}

async function fetchList<T>(
  clusterId: number,
  resource: string,
  key: string,
  namespace?: string,
): Promise<T[]> {
  const { data } = await http.get<Record<string, T[]>>(resourceURL(clusterId, resource), {
    params: scopeParams(namespace),
  })
  return data[key] ?? []
}

/**
 * fetchOptionalList reads a CRD-backed list. A cluster without the CRD installed
 * answers with an empty list and says so, which the UI reports rather than
 * showing as a failure.
 */
async function fetchOptionalList<T>(
  clusterId: number,
  resource: string,
  key: string,
  namespace: string,
): Promise<OptionalList<T>> {
  const { data } = await http.get<Record<string, unknown>>(resourceURL(clusterId, resource), {
    params: scopeParams(namespace),
  })
  return {
    items: (data[key] as T[] | undefined) ?? [],
    available: data.available !== false,
    reason: data.reason as string | undefined,
  }
}

export function fetchDeployments(clusterId: number, namespace: string): Promise<Workload[]> {
  return fetchList<Workload>(clusterId, 'deployments', 'workloads', namespace)
}

export function fetchStatefulSets(clusterId: number, namespace: string): Promise<Workload[]> {
  return fetchList<Workload>(clusterId, 'statefulsets', 'workloads', namespace)
}

export function fetchDaemonSets(clusterId: number, namespace: string): Promise<Workload[]> {
  return fetchList<Workload>(clusterId, 'daemonsets', 'workloads', namespace)
}

export function fetchJobs(clusterId: number, namespace: string): Promise<Job[]> {
  return fetchList<Job>(clusterId, 'jobs', 'jobs', namespace)
}

export function fetchCronJobs(clusterId: number, namespace: string): Promise<CronJob[]> {
  return fetchList<CronJob>(clusterId, 'cronjobs', 'cronjobs', namespace)
}

export function fetchServices(clusterId: number, namespace: string): Promise<Service[]> {
  return fetchList<Service>(clusterId, 'services', 'services', namespace)
}

export function fetchIngresses(clusterId: number, namespace: string): Promise<Ingress[]> {
  return fetchList<Ingress>(clusterId, 'ingresses', 'ingresses', namespace)
}

export function fetchReplicaSets(clusterId: number, namespace: string): Promise<ReplicaSet[]> {
  return fetchList<ReplicaSet>(clusterId, 'replicasets', 'replicasets', namespace)
}

export function fetchResourceQuotas(
  clusterId: number,
  namespace: string,
): Promise<ResourceQuota[]> {
  return fetchList<ResourceQuota>(clusterId, 'resourcequotas', 'resourcequotas', namespace)
}

export function fetchLimitRanges(clusterId: number, namespace: string): Promise<LimitRange[]> {
  return fetchList<LimitRange>(clusterId, 'limitranges', 'limitranges', namespace)
}

export function fetchPodDisruptionBudgets(
  clusterId: number,
  namespace: string,
): Promise<PodDisruptionBudget[]> {
  return fetchList<PodDisruptionBudget>(
    clusterId,
    'poddisruptionbudgets',
    'poddisruptionbudgets',
    namespace,
  )
}

/**
 * HorizontalPodAutoscalers. Read through the optional-list shape rather than
 * the plain one: this build reads `autoscaling/v2` and nothing else, so a
 * cluster old enough to serve only v1 answers "not available" with a reason
 * instead of failing — the same answer the Gateway API and Istio lists give.
 */
export function fetchAutoscalers(
  clusterId: number,
  namespace: string,
): Promise<OptionalList<HorizontalPodAutoscaler>> {
  return fetchOptionalList<HorizontalPodAutoscaler>(
    clusterId,
    'horizontalpodautoscalers',
    'horizontalpodautoscalers',
    namespace,
  )
}

/**
 * Whether an autoscaler owns this workload's replica count.
 *
 * The scale control is otherwise a lie by omission: the write succeeds, reports
 * the number it set, and is reverted on the autoscaler's next pass with nothing
 * anywhere saying why. `autoscaler: null` is the ordinary answer and is not a
 * failure.
 */
export async function fetchWorkloadAutoscaler(
  clusterId: number,
  kind: ResourceKey,
  name: string,
  namespace: string | undefined,
): Promise<WorkloadAutoscaler> {
  const { data } = await http.get<WorkloadAutoscaler>(
    resourceURL(clusterId, 'workload/autoscaler'),
    { params: { kind, name, namespace: namespace || undefined } },
  )
  return data
}

/**
 * runCronJob fires a schedule now. The Job is built server-side out of the
 * CronJob's own `spec.jobTemplate` and posted through the create path that
 * already exists, so nothing about its shape comes off the wire — and it is
 * deliberately not owned by the CronJob, or its history limits would reap the
 * one run somebody triggered by hand.
 */
export async function runCronJob(
  clusterId: number,
  name: string,
  namespace: string | undefined,
): Promise<CronJobRunResult> {
  const { data } = await http.post<CronJobRunResult>(resourceURL(clusterId, 'cronjob/run'), {
    name,
    namespace,
  })
  return data
}

export function fetchNetworkPolicies(
  clusterId: number,
  namespace: string,
): Promise<NetworkPolicy[]> {
  return fetchList<NetworkPolicy>(clusterId, 'networkpolicies', 'networkpolicies', namespace)
}

/**
 * A workload's own view of the policies that select it. It is read on demand
 * from the detail drawer's tab rather than with the list, on the same rule
 * every other per-object read here follows: the reachability question is about
 * one object, so it is asked about one object.
 */
export async function fetchNetworkPolicyReachability(
  clusterId: number,
  kind: string,
  name: string,
  namespace: string,
): Promise<NetworkPolicyReachability> {
  const { data } = await http.get<NetworkPolicyReachability>(
    resourceURL(clusterId, 'networkpolicies/reachability'),
    { params: { kind, name, namespace } },
  )
  return data
}

/**
 * Where a route's traffic goes — or, for a Service, which routes send to it.
 * Every hop is the caller's own read; one the cluster refuses is drawn as
 * refused rather than failing the map.
 */
export async function fetchTrafficMap(
  clusterId: number,
  kind: string,
  name: string,
  namespace: string,
): Promise<TrafficMap> {
  const { data } = await http.get<TrafficMap>(resourceURL(clusterId, 'traffic'), {
    params: { kind, name, namespace },
  })
  return { ...data, nodes: data.nodes ?? [], edges: data.edges ?? [], notes: data.notes ?? [] }
}

/**
 * What a workload's pod template names — ConfigMaps (read for their keys),
 * Secrets (named, never read), its ServiceAccount, volume claims and the
 * volumes they bound — drawn the way a traffic map is.
 */
export async function fetchDependencyMap(
  clusterId: number,
  kind: string,
  name: string,
  namespace: string,
): Promise<TrafficMap> {
  const { data } = await http.get<TrafficMap>(resourceURL(clusterId, 'dependencies'), {
    params: { kind, name, namespace },
  })
  return { ...data, nodes: data.nodes ?? [], edges: data.edges ?? [], notes: data.notes ?? [] }
}

/** A ConfigMap's keys and values, or a Secret's keys and sizes — never a
    Secret value, which only `revealSecretValue` reads. */
export async function fetchDataEntries(
  clusterId: number,
  kind: 'configmaps' | 'secrets',
  name: string,
  namespace: string,
): Promise<DataEntries> {
  const { data } = await http.get<DataEntries>(resourceURL(clusterId, 'config/entries'), {
    params: { kind, name, namespace },
  })
  return { ...data, entries: data.entries ?? [] }
}

/** The namespace-level summary of what is and is not covered. */
export async function fetchNetworkPolicyCoverage(
  clusterId: number,
  namespace: string,
): Promise<NetworkPolicyCoverage> {
  const { data } = await http.get<NetworkPolicyCoverage>(
    resourceURL(clusterId, 'networkpolicies/coverage'),
    { params: { namespace } },
  )
  return data
}

/**
 * Workload security posture — the seven fixed rules over fields Explore's own
 * lists already fetch. Scoped exactly like every other resource list: one
 * namespace, or every namespace the caller's grant covers.
 */
export async function fetchClusterPosture(
  clusterId: number,
  namespace: string,
): Promise<PostureScan> {
  const { data } = await http.get<PostureScan>(resourceURL(clusterId, 'posture'), {
    params: scopeParams(namespace),
  })
  return data
}

/**
 * Marking a finding as reviewed and accepted. It stays in the next scan,
 * marked — see PostureFinding.acknowledged — rather than disappearing, and a
 * reason is required by the server for the same audit-ability reason.
 */
export async function acknowledgePostureFinding(
  clusterId: number,
  finding: { kind: string; namespace?: string; name: string; rule: PostureRule },
  reason: string,
): Promise<PostureAcknowledgement> {
  const { data } = await http.post<PostureAcknowledgement>(resourceURL(clusterId, 'posture/ack'), {
    kind: finding.kind,
    namespace: finding.namespace ?? '',
    name: finding.name,
    rule: finding.rule,
    reason,
  })
  return data
}

/** Reversing an acknowledgement, so the finding reads as unreviewed again. */
export async function unacknowledgePostureFinding(
  clusterId: number,
  finding: { kind: string; namespace?: string; name: string; rule: PostureRule },
): Promise<void> {
  await http.delete(resourceURL(clusterId, 'posture/ack'), {
    params: {
      kind: finding.kind,
      namespace: finding.namespace ?? '',
      name: finding.name,
      rule: finding.rule,
    },
  })
}

export function fetchHTTPRoutes(
  clusterId: number,
  namespace: string,
): Promise<OptionalList<Route>> {
  return fetchOptionalList<Route>(clusterId, 'httproutes', 'httproutes', namespace)
}

export function fetchVirtualServices(
  clusterId: number,
  namespace: string,
): Promise<OptionalList<Route>> {
  return fetchOptionalList<Route>(clusterId, 'virtualservices', 'virtualservices', namespace)
}

export function fetchPersistentVolumes(clusterId: number): Promise<PersistentVolume[]> {
  return fetchList<PersistentVolume>(clusterId, 'persistentvolumes', 'persistentvolumes')
}

export function fetchPersistentVolumeClaims(
  clusterId: number,
  namespace: string,
): Promise<PersistentVolumeClaim[]> {
  return fetchList<PersistentVolumeClaim>(
    clusterId,
    'persistentvolumeclaims',
    'persistentvolumeclaims',
    namespace,
  )
}

export function fetchStorageClasses(clusterId: number): Promise<StorageClass[]> {
  return fetchList<StorageClass>(clusterId, 'storageclasses', 'storageclasses')
}

export function fetchConfigMaps(clusterId: number, namespace: string): Promise<ConfigEntry[]> {
  return fetchList<ConfigEntry>(clusterId, 'configmaps', 'configmaps', namespace)
}

export function fetchSecrets(clusterId: number, namespace: string): Promise<ConfigEntry[]> {
  return fetchList<ConfigEntry>(clusterId, 'secrets', 'secrets', namespace)
}

/**
 * revealSecretValue reads one key of one Secret in the clear.
 *
 * It is the only call in this client that returns a secret value, and it is
 * deliberately not built on any of the helpers above: there is no list to
 * merge, no cache to consult and nothing to keep. The server needs the
 * capability *and* the cluster's own RBAC to answer, records the reveal under
 * its own audit verb before the bytes leave, and marks the response
 * `no-store` — so the only copy that outlives the request is the one the
 * operator is looking at.
 */
export async function revealSecretValue(
  clusterId: number,
  namespace: string,
  name: string,
  key: string,
): Promise<SecretValue> {
  const { data } = await http.get<SecretValue>(`/clusters/${clusterId}/resources/secret/value`, {
    params: { namespace, name, key },
    // Nothing between here and the server is allowed to answer this from a
    // copy it kept.
    headers: { 'Cache-Control': 'no-cache' },
  })
  return data
}

export function fetchCRDs(clusterId: number): Promise<CustomResourceDefinition[]> {
  return fetchList<CustomResourceDefinition>(clusterId, 'crds', 'crds')
}

export function fetchNodes(clusterId: number): Promise<ClusterNode[]> {
  return fetchList<ClusterNode>(clusterId, 'nodes', 'nodes')
}

/*
 * The cluster's own RBAC. Read like every other list — impersonated, scoped and
 * audited — which is also why a `view` grant sees exactly as much of it as
 * `kubectl get roles` would show that same identity.
 */

export function fetchRoles(clusterId: number, namespace: string): Promise<ClusterRoleEntry[]> {
  return fetchList<ClusterRoleEntry>(clusterId, 'roles', 'roles', namespace)
}

export function fetchClusterRoles(clusterId: number): Promise<ClusterRoleEntry[]> {
  return fetchList<ClusterRoleEntry>(clusterId, 'clusterroles', 'clusterroles')
}

export function fetchRoleBindings(
  clusterId: number,
  namespace: string,
): Promise<RoleBindingEntry[]> {
  return fetchList<RoleBindingEntry>(clusterId, 'rolebindings', 'rolebindings', namespace)
}

export function fetchClusterRoleBindings(clusterId: number): Promise<RoleBindingEntry[]> {
  return fetchList<RoleBindingEntry>(clusterId, 'clusterrolebindings', 'clusterrolebindings')
}

export function fetchServiceAccounts(
  clusterId: number,
  namespace: string,
): Promise<ServiceAccountEntry[]> {
  return fetchList<ServiceAccountEntry>(clusterId, 'serviceaccounts', 'serviceaccounts', namespace)
}

/**
 * Asks the cluster's authorizer about a named subject. It is a POST because a
 * SubjectAccessReview is a `create` in RBAC's eyes even though it changes
 * nothing — so a caller whose grant does not carry it is refused *by the
 * cluster*, and that refusal is the answer rather than a broken page.
 */
export async function askAccessReview(
  clusterId: number,
  question: AccessReviewQuestion,
): Promise<AccessReviewResult> {
  const { data } = await http.post<AccessReviewResult>(
    resourceURL(clusterId, 'access-review'),
    question,
  )
  return data
}

/** The verbs the server will accept, so the form cannot offer one it refuses. */
export async function fetchAccessReviewVerbs(clusterId: number): Promise<string[]> {
  const { data } = await http.get<{ verbs: string[] }>(
    resourceURL(clusterId, 'access-review/verbs'),
  )
  return data.verbs ?? []
}

/**
 * Who KubeMG impersonates for you on this cluster. It is what makes the review
 * answer the question people actually open it with — not "what may some user
 * do", but "what is my own grant worth here".
 */
export async function fetchGrantIdentity(clusterId: number): Promise<GrantIdentity> {
  const { data } = await http.get<GrantIdentity>(
    resourceURL(clusterId, 'access-review/identity'),
  )
  return data
}

/**
 * The cluster-wide events timeline. Narrowing to one object is what the pilot
 * header's alerts link into — the two components are validated server-side
 * rather than escaped, since they end up in a `fieldSelector`.
 *
 * A refusal comes back as `events_available: false` with the cluster's own
 * reason rather than as a thrown error: events are their own resource with
 * their own RBAC, and the page says so instead of failing.
 */
export async function fetchClusterEvents(
  clusterId: number,
  namespace: string,
  options: {
    type?: 'Warning' | 'Normal'
    kind?: string
    name?: string
    /**
     * The preset id, resolved against the *server's* clock like every other
     * ranged surface — the browser never computes the boundary, so "the last
     * fifteen minutes" names the same instant here as in the audit trail.
     */
    range?: TimeRangeId
  } = {},
): Promise<EventTimeline> {
  const { data } = await http.get<EventTimeline>(resourceURL(clusterId, 'events'), {
    params: {
      ...scopeParams(namespace),
      ...(options.type ? { type: options.type } : {}),
      ...(options.kind ? { kind: options.kind } : {}),
      ...(options.name ? { name: options.name } : {}),
      ...(options.range ? { range: options.range } : {}),
    },
  })
  return {
    ...data,
    groups: data.groups ?? [],
    events_available: data.events_available !== false,
    total_groups: data.total_groups ?? 0,
  }
}

/**
 * fetchCustomResources reads a list served by one of the cluster's own CRDs. The
 * API is named rather than picked from a table — that is the whole point, since
 * which CRDs exist is discovered per cluster — but the backend builds the path
 * from the three components rather than taking one, and the read is impersonated
 * and audited like every other. A CRD uninstalled since the sidebar was built
 * comes back unavailable rather than as a failure.
 */
export function fetchCustomResources(
  clusterId: number,
  ref: CustomResourceRef,
  namespace: string,
): Promise<OptionalList<CustomResource>> {
  const scope =
    ref.scope === 'cluster' ? { scope: 'cluster' } : scopeParams(namespace)
  return http
    .get<Record<string, unknown>>(resourceURL(clusterId, 'custom'), {
      params: { group: ref.group, version: ref.version, plural: ref.plural, ...scope },
    })
    .then(({ data }) => ({
      items: (data.items as CustomResource[] | undefined) ?? [],
      available: data.available !== false,
      reason: data.reason as string | undefined,
    }))
}

/*
 * Helm releases. Helm keeps a release as a labelled Secret and nothing else, so
 * these are the same impersonated reads as everything above — the cluster's RBAC
 * decides, and a grant that may not read Secrets is refused here, which is the
 * right answer rather than a bug.
 *
 * A release Helm wrote carries its whole chart — templates, files, subcharts —
 * which is what lets a values write, an upgrade and a rollback all render and
 * apply here with nothing configured and nothing reachable. The one case that
 * cannot render is a release whose stored Secret was written by something that
 * stripped the chart out of it; see `HelmWriteResult.warning`.
 */

export function fetchHelmReleases(clusterId: number, namespace: string): Promise<HelmRelease[]> {
  return fetchList<HelmRelease>(clusterId, 'helm/releases', 'releases', namespace)
}

/** helmValuesURL addresses one release's values. */
function helmValuesURL(clusterId: number, name: string): string {
  return `${resourceURL(clusterId, 'helm/releases')}/${encodeURIComponent(name)}/values`
}

export async function fetchHelmValues(
  clusterId: number,
  name: string,
  namespace: string,
): Promise<HelmValues> {
  const { data } = await http.get<HelmValues>(helmValuesURL(clusterId, name), {
    params: { namespace },
  })
  return data
}

/**
 * updateHelmValues appends a Helm revision carrying the new values, renders the
 * release's own chart against them and applies the difference — the same write
 * an upgrade performs, with the chart already on the release rather than named
 * by the caller. `HelmWriteResult.objects` is the per-object report; a release
 * that cannot be rendered falls back to a values-only write and says so through
 * `warning` instead.
 */
export async function updateHelmValues(
  clusterId: number,
  name: string,
  namespace: string,
  yaml: string,
): Promise<HelmWriteResult> {
  const { data } = await http.put<HelmWriteResult>(
    helmValuesURL(clusterId, name),
    { yaml },
    { params: { namespace } },
  )
  return data
}

/** helmReleaseURL addresses one release, for the calls below its name. */
function helmReleaseURL(clusterId: number, name: string): string {
  return `${resourceURL(clusterId, 'helm/releases')}/${encodeURIComponent(name)}`
}

/** fetchHelmHistory reads every revision Helm has stored for one release. */
export async function fetchHelmHistory(
  clusterId: number,
  name: string,
  namespace: string,
): Promise<HelmHistory> {
  const { data } = await http.get<HelmHistory>(`${helmReleaseURL(clusterId, name)}/history`, {
    params: { namespace },
  })
  return data
}

/**
 * rollbackHelmRelease is `helm rollback`: the target revision's manifest is
 * applied back to the cluster — the current revision's manifest is what is
 * diffed away, in the same three-way merge an upgrade performs — and the
 * result is recorded as a new revision carrying the target's chart, values and
 * manifest. `HelmWriteResult.objects` is the same per-object report an upgrade
 * answers with.
 */
export async function rollbackHelmRelease(
  clusterId: number,
  name: string,
  namespace: string,
  revision: number,
): Promise<HelmWriteResult> {
  const { data } = await http.post<HelmWriteResult>(
    `${helmReleaseURL(clusterId, name)}/rollback`,
    { revision },
    { params: { namespace } },
  )
  return data
}

/**
 * uninstallHelmRelease removes a release and the objects it installed.
 *
 * The set is the release's own recorded manifest — never something the browser
 * names — deleted in reverse of install order, one impersonated call each. The
 * release's Secrets go last and only if everything else went, so a partial
 * failure leaves a release that still describes what is there rather than an
 * orphaned set of objects nothing accounts for.
 */
export async function uninstallHelmRelease(
  clusterId: number,
  name: string,
  namespace: string,
): Promise<HelmUninstallResult> {
  const { data } = await http.delete<HelmUninstallResult>(helmReleaseURL(clusterId, name), {
    params: { namespace },
  })
  return data
}

/** What an install submits: the chart, addressed at a repository's catalogue,
    the release identity, and the values to render it with. */
export interface HelmInstallInput {
  repository: string
  chart: string
  version: string
  name: string
  namespace: string
  yaml: string
  /** Helm's --create-namespace: created first, never recorded on the release. */
  create_namespace?: boolean
}

/**
 * installHelmRelease renders a chart from a repository's catalogue and writes
 * every object it produces into the cluster, one impersonated call per object —
 * the same tunnel and the same audit trail as every other write here, so a
 * `view` grant installs nothing and a namespace-scoped grant is refused before
 * the first object rather than partway through.
 */
export async function installHelmRelease(
  clusterId: number,
  input: HelmInstallInput,
): Promise<HelmWriteResult> {
  const { data } = await http.post<HelmWriteResult>(resourceURL(clusterId, 'helm/releases'), input)
  return data
}

/** What an upgrade submits. Every chart field is optional: omitting them all
    re-renders the installed chart with `yaml`, which is what a values-only
    change wants. `reuseValues` renders with the current revision's values
    rather than `yaml` — the shape a chart version bump wants. */
export interface HelmUpgradeInput {
  repository?: string
  chart?: string
  version?: string
  yaml?: string
  reuseValues?: boolean
}

/** upgradeHelmRelease re-renders an installed release — from a named chart
    version, or from the chart already on the release — and applies the
    difference the same way an install does. */
export async function upgradeHelmRelease(
  clusterId: number,
  name: string,
  namespace: string,
  input: HelmUpgradeInput,
): Promise<HelmWriteResult> {
  const { data } = await http.post<HelmWriteResult>(
    `${helmReleaseURL(clusterId, name)}/upgrade`,
    {
      repository: input.repository,
      chart: input.chart,
      version: input.version,
      yaml: input.yaml,
      reuse_values: input.reuseValues,
    },
    { params: { namespace } },
  )
  return data
}

/*
 * Where charts may be installed from — server-wide, not per-cluster, since what
 * this installation may reach out to and download templates from is a fact
 * about the installation rather than about any one cluster. Reading the
 * catalogue is open to anyone signed in; writing a repository is admin-only.
 */

export async function fetchHelmRepositories(): Promise<HelmRepositoryList> {
  const { data } = await http.get<HelmRepositoryList>('/helm/repositories')
  return data
}

/** fetchHelmCharts searches one repository's catalogue. `query` narrows by
    name; an unset `limit` gets the server's default page. */
export async function fetchHelmCharts(
  repository: string,
  query?: string,
  limit?: number,
): Promise<HelmChartList> {
  const { data } = await http.get<HelmChartList>(
    `/helm/repositories/${encodeURIComponent(repository)}/charts`,
    { params: { ...(query ? { q: query } : {}), ...(limit ? { limit } : {}) } },
  )
  return data
}

/**
 * putHelmRepository declares a repository, or edits one — the name is the
 * address, so renaming one means deleting it and adding another. `warning`
 * comes back when the row was stored but its catalogue could not be read, which
 * is still a 200: the row is exactly what the operator asked for.
 */
export async function putHelmRepository(
  name: string,
  input: HelmRepositoryInput,
): Promise<{ repository: HelmRepository; warning?: string }> {
  const { data } = await http.put<{ repository: HelmRepository; warning?: string }>(
    `/helm/repositories/${encodeURIComponent(name)}`,
    input,
  )
  return data
}

export async function deleteHelmRepository(name: string): Promise<void> {
  await http.delete(`/helm/repositories/${encodeURIComponent(name)}`)
}

/** syncHelmRepository re-reads one repository now, rather than waiting out the
    scheduled sync — what an operator presses after fixing a proxy. */
export async function syncHelmRepository(
  name: string,
): Promise<{ repository: HelmRepository; warning?: string }> {
  const { data } = await http.post<{ repository: HelmRepository; warning?: string }>(
    `/helm/repositories/${encodeURIComponent(name)}/sync`,
  )
  return data
}

/*
 * Application templates. Listed to everyone signed in, written by an admin —
 * the same split as the Helm catalogue above, for the same reason: reading a
 * list of what could be created cannot itself be a privileged act, but adding
 * to it is a decision about what the whole fleet is offered.
 */

export async function listAppTemplates(): Promise<AppTemplate[]> {
  const { data } = await http.get<{ templates: AppTemplate[] }>('/app-templates')
  return data.templates ?? []
}

export async function getAppTemplate(name: string): Promise<AppTemplate> {
  const { data } = await http.get<{ template: AppTemplate }>(
    `/app-templates/${encodeURIComponent(name)}`,
  )
  return data.template
}

/** putAppTemplate declares a template, or edits one — the name is the address,
    so renaming one means writing a new template under the new name. Returns
    201 on the wire when the name did not exist yet; the body is the same
    either way. */
export async function putAppTemplate(name: string, input: AppTemplateInput): Promise<AppTemplate> {
  const { data } = await http.put<{ template: AppTemplate }>(
    `/app-templates/${encodeURIComponent(name)}`,
    input,
  )
  return data.template
}

export async function deleteAppTemplate(name: string): Promise<void> {
  await http.delete(`/app-templates/${encodeURIComponent(name)}`)
}

/** renderAppTemplate fills a template's parameters and answers with the
    manifests it produces — nothing is created yet. `values` carries every
    declared parameter as a string, `number` included: the substitution is
    textual, so the type only ever chose the input control. */
export async function renderAppTemplate(
  name: string,
  values: Record<string, string>,
): Promise<AppTemplateRenderResult> {
  const { data } = await http.post<AppTemplateRenderResult>(
    `/app-templates/${encodeURIComponent(name)}/render`,
    { values },
  )
  return data
}

/** draftAppTemplate turns one object's manifest into a suggested template: the
    cluster's own bookkeeping stripped, and a parameter set guessed from what
    looks like a name, an image or a replica count. Nothing is stored until the
    result — edited or not — is written with `putAppTemplate`. */
export async function draftAppTemplate(yaml: string): Promise<AppTemplateDraft> {
  const { data } = await http.post<AppTemplateDraft>('/app-templates/draft', { yaml })
  return data
}

/*
 * One object as YAML. Both calls address the object by the same key the Explore
 * sidebar uses, so the browser never names an API path — the backend builds it
 * from a fixed table, and the write goes down the impersonated tunnel like every
 * other call.
 */

/**
 * fetchResourceDescribe reads one object plus the events the cluster recorded
 * against it. It addresses the object by the same key as the manifest calls, so
 * the browser still never names an API path.
 */
export async function fetchResourceDescribe(
  clusterId: number,
  kind: ResourceKey,
  name: string,
  namespace?: string,
): Promise<ResourceDescribeResult> {
  const { data } = await http.get<ResourceDescribeResult>(resourceURL(clusterId, 'describe'), {
    params: { kind, name, namespace: namespace || undefined },
  })
  return data
}

export async function fetchResourceYaml(
  clusterId: number,
  kind: ResourceKey,
  name: string,
  namespace?: string,
): Promise<ResourceManifest> {
  const { data } = await http.get<ResourceManifest>(resourceURL(clusterId, 'object'), {
    params: { kind, name, namespace: namespace || undefined },
  })
  return data
}

export async function updateResourceYaml(
  clusterId: number,
  kind: ResourceKey,
  name: string,
  namespace: string | undefined,
  yaml: string,
): Promise<ResourceManifest> {
  const { data } = await http.put<ResourceManifest>(
    resourceURL(clusterId, 'object'),
    { yaml },
    { params: { kind, name, namespace: namespace || undefined } },
  )
  return data
}

/**
 * createResourceObject posts a manifest to the collection its kind is served
 * by — `kubectl create -f`, addressed by the same sidebar key as every other
 * resource call, so the browser still never names an API path. There is no
 * name in the address because there is no object yet: the manifest declares it,
 * or carries a `generateName` and lets the cluster decide.
 *
 * The namespace *is* in the address, and is the only place it belongs: it is
 * checked against the caller's grant exactly as a read's is, and a manifest that
 * names a different one is refused rather than quietly redirected.
 */
export async function createResourceObject(
  clusterId: number,
  kind: ResourceKey,
  namespace: string | undefined,
  yaml: string,
): Promise<ResourceManifest> {
  const { data } = await http.post<ResourceManifest>(
    resourceURL(clusterId, 'object'),
    { yaml },
    { params: { kind, namespace: namespace || undefined } },
  )
  return data
}

/**
 * previewResourceObjectDiff answers what a manifest would change against the
 * cluster's current object, without writing anything. It is a fresh read
 * every time — not the object the editor opened on — because the confirmation
 * step it powers is asking about the cluster as it stands right now, not as
 * it stood when the tab was opened.
 */
export async function previewResourceObjectDiff(
  clusterId: number,
  kind: ResourceKey,
  name: string,
  namespace: string | undefined,
  yaml: string,
): Promise<ManifestDiff> {
  const { data } = await http.post<ManifestDiff>(
    `${resourceURL(clusterId, 'object')}/diff`,
    { yaml },
    { params: { kind, name, namespace: namespace || undefined } },
  )
  return data
}

/*
 * The two workload writes that are not worth opening a manifest for. They name
 * the object the same way every other resource call does — by the sidebar's own
 * key — so the browser still never names an API path, and the backend still
 * builds one from its fixed table.
 */

/**
 * scaleWorkload sets a replica count. Zero is a real answer: it is how a
 * workload is stopped without being deleted.
 */
export async function scaleWorkload(
  clusterId: number,
  kind: ResourceKey,
  name: string,
  namespace: string | undefined,
  replicas: number,
): Promise<WorkloadActionResult> {
  const { data } = await http.post<WorkloadActionResult>(resourceURL(clusterId, 'scale'), {
    kind,
    name,
    namespace,
    replicas,
  })
  return data
}

/**
 * suspendWorkload turns a CronJob's schedule off, or back on. It is the one
 * control a CronJob has: it owns Jobs rather than pods, so there is nothing to
 * scale and nothing to roll, and deleting it to stop tonight's run would lose
 * the object.
 */
export async function suspendWorkload(
  clusterId: number,
  kind: ResourceKey,
  name: string,
  namespace: string | undefined,
  suspend: boolean,
): Promise<WorkloadActionResult> {
  const { data } = await http.post<WorkloadActionResult>(resourceURL(clusterId, 'suspend'), {
    kind,
    name,
    namespace,
    suspend,
  })
  return data
}

/**
 * setNodeSchedulable cordons or uncordons a node — `spec.unschedulable`,
 * written back through the same read-modify-write shape as scale/restart/
 * suspend. A node is cluster-scoped, so it takes no namespace, and it is
 * addressed by name alone rather than through the sidebar's kind key because
 * there is only ever one kind this can mean.
 */
export async function setNodeSchedulable(
  clusterId: number,
  name: string,
  unschedulable: boolean,
): Promise<NodeSchedulableResult> {
  const { data } = await http.post<NodeSchedulableResult>(resourceURL(clusterId, 'node/schedulable'), {
    name,
    unschedulable,
  })
  return data
}

/**
 * debugPodContainer writes an ephemeral container onto a pod, sharing the
 * named existing container's process namespace — `kubectl debug`'s trick for
 * the pod that has no shell of its own to exec into. The same read-modify-write
 * shape as scale/restart/suspend/cordon: a stale read answers with the
 * cluster's own 409 rather than a blind overwrite.
 *
 * The container it creates cannot be removed afterwards — the API server has
 * no delete for an ephemeral container — which is why the console discloses
 * that before this is ever called rather than after.
 */
export async function debugPodContainer(
  clusterId: number,
  pod: string,
  namespace: string,
  container: string,
): Promise<DebugContainerResult> {
  const { data } = await http.post<DebugContainerResult>(resourceURL(clusterId, 'pods/debug'), {
    pod,
    namespace,
    container,
  })
  return data
}

/** fetchPodOperations asks which in-place pod changes this cluster serves. */
export async function fetchPodOperations(clusterId: number): Promise<PodOperations> {
  const { data } = await http.get<PodOperations>(resourceURL(clusterId, 'pod-operations'))
  return data
}

/**
 * resizePod changes one container's CPU and memory on a running pod. Only the
 * quantities named are written; the answer says the node was asked, and the
 * pod's own `resize` says what came of it.
 */
export async function resizePod(
  clusterId: number,
  pod: string,
  namespace: string,
  container: string,
  quantities: Partial<ResizeForm>,
): Promise<PodResizeResult> {
  const { data } = await http.post<PodResizeResult>(resourceURL(clusterId, 'pods/resize'), {
    pod,
    namespace,
    container,
    ...quantities,
  })
  return data
}

/** addPodContainer adds one container to a running pod, without restarting it. */
export async function addPodContainer(
  clusterId: number,
  pod: string,
  namespace: string,
  draft: PodContainerDraft,
): Promise<PodContainerResult> {
  const { data } = await http.post<PodContainerResult>(resourceURL(clusterId, 'pods/containers'), {
    pod,
    namespace,
    ...draft,
  })
  return data
}

/** removePodContainer stops one container and takes it off a running pod. */
export async function removePodContainer(
  clusterId: number,
  pod: string,
  namespace: string,
  container: string,
): Promise<PodContainerResult> {
  const { data } = await http.delete<PodContainerResult>(
    resourceURL(
      clusterId,
      `pods/${encodeURIComponent(pod)}/containers/${encodeURIComponent(container)}`,
    ),
    { params: { namespace } },
  )
  return data
}

/**
 * deleteResourceObject removes one object. It is addressed exactly like reading
 * or writing that object — the sidebar's own kind key, a name, a namespace — and
 * there is no bulk route on purpose: a selection of eight is eight calls, so
 * each one is its own audit record and a partial failure is a real answer rather
 * than a shape a single call would have to invent.
 */
export async function deleteResourceObject(
  clusterId: number,
  kind: ResourceKey,
  name: string,
  namespace: string | undefined,
): Promise<DeleteResult> {
  const { data } = await http.delete<DeleteResult>(resourceURL(clusterId, 'object'), {
    params: { kind, name, namespace: namespace || undefined },
  })
  return data
}

/**
 * restartWorkload rolls a workload's pods by stamping its pod template, the same
 * way `kubectl rollout restart` does. Nothing about the workload's spec changes.
 */
export async function restartWorkload(
  clusterId: number,
  kind: ResourceKey,
  name: string,
  namespace: string | undefined,
): Promise<WorkloadActionResult> {
  const { data } = await http.post<WorkloadActionResult>(resourceURL(clusterId, 'restart'), {
    kind,
    name,
    namespace,
  })
  return data
}

/**
 * fetchWorkloadHistory reads every revision the cluster still has for one
 * workload — `kubectl rollout history`, addressed by the same sidebar key as
 * every other resource call.
 */
export async function fetchWorkloadHistory(
  clusterId: number,
  kind: ResourceKey,
  name: string,
  namespace: string,
): Promise<WorkloadHistory> {
  const { data } = await http.get<WorkloadHistory>(resourceURL(clusterId, 'workload/history'), {
    params: { kind, name, namespace },
  })
  return data
}

/**
 * rollbackWorkload writes an earlier revision's pod template back onto the
 * live object, with its `resourceVersion` — the controller performs the
 * rollout from there, exactly as `kubectl rollout undo` leaves it to.
 */
export async function rollbackWorkload(
  clusterId: number,
  kind: ResourceKey,
  name: string,
  namespace: string,
  revision: number,
): Promise<WorkloadRollbackResult> {
  const { data } = await http.post<WorkloadRollbackResult>(resourceURL(clusterId, 'workload/rollback'), {
    kind,
    name,
    namespace,
    revision,
  })
  return data
}

/**
 * The pods a workload owns. The browser never sends a label selector — it names
 * the workload the same way every other resource call does, and the backend
 * derives the selector from the object.
 */
export async function fetchWorkloadPods(
  clusterId: number,
  kind: ResourceKey,
  name: string,
  namespace: string,
): Promise<WorkloadPods> {
  const { data } = await http.get<WorkloadPods>(resourceURL(clusterId, 'workload/pods'), {
    params: { kind, name, namespace },
  })
  return {
    pods: data.pods ?? [],
    namespace: data.namespace ?? namespace,
    kind: data.kind ?? '',
    selector: data.selector ?? '',
    containers: data.containers ?? [],
    truncated: data.truncated ?? false,
  }
}

export async function fetchPodLogs(
  clusterId: number,
  namespace: string,
  pod: string,
  container: string,
  tail = 200,
): Promise<string> {
  const { data } = await http.get<{ log: string }>(
    `/clusters/${clusterId}/resources/pods/${encodeURIComponent(pod)}/logs`,
    { params: { namespace, container: container || undefined, tail } },
  )
  return data.log ?? ''
}

/*
 * Live utilisation. A cluster without metrics-server is not an error case: the
 * response says it does not serve the Metrics API and the UI says so too, so
 * these never reject for a missing add-on.
 */

export async function fetchNodeMetrics(clusterId: number): Promise<NodeMetrics> {
  const { data } = await http.get<NodeMetrics>(`/clusters/${clusterId}/metrics/nodes`)
  return {
    available: data.available ?? false,
    reason: data.reason,
    nodes: data.nodes ?? [],
    summary: data.summary ?? EMPTY_USAGE,
  }
}

/**
 * Usage for a whole list, read with the same scope the pod list itself was read
 * with so the two line up row for row. A grant that cannot read metrics.k8s.io
 * is refused here and nowhere else, which is why the caller treats this as an
 * annotation on the list rather than as part of loading it.
 */
export async function fetchPodListMetrics(
  clusterId: number,
  namespace: string,
): Promise<PodListMetrics> {
  const { data } = await http.get<PodListMetrics>(`/clusters/${clusterId}/metrics/pods`, {
    params: scopeParams(namespace),
  })
  return { available: data.available ?? false, reason: data.reason, pods: data.pods ?? [] }
}

export async function fetchPodMetrics(
  clusterId: number,
  namespace: string,
  pod: string,
): Promise<PodMetrics> {
  const { data } = await http.get<PodMetrics>(
    `/clusters/${clusterId}/metrics/pods/${encodeURIComponent(pod)}`,
    { params: { namespace } },
  )
  return { available: data.available ?? false, reason: data.reason, pod: data.pod ?? null }
}

const EMPTY_USAGE = {
  nodes: 0,
  cpu_millicores: 0,
  cpu_capacity_millicores: 0,
  cpu_percent: 0,
  memory_bytes: 0,
  memory_capacity_bytes: 0,
  memory_percent: 0,
}

/**
 * Allocation against capacity, per node. Unlike the metrics reads above this
 * one is whole without metrics-server — `available` marks the missing live
 * column, not a missing answer — so a failure here is a real failure.
 */
export async function fetchClusterCapacity(clusterId: number): Promise<ClusterCapacity> {
  const { data } = await http.get<Partial<ClusterCapacity>>(`/clusters/${clusterId}/metrics/capacity`)
  return completeCapacity(data)
}

/**
 * What the cluster reserves and does not use, over a window. Like capacity it
 * is whole without history — `workloads_available` marks the missing reading,
 * and volumes and load balancers are answered anyway.
 */
export async function fetchClusterWaste(clusterId: number, span: WasteSpan): Promise<ClusterWaste> {
  const { data } = await http.get<Partial<ClusterWaste>>(`/clusters/${clusterId}/metrics/waste`, {
    params: { window: span },
  })
  return completeWaste(data)
}

/**
 * Which objects have drifted from what Argo CD or Flux declares, from the
 * controllers' own records. A controller that is not installed is reported in
 * `tools`, not as a failure.
 */
export async function fetchGitopsState(clusterId: number): Promise<GitopsState> {
  const { data } = await http.get<Partial<GitopsState>>(`/clusters/${clusterId}/gitops/applications`)
  return completeGitopsState(data)
}

/** The record tracking one object, found from the object's own metadata. */
export async function fetchGitopsObject(
  clusterId: number,
  kind: string,
  name: string,
  namespace?: string,
): Promise<GitopsObject> {
  const { data } = await http.get<Partial<GitopsObject>>(`/clusters/${clusterId}/gitops/object`, {
    params: { kind, name, namespace },
  })
  return completeGitopsObject(data)
}

/** One Argo CD-tracked object's live state against its desired state. */
export async function fetchGitopsDiff(
  clusterId: number,
  kind: string,
  name: string,
  namespace?: string,
): Promise<GitopsDiff> {
  const { data } = await http.get<Partial<GitopsDiff>>(`/clusters/${clusterId}/gitops/diff`, {
    params: { kind, name, namespace },
  })
  return completeGitopsDiff(data)
}

/** Set a cluster's unit prices (admin). */
export async function putClusterCostRates(clusterId: number, rates: CostRates): Promise<CostRates> {
  const { data } = await http.put<{ rates: CostRates }>(`/clusters/${clusterId}/cost-rates`, rates)
  return data.rates
}

/**
 * A cluster's vulnerability alerts (admin). The read is stored state only and
 * never asks the cluster; `detect` is the live look, and a connect detects again
 * on the server before it stores anything.
 */
/** A cluster's findings. 404 for anyone outside the audience — the caller asks only when it may. */
export async function fetchVulnFindings(clusterId: number): Promise<VulnFindings> {
  const { data } = await http.get<VulnFindings>(`/clusters/${clusterId}/vulnerabilities`)
  return data
}

/** One workload's reports, read live through the tunnel. */
export async function fetchVulnWorkload(
  clusterId: number,
  kind: string,
  namespace: string,
  name: string,
): Promise<VulnWorkloadDetail> {
  const { data } = await http.get<VulnWorkloadDetail>(`/clusters/${clusterId}/vulnerabilities/workload`, {
    params: { kind, namespace, name },
  })
  return data
}

export interface VulnAcceptInput {
  kind: string
  namespace: string
  name: string
  cve: string
  reason: string
  expires_at?: string
}

/** Accept one finding on one workload as a risk. */
export async function acceptVulnRisk(
  clusterId: number,
  input: VulnAcceptInput,
): Promise<{ acceptance: VulnAcceptance; message: string }> {
  const { data } = await http.post<{ acceptance: VulnAcceptance; message: string }>(
    `/clusters/${clusterId}/vulnerabilities/acceptances`,
    input,
  )
  return data
}

/** Withdraw an accepted risk, so the finding counts again. */
export async function withdrawVulnRisk(
  clusterId: number,
  target: { kind: string; namespace: string; name: string; cve: string },
): Promise<{ message: string }> {
  const { data } = await http.delete<{ message: string }>(`/clusters/${clusterId}/vulnerabilities/acceptances`, {
    params: target,
  })
  return data
}

export async function fetchVulnAcceptances(clusterId: number): Promise<VulnAcceptance[]> {
  const { data } = await http.get<{ acceptances: VulnAcceptance[] }>(
    `/clusters/${clusterId}/vulnerabilities/acceptances`,
  )
  return data.acceptances
}

/** The KEV and EPSS lists: admin-only, server-wide. */
export async function fetchVulnIntel(): Promise<VulnIntel> {
  const { data } = await http.get<VulnIntel>('/vulnerabilities/intel')
  return data
}

export async function putVulnIntel(kind: VulnIntelKind, enabled: boolean, url: string): Promise<VulnIntel> {
  const { data } = await http.put<VulnIntel>(`/vulnerabilities/intel/${kind}`, { enabled, url })
  return data
}

export async function syncVulnIntel(kind: VulnIntelKind): Promise<VulnIntel> {
  const { data } = await http.post<VulnIntel>(`/vulnerabilities/intel/${kind}/sync`)
  return data
}

/** Replace a list from a file - the air-gapped path. Sent as the raw bytes. */
export async function uploadVulnIntel(kind: VulnIntelKind, file: File): Promise<VulnIntel> {
  const { data } = await http.post<VulnIntel>(`/vulnerabilities/intel/${kind}/upload`, file, {
    headers: { 'Content-Type': 'application/octet-stream' },
  })
  return data
}

/** Per-cluster counts for every cluster the caller may see findings on. */
export async function fetchVulnClusterCounts(): Promise<VulnClusterCounts[]> {
  const { data } = await http.get<{ clusters: VulnClusterCounts[] }>('/vulnerabilities/clusters')
  return data.clusters
}

export async function fetchVulnScanning(
  clusterId: number,
): Promise<{ scanning: VulnScanning | null; recommendation: VulnRecommendation }> {
  const { data } = await http.get<{ scanning: VulnScanning | null; recommendation: VulnRecommendation }>(
    `/clusters/${clusterId}/vulnerability-scanning`,
  )
  return data
}

export async function detectVulnScanning(clusterId: number): Promise<VulnDetection> {
  const { data } = await http.get<{ detection: VulnDetection }>(
    `/clusters/${clusterId}/vulnerability-scanning/detect`,
  )
  return data.detection
}

export async function putVulnScanning(
  clusterId: number,
  input: { provider: string; enabled: boolean },
): Promise<{ scanning: VulnScanning; detection: VulnDetection }> {
  const { data } = await http.put<{ scanning: VulnScanning; detection: VulnDetection }>(
    `/clusters/${clusterId}/vulnerability-scanning`,
    input,
  )
  return data
}

export async function checkVulnScanning(
  clusterId: number,
): Promise<{ scanning: VulnScanning; detection: VulnDetection }> {
  const { data } = await http.post<{ scanning: VulnScanning; detection: VulnDetection }>(
    `/clusters/${clusterId}/vulnerability-scanning/check`,
  )
  return data
}

export async function deleteVulnScanning(clusterId: number): Promise<void> {
  await http.delete(`/clusters/${clusterId}/vulnerability-scanning`)
}

/** Remove a cluster's unit prices (admin). */
export async function deleteClusterCostRates(clusterId: number): Promise<void> {
  await http.delete(`/clusters/${clusterId}/cost-rates`)
}

/**
 * proxyURL builds an absolute URL onto a cluster's kubectl proxy. Streaming
 * calls (logs -f, watch, exec) bypass axios and go straight to fetch or a
 * WebSocket, so they need the URL and the token in hand.
 */
export function proxyURL(clusterId: number, path: string, protocol: 'http' | 'ws' = 'http'): string {
  // fetch and WebSocket both need an absolute URL, so a same-origin baseURL is
  // resolved against the page — which is also what makes wss: follow https:.
  const origin = apiOrigin || window.location.origin
  const base = `${origin}/api/v1/clusters/${clusterId}/proxy${path.startsWith('/') ? path : `/${path}`}`
  if (protocol === 'ws') {
    return base.replace(/^http/, 'ws')
  }
  return base
}

/*
 * The browser shell: KubeMG's own pod on the cluster, with kubectl in it and
 * the caller's proxy kubeconfig written inside.
 *
 * Reading is cheap and idempotent; starting is neither, which is why it is a
 * POST that the page repeats rather than a create that fails when the pod is
 * already there. The server answers the same shape every time — the pod's state
 * — so a console that keeps asking eventually gets `ready`, whether the image
 * was already on the node or is still pulling.
 */
export async function fetchShell(clusterId: number): Promise<ShellState> {
  const { data } = await http.get<ShellState>(`/clusters/${clusterId}/shell`)
  return data
}

export async function startShell(clusterId: number): Promise<ShellState> {
  const { data } = await http.post<ShellState>(`/clusters/${clusterId}/shell`)
  return data
}

export async function stopShell(clusterId: number): Promise<{ message: string }> {
  const { data } = await http.delete<{ message: string }>(`/clusters/${clusterId}/shell`)
  return data
}

/**
 * mintWSTicket exchanges the session token already held for a short-lived,
 * single-use ticket to open a WebSocket with.
 *
 * A browser cannot set a header when it opens a WebSocket, so the terminal and
 * the browser shell have to put a credential on the query string instead. This
 * call happens over an ordinary, header-authenticated request first, so the
 * value that actually rides in the WebSocket's URL — and from there into any
 * proxy's access log — is a ticket good for one redemption in the next few
 * seconds, never the session token itself.
 */
export async function mintWSTicket(): Promise<string> {
  const { data } = await http.post<{ ticket: string }>('/auth/ws-ticket')
  return data.ticket
}

/** shellSocketURL is the terminal's WebSocket, carrying a one-time ticket in
    the query string in place of the session token — see mintWSTicket. */
export async function shellSocketURL(clusterId: number): Promise<string> {
  const origin = apiOrigin || window.location.origin
  const ticket = await mintWSTicket()
  const query = new URLSearchParams({ access_token: ticket })
  return `${origin}/api/v1/clusters/${clusterId}/shell/attach?${query}`.replace(/^http/, 'ws')
}

export async function generateKubeconfig(
  clusterId: number,
  ttlSeconds: number,
  namespace: string,
  readOnly = false,
): Promise<Kubeconfig> {
  const { data } = await http.post<Kubeconfig>(`/clusters/${clusterId}/kubeconfig/generate`, {
    ttl_seconds: ttlSeconds,
    namespace: namespace || undefined,
    read_only: readOnly || undefined,
  })
  return data
}

/** Which release this is, for the footer. Read once per session and held: the
    version of a running process does not change under it, so a hook that
    re-read it on every mount would be a request per navigation for an answer
    that cannot have moved. */
let versionRead: Promise<ServerVersion> | null = null

export function fetchServerVersion(): Promise<ServerVersion> {
  versionRead ??= http
    .get<ServerVersion>('/version')
    .then((response) => response.data)
    .catch((error: unknown) => {
      // A failed read must not be the answer forever — the next mount asks
      // again, which is what makes signing in after a cold console work.
      versionRead = null
      throw error
    })
  return versionRead
}

/** The window a kubeconfig may be issued for. Not cached: it is read once when
    the sheet opens, and an admin who has just raised the ceiling should see it. */
export async function fetchKubeconfigPolicy(): Promise<KubeconfigPolicy> {
  const { data } = await http.get<KubeconfigPolicy>('/kubeconfig/policy')
  return data
}

export async function fetchSettings(): Promise<SettingsResponse> {
  const { data } = await http.get<SettingsResponse>('/settings')
  return { ...data, warnings: data.warnings ?? [] }
}

export async function updateSettings(patch: SettingsPatch): Promise<SettingsResponse> {
  const { data } = await http.put<SettingsResponse>('/settings', patch)
  return { ...data, warnings: data.warnings ?? [] }
}

/** fetchBranding reads the console's own identity. It is the one read here that
    works with no session: the sign-in page draws the banner, which is the whole
    point of having one. */
export async function fetchBranding(): Promise<Branding> {
  const { data } = await http.get<Branding>('/branding')
  return data ?? {}
}

export async function updateBranding(patch: Branding): Promise<Branding> {
  const { data } = await http.put<Branding>('/branding', patch)
  return data ?? {}
}

/** What this install was started with. Read-only, because every value in it was
    settled at boot from an environment no request can rewrite — the settings
    pages next to it are where the writable ones live. */
export async function fetchDeploymentPosture(): Promise<DeploymentPosture> {
  const { data } = await http.get<DeploymentPosture>('/settings/deployment')
  return { checks: data?.checks ?? [], attention: data?.attention ?? 0 }
}

/* --------------------------------------------------------------- setup --- */

/** Whether this server still needs first-run setup.
 *
 * Called before there is a session, so a failure has to mean something: it
 * resolves to "already set up". That is the safe direction — the wizard
 * overrides the whole console, and a server that cannot be reached must not
 * drop an established install back into it. */
export async function fetchSetupState(): Promise<SetupState> {
  try {
    const { data } = await http.get<SetupState>('/setup/state')
    return { required: Boolean(data?.required) }
  } catch {
    return { required: false }
  }
}

export async function fetchSetupPreflight(): Promise<SetupPreflight> {
  const { data } = await http.get<SetupPreflight>('/setup/preflight')
  return {
    admin_password_pristine: Boolean(data?.admin_password_pristine),
    checks: data?.checks ?? [],
    warnings: data?.warnings ?? [],
  }
}

export async function completeSetup(): Promise<SetupState> {
  const { data } = await http.post<SetupState>('/setup/complete')
  return { required: Boolean(data?.required) }
}

/* -------------------------------------------------------------- alarms --- */

export async function fetchAlarmChannels(): Promise<AlarmChannelList> {
  const { data } = await http.get<AlarmChannelList>('/alarms/channels')
  return { channels: data.channels ?? [], kinds: data.kinds ?? [] }
}

export async function createAlarmChannel(input: AlarmChannelInput): Promise<AlarmChannel> {
  const { data } = await http.post<AlarmChannel>('/alarms/channels', input)
  return data
}

export async function updateAlarmChannel(
  id: number,
  input: AlarmChannelInput,
): Promise<AlarmChannel> {
  const { data } = await http.put<AlarmChannel>(`/alarms/channels/${id}`, input)
  return data
}

export async function deleteAlarmChannel(id: number): Promise<void> {
  await http.delete(`/alarms/channels/${id}`)
}

/** testAlarmChannel asks whether the endpoint accepts KubeMG's payload. A
    refusal comes back as `ok: false` with the endpoint's own words rather than
    as a thrown error — the operator asked a question and that is the answer. */
export async function testAlarmChannel(id: number): Promise<AlarmChannelTest> {
  const { data } = await http.post<AlarmChannelTest>(`/alarms/channels/${id}/test`)
  return data
}

export async function fetchAlarmRules(): Promise<AlarmRuleList> {
  const { data } = await http.get<AlarmRuleList>('/alarms/rules')
  return {
    rules: data.rules ?? [],
    triggers: data.triggers ?? [],
    severities: data.severities ?? [],
    suggested_reasons: data.suggested_reasons ?? [],
    cluster_events_available: data.cluster_events_available ?? false,
    gitops_tools: data.gitops_tools,
    dispatcher_running: data.dispatcher_running ?? false,
  }
}

export async function createAlarmRule(input: AlarmRuleInput): Promise<AlarmRule> {
  const { data } = await http.post<AlarmRule>('/alarms/rules', input)
  return data
}

export async function updateAlarmRule(id: number, input: AlarmRuleInput): Promise<AlarmRule> {
  const { data } = await http.put<AlarmRule>(`/alarms/rules/${id}`, input)
  return data
}

export async function deleteAlarmRule(id: number): Promise<void> {
  await http.delete(`/alarms/rules/${id}`)
}

/* -------------------------------------------------- command guardrails --- */

export async function fetchGuardrailPolicies(clusterID?: number): Promise<GuardrailPolicyList> {
  // 0 is a real scope — the fleet-wide rules — so the parameter is sent whenever
  // one was named, and omitted only when nothing was.
  const params = clusterID === undefined ? undefined : { cluster_id: clusterID }
  const { data } = await http.get<GuardrailPolicyList>('/guardrails', { params })
  return {
    policies: data.policies ?? [],
    targets: data.targets ?? [],
    actions: data.actions ?? [],
    enforcing: data.enforcing ?? 0,
  }
}

export async function fetchGuardrailTemplates(): Promise<GuardrailTemplate[]> {
  const { data } = await http.get<{ templates: GuardrailTemplate[] }>('/guardrails/templates')
  return data.templates ?? []
}

export async function createGuardrailPolicy(
  input: GuardrailPolicyInput,
): Promise<GuardrailPolicy> {
  const { data } = await http.post<GuardrailPolicy>('/guardrails', input)
  return data
}

export async function updateGuardrailPolicy(
  id: number,
  input: GuardrailPolicyInput,
): Promise<GuardrailPolicy> {
  const { data } = await http.put<GuardrailPolicy>(`/guardrails/${id}`, input)
  return data
}

export async function deleteGuardrailPolicy(id: number): Promise<void> {
  await http.delete(`/guardrails/${id}`)
}

/* ------------------------------------------------------- observability --- */

/** fetchObservability returns the datasources registered for a cluster. */
export async function fetchObservability(clusterId: number): Promise<ObservabilityResponse> {
  const { data } = await http.get<ObservabilityResponse>(`/clusters/${clusterId}/observability`)
  return { ...data, sources: data.sources ?? [] }
}

export async function saveDatasource(
  clusterId: number,
  kind: DatasourceKind,
  input: DatasourceInput,
): Promise<{ source: ObservabilitySource; check: DatasourceCheck }> {
  const { data } = await http.put<{ source: ObservabilitySource; check: DatasourceCheck }>(
    `/clusters/${clusterId}/observability/sources/${kind}`,
    input,
  )
  return data
}

export async function deleteDatasource(clusterId: number, kind: DatasourceKind): Promise<void> {
  await http.delete(`/clusters/${clusterId}/observability/sources/${kind}`)
}

/** testDatasource checks a draft that has not been saved yet. */
export async function testDatasource(
  clusterId: number,
  kind: DatasourceKind,
  input: DatasourceInput,
): Promise<DatasourceCheck> {
  const { data } = await http.post<DatasourceCheck>(
    `/clusters/${clusterId}/observability/sources/${kind}/test`,
    input,
  )
  return data
}

/** The labels the cluster's Prometheus CRs load rules by (admin). */
export async function fetchRuleSelectors(
  clusterId: number,
): Promise<{ available: boolean; reason?: string; prometheuses: PrometheusRuleSelector[] }> {
  const { data } = await http.get(`/clusters/${clusterId}/observability/alerting/rule-selectors`)
  return data
}

/** fetchFiringAlerts reads the cluster's Alertmanager, optionally for one object. */
export async function fetchFiringAlerts(
  clusterId: number,
  filter: { namespace?: string; kind?: string; name?: string } = {},
): Promise<FiringAlertsResponse> {
  const { data } = await http.get<FiringAlertsResponse>(`/clusters/${clusterId}/observability/alerts`, {
    params: {
      namespace: filter.namespace || undefined,
      kind: filter.kind || undefined,
      name: filter.name || undefined,
    },
  })
  return data
}

export async function fetchSilences(clusterId: number): Promise<AlertSilence[]> {
  const { data } = await http.get<{ silences: AlertSilence[] }>(`/clusters/${clusterId}/observability/silences`)
  return data.silences
}

/** createSilence mutes one firing alert; the server builds the matchers from it. */
export async function createSilence(
  clusterId: number,
  fingerprint: string,
  duration: SilenceDuration,
  comment: string,
): Promise<string> {
  const { data } = await http.post<{ id: string }>(`/clusters/${clusterId}/observability/silences`, {
    fingerprint,
    duration,
    comment,
  })
  return data.id
}

export async function expireSilence(clusterId: number, id: string): Promise<void> {
  await http.delete(`/clusters/${clusterId}/observability/silences/${encodeURIComponent(id)}`)
}

export async function fetchAlarmCatalogue(): Promise<AlarmCatalogue> {
  const { data } = await http.get<AlarmCatalogue>('/alerting/conditions')
  return data
}

/** fetchAlarms reads the PrometheusRules KubeMG wrote, as the caller. */
export async function fetchAlarms(
  clusterId: number,
  options: { namespace?: string; allNamespaces?: boolean; kind?: string; name?: string } = {},
): Promise<AlarmListResponse> {
  const { data } = await http.get<AlarmListResponse>(resourceURL(clusterId, 'alarms'), {
    params: {
      namespace: options.allNamespaces ? undefined : options.namespace || undefined,
      all_namespaces: options.allNamespaces ? 'true' : undefined,
      kind: options.kind || undefined,
      name: options.name || undefined,
    },
  })
  return data
}

export async function createAlarm(clusterId: number, input: AlarmInput): Promise<Alarm> {
  const { data } = await http.post<{ alarm: Alarm }>(resourceURL(clusterId, 'alarms'), input)
  return data.alarm
}

export async function updateAlarm(clusterId: number, input: AlarmUpdate): Promise<Alarm> {
  const { data } = await http.put<{ alarm: Alarm }>(resourceURL(clusterId, 'alarms'), input)
  return data.alarm
}

export async function deleteAlarm(clusterId: number, namespace: string, name: string): Promise<void> {
  await http.delete(resourceURL(clusterId, 'alarms'), { params: { namespace, name } })
}

/** checkDatasource re-checks the stored source and records the verdict. */
export async function checkDatasource(
  clusterId: number,
  kind: DatasourceKind,
): Promise<{ source: ObservabilitySource; check: DatasourceCheck }> {
  const { data } = await http.post<{ source: ObservabilitySource; check: DatasourceCheck }>(
    `/clusters/${clusterId}/observability/sources/${kind}/check`,
  )
  return data
}

/** discoverDatasources looks for a backend that is already running in-cluster. */
export async function discoverDatasources(clusterId: number): Promise<DatasourceCandidate[]> {
  const { data } = await http.get<{ candidates: DatasourceCandidate[] }>(
    `/clusters/${clusterId}/observability/discover`,
  )
  return data.candidates ?? []
}

/*
 * The other consoles a cluster is operated from. Reading them follows the
 * datasource rule — anyone the cluster is granted to can see where its Grafana
 * is, since you cannot be sent to look at a dashboard in a place you are not
 * allowed to know exists — and registering one is administrative.
 */
export async function fetchClusterConsoles(clusterId: number): Promise<ClusterConsolesResponse> {
  const { data } = await http.get<ClusterConsolesResponse>(`/clusters/${clusterId}/consoles`)
  return data
}

export async function saveClusterConsole(
  clusterId: number,
  kind: ConsoleKind,
  input: ConsoleInput,
): Promise<ClusterConsole> {
  const { data } = await http.put<{ console: ClusterConsole }>(
    `/clusters/${clusterId}/consoles/${kind}`,
    input,
  )
  return data.console
}

/*
 * Which custom resources this cluster's sidebar offers. Reading is as wide as
 * the cluster is granted — a developer has to be able to tell "no Istio here"
 * from "somebody took Istio off the list" — and writing is administrative.
 *
 * The write is the whole set, because that is the shape of the decision: an
 * administrator looks at what the cluster serves and says which of it is worth
 * showing.
 */

export async function fetchCRDVisibility(clusterId: number): Promise<CRDVisibility> {
  const { data } = await http.get<CRDVisibility>(`/clusters/${clusterId}/crd-visibility`)
  return data
}

export async function saveCRDVisibility(
  clusterId: number,
  hidden: string[],
): Promise<CRDVisibility> {
  const { data } = await http.put<CRDVisibility>(`/clusters/${clusterId}/crd-visibility`, {
    hidden,
  })
  return data
}

export async function deleteClusterConsole(clusterId: number, kind: ConsoleKind): Promise<void> {
  await http.delete(`/clusters/${clusterId}/consoles/${kind}`)
}

/*
 * The query path. Note what is *not* here: a query parameter. The browser names
 * a chart from the server's catalogue and the Kubernetes names to narrow it to,
 * and the server writes the PromQL around the caller's own namespace scope —
 * because a metrics backend has never heard of the caller and would answer
 * anything it was asked.
 */

/**
 * MetricQueryOptions narrows a chart. An absent range is the server's default.
 *
 * `range` is a preset the *server* resolves; `start`/`end` are explicit
 * boundaries and beat it. The browser deliberately does not turn a preset into
 * a pair of instants — see `lib/timerange.ts`.
 */
export interface MetricQueryOptions {
  namespace?: string
  pod?: string
  container?: string
  range?: TimeRangeId
  start?: Date
  end?: Date
}

export async function queryMetrics(
  clusterId: number,
  metric: MetricKind,
  options: MetricQueryOptions = {},
): Promise<MetricQueryResponse> {
  const { data } = await http.get<MetricQueryResponse>(
    `/clusters/${clusterId}/observability/metrics/query`,
    {
      params: {
        metric,
        namespace: options.namespace || undefined,
        pod: options.pod || undefined,
        container: options.container || undefined,
        range: options.range || undefined,
        start: options.start?.toISOString(),
        end: options.end?.toISOString(),
      },
    },
  )
  return data
}

/**
 * CompareOptions narrows a comparison table. `topk` is how many rows to rank;
 * the server defaults it to five and caps it, because past that it stops being a
 * comparison and becomes a listing.
 */
export interface CompareOptions {
  namespace?: string
  pod?: string
  container?: string
  topk?: number
  range?: TimeRangeId
}

export async function compareMetrics(
  clusterId: number,
  metric: MetricKind,
  options: CompareOptions = {},
): Promise<MetricCompareResponse> {
  const { data } = await http.get<MetricCompareResponse>(
    `/clusters/${clusterId}/observability/metrics/compare`,
    {
      params: {
        metric,
        namespace: options.namespace || undefined,
        pod: options.pod || undefined,
        container: options.container || undefined,
        topk: options.topk || undefined,
        range: options.range || undefined,
      },
    },
  )
  return data
}

export interface LogQueryOptions {
  namespace?: string
  pod?: string
  container?: string
  /**
   * Free text to look for in the message. This is the one value that is not a
   * Kubernetes name, and the server quotes it into the query as a literal
   * rather than validating it — an operator searching logs needs to be able to
   * type a quote or a brace.
   */
  filter?: string
  /** A preset the server resolves. `start`/`end` beat it. */
  range?: TimeRangeId
  start?: Date
  end?: Date
  limit?: number
}

export async function queryLogs(
  clusterId: number,
  options: LogQueryOptions = {},
): Promise<LogQueryResponse> {
  const { data } = await http.get<LogQueryResponse>(
    `/clusters/${clusterId}/observability/logs/query`,
    {
      params: {
        namespace: options.namespace || undefined,
        pod: options.pod || undefined,
        container: options.container || undefined,
        filter: options.filter || undefined,
        range: options.range || undefined,
        start: options.start?.toISOString(),
        end: options.end?.toISOString(),
        limit: options.limit || undefined,
      },
    },
  )
  return data
}

/**
 * unconfigured reports whether a query failed because the cluster has no
 * datasource rather than because the query was wrong. The two need different
 * words on screen: one is "set this up", the other is "this went wrong".
 */
export function unconfigured(err: unknown): boolean {
  return Boolean(
    axios.isAxiosError(err) &&
      (err.response?.data as { unconfigured?: boolean } | undefined)?.unconfigured,
  )
}

/**
 * queryError turns an observability failure into something that names the actual
 * problem.
 *
 * The generic fallback is wrong in one specific and costly case: a **404**. Every
 * handled error from these endpoints carries a JSON `error` field, so a response
 * without one did not come from the handler at all — it came from the router,
 * which means this page is talking to a server that does not have these routes.
 * Reporting that as "could not read metrics for this window" points at the time
 * range, which is the one thing that is not wrong, and sends whoever reads it to
 * change a filter that was never the problem.
 */
export function queryError(err: unknown, fallback: string): string {
  if (axios.isAxiosError(err) && !(err.response?.data as { error?: string } | undefined)?.error) {
    if (err.response?.status === 404) {
      return (
        'This kubemg server has no history endpoint - it is running a build older ' +
        'than this page. Restart the backend so it picks up the current code.'
      )
    }
    if (err.response && err.response.status >= 500) {
      return `The kubemg server failed on this query (HTTP ${err.response.status}). Check its logs.`
    }
  }
  return errorMessage(err, fallback)
}

/* ------------------------------------------- just-in-time elevated access --- */

/**
 * The requests this caller may see. A non-admin is narrowed to their own by the
 * server — the `user` filter here cannot widen that, exactly as it cannot on the
 * audit trail — so the response says which of the two happened (`scoped_to_me`)
 * rather than leaving the page to guess from the role.
 */
export async function fetchJitRequests(query?: {
  status?: JitStatus[]
  clusterID?: number
  userID?: number
}): Promise<JitRequestList> {
  const params: Record<string, string> = {}
  if (query?.status?.length) params.status = query.status.join(',')
  if (query?.clusterID) params.cluster_id = String(query.clusterID)
  if (query?.userID) params.user_id = String(query.userID)
  const { data } = await http.get<JitRequestList>('/jit/requests', { params })
  return data
}

export async function createJitRequest(input: JitRequestInput): Promise<JitRequest> {
  const { data } = await http.post<JitRequest>('/jit/requests', input)
  return data
}

export async function approveJitRequest(id: string, comment?: string): Promise<JitRequest> {
  const { data } = await http.post<JitRequest>(`/jit/requests/${id}/approve`, { comment })
  return data
}

export async function rejectJitRequest(id: string, comment?: string): Promise<JitRequest> {
  const { data } = await http.post<JitRequest>(`/jit/requests/${id}/reject`, { comment })
  return data
}

export async function revokeJitRequest(id: string, comment?: string): Promise<JitRequest> {
  const { data } = await http.post<JitRequest>(`/jit/requests/${id}/revoke`, { comment })
  return data
}

/* Where the complete audit trail is pushed. See AuditForwarder in types.ts for
   why this is not an alarm channel. */

export async function fetchAuditForwarders(): Promise<AuditForwarderList> {
  const { data } = await http.get<AuditForwarderList>('/audit/forwarders')
  return {
    forwarders: data.forwarders ?? [],
    kinds: data.kinds ?? [],
    protocols: data.protocols ?? [],
  }
}

export async function createAuditForwarder(input: AuditForwarderInput): Promise<AuditForwarder> {
  const { data } = await http.post<AuditForwarder>('/audit/forwarders', input)
  return data
}

export async function updateAuditForwarder(
  id: number,
  input: AuditForwarderInput,
): Promise<AuditForwarder> {
  const { data } = await http.put<AuditForwarder>(`/audit/forwarders/${id}`, input)
  return data
}

export async function deleteAuditForwarder(id: number): Promise<void> {
  await http.delete(`/audit/forwarders/${id}`)
}

/** testAuditForwarder delivers one synthetic record. A refusal comes back as
    `ok: false` carrying the dial error rather than as a thrown one — the
    operator asked whether the collector is reachable, and that is the answer. */
export async function testAuditForwarder(id: number): Promise<AuditForwarderTest> {
  try {
    const { data } = await http.post<{ status: string; note?: string }>(
      `/audit/forwarders/${id}/test`,
    )
    return { ok: true, message: 'The collector accepted a test record.', note: data.note }
  } catch (err) {
    if (axios.isAxiosError(err) && err.response?.status === 502) {
      const body = err.response.data as { error?: string; note?: string }
      return {
        ok: false,
        message: body?.error || 'The collector could not be reached.',
        note: body?.note,
      }
    }
    throw err
  }
}
