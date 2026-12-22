import { useEffect } from 'react'
import type { ReactElement } from 'react'
import { BrowserRouter, Navigate, Route, Routes, useLocation, useParams } from 'react-router'
import { AuthCallback } from './pages/AuthCallback'
import { Login } from './pages/Login'
import { PasswordExpired } from './pages/PasswordExpired'
import { adminPages, pages, rarePages } from './pages/registry'
import type { ClusterPage } from './lib/navigation'
import { DEFAULT_RESOURCE } from './lib/navigation'
import type { LazyPage } from './lib/lazyPage'
import { forgetReturnTo, rememberReturnTo, returnTo } from './lib/returnTo'
import { AuthProvider } from './state/AuthProvider'
import { BrandingProvider } from './state/BrandingProvider'
import { ClustersProvider } from './state/ClustersProvider'
import { InventoryProvider } from './state/InventoryProvider'
import { ConfirmProvider } from './state/ConfirmProvider'
import { ResultProvider } from './state/ResultProvider'
import { ShellDockProvider } from './state/ShellDockProvider'
import { TimeRangeProvider } from './state/TimeRangeProvider'
import { Deck } from './components/Deck'
import { Lockup } from './components/Mark'
import { PageBoundary } from './components/PageBoundary'
import { ShellDock } from './components/ShellDock'
import { useAuth } from './state/auth-context'
import { useClusters } from './state/clusters-context'

const {
  AccessRequests,
  AuditTrail,
  ClusterAlerts,
  ClusterIntegrations,
  ClusterSummary,
  EventsTimeline,
  Explore,
  GitOps,
  IssuedCredentials,
  NamespaceDetail,
  NodeCapacity,
  Overview,
  Profile,
  SecurityPosture,
  Vulnerabilities,
  Waste,
} = pages

const {
  AgentSettings,
  AlertingSettings,
  AppTemplates,
  AuditSettings,
  BrandingSettings,
  ClusterManagement,
  ClusterWizard,
  DeploymentSettings,
  AISettings,
  EmailSettings,
  GeneralSettings,
  GroupManagement,
  GuardrailsSettings,
  HelmSettings,
  MachineAccounts,
  PermissionsMatrix,
  SessionRecordings,
  SsoSettings,
  UserDetail,
  UserManagement,
} = adminPages

const {
  CliActivate,
  Setup,
} = rarePages

function RestoringSession() {
  const { serverUnavailable } = useAuth()
  return (
    <div className="flex min-h-svh flex-col items-center justify-center gap-3 bg-bg">
      <Lockup className="text-[18px] text-fg" />
      <p className="label">
        {serverUnavailable ? 'Waiting for the server…' : 'Restoring session…'}
      </p>
    </div>
  )
}

/**
 * RequireAuth gates the app; adminOnly additionally gates the admin pages.
 *
 * It also holds the setup gate. A server that has never been configured has no
 * address clusters can reach and no administrator password worth the name, so
 * an admin is sent to the wizard rather than to a console whose every page would
 * be about a fleet that cannot exist yet. A non-admin is shown why instead:
 * there is nothing for them to do about it, and a redirect loop into a page they
 * may not open would be worse than an explanation.
 *
 * And it draws the deck, so that one sidebar stays on screen from page to page.
 * `bare` is the one signed-in page drawn without it.
 */
function RequireAuth({
  children,
  adminOnly = false,
  bare = false,
}: {
  children: ReactElement
  adminOnly?: boolean
  bare?: boolean
}) {
  const { user, loading, setupRequired, setupLoading } = useAuth()
  const location = useLocation()

  // Arrived signed in at the page a sign-in was for: the detour is over.
  useEffect(() => {
    if (user) forgetReturnTo()
  }, [user])

  // Fetch the page while the session is being restored, not after it.
  const { preload } = children.type as Partial<LazyPage<object>>
  useEffect(() => {
    void preload?.()
  }, [preload])

  if (loading || setupLoading) return <RestoringSession />
  if (!user) {
    rememberReturnTo(location.pathname + location.search)
    return <Navigate to="/login" replace />
  }
  // The server holds a session whose password is due to two routes, so the
  // change screen stands in for every page — including setup — until it is
  // changed. The address is kept: changing the password lands on it.
  if (user.password_change_required) return <PasswordExpired />
  if (setupRequired) {
    return user.role === 'admin' ? <Navigate to="/setup" replace /> : <SetupPending />
  }
  if (adminOnly && user.role !== 'admin') return <Navigate to="/" replace />

  return (
    <ClustersProvider>
      {/* The tree is drawn on every one of a cluster's pages, so what a cluster
          can browse is read here rather than by whichever page happens to be
          open. */}
      <InventoryProvider>
        {bare ? (
          children
        ) : (
          <Deck>
            <PageBoundary at={location.pathname}>{children}</PageBoundary>
          </Deck>
        )}
      </InventoryProvider>
    </ClustersProvider>
  )
}

/** What somebody without the rights to finish setup sees while it is unfinished. */
function SetupPending() {
  return (
    <div className="flex min-h-svh flex-col items-center justify-center gap-3 bg-bg px-6 text-center">
      <Lockup className="text-[18px] text-fg" />
      <p className="max-w-sm text-body text-muted">
        Setup is not finished. Ask an administrator to complete it.
      </p>
    </div>
  )
}

/**
 * The wizard's own route. It runs once: the moment the install is stamped, this
 * address stops being a page and becomes a redirect, and every field it held
 * lives on its own Settings page instead.
 */
function SetupRoute() {
  const { user, loading, setupRequired, setupLoading } = useAuth()

  if (loading || setupLoading) return <RestoringSession />
  if (!user) return <Navigate to="/login" replace />
  if (!setupRequired || user.role !== 'admin') return <Navigate to="/" replace />

  return <Setup />
}

function LoginRoute() {
  const { user, loading } = useAuth()

  if (loading) return <RestoringSession />
  return user ? <Navigate to={returnTo()} replace /> : <Login />
}

/** The SSO landing page, which becomes a redirect the moment it has a session. */
function CallbackRoute() {
  const { user } = useAuth()

  return user ? <Navigate to={returnTo()} replace /> : <AuthCallback />
}

/**
 * A pasted `/explore/:clusterId` link — the address people already have in
 * tickets and bookmarks. The id still names the same cluster; only the space
 * it lives under moved, onto its default resource.
 */
function ExploreClusterRedirect() {
  const { clusterId } = useParams<{ clusterId: string }>()
  return <Navigate to={`/clusters/${clusterId}/${DEFAULT_RESOURCE}`} replace />
}

/**
 * `/clusters/:id/explore/...` — the address every resource list had while the
 * tree lived inside a page called Explore. The word is gone from the interface,
 * so it is gone from the address; the kind sits directly under the cluster now.
 * The query string comes along because it carries the namespace, which is the
 * half of one of these links that people actually care about.
 */
function ExploreResourceRedirect() {
  const params = useParams<{ id: string; '*': string }>()
  const { search } = useLocation()
  const key = params['*'] || DEFAULT_RESOURCE
  return <Navigate to={`/clusters/${params.id}/${key}${search}`} replace />
}

/** A cluster page whose slug changed, at the address it changed from. */
function ClusterPageRedirect({ page }: { page: ClusterPage }) {
  const { id } = useParams<{ id: string }>()
  const { search } = useLocation()
  return <Navigate to={`/clusters/${id}/${page}${search}`} replace />
}

/** A bookmarked Settings tab, at the address that tab used to have. */
function SettingsPaneRedirect() {
  const { pane } = useParams<{ pane: string }>()
  return <Navigate to={`/admin/settings/${pane ?? 'general'}`} replace />
}

/**
 * An address that moved wholesale into `/admin` or `/me`. Registered so that
 * every link already pasted into a runbook still lands, and so a bookmark on
 * the old Settings tab does not answer with the fleet overview.
 */
function MovedTo({ to }: { to: string }) {
  const { search } = useLocation()
  return <Navigate to={`${to}${search}`} replace />
}

/**
 * `/explore` with no cluster named settles on the first readable one, exactly
 * as it did when the id lived in this same path — only now that decision is
 * made once, at the route, rather than by an effect inside a page that always
 * addresses one cluster through `:id`. When nothing in the fleet is reachable
 * there is nowhere to send the redirect, and `Explore` still owns that
 * explanation (it is reached here with no id, the same shape it renders for).
 */
function ExploreLanding() {
  const { clusters, loading } = useClusters()
  const reachable = clusters.find(
    (cluster) => cluster.connection_mode === 'agent' && cluster.agent_attached,
  )
  if (!loading && reachable) {
    return <Navigate to={`/clusters/${reachable.id}/${DEFAULT_RESOURCE}`} replace />
  }
  return <Explore />
}

/** What a page drawn without the deck waits behind, and fails into. */
function Outermost({ children }: { children: ReactElement }) {
  const { pathname } = useLocation()
  return (
    <PageBoundary at={pathname} fallback={<RestoringSession />}>
      {children}
    </PageBoundary>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      {/* The console's own identity, above the auth gate on purpose: an
          environment banner exists to be read *before* somebody types a
          password, so it has to render on the sign-in page too. */}
      <BrandingProvider>
      <AuthProvider>
        {/* The console's time range. It is inside the router because it lives
            in the address, and outside the routes because it is one window for
            the whole console rather than a property of any page. */}
        {/* The shell dock's state sits above the routes because the dock does:
            a terminal that was torn down and reconnected on every navigation
            would be a terminal nobody could work in. */}
        {/* Two surfaces that outlive the page that opened them, mounted for the
            same reason the dock is: the question asked before a destructive act
            and the sentence reporting it are both torn down by the navigation
            the act itself causes. */}
        <ConfirmProvider>
        <ResultProvider>
        <ShellDockProvider>
        <TimeRangeProvider>
          <Outermost>
          <Routes>
            <Route path="/login" element={<LoginRoute />} />
            {/* Where an interactive SSO sign-in comes back to. It is outside
                RequireAuth because it is what creates the session; once it has,
                the redirect below sends the browser on. */}
            <Route path="/auth/callback" element={<CallbackRoute />} />
            {/* First-run setup. Outside RequireAuth because RequireAuth is what
                redirects *into* it — routing it through the same gate would be a
                loop. It does its own gating instead. */}
            <Route path="/setup" element={<SetupRoute />} />
            <Route
              path="/"
              element={
                <RequireAuth>
                  <Overview />
                </RequireAuth>
              }
            />

            {/* ── A cluster's own space ──────────────────────────────────────
                Which cluster, which kind, and which namespace are all in the
                address — "the Services in `payments` on prod-eu-west-1" is a
                link, not a sequence of clicks to reproduce.

                The five page slugs below are reserved: the resource route is a
                splat, so a kind that collided with one of them would be
                unreachable. Everything else under a cluster is a resource key,
                and it is a splat rather than a `:kind` segment because a
                discovered CRD's key (`crd:group/version/plural`) carries
                slashes of its own that one segment cannot hold. */}

            {/* Registered before /clusters/:id so "new" is never read as an id. */}
            <Route
              path="/clusters/new"
              element={
                <RequireAuth adminOnly>
                  <MovedTo to="/admin/clusters/new" />
                </RequireAuth>
              }
            />
            {/* The inventory is administration; `/` is the picker. */}
            <Route
              path="/clusters"
              element={
                <RequireAuth adminOnly>
                  <MovedTo to="/admin/clusters" />
                </RequireAuth>
              }
            />
            <Route
              path="/clusters/:id"
              element={
                <RequireAuth>
                  <Navigate to="dashboard" replace />
                </RequireAuth>
              }
            />
            {/* Summary became Dashboard: it is the first row under Cluster in
                the tree, and "dashboard" is what everybody arriving from
                Rancher or Lens already calls it. */}
            <Route
              path="/clusters/:id/summary"
              element={
                <RequireAuth>
                  <ClusterPageRedirect page="dashboard" />
                </RequireAuth>
              }
            />
            <Route
              path="/clusters/:id/dashboard"
              element={
                <RequireAuth>
                  <ClusterSummary />
                </RequireAuth>
              }
            />
            {/* What the cluster itself recorded, as opposed to what KubeMG did:
                the trail below is every call KubeMG made, and this is every
                event Kubernetes wrote. Cluster-scoped because events are, and
                narrowable to one object — which is what the pilot header's
                alerts link into. */}
            <Route
              path="/clusters/:id/events"
              element={
                <RequireAuth>
                  <EventsTimeline />
                </RequireAuth>
              }
            />
            {/* What the cluster's Alertmanager is firing, the alarms kubemg
                wrote into it and what is silenced — narrowed to the grant. */}
            <Route
              path="/clusters/:id/alerts"
              element={
                <RequireAuth>
                  <ClusterAlerts />
                </RequireAuth>
              }
            />
            {/* What the cluster is wired to: datasources, other consoles, the
                scanner, the sidebar's curation. Not a live page: it is served
                from kubemg's own records and survives a lost agent. */}
            <Route
              path="/clusters/:id/integrations"
              element={
                <RequireAuth>
                  <ClusterIntegrations />
                </RequireAuth>
              }
            />
            {/* Allocation rather than consumption. It is its own address rather
                than a tab on the dashboard because it answers a question the
                dashboard's Capacity panel cannot — what the scheduler has
                already promised away — and because "why will nothing schedule"
                is a question somebody arrives with, and arriving means a link. */}
            <Route
              path="/clusters/:id/capacity"
              element={
                <RequireAuth>
                  <NodeCapacity />
                </RequireAuth>
              }
            />
            {/* Reserved and not used: over-requested workloads sized from
                history, storage nothing mounts, load balancers in front of
                nothing. Open to anyone granted — a scoped grant reads its own
                namespaces. */}
            <Route
              path="/clusters/:id/waste"
              element={
                <RequireAuth>
                  <Waste />
                </RequireAuth>
              }
            />
            {/* Which objects have drifted from what Argo CD or Flux declares,
                read from the controllers' own records and narrowed to the
                caller's namespaces. Open to anyone granted. */}
            <Route
              path="/clusters/:id/gitops"
              element={
                <RequireAuth>
                  <GitOps />
                </RequireAuth>
              }
            />
            {/* Workload security posture: seven fixed rules over fields the
                resource lists already read, per cluster or per namespace. */}
            <Route
              path="/clusters/:id/security"
              element={
                <RequireAuth>
                  <SecurityPosture />
                </RequireAuth>
              }
            />
            {/* What the cluster's own scanner found. Not adminOnly: a
                cluster-admin grant with no namespace scope is in the audience
                too, and the server decides — answering 404 to anyone else. */}
            <Route
              path="/clusters/:id/vulnerabilities"
              element={
                <RequireAuth>
                  <Vulnerabilities />
                </RequireAuth>
              }
            />
            {/* Not adminOnly: the server narrows a non-admin to their own rows on
                a cluster's trail exactly as it does on the fleet-wide one. */}
            <Route
              path="/clusters/:id/audit"
              element={
                <RequireAuth>
                  <AuditTrail />
                </RequireAuth>
              }
            />
            {/* The tree used to live inside a page called Explore, one click
                below the cluster. Both of its addresses now redirect onto the
                kind itself. */}
            <Route
              path="/clusters/:id/explore"
              element={
                <RequireAuth>
                  <ExploreResourceRedirect />
                </RequireAuth>
              }
            />
            <Route
              path="/clusters/:id/explore/*"
              element={
                <RequireAuth>
                  <ExploreResourceRedirect />
                </RequireAuth>
              }
            />
            {/* One namespace, as a page. It is registered above the resource
                splat because `namespaces/payments` would otherwise be read as a
                kind — and it sits under the namespaces list deliberately: that
                is where it is arrived at from, and the address says which
                cluster's namespace it is. */}
            <Route
              path="/clusters/:id/namespaces/:name"
              element={
                <RequireAuth>
                  <NamespaceDetail />
                </RequireAuth>
              }
            />
            {/* Every other address under a cluster is one of its resource
                lists. Ranked below every static route above it, so it only
                catches what none of them claimed. */}
            <Route
              path="/clusters/:id/*"
              element={
                <RequireAuth>
                  <Explore />
                </RequireAuth>
              }
            />
            <Route
              path="/explore"
              element={
                <RequireAuth>
                  <ExploreLanding />
                </RequireAuth>
              }
            />
            {/* A link people have pasted into tickets under the old address. */}
            <Route
              path="/explore/:clusterId"
              element={
                <RequireAuth>
                  <ExploreClusterRedirect />
                </RequireAuth>
              }
            />

            {/* ── The operator's own business ────────────────────────────────
                Not adminOnly: the people who need to ask for access are the
                ones without it, and the server narrows a non-admin to their own
                requests exactly as it does on the audit trail. */}
            {/* Reached from the person's own name on the sidebar card. The
                server answers it from the session, so there is no id to
                address and nobody else's to reach. */}
            {/* Where `kubemg login` sends the browser. Behind the sign-in like
                every page, and a signed-out visitor comes back here with the
                code once signed in (lib/returnTo). */}
            <Route
              path="/cli/activate"
              element={
                <RequireAuth bare>
                  <CliActivate />
                </RequireAuth>
              }
            />
            <Route
              path="/me/profile"
              element={
                <RequireAuth>
                  <Profile />
                </RequireAuth>
              }
            />
            <Route
              path="/me/access"
              element={
                <RequireAuth>
                  <AccessRequests />
                </RequireAuth>
              }
            />
            {/* The register, read by whoever holds the credentials. Not
                adminOnly for the same reason /me/access is not: revoking a
                kubeconfig you know you lost must not require finding an
                administrator, and the server narrows the read to the caller's
                own rows anyway. */}
            <Route
              path="/me/credentials"
              element={
                <RequireAuth>
                  <IssuedCredentials reading="mine" />
                </RequireAuth>
              }
            />
            <Route
              path="/access-requests"
              element={
                <RequireAuth>
                  <MovedTo to="/me/access" />
                </RequireAuth>
              }
            />

            {/* ── Administration ────────────────────────────────────────────
                One door, admins only. Registering a cluster, mapping identity,
                writing guardrails and reading the fleet-wide trail are the
                platform team's work; they used to sit one row below the thing a
                developer opens forty times a day. */}
            <Route path="/admin" element={<Navigate to="/admin/clusters" replace />} />
            {/* Before /admin/clusters so "new" is never read as an id. */}
            <Route
              path="/admin/clusters/new"
              element={
                <RequireAuth adminOnly>
                  <ClusterWizard />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/clusters"
              element={
                <RequireAuth adminOnly>
                  <ClusterManagement />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/users"
              element={
                <RequireAuth adminOnly>
                  <UserManagement />
                </RequireAuth>
              }
            />
            {/* The access review for one person. Under /admin/users rather than
                beside it: it is that list's row, opened. */}
            <Route
              path="/admin/users/:id"
              element={
                <RequireAuth adminOnly>
                  <UserDetail />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/groups"
              element={
                <RequireAuth adminOnly>
                  <GroupManagement />
                </RequireAuth>
              }
            />
            {/* Programmatic identities. It sits with the other identity pages
                rather than with clusters, because what it manages is who a
                pipeline is — the credential is what that identity holds. */}
            <Route
              path="/admin/machine-accounts"
              element={
                <RequireAuth adminOnly>
                  <MachineAccounts />
                </RequireAuth>
              }
            />
            {/* The same page read fleet-wide. It sits with the identity pages
                beside Machine accounts because what it manages is the same kind
                of object: a credential somebody holds, and taking it back. */}
            <Route
              path="/admin/credentials"
              element={
                <RequireAuth adminOnly>
                  <IssuedCredentials reading="fleet" />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/permissions"
              element={
                <RequireAuth adminOnly>
                  <PermissionsMatrix />
                </RequireAuth>
              }
            />
            {/* The approver's door onto the same page `/me/access` is the
                asker's. Two entrances, one surface, narrowed by the server. */}
            <Route
              path="/admin/access-requests"
              element={
                <RequireAuth adminOnly>
                  <AccessRequests />
                </RequireAuth>
              }
            />
            {/* The fleet-wide trail. A cluster's own trail stays in its tree. */}
            <Route
              path="/admin/audit"
              element={
                <RequireAuth adminOnly>
                  <AuditTrail />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/recordings"
              element={
                <RequireAuth adminOnly>
                  <SessionRecordings />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/settings"
              element={<Navigate to="/admin/settings/general" replace />}
            />
            <Route
              path="/admin/settings/general"
              element={
                <RequireAuth adminOnly>
                  <GeneralSettings />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/settings/agent"
              element={
                <RequireAuth adminOnly>
                  <AgentSettings />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/settings/audit"
              element={
                <RequireAuth adminOnly>
                  <AuditSettings />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/settings/guardrails"
              element={
                <RequireAuth adminOnly>
                  <GuardrailsSettings />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/settings/alerting"
              element={
                <RequireAuth adminOnly>
                  <AlertingSettings />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/settings/helm"
              element={
                <RequireAuth adminOnly>
                  <HelmSettings />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/settings/sso"
              element={
                <RequireAuth adminOnly>
                  <SsoSettings />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/settings/ai"
              element={
                <RequireAuth adminOnly>
                  <AISettings />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/settings/email"
              element={
                <RequireAuth adminOnly>
                  <EmailSettings />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/settings/branding"
              element={
                <RequireAuth adminOnly>
                  <BrandingSettings />
                </RequireAuth>
              }
            />
            <Route
              path="/admin/settings/deployment"
              element={
                <RequireAuth adminOnly>
                  <DeploymentSettings />
                </RequireAuth>
              }
            />
            {/* The application catalogue: a template is a manifest bundle with
                holes in it. Listed to everyone from Explore's "From template";
                writing one is admin-only, same as everything else in here. */}
            <Route
              path="/admin/templates"
              element={
                <RequireAuth adminOnly>
                  <AppTemplates />
                </RequireAuth>
              }
            />

            {/* ── Where administration used to live ─────────────────────────
                Every one of these is in somebody's bookmarks or a runbook. */}
            <Route
              path="/users"
              element={
                <RequireAuth adminOnly>
                  <MovedTo to="/admin/users" />
                </RequireAuth>
              }
            />
            <Route
              path="/groups"
              element={
                <RequireAuth adminOnly>
                  <MovedTo to="/admin/groups" />
                </RequireAuth>
              }
            />
            <Route
              path="/permissions"
              element={
                <RequireAuth adminOnly>
                  <MovedTo to="/admin/permissions" />
                </RequireAuth>
              }
            />
            <Route
              path="/audit"
              element={
                <RequireAuth adminOnly>
                  <MovedTo to="/admin/audit" />
                </RequireAuth>
              }
            />
            <Route
              path="/recordings"
              element={
                <RequireAuth adminOnly>
                  <MovedTo to="/admin/recordings" />
                </RequireAuth>
              }
            />
            <Route path="/settings" element={<Navigate to="/admin/settings/general" replace />} />
            <Route
              path="/settings/:pane"
              element={
                <RequireAuth adminOnly>
                  <SettingsPaneRedirect />
                </RequireAuth>
              }
            />

            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
          </Outermost>
        </TimeRangeProvider>
        <SessionShellDock />
        </ShellDockProvider>
        </ResultProvider>
        </ConfirmProvider>
      </AuthProvider>
      </BrandingProvider>
    </BrowserRouter>
  )
}

/** The dock, remounted for every identity: its session state (which cluster's
    shell it started, the terminal and its socket) belongs to whoever opened it,
    and a remount is the only reset that cannot miss a field. */
function SessionShellDock() {
  const { user } = useAuth()
  return <ShellDock key={user?.id ?? 'signed-out'} />
}
