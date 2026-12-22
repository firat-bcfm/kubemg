import { useCallback, useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router'
import {
  AlertTriangle,
  ArrowUpRight,
  Boxes,
  CalendarClock,
  ChevronRight,
  CircleCheck,
  KeyRound,
  PackageOpen,
  RefreshCw,
  RotateCcwKey,
  Server,
  Timer,
  Waypoints,
} from 'lucide-react'
import {
  checkCluster,
  errorMessage,
  fetchCluster,
  fetchNodeMetrics,
  rotateAgentToken,
} from '../api/client'
import type { AgentInstall, Cluster, Environment, NodeMetrics } from '../api/types'
import { AgentInstallSheet } from '../components/AgentInstallSheet'
import { AppShell } from '../components/AppShell'
import { ClusterWorkloadSummary } from '../components/ClusterWorkloadSummary'
import { MetricComparison } from '../components/MetricComparison'
import type { ComparisonKind } from '../components/MetricComparison'
import { MetricsChart } from '../components/MetricsChart'
import { MetricsPair } from '../components/MetricsMissing'
import { JitRequestModal } from '../components/jit/JitRequestModal'
import { KubeconfigDrawer } from '../components/KubeconfigDrawer'
import {
  Age,
  ArcGauge,
  Button,
  ClusterState,
  DetailList,
  EmptyState,
  LinkButton,
  Notice,
  Panel,
  RowMenu,
  RowMenuItem,
  StatTile,
  Tabs,
  TickMeter,
} from '../components/primitives'
import { CardSkeleton, SkeletonBlock } from '../components/SkeletonLoader'
import { isBehind, newestAgentVersion } from '../lib/fleet'
import { useLiveTick, useRefusalHold } from '../lib/live'
import { INSTALL_PARAM, clusterPageHref } from '../lib/navigation'
import { queryKey, useCachedQuery } from '../lib/query'
import { formatInstant } from '../lib/time'
import { LINK_LABEL, linkState } from '../lib/status'
import { formatCPU, formatMemory } from '../lib/units'
import { useAuth } from '../state/auth-context'
import { useClusters } from '../state/clusters-context'
import { useConfirm } from '../state/confirm-context'

/*
 * What a cluster page ranks. Two readings of what it costs, three of what is
 * going wrong — and nothing else, because the pattern this is drawn from also
 * carries response time, throughput and error rate, which come from APM agent
 * instrumentation KubeMG does not collect. A column that would always read "no
 * data" is worse than one that is not there.
 *
 * CPU and memory break down per namespace rather than per pod: the top five pods
 * out of several thousand is a list of five strangers, while the top five
 * namespaces is the vocabulary the fleet is already organised by. The failure
 * readings stay per pod, because a pod is the thing that restarts.
 */
const CLUSTER_READINGS: ComparisonKind[] = [
  { kind: 'cluster_cpu_by_namespace', label: 'CPU' },
  { kind: 'cluster_memory_by_namespace', label: 'Memory' },
  { kind: 'pod_restarts', label: 'Restarts' },
  { kind: 'containers_not_ready', label: 'Not ready' },
  { kind: 'cpu_throttling', label: 'Throttled' },
]

export function ClusterSummary() {
  const { id } = useParams<{ id: string }>()
  const { user } = useAuth()
  const [params, setParams] = useSearchParams()
  const [checkError, setCheckError] = useState<string | null>(null)
  const [checking, setChecking] = useState(false)
  const [drawerOpen, setDrawerOpen] = useState(false)
  // Re-reading the install package is not registering anything, so it is an
  // action on this cluster rather than a walk back into the wizard.
  const [installAsked, setInstallOpen] = useState(false)
  // A rotation answers with the package the agent now needs; the sheet shows
  // that one rather than fetching another.
  const [rotated, setRotated] = useState<AgentInstall | null>(null)
  const [rotating, setRotating] = useState(false)
  const confirm = useConfirm()
  // Asking for more access belongs on the cluster it is about: this page is where
  // somebody has just read what their grant is and found it is not enough.
  const [requesting, setRequesting] = useState(false)
  const [requested, setRequested] = useState(false)

  const clusterId = Number(id)
  const valid = Number.isFinite(clusterId)

  // Read through the query cache: coming back here from Explore or the fleet
  // list inside the window draws the cluster immediately instead of spending a
  // round trip on facts that have not moved.
  const query = useCachedQuery<Cluster>(
    valid ? queryKey('cluster', clusterId) : null,
    () => fetchCluster(clusterId),
    // A cluster registered a minute ago lands on this page and says its agent
    // has not dialled in yet. Re-reading is what turns that into the connected
    // state without a reload — the wizard's own handshake step waits the same
    // way, and this is where an operator ends up afterwards.
    { live: true },
  )

  const openId = useRef(clusterId)
  useEffect(() => {
    openId.current = clusterId
    setChecking(false)
    setCheckError(null)
  }, [clusterId])

  const cluster = query.data
  const error = !valid
    ? 'That cluster id is not valid.'
    : (checkError ?? (query.error ? errorMessage(query.error, 'Could not load this cluster.') : null))

  async function check() {
    setChecking(true)
    try {
      await checkCluster(clusterId)
      if (openId.current !== clusterId) return
      setCheckError(null)
      // The server records what the check found, so the page re-reads it rather
      // than holding the answer: a copy held here would stay on screen over
      // every live read after it.
      await query.refresh()
    } catch (err) {
      if (openId.current === clusterId) {
        setCheckError(errorMessage(err, 'Could not check this cluster.'))
      }
    } finally {
      if (openId.current === clusterId) setChecking(false)
    }
  }

  /*
   * Rotating the tunnel credential. There is no grace window — the point of a
   * rotation is that the old token stops working — so the agent goes down the
   * moment this answers and stays down until the new package is applied. That
   * is said before the click, not discovered after it.
   */
  async function rotate() {
    if (!cluster) return
    const ok = await confirm({
      eyebrow: cluster.name,
      title: 'Rotate agent token',
      body: (
        <>
          The agent on {cluster.name} disconnects now and stays out until the new install package
          is applied.
        </>
      ),
      confirmLabel: 'Rotate',
      tone: 'danger',
    })
    if (!ok) return
    setRotating(true)
    try {
      const result = await rotateAgentToken(cluster.id)
      setRotated(result.install)
      setInstallOpen(true)
      setCheckError(null)
    } catch (err) {
      setCheckError(errorMessage(err, 'Could not rotate the agent token.'))
    } finally {
      setRotating(false)
    }
  }

  const viaAgent = cluster?.connection_mode === 'agent'
  const username = user?.username ?? 'you'
  /*
   * Which dashboard this is.
   *
   * The two views answer to two jobs rather than to two privilege levels — but
   * the privilege is what says which job somebody is here to do. An
   * administrator is the person who registered this cluster and who acts on its
   * connection, its version and its capacity; everybody else is here to find out
   * whether what they deployed is running. So the role picks the body, and the
   * shell around it — the actions, the kubeconfig, the access request — is the
   * same for both, because those are things either of them came to do.
   *
   * It reads the coarse role rather than `system_role`: a super admin is an
   * administrator here, and this is the same reading every other admin-gated
   * surface in the console takes.
   */
  const admin = user?.role === 'admin'
  // The fleet's queue links straight to the command, as `?install=1`.
  const installOpen = installAsked || (admin && viaAgent && params.has(INSTALL_PARAM))

  /*
   * What can be done to this cluster, on its own slab: the two acts anybody
   * comes for, and the administrator's behind one menu. Agent install is offered
   * whether or not the agent is attached, because a tunnel that is down is
   * exactly when somebody needs the command again.
   */
  const actions = cluster ? (
    <>
      <Button variant="primary" onClick={() => setDrawerOpen(true)} className={SLAB_BUTTON}>
        <KeyRound aria-hidden="true" className="size-4" />
        Generate kubeconfig
      </Button>
      <Button variant="slab" onClick={() => setRequesting(true)} className={SLAB_BUTTON}>
        <Timer aria-hidden="true" className="size-4" />
        Request access
      </Button>
      {admin ? (
        <RowMenu
          label="More"
          className="size-10 rounded-full border border-slab-text/20 text-slab-text hover:bg-slab-text/10"
        >
          <RowMenuItem onClick={() => void check()}>
            <RefreshCw aria-hidden="true" className="size-4 text-muted" />
            Run check
          </RowMenuItem>
          {viaAgent ? (
            <>
              <RowMenuItem onClick={() => setInstallOpen(true)}>
                <PackageOpen aria-hidden="true" className="size-4 text-muted" />
                Agent install
              </RowMenuItem>
              <RowMenuItem danger onClick={() => void rotate()}>
                <RotateCcwKey aria-hidden="true" className="size-4" />
                Rotate agent token
              </RowMenuItem>
            </>
          ) : null}
        </RowMenu>
      ) : null}
    </>
  ) : null

  return (
    // The cluster's name is the switcher beside this, so the heading names the
    // view instead — the way every other cluster page's does.
    <AppShell
      title="Dashboard"
      // The connection is facts, not a series: nothing there reads a window.
      timeRange={cluster?.connection_mode === 'agent' && params.get('tab') !== 'connection'}
    >
      <div className="flex flex-col gap-4">
        {error ? <Notice tone="error">{error}</Notice> : null}
        {/* Where the request went, and where the answer will appear. Without this
            the form closes and nothing visibly happened. */}
        {requested ? (
          <Notice tone="ok">
            Request sent.{' '}
            <Link to="/me/access" className="text-accent hover:underline">
              Follow it
            </Link>
          </Notice>
        ) : null}
        {/* The card that is coming, at the size it will be: this page opens with
            a header, the path row and a four-row detail list, and drawing that shape
            keeps the whole page from shifting when the cluster arrives. */}
        {query.loading ? <CardSkeleton lines={4} label="Loading this cluster" /> : null}

        {cluster ? (
          <>
            <ClusterSlab cluster={cluster} busy={checking || rotating} actions={actions} />
            {admin ? (
              <AdminDashboard cluster={cluster} username={username} onInstall={() => setInstallOpen(true)} />
            ) : (
              <WorkloadDashboard cluster={cluster} username={username} />
            )}
          </>
        ) : null}
      </div>

      {drawerOpen && cluster ? (
        <KubeconfigDrawer cluster={cluster} onClose={() => setDrawerOpen(false)} />
      ) : null}

      {installOpen && cluster ? (
        <AgentInstallSheet
          cluster={cluster}
          rotated={rotated ?? undefined}
          onClose={() => {
            setInstallOpen(false)
            setRotated(null)
            setParams(
              (current) => {
                const next = new URLSearchParams(current)
                next.delete(INSTALL_PARAM)
                return next
              },
              { replace: true },
            )
          }}
        />
      ) : null}

      {requesting && cluster ? (
        <JitRequestModal
          cluster={cluster}
          onClose={() => setRequesting(false)}
          onCreated={() => {
            setRequesting(false)
            setRequested(true)
          }}
        />
      ) : null}
    </AppShell>
  )
}

/* A button on the slab: the template's pill shape, a touch taller. */
const SLAB_BUTTON = 'h-10 rounded-full px-4'

/* The environment on the dark plate, in the slab's own state tones: the
   page's EnvironmentTag is text on nothing, and its light-deck rust and amber
   are taken dark for a white page, not for this one. */
const SLAB_ENVIRONMENT: Record<Environment, string> = {
  prod: 'border-slab-danger/50 text-slab-danger',
  staging: 'border-slab-warn/50 text-slab-warn',
  dev: 'border-slab-muted/50 text-slab-muted',
}

/**
 * The cluster's masthead: its name, its environment, whether it can be reached,
 * and what can be done to it. Reachable is a tick; anything else is a word,
 * because anything else is the reason somebody is on this page.
 */
export function ClusterSlab({
  cluster,
  busy,
  actions,
}: {
  cluster: Cluster
  busy: boolean
  actions: ReactNode
}) {
  const reachable = cluster.connection_mode === 'agent' ? linkState(cluster) === 'live' : cluster.status === 'healthy'
  return (
    <section
      aria-labelledby="cluster-slab-name"
      aria-busy={busy}
      className="slab flex flex-wrap items-center justify-between gap-x-6 gap-y-4 rounded-card px-5 py-5 sm:px-7 sm:py-6"
    >
      <div className="flex min-w-0 flex-wrap items-center gap-3">
        <h2
          id="cluster-slab-name"
          className="min-w-0 truncate font-data text-figure text-slab-text sm:text-display"
          translate="no"
        >
          {cluster.name}
        </h2>
        <span
          className={`inline-flex items-center rounded-chip border px-1.5 py-px font-data text-meta uppercase ${SLAB_ENVIRONMENT[cluster.environment]}`}
        >
          {cluster.environment}
        </span>
        {reachable ? (
          <span
            role="img"
            aria-label="Reachable"
            title={cluster.last_checked_at ? `Reachable, checked ${formatInstant(cluster.last_checked_at)}` : 'Reachable'}
            className="text-slab-ok"
          >
            <CircleCheck aria-hidden="true" className="size-5" />
          </span>
        ) : (
          <span className="text-body text-slab-muted">
            <ClusterState cluster={cluster} />
          </span>
        )}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </section>
  )
}

type DashboardTab = 'overview' | 'namespaces' | 'connection'

/** The dashboard's open tab, kept in the address so a tab can be linked to. */
function useDashboardTab(offered: readonly DashboardTab[]): [DashboardTab, (next: DashboardTab) => void] {
  const [params, setParams] = useSearchParams()
  const asked = params.get('tab') as DashboardTab | null
  const tab = asked && offered.includes(asked) ? asked : 'overview'
  const open = (next: DashboardTab) =>
    setParams(
      (current) => {
        const copy = new URLSearchParams(current)
        if (next === 'overview') copy.delete('tab')
        else copy.set('tab', next)
        return copy
      },
      { replace: true },
    )
  return [tab, open]
}

/**
 * The administrator's dashboard: this cluster as an installation. How loaded it
 * is, which namespaces that is, and the facts of the connection, one tab each.
 */
function AdminDashboard({
  cluster,
  username,
  onInstall,
}: {
  cluster: Cluster
  username: string
  onInstall: () => void
}) {
  const navigate = useNavigate()
  const viaAgent = cluster.connection_mode === 'agent'
  // Usage exists only for a cluster kubemg can read through, which is the agent
  // path. A direct-mode cluster has its connection and nothing else to show.
  const [tab, setTab] = useDashboardTab(viaAgent ? ['overview', 'namespaces', 'connection'] : [])
  const connect = () => navigate(clusterPageHref(cluster.id, 'integrations'))

  const failed =
    cluster.status === 'unhealthy' && cluster.status_message ? (
      <Notice tone="error">{cluster.status_message}</Notice>
    ) : null

  if (!viaAgent) {
    return (
      <>
        {failed}
        <Connection cluster={cluster} username={username} />
      </>
    )
  }

  return (
    <>
      {failed}
      <Tabs
        ariaLabel="Cluster dashboard"
        value={tab}
        onChange={setTab}
        options={[
          { value: 'overview', label: 'Overview' },
          { value: 'namespaces', label: 'Namespaces' },
          { value: 'connection', label: 'Connection' },
        ]}
      />
      {tab === 'overview' ? (
        // Node usage and the cluster charts are cluster-wide readings, which a
        // namespace-scoped grant is refused. The answer is known before asking,
        // so it is said: a refused read is a row in the audit trail.
        !cluster.agent_attached ? (
          <div className="card">
            <EmptyState title="Agent not connected" action={<Button onClick={onInstall}>Install agent</Button>} />
          </div>
        ) : cluster.namespaces.length > 0 ? (
          <UsageOutsideGrant cluster={cluster} />
        ) : (
          <>
            <Capacity cluster={cluster} />
            <MetricsPair cluster={cluster} onConfigure={connect}>
              <MetricsChart cluster={cluster} title="CPU" metric="cluster_cpu" />
              <MetricsChart cluster={cluster} title="Memory" metric="cluster_memory" />
            </MetricsPair>
          </>
        )
      ) : null}
      {tab === 'namespaces' ? (
        <MetricComparison cluster={cluster} kinds={CLUSTER_READINGS} onConfigure={connect} />
      ) : null}
      {tab === 'connection' ? <Connection cluster={cluster} username={username} /> : null}
    </>
  )
}

/**
 * The facts of the connection: the link, the two versions, how old it is, and
 * what the signed-in account may do through it.
 */
function Connection({ cluster, username }: { cluster: Cluster; username: string }) {
  const { user } = useAuth()
  const { clusters } = useClusters()
  const viaAgent = cluster.connection_mode === 'agent'
  const link = linkState(cluster)
  // Drift is measured against the newest agent the fleet runs, never a
  // hard-coded release: the same reading the fleet's own "agents behind" takes.
  const newest = newestAgentVersion(clusters)
  const behind =
    viaAgent && cluster.agent_version && newest ? isBehind(cluster.agent_version, newest) : false
  const details = [
    cluster.description ? { term: 'Description', value: cluster.description } : null,
    user?.role === 'admin' && cluster.api_url ? { term: 'API server', value: cluster.api_url } : null,
  ].filter((row) => row !== null)

  return (
    <>
      <section aria-label="Connection" className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        <StatTile
          icon={Waypoints}
          label="Link"
          data={false}
          value={LINK_LABEL[link]}
          tone={link === 'live' ? 'ok' : link === 'down' ? 'danger' : 'neutral'}
        />
        <StatTile
          icon={Boxes}
          label="Kubernetes"
          value={cluster.kubernetes_version ?? 'unknown'}
          dim={!cluster.kubernetes_version}
        />
        {viaAgent ? (
          <StatTile
            icon={Server}
            label="Agent"
            value={cluster.agent_version ?? 'not seen yet'}
            dim={!cluster.agent_version}
            sub={behind && newest ? `behind ${newest}` : undefined}
            tone={behind ? 'warn' : 'neutral'}
          />
        ) : (
          <StatTile icon={Server} label="Connection" data={false} value="Direct" />
        )}
        <StatTile
          icon={CalendarClock}
          label="Registered"
          value={<Age iso={cluster.created_at} />}
          title={formatInstant(cluster.created_at)}
        />
      </section>
      {viaAgent ? null : (
        <Notice tone="warn">
          Direct mode: kubemg does not apply these roles on the cluster, or record calls made with a
          kubeconfig.
        </Notice>
      )}
      <AccessPath cluster={cluster} username={username} />
      {details.length > 0 ? (
        <Panel title="Details" bodyClassName="px-5 py-4">
          <DetailList rows={details} />
        </Panel>
      ) : null}
    </>
  )
}

/**
 * What a developer's dashboard is instead: what is running and what is wrong,
 * with the connection and where their own access stops one tab away.
 */
function WorkloadDashboard({ cluster, username }: { cluster: Cluster; username: string }) {
  const [tab, setTab] = useDashboardTab(['overview', 'connection'])
  return (
    <>
      {cluster.status === 'unhealthy' && cluster.status_message ? (
        <Notice tone="error">{cluster.status_message}</Notice>
      ) : null}
      <Tabs
        ariaLabel="Cluster dashboard"
        value={tab}
        onChange={setTab}
        options={[
          { value: 'overview', label: 'Overview' },
          { value: 'connection', label: 'Connection' },
        ]}
      />
      {tab === 'overview' ? (
        <ClusterWorkloadSummary cluster={cluster} />
      ) : (
        <Connection cluster={cluster} username={username} />
      )}
    </>
  )
}

/**
 * Capacity is what the cluster is actually using, read from its own Metrics
 * API through the same audited tunnel as everything else. It leads with the
 * cluster total as two dials, because the first question is whether the
 * cluster has room; the node list beside them answers the second one, which is
 * whether that room is where the work is — hottest node first, so the one that
 * matters is never below the fold of a long list.
 *
 * There is no chart here on purpose: metrics-server keeps a sliding window of
 * a couple of minutes, so there is no series to draw and pretending otherwise
 * would invent history the cluster does not have. The dials are meters, one
 * sample each; the history sits under this panel, read from a datasource.
 */
function UsageOutsideGrant({ cluster }: { cluster: Cluster }) {
  return (
    <Panel
      title="Usage"
      bodyClassName="p-4"
    >
      <Notice tone="info">
        Your access covers {cluster.namespaces.join(', ')}. Node usage needs the whole cluster.
      </Notice>
    </Panel>
  )
}

function Capacity({ cluster }: { cluster: Cluster }) {
  const [metrics, setMetrics] = useState<NodeMetrics | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  // Which cluster the newest sample belongs to, so an answer that lands after
  // the page has moved on is dropped rather than drawn under another name.
  const active = useRef(cluster.id)
  const { refused, settle } = useRefusalHold()

  const read = useCallback(
    async (quiet = false) => {
      const target = cluster.id
      active.current = target
      try {
        const next = await fetchNodeMetrics(target)
        if (active.current !== target) return
        setMetrics(next)
        setError(null)
        settle(null)
      } catch (err) {
        if (active.current !== target) return
        settle(err)
        // A background sample that fails leaves the last one on screen: this
        // panel is a reading, and taking the numbers away because one poll
        // missed says less than the numbers did.
        if (!quiet) setError(errorMessage(err, 'Could not read this cluster’s usage.'))
      } finally {
        if (active.current === target) setLoading(false)
      }
    },
    [cluster.id, settle],
  )

  useEffect(() => {
    setLoading(true)
    void read()
  }, [read])

  // metrics-server samples every 15s or so; matching it keeps the panel live
  // without spending tunnel round trips on numbers that have not moved — and it
  // stops entirely behind a hidden tab, because a cluster should not be sampled
  // for a panel nobody is looking at.
  // A refused sample is not asked again on the tick (`isRefusal`).
  useLiveTick(useCallback(() => read(true), [read]), { enabled: !refused })

  const summary = metrics?.summary
  const nodes = [...(metrics?.nodes ?? [])].sort(
    (a, b) =>
      Math.max(b.cpu_percent, b.memory_percent) - Math.max(a.cpu_percent, a.memory_percent) ||
      a.name.localeCompare(b.name),
  )

  return (
    <Panel
      title="Usage"
      actions={
        <LinkButton to={`/clusters/${cluster.id}/capacity`} size="sm">
          Capacity
          <ArrowUpRight aria-hidden="true" className="size-3.5" />
        </LinkButton>
      }
      bodyClassName="flex flex-col gap-4 p-4"
    >
      {error ? <Notice tone="error">{error}</Notice> : null}
      {!error && metrics && !metrics.available ? (
        <Notice tone="info">{metrics.reason}</Notice>
      ) : null}
      {/* The dials and the list, at the height they occupy: the panel does
          not grow when the first sample lands. */}
      {loading && !metrics ? (
        <div role="status" aria-busy="true" className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1.7fr)]">
          <span className="sr-only">Reading usage…</span>
          <SkeletonBlock className="h-[252px] rounded-card" />
          <SkeletonBlock className="h-[252px] rounded-card" />
          <SkeletonBlock className="h-[252px] rounded-card" />
        </div>
      ) : null}

      {metrics?.available && summary ? (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1.7fr)]">
          <div className={GAUGE_CARD}>
            <ArcGauge
              label="CPU"
              value={formatCPU(summary.cpu_millicores)}
              percent={summary.cpu_percent}
              capacity={formatCPU(summary.cpu_capacity_millicores)}
            />
          </div>
          <div className={GAUGE_CARD}>
            <ArcGauge
              label="Memory"
              value={formatMemory(summary.memory_bytes)}
              percent={summary.memory_percent}
              capacity={formatMemory(summary.memory_capacity_bytes)}
            />
          </div>

          <section
            aria-label="Usage per node"
            className="flex min-w-0 flex-col rounded-card border border-line-soft sm:col-span-2 lg:col-span-1"
          >
            <header className="flex items-baseline gap-2 border-b border-line-soft px-4 py-3">
              <span className="text-body font-semibold text-fg">Nodes</span>
              <span className="font-data text-meta text-muted tabular-nums">{summary.nodes}</span>
            </header>
            <ul className="flex max-h-[212px] flex-col overflow-y-auto">
              {nodes.map((node) => (
                <li
                  key={node.name}
                  className="flex flex-col gap-2 border-t border-line-soft px-4 py-3 first:border-t-0"
                >
                  <span className="truncate font-data text-body font-medium text-fg" title={node.name}>
                    {node.name}
                  </span>
                  <TickMeter
                    label="CPU"
                    percent={node.cpu_percent}
                    detail={`${formatCPU(node.cpu_millicores)} / ${formatCPU(node.cpu_capacity_millicores)}`}
                    title={`${formatCPU(node.cpu_millicores)} of ${formatCPU(node.cpu_capacity_millicores)}`}
                  />
                  <TickMeter
                    label="Memory"
                    percent={node.memory_percent}
                    detail={`${formatMemory(node.memory_bytes)} / ${formatMemory(node.memory_capacity_bytes)}`}
                    title={`${formatMemory(node.memory_bytes)} of ${formatMemory(node.memory_capacity_bytes)}`}
                  />
                </li>
              ))}
            </ul>
          </section>
        </div>
      ) : null}
    </Panel>
  )
}

/** The plate a dial sits on: the stat tile's fade, without its glyph. */
const GAUGE_CARD =
  'flex min-w-0 items-center justify-center rounded-card border border-line-soft bg-linear-to-b from-raised/70 to-surface px-4 pt-3 pb-4'

/**
 * AccessPath is the chain that decides what access to this cluster can do: who
 * you are, what KubeMG granted you, and where that grant stops. In direct mode
 * the last hop is amber on purpose: no RoleBinding is created in the cluster.
 */
function AccessPath({ cluster, username }: { cluster: Cluster; username: string }) {
  // An agent cluster closes the chain: the installed manifests bind the
  // kubemg:* groups to real ClusterRoles, so the last hop is no longer a gap.
  const viaAgent = cluster.connection_mode === 'agent'

  const hops = [
    { label: 'Identity', value: username, gap: false },
    { label: 'Role', value: cluster.k8s_role, gap: false },
    {
      label: 'Namespaces',
      value: cluster.namespaces.length > 0 ? cluster.namespaces.join(', ') : 'all',
      gap: false,
    },
    viaAgent
      ? { label: 'Cluster RBAC', value: `kubemg:${cluster.k8s_role}`, gap: false }
      : { label: 'Cluster RBAC', value: 'no RoleBinding', gap: true },
  ]

  return (
    <Panel title="Your access">
      <ol className="flex flex-col md:flex-row">
        {hops.map((hop, index) => (
          <li
            key={hop.label}
            className={`relative flex min-w-0 flex-1 flex-col gap-1 border-b border-line-soft px-5 pt-4 pb-3.5 last:border-b-0 md:border-r md:border-b-0 md:last:border-r-0 ${
              hop.gap ? 'bg-warn-soft' : ''
            }`}
          >
            <span className="label">{hop.label}</span>
            <span
              className={`flex items-center gap-1.5 truncate font-data text-body ${
                hop.gap ? 'text-warn' : 'text-fg'
              }`}
              title={hop.value}
            >
              {hop.gap ? <AlertTriangle aria-hidden="true" className="size-3.5 shrink-0" /> : null}
              {hop.value}
            </span>
            {index < hops.length - 1 ? (
              <ChevronRight
                aria-hidden="true"
                className="absolute top-1/2 right-0 hidden size-4 -translate-y-1/2 translate-x-1/2 rounded-full bg-surface text-faint md:block"
              />
            ) : null}
          </li>
        ))}
      </ol>
    </Panel>
  )
}
