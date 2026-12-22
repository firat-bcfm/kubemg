import { type ReactNode, Suspense, lazy, useCallback, useEffect, useState, useSyncExternalStore } from 'react'
import {
  ArrowLeft,
  Ban,
  BellPlus,
  Bug,
  CalendarClock,
  ChevronDown,
  CircleCheck,
  ExternalLink,
  Gauge,
  Layers,
  type LucideIcon,
  Network,
  RefreshCw,
  RotateCcw,
  Server,
  SlidersHorizontal,
  Sparkles,
} from 'lucide-react'
import {
  errorMessage,
  fetchInvestigateOffer,
  fetchObservability,
  fetchPod,
  fetchPodOperations,
  fetchResourceDescribe,
} from '../api/client'
import { queryKey, useCachedQuery } from '../lib/query'
import { followWrite, useLiveTick, useRefusalHold } from '../lib/live'
import type {
  Alarm,
  Cluster,
  DebugContainerResult,
  HelmRelease,
  K8sEvent,
  Pod,
  ResourceCondition,
  ResourceDescribeResult,
  ResourceField,
} from '../api/types'
import { ARGO_INSTANCE_LABEL, argoApplicationHref, useClusterConsole } from '../lib/consoles'
import type { ResourceKey } from '../lib/resources'
import type { SelectedRow } from '../lib/selection'
import { selectionKey } from '../lib/selection'
import { podStateWord, podTone, type Tone } from '../lib/status'
import { NEGATIVE_CONDITIONS, glanceFor } from '../lib/objectGlance'
import { ConditionTiles, ObjectGlance } from './ObjectGlance'
import { DebugContainerSheet } from './DebugContainerSheet'
import { PodContainerSheet } from './PodContainerSheet'
import { PodResizeSheet } from './PodResizeSheet'
import { AlarmComposer } from './AlarmComposer'
import type { AlarmTarget } from './AlarmComposer'
import { KubernetesComponentsPanel, VulnerabilityPanel } from './VulnerabilityPanel'
import { mayAskForVulns, showsVulnerabilities } from '../lib/vulnFindings'
import { GitopsObjectPanel } from './GitopsObjectPanel'
import { ObjectSettings } from './ObjectSettings'
import { ObjectAlertsPanel } from './ObjectAlertsPanel'
import { canInvestigate, needsLook } from '../lib/investigate'
import { ask, conversationOf, wasTold, watchInvestigations } from '../lib/investigations'
import { hasAlerting, supportsAlarms } from '../lib/alerting'
import { InvestigatePanel } from './InvestigatePanel'
import { HelmHistoryPanel } from './HelmHistoryPanel'
import { HelmValuesPanel } from './HelmValuesPanel'
import { LogExplorer } from './LogExplorer'
import { ReachabilityTab } from './NetworkPolicyReachability'
import { TrafficMapPanel } from './TrafficMap'
import { ConfigDataPanel } from './ConfigDataPanel'
import { type ContainerChanges, PodLogView, PodOverview } from './PodPanels'
import { WorkloadActionDialog } from './WorkloadActionDialog'
import type { WorkloadActionName, WorkloadActionTarget } from './WorkloadActionDialog'
import {
  hasPodLabels,
  supportsCordon,
  supportsRolloutHistory,
  supportsWorkloadLogs,
  supportsWorkloadPods,
  workloadCapability,
} from '../lib/workloads'
import { WorkloadHistoryPanel } from './WorkloadHistoryPanel'
import { WorkloadLogView } from './WorkloadLogView'
import { WorkloadPodsView } from './WorkloadPodsView'
import { YamlPanel } from './YamlPanel'
import {
  Age,
  Button,
  IconButton,
  Notice,
  Panel,
  Pill,
  Segmented,
  Select,
  Sheet,
  Tabs,
} from './primitives'
import { useConfirm } from '../state/confirm-context'

// The terminal emulator is by far the heaviest thing in the app and most
// sessions never open one, so it is fetched on demand rather than shipped to
// everyone who loads the console.
const PodTerminal = lazy(() =>
  import('./PodTerminal').then((module) => ({ default: module.PodTerminal })),
)

/**
 * Which face of the object the drawer opens on. `values` and `history` are the
 * Helm ones and appear only for a release, which has no manifest for `yaml` to
 * address and no API object for `describe` to read.
 */
export type DetailTab =
  | 'overview'
  | 'describe'
  | 'yaml'
  | 'logs'
  | 'values'
  | 'history'
  | 'reachability'
  | 'investigate'

/** The kinds whose Overview leads with a traffic map: the three routes
    forward, a Service back to the routes that reach it. */
const TRAFFIC_KINDS: ReadonlySet<string> = new Set([
  'ingresses',
  'httproutes',
  'virtualservices',
  'services',
])

/** The kinds whose Overview draws what their pods need in order to start. */
const DEPENDENCY_KINDS: ReadonlySet<string> = new Set([
  'deployments',
  'statefulsets',
  'daemonsets',
  'replicasets',
  'jobs',
  'cronjobs',
  'pods',
])

/** Which stream the logs tab is showing. */
type StreamView = 'logs' | 'history' | 'terminal'

/** DetailTarget is one object, addressed the way the sidebar addresses it. */
export interface DetailTarget {
  kind: ResourceKey
  /** The singular label for this kind, for the drawer's eyebrow. */
  label: string
  name: string
  namespace?: string
  /**
   * The row, when the row was a pod. A pod is not a special kind of object —
   * it opens in this same drawer — but there is more to show for one, and the
   * list already holds everything the usage and container panels need without a
   * second read.
   */
  pod?: Pod
  /**
   * The row, when the row was a Helm release. A release is not an API object —
   * it is a Secret holding a compressed blob — so it has neither a manifest nor
   * a describe, and its values are the whole of what there is to show. It opens
   * here anyway rather than in a drawer of its own: reaching a release and
   * reaching a Deployment should not be two different motions.
   */
  release?: HelmRelease
  tab?: DetailTab
  /** Opens the YAML or values tab ready to type, for the row's *Edit* action. */
  editing?: boolean
  /** Opens with the Scale or Restart dialog asking, for an assistant's suggestion. */
  action?: WorkloadActionName
  /** What an assistant's answer was about, when a reference in it led here: the
      way back to the answer. */
  from?: DetailTarget
}

/**
 * One object, in every form KubeMG can show it, and the writes that act on it.
 *
 * Before this there were three drawers — a pod's, a manifest's, and nothing at
 * all for the rest — and moving between them meant closing one and finding the
 * row again. They are tabs now, over one object, because that is what an
 * operator is actually doing: seeing that something is not ready, asking why,
 * and then changing it. The three questions are one investigation.
 *
 * A Helm release's values are a tab here for the same reason rather than a
 * drawer of their own. A workload's Scale and Restart are not: each is one short
 * question, so it is asked in a dialog in the middle of the screen, the same one
 * the list's row menu opens.
 *
 * It opens `wide` rather than `lg` for the same reason: the content here is
 * tables and manifests, where the constraint is the line rather than the form,
 * and a 680px column turns an event message into six wrapped rows.
 *
 * Everything on every tab is read through the agent tunnel under the caller's
 * own identity — the cluster's RBAC decides what comes back, and every read is
 * in the audit trail.
 */
export function ResourceDetailDrawer({
  cluster,
  target,
  onClose,
  onOpen,
  onCordon,
}: {
  cluster: Cluster
  target: DetailTarget
  onClose: () => void
  /**
   * Opens a different object in this same drawer. Only the Pods tab uses it
   * today, to jump from a workload to one of its own pods without closing and
   * reopening — every other tab already addresses the object the drawer was
   * opened on.
   */
  onOpen?: (target: DetailTarget) => void
  /**
   * Cordoning or uncordoning this object, when it is a Node. It opens the same
   * confirmation the list's row menu does — one row in it — because a write
   * this consequential gets one surface that says what is about to happen and
   * reports what did, whether it was reached from the list or from here.
   */
  onCordon?: (row: SelectedRow) => void
}) {
  const confirm = useConfirm()
  const release = target.release
  // A release's two faces are not the object tabs, so an inherited `overview`
  // would land on a tab it does not have; anything else the row asked for is
  // honoured, which is how a History row action opens on the history.
  const [tab, setTab] = useState<DetailTab>(
    release
      ? target.tab === 'history'
        ? 'history'
        : 'values'
      : (target.tab ?? 'overview'),
  )
  const [describe, setDescribe] = useState<ResourceDescribeResult | null>(null)
  const [loading, setLoading] = useState(!release)
  const [error, setError] = useState<string | null>(null)
  const [dirty, setDirty] = useState(false)

  /*
   * The row the drawer was opened from, until something here changes the pod.
   * From then on it is re-read with everything else on screen: a resize is
   * accepted long before the node has applied it, and the row cannot say so.
   */
  const [reread, setReread] = useState<Pod | null>(null)
  const [changing, setChanging] = useState(false)
  const pod = reread ?? target.pod
  const podName = target.pod?.name
  const podNamespace = target.pod?.namespace
  useLiveTick(
    useCallback(async () => {
      if (!podName || !podNamespace) return
      try {
        setReread(await fetchPod(cluster.id, podNamespace, podName))
      } catch {
        // The last reading stays; the describe beside it reports a pod that went.
      }
    }, [cluster.id, podName, podNamespace]),
    { enabled: changing },
  )
  const [resizing, setResizing] = useState(false)
  const [adding, setAdding] = useState(false)
  const operations = useCachedQuery(
    target.pod ? queryKey('pod-operations', cluster.id) : null,
    () => fetchPodOperations(cluster.id),
  )
  const [container, setContainer] = useState(pod?.containers[0]?.name ?? '')
  // Three streams, not two. `logs` tails this pod live through the tunnel;
  // `history` searches what the cluster's aggregator kept, which is the only one
  // of the three that still answers after the pod is gone.
  const [shell, setShell] = useState<StreamView>('logs')
  // The pod that has no shell of its own: a debug container is written first,
  // and only once it exists does the container picker and the terminal below
  // address it — see DebugContainerSheet.
  const [debugging, setDebugging] = useState(false)
  // Which container, if any, is a debug one this drawer just started — its
  // default image has no bash, so the terminal opens with sh instead. Cleared
  // whenever the operator picks a different container by hand.
  const [debugContainer, setDebugContainer] = useState<string | null>(null)
  // A container the pod's own list has not caught up to yet — the debug
  // container this drawer just added — is still worth addressing, so it is
  // appended rather than left off the picker entirely.
  const containerNames = pod?.containers.map((entry) => entry.name) ?? []
  const containerOptions =
    container && !containerNames.includes(container) ? [...containerNames, container] : containerNames

  // The two workload writes, offered where the object is being read.
  const [action, setAction] = useState<WorkloadActionName | null>(target.action ?? null)
  const capability = workloadCapability(target.kind)

  /*
   * "Create an alarm for this". The button sits in the toolbar so it is in
   * reach from any tab, but the composer and the Alerts panel live on the
   * Overview under Dependencies — what the pods need to start is read first —
   * so the button takes the operator down to them. The revision re-reads the
   * panel's alarm list once one is saved.
   *
   * None of it is offered until the cluster has an Alertmanager registered:
   * an alarm cannot be created without one, and a panel that only says so is
   * noise on every drawer of a cluster that does not alert.
   */
  const alarmKind = supportsAlarms(target.kind) && Boolean(target.namespace) && !target.release
  const observability = useCachedQuery(alarmKind ? queryKey('observability', cluster.id) : null, () =>
    fetchObservability(cluster.id),
  )
  const alerting = hasAlerting(observability.data?.sources)
  const alarmTarget: AlarmTarget | null =
    alarmKind && alerting && target.namespace
      ? { kind: target.kind, label: target.label, name: target.name, namespace: target.namespace }
      : null
  const [alarmEditor, setAlarmEditor] = useState<{ editing: Alarm | null } | null>(null)
  const [alarmRevision, setAlarmRevision] = useState(0)
  const openAlarm = (editing: Alarm | null) => {
    setAlarmEditor({ editing })
    if (tab !== 'overview') setTab('overview')
  }

  /*
   * A workload's logs are its pods' logs. Almost nothing anyone asks of a log is
   * about one pod — a Deployment fails on one replica out of ten, and finding
   * which one meant opening ten drawers — so a workload gets the same tab, backed
   * by the pooled view instead of the single-pod one. It needs a namespace,
   * because a pod set is resolved inside one.
   */
  const workloadLogs = !pod && !!target.namespace && supportsWorkloadLogs(target.kind)

  /*
   * A workload's health is its pods' health. The tab is gated the same way the
   * logs one is — a namespace to resolve pods inside, and never on a pod itself,
   * which already has this in its Overview — but the set of kinds is wider: a
   * CronJob has no selector for the logs view to read, yet its Jobs' pods are
   * exactly what "is the last run still going, and is it healthy" needs.
   */
  const workloadPods = !pod && !!target.namespace && supportsWorkloadPods(target.kind)

  // Asking the assistant why this is not healthy. Nothing about it is drawn
  // until an administrator has connected a model.
  const subject =
    !release && canInvestigate(target.kind, target.namespace)
      ? { clusterId: cluster.id, kind: target.kind, namespace: target.namespace, name: target.name }
      : null
  const offer = useCachedQuery(subject ? 'investigate-offer' : null, fetchInvestigateOffer)
  const conversation = useSyncExternalStore(watchInvestigations, () =>
    subject ? conversationOf(subject) : null,
  )
  const asked = Boolean(conversation?.length)

  // A describe refused (the object was deleted, the grant changed) is not asked
  // again on the tick; opening the drawer again or Refresh does.
  const { refused, settle } = useRefusalHold()

  const load = useCallback(
    async (quiet = false) => {
      // There is no object to describe for a Helm release, and asking would be a
      // read of a kind the cluster does not serve.
      if (release) return
      if (!quiet) setLoading(true)
      try {
        const next = await fetchResourceDescribe(
          cluster.id,
          target.kind,
          target.name,
          target.namespace,
        )
        setDescribe(next)
        setError(null)
        settle(null)
      } catch (err) {
        settle(err)
        // A quiet re-read that fails leaves the description on screen. The next
        // one says the same thing if it is real, and an object that has actually
        // been deleted is a state the list behind this drawer already shows.
        if (!quiet) {
          setError(errorMessage(err, 'Could not describe this object.'))
          setDescribe(null)
        }
      } finally {
        if (!quiet) setLoading(false)
      }
    },
    [cluster.id, target.kind, target.name, target.namespace, release, settle],
  )

  // The describe read backs both the overview and the events tab, so it happens
  // once when the drawer opens rather than on every tab switch. The YAML tab
  // reads separately because it is the only one that needs the whole object.
  useEffect(() => {
    void load()
  }, [load])

  /*
   * And it re-reads on the console's live cadence, because this is the surface
   * somebody watches while they wait: the events under a pod that is not coming
   * up are the whole reason this tab exists, and they arrive one at a time. The
   * It runs only for the two tabs the description is actually drawn on. The YAML
   * tab reads its own object and must not have a buffer replaced under a
   * half-typed change; a terminal or a log tail is already the live thing on
   * screen, and re-describing the pod behind it would be two audited reads every
   * fifteen seconds that nobody is looking at.
   */
  useLiveTick(useCallback(() => load(true), [load]), {
    enabled: !release && !refused && (tab === 'overview' || tab === 'describe'),
  })

  // Closing on a half-typed manifest or set of values throws the edit away, and
  // so does opening another tab, so both ask first. Escape reaches the same
  // guard, because the Sheet closes through it too.
  const leaveEdit = useCallback(
    (body: string, leave: () => void) => {
      if (!dirty) {
        leave()
        return
      }
      void confirm({ title: 'Discard your unsaved changes?', body, confirmLabel: 'Discard' }).then(
        (agreed) => {
          if (agreed) leave()
        },
      )
    },
    [confirm, dirty],
  )

  const close = useCallback(
    () => leaveEdit('Closing discards what you typed.', onClose),
    [leaveEdit, onClose],
  )

  const openTab = (next: DetailTab) =>
    leaveEdit('Leaving this tab discards what you typed.', () => setTab(next))

  const tabs: Array<{ value: DetailTab; label: string; count?: number }> = release
    ? // A release has two faces: what it is set to, and what it has been. The
      // second is the only place a rollback can be offered from, since choosing
      // one means reading the revisions to choose between.
      [
        { value: 'values', label: 'Values' },
        { value: 'history', label: 'History' },
      ]
    : [
        { value: 'overview', label: 'Overview' },
        {
          value: 'describe',
          label: 'Describe & Events',
          count: describe?.events_available ? describe.events.length : undefined,
        },
        { value: 'yaml', label: 'YAML' },
      ]
  // A Deployment/StatefulSet/DaemonSet keeps its own revision trail in the
  // cluster — a ReplicaSet or a ControllerRevision per rollout — which is the
  // native counterpart of the Helm release's History tab above, and needs a
  // namespace to address for the same reason the pooled log view does.
  if (!release && target.namespace && supportsRolloutHistory(target.kind)) {
    tabs.push({ value: 'history', label: 'History' })
  }
  if (!release && pod) tabs.push({ value: 'logs', label: 'Logs & Terminal' })
  // A workload has no terminal and no history of its own — there is no one pod to
  // attach to, and the history view searches by pod — so the tab is named for
  // what it holds.
  else if (!release && workloadLogs) tabs.push({ value: 'logs', label: 'Logs' })
  // Gated to the kinds that carry pod labels — what a NetworkPolicy's
  // podSelector actually matches against — and to an object that has a
  // namespace at all, which every one of those kinds does.
  if (!release && target.namespace && hasPodLabels(target.kind)) {
    tabs.push({ value: 'reachability', label: 'Reachability' })
  }

  // Beside the Overview it explains. It stays once something was asked, so the
  // answer is still there when the object has recovered.
  const host = offer.data?.available ? (offer.data.host ?? '') : ''
  const unwell = needsLook(target.kind, describe, pod, failing(describe?.conditions).length > 0)
  if (subject && host && (asked || tab === 'investigate')) {
    tabs.splice(1, 0, { value: 'investigate', label: 'Investigate' })
  }

  const investigate = () =>
    leaveEdit('Leaving this tab discards what you typed.', () => {
      setTab('investigate')
      // The first time, the panel says where the logs go and waits to be told.
      if (subject && !asked && wasTold(host)) void ask(subject, host, '')
    })

  // A reference in an answer. One to this same object changes the view; the
  // drawer is keyed by object, so any other is a new one that knows the way back.
  const openReference = async (to: DetailTarget) => {
    if (to.kind === target.kind && to.name === target.name && to.namespace === target.namespace) {
      if (to.action) setAction(to.action)
      else if (to.editing) onOpen?.({ ...to, pod, from: target.from })
      if (!to.action) setTab(to.tab ?? 'overview')
      return
    }
    const from: DetailTarget = { ...target, pod, tab: 'investigate', editing: undefined, action: undefined }
    if (to.kind !== 'pods' || !to.namespace) {
      onOpen?.({ ...to, from })
      return
    }
    try {
      onOpen?.({ ...to, from, pod: await fetchPod(cluster.id, to.namespace, to.name) })
    } catch {
      // Gone, or not theirs to read. The drawer says which.
      onOpen?.({ ...to, from, tab: to.tab === 'logs' ? undefined : to.tab })
    }
  }

  // What the object says it is running, for the scale dialog's prefill. It comes
  // from the describe already on screen rather than from a read of its own.
  const replicas = numericField(describe?.spec_summary, 'replicas')
  // A node's own off switch, for the Cordon/Uncordon button's word — same
  // source, same reason: no second read to learn what the drawer already has.
  const unschedulable = booleanField(describe?.spec_summary, 'unschedulable')

  // What else reconciles this object, read server-side off its own tracking
  // metadata. Every write surface below says so before it writes.
  const managedBy = describe?.managed_by

  // The Argo CD application, from managed_by where that names one — which is
  // the only way to find it under annotation tracking, Argo CD 3.0's default —
  // and from the instance label where managed_by names something nearer.
  const argocd = useClusterConsole(cluster.id, 'argocd')
  const argoApp = argocd
    ? managedBy?.manager === 'argocd'
      ? argoApplicationHref(argocd.url, managedBy.name, managedBy.namespace)
      : argoApplicationHref(argocd.url, describe?.labels?.[ARGO_INSTANCE_LABEL] ?? '')
    : ''

  const actionTarget: WorkloadActionTarget | null = action
    ? {
        action,
        kind: target.kind,
        label: describe?.kind || target.label,
        name: target.name,
        namespace: target.namespace,
        replicas,
        managedBy,
      }
    : null

  const state = objectState(describe, pod)

  /*
   * The drawer belongs to the cluster it was opened on. Back, or a link, can
   * change the cluster under a page that stays mounted, and everything here that
   * writes would then write to an object of the same name on the next one.
   */
  const [openedOn] = useState(cluster.id)
  const moved = cluster.id !== openedOn
  useEffect(() => {
    if (moved) onClose()
  }, [moved, onClose])
  if (moved) return null

  return (
    <Sheet
      beside
      width="wide"
      canvas
      eyebrow={
        <>
          {cluster.name}
          {target.namespace ? ` · ${target.namespace}` : ''} · {target.label}
          {!pod && describe?.created_at ? (
            <>
              {' '}
              · <Age iso={describe.created_at} />
            </>
          ) : null}
        </>
      }
      title={<span className="font-data">{target.name}</span>}
      onClose={close}
      status={state.map(({ tone, word }) => (
        <Pill key={word} tone={tone}>
          {word}
        </Pill>
      ))}
      actions={
        <>
          {/* A workload's two writes sit with the object rather than only in the
              list it came from: seeing that something is not ready and rolling
              it is one investigation. */}
          {capability?.scale ? (
            <Button
              type="button"
              size="sm"
              variant="secondary"
              onClick={() => setAction('scale')}
            >
              <SlidersHorizontal aria-hidden="true" className="size-4" />
              Scale
            </Button>
          ) : null}
          {capability?.restart ? (
            <Button
              type="button"
              variant="secondary"
              onClick={() => setAction('restart')}
            >
              <RotateCcw aria-hidden="true" className="size-4" />
              Restart
            </Button>
          ) : null}

          {/* Only where the cluster serves it: an older one would answer with a
              404 to a form somebody had already filled in. */}
          {pod?.phase === 'Running' && operations.data?.resize ? (
            <Button
              type="button"
              size="sm"
              variant="secondary"
              onClick={() => {
                setResizing(true)
                setChanging(true)
              }}
            >
              <Gauge aria-hidden="true" className="size-4" />
              Resize
            </Button>
          ) : null}

          {/* A node's own control, and the only one it has: there is no
              replica count to set and no pod template to roll. It opens the
              same confirmation the Nodes list offers from its row menu. */}
          {supportsCordon(target.kind) && onCordon ? (
            <Button
              type="button"
              variant="secondary"
              onClick={() =>
                onCordon({
                  key: selectionKey('nodes', undefined, target.name),
                  kind: 'nodes',
                  label: 'Node',
                  name: target.name,
                  unschedulable,
                })
              }
            >
              {unschedulable ? (
                <CircleCheck aria-hidden="true" className="size-4" />
              ) : (
                <Ban aria-hidden="true" className="size-4" />
              )}
              {unschedulable ? 'Uncordon' : 'Cordon'}
            </Button>
          ) : null}

          {/* A release refreshes from its own panel, which is the only thing
              there is to re-read for one. */}
          {release ? null : (
            <IconButton label="Refresh" type="button" onClick={() => void load()} disabled={loading}>
              <RefreshCw aria-hidden="true" className={`size-4 ${loading ? 'animate-spin' : ''}`} />
            </IconButton>
          )}
        </>
      }
    >
      {/* The tab bar is the drawer's own toolbar: pinned under the title while
          the body scrolls, so moving from a long overview to the events never
          means scrolling back up to find the control. It sits on the sheet's
          surface, across the full width, the way the page's own header sits
          over the canvas. What kind the object is lives in the summary card
          below and the line under the title — not a third time here. There
          is no bottom padding: the open tab's underline sits on the bar's own
          rule, so the strip reads as the edge of the view it opens. */}
      <div className="sticky -top-4 z-10 -mx-5 -mt-4 flex shrink-0 flex-wrap items-end gap-x-3 border-b border-line-soft bg-surface px-5 pt-1">
        {tabs.length > 1 ? (
          <Tabs<DetailTab> ariaLabel="Resource view" value={tab} onChange={openTab} options={tabs} />
        ) : null}

        <div className="ml-auto flex min-h-10 min-w-0 flex-wrap items-center justify-end gap-2 py-1.5 empty:hidden">
          {target.from && onOpen ? (
            <Button type="button" size="sm" variant="ghost" onClick={() => target.from && onOpen(target.from)}>
              <ArrowLeft aria-hidden="true" className="size-4" />
              Back to the answer
            </Button>
          ) : null}
          {subject && host && unwell && !asked && tab !== 'investigate' ? (
            <Button type="button" size="sm" onClick={investigate}>
              <Sparkles aria-hidden="true" className="size-4" />
              Investigate
            </Button>
          ) : null}
          {alarmTarget ? (
            <Button type="button" size="sm" variant="primary" onClick={() => openAlarm(null)}>
              <BellPlus aria-hidden="true" className="size-4" />
              Create alarm
            </Button>
          ) : null}
          {/* What deployed this. A workload that keeps reverting was reverted by
              something, and the label Argo writes on everything it owns is the
              one thing needed to open the application that owns it. A path, so
              it is built here — unlike Grafana's Explore link, which carries a
              query and is therefore always the server's to write. */}
          {argoApp ? (
            <a
              href={argoApp}
              target="_blank"
              rel="noreferrer noopener"
              className="inline-flex items-center gap-1.5 rounded-control border border-line px-2.5 py-1 text-meta text-muted transition-colors duration-300 hover:border-faint/60 hover:text-fg"
              title="Open the Argo CD application that owns this object"
            >
              <ExternalLink aria-hidden="true" className="size-3.5" />
              Argo CD
            </a>
          ) : null}

          {/* The container picker only applies to the streams, and only where
              there is more than one container to pick between. A debug
              container the pod's own list does not know about yet — the
              drawer opened before the read that would show it — stays
              addressable all the same, appended rather than lost. */}
          {pod && containerOptions.length > 1 && tab === 'logs' ? (
            <div className="w-44">
              <Select
                aria-label="Container"
                size="sm"
                value={container}
                onChange={(event) => {
                  setContainer(event.target.value)
                  setDebugContainer(null)
                }}
              >
                {containerOptions.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </Select>
            </div>
          ) : null}
        </div>
      </div>

      {error ? <Notice tone="error">{error}</Notice> : null}

      {actionTarget ? (
        <WorkloadActionDialog
          cluster={cluster}
          target={actionTarget}
          onClose={() => setAction(null)}
        />
      ) : null}

      {resizing && pod ? (
        <PodResizeSheet cluster={cluster} pod={pod} onClose={() => setResizing(false)} />
      ) : null}

      {adding && pod ? (
        <PodContainerSheet cluster={cluster} pod={pod} onClose={() => setAdding(false)} />
      ) : null}

      {tab === 'history' && release ? (
        <HelmHistoryPanel cluster={cluster} release={release} onApplied={followWrite} />
      ) : null}

      {tab === 'history' && !release && target.namespace && supportsRolloutHistory(target.kind) ? (
        <WorkloadHistoryPanel
          cluster={cluster}
          kind={target.kind}
          name={target.name}
          namespace={target.namespace}
          label={describe?.kind || target.label}
          managedBy={managedBy}
          onApplied={async () => {
            // The object behind this drawer, and the list it was opened from,
            // are both stale the moment a rollback writes a new revision.
            await load()
            followWrite()
          }}
        />
      ) : null}

      {tab === 'values' && release ? (
        <HelmValuesPanel
          cluster={cluster}
          release={release}
          editing={target.editing}
          onDirtyChange={setDirty}
          onApplied={followWrite}
        />
      ) : null}

      {tab === 'overview' ? (
        <OverviewTab
          cluster={cluster}
          pod={pod}
          containerChanges={
            pod?.phase === 'Running' && operations.data?.containers
              ? {
                  onAdd: () => {
                    setAdding(true)
                    setChanging(true)
                  },
                  onRemoving: () => setChanging(true),
                }
              : undefined
          }
          describe={describe}
          loading={loading}
          workloadPods={workloadPods}
          kind={target.kind}
          name={target.name}
          namespace={target.namespace}
          onOpenPod={(row) =>
            onOpen?.({ kind: 'pods', label: 'Pod', name: row.name, namespace: row.namespace, pod: row })
          }
          onOpen={onOpen}
          alarms={
            alarmTarget
              ? {
                  target: alarmTarget,
                  revision: alarmRevision,
                  composer: alarmEditor ? (
                    <AlarmComposer
                      key={alarmEditor.editing?.name ?? 'new'}
                      cluster={cluster}
                      target={alarmTarget}
                      editing={alarmEditor.editing}
                      conditions={describe?.conditions}
                      pod={pod}
                      onClose={() => setAlarmEditor(null)}
                      onSaved={() => {
                        setAlarmEditor(null)
                        setAlarmRevision((value) => value + 1)
                      }}
                    />
                  ) : null,
                  onEdit: (alarm) => openAlarm(alarm),
                }
              : undefined
          }
        />
      ) : null}

      {tab === 'investigate' && subject && host ? (
        <InvestigatePanel
          on={subject}
          host={host}
          label={target.label}
          conversation={conversation ?? []}
          onOpen={onOpen ? openReference : undefined}
        />
      ) : null}

      {tab === 'describe' ? <DescribeTab describe={describe} loading={loading} /> : null}

      {tab === 'reachability' && target.namespace ? (
        <ReachabilityTab
          cluster={cluster}
          kind={target.kind}
          name={target.name}
          namespace={target.namespace}
        />
      ) : null}

      {tab === 'yaml' ? (
        <YamlPanel
          cluster={cluster}
          kind={target.kind}
          name={target.name}
          namespace={target.namespace}
          editing={target.editing}
          managedBy={managedBy}
          onDirtyChange={setDirty}
          onApplied={async () => {
            await load()
            followWrite()
          }}
        />
      ) : null}

      {tab === 'logs' && pod ? (
        <div className="flex min-h-0 flex-1 flex-col gap-3">
          <div className="flex items-center gap-2">
            <Segmented<StreamView>
              ariaLabel="Stream"
              value={shell}
              onChange={setShell}
              options={[
                { value: 'logs', label: 'Live' },
                { value: 'history', label: 'History' },
                { value: 'terminal', label: 'Terminal' },
              ]}
            />
            {shell === 'terminal' ? (
              <Button
                variant="ghost"
                size="sm"
                className="ml-auto"
                onClick={() => setDebugging(true)}
                title="Add a throwaway debug container"
              >
                <Bug aria-hidden="true" className="size-3.5" />
                Debug
              </Button>
            ) : null}
          </div>
          {shell === 'logs' ? (
            <PodLogView cluster={cluster} pod={pod} container={container} />
          ) : null}
          {shell === 'history' ? (
            <LogExplorer
              cluster={cluster}
              namespace={pod.namespace}
              pod={pod.name}
              container={container}
            />
          ) : null}
          {shell === 'terminal' ? (
            <Suspense fallback={<p className="text-body text-muted">Loading the terminal…</p>}>
              {/* Keyed on the container so switching to (or away from) a debug
                  one is a fresh terminal instance, not a socket reopened on top
                  of state — including the shell picker's own default, which a
                  busybox debug image needs to be sh rather than bash. */}
              <PodTerminal
                key={container}
                clusterId={cluster.id}
                namespace={pod.namespace}
                pod={pod.name}
                container={container}
                defaultShell={container === debugContainer ? '/bin/sh' : undefined}
              />
            </Suspense>
          ) : null}
        </div>
      ) : null}

      {debugging && pod ? (
        <DebugContainerSheet
          cluster={cluster}
          pod={pod}
          onClose={() => setDebugging(false)}
          onStarted={(result: DebugContainerResult) => {
            // The exec half addresses the container that was just created,
            // never the one the session was asked against — that is the
            // whole point of an ephemeral container by name.
            setContainer(result.container)
            setDebugContainer(result.container)
            setDebugging(false)
          }}
        />
      ) : null}

      {tab === 'logs' && !pod && workloadLogs && target.namespace ? (
        <WorkloadLogView
          cluster={cluster}
          kind={target.kind}
          name={target.name}
          namespace={target.namespace}
          label={describe?.kind || target.label}
        />
      ) : null}
    </Sheet>
  )
}

/**
 * numericField reads one value out of a flattened describe. The summary renders
 * every value as text, so a count comes back as one — and a field that was
 * truncated away, or that this kind does not have, is simply absent.
 */
function numericField(fields: ResourceField[] | undefined, path: string): number | undefined {
  const found = fields?.find((field) => field.path === path)
  if (!found) return undefined
  const value = Number(found.value)
  return Number.isInteger(value) ? value : undefined
}

/** The node's own off switch, read off the describe flatten rather than a
    second call — an absent field is the API server's default, schedulable. */
function booleanField(fields: ResourceField[] | undefined, path: string): boolean {
  return fields?.find((field) => field.path === path)?.value === 'true'
}

/** failing picks out the conditions an operator needs to see before anything else. */
function failing(conditions: ResourceCondition[] | undefined): ResourceCondition[] {
  return (conditions ?? []).filter(
    (condition) =>
      // A `Ready`/`Available` that is not True is a problem; a `Failed` or a
      // `Pressure` that *is* True is the same problem stated the other way up.
      (condition.status === 'False' && !NEGATIVE_CONDITIONS.test(condition.type)) ||
      (condition.status === 'True' && NEGATIVE_CONDITIONS.test(condition.type)),
  )
}


function OverviewTab({
  cluster,
  pod,
  containerChanges,
  describe,
  loading,
  workloadPods,
  kind,
  name,
  namespace,
  onOpenPod,
  onOpen,
  alarms,
}: {
  cluster: Cluster
  pod?: Pod
  containerChanges?: ContainerChanges
  describe: ResourceDescribeResult | null
  loading: boolean
  /** Whether this kind's pods can be resolved — see `supportsWorkloadPods`. */
  workloadPods: boolean
  kind: ResourceKey
  name: string
  namespace?: string
  onOpenPod: (pod: Pod) => void
  /** Opens a hop of the traffic map in this same drawer. */
  onOpen?: (target: DetailTarget) => void
  /** The Alerts panel, for a kind alarms can be written for. */
  alarms?: {
    target: AlarmTarget
    revision: number
    /** The open composer, drawn above the Alerts panel. */
    composer: ReactNode
    onEdit: (alarm: Alarm) => void
  }
}) {
  if (loading && !describe) return <p className="text-body text-muted">Reading the object…</p>
  if (!describe) return null

  /*
   * The order is what an operator reads in: the facts first, then the numbers,
   * then health, and only then the wiring. Labels and annotations are last on
   * purpose — a chatty object has thirty of them, and putting them above the
   * usage meters buries the reading somebody opened the drawer for behind a
   * wall of chips.
   *
   * Every band is a card on the drawer's canvas, the way a page is cards on
   * the deck: the facts used to be a bare two-column grid stretched across
   * 85vw, a term on the far left and its pair on the far right, which read
   * as loose text rather than as the object's identity.
   */
  // A wrapper rather than a fragment: the sheet's body is a flex column, and
  // a card that clips its own corners would otherwise be squeezed to its
  // header instead of the body scrolling.
  return (
    <div className="flex shrink-0 flex-col gap-4">
      <ObjectSummary describe={describe} pod={pod} kind={kind} />

      {/* A pod has more to say than any other kind: what each container is
          using against its own limit, and how often it has restarted. The list
          row already carries all of it. */}
      {pod ? <PodOverview cluster={cluster} pod={pod} changes={containerChanges} /> : null}

      {/* Whether it still matches Git, where its own metadata says a GitOps
          tool tracks it — the question a hand edit raises, so it sits with the
          object's identity rather than under the wiring. */}
      {describe.managed_by?.manager === 'argocd' || describe.managed_by?.manager === 'flux' ? (
        <GitopsObjectPanel cluster={cluster} kind={kind} name={name} namespace={namespace} />
      ) : null}

      {/* What the cluster's scanner found in this workload's images — with
          the object's identity, because "is this one exposed and fixable" is
          the question an advisory raises. Absent outside the audience. */}
      {showsVulnerabilities(cluster, kind, namespace) && namespace ? (
        <VulnerabilityPanel cluster={cluster} kind={kind} name={name} namespace={namespace} />
      ) : null}
      {/* A node runs the cluster's kubelet and kube-proxy: their findings,
          once for the cluster, on every node. Node OS packages are not
          something upstream Trivy Operator reports. */}
      {kind === 'nodes' && mayAskForVulns(cluster) ? <KubernetesComponentsPanel cluster={cluster} /> : null}

      {/* A ConfigMap or a Secret is opened for what it holds, not for its
          metadata — so that leads, one key at a time. */}
      {namespace && (kind === 'configmaps' || kind === 'secrets') ? (
        <Panel title="Data" bodyClassName="px-5 py-4">
          <ConfigDataPanel cluster={cluster} kind={kind} name={name} namespace={namespace} />
        </Panel>
      ) : null}

      {/* Where a route's traffic goes is the first thing a route is opened
          for — "does this host reach anything, and is it healthy" — so it
          leads the overview rather than waiting behind a tab, the way a
          workload's pods do below. */}
      {!pod && namespace && TRAFFIC_KINDS.has(kind) ? (
        <Panel
          title="Traffic"
          eyebrow={kind === 'services' ? 'Reached by' : 'Routes to'}
          bodyClassName="px-5 py-4"
        >
          <TrafficMapPanel
            cluster={cluster}
            kind={kind}
            name={name}
            namespace={namespace}
            onOpen={onOpen}
          />
        </Panel>
      ) : null}

      {/* A workload's health is its pods' health — what it owns right now, and
          whether each one is ready, is answered here rather than behind a tab
          of its own, the way Rancher's own workload page reads.

          It sits above the conditions rather than under them because it is the
          question the drawer was opened with. A workload's conditions restate
          the same fact in the controller's vocabulary ("MinimumReplicasAvailable"),
          which is worth having and is not what anybody reads first. */}
      {!pod && workloadPods && namespace ? (
        <Panel
          title="Pods"
          bodyClassName="px-5 py-4"
        >
          <WorkloadPodsView
            cluster={cluster}
            kind={kind}
            name={name}
            namespace={namespace}
            label={describe.kind || kind}
            onOpenPod={onOpenPod}
          />
        </Panel>
      ) : null}

      {/* What the pods need in order to start, under the pods themselves: a
          pod stuck in CreateContainerConfigError is answered by the ConfigMap
          or Secret drawn broken here. */}
      {namespace && DEPENDENCY_KINDS.has(kind) ? (
        <Panel
          title="Dependencies"
          bodyClassName="px-5 py-4"
        >
          <TrafficMapPanel
            cluster={cluster}
            kind={kind}
            name={name}
            namespace={namespace}
            onOpen={onOpen}
            source="dependencies"
          />
        </Panel>
      ) : null}

      {/* What is firing, and the alarms written for this object — under the
          dependencies, which are read first. The toolbar's Create alarm opens
          its composer here. */}
      {alarms ? (
        <>
          {alarms.composer}
          <ObjectAlertsPanel
            cluster={cluster}
            revision={alarms.revision}
            target={alarms.target}
            onEdit={alarms.onEdit}
          />
        </>
      ) : null}

      {/* A kind with no picture of its own above: what it is set to. */}
      {!pod &&
      !workloadPods &&
      !TRAFFIC_KINDS.has(kind) &&
      kind !== 'configmaps' &&
      kind !== 'secrets' &&
      !glanceFor(kind, describe) ? (
        <ObjectSettings describe={describe} />
      ) : null}

      {describe.conditions.length > 0 ? <Conditions conditions={describe.conditions} /> : null}

      <Metadata labels={describe.labels} annotations={describe.annotations} />
    </div>
  )
}

/** One fact in the summary card: its glyph, its name, and the reading. */
interface SummaryFact {
  icon: LucideIcon
  term: string
  value: ReactNode
  tone?: 'default' | 'warn' | 'bad'
  /** A reading that is a phrase rather than an identifier or a figure. */
  phrase?: boolean
}

const FACT_GLYPH = { default: 'text-muted', warn: 'text-warn', bad: 'text-danger' }
const FACT_VALUE = { default: 'text-fg', warn: 'text-warn', bad: 'text-danger' }

/**
 * The state beside the object's name: a pod's phase, or — for every other kind
 * that reports conditions — each failing one by name, in the object's own
 * words. A kind with no conditions says nothing rather than claiming health it
 * never reported.
 */
function objectState(
  describe: ResourceDescribeResult | null | undefined,
  pod?: Pod,
): Array<{ tone: Tone; word: string }> {
  if (pod) return [{ tone: podTone(pod), word: podStateWord(pod) }]
  if (!describe || describe.conditions.length === 0) return []
  const bad = failing(describe.conditions)
  if (bad.length === 0) return [{ tone: 'ok', word: 'Healthy' }]
  return bad.map((condition) => ({ tone: 'bad', word: `${condition.type}: ${condition.status}` }))
}

/**
 * The facts an operator reads before anything else, as a row of glyphed
 * readings. The name, kind, namespace and state are the drawer's own header.
 *
 * A pod's facts — node, IP, ready, restarts — come from the list row it was
 * opened from rather than from the describe. Everything else is read off the
 * describe already on screen: no second call to fill a card.
 */
function ObjectSummary({
  describe,
  pod,
  kind,
}: {
  describe: ResourceDescribeResult
  pod?: Pod
  kind: ResourceKey
}) {
  // What can be drawn rather than listed — replicas, a Job's outcomes, a
  // Service's or an Ingress's shape. A kind it does not know draws nothing.
  const glance = pod ? null : glanceFor(kind, describe)
  const facts: SummaryFact[] = []

  if (pod) {
    facts.push(
      {
        icon: CalendarClock,
        term: 'Age',
        value: describe.created_at ? <Age iso={describe.created_at} /> : '-',
      },
      { icon: Server, term: 'Node', value: pod.node || 'Unscheduled', phrase: !pod.node },
      { icon: Network, term: 'Pod IP', value: pod.pod_ip || '-' },
      {
        icon: CircleCheck,
        term: 'Ready',
        value: `${pod.ready}/${pod.total}`,
        tone: pod.total > 0 && pod.ready < pod.total ? 'warn' : 'default',
      },
      {
        icon: RotateCcw,
        term: 'Restarts',
        value: String(pod.restarts),
        tone: pod.restarts > 0 ? 'warn' : 'default',
      },
    )
  } else {
    // A workload's asked-for size, where the kind has one — the figure the
    // Pods card below is measured against.
    const replicas = numericField(describe.spec_summary, 'replicas')
    // Drawn below as marks wherever the kind is known; a figure only otherwise.
    if (replicas !== undefined && !glance?.replicas) {
      facts.push({ icon: Layers, term: 'Replicas', value: String(replicas) })
    }
  }

  if (facts.length === 0 && !glance) return null

  return (
    <section className="card overflow-hidden">
      {facts.length > 0 ? (
      <dl className="grid grid-cols-[repeat(auto-fill,minmax(160px,1fr))] gap-4 p-5">
        {facts.map((fact) => {
          const tone = fact.tone ?? 'default'
          const Icon = fact.icon
          return (
            <div key={fact.term} className="flex min-w-0 items-center gap-3">
              <span
                aria-hidden="true"
                className={`grid size-9 shrink-0 place-items-center rounded-full border border-line-soft bg-surface shadow-deck ${FACT_GLYPH[tone]}`}
              >
                <Icon className="size-4" />
              </span>
              <div className="min-w-0">
                <dt className="label">{fact.term}</dt>
                <dd
                  className={`truncate text-body font-semibold ${fact.phrase ? '' : 'font-data'} ${FACT_VALUE[tone]}`}
                >
                  {fact.value}
                </dd>
              </div>
            </div>
          )
        })}
      </dl>
      ) : null}
      {glance ? (
        <div className={`px-5 py-4 ${facts.length > 0 ? 'border-t border-line-soft' : ''}`}>
          <ObjectGlance glance={glance} />
        </div>
      ) : null}
    </section>
  )
}

function Conditions({ conditions }: { conditions: ResourceCondition[] }) {
  return (
    <Panel title="Conditions" eyebrow={String(conditions.length)} bodyClassName="px-5 py-4">
      <ConditionTiles conditions={conditions} />
    </Panel>
  )
}

/**
 * Labels and annotations, as the pairs they are. They are how objects are wired
 * to each other — a selector matching a label is most of how Kubernetes works —
 * so they are read far more often than their place in a manifest suggests.
 *
 * One card for both, drawn differently on purpose: a label is short and is
 * matched against, so it stays a chip; an annotation is often a paragraph — a
 * last-applied manifest, a JSON blob — and a chip for it was a sliver of text
 * cut off after a dozen characters, so it is a row with the value given room.
 */
function Metadata({
  labels,
  annotations,
}: {
  labels?: Record<string, string>
  annotations?: Record<string, string>
}) {
  const labelEntries = sortedEntries(labels)
  const annotationEntries = sortedEntries(annotations)
  // Annotations fold: a chatty object carries a last-applied manifest and a
  // dozen controller notes, and none of them is what the drawer was opened for.
  const [showAnnotations, setShowAnnotations] = useState(false)
  if (labelEntries.length === 0 && annotationEntries.length === 0) return null

  return (
    <Panel title="Metadata">
      {labelEntries.length > 0 ? (
        <div className="flex flex-col gap-2 px-5 py-4">
          <span className="label">
            Labels <span className="font-data text-faint">{labelEntries.length}</span>
          </span>
          <ul className="flex flex-wrap gap-1.5">
            {labelEntries.map(([key, value]) => (
              <li
                key={key}
                className="flex max-w-full min-w-0 items-center overflow-hidden rounded-chip border border-line font-data text-meta"
                title={`${key}: ${value}`}
              >
                <span className="shrink-0 border-r border-line bg-raised px-2 py-1 text-muted">
                  {key}
                </span>
                <span className="truncate px-2 py-1 text-fg">{value || '-'}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {annotationEntries.length > 0 ? (
        <div
          className={`flex flex-col gap-2 px-5 py-4 ${
            labelEntries.length > 0 ? 'border-t border-line-soft' : ''
          }`}
        >
          <button
            type="button"
            aria-expanded={showAnnotations}
            onClick={() => setShowAnnotations((open) => !open)}
            className="label inline-flex w-fit items-center gap-1.5 hover:text-fg"
          >
            <ChevronDown
              aria-hidden="true"
              className={`size-3.5 transition-transform ${showAnnotations ? '' : '-rotate-90'}`}
            />
            Annotations <span className="font-data text-faint">{annotationEntries.length}</span>
          </button>
          {showAnnotations ? (
          <dl className="flex flex-col divide-y divide-line-soft overflow-hidden rounded-control border border-line-soft">
            {annotationEntries.map(([key, value]) => (
              <div
                key={key}
                className="grid gap-x-4 gap-y-0.5 px-3 py-2 sm:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]"
              >
                <dt className="truncate font-data text-meta text-muted" title={key}>
                  {key}
                </dt>
                <dd className="truncate font-data text-meta text-fg" title={value}>
                  {value || '-'}
                </dd>
              </div>
            ))}
          </dl>
          ) : null}
        </div>
      ) : null}
    </Panel>
  )
}

function sortedEntries(values?: Record<string, string>): Array<[string, string]> {
  return Object.entries(values ?? {}).sort(([a], [b]) => a.localeCompare(b))
}

function DescribeTab({
  describe,
  loading,
}: {
  describe: ResourceDescribeResult | null
  loading: boolean
}) {
  if (loading && !describe) return <p className="text-body text-muted">Reading the object…</p>
  if (!describe) return null

  return (
    <div className="flex shrink-0 flex-col gap-4">
      <Events describe={describe} />
      <Fields
        title="Spec"
        fields={describe.spec_summary}
        truncated={describe.spec_truncated ?? false}
      />
      <Fields
        title="Status"
        fields={describe.status_summary}
        truncated={describe.status_truncated ?? false}
      />
    </div>
  )
}

/**
 * The events the cluster recorded against this object — the reason this whole
 * surface exists. A spec is what was asked for and a status says whether it
 * happened; only an event says why it did not.
 *
 * Newest first: in a drawer the question is what just happened. kubectl orders
 * the other way because it is printing a log, and this is not one.
 */
function Events({ describe }: { describe: ResourceDescribeResult }) {
  if (!describe.events_available) {
    return (
      <Notice tone="info">
        {describe.events_reason ?? 'The events for this object could not be read.'}
      </Notice>
    )
  }

  if (describe.events.length === 0) {
    return (
      <Panel title="Events" eyebrow="0" bodyClassName="px-5 py-4">
        <p className="text-body text-muted">No recent events.</p>
      </Panel>
    )
  }

  const warnings = describe.events.filter((event) => event.type === 'Warning').length
  return (
    <Panel
      title="Events"
      eyebrow={String(describe.events.length)}
      actions={
        warnings > 0 ? (
          <Pill tone="warn">
            {warnings} {warnings === 1 ? 'warning' : 'warnings'}
          </Pill>
        ) : (
          <Pill tone="ok">no warnings</Pill>
        )
      }
      bodyClassName="px-5 py-4"
    >
      {/* A timeline, newest on top: the dot is the type, the badge how often
          the cluster saw it, the source on the pointer. */}
      <ol className="relative flex flex-col gap-3 before:absolute before:top-1.5 before:bottom-1.5 before:left-[5px] before:w-px before:bg-line-soft">
        {describe.events.map((event, index) => {
          const tone = eventTone(event)
          return (
            <li
              key={`${event.reason}/${event.last_seen ?? index}`}
              className="relative grid grid-cols-[11px_minmax(0,1fr)_auto] gap-x-3"
              title={event.source ? `Reported by ${event.source}` : undefined}
            >
              <span
                aria-hidden="true"
                className={`mt-1 size-[11px] rounded-full border-2 border-surface ${
                  tone === 'warn' ? 'bg-warn' : 'bg-faint'
                }`}
              />
              <div className="min-w-0">
                <p className="flex flex-wrap items-baseline gap-x-2">
                  <span
                    className={`font-data text-body font-semibold ${tone === 'warn' ? 'text-warn' : 'text-fg'}`}
                  >
                    {event.reason || event.type || 'Event'}
                  </span>
                  {event.count > 1 ? (
                    <span
                      className="rounded-chip bg-raised px-1.5 font-data text-meta text-muted tabular-nums"
                      title={`Seen ${event.count} times`}
                    >
                      ×{event.count}
                    </span>
                  ) : null}
                </p>
                {event.message ? (
                  <p className="mt-0.5 text-meta break-words text-muted">
                    {event.message}
                  </p>
                ) : null}
              </div>
              <span className="text-meta text-faint">
                {event.last_seen ? <Age iso={event.last_seen} /> : '-'}
              </span>
            </li>
          )
        })}
      </ol>
    </Panel>
  )
}

function eventTone(event: K8sEvent): Tone {
  return event.type === 'Warning' ? 'warn' : 'idle'
}

/**
 * A flattened spec or status. KubeMG has no per-kind describer — kubectl writes
 * one by hand for every kind, which would be the wrong shape here and impossible
 * for a CRD nobody has heard of — so this is the fields that fit on a line, and
 * it says plainly when there were more of them than fit.
 */
function Fields({
  title,
  fields,
  truncated,
}: {
  title: string
  fields: ResourceField[]
  truncated: boolean
}) {
  if (fields.length === 0) return null

  return (
    <Panel
      title={title}
      eyebrow={String(fields.length)}
    >
      <dl className="grid sm:grid-cols-2">
        {fields.map((field) => (
          <div
            key={field.path}
            className="flex min-w-0 items-baseline gap-3 border-b border-line-soft px-5 py-2 last:border-b-0 sm:odd:border-r sm:[&:nth-last-child(2):nth-child(odd)]:border-b-0"
          >
            <dt className="max-w-[55%] shrink-0 truncate font-data text-meta text-muted" title={field.path}>
              {field.path}
            </dt>
            <dd className="min-w-0 flex-1 truncate font-data text-body text-fg" title={field.value}>
              {field.value}
            </dd>
          </div>
        ))}
      </dl>
      {truncated ? (
        <p className="border-t border-line-soft px-5 py-2 text-meta text-muted">
          Only the first fields. YAML has the rest.
        </p>
      ) : null}
    </Panel>
  )
}
