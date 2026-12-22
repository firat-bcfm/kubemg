import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  ArrowDownToLine,
  Container,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Trash2,
  WrapText,
} from 'lucide-react'
import {
  errorMessage,
  fetchPodLogs,
  fetchPodMetrics,
  proxyURL,
  readToken,
  removePodContainer,
} from '../api/client'
import type { Cluster, ContainerUsage, Pod, PodContainer, PodResize, PodUsage } from '../api/types'
import { MetricsChart } from './MetricsChart'
import { MetricsPair } from './MetricsMissing'
import { ArcGauge, Button, Chip, IconButton, Meter, Notice, Panel, Pill, SearchInput } from './primitives'
import { followWrite, useLiveTick, useRefusalHold } from '../lib/live'
import { formatCPU, formatMemory, podLimit, ratio } from '../lib/units'
import { useConfirm } from '../state/confirm-context'
import { useResult } from '../state/result-context'

/*
 * The two pod-specific panels: what a pod is doing, and what it is saying. They
 * are panels rather than a drawer of their own because a pod is not a special
 * kind of object — it is one row in a list like any other, and it opens in the
 * same ResourceDetailDrawer as a Service or a CRD. What makes it different is
 * only that there is more to show for it: live usage against each container's
 * own limits, and a log to follow.
 *
 * Both go through the same audited tunnel as every other read.
 */

/**
 * usePodUsage polls one pod's live consumption while the drawer is open.
 * metrics-server itself only refreshes every 15s or so, so asking more often
 * than that would spend tunnel round trips on the same numbers.
 *
 * A cluster with no metrics-server is not an error: the hook reports it as
 * unavailable and the drawer says so where the bars would be.
 */
const USAGE_POLL_MS = 15_000

function usePodUsage(cluster: Cluster, pod: Pod, enabled: boolean) {
  const [usage, setUsage] = useState<PodUsage | null>(null)
  const [unavailable, setUnavailable] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  // Which pod the newest sample belongs to, so an answer that lands after the
  // drawer has moved to another one is dropped rather than drawn under its name.
  const active = useRef('')
  const { refused, settle } = useRefusalHold()

  const read = useCallback(
    async (quiet = false) => {
      const target = `${cluster.id}/${pod.namespace}/${pod.name}`
      active.current = target
      try {
        const result = await fetchPodMetrics(cluster.id, pod.namespace, pod.name)
        if (active.current !== target) return
        setUsage(result.pod)
        setUnavailable(result.available ? null : (result.reason ?? 'No metrics for this cluster.'))
        setError(null)
        settle(null)
      } catch (err) {
        if (active.current !== target) return
        settle(err)
        // A background sample that fails keeps the last one: bars that vanish
        // because one poll missed say less than the bars did.
        if (!quiet) setError(errorMessage(err, 'Could not read this pod’s usage.'))
      }
    },
    [cluster.id, pod.namespace, pod.name, settle],
  )

  useEffect(() => {
    if (!enabled) return
    void read()
  }, [enabled, read])

  // Sampling stops behind a hidden tab: a drawer left open on a pod is a tunnel
  // round trip every fifteen seconds for a panel nobody is looking at.
  useLiveTick(useCallback(() => read(true), [read]), {
    interval: USAGE_POLL_MS,
    // A refused sample is not asked again on the tick (`isRefusal`).
    enabled: enabled && !refused,
  })

  return { usage, unavailable, error }
}

/**
 * PodOverview is a pod's live state: what it is using, and what each of its
 * containers is. Its scheduling facts — node, IP, ready, restarts — are the
 * drawer's summary card, so they are said once, in the card every kind leads
 * with, rather than in a second grid of their own under it.
 */
export function PodOverview({
  cluster,
  pod,
  changes,
}: {
  cluster: Cluster
  pod: Pod
  /** Set where containers can be added and removed while the pod runs. */
  changes?: ContainerChanges
}) {
  // A pod that is not running has nothing to sample, and asking would only
  // spend a round trip to be told so.
  const running = pod.phase === 'Running'
  const { usage, unavailable, error } = usePodUsage(cluster, pod, running)

  return (
    <>
      {pod.resize ? <ResizeNotice resize={pod.resize} /> : null}

      {running ? (
        <Panel
          title="Usage"
          bodyClassName="flex flex-col gap-3 px-5 py-4"
        >
          {error ? <Notice tone="error">{error}</Notice> : null}
          {unavailable ? <Notice tone="info">{unavailable}</Notice> : null}
          {!usage && !unavailable && !error ? (
            <p className="text-meta text-muted">Reading usage…</p>
          ) : null}

          {usage ? (
            <UsageReadings
              cpu={{
                label: 'CPU',
                value: formatCPU(usage.cpu_millicores),
                ...bound(usage.cpu_millicores, podLimit(pod.containers, 'cpu'), formatCPU),
              }}
              memory={{
                label: 'Memory',
                value: formatMemory(usage.memory_bytes),
                ...bound(usage.memory_bytes, podLimit(pod.containers, 'memory'), formatMemory),
              }}
            />
          ) : null}
        </Panel>
      ) : null}

      {/* History, where the cluster has somewhere to keep it. The meters above
          are a two-minute window — enough to say "this is at its limit" and
          never enough to say "since when", which is the question anyone asks
          next. A cluster with no metrics datasource simply says so here.

          Paired, the way the meters above them are: CPU throttling and a
          working set climbing are the same investigation, and stacked they
          were a scroll apart inside a drawer. Each chart is a card already. */}
      <MetricsPair cluster={cluster}>
        <MetricsChart
          cluster={cluster}
          title="CPU per container"
          metric="pod_cpu"
          namespace={pod.namespace}
          pod={pod.name}
        />
        <MetricsChart
          cluster={cluster}
          title="Memory per container"
          metric="pod_memory"
          namespace={pod.namespace}
          pod={pod.name}
        />
      </MetricsPair>

      <Panel
        title="Containers"
        eyebrow={String(pod.containers.length)}
        actions={
          changes ? (
            <Button type="button" size="sm" variant="secondary" onClick={changes.onAdd}>
              <Plus aria-hidden="true" className="size-4" />
              Add container
            </Button>
          ) : undefined
        }
      >
        <ul className="flex flex-col divide-y divide-line-soft">
          {pod.containers.map((entry) => (
            <li key={entry.name} className="px-5 py-3.5">
              <div className="flex items-center gap-3">
                <span
                  aria-hidden="true"
                  className={`grid size-8 shrink-0 place-items-center rounded-full border border-line-soft bg-surface shadow-deck ${
                    entry.ready ? 'text-ok' : 'text-warn'
                  }`}
                >
                  <Container className="size-4" />
                </span>
                <div className="min-w-0 flex-1">
                  <p className="truncate font-data text-body font-semibold text-fg">{entry.name}</p>
                  <p className="truncate font-data text-meta text-muted" title={entry.image}>
                    {entry.image}
                  </p>
                </div>
                {entry.restarts > 0 ? (
                  <span className="shrink-0 font-data text-meta text-warn">
                    {entry.restarts} restarts
                  </span>
                ) : null}
                <Pill tone={entry.ready ? 'ok' : 'warn'}>{entry.state}</Pill>
                {/* A pod cannot lose its last container. */}
                {changes && pod.containers.length > 1 ? (
                  <RemoveContainer
                    cluster={cluster}
                    pod={pod}
                    container={entry.name}
                    onRemoving={changes.onRemoving}
                  />
                ) : null}
              </div>
              <ContainerUsageBars
                container={entry}
                usage={usage?.containers.find((sample) => sample.name === entry.name)}
              />
            </li>
          ))}
        </ul>
      </Panel>
    </>
  )
}

export interface ContainerChanges {
  onAdd: () => void
  /** Called before a container is taken off, so the pod is followed from there. */
  onRemoving: () => void
}

function RemoveContainer({
  cluster,
  pod,
  container,
  onRemoving,
}: {
  cluster: Cluster
  pod: Pod
  container: string
  onRemoving: () => void
}) {
  const confirm = useConfirm()
  const report = useResult()
  const [busy, setBusy] = useState(false)

  async function run() {
    const agreed = await confirm({
      title: 'Remove container',
      eyebrow: container,
      body: `It is stopped and taken off ${pod.name}. The pod’s other containers keep running.`,
      confirmLabel: 'Remove',
      tone: 'danger',
    })
    if (!agreed) return
    setBusy(true)
    onRemoving()
    try {
      const result = await removePodContainer(cluster.id, pod.name, pod.namespace, container)
      followWrite()
      report({ tone: 'ok', title: 'Container removed', body: result.message })
    } catch (err) {
      report({
        tone: 'error',
        title: 'Container not removed',
        body: errorMessage(err, 'The cluster refused to remove this container.'),
      })
    } finally {
      setBusy(false)
    }
  }

  return (
    <IconButton
      type="button"
      tone="danger"
      label={`Remove ${container}`}
      disabled={busy}
      onClick={() => void run()}
    >
      <Trash2 aria-hidden="true" className="size-4" />
    </IconButton>
  )
}

const RESIZE_SAYS: Record<PodResize['state'], { tone: 'info' | 'warn' | 'error'; text: string }> = {
  in_progress: { tone: 'info', text: 'The node is applying the new size' },
  deferred: { tone: 'warn', text: 'The new size is waiting for room on the node' },
  infeasible: { tone: 'error', text: 'The new size does not fit on this node' },
  failed: { tone: 'error', text: 'The node could not apply the new size' },
}

/** A resize the node has not finished, in its own words where it gave any. */
function ResizeNotice({ resize }: { resize: PodResize }) {
  const { tone, text } = RESIZE_SAYS[resize.state]
  return <Notice tone={tone}>{resize.message ? `${text}: ${resize.message}` : `${text}.`}</Notice>
}

type Reading = { label: string; value: string; percent?: number; capacity?: string }

/**
 * UsageReadings draws a pod's totals against its limits as two dials — and,
 * unless both are bounded, as the bars instead: a dial with nothing to measure
 * against is a large picture of a dash, and a dial beside a bar reads as two
 * different kinds of answer to one question.
 */
function UsageReadings({ cpu, memory }: { cpu: Reading; memory: Reading }) {
  const dials = cpu.percent !== undefined && memory.percent !== undefined
  const Reading = dials ? ArcGauge : Meter
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      <Reading {...cpu} />
      <Reading {...memory} />
    </div>
  )
}

/** ContainerUsageBars draws one container's consumption against its own limits. */
function ContainerUsageBars({
  container,
  usage,
}: {
  container: PodContainer
  usage?: ContainerUsage
}) {
  if (!usage) return null

  return (
    <div className="mt-3 ml-11 grid gap-3 sm:grid-cols-2">
      <Meter
        label="CPU"
        value={formatCPU(usage.cpu_millicores)}
        {...bound(usage.cpu_millicores, container.cpu_limit_millicores, formatCPU)}
      />
      <Meter
        label="Memory"
        value={formatMemory(usage.memory_bytes)}
        {...bound(usage.memory_bytes, container.memory_limit_bytes, formatMemory)}
      />
    </div>
  )
}

/**
 * bound pairs a reading with its denominator, or with nothing when the
 * container declares no limit. A container without a limit is genuinely
 * unbounded, and inventing a scale for it would misreport how close to trouble
 * it is.
 */
function bound(used: number, limit: number, format: (value: number) => string) {
  if (limit <= 0) return {}
  return { percent: ratio(used, limit), capacity: format(limit) }
}

/**
 * LogView shows the tail of a container's log, and can follow it live. Following
 * uses the proxy's stream path directly rather than polling — the same one
 * `kubectl logs -f` takes.
 */
export function PodLogView({
  cluster,
  pod,
  container,
}: {
  cluster: Cluster
  pod: Pod
  container: string
}) {
  const [lines, setLines] = useState('')
  const [following, setFollowing] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [filter, setFilter] = useState('')
  const [wrap, setWrap] = useState(true)
  const [autoScroll, setAutoScroll] = useState(true)
  const bottom = useRef<HTMLDivElement | null>(null)

  // The newest read. One that is slower than a change of container, or than
  // starting to follow, answers for a log that is no longer on screen.
  const reading = useRef(0)

  const load = useCallback(async () => {
    const read = ++reading.current
    setLoading(true)
    try {
      const text = await fetchPodLogs(cluster.id, pod.namespace, pod.name, container)
      if (read !== reading.current) return
      setLines(text)
      setError(null)
    } catch (err) {
      if (read === reading.current) setError(errorMessage(err, 'Could not read the log.'))
    } finally {
      if (read === reading.current) setLoading(false)
    }
  }, [cluster.id, pod.namespace, pod.name, container])

  useEffect(() => {
    if (following) return
    void load()
    return () => {
      reading.current += 1
    }
  }, [load, following])

  // Following opens a streamed response and appends as it arrives. Aborting the
  // fetch is what closes the stream, which the bastion records as a clean end.
  useEffect(() => {
    if (!following) return

    const controller = new AbortController()
    const token = readToken() ?? ''

    async function follow() {
      setError(null)
      try {
        const query = new URLSearchParams({
          follow: 'true',
          timestamps: 'true',
          tailLines: '200',
        })
        if (container) query.set('container', container)

        const response = await fetch(
          proxyURL(
            cluster.id,
            `/api/v1/namespaces/${encodeURIComponent(pod.namespace)}/pods/${encodeURIComponent(pod.name)}/log?${query}`,
          ),
          { headers: { Authorization: `Bearer ${token}` }, signal: controller.signal },
        )
        if (!response.ok || !response.body) {
          const detail = await response.text().catch(() => '')
          throw new Error(detail || `the cluster returned ${response.status}`)
        }

        const reader = response.body.getReader()
        const decoder = new TextDecoder()
        setLines('')
        for (;;) {
          const { done, value } = await reader.read()
          if (done) break
          const chunk = decoder.decode(value, { stream: true })
          setLines((current) => {
            // Keep the buffer bounded; a chatty container would otherwise grow
            // this node until the tab dies.
            const next = current + chunk
            return next.length > 400_000 ? next.slice(-400_000) : next
          })
        }
        // The container finished, or the connection did. Nothing is followed now.
        if (!controller.signal.aborted) setFollowing(false)
      } catch (err) {
        if (controller.signal.aborted) return
        setError(err instanceof Error ? err.message : 'The log stream stopped.')
        setFollowing(false)
      }
    }

    void follow()
    return () => controller.abort()
  }, [following, cluster.id, pod.namespace, pod.name, container])

  // Filtering is a view over the buffer, never a filter on the stream: the
  // whole point of narrowing a live log is being able to widen it again without
  // having lost the lines you were not looking at.
  const { shown, total, matched } = useMemo(() => {
    const all = lines.length > 0 ? lines.split('\n') : []
    const needle = filter.trim().toLowerCase()
    if (needle === '') return { shown: lines, total: all.length, matched: all.length }

    const hits = all.filter((line) => line.toLowerCase().includes(needle))
    return { shown: hits.join('\n'), total: all.length, matched: hits.length }
  }, [lines, filter])

  useEffect(() => {
    if (following && autoScroll) bottom.current?.scrollIntoView({ block: 'end' })
  }, [shown, following, autoScroll])

  const empty = filter.trim() !== '' ? 'No line matches that.' : loading ? 'Reading…' : 'No output.'

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" size="sm" onClick={() => setFollowing((current) => !current)}>
          {following ? (
            <Pause aria-hidden="true" className="size-3.5" />
          ) : (
            <Play aria-hidden="true" className="size-3.5" />
          )}
          {following ? 'Stop following' : 'Follow'}
        </Button>
        {!following ? (
          <Button type="button" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCw aria-hidden="true" className={`size-3.5 ${loading ? 'animate-spin' : ''}`} />
            Reload
          </Button>
        ) : null}

        <SearchInput
          className="min-w-40 flex-1"
          value={filter}
          onChange={setFilter}
          placeholder="Filter lines…"
          label="Filter log lines"
        />

        {/* Both toggles are chips rather than icon buttons: they are states, and
            a state has to read as a word and not only as a highlight. */}
        <Chip active={wrap} onClick={() => setWrap((current) => !current)}>
          <WrapText aria-hidden="true" className="size-3.5" />
          Wrap
        </Chip>
        <Chip active={autoScroll} onClick={() => setAutoScroll((current) => !current)}>
          <ArrowDownToLine aria-hidden="true" className="size-3.5" />
          Tail
        </Chip>
      </div>

      <div className="flex items-center gap-2 text-meta text-muted">
        {following ? (
          <span className="flex items-center gap-2">
            <span aria-hidden="true" className="breathe size-1.5 rounded-full bg-ok" />
            streaming
          </span>
        ) : (
          <span>last 200 lines</span>
        )}
        <span className="ml-auto font-data text-meta text-faint tabular-nums">
          {filter.trim() !== '' ? `${matched} of ${total} lines` : `${total} lines`}
        </span>
      </div>

      {error ? <Notice tone="error">{error}</Notice> : null}

      <pre
        className={`max-h-[420px] min-h-[240px] flex-1 overflow-auto rounded-card border border-line bg-sunken px-3 py-2.5 font-mono text-code text-fg ${
          wrap ? 'whitespace-pre-wrap' : 'whitespace-pre'
        }`}
      >
        {shown || empty}
        <div ref={bottom} />
      </pre>
    </div>
  )
}
