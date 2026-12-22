import { useCallback, useEffect, useRef, useState } from 'react'
import { ArrowDown, ArrowUp, Minus, RefreshCw } from 'lucide-react'
import { compareMetrics, queryError, unconfigured } from '../api/client'
import type { Cluster, CompareResult, CompareRow, MetricKind, MetricUnit } from '../api/types'
import { useSource } from '../lib/useSource'
import { formatMetric } from '../lib/units'
import { useTimeRange } from '../state/timerange-context'
import { MetricsMissing } from './MetricsMissing'
import { Button, Notice, Row, Segmented, Table, Td, Th } from './primitives'

/*
 * What is worst right now, and is it worse than it was.
 *
 * A chart answers neither. Reading a rank off forty lines is not reading, and
 * reading a change off it means remembering what an hour ago looked like — so
 * this is a table rather than another chart, and it costs a second query
 * against the window before this one to fill its last column.
 *
 * **Direction is carried by form.** Every delta is an arrow and a figure, which
 * survive greyscale, a projector and a squint. Colour is spent only where a
 * direction has a health meaning, and the *server* is what knows which readings
 * those are: a namespace burning more CPU is a fact, a pod restarting more is a
 * problem. That is the `rise` field, and it is the whole reason the delta column
 * is not simply green-down/red-up like every other dashboard.
 */

/** One entry of the reading switcher. */
export interface ComparisonKind {
  kind: MetricKind
  label: string
}

/** A reading's name mid-sentence: `restarts`, but `CPU`. */
function readingName(label: string): string {
  return label === label.toUpperCase() ? label : label.toLowerCase()
}

export function MetricComparison({
  cluster,
  kinds,
  namespace,
  /** Rendered instead of the table when the cluster has no metrics datasource. */
  onConfigure,
}: {
  cluster: Cluster
  kinds: ComparisonKind[]
  namespace?: string
  onConfigure?: () => void
}) {
  const { range } = useTimeRange()
  const source = useSource(cluster.id, 'metrics')
  const [kind, setKind] = useState<MetricKind>(kinds[0]?.kind ?? 'cluster_cpu_by_namespace')
  const [result, setResult] = useState<CompareResult | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [missing, setMissing] = useState(false)

  // The newest question. A week takes longer to rank than an hour, so an answer
  // to the one before can arrive last.
  const asked = useRef(0)

  const load = useCallback(async () => {
    const question = ++asked.current
    setLoading(true)
    try {
      const response = await compareMetrics(cluster.id, kind, { namespace, range })
      if (question !== asked.current) return
      setResult(response.result)
      setError(null)
      setMissing(false)
    } catch (err) {
      if (question !== asked.current) return
      setMissing(unconfigured(err))
      setError(queryError(err, 'Could not rank this reading for the window.'))
      setResult(null)
    } finally {
      if (question === asked.current) setLoading(false)
    }
  }, [cluster.id, kind, namespace, range])

  useEffect(() => {
    if (source === 'on') void load()
  }, [load, source])

  if (source === 'off' || missing)
    return (
      <MetricsMissing
        title="Top namespaces"
        note="CPU, memory and restarts per namespace are read from a metrics datasource."
        onConfigure={onConfigure}
      />
    )

  const rows = result?.rows ?? []
  const peak = rows.reduce((top, row) => Math.max(top, row.current, row.previous ?? 0), 0)

  return (
    <section className="card overflow-hidden">
      <header className="flex flex-wrap items-center gap-3 border-b border-line-soft px-5 pt-4 pb-3.5">
        <div className="min-w-0">
          <h3 className="text-heading text-fg">
            Top {result?.topk ?? 5} by {readingName(kinds.find((entry) => entry.kind === kind)?.label ?? '')}
          </h3>
        </div>

        <div className="ml-auto flex flex-wrap items-center gap-2">
          <Segmented
            ariaLabel="Reading"
            value={kind}
            onChange={(next) => setKind(next)}
            options={kinds.map((entry) => ({ value: entry.kind, label: entry.label }))}
          />
          <Button type="button" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCw aria-hidden="true" className={`size-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span className="sr-only">Refresh</span>
          </Button>
        </div>
      </header>

      {error && !missing ? (
        <div className="px-4 py-3">
          <Notice tone="error">{error}</Notice>
        </div>
      ) : null}

      {result?.compare_unavailable ? (
        <div className="px-4 py-3">
          {/* Without this the rows would all read as new, which looks like an
              incident rather than a missing second query. */}
          <Notice tone="warn">
            The window before could not be read: {result.compare_unavailable}
          </Notice>
        </div>
      ) : null}

      {rows.length > 0 ? (
        <div className={loading ? 'opacity-60 transition-opacity' : 'transition-opacity'}>
          <Table>
            <thead>
              <tr>
                <Th>{result?.legend ?? 'Name'}</Th>
                <Th align="right" className="w-28">
                  Now
                </Th>
                <Th align="right" className="hidden w-28 sm:table-cell">
                  Before
                </Th>
                <Th align="right" className="w-32">
                  Change
                </Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <Row key={row.name}>
                  <Td className="font-data text-body text-fg" title={row.name}>
                    {/* The rank, drawn: each row's reading against the largest
                        in the list, with a tick where it stood before. */}
                    <span className="block max-w-[28rem] truncate" translate="no">
                      {row.name}
                    </span>
                    <span aria-hidden="true" className="relative mt-1.5 block h-1.5 rounded-full bg-raised">
                      <span
                        className="block h-full rounded-full bg-chart-1"
                        style={{ width: `${peak > 0 ? Math.min(100, (row.current / peak) * 100) : 0}%` }}
                      />
                      {row.previous !== undefined && peak > 0 ? (
                        <span
                          className="absolute -top-0.5 block h-2.5 w-0.5 rounded-full bg-fg/60"
                          style={{ left: `${Math.min(100, (row.previous / peak) * 100)}%` }}
                        />
                      ) : null}
                    </span>
                  </Td>
                  <Td className="text-right font-data font-semibold tabular-nums text-fg">
                    {formatMetric(result?.unit ?? 'count', row.current)}
                  </Td>
                  <Td className="hidden text-right font-data tabular-nums text-muted sm:table-cell">
                    {row.previous === undefined
                      ? '-'
                      : formatMetric(result?.unit ?? 'count', row.previous)}
                  </Td>
                  <Td className="text-right">
                    <Delta
                      row={row}
                      unit={result?.unit ?? 'count'}
                      worseWhenRising={result?.rise === 'worse'}
                    />
                  </Td>
                </Row>
              ))}
            </tbody>
          </Table>
        </div>
      ) : null}

      {!loading && rows.length === 0 && !error ? (
        <div className="px-4 py-8">
          <p className="text-center text-body text-muted">
            No data in this window
          </p>
          <details className="mt-3">
            <summary className="cursor-pointer text-center text-meta text-faint">
              Query
            </summary>
            {/* An empty table is nearly always a backend that labels its series
                differently, or an exporter that is not installed — neither of
                which is visible without the query. */}
            <pre className="mt-2 overflow-x-auto rounded-control border border-line bg-sunken p-2.5 font-mono text-code text-muted">
              {result?.query}
            </pre>
          </details>
        </div>
      ) : null}
    </section>
  )
}

/**
 * The delta cell.
 *
 * An arrow and a figure, always. Colour joins them only when the catalogue said
 * a rise means something got worse — restarts, unready containers, throttling —
 * because on everything else "up" is a fact rather than a verdict, and colouring
 * it would tell an operator a namespace is in trouble for doing its job.
 */
function Delta({
  row,
  unit,
  worseWhenRising,
}: {
  row: CompareRow
  unit: MetricUnit
  worseWhenRising: boolean
}) {
  if (row.previous === undefined) {
    // New in this window. It is deliberately not an increase from zero: nothing
    // and "was quiet" are different things to be told.
    return <span className="text-meta text-muted">new</span>
  }

  const delta = row.delta ?? 0
  // A reading that moved by less than a tenth of a percent of itself has not
  // moved; drawing an arrow for float noise would make every row look busy.
  const still = delta === 0 || Math.abs(delta) < Math.abs(row.current) * 0.001

  if (still) {
    return (
      <span className="inline-flex items-center justify-end gap-1 text-meta text-faint">
        <Minus aria-hidden="true" className="size-3.5" />
        no change
      </span>
    )
  }

  const rising = delta > 0
  const Arrow = rising ? ArrowUp : ArrowDown
  const tone = !worseWhenRising
    ? 'bg-raised text-muted'
    : rising
      ? 'bg-danger-soft text-danger'
      : 'bg-ok-soft text-ok'

  // The percentage is the readable half of a change and the absolute is the
  // true one, so the figure leads and the amount follows it.
  const percent = row.delta_ratio === undefined ? null : Math.round(row.delta_ratio * 100)

  return (
    <span
      className={`inline-flex items-center justify-end gap-1 rounded-chip px-1.5 py-0.5 font-data text-body font-semibold tabular-nums ${tone}`}
    >
      <Arrow aria-hidden="true" className="size-3.5 shrink-0" />
      <span className="sr-only">{rising ? 'up' : 'down'} </span>
      {percent === null ? formatMetric(unit, Math.abs(delta)) : `${Math.abs(percent)}%`}
    </span>
  )
}
