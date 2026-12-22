import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  CalendarClock,
  ChevronLeft,
  ChevronRight,
  Download,
  FileDiff,
  PlayCircle,
  Radio,
  RefreshCw,
  ShieldX,
  Sparkles,
  SquareTerminal,
} from 'lucide-react'
import { useParams } from 'react-router'
import {
  errorMessage,
  exportAudit,
  fetchAudit,
  fetchAuditSummary,
  fetchUsers,
} from '../api/client'
import type { AuditEvent, AuditQuery, AuditSummary, User } from '../api/types'
import { AppShell } from '../components/AppShell'
import { VerbPicker } from '../components/VerbPicker'
import type { VerbGroup } from '../components/VerbPicker'
import { AuditRecordSheet } from '../components/AuditRecordSheet'
import { ManifestDiffView } from '../components/ManifestDiffView'
import { AUDIT_VIA, viaLabel } from '../lib/auditVia'
import { nameBesidePath } from '../lib/fleet'
import { useUrlFlag, useUrlList, useUrlText } from '../lib/urlState'
import { useTimeRange } from '../state/timerange-context'
import {
  Age,
  Button,
  Chip,
  EmptyState,
  Field,
  IconButton,
  Notice,
  Pill,
  Row,
  SearchInput,
  Select,
  Sheet,
  StatTile,
  StatTiles,
  Table,
  Td,
  Th,
  TextInput,
} from '../components/primitives'

// The player carries the terminal emulator, which is the heaviest thing in the
// app; an audit trail nobody replays from should not pay for it.
const TerminalSessionPlayer = lazy(() =>
  import('../components/terminal/TerminalSessionPlayer').then((module) => ({
    default: module.TerminalSessionPlayer,
  })),
)
import type { Tone } from '../lib/status'
import { formatInstant, relativeAge } from '../lib/time'
import { useAuth } from '../state/auth-context'
import { useResult } from '../state/result-context'
import { useClusters } from '../state/clusters-context'
import { DOCS } from '../lib/docs'

const PAGE_SIZE = 50

/* The verbs worth filtering by. Anything else still shows in the table; this is
   the shortlist an auditor actually reaches for. */
/* `replay` and `recording-delete` are not Kubernetes verbs — nothing about them
   touches a cluster — but they belong in this filter: they are how the trail
   answers who watched, or destroyed, a recording of somebody else's shell. The
   agent verbs are here for the same reason: they answer who is, or became,
   a cluster's agent — and the second-factor ones answer whose sign-in was
   weakened, and by whom. */
const VERB_GROUPS: readonly VerbGroup[] = [
  { label: 'Reads', verbs: ['get', 'list', 'watch', 'log'] },
  { label: 'Writes', verbs: ['create', 'update', 'patch', 'delete'] },
  { label: 'Sessions', verbs: ['exec', 'replay', 'recording-delete'] },
  {
    label: 'Agents',
    verbs: [
      'agent-connected',
      'agent-disconnected',
      'agent-displaced',
      'agent-token-rotate',
      'agent-team-groups',
      'group-k8s-name',
    ],
  },
  {
    label: 'Account and security',
    verbs: [
      'mfa-reset',
      'mfa-remove',
      'mfa-recovery-used',
      'cli-login',
      'cli-session-revoke',
      'read-only-on',
      'read-only-off',
      'assistant-tool',
      'ai-investigate',
      'password-expire',
      'risk-accept',
      'risk-withdraw',
    ],
  },
]

const MUTATING = new Set(['create', 'update', 'patch', 'delete'])

/* An auditor asks for a status by name far more often than by class: "show me
   the 403s" is the question, and "anything that failed" is the other one, which
   the Refused chip already answers. */
const STATUSES = [200, 201, 400, 401, 403, 404, 409, 422, 500, 502, 503]

/** toRFC3339 converts what a datetime-local input produces — a wall-clock string
    with no zone — into the instant the API expects. The browser's own zone is the
    right reading: an operator typing 09:00 means nine o'clock where they are. */
function toRFC3339(local: string): string | undefined {
  if (!local) return undefined
  const parsed = new Date(local)
  return Number.isNaN(parsed.getTime()) ? undefined : parsed.toISOString()
}

/* The verbs that produce a recording. Everything else is a request, not a
   session, and there is nothing to watch. */
const REPLAYABLE = new Set(['exec', 'attach'])

/** A session is replayable when it was recorded, which is what the id says. */
function replayable(event: AuditEvent): boolean {
  return Boolean(event.session_id) && REPLAYABLE.has(event.verb)
}

/** A refusal reads as a refusal, a mutation as something to look twice at. */
function statusTone(event: AuditEvent): Tone {
  if (event.error || event.status >= 500) return 'bad'
  if (event.status >= 400) return 'warn'
  return 'ok'
}

export function AuditTrail() {
  const { user } = useAuth()
  const { clusters } = useClusters()
  const report = useResult()
  // Present only at `/clusters/:id/audit`. The trail there is pre-selected and
  // locked to that cluster — the address already answers "which cluster", and
  // an editable picker would let the page disagree with its own URL.
  const routeClusterId = useParams<{ id?: string }>().id

  const [events, setEvents] = useState<AuditEvent[]>([])
  const [total, setTotal] = useState(0)
  const [summary, setSummary] = useState<AuditSummary | null>(null)
  const [scopedToSelf, setScopedToSelf] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [users, setUsers] = useState<User[]>([])

  // Every filter lives in the address (see lib/urlState), so a narrowed trail
  // is a link somebody can paste into a ticket. A cluster named in the route
  // always wins over the `cluster` parameter: the address already answers
  // "which cluster", and the picker is locked to it.
  const [clusterParam, setClusterId] = useUrlText('cluster')
  const clusterId = routeClusterId ?? clusterParam
  const [userId, setUserId] = useUrlText('user')
  // A set rather than one value: an auditor narrowing to "the writes" is picking
  // four verbs, not making four consecutive single-verb queries.
  const [verbs, setVerbs] = useUrlList('verb')
  const [status, setStatus] = useUrlText('status')
  const [search, setSearch] = useUrlText('q')
  // One namespace, exact. Arrives from a link ("access since disclosure" on a
  // vulnerability) more often than it is typed, so it shows as a chip to drop.
  const [namespace, setNamespace] = useUrlText('namespace')
  // `?failed=true` is also how the fleet's refusals figure opens this page on
  // the rows it counted; the window rides the console's own `range` parameter.
  const [failedOnly, setFailedOnly] = useUrlFlag('failed')
  const [streamsOnly, setStreamsOnly] = useUrlFlag('streams')
  const [via, setVia] = useUrlText('via')
  // The window. The preset is the console's, set in the header and carried in
  // the address, because "the last hour" has to mean one span in the trail and
  // in the charts beside it. The two boxes below are for the case a preset
  // cannot express, which is most of the ones that matter — an incident has a
  // start and an end, not a duration ending now — and they beat the preset on
  // the server as well as here.
  const { range } = useTimeRange()
  const [from, setFrom] = useUrlText('from')
  const [to, setTo] = useUrlText('to')
  const [showWindow, setShowWindow] = useState(() => from !== '' || to !== '')
  const [offset, setOffset] = useState(0)
  // The session being replayed, addressed by the id its audit rows carry.
  const [replaying, setReplaying] = useState<AuditEvent | null>(null)
  // The row whose stored manifest diff is open. Only an `update` row written
  // while "record manifest diffs" was on for a non-redacted kind carries one
  // at all — see AuditEvent.diff — so most rows never offer this.
  const [viewingDiff, setViewingDiff] = useState<AuditEvent | null>(null)
  // The record being read. A row carries everything this opens, so it is the row
  // itself rather than an id to fetch by.
  const [opened, setOpened] = useState<AuditEvent | null>(null)
  const [exporting, setExporting] = useState(false)

  const query = useMemo<AuditQuery>(
    () => ({
      cluster_id: clusterId ? Number(clusterId) : undefined,
      user_id: userId ? Number(userId) : undefined,
      verb: verbs.length > 0 ? verbs : undefined,
      status: status ? Number(status) : undefined,
      q: search.trim() || undefined,
      namespace: namespace.trim() || undefined,
      failed: failedOnly || undefined,
      streaming: streamsOnly || undefined,
      via: via || undefined,
      // An explicit boundary beats the preset on the server too, so sending both
      // is not ambiguous — but sending neither has to mean "everything", which is
      // what `all` says.
      from: toRFC3339(from),
      to: toRFC3339(to),
      range: from ? undefined : range,
      limit: PAGE_SIZE,
      offset,
    }),
    [clusterId, userId, verbs, status, search, namespace, failedOnly, streamsOnly, via, from, to, range, offset],
  )

  // Every keystroke in the search asks again and answers can overtake each
  // other, so only the latest question may fill the table.
  const latest = useRef(0)
  const load = useCallback(async () => {
    const asked = ++latest.current
    setLoading(true)
    try {
      const page = await fetchAudit(query)
      if (asked !== latest.current) return
      setEvents(page.events)
      setTotal(page.total)
      setScopedToSelf(page.scoped_to_self)
      setError(null)
    } catch (err) {
      if (asked !== latest.current) return
      setError(errorMessage(err, 'Could not read the audit trail.'))
    } finally {
      if (asked === latest.current) setLoading(false)
    }
  }, [query])

  useEffect(() => {
    void load()
  }, [load])

  // Moving to another cluster's trail is a new list, so it starts on its first
  // page; the cluster itself is read straight from the route.
  useEffect(() => {
    if (!routeClusterId) return
    setOffset(0)
  }, [routeClusterId])

  useEffect(() => {
    fetchAuditSummary()
      .then(setSummary)
      .catch(() => setSummary(null))
  }, [])

  // The user filter is an admin affordance; a scoped viewer has nothing to pick.
  useEffect(() => {
    if (user?.role !== 'admin') return
    fetchUsers()
      .then(setUsers)
      .catch(() => setUsers([]))
  }, [user?.role])

  // The console's window is a filter like any other, so it invalidates the page
  // offset too — and it clears a hand-typed boundary, because a preset and an
  // exact window are two answers to one question and the header control cannot
  // show that a boundary it does not own is overriding it. The first run is
  // skipped: a page opening with a preset has nothing to clear.
  const settled = useRef(false)
  useEffect(() => {
    if (!settled.current) {
      settled.current = true
      return
    }
    setOffset(0)
    setFrom('')
    setTo('')
  }, [range, setFrom, setTo])

  // Any filter change invalidates the current page offset.
  function narrow(apply: () => void) {
    apply()
    setOffset(0)
  }

  /**
   * Taking the filtered result away.
   *
   * The file is fetched rather than linked because the API is
   * bearer-authenticated — see `exportAudit` — and handed to the browser through
   * an object URL that is revoked immediately after: a blob left attached to the
   * document is a copy of the audit trail sitting in the tab until it is closed.
   *
   * A truncated export is reported as a warning rather than as a success,
   * because the failure mode this feature has is somebody filing a partial file
   * as the whole story.
   */
  async function download() {
    setExporting(true)
    try {
      const { blob, filename, truncated } = await exportAudit(query)
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = filename
      link.click()
      URL.revokeObjectURL(url)
      report({
        tone: truncated ? 'warn' : 'ok',
        title: 'Exported',
        body: truncated
          ? `The file stops at ${truncated.toLocaleString()} rows. Narrow the filter and export again for the rest.`
          : `${filename} holds exactly what this page is filtered to.`,
      })
    } catch (err) {
      report({
        tone: 'error',
        title: 'Nothing was exported',
        body: errorMessage(err, 'The audit trail could not be exported.'),
      })
    } finally {
      setExporting(false)
    }
  }

  const page = Math.floor(offset / PAGE_SIZE) + 1
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE))

  return (
    <AppShell
      title="Audit trail"
      docs={DOCS.pages.audit}
      timeRange
      actions={
        <>
          {/* Evidence collection was a screenshot. The export answers the query
              already on screen, so it sits beside Refresh rather than behind a
              form of its own. */}
          <Button onClick={() => void download()} disabled={exporting || total === 0}>
            <Download aria-hidden="true" className="size-4" />
            {exporting ? 'Exporting…' : 'Export'}
          </Button>
          <Button onClick={() => void load()} disabled={loading}>
            <RefreshCw aria-hidden="true" className={`size-4 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
        </>
      }
    >
      <div className="flex min-w-0 flex-col gap-4">
        {error ? <Notice tone="error">{error}</Notice> : null}

        {scopedToSelf ? (
          <Notice tone="info">
            You are seeing your own activity. Fleet-wide audit is an administrator view.
          </Notice>
        ) : null}

        {summary ? (
          <StatTiles
            counts={[summary.total, summary.failed, summary.streams]}
            // The tiles read a fixed day, the list any window: zeros above a
            // full week are a quiet day, not an empty install.
            empty={summary.recorded === undefined ? undefined : !summary.recorded}
            className="grid grid-cols-1 gap-4 sm:grid-cols-3"
          >
            <StatTile
              icon={Activity}
              label={`Calls · last ${summary.window_hours}h`}
              value={COUNT.format(summary.total)}
            />
            <StatTile
              icon={ShieldX}
              label="Refused or failed"
              value={COUNT.format(summary.failed)}
              tone={summary.failed > 0 ? 'danger' : 'neutral'}
            />
            <StatTile
              icon={SquareTerminal}
              label="Sessions opened"
              value={COUNT.format(summary.streams)}
            />
          </StatTiles>
        ) : null}

        {/* The one table in this console that is read by scrolling the window
            end to end, and so the one that opts into a heading pinned under the
            page header. It clips with `overflow-clip` rather than
            `overflow-hidden`: both keep the corners, but hidden is a scrollport,
            and a heading pinning against the card instead of the window is
            pushed down into the rows rather than held above them. */}
        <div className="card min-w-0 overflow-clip [--table-heading-position:sticky] [--table-sticky-top:var(--deck-header-h)]">
          <div className="flex flex-wrap items-center gap-2.5 border-b border-line-soft px-5 pt-4 pb-3.5">
            <SearchInput
              value={search}
              onChange={(next) => narrow(() => setSearch(next))}
              label="Search the audit trail"
              placeholder="Path, user, resource…"
              className="w-full sm:w-56"
            />

            {routeClusterId ? (
              <span className="flex h-8 items-center rounded-control border border-line-soft bg-raised px-3 font-data text-body text-fg">
                {clusters.find((cluster) => cluster.id === Number(routeClusterId))?.name ??
                  `cluster ${routeClusterId}`}
              </span>
            ) : (
              <div className="w-40">
                <Select
                  aria-label="Filter by cluster"
                  size="sm"
                  value={clusterId}
                  onChange={(event) => narrow(() => setClusterId(event.target.value))}
                >
                  <option value="">All clusters</option>
                  {clusters.map((cluster) => (
                    <option key={cluster.id} value={cluster.id}>
                      {cluster.name}
                    </option>
                  ))}
                </Select>
              </div>
            )}

            {user?.role === 'admin' ? (
              <div className="w-36">
                <Select
                  aria-label="Filter by user"
                  size="sm"
                  value={userId}
                  onChange={(event) => narrow(() => setUserId(event.target.value))}
                >
                  <option value="">All users</option>
                  {users.map((entry) => (
                    <option key={entry.id} value={entry.id}>
                      {entry.username}
                    </option>
                  ))}
                </Select>
              </div>
            ) : null}

            <div className="w-32">
              <Select
                aria-label="Filter by status"
                size="sm"
                value={status}
                onChange={(event) => narrow(() => setStatus(event.target.value))}
              >
                <option value="">Any status</option>
                {STATUSES.map((code) => (
                  <option key={code} value={code}>
                    {code}
                  </option>
                ))}
              </Select>
            </div>

            <div className="w-40">
              <Select
                aria-label="Filter by what made the call"
                size="sm"
                value={via}
                onChange={(event) => narrow(() => setVia(event.target.value))}
              >
                <option value="">Any client</option>
                {AUDIT_VIA.map((entry) => (
                  <option key={entry.value} value={entry.value}>
                    {entry.label}
                  </option>
                ))}
              </Select>
            </div>

            <VerbPicker
              groups={VERB_GROUPS}
              selected={verbs}
              onChange={(next) => narrow(() => setVerbs(next))}
            />
            <Chip
              active={failedOnly}
              onClick={() => narrow(() => setFailedOnly((current) => !current))}
            >
              Refused
            </Chip>
            <Chip
              active={streamsOnly}
              onClick={() => narrow(() => setStreamsOnly((current) => !current))}
            >
              Sessions
            </Chip>
            {namespace ? (
              <Chip active onClick={() => narrow(() => setNamespace(''))}>
                <span className="font-data">namespace {namespace}</span>
                <span aria-hidden="true">×</span>
                <span className="sr-only">Remove the namespace filter</span>
              </Chip>
            ) : null}

            <Chip active={showWindow} onClick={() => setShowWindow((current) => !current)}>
              <CalendarClock aria-hidden="true" className="size-3.5" />
              Exact window
            </Chip>
            {from || to ? (
              <span className="font-data text-meta text-accent">
                {from ? formatInstant(from, { seconds: true }) : 'anything'} →{' '}
                {to ? formatInstant(to, { seconds: true }) : 'now'}
              </span>
            ) : null}

            <span className="ml-auto text-body text-muted">
              {total} {total === 1 ? 'record' : 'records'}
            </span>
          </div>

          {showWindow ? (
            <div className="flex flex-wrap items-end gap-3 border-b border-line-soft px-5 pt-4 pb-3.5">
              <div className="w-56">
                <Field label="From" htmlFor="audit-from">
                  <TextInput
                    id="audit-from"
                    type="datetime-local"
                    className="font-data text-body"
                    value={from}
                    onChange={(event) => narrow(() => setFrom(event.target.value))}
                  />
                </Field>
              </div>
              <div className="w-56">
                <Field label="To" htmlFor="audit-to">
                  <TextInput
                    id="audit-to"
                    type="datetime-local"
                    className="font-data text-body"
                    value={to}
                    onChange={(event) => narrow(() => setTo(event.target.value))}
                  />
                </Field>
              </div>
              {from || to ? (
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() =>
                    narrow(() => {
                      setFrom('')
                      setTo('')
                    })
                  }
                >
                  Clear
                </Button>
              ) : null}
            </div>
          ) : null}

          <Table>
            <thead>
              <tr>
                <Th className="w-[18%] md:w-[10%]">When</Th>
                <Th className="w-[22%] md:w-[12%]">Who</Th>
                <Th className="hidden md:table-cell md:w-[12%]">Cluster</Th>
                <Th className="w-[18%] md:w-[9%]">Verb</Th>
                <Th className="hidden lg:table-cell lg:w-[32%]">Path</Th>
                <Th className="w-[18%] md:w-[12%]">Result</Th>
                <Th className="w-[6%]">
                  <span className="sr-only">Replay</span>
                </Th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => (
                <Row
                  key={event.id}
                  title={event.error || event.path}
                  onOpen={() => setOpened(event)}
                >
                  {/* The row opens, and this is the control that opens it: a
                      `<tr>` cannot be focused or announced, so the click on the
                      row is the convenience and this is the way in. The time is
                      relative here and absolute on hover — a list is scanned,
                      a record is filed. */}
                  <Td className="truncate text-meta text-muted">
                    <button
                      type="button"
                      onClick={() => setOpened(event)}
                      title={formatInstant(event.at, { seconds: true })}
                      className="cursor-pointer text-left transition-colors hover:text-fg hover:underline"
                    >
                      <Age iso={event.at} />
                    </button>
                  </Td>
                  <Td className="truncate font-data text-body text-fg">
                    {event.username || '-'}
                    {event.via ? (
                      <span title={viaLabel(event.via)}>
                        <Sparkles aria-hidden="true" className="ml-1.5 inline size-3.5 align-[-2px] text-muted" />
                        <span className="sr-only"> by {viaLabel(event.via)}</span>
                      </span>
                    ) : null}
                  </Td>
                  <Td className="hidden truncate font-data text-meta text-muted md:table-cell">
                    {event.cluster || '-'}
                  </Td>
                  <Td>
                    <span
                      className={`flex items-center gap-1.5 font-data text-body ${
                        MUTATING.has(event.verb) ? 'text-warn' : 'text-fg'
                      }`}
                    >
                      {event.streaming ? (
                        <Radio aria-hidden="true" className="size-3 shrink-0 text-accent" />
                      ) : null}
                      {event.verb}
                    </span>
                  </Td>
                  <Td className="hidden truncate font-data text-meta text-muted lg:table-cell">
                    {event.path}
                    {/* A create's path is the collection; the object it made
                        is named only on the record. */}
                    {nameBesidePath(event) ? (
                      <span className="text-fg"> · {nameBesidePath(event)}</span>
                    ) : null}
                  </Td>
                  <Td>
                    <Pill tone={statusTone(event)} title={event.error}>
                      {event.error
                        ? 'refused'
                        : event.streaming && event.phase === 'open'
                          ? 'open'
                          : String(event.status)}
                    </Pill>
                  </Td>
                  <Td>
                    <div className="flex items-center gap-1">
                      {/* A shell in a production pod is the line an auditor
                          stops on, so the replay is offered right there rather
                          than on a page of its own. */}
                      {replayable(event) ? (
                        <IconButton
                          label="Replay terminal session"
                          onClick={() => setReplaying(event)}
                        >
                          <PlayCircle aria-hidden="true" className="size-4" />
                        </IconButton>
                      ) : null}
                      {event.diff ? (
                        <IconButton label="View manifest diff" onClick={() => setViewingDiff(event)}>
                          <FileDiff aria-hidden="true" className="size-4" />
                        </IconButton>
                      ) : null}
                    </div>
                  </Td>
                </Row>
              ))}
            </tbody>
          </Table>

          {loading && events.length === 0 ? (
            <p className="px-4 py-8 text-center text-body text-muted">Loading…</p>
          ) : null}

          {!loading && events.length === 0 ? (
            <EmptyState
              title="No activity yet"
            >
              Proxied kubectl traffic against agent-based clusters lands here, refusals included.
            </EmptyState>
          ) : null}

          {total > PAGE_SIZE ? (
            <div className="flex items-center justify-between border-t border-line-soft px-4 py-3">
              <span className="text-meta text-muted">
                Page {page} of {pages}
              </span>
              <div className="flex items-center gap-2">
                <Button
                  size="sm"
                  onClick={() => setOffset((current) => Math.max(0, current - PAGE_SIZE))}
                  disabled={offset === 0 || loading}
                >
                  <ChevronLeft aria-hidden="true" className="size-3.5" />
                  Newer
                </Button>
                <Button
                  size="sm"
                  onClick={() => setOffset((current) => current + PAGE_SIZE)}
                  disabled={offset + PAGE_SIZE >= total || loading}
                >
                  Older
                  <ChevronRight aria-hidden="true" className="size-3.5" />
                </Button>
              </div>
            </div>
          ) : null}
        </div>

      </div>

      {/* The record, opened. It carries no fetch of its own — every field is
          already on the row the table drew — and it hands the two consequences
          back to the page, so a replay reached from a record and one reached
          from the row's own button are the same surface. */}
      {opened ? (
        <AuditRecordSheet
          event={opened}
          onClose={() => setOpened(null)}
          onReplay={
            replayable(opened)
              ? () => {
                  const event = opened
                  setOpened(null)
                  setReplaying(event)
                }
              : undefined
          }
          onViewDiff={
            opened.diff
              ? () => {
                  const event = opened
                  setOpened(null)
                  setViewingDiff(event)
                }
              : undefined
          }
        />
      ) : null}

      {replaying?.session_id ? (
        <Sheet
          beside
          width="wide"
          eyebrow={`${replaying.cluster} · ${replaying.username} · ${relativeAge(replaying.at)}`}
          title="Session replay"
          onClose={() => setReplaying(null)}
        >
          <Suspense fallback={<p className="text-body text-muted">Loading the player…</p>}>
            <TerminalSessionPlayer sessionId={replaying.session_id} />
          </Suspense>
        </Sheet>
      ) : null}

      {viewingDiff?.diff ? (
        <Sheet
          beside
          width="xl"
          eyebrow={`${viewingDiff.cluster} · ${viewingDiff.username} · ${relativeAge(viewingDiff.at)}`}
          title="Manifest diff"
          onClose={() => setViewingDiff(null)}
        >
          <p className="font-data text-meta text-muted">{viewingDiff.path}</p>
          <ManifestDiffView diff={viewingDiff.diff} />
        </Sheet>
      ) : null}
    </AppShell>
  )
}

const COUNT = new Intl.NumberFormat()
