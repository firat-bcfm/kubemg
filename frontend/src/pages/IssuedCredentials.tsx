import { useCallback, useEffect, useState } from 'react'
import { useSearchParams } from 'react-router'
import { FileKey, Hourglass, KeyRound, ShieldOff, Unlink, Users, X } from 'lucide-react'
import {
  errorMessage,
  fetchIssuedKubeconfigs,
  fetchKubeconfigPolicy,
  revokeAllIssuedKubeconfigs,
  revokeIssuedKubeconfig,
} from '../api/client'
import type { IssuedKubeconfig, KubeconfigPolicy, KubeconfigRevokeAllResult } from '../api/types'
import { AppShell } from '../components/AppShell'
import { AssistantSetup } from '../components/AssistantSetup'
import { CliCommands } from '../components/CliCommands'
import { CliSessionsPanel } from '../components/CliSessionsPanel'
import { PasswordSheet } from '../components/PasswordSheet'
import { profileAbilities } from '../lib/profile'
import {
  Age,
  Button,
  Chip,
  EmptyState,
  Notice,
  Panel,
  Pill,
  Row,
  SearchInput,
  Segmented,
  StatTile,
  StatTiles,
  Table,
  Td,
  Th,
} from '../components/primitives'
import type { Tone } from '../lib/status'
import { isTimeRange } from '../lib/timerange'
import { relativeAge } from '../lib/time'
import { useAuth } from '../state/auth-context'
import { useConfirm } from '../state/confirm-context'
import { useResult } from '../state/result-context'
import { useUrlText } from '../lib/urlState'
import { DOCS } from '../lib/docs'

/**
 * IssuedCredentials is the register: every kubeconfig this console has handed
 * out, and the button that takes one back.
 *
 * It is one page behind two doors. `/admin/credentials` is the platform team's
 * — the whole fleet's credentials, beside Machine accounts, because what it
 * manages is the same kind of object. `/me/credentials` is the same page read by
 * whoever holds them, and it is deliberately not admin-only: revoking a file you
 * know you lost must not require finding an administrator first. The server
 * narrows a non-admin to their own rows and the query parameter cannot widen
 * that, so this component does not decide who sees what — it only says which
 * reading it is showing.
 *
 * The load-bearing honesty is the Revoke column. A credential is only genuinely
 * withdrawable when KubeMG minted it, which is agent mode; a direct-mode file
 * carries a token the cluster itself issued through TokenRequest, and it stays
 * valid until it expires whatever this page does. Those rows say so instead of
 * offering a button that would report success and change nothing.
 */
type Reading = 'mine' | 'fleet'

const FILTERS = [
  { value: 'active', label: 'Live' },
  { value: 'all', label: 'All' },
] as const

type StatusFilter = (typeof FILTERS)[number]['value']

export function IssuedCredentials({ reading }: { reading: Reading }) {
  const confirm = useConfirm()
  const report = useResult()
  const { user } = useAuth()
  const [rows, setRows] = useState<IssuedKubeconfig[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [rowError, setRowError] = useState<string | null>(null)
  const [busyRow, setBusyRow] = useState<number | null>(null)
  // Kept in the address, so a narrowed register is a link (see lib/urlState).
  const [statusParam, setStatusParam] = useUrlText('status', 'active')
  const status: StatusFilter = statusParam === 'all' ? 'all' : 'active'
  const setStatus = (next: StatusFilter) => setStatusParam(next)
  const [filter, setFilter] = useUrlText('q')
  const [blanket, setBlanket] = useState<KubeconfigRevokeAllResult | null>(null)
  const [changingPassword, setChangingPassword] = useState(false)
  // A blanket revoke ends CLI sessions too, so the panel below re-reads after one.
  const [sessionsKey, setSessionsKey] = useState(0)
  // `?expiring=24h` is how the fleet's figure opens this page on the rows it
  // counted: live credentials running out within that window, asked of the
  // server with the same parameter the count was. `all` is not a window here.
  const [searchParams, setSearchParams] = useSearchParams()
  const rawExpiring = searchParams.get('expiring')
  const expiring = isTimeRange(rawExpiring) && rawExpiring !== 'all' ? rawExpiring : undefined

  // The fleet reading asks for everything and lets the server decide; the
  // operator's own asks for their id explicitly, so the page reads the same
  // whether or not the person holding it happens to be an administrator.
  const mine = reading === 'mine'
  const load = useCallback(async () => {
    try {
      const next = await fetchIssuedKubeconfigs({
        userId: mine ? user?.id : undefined,
        activeOnly: status === 'active',
        expiring,
      })
      setRows(next)
      setError(null)
    } catch (err) {
      setError(errorMessage(err, 'Could not read the credential register.'))
    } finally {
      setLoading(false)
    }
  }, [mine, status, user?.id, expiring])

  useEffect(() => {
    void load()
  }, [load])

  async function revokeOne(row: IssuedKubeconfig) {
    const ok = await confirm({
      eyebrow: row.cluster_name,
      title: `Revoke ${row.username}'s kubeconfig`,
      body: `It stops being accepted at its next call. Whoever uses it needs a new one.`,
      confirmLabel: 'Revoke',
      tone: 'danger',
    })
    if (!ok) return
    setBusyRow(row.id)
    setRowError(null)
    setBlanket(null)
    try {
      await revokeIssuedKubeconfig(row.id)
      await load()
      report({
        tone: 'ok',
        title: 'Revoked',
        body: `${row.username}'s kubeconfig for ${row.cluster_name} stops being accepted at its next call.`,
        link: { to: '/audit', label: 'See it in the audit trail' },
      })
    } catch (err) {
      const message = errorMessage(err, 'Could not revoke that credential.')
      setRowError(message)
      report({ tone: 'error', title: 'Nothing was revoked', body: message })
    } finally {
      setBusyRow(null)
    }
  }

  async function revokeEverything() {
    const whose = mine ? 'your own' : 'every account’s'
    const confirmed = await confirm({
      eyebrow: 'Issued credentials',
      title: `Revoke ${whose} live kubeconfigs?`,
      body: 'Anything using one fails at its next call, and kubemg command lines are signed out. Direct-mode credentials cannot be withdrawn here.',
      confirmLabel: 'Revoke all',
    })
    if (!confirmed) return
    setRowError(null)
    try {
      const result = await revokeAllIssuedKubeconfigs(mine ? user?.id : undefined)
      setBlanket(result)
      setSessionsKey((key) => key + 1)
      await load()
      // The full summary — what was revoked, what is still valid, which clusters
      // were not reached — stays on the page, because it is a reading rather
      // than a sentence. The strip says the act landed and where the rest is.
      report({
        tone: result.clusters_not_reached?.length ? 'warn' : 'ok',
        title: `Revoked ${result.revoked} kubeconfig${result.revoked === 1 ? '' : 's'}`,
        body: result.clusters_not_reached?.length
          ? 'Some clusters could not be reached; they are named in the summary on this page.'
          : undefined,
        link: { to: '/audit', label: 'See it in the audit trail' },
      })
    } catch (err) {
      const message = errorMessage(err, 'Could not revoke the credentials.')
      setRowError(message)
      report({ tone: 'error', title: 'Nothing was revoked', body: message })
    }
  }

  const needle = filter.trim().toLowerCase()
  const visible = needle
    ? rows.filter(
        (row) =>
          row.username.toLowerCase().includes(needle) ||
          row.cluster_name.toLowerCase().includes(needle),
      )
    : rows

  // The figures describe the rows this page holds — the live register unless
  // "All" or an expiry window says otherwise — so a tile never counts a row
  // the table under it is not showing.
  const live = rows.filter((row) => row.status === 'active')
  const soon = Date.now() + 24 * 60 * 60 * 1000
  const expiringSoon = live.filter((row) => new Date(row.expires_at).getTime() <= soon).length
  const unrevocable = live.filter((row) => !row.revocable).length
  const holders = new Set(live.map((row) => row.username)).size

  return (
    <AppShell
      title={mine ? 'My credentials' : 'Issued credentials'}
      docs={DOCS.pages.credentials}
      actions={
        <>
          {/* Only on the operator's own reading, and only for an account whose
              password actually lives here: a federated account's is held by its
              provider and a machine account has none at all, so the button would
              open a form that can only refuse. */}
          {mine && user && profileAbilities(user).changePassword ? (
            <Button onClick={() => setChangingPassword(true)}>
              <KeyRound aria-hidden="true" className="size-4" />
              Change password
            </Button>
          ) : null}
          <Button variant="danger" onClick={revokeEverything} disabled={loading}>
            <ShieldOff aria-hidden="true" className="size-4" />
            {mine ? 'Revoke all of mine' : 'Revoke everything live'}
          </Button>
        </>
      }
    >
      {changingPassword ? (
        <PasswordSheet
          onClose={() => setChangingPassword(false)}
          onRevoked={(result) => {
            // A rotation that took the kubeconfigs with it changed this very
            // table, so the register behind the sheet is re-read rather than
            // left showing rows that are no longer live.
            if (result.credentials) setBlanket(result.credentials)
            setSessionsKey((key) => key + 1)
            void load()
          }}
        />
      ) : null}

      <div className="flex min-w-0 flex-col gap-4">
        {error ? <Notice tone="error">{error}</Notice> : null}
        {rowError ? <Notice tone="error">{rowError}</Notice> : null}

        <StatTiles
          counts={[live.length, expiringSoon, unrevocable]}
          className={`grid grid-cols-2 gap-4 ${mine ? 'lg:grid-cols-3' : 'lg:grid-cols-4'}`}
        >
          <StatTile
            icon={FileKey}
            label="Live"
            value={live.length}
            tone={live.length > 0 ? 'ok' : 'neutral'}
          />
          <StatTile
            icon={Hourglass}
            label="Expiring · 24h"
            value={expiringSoon}
            tone={expiringSoon > 0 ? 'warn' : 'neutral'}
          />
          <StatTile
            icon={Unlink}
            label="Not revocable here"
            value={unrevocable}
            sub={unrevocable > 0 ? 'direct API access' : undefined}
            tone={unrevocable > 0 ? 'warn' : 'neutral'}
          />
          {mine ? null : <StatTile icon={Users} label="Holders" value={holders} />}
        </StatTiles>

        {blanket ? (
          <Notice tone={blanket.still_valid > 0 ? 'warn' : 'ok'}>
            {blanket.revoked} {blanket.revoked === 1 ? 'credential' : 'credentials'} stopped.
            {blanket.cli_sessions_revoked
              ? ` ${blanket.cli_sessions_revoked} CLI ${blanket.cli_sessions_revoked === 1 ? 'session' : 'sessions'} ended.`
              : null}
            {blanket.still_valid > 0 ? (
              <>
                {' '}
                {blanket.still_valid} still {blanket.still_valid === 1 ? 'works' : 'work'} on{' '}
                {(blanket.clusters_not_reached ?? []).join(', ')}. {blanket.explanation}
              </>
            ) : null}
          </Notice>
        ) : null}

        <div className="card min-w-0 overflow-hidden">
          <div className="flex flex-wrap items-center gap-3 border-b border-line-soft px-5 pt-4 pb-3.5">
            <Segmented
              value={status}
              onChange={setStatus}
              options={[...FILTERS]}
              ariaLabel="Which credentials to show"
            />
            {expiring ? (
              <Chip
                active
                title="Show every credential again"
                onClick={() =>
                  setSearchParams(
                    (current) => {
                      const next = new URLSearchParams(current)
                      next.delete('expiring')
                      return next
                    },
                    { replace: true },
                  )
                }
              >
                Live, expiring within {expiring}
                <X aria-hidden="true" className="size-3.5" />
              </Chip>
            ) : null}
            <SearchInput
              value={filter}
              onChange={setFilter}
              label="Filter credentials"
              placeholder="Filter by holder or cluster…"
            />
            {visible.length === rows.length ? null : (
              <span className="ml-auto text-body text-muted">
                {visible.length} of {rows.length}
              </span>
            )}
          </div>

          <Table>
            <thead>
              <tr>
                {mine ? null : <Th className="w-[16%]">Holder</Th>}
                <Th className="w-[18%]">Cluster</Th>
                <Th className="hidden md:table-cell md:w-[13%]">Scope</Th>
                <Th className="hidden lg:table-cell lg:w-[12%]">Issued</Th>
                <Th className="hidden lg:table-cell lg:w-[13%]">Last used</Th>
                <Th className="w-[14%]">Status</Th>
                <Th className="w-[12%] text-right">
                  <span className="sr-only">Actions</span>
                </Th>
              </tr>
            </thead>
            <tbody>
              {visible.map((row) => (
                <Row key={row.id}>
                  {mine ? null : <Td className="truncate font-data text-fg">{row.username}</Td>}
                  <Td className="truncate">
                    <span className="text-fg">{row.cluster_name}</span>
                    <span className="ml-1.5 text-meta text-muted">{row.connection_mode}</span>
                  </Td>
                  <Td className="hidden font-data text-meta text-muted md:table-cell">
                    {row.namespace || 'all'}
                    {row.read_only ? ' · read-only' : row.k8s_role ? ` · ${row.k8s_role}` : ''}
                  </Td>
                  <Td className="hidden text-meta text-muted lg:table-cell">
                    <Age iso={row.created_at} />
                  </Td>
                  {/* "never" is the reading that matters here: a credential that
                      was generated and never used is one nobody will miss. */}
                  <Td className="hidden text-meta text-muted lg:table-cell">
                    <Age iso={row.last_used_at} />
                  </Td>
                  <Td>
                    <Pill tone={statusTone(row.status)} title={expiryTitle(row)}>
                      {row.status}
                    </Pill>
                  </Td>
                  <Td className="text-right">
                    {row.revocable ? (
                      <Button
                        variant="ghost"
                        onClick={() => revokeOne(row)}
                        disabled={busyRow === row.id}
                      >
                        {busyRow === row.id ? 'Revoking…' : 'Revoke'}
                      </Button>
                    ) : (
                      // No button, and the reason on hover rather than a
                      // disabled control that says nothing.
                      <span
                        className="text-meta text-muted"
                        title={row.explanation ?? undefined}
                      >
                        {row.status === 'active' ? 'cluster-side only' : '-'}
                      </span>
                    )}
                  </Td>
                </Row>
              ))}
            </tbody>
          </Table>

          {!loading && visible.length === 0 ? (
            <EmptyState
              title={rows.length === 0 ? 'No credentials on record' : 'Nothing matches that filter'}
            />
          ) : null}
        </div>

        <CliSessionsPanel
          userId={mine ? user?.id : undefined}
          showHolder={!mine}
          activeOnly={status === 'active'}
          refreshKey={sessionsKey}
        />

        {mine ? <CommandLinePanel /> : null}
      </div>
    </AppShell>
  )
}

function statusTone(status: IssuedKubeconfig['status']): Tone {
  switch (status) {
    case 'active':
      return 'ok'
    case 'revoked':
      return 'bad'
    default:
      return 'idle'
  }
}

function expiryTitle(row: IssuedKubeconfig): string {
  if (row.status === 'revoked') {
    const by = row.revoked_by_username ? ` by ${row.revoked_by_username}` : ''
    return `Revoked${by} ${row.revoked_at ? relativeAge(row.revoked_at) : ''}`.trim()
  }
  return `Expires ${relativeAge(row.expires_at)}`
}

/**
 * How to get kubectl access without a file, on the holder's own reading: the
 * download and the two commands, with this server filled in. Then the same for
 * an AI assistant, where this server takes one.
 */
function CommandLinePanel() {
  const [policy, setPolicy] = useState<KubeconfigPolicy | null>(null)
  useEffect(() => {
    let live = true
    fetchKubeconfigPolicy()
      .then((next) => {
        if (live) setPolicy(next)
      })
      .catch(() => {})
    return () => {
      live = false
    }
  }, [])
  return (
    <>
      <Panel title="Use the command line" bodyClassName="p-4">
        <CliCommands serverURL={policy?.server_url ?? ''} fingerprints={policy?.tls_fingerprints} showInstall />
      </Panel>
      {policy?.mcp_enabled ? <AssistantSetup serverURL={policy.server_url ?? ''} /> : null}
    </>
  )
}
