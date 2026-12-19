import { useCallback, useEffect, useState } from 'react'
import { AlertTriangle, Download } from 'lucide-react'
import { confirmAgentTeamGroups, errorMessage, fetchAgentInstall } from '../api/client'
import type { AgentInstall, AgentTeamGroups, Cluster } from '../api/types'
import { downloadLinkState, saveManifest } from '../lib/agentInstall'
import { Button, CodeBlock, DetailList, InfoTip, Notice, Sheet } from './primitives'
import { CardSkeleton } from './SkeletonLoader'
import { YamlView } from './YamlView'

/**
 * The install package, as content rather than as a surface.
 *
 * Registration renders it inside the wizard's own Panel; a cluster that already
 * exists renders it in a Sheet. It is the same handoff either way — one command
 * to run somewhere else, the token shown separately and masked because it is the
 * cluster's only credential — so it is written once and framed twice.
 *
 * The URL in the commands is a single-use download, not the credential: it is
 * minted when this is rendered, spent by the first fetch, and dies unused at its
 * expiry. That is said under the command, because a URL that worked once and
 * then answers 404 is otherwise a mystery.
 */
export function AgentInstallBody({
  install,
  onRenew,
}: {
  install: AgentInstall
  /** Mints a fresh download URL: for one that expired, or was spent by an apply that failed. */
  onRenew?: () => void
}) {
  const [showManifest, setShowManifest] = useState(false)
  const link = downloadLinkState(install.download_expires_at, Date.now())

  return (
    <>
      {install.pull_secret_command ? (
        <>
          <CodeBlock label="First, the pull secret" value={install.pull_secret_command} />
          <p className="text-meta text-muted">
            Create <code>{install.image_pull_secret}</code> from <code>REGISTRY_USERNAME</code> and{' '}
            <code>REGISTRY_PASSWORD</code> before the install command.
          </p>
        </>
      ) : null}
      <CodeBlock label="Install command" value={install.apply_command} />
      <p
        className={`flex flex-wrap items-baseline gap-x-2 text-meta ${link.expired ? 'text-warn' : 'text-muted'}`}
      >
        <span>{link.note}</span>
        {onRenew ? (
          <button
            type="button"
            onClick={onRenew}
            className="text-accent transition-colors hover:underline"
          >
            New URL
          </button>
        ) : null}
      </p>

      <details className="group">
        <summary className="cursor-pointer text-meta text-muted transition-colors hover:text-fg">
          Prefer Kustomize?
        </summary>
        <div className="mt-2.5 flex flex-col gap-2">
          <p className="text-meta text-muted">
            Kustomize only accepts local paths and Git specs as remote targets, so the package is
            fetched and extracted first.
          </p>
          <CodeBlock value={install.kustomize_command} />
        </div>
      </details>

      <div className="border-t border-line-soft pt-4">
        <DetailList
          columns={2}
          rows={[
            { term: 'Bastion', value: install.bastion_url },
            { term: 'Namespace', value: install.namespace },
            { term: 'Image', value: install.image },
          ]}
        />
      </div>

      <CodeBlock label="Registration token" value={install.agent_token} secret />
      <p className="flex items-start gap-1.5 text-meta text-warn">
        <AlertTriangle aria-hidden="true" className="mt-0.5 size-3.5 shrink-0" />
        The package contains this cluster's token. Keep it secret.
      </p>

      <div>
        <button
          type="button"
          onClick={() => setShowManifest((current) => !current)}
          className="text-meta text-muted transition-colors hover:text-fg"
        >
          {showManifest ? 'Hide' : 'Review'} the manifest before applying
        </button>
        {/* Reviewing a manifest before applying it to a cluster is reading, so it
            gets the same painted surface the object editor does. */}
        {showManifest ? <YamlView value={install.manifest} className="mt-2.5 h-80" /> : null}
      </div>
    </>
  )
}

/**
 * AgentInstallSheet re-issues the install package for a cluster that is already
 * registered.
 *
 * An agent is upgraded by applying the manifests again, and until now the only
 * place they existed was step three of a wizard nobody can walk back into — so
 * the commands were a thing an operator had to have kept. The package is
 * rendered from the cluster's stored registration token against the *current*
 * settings, so re-reading it here is how an operator picks up a changed agent
 * image or a corrected public URL. Opening this mints a single-use download URL
 * and nothing else: the tunnel credential is never rotated by opening it —
 * that is its own, confirmed action on the dashboard.
 *
 * `rotated` is the package a rotation just answered with: it is shown as-is
 * rather than fetched again, beside what the rotation did.
 */
export function AgentInstallSheet({
  cluster,
  onClose,
  rotated,
}: {
  cluster: Cluster
  onClose: () => void
  rotated?: AgentInstall
}) {
  const [install, setInstall] = useState<AgentInstall | null>(rotated ?? null)
  const [error, setError] = useState<string | null>(null)

  const renew = useCallback(() => {
    let live = true
    fetchAgentInstall(cluster.id)
      .then((data) => {
        if (live) {
          setInstall(data)
          setError(null)
        }
      })
      .catch((err) => {
        if (live) setError(errorMessage(err, 'Could not render the install package.'))
      })
    return () => {
      live = false
    }
  }, [cluster.id])

  useEffect(() => {
    if (rotated) return
    return renew()
  }, [renew, rotated])

  return (
    <Sheet
      title={`Install or upgrade the agent on ${cluster.name}`}
      onClose={onClose}
      width="lg"
      footer={
        <>
          {install ? (
            /* Saved from the manifest already on this page, never fetched from
               the install URL — a browser download would spend the single-use
               ticket the command above still needs. */
            <button
              type="button"
              onClick={() => saveManifest(install)}
              className="inline-flex h-9 items-center gap-2 rounded-control border border-line px-3 text-body text-muted transition-colors hover:text-fg"
            >
              <Download aria-hidden="true" className="size-4" />
              Download YAML
            </button>
          ) : null}
          <Button onClick={onClose}>Close</Button>
        </>
      }
    >
      {rotated ? (
        <Notice tone="warn">
          Token rotated. The agent stays disconnected until you apply this package.
        </Notice>
      ) : null}
      <p className="text-body text-muted">
        Run with write access to {install?.namespace ?? 'the agent namespace'}. Run again to upgrade.
      </p>

      {error ? <Notice tone="error">{error}</Notice> : null}
      {!install && !error ? <CardSkeleton lines={4} label="Rendering the install package" /> : null}
      {install ? <AgentInstallBody install={install} onRenew={renew} /> : null}
      {install ? (
        <TeamGroupsPanel
          cluster={cluster}
          install={install}
          onConfirmed={(state) => setInstall({ ...install, ...state })}
        />
      ) : null}
    </Sheet>
  )
}

/** Asserted beside view for an administrator who is reading only. */
const READ_ONLY_GROUP = 'kubemg:readonly'

function GroupList({ names }: { names: string[] }) {
  return (
    <>
      {names.map((name, i) => (
        <span key={name}>
          {i > 0 ? ', ' : null}
          <code className="font-data">{name}</code>
        </span>
      ))}
    </>
  )
}

/**
 * TeamGroupsPanel says which KubeMG groups this package lets the agent assert,
 * and which of them KubeMG actually asserts yet.
 *
 * The agent may only impersonate groups its ClusterRole names, so a group's
 * first grant on a cluster needs this package re-applied there. Until then the
 * group is *waiting*: KubeMG leaves it off every call, because the cluster would
 * refuse the whole call - base role included - for a group the agent may not
 * claim. Nothing can observe the re-apply from here (the agent may not read its
 * own ClusterRole), so the administrator who ran it says so. What is confirmed
 * is the list this package shows, never more.
 *
 * `kubemg:readonly` takes the same step: every package names it, and until it is
 * confirmed an administrator in read-only mode is shown no nodes.
 */
export function TeamGroupsPanel({
  cluster,
  install,
  onConfirmed,
}: {
  cluster: Cluster
  install: AgentInstall
  onConfirmed: (state: AgentTeamGroups) => void
}) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const teams = install.team_groups ?? []
  const readOnlyWaits = !install.read_only_group_confirmed
  if (teams.length === 0 && !readOnlyWaits) return null

  const asserted = (names: string[] | undefined) => (names ?? []).map((name) => `kubemg:g:${name}`)
  const waitingTeams = asserted(install.waiting_team_groups)
  const waiting = readOnlyWaits ? [...waitingTeams, READ_ONLY_GROUP] : waitingTeams
  const confirmed = asserted(install.confirmed_team_groups)
  if (!readOnlyWaits) confirmed.push(READ_ONLY_GROUP)

  const confirm = () => {
    setBusy(true)
    setError(null)
    confirmAgentTeamGroups(cluster.id, teams)
      .then(onConfirmed)
      .catch((err) => setError(errorMessage(err, 'Could not record the re-apply.')))
      .finally(() => setBusy(false))
  }

  return (
    <section className="flex flex-col gap-2.5 border-t border-line-soft pt-4">
      <h3 className="flex items-center gap-1 text-heading text-fg">
        Kubernetes groups
        {teams.length > 0 ? (
          <InfoTip
            label="About Kubernetes groups"
            tip="The cluster sees a group's members under this name, so a Role bound to it applies to the whole team."
          />
        ) : null}
      </h3>
      {confirmed.length > 0 ? (
        <p className="text-body text-muted">
          Active: <GroupList names={confirmed} />
        </p>
      ) : null}
      {waiting.length > 0 ? (
        <Notice tone="warn">
          Waiting for the agent re-apply: <GroupList names={waiting} />. Apply this package, then
          confirm. {waitingTeams.length > 0 ? 'Members keep their role meanwhile.' : 'Read-only mode hides nodes meanwhile.'}
        </Notice>
      ) : null}
      {error ? <Notice tone="error">{error}</Notice> : null}
      {waiting.length > 0 ? (
        <div>
          <Button variant="primary" onClick={confirm} disabled={busy}>
            {busy ? 'Recording...' : 'I re-applied this package'}
          </Button>
        </div>
      ) : null}
    </section>
  )
}

