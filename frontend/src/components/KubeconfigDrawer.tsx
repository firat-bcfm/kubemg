import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { Check, Copy, Download } from 'lucide-react'
import { errorMessage, fetchKubeconfigPolicy, generateKubeconfig } from '../api/client'
import type { Cluster, Kubeconfig, KubeconfigPolicy } from '../api/types'
import { formatClock, formatDuration, formatInstant, formatTTL, useCountdown } from '../lib/time'
import { assistantCommand } from '../lib/readOnly'
import {
  Button,
  CodeBlock,
  DetailList,
  Disclosure,
  Field,
  Notice,
  Segmented,
  Sheet,
  TextInput,
} from './primitives'
import { YamlView } from './YamlView'
import { CliCommands } from './CliCommands'

/**
 * The windows worth offering, from a shift to a quarter. Which of them a caller
 * may actually pick is the server's decision — an administrator moves the
 * ceiling — so the ladder is filtered against the policy rather than being the
 * choice itself.
 *
 * It stays a ladder of presets rather than a number box for the reason the JIT
 * window does: a text field invites 480, and nobody typing into one is choosing
 * between two windows they can see side by side.
 */
const TTL_LADDER = [3600, 8 * 3600, 86400, 7 * 86400, 30 * 86400, 90 * 86400]

/** ttlChoices is the ladder narrowed to what this install allows, with the
    ceiling itself always offered — an admin who sets 36 hours means it to be
    reachable, not rounded down to a day. */
function ttlChoices(policy: KubeconfigPolicy | null): number[] {
  const max = policy?.max_ttl_seconds ?? 86400
  const min = policy?.min_ttl_seconds ?? 600
  const rungs = TTL_LADDER.filter((seconds) => seconds >= min && seconds <= max)
  return rungs.includes(max) ? rungs : [...rungs, max]
}

/**
 * KubeconfigDrawer issues access to one cluster. It is a cluster action, not a
 * destination: it always opens over the cluster it applies to.
 */
export function KubeconfigDrawer({
  cluster,
  onClose,
}: {
  cluster: Cluster
  onClose: () => void
}) {
  const [policy, setPolicy] = useState<KubeconfigPolicy | null>(null)
  const [ttl, setTtl] = useState('3600')
  const [namespace, setNamespace] = useState('')
  const [issued, setIssued] = useState<Kubeconfig | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [cliOpen, setCliOpen] = useState(false)
  const [access, setAccess] = useState<Access>('full')
  const readOnly = cluster.connection_mode === 'agent' && access === 'read-only'

  // How long a credential may live is an install-wide policy, so the sheet asks
  // rather than assuming. A failure leaves the default ladder in place: the
  // server refuses anything past its own ceiling anyway, so the worst case is a
  // refusal carrying the real number rather than a form that cannot be used.
  useEffect(() => {
    let live = true
    void fetchKubeconfigPolicy()
      .then((next) => {
        if (live) setPolicy(next)
      })
      .catch(() => {})
    return () => {
      live = false
    }
  }, [])

  // Under cli_only this server hands out no agent-mode file at all, so the
  // sheet says how to get access instead of offering a button that is refused.
  if (cluster.connection_mode === 'agent' && policy?.issuance === 'cli_only') {
    return (
      <Sheet
        title={
          <>
            kubectl access to <span className="font-data text-accent">{cluster.name}</span>
          </>
        }
        onClose={onClose}
        footer={
          <Button type="button" variant="ghost" onClick={onClose}>
            Close
          </Button>
        }
      >
        <Notice tone="info">
          Agent-mode clusters use the kubemg CLI only. One sign-in lasts {policy.cli_session_max_hours ?? 12} hours.
        </Notice>
        <AccessChoice cluster={cluster} value={access} onChange={setAccess} />
        <CliCommands
          readOnly={readOnly}
          serverURL={policy.server_url ?? ''}
          cluster={cluster.name}
          fingerprints={policy.tls_fingerprints}
          showInstall
        />
      </Sheet>
    )
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      setIssued(await generateKubeconfig(cluster.id, Number(ttl), namespace.trim(), readOnly))
    } catch (err) {
      setIssued(null)
      setError(errorMessage(err, 'Could not generate a kubeconfig.'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Sheet
      title={
        <>
          Kubeconfig for <span className="font-data text-accent">{cluster.name}</span>
        </>
      }
      onClose={onClose}
      onSubmit={handleSubmit}
      footer={
        <>
          <Button type="button" variant="ghost" onClick={onClose}>
            Close
          </Button>
          <Button type="submit" variant="primary" disabled={busy}>
            {busy ? 'Generating…' : issued ? 'Generate again' : 'Generate kubeconfig'}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-1.5">
        <span className="label">Valid for</span>
        <Segmented
          ariaLabel="Valid for"
          value={ttl}
          onChange={setTtl}
          options={ttlChoices(policy).map((seconds) => ({
            value: String(seconds),
            label: formatTTL(seconds),
          }))}
        />
        {Number(ttl) > 86400 && cluster.connection_mode !== 'agent' ? (
          <p className="text-meta text-muted">Cannot be revoked before it expires.</p>
        ) : null}
      </div>

      {cluster.connection_mode === 'agent' ? (
        <AccessChoice cluster={cluster} value={access} onChange={setAccess} />
      ) : null}

      <Field
        label="Namespace"
        htmlFor="namespace"
        hint={
          cluster.namespaces.length > 0
            ? `Your grant covers ${cluster.namespaces.join(', ')}.`
            : 'Defaults to "default".'
        }
      >
        <TextInput
          id="namespace"
          name="namespace"
          list="granted-namespaces"
          className="font-data"
          placeholder={cluster.namespaces[0] ?? 'default'}
          value={namespace}
          onChange={(event) => setNamespace(event.target.value)}
        />
        <datalist id="granted-namespaces">
          {cluster.namespaces.map((name) => (
            <option key={name} value={name} />
          ))}
        </datalist>
      </Field>

      {error ? <Notice tone="error">{error}</Notice> : null}

      {issued ? <IssuedCredential issued={issued} /> : null}

      {/* The other way to the same access, offered where kubectl access is
          asked for: no file to keep, and a session that ends on its own. Agent
          mode only — a direct-mode cluster has no CLI path. */}
      {cluster.connection_mode === 'agent' ? (
        <Disclosure
          summary="Or skip the file: use the kubemg command line"
          open={cliOpen}
          onOpenChange={setCliOpen}
        >
          <CliCommands
            readOnly={readOnly}
            serverURL={policy?.server_url ?? ''}
            cluster={cluster.name}
            fingerprints={policy?.tls_fingerprints}
            showInstall
          />
        </Disclosure>
      ) : null}
    </Sheet>
  )
}

type Access = 'full' | 'read-only'

/** What the credential may do. Agent mode only: nothing stands in front of a
    token a direct-mode cluster mints, so nothing could hold it to reading. */
function AccessChoice({
  cluster,
  value,
  onChange,
}: {
  cluster: Cluster
  value: Access
  onChange: (next: Access) => void
}) {
  return (
    <div className="flex flex-col items-start gap-1.5">
      <span className="label">Access</span>
      <Segmented
        ariaLabel="Access"
        value={value}
        onChange={onChange}
        options={[
          { value: 'full', label: 'Full' },
          { value: 'read-only', label: 'Read-only' },
        ]}
      />
      {cluster.environment === 'prod' && value === 'full' ? (
        <p className="text-meta text-muted">Giving this to an AI assistant? Choose Read-only.</p>
      ) : null}
    </div>
  )
}

function IssuedCredential({ issued }: { issued: Kubeconfig }) {
  const remaining = useCountdown(issued.expires_at)
  const [copied, setCopied] = useState(false)
  const [copyError, setCopyError] = useState<string | null>(null)

  const expired = remaining === 0
  const fraction = Math.min(1, Math.max(0, remaining / issued.ttl_seconds))
  const low = !expired && fraction <= 0.25

  const tone = expired ? 'text-danger' : low ? 'text-warn' : 'text-fg'
  const track = expired ? 'bg-danger' : low ? 'bg-warn' : 'bg-ok'

  async function copy() {
    try {
      await navigator.clipboard.writeText(issued.kubeconfig)
      setCopyError(null)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 2000)
    } catch {
      setCopyError('Clipboard access was blocked. Download the file instead.')
    }
  }

  function download() {
    const blob = new Blob([issued.kubeconfig], { type: 'application/yaml' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = issued.filename
    link.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="rise flex flex-col gap-4 border-t border-line-soft pt-4" aria-live="polite">
      {/* The credential is deliberately short-lived, so the sheet shows it
          running out rather than only saying when it expires. */}
      <div className="rounded-card border border-line bg-raised/50 p-4">
        <div className="flex items-end justify-between gap-4">
          <div>
            <p className="label">Time left</p>
            <p className={`mt-1 font-data text-display ${tone}`}>
              {formatDuration(remaining)}
            </p>
          </div>
          {/* A time of day is enough for a credential that dies this afternoon
              and useless for one that dies in July, so the date joins it once
              the window is longer than a day. */}
          <p className="text-right text-meta text-muted">
            expires{' '}
            {issued.ttl_seconds > 86400
              ? formatInstant(issued.expires_at)
              : formatClock(issued.expires_at, { seconds: true })}
          </p>
        </div>

        <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-line">
          <div
            className={`h-full rounded-full transition-[width] duration-1000 ease-linear ${track}`}
            style={{ width: `${fraction * 100}%` }}
          />
        </div>

        {expired ? (
          <p className="mt-3 text-meta text-muted">
            This token no longer authenticates. Generate a new one to keep working.
          </p>
        ) : null}
      </div>

      {issued.warning ? <Notice tone="warn">{issued.warning}</Notice> : null}

      <DetailList
        columns={2}
        rows={[
          { term: 'Context', value: issued.context },
          { term: 'Namespace', value: issued.namespace },
          // Only direct mode authenticates as a service account; the bastion
          // impersonates the caller, so naming one there would be a lie.
          issued.connection_mode === 'agent'
            ? { term: 'Server', value: issued.server }
            : { term: 'Service account', value: issued.service_account },
          { term: 'Role', value: issued.k8s_role },
        ]}
      />

      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" onClick={copy}>
          {copied ? (
            <Check aria-hidden="true" className="size-4 text-ok" />
          ) : (
            <Copy aria-hidden="true" className="size-4" />
          )}
          {copied ? 'Copied' : 'Copy'}
        </Button>
        <Button type="button" onClick={download}>
          <Download aria-hidden="true" className="size-4" />
          Download {issued.filename}
        </Button>
      </div>

      {copyError ? <Notice tone="error">{copyError}</Notice> : null}

      {issued.read_only ? <CodeBlock value={assistantCommand(issued.filename)} wrap /> : null}

      {/* A kubeconfig is read to check one field — which server, which user —
          before it is saved, so it gets the manifest surface rather than a plain
          slab. Unnumbered: nothing here ever answers with a line number. */}
      <YamlView value={issued.kubeconfig} numbered={false} className="h-64 shrink-0" />
    </div>
  )
}
