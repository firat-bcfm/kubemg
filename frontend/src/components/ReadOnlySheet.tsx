import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'

import { endReadOnlyMode, errorMessage, fetchMFA, setReadOnlyMode } from '../api/client'
import type { FactorProof, MFAStatus, ReadOnlyMode, ReadOnlyScope } from '../api/types'
import { DOCS } from '../lib/docs'
import { proofFailure, proveWithKey } from '../lib/factorProof'
import { keyCanProve } from '../lib/mfa'
import {
  LENGTH_WORD,
  READ_ONLY_LENGTHS,
  SCOPE_WORD,
  canExtend,
  extensions,
  readOnlyLabel,
} from '../lib/readOnly'
import type { ReadOnlyLength } from '../lib/readOnly'
import { webauthnSupported } from '../lib/webauthn'
import { useResult } from '../state/result-context'
import { DocsLink } from './DocsLink'
import { CurrentProofField } from './MfaSheets'
import { Button, Notice, Segmented, Sheet } from './primitives'

/**
 * Read-only mode: turned on and made longer with nothing but a click, ended here
 * and nowhere else, with the second factor where the account has one.
 */
export function ReadOnlySheet({
  mode,
  onChange,
  onClose,
}: {
  mode: ReadOnlyMode | null
  onChange: (next: ReadOnlyMode | null) => void
  onClose: () => void
}) {
  const [extending, setExtending] = useState(false)
  if (mode && !extending) {
    return <EndForm mode={mode} onChange={onChange} onClose={onClose} onExtend={() => setExtending(true)} />
  }
  return <StartForm mode={mode} onChange={onChange} onClose={onClose} />
}

function StartForm({
  mode,
  onChange,
  onClose,
}: {
  mode: ReadOnlyMode | null
  onChange: (next: ReadOnlyMode | null) => void
  onClose: () => void
}) {
  const report = useResult()
  const [offered] = useState(() =>
    mode ? extensions(mode) : { lengths: [...READ_ONLY_LENGTHS], scopes: ['production', 'all'] as ReadOnlyScope[] },
  )
  const [length, setLength] = useState<ReadOnlyLength>(offered.lengths.includes('4') ? '4' : offered.lengths[0])
  const [scope, setScope] = useState<ReadOnlyScope>(offered.scopes[0])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const answer = await setReadOnlyMode(length === 'off' ? null : Number(length), scope)
      const open = answer.open_sessions
      onChange(answer.read_only)
      report({
        tone: open > 0 ? 'warn' : 'ok',
        title: answer.read_only ? readOnlyLabel(answer.read_only) : 'Read-only',
        body: open > 0 ? `${open} open ${open === 1 ? 'session stays' : 'sessions stay'} open.` : undefined,
      })
      onClose()
    } catch (err) {
      setError(errorMessage(err, 'Could not turn read-only mode on.'))
      setBusy(false)
    }
  }

  return (
    <Sheet
      title="Read-only mode"
      onClose={onClose}
      onSubmit={submit}
      footer={
        <Button type="submit" variant="primary" disabled={busy}>
          {mode ? 'Extend' : 'Turn on'}
        </Button>
      }
    >
      <div className="flex flex-col items-start gap-1.5">
        <span className="label">For how long</span>
        <Segmented
          ariaLabel="For how long"
          value={length}
          onChange={setLength}
          options={offered.lengths.map((value) => ({ value, label: LENGTH_WORD[value] }))}
        />
      </div>
      <div className="flex flex-col items-start gap-1.5">
        <span className="label">Which clusters</span>
        <Segmented
          ariaLabel="Which clusters"
          value={scope}
          onChange={setScope}
          options={offered.scopes.map((value) => ({ value, label: SCOPE_WORD[value] }))}
        />
      </div>
      <p className="text-body text-muted">Only the browser can end it early.</p>
      {error ? <Notice tone="error">{error}</Notice> : null}
      <div>
        <DocsLink to={DOCS.access.readOnly} />
      </div>
    </Sheet>
  )
}

function EndForm({
  mode,
  onChange,
  onClose,
  onExtend,
}: {
  mode: ReadOnlyMode
  onChange: (next: ReadOnlyMode | null) => void
  onClose: () => void
  onExtend: () => void
}) {
  const report = useResult()
  const [factors, setFactors] = useState<MFAStatus | null>(null)
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let live = true
    fetchMFA()
      .then((answer) => {
        if (live) setFactors(answer)
      })
      .catch((err: unknown) => {
        if (live) setError(errorMessage(err, 'Could not read your second factor.'))
      })
    return () => {
      live = false
    }
  }, [])

  const needsProof = Boolean(factors?.applies && factors.enrolled)

  async function end(prove: () => FactorProof | Promise<FactorProof>) {
    setBusy(true)
    setError(null)
    try {
      await endReadOnlyMode(await prove())
      onChange(null)
      report({ tone: 'ok', title: 'Read-only mode ended' })
      onClose()
    } catch (err) {
      setError(proofFailure(err, 'Could not end read-only mode.'))
      setBusy(false)
    }
  }

  return (
    <Sheet
      title={readOnlyLabel(mode)}
      onClose={onClose}
      onSubmit={(event: FormEvent<HTMLFormElement>) => {
        event.preventDefault()
        void end(() => (needsProof ? { code: code.trim() } : {}))
      }}
      footer={
        <>
          {canExtend(mode) ? (
            <Button type="button" onClick={onExtend}>
              Extend
            </Button>
          ) : null}
          <Button type="submit" variant="primary" disabled={busy || !factors || (needsProof && !code.trim())}>
            End now
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-1.5">
        <span className="label">Which clusters</span>
        <span className="text-body text-fg">{SCOPE_WORD[mode.scope]}</span>
      </div>
      {factors && needsProof ? (
        <CurrentProofField
          id="read-only-end-code"
          value={code}
          onChange={setCode}
          withKey={keyCanProve(factors, webauthnSupported())}
          busy={busy}
          onKey={() => void end(proveWithKey)}
        />
      ) : null}
      {error ? <Notice tone="error">{error}</Notice> : null}
    </Sheet>
  )
}
