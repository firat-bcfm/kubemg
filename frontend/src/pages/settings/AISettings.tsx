import { useCallback, useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { RotateCcw, Trash2, Zap } from 'lucide-react'
import {
  deleteAIModel,
  errorMessage,
  fetchAIModel,
  isPlainHTTPRefusal,
  saveAIModel,
  testAIModel,
} from '../../api/client'
import type { AIModel, AIProtocol } from '../../api/types'
import {
  Button,
  Field,
  Notice,
  Panel,
  Select,
  TextArea,
  TextInput,
} from '../../components/primitives'
import { SettingsGrid, SettingsLayout } from '../../components/settings/SettingsLayout'
import {
  addressProblem,
  AI_PRESETS,
  AI_PROTOCOLS,
  aiPreset,
  presetFor,
  sameServer,
} from '../../lib/aiModel'
import { DOCS } from '../../lib/docs'
import { useUnsavedGuard } from '../../lib/unsavedGuard'
import { useConfirm } from '../../state/confirm-context'

interface Draft {
  preset: string
  protocol: AIProtocol
  address: string
  model: string
  /** What was typed; empty with `keepKey` means "leave the stored one". */
  key: string
  keepKey: boolean
  caBundle: string
  perDay: string
  rounds: string
  output: string
}

function draftOf(model: AIModel): Draft {
  const preset = model.configured
    ? presetFor(model.protocol ?? 'openai', model.base_url ?? '')
    : AI_PRESETS[0]
  return {
    preset: preset.id,
    protocol: model.protocol ?? preset.protocol,
    address: model.base_url ?? preset.address,
    model: model.model ?? '',
    key: '',
    keepKey: model.has_key,
    caBundle: model.ca_bundle ?? '',
    perDay: String(model.questions_per_day),
    rounds: String(model.max_rounds),
    output: String(model.max_output_tokens),
  }
}

const LIMITS = [
  {
    key: 'perDay',
    label: 'Questions per person per day',
    min: 1,
    max: 1000,
    info: undefined,
  },
  {
    key: 'rounds',
    label: 'Tool rounds per question',
    min: 1,
    max: 40,
    info: 'How many times it may go back to the cluster before it has to answer.',
  },
  {
    key: 'output',
    label: 'Output tokens per question',
    min: 1000,
    max: 128000,
    info: 'A reasoning model spends most of these before it writes a word.',
  },
] as const

function limitProblem(value: string, min: number, max: number): string | undefined {
  const number = Number(value.trim())
  return value.trim() !== '' && Number.isInteger(number) && number >= min && number <= max
    ? undefined
    : `Enter a number between ${min} and ${max}.`
}

/**
 * The model the console's own assistant asks. One connection for the whole
 * server: an address, the protocol it speaks, a model name and a key that is
 * never shown again. Saving never dials it; the test is its own act, and it
 * asks the model to call a tool because that is what the assistant lives on.
 */
export function AISettings() {
  const confirm = useConfirm()
  const [stored, setStored] = useState<AIModel | null>(null)
  const [draft, setDraft] = useState<Draft | null>(null)
  const [busy, setBusy] = useState<'save' | 'test' | 'remove' | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      const next = await fetchAIModel()
      setStored(next)
      setDraft(draftOf(next))
      setError(null)
    } catch (err) {
      setError(errorMessage(err, 'Could not load the model connection.'))
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const dirty =
    stored !== null && draft !== null && JSON.stringify(draft) !== JSON.stringify(draftOf(stored))
  useUnsavedGuard(dirty, 'the model connection')

  const preset = aiPreset(draft?.preset ?? '')
  const addressError = draft ? addressProblem(draft.address) : undefined
  // The server keeps a stored key only for the server it was given for.
  const keyMoved =
    draft !== null &&
    draft.keepKey &&
    draft.key === '' &&
    !addressError &&
    !sameServer(draft.address, stored?.base_url ?? '')

  function update(patch: Partial<Draft>) {
    setDraft((current) => (current ? { ...current, ...patch } : current))
    setNotice(null)
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!draft || !stored) return
    const badLimit = LIMITS.find((limit) => limitProblem(draft[limit.key], limit.min, limit.max))
    const bad =
      addressError || draft.address.trim() === ''
        ? 'ai-address'
        : draft.model.trim() === ''
          ? 'ai-model'
          : keyMoved
            ? 'ai-key'
            : badLimit && `ai-${badLimit.key}`
    if (bad) {
      document.getElementById(bad)?.focus()
      return
    }
    setBusy('save')
    setError(null)
    setNotice(null)
    const body = {
      protocol: draft.protocol,
      base_url: draft.address.trim(),
      model: draft.model.trim(),
      // Omitted keeps the stored key; typed replaces it; cleared removes it.
      ...(draft.keepKey && draft.key === '' ? {} : { key: draft.key }),
      ca_bundle: draft.caBundle.trim(),
      // A confirmation holds for the address it was given for.
      allow_http: stored.allow_http && sameServer(draft.address, stored.base_url ?? ''),
      questions_per_day: Number(draft.perDay),
      max_rounds: Number(draft.rounds),
      max_output_tokens: Number(draft.output),
    }
    try {
      let next: AIModel
      try {
        next = await saveAIModel(body)
      } catch (err) {
        if (!isPlainHTTPRefusal(err)) throw err
        const ok = await confirm({
          title: 'Use an unencrypted address',
          body: 'The key, pod logs and manifests would cross the network as plain text. Anyone on the way can read them.',
          confirmLabel: 'Use it',
          tone: 'danger',
        })
        if (!ok) return
        next = await saveAIModel({ ...body, allow_http: true })
      }
      setStored(next)
      setDraft(draftOf(next))
      setNotice('Saved. Test it to check the model answers.')
    } catch (err) {
      setError(errorMessage(err, 'Could not save the model connection.'))
    } finally {
      setBusy(null)
    }
  }

  async function test() {
    setBusy('test')
    setError(null)
    setNotice(null)
    try {
      const result = await testAIModel()
      setNotice(`${result.model} called the test tool and answered: "${result.said}"`)
    } catch (err) {
      setError(errorMessage(err, 'The model did not answer.'))
    } finally {
      setBusy(null)
    }
  }

  async function remove() {
    const ok = await confirm({
      title: 'Disconnect model',
      body: 'The stored key is deleted and nobody can ask it anything. Assistants connected over MCP are not affected.',
      confirmLabel: 'Disconnect',
      tone: 'danger',
    })
    if (!ok) return
    setBusy('remove')
    setError(null)
    setNotice(null)
    try {
      await deleteAIModel()
      await load()
      setNotice('The model was disconnected.')
    } catch (err) {
      setError(errorMessage(err, 'Could not disconnect the model.'))
    } finally {
      setBusy(null)
    }
  }

  return (
    <SettingsLayout
      title="AI model"
      docs={DOCS.ai.model}
      actions={
        draft && stored ? (
          <>
            <Button
              type="button"
              variant="ghost"
              disabled={busy !== null || !dirty}
              onClick={() => {
                setDraft(draftOf(stored))
                setNotice(null)
              }}
            >
              <RotateCcw aria-hidden="true" className="size-4" />
              Discard
            </Button>
            <Button
              type="submit"
              form="ai-settings-form"
              variant="primary"
              disabled={busy !== null || !dirty}
            >
              {busy === 'save' ? 'Saving…' : 'Save model'}
            </Button>
          </>
        ) : null
      }
    >
      <form id="ai-settings-form" onSubmit={save} className="flex min-w-0 flex-col gap-4">
        {error ? <Notice tone="error">{error}</Notice> : null}
        {notice && !dirty ? <Notice tone="ok">{notice}</Notice> : null}
        {!draft && !error ? <p className="text-body text-muted">Loading…</p> : null}

        {draft && stored ? (
          <SettingsGrid>
            <Panel
              title="Connection"
              bodyClassName="flex flex-col gap-4 p-4"
              actions={
                stored.configured ? (
                  <>
                    <Button
                      type="button"
                      size="sm"
                      disabled={busy !== null || dirty}
                      onClick={() => void test()}
                    >
                      <Zap aria-hidden="true" className="size-4" />
                      {busy === 'test' ? 'Asking…' : 'Test'}
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="danger"
                      disabled={busy !== null}
                      onClick={() => void remove()}
                    >
                      <Trash2 aria-hidden="true" className="size-4" />
                      Disconnect
                    </Button>
                  </>
                ) : null
              }
            >
              <Field label="Provider" htmlFor="ai-preset">
                <Select
                  id="ai-preset"
                  value={draft.preset}
                  onChange={(event) => {
                    const next = aiPreset(event.target.value)
                    update({
                      preset: next.id,
                      protocol: next.protocol,
                      address: next.address,
                      model: '',
                    })
                  }}
                >
                  {AI_PRESETS.map((option) => (
                    <option key={option.id} value={option.id}>
                      {option.label}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="Protocol" htmlFor="ai-protocol">
                <Select
                  id="ai-protocol"
                  value={draft.protocol}
                  onChange={(event) => update({ protocol: event.target.value as AIProtocol })}
                >
                  {AI_PROTOCOLS.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="Address" htmlFor="ai-address" error={addressError}>
                <TextInput
                  id="ai-address"
                  className="font-data text-body"
                  placeholder="https://api.openai.com/v1"
                  value={draft.address}
                  onChange={(event) => update({ address: event.target.value })}
                />
              </Field>
              <Field
                label={preset.modelLabel}
                htmlFor="ai-model"
                info="It must support tool calling. The test checks that."
              >
                <TextInput
                  id="ai-model"
                  className="font-data text-body"
                  placeholder={preset.modelExample}
                  value={draft.model}
                  onChange={(event) => update({ model: event.target.value })}
                />
              </Field>
              <Field
                label="Key"
                htmlFor="ai-key"
                hint={
                  draft.keepKey
                    ? 'A key is stored. Type to replace it.'
                    : 'Never shown again once saved.'
                }
                error={
                  keyMoved ? 'Enter the key again: it is kept only for the address it was given for.' : undefined
                }
              >
                <TextInput
                  id="ai-key"
                  type="password"
                  autoComplete="new-password"
                  placeholder={draft.keepKey ? '••••••••' : ''}
                  value={draft.key}
                  onChange={(event) => update({ key: event.target.value })}
                />
              </Field>
              {draft.keepKey ? (
                <button
                  type="button"
                  onClick={() => update({ keepKey: false, key: '' })}
                  className="self-start text-meta text-muted transition-colors hover:text-fg hover:underline"
                >
                  Clear the stored key
                </button>
              ) : null}
            </Panel>

            <div className="flex min-w-0 flex-col gap-4">
              <Panel title="Limits" bodyClassName="flex flex-col gap-4 p-4">
                {LIMITS.map((limit) => (
                  <Field
                    key={limit.key}
                    label={limit.label}
                    htmlFor={`ai-${limit.key}`}
                    info={limit.info}
                    error={limitProblem(draft[limit.key], limit.min, limit.max)}
                  >
                    <TextInput
                      id={`ai-${limit.key}`}
                      type="number"
                      min={limit.min}
                      max={limit.max}
                      step={1}
                      inputMode="numeric"
                      className="font-data text-body"
                      value={draft[limit.key]}
                      onChange={(event) => update({ [limit.key]: event.target.value })}
                    />
                  </Field>
                ))}
              </Panel>
              <Panel title="Private certificate" bodyClassName="flex flex-col gap-4 p-4">
                <Field
                  label="CA bundle"
                  htmlFor="ai-ca"
                  info="PEM. Only for an address whose certificate your own authority issued."
                >
                  <TextArea
                    id="ai-ca"
                    rows={4}
                    spellCheck={false}
                    placeholder="-----BEGIN CERTIFICATE-----"
                    value={draft.caBundle}
                    onChange={(event) => update({ caBundle: event.target.value })}
                  />
                </Field>
              </Panel>
            </div>
          </SettingsGrid>
        ) : null}
      </form>
    </SettingsLayout>
  )
}
