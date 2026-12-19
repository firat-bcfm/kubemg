import { useCallback, useEffect, useMemo, useState } from 'react'
import { CheckCircle2, Pencil, Plus, Send, Trash2, XCircle } from 'lucide-react'
import {
  createAlarmChannel,
  createAlarmRule,
  deleteAlarmChannel,
  deleteAlarmRule,
  errorMessage,
  fetchAlarmChannels,
  fetchAlarmRules,
  testAlarmChannel,
  updateAlarmChannel,
  updateAlarmRule,
} from '../../api/client'
import type {
  AlarmChannel,
  AlarmChannelInput,
  AlarmChannelKind,
  AlarmRule,
  AlarmRuleInput,
  AlarmRuleList,
  AlarmSeverity,
  AlarmTrigger,
  Cluster,
} from '../../api/types'
import type { GitopsTool } from '../../api/gitops'
import { headersHint, headersPayload } from '../../lib/alarmHeaders'
import { TOOL_LABEL } from '../../lib/gitops'
import type { Tone } from '../../lib/status'
import {
  Age,
  Button,
  Chip,
  Field,
  IconButton,
  Notice,
  Panel,
  Pill,
  Select,
  Sheet,
  TextArea,
  TextInput,
} from '../primitives'
import { useConfirm } from '../../state/confirm-context'
import { useResult } from '../../state/result-context'

/**
 * Alarms: where a cluster event or a refused action goes when somebody has to
 * know now.
 *
 * The panel is deliberately two lists rather than one. A channel is where a
 * message goes and is configured once — it holds the credential, and reads back
 * only as "a credential is stored". A rule is what is worth sending and is
 * configured many times. Splitting them is what lets anyone administering alarms
 * duplicate and tune rules without the PagerDuty routing key having to be read
 * back out to do it.
 */

const KIND_LABEL: Record<AlarmChannelKind, string> = {
  alertmanager: 'Alertmanager',
  slack: 'Slack',
  teams: 'Microsoft Teams',
  pagerduty: 'PagerDuty',
  servicenow: 'ServiceNow / ITSM',
  webhook: 'Webhook / SIEM',
}

/** What each destination expects, shown where the URL is typed. A correct
    address to the wrong path is the most common way one of these silently 404s. */
const KIND_HINT: Record<AlarmChannelKind, string> = {
  alertmanager:
    'The v2 alerts endpoint, usually https://alertmanager.example.com/api/v2/alerts.',
  slack: 'An incoming webhook URL.',
  teams:
    'A Teams incoming webhook URL.',
  pagerduty:
    'https://events.pagerduty.com/v2/enqueue, with the integration’s Events API v2 routing key.',
  servicenow:
    'The Table API incident endpoint, usually https://your-instance.service-now.com/api/now/table/incident, with a user that may open one.',
  webhook:
    'Any endpoint that accepts JSON.',
}

const SEVERITY_TONE: Record<AlarmSeverity, Tone> = {
  critical: 'bad',
  warning: 'warn',
  info: 'accent',
}

const EMPTY_CHANNEL: AlarmChannelInput = {
  name: '',
  kind: 'alertmanager',
  url: '',
  auth_mode: 'none',
  username: '',
  secret: '',
  headers: '',
  enabled: true,
}

/** The auth mode each destination usually wants, so the common case needs no
    choice at all. */
function defaultAuthFor(kind: AlarmChannelKind): AlarmChannelInput['auth_mode'] {
  if (kind === 'pagerduty') return 'key'
  if (kind === 'servicenow') return 'basic'
  return 'none'
}

export function AlarmSettingsPanel({ clusters }: { clusters: Cluster[] }) {
  const confirm = useConfirm()
  const report = useResult()
  const [channels, setChannels] = useState<AlarmChannel[]>([])
  const [rules, setRules] = useState<AlarmRuleList | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  const [editingChannel, setEditingChannel] = useState<AlarmChannel | 'new' | null>(null)
  const [editingRule, setEditingRule] = useState<AlarmRule | 'new' | null>(null)
  // The verdict of the last Test, keyed by channel so two rows cannot claim it.
  const [tested, setTested] = useState<Record<number, { ok: boolean; message: string }>>({})
  const [testing, setTesting] = useState<number | null>(null)

  const load = useCallback(async () => {
    try {
      const [channelList, ruleList] = await Promise.all([fetchAlarmChannels(), fetchAlarmRules()])
      setChannels(channelList.channels)
      setRules(ruleList)
      setError(null)
    } catch (err) {
      setError(errorMessage(err, 'Could not load the alarm configuration.'))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const channelsByID = useMemo(
    () => new Map(channels.map((channel) => [channel.id, channel])),
    [channels],
  )

  async function runTest(channel: AlarmChannel) {
    setTesting(channel.id)
    try {
      const result = await testAlarmChannel(channel.id)
      setTested((current) => ({ ...current, [channel.id]: result }))
      // The attempt is recorded on the channel, so the health column has to
      // catch up with what just happened.
      void load()
    } catch (err) {
      setTested((current) => ({
        ...current,
        [channel.id]: { ok: false, message: errorMessage(err, 'The test could not be sent.') },
      }))
    } finally {
      setTesting(null)
    }
  }

  async function removeChannel(channel: AlarmChannel) {
    // Deleting a channel takes its rules with it, which is worth saying before
    // it happens rather than after.
    const dependants = (rules?.rules ?? []).filter((rule) => rule.channel_id === channel.id).length
    const confirmed = await confirm({
      eyebrow: 'Delivery channel',
      title: `Delete “${channel.name}”?`,
      body: dependants
        ? `The ${dependants} rule${dependants === 1 ? '' : 's'} delivering to it will be deleted too, and nothing they match will be sent anywhere.`
        : 'Nothing is delivering to it, so nothing else goes with it.',
      confirmLabel: 'Delete',
    })
    if (!confirmed) return

    try {
      await deleteAlarmChannel(channel.id)
      await load()
      report({
        tone: 'ok',
        title: `Deleted ${channel.name}`,
        body: dependants
          ? 'Its rules went with it, and nothing they matched is delivered any more.'
          : undefined,
      })
    } catch (err) {
      const message = errorMessage(err, 'Could not delete the channel.')
      setError(message)
      report({ tone: 'error', title: `${channel.name} was not deleted`, body: message })
    }
  }

  async function removeRule(rule: AlarmRule) {
    const confirmed = await confirm({
      eyebrow: 'Alarm rule',
      title: `Delete “${rule.name}”?`,
      body: 'What it matches stops being delivered from the moment it goes. Records already sent are unaffected.',
      confirmLabel: 'Delete',
    })
    if (!confirmed) return
    try {
      await deleteAlarmRule(rule.id)
      await load()
      report({ tone: 'ok', title: `Deleted ${rule.name}`, body: 'What it matched stops being delivered.' })
    } catch (err) {
      const message = errorMessage(err, 'Could not delete the rule.')
      setError(message)
      report({ tone: 'error', title: `${rule.name} was not deleted`, body: message })
    }
  }

  return (
    <>
      <Panel
        title="Where alarms are delivered"
        bodyClassName="flex flex-col"
        actions={
          <Button size="sm" onClick={() => setEditingChannel('new')}>
            <Plus aria-hidden="true" className="size-3.5" />
            Add channel
          </Button>
        }
      >
        {error ? (
          <div className="px-4 pt-4">
            <Notice tone="error">{error}</Notice>
          </div>
        ) : null}

        {rules && !rules.dispatcher_running ? (
          <div className="px-4 pt-4">
            <Notice tone="warn">
              No alarm dispatcher is running, so nothing here is delivered.
            </Notice>
          </div>
        ) : null}

        {loading ? <p className="px-4 py-6 text-body text-muted">Loading…</p> : null}

        {!loading && channels.length === 0 ? (
          <p className="px-4 py-6 text-body text-muted">
            No channels yet.
          </p>
        ) : null}

        <ul className="divide-y divide-line-soft">
          {channels.map((channel) => {
            const verdict = tested[channel.id]
            return (
              <li key={channel.id} className="flex flex-wrap items-start gap-3 px-4 py-3">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="truncate text-body font-medium text-fg">
                      {channel.name}
                    </span>
                    <Pill tone="accent">{KIND_LABEL[channel.kind]}</Pill>
                    {channel.enabled ? null : <Pill tone="idle">disabled</Pill>}
                    {channel.has_secret ? <Pill tone="ok">credential stored</Pill> : null}
                  </div>
                  <p className="mt-1 truncate font-data text-meta text-muted">
                    {channel.url_masked}
                  </p>

                  {/* Delivery health. An integration that quietly stopped working
                      is the failure mode that matters: nobody notices a page that
                      was never sent. */}
                  {channel.last_status ? (
                    <p
                      className={`mt-1 text-meta ${
                        channel.last_status === 'ok' ? 'text-muted' : 'text-danger'
                      }`}
                    >
                      Last attempt <Age iso={channel.last_attempt_at} /> ·{' '}
                      {channel.last_status === 'ok'
                        ? 'accepted'
                        : channel.last_message || 'failed'}
                    </p>
                  ) : null}

                  {verdict ? (
                    <p
                      className={`mt-1 flex items-baseline gap-1.5 text-meta ${
                        verdict.ok ? 'text-ok' : 'text-danger'
                      }`}
                    >
                      {verdict.ok ? (
                        <CheckCircle2 aria-hidden="true" className="size-3.5 translate-y-0.5" />
                      ) : (
                        <XCircle aria-hidden="true" className="size-3.5 translate-y-0.5" />
                      )}
                      {verdict.message}
                    </p>
                  ) : null}
                </div>

                <div className="flex shrink-0 items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={testing === channel.id}
                    onClick={() => void runTest(channel)}
                  >
                    <Send aria-hidden="true" className="size-3.5" />
                    {testing === channel.id ? 'Sending…' : 'Test'}
                  </Button>
                  <IconButton label="Edit channel" onClick={() => setEditingChannel(channel)}>
                    <Pencil aria-hidden="true" className="size-4" />
                  </IconButton>
                  <IconButton label="Delete channel" onClick={() => void removeChannel(channel)}>
                    <Trash2 aria-hidden="true" className="size-4" />
                  </IconButton>
                </div>
              </li>
            )
          })}
        </ul>
      </Panel>

      <Panel
        title="What is worth sending"
        bodyClassName="flex flex-col"
        actions={
          <Button
            size="sm"
            disabled={channels.length === 0}
            onClick={() => setEditingRule('new')}
          >
            <Plus aria-hidden="true" className="size-3.5" />
            Add rule
          </Button>
        }
      >
        {rules && rules.rules.length === 0 ? (
          <p className="px-4 py-6 text-body text-muted">
            {channels.length === 0
              ? 'Add a channel first.'
              : 'No rules yet.'}
          </p>
        ) : null}

        <ul className="divide-y divide-line-soft">
          {(rules?.rules ?? []).map((rule) => (
            <li key={rule.id} className="flex flex-wrap items-start gap-3 px-4 py-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="truncate text-body font-medium text-fg">{rule.name}</span>
                  <Pill tone={SEVERITY_TONE[rule.severity]}>{rule.severity}</Pill>
                  {rule.enabled ? null : <Pill tone="idle">disabled</Pill>}
                </div>
                <p className="mt-1 text-meta text-muted">
                  {describeRule(rule, clusters)} →{' '}
                  <span className="text-fg">
                    {channelsByID.get(rule.channel_id)?.name ?? 'a deleted channel'}
                  </span>
                </p>
                {rule.description ? (
                  <p className="mt-1 text-meta text-faint">{rule.description}</p>
                ) : null}
                {rule.fire_count > 0 ? (
                  <p className="mt-1 font-data text-meta text-faint">
                    fired {rule.fire_count}× · last <Age iso={rule.last_fired_at} />
                  </p>
                ) : null}
              </div>

              <div className="flex shrink-0 items-center gap-1.5">
                <IconButton label="Edit rule" onClick={() => setEditingRule(rule)}>
                  <Pencil aria-hidden="true" className="size-4" />
                </IconButton>
                <IconButton label="Delete rule" onClick={() => void removeRule(rule)}>
                  <Trash2 aria-hidden="true" className="size-4" />
                </IconButton>
              </div>
            </li>
          ))}
        </ul>
      </Panel>

      {editingChannel ? (
        <ChannelSheet
          channel={editingChannel === 'new' ? null : editingChannel}
          onClose={() => setEditingChannel(null)}
          onSaved={() => {
            setEditingChannel(null)
            void load()
          }}
        />
      ) : null}

      {editingRule && rules ? (
        <RuleSheet
          rule={editingRule === 'new' ? null : editingRule}
          channels={channels}
          clusters={clusters}
          vocabulary={rules}
          onClose={() => setEditingRule(null)}
          onSaved={() => {
            setEditingRule(null)
            void load()
          }}
        />
      ) : null}
    </>
  )
}

/** describeRule renders a rule's matchers as the sentence an operator wrote it
    to mean, so the list is readable without opening each one. */
function describeRule(rule: AlarmRule, clusters: Cluster[]): string {
  const where =
    rule.cluster_id === 0
      ? 'any cluster'
      : (clusters.find((cluster) => cluster.id === rule.cluster_id)?.name ??
        `cluster ${rule.cluster_id}`)
  const scope = rule.namespaces ? `${where}/${rule.namespaces}` : where

  if (rule.trigger === 'cluster_event') {
    const reasons = rule.event_reasons || 'any reason'
    const type = rule.event_type ? `${rule.event_type} events` : 'events'
    return `${type} (${reasons}) on ${scope}`
  }

  if (rule.trigger === 'gitops_drift') {
    const tools = rule.gitops_tools || 'any tool'
    const apps = rule.gitops_apps ? ` in ${rule.gitops_apps}` : ''
    return `drift recorded by ${tools}${apps} on ${scope}`
  }

  if (rule.trigger === 'vulnerability_kev') {
    return `a workload newly running a known-exploited vulnerability on ${scope}`
  }

  const verbs = rule.verbs || 'any action'
  const outcome = rule.denied_only ? 'refused' : 'audited'
  const status = rule.min_status ? ` at or above HTTP ${rule.min_status}` : ''
  return `${outcome} ${verbs} on ${scope}${status}`
}

/* -------------------------------------------------------------- channel --- */

function ChannelSheet({
  channel,
  onClose,
  onSaved,
}: {
  channel: AlarmChannel | null
  onClose: () => void
  onSaved: () => void
}) {
  const [draft, setDraft] = useState<AlarmChannelInput>(
    channel
      ? {
          name: channel.name,
          kind: channel.kind,
          // Always blank: only the host is read back, since a webhook's path is
          // its credential, and leaving it empty is what keeps the stored URL.
          url: '',
          auth_mode: channel.auth_mode,
          username: channel.username ?? '',
          // Always blank: the stored credential is never read back, and leaving
          // it empty is what keeps it.
          secret: '',
          // Always blank too: header values are never read back either, and an
          // empty box keeps the stored set.
          headers: '',
          enabled: channel.enabled,
        }
      : EMPTY_CHANNEL,
  )
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [clearHeaders, setClearHeaders] = useState(false)
  const storedHeaders = channel?.header_names ?? []

  function set<K extends keyof AlarmChannelInput>(key: K, value: AlarmChannelInput[K]) {
    setDraft((current) => ({ ...current, [key]: value }))
  }

  async function save() {
    setBusy(true)
    setError(null)
    try {
      const payload: AlarmChannelInput = {
        ...draft,
        name: draft.name.trim(),
        // Like the secret: empty on an edit means "keep the stored URL".
        url: draft.url?.trim() ? draft.url.trim() : undefined,
        // An empty secret means "keep the stored one", so it is omitted rather
        // than sent blank.
        secret: draft.secret?.trim() ? draft.secret.trim() : undefined,
        headers: headersPayload(draft.headers ?? '', clearHeaders),
      }
      if (channel) {
        await updateAlarmChannel(channel.id, payload)
      } else {
        await createAlarmChannel(payload)
      }
      onSaved()
    } catch (err) {
      setError(errorMessage(err, 'Could not save the channel.'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Sheet
      width="lg"
      title={channel ? `Edit ${channel.name}` : 'New alarm channel'}
      onClose={onClose}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" disabled={busy} onClick={() => void save()}>
            {busy ? 'Saving…' : 'Save channel'}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {error ? <Notice tone="error">{error}</Notice> : null}

        <Field label="Name" htmlFor="channel_name" hint="What a rule points at.">
          <TextInput
            id="channel_name"
            value={draft.name}
            onChange={(event) => set('name', event.target.value)}
            placeholder="on-call"
          />
        </Field>

        <Field label="Destination" htmlFor="channel_kind" hint={KIND_HINT[draft.kind]}>
          <Select
            id="channel_kind"
            value={draft.kind}
            onChange={(event) => {
              const kind = event.target.value as AlarmChannelKind
              setDraft((current) => ({
                ...current,
                kind,
                // Each destination takes its credential a different way, so
                // switching kind resets the mode to the one that works.
                auth_mode: defaultAuthFor(kind),
              }))
            }}
          >
            {(Object.keys(KIND_LABEL) as AlarmChannelKind[]).map((kind) => (
              <option key={kind} value={kind}>
                {KIND_LABEL[kind]}
              </option>
            ))}
          </Select>
        </Field>

        <Field
          label="Endpoint URL"
          htmlFor="channel_url"
          hint={
            channel
              ? `Stored for ${channel.url_masked || 'this channel'}. Empty keeps it.`
              : 'Must be reachable from the server.'
          }
        >
          <TextInput
            id="channel_url"
            className="font-data text-body"
            value={draft.url ?? ''}
            onChange={(event) => set('url', event.target.value)}
            placeholder={
              channel ? channel.url_masked : 'https://alertmanager.example.com/api/v2/alerts'
            }
          />
        </Field>

        <Field
          label="Authentication"
          htmlFor="channel_auth"
          hint={
            draft.kind === 'pagerduty'
              ? 'The routing key rides in the payload.'
              : 'A Slack webhook needs none.'
          }
        >
          <Select
            id="channel_auth"
            value={draft.auth_mode}
            onChange={(event) =>
              set('auth_mode', event.target.value as AlarmChannelInput['auth_mode'])
            }
          >
            <option value="none">None</option>
            <option value="bearer">Bearer token</option>
            <option value="basic">Basic auth</option>
            <option value="key">Routing key (in payload)</option>
          </Select>
        </Field>

        {draft.auth_mode === 'basic' ? (
          <Field label="Username" htmlFor="channel_username">
            <TextInput
              id="channel_username"
              value={draft.username ?? ''}
              onChange={(event) => set('username', event.target.value)}
            />
          </Field>
        ) : null}

        {draft.auth_mode !== 'none' || draft.kind === 'slack' ? (
          <Field
            label={
              draft.kind === 'slack'
                ? 'Signing secret'
                : draft.auth_mode === 'key'
                  ? 'Routing key'
                  : 'Token or password'
            }
            htmlFor="channel_secret"
            hint={
              draft.kind === 'slack'
                ? 'From the Slack app. Needed to approve from Slack.'
                : channel?.has_secret
                  ? 'Stored. Empty keeps it.'
                  : 'Never read back.'
            }
          >
            <TextInput
              id="channel_secret"
              type="password"
              autoComplete="new-password"
              className="font-data text-body"
              value={draft.secret ?? ''}
              onChange={(event) => set('secret', event.target.value)}
              placeholder={channel?.has_secret ? '••••••••' : ''}
            />
          </Field>
        ) : null}

        <Field
          label="Extra headers"
          htmlFor="channel_headers"
          hint={headersHint(storedHeaders, clearHeaders)}
        >
          <TextArea
            id="channel_headers"
            rows={2}
            value={draft.headers ?? ''}
            onChange={(event) => set('headers', event.target.value)}
            placeholder={storedHeaders.length ? 'Values hidden - leave empty to keep' : '{"X-Tenant":"prod"}'}
            disabled={clearHeaders}
          />
        </Field>
        {storedHeaders.length ? (
          <label className="-mt-2 flex items-center gap-2.5">
            <input
              type="checkbox"
              className="size-4 accent-[var(--color-accent)]"
              checked={clearHeaders}
              onChange={(event) => setClearHeaders(event.target.checked)}
            />
            <span className="text-body text-fg">Remove the stored headers</span>
          </label>
        ) : null}

        <label className="flex items-center gap-2.5">
          <input
            type="checkbox"
            className="size-4 accent-[var(--color-accent)]"
            checked={draft.enabled ?? true}
            onChange={(event) => set('enabled', event.target.checked)}
          />
          <span className="text-body text-fg">Enabled</span>
        </label>
      </div>
    </Sheet>
  )
}

/* ----------------------------------------------------------------- rule --- */

function RuleSheet({
  rule,
  channels,
  clusters,
  vocabulary,
  onClose,
  onSaved,
}: {
  rule: AlarmRule | null
  channels: AlarmChannel[]
  clusters: Cluster[]
  vocabulary: AlarmRuleList
  onClose: () => void
  onSaved: () => void
}) {
  const [name, setName] = useState(rule?.name ?? '')
  const [description, setDescription] = useState(rule?.description ?? '')
  const [channelID, setChannelID] = useState(rule?.channel_id ?? channels[0]?.id ?? 0)
  const [enabled, setEnabled] = useState(rule?.enabled ?? true)
  const [trigger, setTrigger] = useState<AlarmTrigger>(rule?.trigger ?? 'cluster_event')
  const [clusterID, setClusterID] = useState(rule?.cluster_id ?? 0)
  const [namespaces, setNamespaces] = useState(rule?.namespaces ?? '')
  const [reasons, setReasons] = useState<string[]>(splitList(rule?.event_reasons))
  const [eventType, setEventType] = useState(rule?.event_type ?? 'Warning')
  const [verbs, setVerbs] = useState<string[]>(splitList(rule?.verbs))
  const [deniedOnly, setDeniedOnly] = useState(rule?.denied_only ?? true)
  const [minStatus, setMinStatus] = useState(rule?.min_status ? String(rule.min_status) : '')
  const [gitopsTools, setGitopsTools] = useState<string[]>(splitList(rule?.gitops_tools))
  const [gitopsApps, setGitopsApps] = useState(rule?.gitops_apps ?? '')
  const [severity, setSeverity] = useState<AlarmSeverity>(rule?.severity ?? 'warning')
  const [cooloff, setCooloff] = useState(rule?.cooloff_seconds ? String(rule.cooloff_seconds) : '')

  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function save() {
    setBusy(true)
    setError(null)
    try {
      const payload: AlarmRuleInput = {
        name: name.trim(),
        description: description.trim(),
        channel_id: channelID,
        enabled,
        trigger,
        cluster_id: clusterID,
        namespaces: splitList(namespaces),
        event_reasons: trigger === 'cluster_event' ? reasons : [],
        event_type: trigger === 'cluster_event' ? eventType : '',
        verbs: trigger === 'audit' ? verbs : [],
        denied_only: trigger === 'audit' ? deniedOnly : false,
        min_status: trigger === 'audit' && minStatus ? Number(minStatus) : 0,
        gitops_tools: trigger === 'gitops_drift' ? gitopsTools : [],
        gitops_apps: trigger === 'gitops_drift' ? splitList(gitopsApps) : [],
        severity,
        cooloff_seconds: cooloff ? Number(cooloff) : 0,
      }
      if (rule) {
        await updateAlarmRule(rule.id, payload)
      } else {
        await createAlarmRule(payload)
      }
      onSaved()
    } catch (err) {
      setError(errorMessage(err, 'Could not save the rule.'))
    } finally {
      setBusy(false)
    }
  }

  function toggleReason(reason: string) {
    setReasons((current) =>
      current.includes(reason)
        ? current.filter((entry) => entry !== reason)
        : [...current, reason],
    )
  }

  function toggleTool(tool: string) {
    setGitopsTools((current) =>
      current.includes(tool) ? current.filter((entry) => entry !== tool) : [...current, tool],
    )
  }

  function toggleVerb(verb: string) {
    setVerbs((current) =>
      current.includes(verb) ? current.filter((entry) => entry !== verb) : [...current, verb],
    )
  }

  return (
    <Sheet
      width="lg"
      title={rule ? `Edit ${rule.name}` : 'New alarm rule'}
      onClose={onClose}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" disabled={busy} onClick={() => void save()}>
            {busy ? 'Saving…' : 'Save rule'}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {error ? <Notice tone="error">{error}</Notice> : null}

        <Field label="Name" htmlFor="rule_name">
          <TextInput
            id="rule_name"
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="Pods OOMKilled in production"
          />
        </Field>

        <Field
          label="Why this rule exists"
          htmlFor="rule_description"
        >
          <TextArea
            id="rule_description"
            rows={2}
            value={description}
            onChange={(event) => setDescription(event.target.value)}
          />
        </Field>

        <Field label="Deliver to" htmlFor="rule_channel">
          <Select
            id="rule_channel"
            value={channelID}
            onChange={(event) => setChannelID(Number(event.target.value))}
          >
            {channels.map((channel) => (
              <option key={channel.id} value={channel.id}>
                {channel.name} · {KIND_LABEL[channel.kind]}
              </option>
            ))}
          </Select>
        </Field>

        <Field
          label="Watch"
          htmlFor="rule_trigger"
          hint={
            (trigger === 'cluster_event' || trigger === 'gitops_drift') && !vocabulary.cluster_events_available
              ? 'No proxy, so this never fires.'
              : undefined
          }
        >
          <Select
            id="rule_trigger"
            value={trigger}
            onChange={(event) => setTrigger(event.target.value as AlarmTrigger)}
          >
            <option value="cluster_event">Cluster events</option>
            <option value="audit">kubemg audit records</option>
            <option value="gitops_drift">GitOps drift</option>
            <option value="vulnerability_kev">Known exploited vulnerability</option>
          </Select>
        </Field>

        <Field
          label="Cluster"
          htmlFor="rule_cluster"
        >
          <Select
            id="rule_cluster"
            value={clusterID}
            onChange={(event) => setClusterID(Number(event.target.value))}
          >
            <option value={0}>Every cluster</option>
            {clusters.map((cluster) => (
              <option key={cluster.id} value={cluster.id}>
                {cluster.name}
              </option>
            ))}
          </Select>
        </Field>

        <Field
          label="Namespaces"
          htmlFor="rule_namespaces"
          hint="Comma-separated. Empty means every namespace."
        >
          <TextInput
            id="rule_namespaces"
            className="font-data text-body"
            value={namespaces}
            onChange={(event) => setNamespaces(event.target.value)}
            placeholder="payments,checkout"
          />
        </Field>

        {trigger === 'cluster_event' ? (
          <>
            <Field label="Event type" htmlFor="rule_event_type">
              <Select
                id="rule_event_type"
                value={eventType}
                onChange={(event) => setEventType(event.target.value)}
              >
                <option value="Warning">Warning</option>
                <option value="Normal">Normal</option>
                <option value="">Either</option>
              </Select>
            </Field>

            <div className="flex flex-col gap-2">
              <p className="label">Reasons</p>
              <div className="flex flex-wrap gap-2">
                {vocabulary.suggested_reasons.map((reason) => (
                  <Chip
                    key={reason}
                    active={reasons.includes(reason)}
                    onClick={() => toggleReason(reason)}
                  >
                    <span className="font-data text-body">{reason}</span>
                  </Chip>
                ))}
              </div>
            </div>
          </>
        ) : trigger === 'gitops_drift' ? (
          <>
            <div className="flex flex-col gap-2">
              <p className="label">Tools</p>
              <div className="flex flex-wrap gap-2">
                {(vocabulary.gitops_tools ?? GITOPS_TOOLS).map((tool) => (
                  <Chip key={tool} active={gitopsTools.includes(tool)} onClick={() => toggleTool(tool)}>
                    {TOOL_LABEL[tool as GitopsTool] ?? tool}
                  </Chip>
                ))}
              </div>
            </div>

            <Field
              label="Applications"
              htmlFor="rule_gitops_apps"
              hint="Comma-separated Application, Kustomization or HelmRelease names. Empty means any."
            >
              <TextInput
                id="rule_gitops_apps"
                className="font-data text-body"
                value={gitopsApps}
                onChange={(event) => setGitopsApps(event.target.value)}
                placeholder="payments,checkout"
              />
            </Field>

          </>
        ) : trigger === 'vulnerability_kev' ? (
          <p className="text-meta text-muted">
            Needs vulnerability alerts on the cluster and a KEV list (Exploit intelligence).
          </p>
        ) : (
          <>
            <div className="flex flex-col gap-2">
              <p className="label">Actions</p>
              <div className="flex flex-wrap gap-2">
                {AUDIT_VERBS.map((verb) => (
                  <Chip key={verb} active={verbs.includes(verb)} onClick={() => toggleVerb(verb)}>
                    <span className="font-data text-body">{verb}</span>
                  </Chip>
                ))}
              </div>
            </div>

            <label className="flex items-start gap-2.5">
              <input
                type="checkbox"
                className="mt-0.5 size-4 accent-[var(--color-accent)]"
                checked={deniedOnly}
                onChange={(event) => setDeniedOnly(event.target.checked)}
              />
              <span className="min-w-0">
                <span className="text-body text-fg">Only when kubemg refused it</span>
              </span>
            </label>

            <Field
              label="Minimum HTTP status"
              htmlFor="rule_min_status"
              hint="Optional. 500 narrows to errors."
            >
              <TextInput
                id="rule_min_status"
                type="number"
                min={100}
                max={599}
                className="max-w-32 font-data text-body"
                value={minStatus}
                onChange={(event) => setMinStatus(event.target.value)}
              />
            </Field>
          </>
        )}

        <Field label="Severity" htmlFor="rule_severity">
          <Select
            id="rule_severity"
            value={severity}
            onChange={(event) => setSeverity(event.target.value as AlarmSeverity)}
          >
            {vocabulary.severities.map((entry) => (
              <option key={entry} value={entry}>
                {entry}
              </option>
            ))}
          </Select>
        </Field>

        <Field
          label="Cool-off (seconds)"
          htmlFor="rule_cooloff"
          hint="Empty takes 5 minutes."
        >
          <TextInput
            id="rule_cooloff"
            type="number"
            min={0}
            max={86400}
            className="max-w-32 font-data text-body"
            value={cooloff}
            onChange={(event) => setCooloff(event.target.value)}
            placeholder="300"
          />
        </Field>

        <label className="flex items-center gap-2.5">
          <input
            type="checkbox"
            className="size-4 accent-[var(--color-accent)]"
            checked={enabled}
            onChange={(event) => setEnabled(event.target.checked)}
          />
          <span className="text-body text-fg">Enabled</span>
        </label>

      </div>
    </Sheet>
  )
}

/** The tools a drift rule can name, when the server does not list them. */
const GITOPS_TOOLS: GitopsTool[] = ['argocd', 'flux-kustomization', 'flux-helmrelease']

/** The verbs an audit rule can match, matching what the server accepts. */
const AUDIT_VERBS = [
  'get',
  'list',
  'watch',
  'create',
  'update',
  'patch',
  'delete',
  'log',
  'exec',
  'attach',
  'portforward',
  'replay',
  'recording-delete',
  'agent-connected',
  'agent-disconnected',
  'agent-displaced',
  'agent-token-rotate',
  'agent-team-groups',
  'group-k8s-name',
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
]

function splitList(raw: string | undefined): string[] {
  if (!raw) return []
  return raw
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean)
}
