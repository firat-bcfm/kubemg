import type { Pod, ResourceDescribeResult } from '../api/types'
import type { DetailTarget } from '../components/ResourceDetailDrawer'
import { glanceFor } from './objectGlance'
import { type ResourceKey, resourceItem, resourceSingular } from './resources'
import { podTone } from './status'
import { supportsWorkloadLogs, workloadCapability } from './workloads'

/** The kinds a question can be about: what the server's diagnose reads. */
const INVESTIGABLE: ReadonlySet<string> = new Set([
  'pods',
  'deployments',
  'statefulsets',
  'daemonsets',
  'replicasets',
  'jobs',
  'cronjobs',
])

export function canInvestigate(kind: string, namespace: string | undefined): namespace is string {
  return INVESTIGABLE.has(kind) && Boolean(namespace)
}

/**
 * Whether the object on screen gives somebody a reason to ask why. `failing` is
 * what its conditions already say; a StatefulSet or a DaemonSet has none, so the
 * ready count is asked too.
 */
export function needsLook(
  kind: ResourceKey,
  describe: ResourceDescribeResult | null,
  pod: Pod | undefined,
  failing: boolean,
): boolean {
  if (pod) return podTone(pod) === 'bad' || podTone(pod) === 'warn'
  if (!describe) return false
  if (failing) return true
  const replicas = glanceFor(kind, describe)?.replicas
  return replicas !== undefined && replicas.ready < replicas.desired
}

/* ------------------------------------------------------ what was answered --- */

/*
 * The answer is written by a model that has been reading logs, and anybody can
 * write a log. So it is never handed to a Markdown renderer: it is cut into the
 * few shapes below, every one of them drawn as text, and the only thing in it
 * that can be pressed is a reference to an object in this console.
 */

export type AnswerSpan =
  | { type: 'text'; text: string }
  | { type: 'strong'; text: string }
  | { type: 'code'; text: string }
  | { type: 'ref'; target: DetailTarget; view: string }

export type AnswerBlock =
  | { type: 'heading'; text: string }
  | { type: 'text'; spans: AnswerSpan[] }
  | { type: 'list'; items: AnswerSpan[][] }
  | { type: 'code'; text: string }

const NAME = /^[a-z0-9]([a-z0-9.:-]{0,251}[a-z0-9])?$/
const NAMESPACE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
const SPANS = /\[\[([^[\]\s]+)\]\]|`([^`\n]+)`|\*\*([^*\n]+)\*\*/g

/** What a reference opens, in the words beside the object's name. */
const VIEWS: Record<string, string> = {
  logs: 'Logs',
  events: 'Events',
  yaml: 'YAML',
  scale: 'Scale',
  restart: 'Restart',
  edit: 'Edit',
}

/**
 * parseReference reads `kind/namespace/name#view`, or gives null for anything
 * that does not name an object this console can open. An unknown view still
 * opens the object.
 */
export function parseReference(raw: string): { target: DetailTarget; view: string } | null {
  const [path, anchor = '', ...more] = raw.split('#')
  if (more.length > 0) return null
  const parts = path.split('/')
  const item = resourceItem(parts[0] as ResourceKey)
  if (!item || item.key === 'helmreleases') return null
  const namespaced = item.scope === 'namespaced'
  if (parts.length !== (namespaced ? 3 : 2)) return null
  const namespace = namespaced ? parts[1] : undefined
  const name = parts[parts.length - 1]
  if (!NAME.test(name) || (namespace !== undefined && !NAMESPACE.test(namespace))) return null

  const target: DetailTarget = { kind: item.key, label: resourceSingular(item), name, namespace }
  const can = workloadCapability(item.key)
  switch (anchor) {
    case 'logs':
      if (item.key !== 'pods' && !supportsWorkloadLogs(item.key)) return { target, view: '' }
      target.tab = 'logs'
      break
    case 'events':
      target.tab = 'describe'
      break
    case 'yaml':
      target.tab = 'yaml'
      break
    case 'edit':
      target.tab = 'yaml'
      target.editing = true
      break
    case 'scale':
    case 'restart':
      if (!can?.[anchor]) return { target, view: '' }
      target.action = anchor
      break
    default:
      return { target, view: '' }
  }
  return { target, view: VIEWS[anchor] }
}

function parseSpans(text: string): AnswerSpan[] {
  const spans: AnswerSpan[] = []
  const push = (plain: string) => {
    if (plain) spans.push({ type: 'text', text: plain })
  }
  let at = 0
  for (const match of text.matchAll(SPANS)) {
    const [whole, reference, code, strong] = match
    let span: AnswerSpan | null = null
    if (reference !== undefined) {
      const found = parseReference(reference)
      span = found ? { type: 'ref', ...found } : null
    } else if (code !== undefined) span = { type: 'code', text: code }
    else span = { type: 'strong', text: strong }
    // What does not name an object stays the characters it was.
    if (!span) continue
    push(text.slice(at, match.index))
    spans.push(span)
    at = match.index + whole.length
  }
  push(text.slice(at))
  return spans
}

/** parseAnswer cuts an answer into blocks. It may be asked of a half-written
    one: a fence that has not closed yet is a block that is still growing. */
export function parseAnswer(answer: string): AnswerBlock[] {
  const blocks: AnswerBlock[] = []
  let paragraph: string[] = []
  const flush = () => {
    if (paragraph.length > 0) blocks.push({ type: 'text', spans: parseSpans(paragraph.join('\n')) })
    paragraph = []
  }
  let fence: { indent: number; lines: string[] } | null = null
  const close = () => {
    if (fence) blocks.push({ type: 'code', text: fence.lines.join('\n') })
    fence = null
  }
  for (const line of answer.split('\n')) {
    const mark = /^(\s*)```/.exec(line)
    if (fence) {
      if (mark) close()
      else fence.lines.push(line.slice(Math.min(fence.indent, line.search(/\S|$/))))
      continue
    }
    if (mark) {
      flush()
      fence = { indent: mark[1].length, lines: [] }
      continue
    }
    const heading = /^#{1,6}\s+(.+)$/.exec(line)
    const item = /^\s*(?:[-*]|\d+[.)])\s+(.*)$/.exec(line)
    if (heading) {
      flush()
      blocks.push({ type: 'heading', text: heading[1].replaceAll('**', '').trim() })
    } else if (item) {
      flush()
      const last = blocks.at(-1)
      if (last?.type === 'list') last.items.push(parseSpans(item[1]))
      else blocks.push({ type: 'list', items: [parseSpans(item[1])] })
    } else if (line.trim() === '') flush()
    else paragraph.push(line.trim())
  }
  flush()
  close()
  return blocks
}
