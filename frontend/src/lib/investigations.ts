import { streamInvestigation } from '../api/client'
import type { InvestigateEvent, InvestigateRequest } from '../api/types'

/*
 * The conversations with the assistant, one per object. They live here and
 * nowhere else: not in a component, because following a piece of evidence opens
 * another object in the same drawer and the answer has to be there on the way
 * back, and not in the browser's storage or on the server, because what was
 * asked and answered is nobody's to keep.
 */

/** A read the assistant made, or a remark it made on the way. */
export type Step =
  | { type: 'read'; title: string; about: string; error?: string }
  | { type: 'remark'; text: string }

export interface Exchange {
  question: string
  steps: Step[]
  answer: string
  state: 'asking' | 'answered' | 'refused' | 'cut_short' | 'stopped' | 'failed'
  /** Why it ended as it did, when that was not with an answer. */
  reason: string
}

export interface InvestigationObject {
  clusterId: number
  kind: string
  namespace: string
  name: string
}

/** The server's own bounds on what is sent back with a follow-up. */
const MAX_EARLIER = 10
const MAX_ANSWER_BYTES = 20_000
export const MAX_QUESTION = 2000

const conversations = new Map<string, Exchange[]>()
const running = new Map<string, AbortController>()
const listeners = new Set<() => void>()
/** Hosts this person has been told their logs go to. */
const told = new Set<string>()

const NONE: Exchange[] = []

const keyOf = (on: InvestigationObject) => `${on.clusterId}/${on.kind}/${on.namespace}/${on.name}`

function changed() {
  for (const listener of listeners) listener()
}

export function watchInvestigations(listener: () => void): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

export function conversationOf(on: InvestigationObject): Exchange[] {
  return conversations.get(keyOf(on)) ?? NONE
}

export const wasTold = (host: string) => told.has(host)

/** The server takes this many earlier questions and no more. */
export const isFull = (conversation: Exchange[]) => conversation.length > MAX_EARLIER

/** clip keeps an answer inside the server's limit without splitting a character. */
export function clip(answer: string, limit = MAX_ANSWER_BYTES): string {
  const bytes = new TextEncoder().encode(answer)
  if (bytes.length <= limit) return answer
  let end = limit
  while ((bytes[end] & 0xc0) === 0x80) end--
  return new TextDecoder().decode(bytes.subarray(0, end))
}

export function applyEvent(exchange: Exchange, event: InvestigateEvent): Exchange {
  switch (event.type) {
    case 'text':
      return { ...exchange, answer: exchange.answer + event.text }
    case 'note':
      return {
        ...exchange,
        answer: '',
        steps: [...exchange.steps, { type: 'remark', text: exchange.answer.trim() }],
      }
    case 'tool': {
      const step: Step = { type: 'read', title: event.title, about: event.name || event.namespace || '' }
      if (event.error) step.error = event.error
      return { ...exchange, steps: [...exchange.steps, step] }
    }
    case 'done':
      return { ...exchange, state: event.outcome, reason: event.text ?? '' }
    default:
      return exchange
  }
}

// What fetch throws for a connection that failed or dropped says nothing a
// person can use, and is a TypeError in every browser.
const inWords = (err: unknown) =>
  err instanceof Error && !(err instanceof TypeError)
    ? err.message
    : 'The connection to the kubemg server was lost.'

/** ask puts one question, empty for "why is this not healthy?". */
export async function ask(on: InvestigationObject, host: string, question: string): Promise<void> {
  const key = keyOf(on)
  const before = conversationOf(on)
  if (running.has(key) || isFull(before)) return
  told.add(host)

  const request: InvestigateRequest = {
    kind: on.kind,
    namespace: on.namespace,
    name: on.name,
    question,
    earlier: before
      .filter((exchange) => exchange.answer.trim() !== '')
      .map((exchange) => ({ question: exchange.question, answer: clip(exchange.answer) })),
  }
  const controller = new AbortController()
  running.set(key, controller)

  let exchange: Exchange = { question, steps: [], answer: '', state: 'asking', reason: '' }
  const show = () => {
    // Signed out, or started over: there is nothing left to add to.
    if (running.get(key) !== controller) return
    conversations.set(key, [...before, exchange])
    changed()
  }
  show()
  try {
    await streamInvestigation(on.clusterId, request, controller.signal, (event) => {
      exchange = applyEvent(exchange, event)
      show()
    })
  } catch (err) {
    exchange = controller.signal.aborted
      ? { ...exchange, state: 'stopped' }
      : { ...exchange, state: 'failed', reason: inWords(err) }
    show()
  } finally {
    if (running.get(key) === controller) running.delete(key)
  }
}

export function stop(on: InvestigationObject) {
  running.get(keyOf(on))?.abort()
}

/** retry asks the last question again, in place of the one that failed. */
export function retry(on: InvestigationObject, host: string) {
  const conversation = conversationOf(on)
  const last = conversation.at(-1)
  if (!last || last.state === 'asking') return
  conversations.set(keyOf(on), conversation.slice(0, -1))
  void ask(on, host, last.question)
}

export function startOver(on: InvestigationObject) {
  const key = keyOf(on)
  running.get(key)?.abort()
  running.delete(key)
  conversations.delete(key)
  changed()
}

/** forgetInvestigations is signing out: the next person here is somebody else. */
export function forgetInvestigations() {
  for (const controller of running.values()) controller.abort()
  running.clear()
  conversations.clear()
  told.clear()
  changed()
}
