import { type FormEvent, useState } from 'react'
import { ArrowUpRight, Check, RotateCcw, Sparkles, Square, TriangleAlert } from 'lucide-react'

import { type AnswerSpan, parseAnswer } from '../lib/investigate'
import {
  type Exchange,
  type InvestigationObject,
  MAX_QUESTION,
  ask,
  isFull,
  retry,
  startOver,
  stop,
} from '../lib/investigations'
import type { DetailTarget } from './ResourceDetailDrawer'
import { Button, CodeBlock, Notice, Panel, TextArea } from './primitives'

/**
 * Asking the connected model about one object, and reading what it said.
 *
 * Nothing here writes. The answer is drawn as text (see parseAnswer), and what
 * it proposes is either a command to copy or a reference to the form that
 * already does it, where the person presses the button.
 */
export function InvestigatePanel({
  on,
  host,
  label,
  conversation,
  onOpen,
}: {
  on: InvestigationObject
  /** Where the logs go, said once before the first of them does. */
  host: string
  label: string
  conversation: Exchange[]
  onOpen?: (target: DetailTarget) => void
}) {
  const [question, setQuestion] = useState('')
  const last = conversation.at(-1)
  const asking = last?.state === 'asking'

  if (!last) {
    return (
      <Panel title="Investigate" bodyClassName="p-5">
        <div className="flex flex-col items-start gap-3">
          <p className="text-body text-muted">
            Logs and events of this object are sent to <span className="font-data text-fg">{host}</span>.
          </p>
          <Button type="button" variant="primary" onClick={() => void ask(on, host, '')}>
            <Sparkles aria-hidden="true" className="size-4" />
            Find the cause
          </Button>
        </div>
      </Panel>
    )
  }

  const submit = (event: FormEvent) => {
    event.preventDefault()
    const text = question.trim()
    if (!text || asking) return
    setQuestion('')
    void ask(on, host, text)
  }

  return (
    <div className="flex shrink-0 flex-col gap-4">
      {conversation.map((exchange, index) => (
        <section key={index} className="card">
          <header className="flex min-h-14 items-center justify-between gap-3 border-b border-line-soft px-5 py-2.5">
            <h2 className="min-w-0 text-heading break-words whitespace-pre-wrap text-fg">
              {exchange.question || `Why is this ${label} not healthy?`}
            </h2>
            {index < conversation.length - 1 ? null : asking ? (
              <Button type="button" size="sm" onClick={() => stop(on)}>
                <Square aria-hidden="true" className="size-3.5" />
                Stop
              </Button>
            ) : (
              <Button type="button" size="sm" variant="ghost" onClick={() => startOver(on)}>
                Start over
              </Button>
            )}
          </header>
          <div className="p-5">
            <ExchangeBody exchange={exchange} onOpen={onOpen} onRetry={() => retry(on, host)} />
          </div>
        </section>
      ))}

      {isFull(conversation) ? (
        <p className="text-body text-muted">This conversation is full. Start over to ask more.</p>
      ) : (
        <form onSubmit={submit} className="flex items-end gap-2">
          <TextArea
            aria-label="Ask a follow-up"
            prose
            rows={2}
            maxLength={MAX_QUESTION}
            placeholder="Ask a follow-up"
            value={question}
            onChange={(event) => setQuestion(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) submit(event)
            }}
          />
          <Button type="submit" variant="primary" disabled={asking || question.trim() === ''}>
            Ask
          </Button>
        </form>
      )}
    </div>
  )
}

function ExchangeBody({
  exchange,
  onOpen,
  onRetry,
}: {
  exchange: Exchange
  onOpen?: (target: DetailTarget) => void
  onRetry: () => void
}) {
  const { steps, answer, state, reason } = exchange
  const asking = state === 'asking'
  const reads = steps.filter((step) => step.type === 'read').length
  return (
    <div className="flex flex-col gap-4">
      {answer ? <Answer text={answer} onOpen={onOpen} /> : null}

      {asking && !answer ? (
        <p role="status" className="text-body text-muted">
          {reads === 0 ? 'Reading the object…' : 'Thinking…'}
        </p>
      ) : null}
      {state === 'refused' ? (
        <Notice tone="warn">The model declined to answer. {reason}</Notice>
      ) : null}
      {state === 'cut_short' ? <Notice tone="warn">{reason}</Notice> : null}
      {state === 'stopped' ? <p className="text-body text-muted">Stopped.</p> : null}
      {state === 'failed' ? (
        <div className="flex flex-col items-start gap-2">
          <div className="w-full">
            <Notice tone="error">{reason}</Notice>
          </div>
          <Button type="button" size="sm" onClick={onRetry}>
            <RotateCcw aria-hidden="true" className="size-3.5" />
            Try again
          </Button>
        </div>
      ) : null}

      {/* What it read, in the open while that is all there is to watch. */}
      {steps.length > 0 ? (
        <details className="border-t border-line-soft pt-3" open={asking && !answer ? true : undefined}>
          <summary className="cursor-pointer text-meta text-muted hover:text-fg">
            {reads === 1 ? '1 read' : `${reads} reads`}
          </summary>
          <ul className="mt-2 flex flex-col gap-1.5">
            {steps.map((step, index) => (
              <li key={index} className="flex items-start gap-2 text-meta text-muted">
                {step.type === 'remark' ? (
                  <span className="whitespace-pre-wrap">{step.text}</span>
                ) : (
                  <>
                    {step.error ? (
                      <TriangleAlert aria-hidden="true" className="mt-0.5 size-3.5 shrink-0 text-warn" />
                    ) : (
                      <Check aria-hidden="true" className="mt-0.5 size-3.5 shrink-0 text-ok" />
                    )}
                    <span className="min-w-0 break-words">
                      {step.title}
                      {step.about ? <span className="font-data text-fg"> {step.about}</span> : null}
                      {step.error ? ` - ${step.error}` : null}
                    </span>
                  </>
                )}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </div>
  )
}

/** Answer draws what the model wrote, in the order it wrote it. */
export function Answer({ text, onOpen }: { text: string; onOpen?: (target: DetailTarget) => void }) {
  return (
    <div className="flex max-w-[80ch] flex-col gap-3 text-body text-fg">
      {parseAnswer(text).map((block, index) => {
        switch (block.type) {
          case 'heading':
            return (
              <h3 key={index} className="label mt-1 first:mt-0">
                {block.text}
              </h3>
            )
          case 'list':
            return (
              <ul key={index} className="flex list-disc flex-col gap-1.5 pl-5 marker:text-faint">
                {block.items.map((item, at) => (
                  <li key={at}>
                    <Spans spans={item} onOpen={onOpen} />
                  </li>
                ))}
              </ul>
            )
          case 'code':
            return <CodeBlock key={index} value={block.text} wrap />
          default:
            return (
              <p key={index} className="whitespace-pre-wrap">
                <Spans spans={block.spans} onOpen={onOpen} />
              </p>
            )
        }
      })}
    </div>
  )
}

function Spans({ spans, onOpen }: { spans: AnswerSpan[]; onOpen?: (target: DetailTarget) => void }) {
  return spans.map((span, index) => {
    if (span.type === 'code') {
      return (
        <code key={index} className="rounded-chip bg-raised px-1 font-mono text-code break-words">
          {span.text}
        </code>
      )
    }
    if (span.type === 'strong') {
      return (
        <strong key={index} className="font-semibold">
          {span.text}
        </strong>
      )
    }
    if (span.type === 'text') return <span key={index}>{span.text}</span>

    const { target, view } = span
    const words = `${target.label} ${target.name}${view ? ` · ${view}` : ''}`
    if (!onOpen) return <span key={index}>{words}</span>
    return (
      <button
        key={index}
        type="button"
        onClick={() => onOpen(target)}
        className="inline cursor-pointer text-left font-medium break-words text-accent underline decoration-accent/40 underline-offset-2 hover:decoration-accent"
      >
        {words}
        <ArrowUpRight aria-hidden="true" className="ml-0.5 inline size-3.5" />
      </button>
    )
  })
}
