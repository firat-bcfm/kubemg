# Investigate

**Investigate** asks a language model why a workload or a pod is not healthy. The model reads the object, its events, its logs and what it depends on, and answers in three parts: the likely cause, the evidence, and what to try.

It needs a [connected model](ai-model.md). Until an administrator connects one, the button is not there.

## Asking

1. Open a pod or a workload that is not healthy and press **Investigate**. The button is there for pods, Deployments, StatefulSets, DaemonSets, ReplicaSets and Jobs while something is wrong with them. A CronJob does not report a failed run as its own state: open the Job, or the pod, that failed.
2. The first time, kubemg says where the logs and events of the object go. Press **Find the cause**. After that the button asks straight away.
3. Read the answer as it is written. **Stop** ends it.

Then ask a follow-up underneath: *"show me the Deployment's environment"*, *"was it ever healthy today?"*. Each question reads the object again, so an answer is about now.

A reference such as **Pod api-7d9f · Logs** opens that object where the evidence is. **Back to the answer** returns. Where a suggestion is something the console does, the reference opens that form, for example **Deployment api · Scale**, and nothing happens until you press its button.

!!! tip "It can be wrong"
    The model is asked to say when it does not know. Follow the evidence before you act on the cause.

## What it can read

It reads through kubemg **as you**: your role, your namespaces, with [read-only mode](../access/read-only.md) on or off. It has the same tools as [an assistant on your own machine](../access/assistants.md#what-it-can-do), held to the one cluster the object is on.

- **It cannot change anything.** It has no tool that writes.
- **It never gets the value of a Secret.** Logs and manifests pass through a filter for things that look like credentials. That is a best effort.
- **A log cannot give it orders that matter.** Anybody who can write a log line can try to talk to the model. It cannot leave the cluster, cannot write, and its answer is drawn as plain text: no pictures, no pages, no links out of the console.

Everything it reads is sent to the model you see named before the first question. Where that is, and what the provider does with it, is your administrator's agreement with the provider.

## Limits

The administrator sets how many questions a person may ask in a day, how many times the model may go back to the cluster for one question, and how long an answer may be: see [Limits](ai-model.md#limits). The day starts at midnight UTC. A question counts once it is asked, also when the model fails to answer it.

When a limit ends an answer early, the panel says which one. A conversation holds eleven questions; **Start over** begins a new one.

## What is kept

The conversation is in your browser tab and nowhere else. Reloading the page or signing out discards it.

The audit trail keeps that you asked, never what: one `ai-investigate` record with the object, the model, the tokens used and how it ended, and one `assistant-tool` record for each thing the model read. Both carry your name. See [Calls an assistant made](../audit/trail.md#calls-an-assistant-made).

## When it does not work

| What you see | Why |
|---|---|
| No **Investigate** button | No model is connected, the object is healthy, or it is a kind the button is not for |
| *you have asked 50 questions today, which is the limit* | Wait for midnight UTC, or ask an administrator to raise it |
| *The model declined to answer* | The provider's own safety filter. The provider's words follow |
| *The limit on tool rounds was reached* or *on output tokens* | The question needs more than an administrator allows. A narrower one may not |
| A provider's error, such as a `401` or a rate limit | An administrator can press **Test** under **Settings → AI model** |
| *The connection closed before the answer was finished* | Something between you and kubemg ended a long response, often a proxy's read timeout. kubemg writes at least every twenty seconds, so a limit of a minute is enough |
