# Workload actions

Explore offers these write actions beyond the manifest editor: **scale**, **restart** and **suspend/resume** for workloads, **run now** for CronJobs, and [**resize**](#resizing-a-pod-without-restarting-it) and [**add or remove a container**](#adding-and-removing-containers-on-a-running-pod) for a running pod. Use them instead of hand-editing a manifest to change one number or trigger a rollout.

Each one asks in a dialog in the middle of the screen. Once the cluster has taken the write, the dialog closes, the result shows in the corner and the page behind re-reads itself, so a deleted pod turns to `Terminating` and then goes without a refresh. If the cluster refuses, the dialog stays open with its reason.

## Which kinds answer for which action

| Kind | Scale | Restart | Suspend | Run now |
|---|---|---|---|---|
| Deployment | yes | yes | - | - |
| StatefulSet | yes | yes | - | - |
| DaemonSet | - | yes | - | - |
| CronJob | - | - | yes | yes |

A DaemonSet has no replica count, and a CronJob owns Jobs rather than pods. ReplicaSets can be scaled but are listed for reading; rolling one is a Deployment's job.

### An autoscaler owns the replica count

If a `HorizontalPodAutoscaler` targets the workload, the scale dialog shows its name and min/max bounds **before** you write. It is a notice, not a refusal: setting a count by hand is legitimate, but the autoscaler will revert it on its next pass.

### Something else manages the object

Before a write, the console says when something other than you reconciles the object: an operator, Argo CD, Flux or Helm. The notice appears in the scale and restart dialogs, while editing the manifest, on a rollback, and in the confirmation for a delete, suspend or resume started from a list, where each affected row is marked. Like the autoscaler notice it never refuses; it tells you the change may not last and where a lasting change belongs.

It is read only from what the reconciler itself writes on the object:

| Managed by | Recognised from | A change made here |
|---|---|---|
| An operator or other controller | a controlling `ownerReference` (a ReplicaSet's Deployment, a custom resource) | **will** be undone, and a deleted object recreated |
| Argo CD | the `argocd.argoproj.io/tracking-id` annotation or `argocd.argoproj.io/instance` label | **may** be reverted: it depends on the application's self-heal setting, which the console does not read |
| Flux Kustomization | `kustomize.toolkit.fluxcd.io/name` | **will** be undone for every field the source sets, unless `kustomize.toolkit.fluxcd.io/reconcile: disabled` is on the object |
| Flux HelmRelease | `helm.toolkit.fluxcd.io/name` | **may** be reverted by drift detection, and is rendered over by the next upgrade |
| Helm | `meta.helm.sh/release-name` | is rendered over by the release's next upgrade |

Some things are deliberately not treated as management:

- `app.kubernetes.io/instance` on its own. Every Helm chart sets it, so it does not mean Argo CD.
- A pod under its ReplicaSet, StatefulSet, DaemonSet or Job, and a Job under its CronJob. Deleting a pod so its controller replaces it is the ordinary case.
- A rollout restart under Argo CD, Flux or Helm. The annotation it writes is not in any manifest those tools apply, so they leave it alone. Only a controlling owner may put the pod template back.

When the cluster has an Argo CD console configured, the object's drawer links to the application, including for applications tracked by annotation and those outside Argo CD's own namespace.

## What each action does

- **Scale** changes only the replica count. Counts above **1000** are refused before reaching the cluster, as a guard against typos; the cluster's own quota still applies.
- **Restart** stamps a `kubectl.kubernetes.io/restartedAt` annotation on the pod template, which makes the controller roll the pods. A workload with no pod template is refused, and so is a Deployment whose rollout is paused: nothing would roll until it is resumed. A rollback is refused for the same reason.
- **Suspend/resume** sets the CronJob's `suspend` field. Asking for the state it is already in is answered without a write.
- **Run now** fires the schedule immediately (see below).

Each action reads the object first and sends its version back with the write. If something else changed it in between, you get the cluster's own `409 Conflict` instead of a silent overwrite.

??? info "Why it works this way"
    These are `POST`s, not patches: the tunnel sends bodies as plain `application/json`, which the API server refuses (`415`) for a patch. Scale uses the `scale` subresource, so it cannot disturb the pod template.

The console answers in plain words, for example *"`<name>` scaled to 0 replicas - its pods are being removed"*, *"`<name>` suspended - it will not fire again until it is resumed"*, *"`<name>` is already suspended"*, or *"`<generated name>` started from `<cronjob>`"*.

## Resizing a pod without restarting it

Open a running pod in Explore and choose **Resize** to change a container's CPU and memory requests and limits while it runs. The process keeps running: same container, no restart, no new pod.

| You need | Detail |
|---|---|
| Kubernetes 1.33 or newer | In-place resize is on by default from 1.33 and stable from 1.35. The button appears only where the cluster serves it. |
| An `edit` grant and a current agent package | Kubernetes leaves `pods/resize` out of its built-in `edit` role, so the agent's manifests grant it. Until an existing agent [re-applies them](../install/upgrading.md#when-agents-must-re-apply-their-manifests), only `cluster-admin` can resize. |

Write the values as a manifest does: `250m` or `1` for CPU, `256Mi` or `2Gi` for memory. Only what you change is sent.

- **It is this pod only.** The Deployment, StatefulSet or DaemonSet behind it is not changed, so a replacement pod starts with the old values. To keep the new size, edit the workload too; that rolls its pods.
- **Some containers do restart.** A container can ask for a restart when its CPU or memory changes (`resizePolicy: RestartContainer`). The form says so before you send it.
- **A value cannot be removed**, only changed, and the pod's QoS class has to stay the same. A `Guaranteed` pod needs its request and limit changed together.

The cluster accepting a resize is not the node having applied it. The pod's overview says which:

| Shown | Meaning |
|---|---|
| The node is applying the new size | In progress. The notice goes away when it is done. |
| Waiting for room on the node | It fits this node, but not right now. Kubernetes retries by itself. |
| Does not fit on this node | It never will. Ask for less, or let the pod be scheduled elsewhere. |
| The node could not apply the new size | With the node's own reason. |

A size larger than the whole node is refused at once, in the cluster's words. The audit trail records the write as `update` on `pods/resize`.

## Adding and removing containers on a running pod

!!! warning "Experimental"
    This uses **dynamic containers**, an alpha feature of Kubernetes 1.38 that is off by default. Kubernetes may still change it, and kubemg will follow.

Put a tool beside a running process and take it away again, without restarting the pod. In the pod's overview, **Add container** asks for a name, an image, an optional command and optional CPU and memory. The trash button on a container's row stops it and removes it.

Unlike a [debug container](terminals-and-logs.md#debugging-a-pod-with-no-shell), it has its own CPU and memory and can be removed. It does not see the other containers' processes, so use **Debug** when that is what you need.

Both buttons appear only when all of this is true:

- The cluster runs Kubernetes 1.38 or newer with the `DynamicContainers` feature gate on, in the API server **and** on the nodes. A managed cluster usually does not let you turn on an alpha feature.
- Your grant on the cluster is `cluster-admin`. Kubernetes leaves this out of its `edit` role on purpose.
- The pod is running.

What to expect:

- The container is on this pod only. A replacement pod does not have it.
- It mounts no volumes and cannot gain privileges. A privileged container cannot be added to a running pod at all.
- The pod's QoS class may not change. A `Guaranteed` pod takes only a container whose requests equal its limits; a pod with no requests or limits takes only one without any.
- A pod keeps at least one container, so the last one has no trash button.
- A removed container's name is free again once the node has cleaned up, usually within seconds.
- If an admission webhook or policy on the cluster checks pods but not `pods/dynamic`, Kubernetes refuses the change. The refusal is shown as the cluster wrote it.

The audit trail records both as `update` on `pods/dynamic`.

## Running a CronJob now

**Run now** creates a Job from the CronJob's own job template. It uses the same namespace check, guardrails and `create` audit record as any write, and nothing about the Job comes from the request.

- The Job is **not owned by the CronJob**, as with `kubectl create job --from=cronjob`. It is not reaped by the history limit and is yours to delete. It carries `cronjob.kubernetes.io/instantiate: manual`.
- The cluster names it (`nightly-report-manual-x7k2p`).
- It is offered on a **suspended** CronJob too. The schedule is untouched.

## Acting over a selection

Pods, workloads, jobs and cronjobs can turn on a **Select** checkbox column (off by default). An action is offered only where **every** selected row answers for it. Suspend and resume can both be offered on a mixed selection; rows already in the target state are skipped without a write.

There is **no bulk API route**. A selection of eight is eight sequential calls, each with its own audit record and its own per-row result, so *"four deleted, one refused by RBAC, three still there"* is reported honestly.

**Delete** is offered on every selection and drawn apart from the other actions, since it cannot be undone. See [Browsing resources → Deleting](explore.md#deleting).

## Nothing here is a new permission

Every action goes through the same impersonated, audited tunnel as a read. A `view` grant is refused by the cluster's own RBAC, in the cluster's words. kubemg adds the namespace scope check, the command guardrails and an audit record naming what actually happened.
