# The access model

How kubemg decides who someone is and what they may do on a cluster. Read this to understand why a grant resolves the way it does; the day-to-day screens are in [Users and groups](users-and-groups.md).

## System roles

| Role | Meaning |
| --- | --- |
| `superadmin` | Full control, including managing other super admins. The account an IdP outage or an administrative mistake cannot lock you out of. |
| `admin` | Administers kubemg: users, groups, permissions, clusters, settings, guardrails. |
| `user` | An ordinary account. What it reaches on a cluster is entirely a function of its grants. |

Pages and routes that only need "administrator or not" use a coarser `admin`/`user` role derived from the system role, so the two never disagree. A super admin counts as an administrator everywhere. A [machine account](machine-accounts.md) is always `user`.

## Cluster grants

A grant ties a user (directly) or a group (inherited by its members) to a cluster:

| Field | Meaning |
| --- | --- |
| `k8s_role` | `view`, `edit` or `cluster-admin`. |
| `namespaces` | Empty means cluster-wide; otherwise the grant is limited to the listed namespaces. |
| `source` | `local` (an administrator wrote it), `sso` (a federation mapping derived it, see [Single sign-on](sso.md)) or `jit` (a time-bound elevation, see [Just-in-time access](jit.md)). |
| `expires_at` | Empty for a standing grant; set for a JIT elevation. |

A user can hold several grants for one cluster at once. They are merged, never overwritten.

## Effective access

One resolution answers "what can this person do right now on every cluster": direct grants merged with everything inherited from groups. Adding someone to a group can never take access away.

1. **An expired grant is dropped on read.** A JIT elevation stops counting the second its window ends, not when a background sweep deletes the row.
2. **Several grants for one cluster are merged.** The stronger role wins (`cluster-admin` > `edit` > `view`). If either side is cluster-wide, the result is cluster-wide. Otherwise the namespace lists are unioned. The merged result has no expiry if either side has none.

3. **A read-only limit is applied last.** [Read-only mode](read-only.md), or a credential issued read-only, lowers the merged result to `view` and leaves team groups off the call. It can only lower: nothing merged in lifts it, an administrator's own access included.

### Worked example

Ada has three grants on `prod-eu`:

| Source | `k8s_role` | `namespaces` | `expires_at` |
| --- | --- | --- | --- |
| Direct (`local`) | `view` | cluster-wide | none |
| Group `platform-devs` (`local`) | `edit` | `team-a,team-b` | none |
| JIT elevation (`jit`) | `cluster-admin` | cluster-wide | in 40 minutes |

While the elevation is live, Ada's effective access is cluster-wide `cluster-admin` with no countdown, because her permanent `view` grant is merged underneath it. When the window ends, the JIT grant is dropped and she is back to `edit` on `team-a,team-b`, the merge of her other two grants. No restore step, no gap.

## How a grant becomes access on the wire

kubemg holds no per-user credentials on target clusters. Every proxied call is impersonated: the bastion sets `Impersonate-User` to `kubemg:u:<username>` and `Impersonate-Group` to the role's group plus `kubemg:users`. Any credential or impersonation header the client sent is stripped first, so a caller cannot widen what it is impersonated as.

```
Impersonate-User: kubemg:u:ada
Impersonate-Group: kubemg:edit
Impersonate-Group: kubemg:users
```

| Effective `k8s_role` | `Impersonate-Group` |
| --- | --- |
| `view` (also used when the role is empty) | `kubemg:view`, `kubemg:users` |
| `edit` | `kubemg:edit`, `kubemg:users` |
| `cluster-admin` | `kubemg:cluster-admin`, `kubemg:users` |

Groups carry the role, never the namespace list; namespace scope is enforced by the proxy (below).

### Team groups

In agent mode, a caller who reaches a cluster through a kubemg group grant is also asserted as that team: `kubemg:g:<kubernetes-name>`, once for each group that grants them the cluster. The *Kubernetes name* is a name each group has besides its display name (see [Team groups](#team-groups) below); `payments` and `platform` below are Kubernetes names. A caller in `payments` and `platform`, both granted `prod`, carries:

```
Impersonate-User: kubemg:u:ada
Impersonate-Group: kubemg:edit
Impersonate-Group: kubemg:users
Impersonate-Group: kubemg:g:payments
Impersonate-Group: kubemg:g:platform
```

So a cluster operator can give a team something the built-in roles cannot, such as exec into three named pods and nothing else, by binding a Role to the team once per cluster:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: payments-debug
  namespace: payments
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: Group
    name: kubemg:g:payments
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: payments-debug
```

Who is in the team is then a kubemg membership change; nothing on the cluster changes when someone joins or leaves. RBAC is additive, so a team group adds to the grant's role and never narrows it.

- **Only where the group has a grant.** A group is asserted on the clusters it is granted, never fleet-wide. A direct user grant or a JIT elevation carries no team group.
- **A name is an identity.** Role bindings in the cluster are by name, so a group deleted and recreated under the same name, then granted and confirmed again, inherits whatever the old team was bound to. Remove the old bindings when a group is deleted.
- **Bind teams with RoleBindings, not ClusterRoleBindings.** A team group is asserted on every call a member makes to the cluster, within the *merged* scope of everything that grants them access there, not within the group's own namespaces. If `payments` is granted only in `pay` and the same person also holds a cluster-wide grant from another group, a ClusterRoleBinding to `kubemg:g:payments` applies cluster-wide for that person. A RoleBinding in the namespace the team belongs to cannot be widened this way, so bind a team that way and treat a ClusterRoleBinding to a team as granting every member of that team the permission everywhere they can reach.
- **Names a group has.** The *display name* is free text, as it always was. The *Kubernetes name* is the only name that reaches a cluster: `kubemg:g:<kubernetes-name>`, the agent's ClusterRole `resourceNames` and the audit rows. It is at most 63 lowercase letters, digits and `-`, starting and ending with a letter or digit, and unique. It defaults to a slug of the display name (`Platform Team` becomes `platform-team`) and can be edited when the group is created. An administrator can set or change it, from the group's card or with `PATCH /api/v1/groups/<id>`, until an administrator has confirmed it on any cluster. From then on it is fixed, even if that confirmation is later withdrawn or cleared, because Role bindings in the clusters may be bound to it and a rename would quietly detach them. Every change is recorded in the audit trail (`group-k8s-name`). A group that existed before this change is given the slug of its display name when the server starts. The server never refuses to start over a name and never chooses between groups: a group whose display name makes no usable slug (`開発`), and every group that shares a slug with another or with a name already in use, is left **without** a Kubernetes name, and the server logs a warning at start naming each. A group without a name is never asserted to a cluster, so it is safe to leave; give it a name from its card when you are ready.
- **Only once the agent allows it.** The agent may impersonate only the groups its ClusterRole names (see below), so a group's *first* grant on a cluster means that cluster's agent package must be re-applied. Until an administrator confirms the re-apply on the cluster's **Agent install** sheet, kubemg leaves the group off the call: sending it would make the API server refuse the whole call, base role included. A held-back group is not silent: the audit record lists it under *Team groups withheld* and the identity in the [access review](rbac-visibility.md) shows it as waiting.
- **Agent mode only.** Direct mode has no agent and binds nothing, so it asserts no team groups.

Deleting a group and creating another with the same name gives the new group every binding on every cluster that named the old one. Delete the bindings with the group, or choose a new name.

### Why the username is prefixed

Without a prefix, an account named `system:serviceaccount:kube-system:backup-operator` would reach the API server as that ServiceAccount and inherit its bindings, whatever its kubemg grant said. Three things close this together:

- **The prefix.** A kubemg account is always `kubemg:u:<username>` to the cluster.
- **The username rule.** A new or renamed account may not contain `:` or a control character. A federated sign-in whose username claim breaks the rule is refused by name, not rewritten. Older accounts are left alone and listed in a warning at startup so you can rename them.
- **The agent's permissions.** The agent may impersonate only the five `kubemg:` groups, plus `kubemg:g:<kubernetes-name>` for each team granted that cluster (named one by one), and no ServiceAccount.

If you bound a RoleBinding to a kubemg username directly (`kind: User, name: ada`), rebind it to `kubemg:u:ada`. Bindings to the `kubemg:` groups, which is how kubemg's own manifests grant access, are unaffected. kubemg's own fixed identities (`kubemg:alarm-watcher`, `kubemg:event-watcher`, `kubemg:shell-runner`) keep their names.

## Where namespace scope is enforced

A grant, a JIT request or an SSO mapping is refused if any namespace it names is not a Kubernetes namespace name (lowercase letters, digits and `-`, at most 63 characters): those names are written into the metrics and log queries kubemg runs for a scoped caller. A grant stored before this check that names something else makes those charts and searches refuse for that caller until an administrator corrects it.

Impersonation cannot express "only these namespaces", so the proxy enforces it: a scoped grant refuses any call naming a namespace outside its list. Discovery paths are exempt for reading only (kubectl cannot resolve anything without them); a cluster-scoped call is refused, because there is no namespace to check. Whatever the grant, the proxy also refuses a path the cluster would read differently from KubeMG - one still carrying a percent-encoded character, a `.` or `..` segment, or an empty segment - because the API server decodes the path once more before it routes. No Kubernetes object name needs any of these. Below `cluster-admin`, a call into the agent's own namespace, or a kubectl read of every Secret at once, is refused as well; see [the agent's namespace](../introduction/security-model.md#the-agents-namespace-is-kubemgs-not-a-tenants). A resource list for a scoped grant is answered by reading each granted namespace and merging the results, never by listing the whole cluster and filtering, so a scoped user cannot learn which other namespaces exist.

## What each role can do

The role's meaning inside an agent-mode cluster comes from ClusterRoles and bindings in the agent's install manifests. The cluster's own RBAC decides every call; kubemg does not keep a second copy of "can `view` write".

| Group | Bound to | Grants |
| --- | --- | --- |
| `kubemg:view` | built-in `view` | Read-only on most namespaced resources. No write verbs. |
| `kubemg:edit` | built-in `edit` | `view` plus create/update/delete on workloads and other namespaced resources. No cluster-scoped objects such as Nodes or ClusterRoles. |
| `kubemg:cluster-admin` | built-in `cluster-admin` | Full control cluster-wide, including RBAC. |
| `kubemg:readonly` | `kubemg-readonly` | Reading nodes, node metrics, persistent volumes and storage classes. Added to `kubemg:view` only for a `cluster-admin` whose call is [read-only](read-only.md), once the agent package is [confirmed](../clusters/agent.md#the-read-only-group). |
| `kubemg:users` | CRD discovery, `kubemg-custom-resource-view`/`-edit`, `system:discovery` | Baseline on every call: list which CRDs exist, read (and, at `edit` or above, write) Gateway API and five Istio groups, and API discovery. |

Browsing a custom resource from an operator outside those groups is a generic list and YAML editor with no RBAC to read or write it, unless an administrator adds that API group to `kubemg-custom-resource-view`/`-edit` and re-applies the manifests.

## The direct-mode gap

In direct mode kubemg mints a token but binds no RBAC to it, so the permission matrix governs only kubemg's own authorization, not the cluster's. Agent mode closes the gap. Details in [Connection modes](../clusters/connection-modes.md). This is why [machine accounts](machine-accounts.md) refuse direct mode.

## Disabled accounts

Disabling an account takes effect immediately, not when its session token expires. Every request re-reads the account and a disabled one gets `403 this account is disabled`. A machine token stops at its next call too. Demoting an administrator works the same way: an admin route reads the role from the account, not from the session token, so a demoted administrator's existing session loses the admin routes at its next request.

## Self-protection rules

- A caller can never delete, disable or change the system role of **its own** account. This is what guarantees an active admin always remains, even for the only admin left.
- Only a super admin may create or manage another super admin.

## FAQ

**What happens to an open shell, followed log or port-forward when a grant changes?**

- **Agent mode:** the change applies to anything opened after it, at the very next call. A socket already open is not interrupted.
- **Direct mode:** the kubeconfig's token is valid on the cluster until it expires, whatever happens to the grant in kubemg.

??? info "Why a scoped user is not answered by filtering a cluster-wide list"
    Listing everything and discarding rows outside the grant would still leak the names of the other namespaces. Reading the granted namespaces one at a time never issues a cluster-wide list.
