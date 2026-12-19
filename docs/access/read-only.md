# Read-only access

Let an AI assistant, a script or a colleague at your keyboard look at a cluster without being able to change it. This page is about what runs `kubectl` as you; an assistant connected [to kubemg itself](assistants.md) can only read in the first place. There are two ways, and they protect from different things:

| | A read-only credential | Read-only mode |
| --- | --- | --- |
| What it lowers | One kubeconfig, or one command | **Everything you hold**: kubectl, every kubeconfig you already have, the console, the browser shell |
| How long | As long as the credential lives | 1, 4 or 8 hours, or until you turn it off |
| Where | One cluster | Production clusters, or all of them |
| What it is for | Handing an assistant the right file | Making sure nothing running as you can write for the next few hours |

!!! warning "A read-only credential stops accidents, not a determined process"
    The credential itself cannot be widened. But whatever runs on your laptop as you can unset a variable or pick another kubeconfig. When that matters, turn on **read-only mode** as well: it lowers the other kubeconfigs too.

## What a read is

Both do the same thing to a call. Your role on the cluster is lowered to `view`, whatever it was - administrator, `edit`, or a [just-in-time elevation](jit.md) that is still running - and your [team groups](model.md#team-groups) are left off the call. kubemg then refuses by itself, before the cluster is asked:

- everything that is not a `GET`, including a server-side dry run;
- `exec`, `attach`, `port-forward` and every `proxy` path, although they start as a `GET`;
- any read of a Secret, so also Helm releases, which are stored in Secrets.

`kubectl auth can-i VERB RESOURCE` still works. `kubectl auth can-i --list` does not.

Because the role is `view`, an administrator also stops seeing the cluster's RBAC objects. Nodes, node metrics, persistent volumes and storage classes stay readable for somebody who holds `cluster-admin` on the whole cluster, once its agent package is [re-applied and confirmed](../clusters/agent.md#the-read-only-group). Before that they are hidden too. Nobody sees more in read-only than they do without it.

The refusal says which of the two holds, until when, and who can end it:

```text
Error from server (Forbidden): Read-only mode is on for this account until 2026-12-19 18:00 UTC, and only the KubeMG console, in a browser, can end it early. KubeMG refused this call: DELETE is not a read.
```

## A read-only credential

**From the console.** Open the kubeconfig sheet on a cluster's page and choose **Access: Read-only**. The file's name and its context end in `-readonly`. After it is issued, the sheet shows the line that starts Claude Code on that file alone:

```bash
KUBECONFIG=./prod-eu-dana-readonly.kubeconfig claude
```

**From the command line.** `--read-only` adds a second context beside the one you work in, and leaves the current context alone:

```bash
kubemg update-kubeconfig prod-eu --read-only
kubectl --context kubemg.example.com/prod-eu-readonly get pods
```

**For every command an assistant runs.** With `KUBEMG_READ_ONLY=1` in its environment, `kubemg` asks for a read-only credential on any context it wrote. Claude Code takes it from the `env` block of its settings file, `~/.claude/settings.json`:

```json
{ "env": { "KUBEMG_READ_ONLY": "1" } }
```

An organisation can set the same for everybody with Claude Code's [server-managed settings](https://code.claude.com/docs/en/server-managed-settings). The variable does nothing to a context that does not run `kubemg`: a downloaded kubeconfig keeps whatever access it was issued with.

The credential register marks these rows **read-only**. Agent-mode clusters only: the credential of a direct-mode cluster is a token the cluster mints, so nothing could hold it to reading, and the choice is not offered there.

A server older than this feature does not know the request and would answer with a full credential. `kubemg` refuses any answer that does not confirm it is read-only.

## Read-only mode

Open the card with your name, at the bottom of the sidebar, and choose **Read-only mode**. Choose for how long and which clusters, and **Turn on**. From a terminal:

```bash
kubemg readonly --for 4h                        # production clusters
kubemg readonly --for 8h --clusters all
kubemg readonly --until-turned-off
```

It takes effect at the next call, on every path, including kubeconfigs issued long before. While it is on, the top bar says **Read-only until 18:00** on every page.

*Production* is a cluster's environment as it was registered. While the mode covers a production cluster you cannot change that cluster's environment, since that would lift the mode from it.

**Turning it on asks for nothing. Ending it early does.** Click the notice in the top bar and choose **End now**: it needs a console session in a browser and, if your account has a [second factor](mfa.md), a current code or your security key. There is no command that ends it, because an assistant holding your terminal would have that command too. Running `kubemg readonly` again can make it last longer or cover more clusters; an earlier end or fewer clusters is refused, from the console as well.

!!! note "Sessions that are already open stay open"
    A terminal, a port-forward or a browser shell opened before the mode was turned on is not interrupted. kubemg says how many there are; close them yourself. The count covers the kubemg server that answered.

## What neither of them covers

- **A credential that does not pass through kubemg** - a cloud provider's own kubeconfig, a ServiceAccount token.
- **A token already issued for a direct-mode cluster.** It goes straight to the cluster and works until it expires. While the mode is on, a new one is refused.
- **kubemg's own settings pages.** An administrator in read-only mode can still manage users, grants and settings in the console. The command line cannot reach those pages.
- **Machine accounts.** Give the account a `view` grant instead; see [Machine accounts](machine-accounts.md).

## In the audit trail

| Verb | When |
| --- | --- |
| `read-only-on` | The mode was turned on or extended, or a request to shorten it was refused. The clusters and the end are in the record's path |
| `read-only-off` | It was ended early in the console. A mode that runs out leaves no record: its end is in the record that turned it on |

Both are kept whatever the [verb selection](../audit/trail.md#selective-audit-audit_verbs) says, and can be used in [alarm rules](../audit/alarms.md). Each refused call is recorded like any other refusal, with the reason.
