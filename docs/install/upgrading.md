# Upgrading

This page covers upgrading the management plane and its agents: pinning versions, when agents must re-apply their manifests, per-release notes, rollback, and the two special cases (0.11.0 and a git checkout). Start with the first sections, then jump to the release you are crossing.

## Version pinning

Pin an explicit tag rather than tracking `latest`, in three places:

| Image | Set with | Read when |
|---|---|---|
| Management plane (`ghcr.io/kubemg/kubemg:0.17.1`) | `KUBEMG_IMAGE`/`KUBEMG_VERSION` in Compose, or the Deployment's `image:` in Kubernetes | The server starts |
| Agent (`ghcr.io/kubemg/kubemg-agent:0.17.1`) | `KUBEMG_AGENT_IMAGE` | A package is rendered. Changing it affects *future* installs, not agents already running. |
| Browser shell (`ghcr.io/kubemg/kubemg-shell:0.17.1`) | `KUBEMG_SHELL_IMAGE` | A shell is *started*. Changing it affects the next shell, not one already open. |

All three are published as multi-arch (amd64 and arm64) images on a `v*` tag, after a vulnerability scan gate.

## Upgrading the management plane

```bash
# Docker Compose
docker compose pull
docker compose up -d

# Kubernetes
kubectl set image deployment/kubemg kubemg=ghcr.io/kubemg/kubemg:<new-version> -n kubemg
```

Schema migrations run automatically at boot. There is no separate migration step. See [Database](database.md) if a DBA wants to review the reference DDL first.

The old server stops in order: it finishes the requests it is answering, ends open sessions and log streams, then writes out the audit records it still holds. That takes a few seconds, and at most 21 when the database or a forwarder does not answer. `docker stop` kills after 10 by default, so set `stop_grace_period: 30s` if you want it to wait that long.

**Keep the certificate across the upgrade.** Every installed agent has the certificate pinned, and a fresh one is refused by all of them. A minted pair is also kept in the database ([TLS](tls.md#the-minted-certificate-is-kept-in-the-database-too)); an install upgraded from a version that kept it only on disk copies it in on the first boot, so keep the volume for that boot.

## Agent and server version compatibility

Agent and server must agree on a tunnel protocol version exactly. The server **refuses a handshake at any other version**, so a mismatched agent fails to connect entirely rather than half working.

- A protocol bump is a breaking change and is flagged in the release notes. The last one added the streaming frames behind `watch`, `logs -f`, `exec` and `port-forward`.
- Since 0.15.0, a new tunnel feature is **negotiated** in the handshake instead of bumping the version. Each side names what it supports, and a side that names nothing gets the previous behaviour. Agent and server can then be upgraded in either order.
- An agent much older than the server may need upgrading before it can reconnect. Check the release notes when crossing more than a couple of minor versions.
- The fix is upgrading the agent: re-apply the install package rendered by the *upgraded* server (or update `KUBEMG_AGENT_IMAGE` and re-apply). It is not a config change.

## When agents must re-apply their manifests

The agent's Kubernetes manifests (ClusterRoles and bindings) can gain permissions between releases with no protocol change. Until an existing install **re-applies its manifests**, the symptom is silent and specific: one feature fails with the cluster's own `403` while the tunnel stays up.

| Release | What the manifests gained | Symptom without a re-apply |
|---|---|---|
| CRD discovery | CRD discovery and custom-resource read/write RBAC | Discovery answers `403`; Explore shows no custom resources |
| 0.8.1 | Browser shell Role, bound to the `kubemg:shell-runner` user, in the agent namespace only | Opening a shell fails with `403` at pod creation |
| 0.8.3 | `get` on `pods/exec` (exec opens as a GET over a WebSocket) | The shell pod starts, then `403` while writing its kubeconfig |
| 0.11.0 | **Narrowed** impersonation: only the four `kubemg:` groups, no ServiceAccount | Nothing breaks, but the agent keeps a wider grant than needed. Re-apply anyway. |
| Alarms on an object | `kubemg-custom-resource-view`/`-edit` gain `monitoring.coreos.com/prometheusrules` (that resource only) | Creating an [alarm](../observability/alerts.md) fails with `403`; a drawer's alarm list says it cannot read them |
| 0.18.0 | `kubemg-pod-resize`: `pods/resize` for an `edit` grant | [Resizing a pod](../clusters/actions.md#resizing-a-pod-without-restarting-it) fails with `403` for anyone below `cluster-admin` |
| 0.18.0 | `kubemg:readonly`: nodes and storage for an administrator in read-only. Confirm the re-apply on the **Agent install** sheet | [Read-only access](../access/read-only.md) works, but shows no nodes, persistent volumes or storage classes |

Re-applying is the same command as installing. Open the cluster's dashboard and choose **Agent install** (admin-only, agent-mode clusters). It re-renders the package from the stored registration token against current settings, so it carries the new agent image too, and mints a **single-use** download URL: the first fetch of either form spends it, and an unused one expires after 15 minutes.

```bash
# Kustomize form: fetch and extract first (Kustomize accepts only local paths and Git specs)
curl -sfL https://your-kubemg/install/<download-ticket>/kustomize.tar.gz | tar -xz
kubectl apply -k kubemg-agent

# or the flat manifest, the one-liner the console shows first
kubectl apply -f https://your-kubemg/install/<download-ticket>/agent.yaml
```

If you manage the manifests yourself, diff the agent's `rbac.yaml` (`deploy/kustomize/base/`) at the new version against what is applied. The cluster detail page and the wizard's last step show whether an attached cluster's RBAC is current.

## Upgrade notes by release

A release that asks something beyond pulling the image is listed here.

- **0.11.0**, from 0.10.x: [read the section below](#upgrading-to-0110) before you pull.
- **0.11.1**, from 0.11.0: nothing beyond the pull, no re-apply. It adds the pod [Debug action](../clusters/terminals-and-logs.md#debugging-a-pod-with-no-shell), whose container runs `busybox:1.36` by default. An air-gapped install should mirror an image with a shell and point `debug_image` at it.
- **0.12.0**, from 0.11.x: no schema step, but:
    - **Re-apply every agent's install package.** An older agent silently drops `kubectl exec -i` stdin past 4 KiB and truncates `kubectl cp` into a pod. The protocol is unchanged, so old agents stay attached until you do.
    - **Run exactly one replica.** An agent's tunnel lives in the memory of the replica it reached; a second replica answers `503` for the other's clusters. Scale to one and use `strategy: Recreate`.
    - **Keep the TLS volume for the first boot** ([TLS](tls.md#the-minted-certificate-is-kept-in-the-database-too)).

    It also adds the [Helm chart](kubernetes.md) and an image pull secret for an authenticated mirror ([Air-gapped installs](air-gapped.md)); the secret reaches an agent through the same re-apply.
- **0.13.0**, from 0.12.x: no schema step (new columns are added at boot) and the agent binary is unchanged. **Re-apply every agent's install package** if anyone will create [alarms](../observability/alerts.md) (see [above](#when-agents-must-re-apply-their-manifests)). It also adds Alertmanager as a third datasource kind (*alerts*), Okta as an identity provider type, and the namespace block on Explore's workload lists. None needs anything at upgrade time.
- **0.14.0**: tagged but never published. Its browser shell image failed the release scan, so it has no release page, no Helm chart and no `kubemg-shell:0.14.0`. Its server and agent images exist, but a 0.14.0 server cannot start a browser shell. **Install 0.14.1 instead.**
- **0.14.1**, from 0.13.x: no schema step, no new setting, and the agent's roles are unchanged.
    - **Re-apply every agent's install package** when convenient. The agent binary is rebuilt on Go 1.26.9 for the `net/http` fixes (GO-2026-6610 to 6617), and an agent keeps its old image until it is re-applied. Nothing stops working in the meantime.
    - **A git checkout rebuilds its backend image with `--pull`** ([below](#the-backend-will-not-start-after-a-pull)), because the server now needs Go 1.26.9.
    - **The browser shell's kubectl is compiled by kubemg** from the Kubernetes v1.37.1 source release, on Go 1.26.9 and `golang.org/x/net` v0.60.0, because the upstream binary still carries the `net/http` findings. It reports `v1.37.1` and behaves as that release does. An air-gapped site that builds the shell image itself now needs Go module access, or a module proxy, at build time.

    It also adds the [capacity heatmap](../clusters/capacity.md#heatmap), with placement, QoS and the pods using more than they reserved, and a notice before a write to an object [something else manages](../clusters/actions.md#something-else-manages-the-object). The list of pods using more than they reserved reads `pods.metrics.k8s.io`, which a metrics-server install grants to the built-in `view` role. Where a cluster refuses it, the page says so and shows everything else.

    The user guide was reorganised: the upgrading pages are now this one page, and the first-cluster pages are one [Quickstart](../getting-started/quickstart.md). A link into a removed page still works on the 0.13.0 docs.
- **0.14.2**, from 0.14.1: no schema step, the agent's roles and the tunnel protocol are unchanged.
    - **Behind an ingress or a load balancer, set [`KUBEMG_TRUSTED_PROXIES`](environment.md#client-addresses-behind-a-proxy)** (Helm: `trustedProxies`) to its address range. `X-Forwarded-For` is no longer believed from every peer, so until the proxy is named the audit trail's `source_addr` and an account's last sign-in address record the proxy, and every caller shares one address for the new sign-in limit.
    - **Repeated failed passwords are [slowed down](../access/users-and-groups.md#repeated-failed-passwords-are-slowed-down)**: a locked sign-in answers `429` with `Retry-After`. Nothing to configure, and every lock runs out on its own.
    - **Alarm channel headers are a credential now.** With `KUBEMG_SECRET_KEY` set they are encrypted in place at the first boot, and `GET /api/v1/alarms/channels` returns `header_names` instead of `headers`. A script that read the header values back must stop doing so. Rolling back to 0.14.1 after that boot leaves those channels with headers 0.14.1 cannot read: re-enter them there.
    - **Re-apply every agent's install package** when convenient. The server, agent and shell images moved to the `distroless/static-debian13` base. Nothing stops working in the meantime.
- **0.15.0**, from 0.14.x: no manual schema step (the cluster rates table is created at boot), the agent's roles are unchanged and the tunnel protocol version is the same, so 0.14.x agents stay attached.
    - **Re-apply every agent's install package** when convenient. A 0.15.0 agent sends large responses in parts behind interactive traffic, runs at most 16 proxied calls at once and keeps its heap under its own memory limit. A 0.14.x agent keeps working without any of that: the server [negotiates](#agent-and-server-version-compatibility) it and falls back.
    - **On Kubernetes, give the server a memory limit** (Helm: `resources.limits.memory`, set by default). The chart now passes it as [`KUBEMG_MEMORY_LIMIT_BYTES`](environment.md), and the server keeps its heap under 80% of it. With no limit, nothing changes.
    - **Cost & waste** is a new cluster page, under the sidebar's new collapsed **Insights** section with Capacity and the other report pages. Its over-requested workloads need a [metrics datasource](../observability/datasources.md); the rest needs nothing. Money appears only after an administrator [sets the cluster's rates](../clusters/waste.md#rates).
    - **Machine accounts** were listed as empty in the console since 0.10.0, so a cluster granted from an account's sheet seemed not to land. Nothing needs to be redone: grants made then are in place.
- **0.16.0**, from 0.15.x: no manual schema step (the second-factor and CLI tables are created at boot). The agent binary, its roles and the tunnel protocol are unchanged, so **no re-apply is needed**: a 0.15.0 agent stays attached.
    - **[Two-factor authentication](../access/mfa.md)** is new, for local and LDAP accounts, with an authenticator app or a security key. It is **off until you turn it on**: [`mfa_enforcement`](../reference/settings.md#mfa_enforcement) starts at `off`, and nobody is asked for a code until they set one up themselves. Requiring it applies at each account's next sign-in; sessions already open run to their expiry. Before requiring it of administrators, know the break-glass, [`KUBEMG_MFA_RESET_USERNAME`](environment.md), and unset it again once it has been used.
    - **A security key works only at the [public URL](../reference/settings.md#public_url)'s own address**, which must be https with a hostname (not an IP address). [Where a security key works](../access/mfa.md#where-a-security-key-works) says what the profile shows when it is not.
    - **The [`kubemg` command line](../access/cli.md)** is new: kubectl access to agent-mode clusters through a console sign-in, with fifteen-minute credentials and no kubeconfig file. The server image now carries the CLI for every platform, so an air-gapped site serves it itself. Nothing changes for anyone who does not use it. [`kubeconfig_issuance: cli_only`](../access/cli.md#withholding-kubeconfig-files) withholds agent-mode kubeconfig files once it is the only way you want, and is not the default.
    - **Behind an ingress or a load balancer, check [`KUBEMG_TRUSTED_PROXIES`](environment.md#client-addresses-behind-a-proxy)** if you have not since 0.14.2: the CLI's approval page warns when a sign-in came from another address, and that comparison needs the caller's real address.
- **0.17.0**, from 0.16.x: no manual schema step (the new audit columns, the relay and reminder tables are created at boot). The agent's roles and the tunnel protocol are unchanged, so a 0.16.0 agent stays attached.
    - **Re-apply every agent's install package** when convenient. The agent binary is rebuilt on Go 1.26.10 for GO-2026-6809, and now says so when it stops under an open session. Nothing stops working in the meantime: the server alone makes a `kubectl exec` the tunnel ended exit non-zero.
    - **Calls into a cluster are [paced](../reference/settings.md#proxy_rate_limit_per_second-and-proxy_rate_limit_burst)** per account and cluster, on by default at 50 per second with bursts of 300, kubectl's own numbers. A script or controller driving harder than that through kubemg now waits, then gets `429` with `Retry-After`. Raise the limit in **Settings → General** if that is intended; it cannot be turned off.
    - **The audit trail records kubemg's [own refusals](../audit/trail.md#refusals-kubemg-makes-itself)** (a namespace outside the grant, a cluster-wide read for a scoped grant, a throttled call), and every record names its object. The API and the forwarder gain `name` and `refused_by`; the CSV export gains a `name` column after `resource` and `refused_by` as the last one, so a script reading the export by column position must be checked.
    - **Alarm channel webhook URLs are a credential now.** With `KUBEMG_SECRET_KEY` set they are encrypted in place at the first boot, and `GET /api/v1/alarms/channels` returns `url_masked` instead of `url`. A script that read the URL back must stop doing so. Rolling back to 0.16.0 after that boot leaves those channels with a URL 0.16.0 cannot read: re-enter it there.
    - **`KUBEMG_SECRET_KEY` can be [rotated](database.md#rotating-the-key)** with `KUBEMG_SECRET_KEY_PREVIOUS` (Helm: `secrets.secretKeyPrevious`). Remove the previous key once the rotating boot has finished; Settings → Deployment warns until you do.
    - **[Password expiry](../access/password-expiry.md)** is new and **off until you set** `password_max_age_days`. Existing accounts count from the upgrade, not from their creation, so turning it on never finds every old password already expired. Reminder mail needs a relay under **Settings → Email**.
    - **A `KUBEMG_METRICS_ADDR` on the API's own port now refuses to boot**, naming both variables, instead of the API failing with "address already in use". A metrics address that is not loopback logs one warning; see [In a container](metrics.md#in-a-container).
    - **[GitOps sync state](../clusters/gitops.md)** is a new cluster page, read from Argo CD and Flux with no agent re-apply. Its live/desired diff needs a new *gitops* datasource with an Argo CD account token, its link into Argo CD needs the cluster's `argocd` console row, and drift can raise an alarm. None is needed for the page itself.
    - **A git checkout rebuilds its backend image with `--pull`** ([below](#the-backend-will-not-start-after-a-pull)), because the server now needs Go 1.26.10.
- **0.17.1**, from 0.17.0: a security release, with no schema step, no new setting, and the tunnel protocol, the agent binary and the agent's roles unchanged. No agent re-apply. Upgrade every 0.17.0 install; the points below are what an existing setup may notice.
    - **A grant below cluster-admin no longer reaches the agent's own namespace** (`kubemg-system` by default), and kubectl's cluster-wide Secret list (`kubectl get secrets -A`) is refused below cluster-admin; read Secrets one namespace at a time. The console's Secret list is unaffected, since it shows key names only. See [The agent's namespace is kubemg's, not a tenant's](../introduction/security-model.md#the-agents-namespace-is-kubemgs-not-a-tenants).
    - **Check the agent namespace setting** if an agent was moved by hand: the namespaces guarded are the one in **Settings → Agent**, `KUBEMG_AGENT_NAMESPACE` and `kubemg-system`, and the agent does not report its own.
    - **The browser shell starts only in a pod exactly as kubemg renders it.** A service mesh that injects sidecars into the agent's namespace now makes the shell refuse, naming why. Exclude that namespace from injection.
    - **A proxied path kubemg and the API server could read differently is refused** (`403`, `refused_by: kubemg`): a percent-escaped character, a `.` or `..` or empty segment, a `#`, or an encoded `?`. kubectl never sends one; a script building API paths with `%2F` must stop. Discovery stays open to a namespace-scoped grant for reading only. See [Where namespace scope is enforced](../access/model.md#where-namespace-scope-is-enforced).
    - **Every namespace a grant, a JIT request or an SSO mapping names must be a Kubernetes namespace name.** A new one is refused with `400`. An existing grant that names anything else stops that account's metrics and log reads with a message asking an administrator to correct it, so review grants after the upgrade if any were written by hand or by script.
    - **Administrator routes read the role from the account on every call**, not from the session. An administrator demoted or disabled loses the admin pages at once rather than when their session expires.
    - **An identity provider a super admin signs in through** can be changed or removed only by a super admin ([Single sign-on](../access/sso.md#setting-one-up)).
    - **Log search for a namespace-scoped grant matches namespace, pod and container names exactly** (VictoriaLogs), so a search that used to return lines from a namespace whose name merely contained the granted one no longer does.
- **0.17.2**, from 0.17.1: no manual schema step (one column, `users.slack_user_id`, is added at boot). The tunnel protocol and the agent's roles are unchanged, so a 0.17.1 agent stays attached. Most of it closes findings from a review of 0.17.1; the points below are what an existing setup may notice.
    - **Link every JIT approver's Slack account.** A Slack button click is now decided only as the account linked to the clicker's Slack member ID, set under **Admin → Users →** the person **→ Identity → Link Slack account**. The Slack handle is no longer matched against usernames, so an unlinked approver's buttons are refused (`403`) until the link is made. The console link in the message keeps working. See [The chat callback](../access/jit.md#the-chat-callback).
    - **Re-apply every agent's install package** when convenient. The agent binary is rebuilt on Go 1.26.11 for GO-2026-6859, and it relays the cluster's own refusal of a `kubectl exec` or `attach` (`403` with the cluster's reason, where an older agent gives `502`). It also honours `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` for its tunnel, which it ignored before: an agent whose Deployment already carries `HTTPS_PROXY` dialled kubemg directly until now and goes through that proxy after the re-apply, so add kubemg's host to `NO_PROXY` if it is reachable only directly ([Environment variables](../clusters/agent.md#environment-variables)). Nothing stops working in the meantime.
    - **The server's database pool is capped**: at most 25 open and 10 idle connections, each retired after 30 minutes, where there was no cap before. Set with [`DB_MAX_OPEN_CONNS`, `DB_MAX_IDLE_CONNS` and `DB_CONN_MAX_LIFETIME`](environment.md) (Helm: `database.pool.*`); keep the server's open connections plus anything else that connects under PostgreSQL's `max_connections` ([Connection pool](database.md#connection-pool)).
    - **A SAML sign-in must answer the request kubemg sent.** An IdP-initiated sign-in (a tile in the IdP's portal) is refused, and so is an assertion whose `InResponseTo` names no request or another one. Start the sign-in from the kubemg sign-in page. Every SSO callback is also bound to the browser tab that started it, so a sign-in link sent on to someone else no longer signs them in. See [Single sign-on](../access/sso.md#troubleshooting).
    - **A stored credential follows only its own address.** Editing a datasource, a Helm repository or an alarm channel to another scheme, host or port now needs its credential typed again; until then the save or **Test** is refused with `400` before anything is dialled. Helm basic auth is sent to the repository's own origin only, so a chart archive its index lists on another host is fetched without it. A `user:password@` in a datasource or repository URL is refused at save; one stored before keeps working, and the login is no longer shown in any response.
    - **An administrator's own password changes only through Change password**, with the current one. `PUT /api/v1/users/:id` refuses it (`403`), so a script that set an administrator's own password there must use `POST /api/v1/auth/password`. The setup wizard's first step is the one exception.
    - **Routes answered before sign-in read at most 1 MiB, within 30 seconds**: sign-in, the second-factor steps, the CLI device flow, SSO, setup state and the JIT chat callback.
    - **API guardrail rules are also matched against the call's canonical forms** (no trailing slash, query sorted, values encoded and decoded). This only adds matches, so a rule written for one spelling may now also catch a call it missed before.
    - **The console signs out only when the session is gone**, not on every `401` (a wrong current password or a cluster's own refusal no longer ends it). The browser shell closes when the person who opened it signs out, rather than passing to the next person to sign in.
    - **A git checkout rebuilds its backend image with `--pull`** ([below](#the-backend-will-not-start-after-a-pull)), because the server now needs Go 1.26.11.
- **0.17.3**, from 0.17.2: a dependency security release, with no schema step, no new setting, and the tunnel protocol and the agent's roles unchanged, so a 0.17.2 agent stays attached.
    - **Re-apply every agent's install package** when convenient. The agent moves to a `gorilla/websocket` build that draws the WebSocket mask key from a cryptographic source (GO-2026-6278); an agent keeps its old image until it is re-applied, and nothing stops working in the meantime.
    - The server moves to `gosaml2` v0.12.0 and `goxmldsig` v1.6.1 (CVE-2026-128073, a panic while decrypting an encrypted assertion). kubemg does not configure an assertion decryption key, so the affected path was not reachable; the bump clears the finding from image scanners.
- **0.17.4**, from 0.17.3: a security and bug-fix release, with no schema step and the tunnel protocol and the agent's roles unchanged, so a 0.17.3 agent stays attached and re-applying it is optional.
    - **Keystrokes are no longer recorded by default.** `KUBEMG_SESSION_RECORDING_INPUT` now defaults to `false`: a recording keeps what the container printed, which already echoes ordinary typing, and no longer stores what a prompt refused to echo, such as a password or a pasted token. An install that sets the variable keeps its value, and recordings made before keep the input they captured. Set it to `true` only where keystroke forensics outweigh storing those ([Session recording](../audit/session-recording.md#keystroke-capture)).
    - **Helm releases and large Secrets or ConfigMaps lists load in the console.** A list page the agent refused for its size (8 MiB) is now asked for again in smaller pages instead of failing the whole view, and Secrets, ConfigMaps and Helm release records are read in smaller pages from the start.
    - **A webhook that does not answer no longer delays other alarm channels.** Each channel delivers from its own queue, so a dead endpoint holds only its own alarms, still in order.
    - The console moves to `react-router` 8.5.3 (CVE-2026-139995, CVE-2026-139996, CVE-2026-139998).

An install that runs from a clone of the repository has one more thing to get right: see [Upgrading a git checkout](#upgrading-a-git-checkout).

## Rollback

Migrations only add tables and columns, never drop or rename, so a database migrated forward is still a valid schema for an older version. Rolling back the image is safe: pin the previous tag and run `docker compose pull && docker compose up -d`.

A rollback does **not** undo:

- **A protocol bump.** Agents already re-applied against the newer version fail to handshake with the older server until re-applied against it.
- **Data written under a newer schema's meaning.** Test an upgrade against a restored copy of production first.

## Documentation versioning

This manual is versioned against release tags. An install running `0.17.1` matches the `0.17.1` docs; check the version selector.

## Upgrading to 0.11.0

0.11.0 is a security release, from 0.10.x. Three changes alter what an existing install does, so this section goes in order: before you pull, the upgrade, what to re-apply, how to verify.

| Change | What you do |
|---|---|
| Every account reaches the cluster as `kubemg:u:<username>` | Rebind any RoleBinding you wrote against a bare kubemg username. Before the upgrade. |
| Usernames containing `:` are refused | Nothing. Existing ones keep working and are listed at boot. |
| Old install URLs answer `410 Gone` | Replace stored install URLs in runbooks or automation. Rotate the token if one leaked. |
| The agent's manifests changed | Re-apply on every agent-mode cluster. Each agent restarts once. |
| Credentials can be encrypted at rest | Optional. Back up the database first, then set `KUBEMG_SECRET_KEY`. |
| Three schema changes | Nothing. Applied at first boot. |

### 1. Before you pull

**Back up the database.** Everything here rolls back cleanly except the encryption in step 4. See [Database](database.md).

**Find bindings to bare kubemg usernames.** Accounts are now impersonated as `kubemg:u:<username>`, so `ada` becomes `kubemg:u:ada` in the API server's audit log, in `kubectl auth can-i --as`, and in the **Impersonated as** field of kubemg's trail. This closes a privilege escalation (see [Why the username is prefixed](../access/model.md#why-the-username-is-prefixed)). On each cluster, list bindings whose subject is a user:

```bash
kubectl get rolebindings,clusterrolebindings -A -o json \
  | jq -r '.items[] | select(any(.subjects[]?; .kind=="User"))
           | "\(.metadata.namespace // "-")\t\(.metadata.name)\t\([.subjects[] | select(.kind=="User") | .name] | join(","))"'
```

A subject such as `kind: User, name: ada` stops matching after the upgrade. Add `kubemg:u:ada` beside it now and remove the old name afterwards. Bindings to the `kubemg:` groups and kubemg's fixed identities (`kubemg:alarm-watcher`, `kubemg:event-watcher`, `kubemg:shell-runner`) are unaffected.

**Find stored install URLs.** Old URLs carried the cluster's registration token (`/install/kmg_.../agent.yaml`). They now carry a **single-use download ticket** ([What the install command fetches](../clusters/agent.md#what-the-install-command-fetches)) and every old URL answers `410 Gone`. Check runbooks, CI jobs, GitOps bootstrap scripts and wikis, and use a fresh URL from **Agent install**.

**Update audit and SIEM rules** that match `impersonate_user` against a bare username. Old records keep the bare name; new ones carry the prefix.

### 2. Upgrade the management plane

Pin `0.11.0` and pull as in [Upgrading the management plane](#upgrading-the-management-plane):

```bash
# Docker Compose (KUBEMG_IMAGE=ghcr.io/kubemg/kubemg:0.11.0 in .env)
docker compose pull
docker compose up -d
```

First boot applies three schema changes: it widens the recorded impersonated identity to 190 characters, adds a table for install tickets, and adds a lookup column for agent tokens. Attached agents stay attached; the upgrade does not change their tokens.

### 3. Re-apply the agent manifests

On every agent-mode cluster, open the dashboard, choose **Agent install** and run the command ([above](#when-agents-must-re-apply-their-manifests)). The re-apply:

- **Narrows the impersonation grant** to kubemg's four `kubemg:` groups and no ServiceAccount. Skipping it breaks nothing but leaves the wider grant.
- **Restarts the agent pod once.** The pod template now carries a fingerprint of the agent Secret so a package applied after a token rotation restarts the agent. The tunnel is down for those seconds.
- **Records `agent-displaced` once per cluster** in the trail. Expected here; see [When a connection displaces the agent](../clusters/agent.md#when-a-connection-displaces-the-agent).

**If an old install URL may have been copied somewhere you do not control**, its token is still valid. On the cluster's dashboard choose **Rotate agent token**, then apply the package the console shows. The agent is down between the two steps ([Rotating the registration token](../clusters/agent.md#rotating-the-registration-token)).

### 4. Optional: encrypt credentials at rest

kubemg can encrypt the credentials it stores: its signing key, agent registration tokens, direct-mode ServiceAccount tokens, datasource, Helm repository and alarm credentials, the OIDC client secret and the LDAP bind password. Nothing changes until you set `KUBEMG_SECRET_KEY`; until then the server warns at every boot and the posture page flags it.

1. Generate a key with `openssl rand -base64 32`. Store it **separately** from the database backup.
2. Set `KUBEMG_SECRET_KEY` and restart. The first boot encrypts everything in place.
3. Nothing else changes: agents reconnect with the same tokens, and sessions and kubeconfigs stay valid.

**From here on the key is as important as the database.** A server with a different key, or none, over an encrypted database refuses to boot. **Rolling back to 0.10.x after setting the key does not work**; the way back is the step 1 backup ([Database](database.md#credentials-encrypted-at-rest)).

### 5. Check that it worked

- The console footer reads `kubemg 0.11.0`.
- Every agent-mode cluster shows its agent attached after the re-apply.
- After one call through the console or a kubeconfig, the audit trail's **Impersonated as** reads `kubemg:u:<your username>`.
- The server log has no `accounts carry a username new accounts may no longer take` line. If it lists accounts, they contain `:`; they keep working and can be renamed in the user editor. A federated user with such a name who has never signed in is refused at first sign-in.
- If you enabled encryption: the posture page no longer flags the secret key.
- An old `/install/kmg_...` URL returns `410`.

### Rolling back from 0.11.0

Without `KUBEMG_SECRET_KEY` set, pin `0.10.0` again and pull; the schema changes only add. After a rollback the cluster sees bare usernames again, so keep both subjects in any rebound RoleBinding until you are sure. An agent re-applied from 0.11.0 keeps its narrowed grant and keeps working. With the key set, restore the database from the step 1 backup.

## Upgrading a git checkout

This section is for an install that runs from a clone of the repository (`git clone`, then `make up` or `docker compose up` at the repository root), which is the **dev stack** the [Quickstart](../getting-started/quickstart.md) uses. It is fine for evaluating, not for production. To move to a production install, see [Moving to the image-based install](#moving-to-the-image-based-install).

### The dev stack's signing key is public

The root `docker-compose.yml` sets `JWT_SECRET=kubemg_dev_secret_change_me`, readable in the repository. That key signs every session and agent-mode kubeconfig, so anyone who knows it can mint a super-admin session and reach every agent-mode cluster. **If a dev-stack install is reachable by anyone you would not hand cluster-admin to, treat its sessions as compromised.** Set your own value now:

```bash
# in .env at the repository root (gitignored, survives every pull)
JWT_SECRET=$(openssl rand -base64 48)
```

Restart with `make up`. This signs everyone out and invalidates every issued **agent-mode kubeconfig**, so people download new ones. Machine-account tokens are stored, not signed, and keep working.

### "You have divergent branches and need to specify how to reconcile them"

`git pull` stops with this when the checkout's `master` has commits `origin/master` lacks. Either somebody committed on the install host (usually a port or env var edited into `docker-compose.yml`), or upstream history was rewritten and git counts every commit as yours.

Find commits whose content `origin/master` lacks (this compares changes, not ids):

```bash
git fetch origin
git cherry -v origin/master HEAD | grep '^+'
```

**No output**: nothing on the host is worth keeping. Keep a pointer and move to upstream:

```bash
git branch backup-before-upgrade
git reset --hard origin/master
```

**Some output**: these are real local changes. Configuration belongs in `.env` at the repository root, not in a commit; move it there, then reset as above. A genuine code change can be carried with `git pull --rebase`.

Do **not** answer the prompt with `git config pull.rebase true` before you know which case you are in. Rebasing rewritten history replays every upstream commit and ends in meaningless conflicts.

### The backend will not start after a pull

The dev stack builds its backend on the `golang:1.26-alpine` image Docker already has. When a release raises the Go version the server needs (0.14.1 needs 1.26.9), that cached image is too old, and the backend exits at start with:

```text
go: go.mod requires go >= 1.26.9 (running go 1.26.8; GOTOOLCHAIN=local)
```

Rebuild it on a fresh base, then start it again:

```bash
docker compose build --pull backend
docker compose up -d backend
```

Agents reconnect on their own within about half a minute.

### What a reset keeps

`git reset --hard` only rewrites tracked files. Untouched: `.env` (gitignored) and the Docker volumes `postgres-data` (users, grants, clusters, audit trail), `tls-certs` (the certificate every agent pinned) and `session-recordings`.

Bring the stack back with `make up` (or `docker compose up -d --build`) and follow the [release notes](#upgrade-notes-by-release).

### Moving to the image-based install

The production [Docker Compose](docker-compose.md) install builds nothing and has no git history to diverge. Carry these across unchanged:

| Carry over | Why |
|---|---|
| The database | Everything kubemg knows. |
| The certificate in `tls-certs` | Every installed agent pinned it. A new one is refused by all of them. |
| The public address (`KUBEMG_PUBLIC_URL` and the hosts the certificate names) | Agents dial it and issued kubeconfigs point at it. |
| `KUBEMG_SECRET_KEY` and `KUBEMG_SESSION_RECORDING_KEY`, if set | The database and recordings are encrypted under them. |

Do **not** carry the dev `JWT_SECRET` across; set a new one. With the dev stack at the repository root and the new install in `deploy/compose/` on the same host:

```bash
# 1. Stop kubemg but keep the database up, and dump it.
docker compose stop backend frontend
docker compose exec -T postgres pg_dump -U kubemg -Fc kubemg > kubemg.dump

# 2. Copy the certificate out of the dev stack's volume. The volume name is
#    prefixed with the clone's directory, e.g. kubemg_tls-certs.
docker volume ls | grep tls-certs
docker run --rm -v kubemg_tls-certs:/from -v "$PWD":/to alpine \
  sh -c 'mkdir -p /to/tls-backup && cp -a /from/. /to/tls-backup/'

# 3. Prepare deploy/compose/.env from .env.example: the same public URL and
#    TLS hosts, the same KUBEMG_SECRET_KEY / KUBEMG_SESSION_RECORDING_KEY,
#    a new JWT_SECRET, and KUBEMG_IMAGE pinned to the release.

# 4. Start only its database, restore into it, then seed the certificate
#    volume before kubemg first boots. Otherwise it mints a new certificate.
cd deploy/compose
docker compose up -d postgres
docker compose exec -T postgres pg_restore -U kubemg -d kubemg --clean --if-exists < ../../kubemg.dump
docker volume ls | grep tls-certs      # e.g. compose_tls-certs
docker run --rm -v compose_tls-certs:/to -v "$OLDPWD":/from alpine \
  sh -c 'cp -a /from/tls-backup/. /to/'

# 5. Start kubemg. The dev stack stays stopped; both would bind :8443.
docker compose up -d
```

Use the database user and name from your `.env` if you changed them. Copy `session-recordings` the same way if you need the replays. Then check:

- The server log does **not** say it generated a certificate. If it does, step 4's copy did not land and every agent will be refused. Stop and fix the volume; nothing is lost while the old one exists.
- Every agent-mode cluster shows its agent attached, with no re-apply.
- You can sign in with an existing account.

Keep the dev stack's volumes until the new install has run a while. They are the way back.

## Next

- [Database](database.md)
- [Production checklist](production-checklist.md)
- [The agent](../clusters/agent.md)
