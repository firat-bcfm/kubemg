# The agent

The agent is a small open-source program that runs in a managed cluster and holds an outbound tunnel to kubemg. This page covers what it is, how to install, upgrade, rotate and remove it, and what to check when it will not attach.

For the shortest path to a first attached cluster, see the [Quickstart](../getting-started/quickstart.md).

## What it does, and deliberately does not

The agent has one job: hold the tunnel and replay whatever arrives down it against the cluster's own API server.

- It makes **no authorization decisions**. kubemg decides who may do what and asserts that identity to the cluster, so the cluster's own RBAC stays the authority.
- It installs **no CRDs** and runs **no controllers**.
- It **caches no cluster state**.
- It opens **no port to the network**, only a health endpoint on `:8081` for the kubelet's probes.

The agent is licensed under Apache-2.0 (`agent/LICENSE`), unlike the AGPL server. It is the only component that runs inside a customer's cluster, so it can be read, built from source and vendored without the server's licence reaching your infrastructure.

## What the install command fetches

The wizard's step 3, and the cluster dashboard's **Agent install** afterwards, show one of two forms:

```bash
# Publicly trusted kubemg certificate
kubectl apply -f https://your-kubemg/install/<download-ticket>/agent.yaml

# Self-signed kubemg certificate
curl -sfLk https://your-kubemg/install/<download-ticket>/agent.yaml | kubectl apply -f -
```

`kubectl apply -f` cannot carry a kubemg session, so the URL carries a **single-use download ticket**. It is not the registration token.

- A fresh ticket is minted every time the package is rendered: each opening of **Agent install**, each pass through step 3, each **New URL** click. This never changes the registration token.
- The first download spends it, for either the flat manifest or the Kustomize archive. A second fetch answers `404`. If an apply fails after the download, click **New URL** and run the new command.
- An unused ticket expires after 15 minutes. The sheet says so under the command.
- [Rotating the token](#rotating-the-registration-token) withdraws every outstanding ticket.

The downloaded YAML still contains the registration token, so treat it like a credential. A URL that ends up in shell history or a chat log is dead after the install it was made for.

!!! warning "Old install URLs no longer work"
    URLs that carried the registration token itself (`/install/kmg_…/agent.yaml`) answer `410 Gone`, valid token or not. Installed agents are unaffected. If an old URL may have leaked, [rotate the token](#rotating-the-registration-token).

Two forms are available:

- `agent.yaml`: one fully rendered manifest for `kubectl apply -f`.
- `kustomize.tar.gz`: the same content as a Kustomize package, for operators who want the files on disk first. Kustomize cannot apply a remote archive, so fetch and extract it:

  ```bash
  curl -sfL https://your-kubemg/install/<download-ticket>/kustomize.tar.gz | tar -xz
  kubectl apply -k kubemg-agent
  ```

Both are rendered from the **current** settings, so a change to the public URL or agent image in **Settings → Agent** shows up in the next command with no redeploy.

<figure markdown>
  ![The agent install sheet](../assets/screenshots/agent-install-sheet.png)
  <figcaption>The install sheet on a registered cluster. The apply command carries a single-use download URL, never the registration token, which stays masked until asked for.</figcaption>
</figure>

## What lands in the cluster

```
namespace/kubemg-system
serviceaccount/kubemg-agent
secret/kubemg-agent
clusterrole/clusterrolebinding × several   (see below)
deployment/kubemg-agent
```

**Namespace**: `kubemg-system` by default (`KUBEMG_AGENT_NAMESPACE`, overridable in Settings).

**Secret** `kubemg-agent` holds three keys:

| Key | Content |
|---|---|
| `bastion-url` | kubemg's public URL |
| `cluster-token` | The registration token. It authenticates the tunnel and nothing else; removing the cluster in kubemg makes it useless at once. |
| `bastion-ca` | Empty when kubemg's certificate is publicly trusted. Otherwise the PEM the agent trusts **in addition to** its system roots. |

**Deployment** `kubemg-agent`: one replica with `strategy: Recreate` (kubemg keeps only the newest tunnel per cluster, so a second replica would be displaced on every reconnect). It runs non-root (user `65532`) with a read-only root filesystem, all capabilities dropped and the `RuntimeDefault` seccomp profile. Liveness (`/healthz`) reports the process; readiness (`/readyz`) reports the tunnel, so an agent that cannot reach kubemg shows as not ready in `kubectl get pods` too.

### Resource footprint

A static binary of about 7–10 MB with a single dependency (`gorilla/websocket`), shipped on a distroless non-root image. Requests are 50m CPU and 48Mi memory; limits are 1000m CPU and 256Mi. There are no CRDs, no controller and no volume.

??? info "Why the CPU limit is generous"
    The agent relays every byte of every stream (`exec`, `logs -f`, port-forward) in 32 KB chunks. Under a lower cap a dozen concurrent streams hit CPU throttling, and that shows up as latency in every shell on the cluster, not just the busy one.

### RBAC

| Object | What it grants | Bound to |
|---|---|---|
| `kubemg-agent-impersonator` | `impersonate` on users, and on the five groups `kubemg:view`, `kubemg:edit`, `kubemg:cluster-admin`, `kubemg:users`, `kubemg:readonly` plus `kubemg:g:<kubernetes-name>` for each [team](#team-groups) granted this cluster, by name; `get` on `/version` | the agent's ServiceAccount |
| `kubemg-view` → built-in `view` | read-only access | group `kubemg:view` |
| `kubemg-edit` → built-in `edit` | read/write, no RBAC or quota | group `kubemg:edit` |
| `kubemg-cluster-admin` → built-in `cluster-admin` | full control | group `kubemg:cluster-admin` |
| `kubemg-crd-discovery` | `get`/`list`/`watch` on `customresourcedefinitions` | group `kubemg:users` |
| `kubemg-custom-resource-view` | `get`/`list`/`watch` on Gateway API and the five Istio API groups | group `kubemg:users` |
| `kubemg-custom-resource-edit` | `create`/`update`/`patch`/`delete`/`deletecollection` on the same groups | group `kubemg:edit` |
| `kubemg-pod-resize` | `get`/`update`/`patch` on `pods/resize`, which the built-in `edit` role leaves out | group `kubemg:edit` |
| `kubemg-readonly` | `get`/`list`/`watch` on nodes, node metrics, persistent volumes and storage classes | group `kubemg:readonly`, see [below](#the-read-only-group) |
| `kubemg-users-discovery` → built-in `system:discovery` | lets `kubectl api-resources` resolve | group `kubemg:users` |

The agent holds almost nothing itself: its only privilege is to *impersonate*. What a caller may do is decided by these bindings and the cluster's own RBAC. Groups are named one by one, so the agent cannot claim `system:masters`, and ServiceAccounts are absent entirely. Users cannot be listed that way, so every account is impersonated as `kubemg:u:<username>`; see [Why the username is prefixed](../access/model.md#why-the-username-is-prefixed).

??? info "Why custom-resource access is enumerated, never wildcarded"
    The built-in `view`, `edit` and `cluster-admin` roles cover only the API groups Kubernetes ships. Without `kubemg-crd-discovery` Explore cannot read which CRDs exist, and without the custom-resource roles a `view` grant cannot read Gateway API or Istio objects. A wildcard `apiGroups: ["*"]` would include the core group, where Secrets live, and hand every user every secret. To let Explore browse another operator's CRDs (Strimzi, Debezium, an in-house CRD), add its API group to `kubemg-custom-resource-view` and `-edit` and re-apply.

### The read-only group

[Read-only access](../access/read-only.md) lowers a call to `view`, and `view` covers no nodes and no storage. For somebody whose own role is `cluster-admin` over the whole cluster, kubemg adds the group `kubemg:readonly`, so an investigation can still reach them. Nobody else is put in it: it never shows a person something they could not see without the limit.

An agent installed before the group existed must be re-applied once; the [upgrade page](../install/upgrading.md#when-agents-must-re-apply-their-manifests) says from which release. The steps are those for a team group below. Until **I re-applied this package** is clicked, kubemg leaves the group off and read-only access on that cluster shows no nodes. Everything else about it works. A confirmation that turns out to be wrong is withdrawn the same way too.

### Team groups

A kubemg group with a grant on this cluster is asserted to it as `kubemg:g:<kubernetes-name>` (see [Team groups](../access/model.md#team-groups)). RBAC's `resourceNames` has no prefix match, so the package kubemg renders for a cluster names each of its teams in `kubemg-agent-impersonator`, after the fixed groups. Nothing else in the package changes.

When a group gets its **first** grant on a cluster, that cluster's agent package must be re-applied:

1. Open **the cluster's dashboard → Agent install**. The **Kubernetes groups** section lists the groups this package allows and marks the new one as *waiting for the agent re-apply*.
2. Apply the package as usual. Updating a ClusterRole takes effect at once and does not restart the agent.
3. Click **I re-applied this package**. kubemg records the groups this package listed, writes an `agent-team-groups` audit record, and starts asserting them.

Until step 3, kubemg leaves the waiting group off every call to that cluster. The API server refuses the whole call when the agent impersonates a group its ClusterRole does not name, so sending it early would cut the team's members off the cluster, base role included. Members keep their role meanwhile. Each call made without the group lists it under *Team groups withheld* in its audit record. Confirm only after the apply succeeded. If a group is confirmed while the applied package does not name it (an older package re-applied afterwards, `deploy/kustomize/base`, or a GitOps copy committed before the group was added), the API server refuses the whole impersonation. kubemg recognises that one refusal and withdraws the group's confirmation on that cluster, so the team goes back to *waiting* and its members keep the base role instead of losing the cluster. It acts only on the API server's own structured refusal: a `Status` with reason `Forbidden`, whose details name the resource `groups` and one of the groups that call asserted. Words in a message are never enough, since a pod behind `pods/proxy` or an admission webhook can write any message. A call to a `proxy` subresource, or to any subresource (exec, attach, port-forward, log), relays another party's answer, so there the call is answered `403` with an explanation and the confirmation is left alone. A read (`GET`, `HEAD`) is made again at once with the base role, counted against the rate limit like any call. A write is not made again: the confirmation is withdrawn, the call is answered `403` naming the group, and the client sends it again. Every attempt has its own audit record, so the first one, which carried the team group, is on the trail. The withdrawal is audited as `agent-team-groups` by kubemg itself, with no user on the row, and raises the same alarm as a confirmation. Re-apply the package and confirm again to restore the team's access. The refusal is read from a JSON answer. A client that asks for the protobuf encoding (`Accept: application/vnd.kubernetes.protobuf`) gets the refusal as protobuf, which kubemg does not decode, so that call is refused and the confirmation stays until a JSON call (any `kubectl` default, or the console) withdraws it.

A Role bound to a team needs the verbs the call uses. kubemg opens `exec` and `attach` as a WebSocket handshake, which Kubernetes checks as `get` on `pods/exec` (or `pods/attach`) as well as `create`, so a Role that grants a team exec needs both verbs.

Removing a grant needs no re-apply. kubemg stops asserting the group at once, and a stale name in the ClusterRole lets the agent claim a group nothing binds. Removing the grant (or deleting the group) also clears its confirmation on that cluster, so a later grant waits for a re-apply confirmation again: kubemg cannot know whether a package applied in between still names it.

The agent cannot read its own ClusterRole, and it is not given the right to just so kubemg can check this. That is why the re-apply is confirmed by an administrator rather than detected.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `KUBEMG_BASTION_URL` | *(required)* | Public URL of the kubemg server |
| `KUBEMG_CLUSTER_TOKEN` | *(required)* | This cluster's registration token |
| `KUBEMG_KUBERNETES_URL` | `https://kubernetes.default.svc` | The cluster's own API server address |
| `KUBEMG_LISTEN_ADDR` | `:8081` | Health and readiness listener |
| `KUBEMG_INSECURE_SKIP_VERIFY` | `false` | Skip **API server** certificate verification; development only |
| `KUBEMG_BASTION_CA` | *(empty)* | PEM chain to trust for kubemg's own TLS; the manifest sets it when kubemg is self-signed or on an internal CA |
| `KUBEMG_BASTION_INSECURE_SKIP_VERIFY` | `false` | Skip **kubemg** certificate verification; development only, logs a warning |
| `KUBEMG_MAX_RESPONSE_BYTES` | *(unset: the server's ceiling)* | The agent's own cap on one API-server response, in bytes, from 8 MiB to 64 MiB. It can only **lower** what the server announces; it does not raise anything. Boot-time only. See [Large responses](#large-responses). A value outside the range stops the agent from starting |
| `KUBEMG_MEMORY_LIMIT_BYTES` | *(from `limits.memory`)* | The container's memory limit; the agent keeps its heap under 80% of it. The manifest fills it from the container's own limit, so raising the limit is the only change needed. A `GOMEMLIMIT` you set yourself wins |

`KUBEMG_KUBERNETES_URL`, `KUBEMG_LISTEN_ADDR` and `KUBEMG_INSECURE_SKIP_VERIFY` are also flags (`--kubernetes-url`, `--listen`, `--insecure-skip-verify`); a flag wins. To send the agent through a proxy, add the standard `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` variables to the Deployment's `env`.

## Large responses

The agent refuses to relay one response from the API server that is larger than 8 MiB, and the caller reads *response from the API server is too large to tunnel*. This is the `kubectl` and `helm` path: a client that asks for everything in one request does. `helm list` reads every release Secret in the namespace, and each is a whole chart, so a few revisions of a big chart pass 8 MiB. The console is not affected by this setting: it asks for its lists a page at a time, and a page the cluster answers with more than 8 MiB is asked for again at half the size.

Raise the ceiling on the **server**, once:

- Set [`KUBEMG_TUNNEL_MAX_RESPONSE_BYTES`](../install/environment.md) to the most one response may be, from 16 MiB to 64 MiB, for example `33554432` for 32 MiB (Helm: `agent.tunnelMaxResponseBytes`, in whole bytes). The server announces it to each agent when the agent connects, and the agent follows it, so nothing is set on the clusters and a GitOps-managed agent has no value to drift. An agent that restarted or reconnected has it at once; the ceiling is read when the server starts.

`KUBEMG_MAX_RESPONSE_BYTES` on an agent is the opposite control: that agent's own cap, which lowers the ceiling for that cluster and never raises it. Leave it unset unless one cluster should send less than the rest.

What it costs. The agent sends a large body in slices, so it does not hold the whole response, but a bigger ceiling lets one call keep the tunnel busy for longer. The **server** joins the slices in memory before it answers, so one response of 32 MiB holds 32 MiB. The most one tunnel may hold across responses in flight is 128 MiB whatever the ceiling, so at the highest ceiling that is two responses, and the others fail with an error instead of the server running out of memory. Give the server memory for a few such responses when you raise it. A body past the ceiling is still refused whole: half a list is never presented as all of one.

An older agent ignores the announcement and keeps its cap of 8 MiB. An older server announces nothing, so a newer agent stays at 8 MiB too.

## Upgrading the agent image

The image is set by `KUBEMG_AGENT_IMAGE` (default `ghcr.io/kubemg/kubemg-agent:0.17.4`), overridable in **Settings → Agent** without a restart. A change affects **future** install commands; a running agent keeps its image until you re-apply.

1. Set the new image.
2. Open **the cluster's dashboard → ⋯ → Agent install** (admin only, agent-mode clusters). It re-renders the package from the stored token against current settings and mints a new single-use URL, nothing else. It is offered whether or not the agent is attached, since a down tunnel is when you need it.
3. Apply it with `kubectl apply -f` (or `-k`). The old pod stops before the new one starts, so the tunnel drops and reconnects. That is normal.

A tunnel drop ends every session open through it: shells, `kubectl exec` and `attach`, `logs -f`, port-forwards. An `exec` or `attach` ended this way fails rather than looking finished - kubectl prints `error: kubemg lost the session before the command finished: …` and exits non-zero, and the console's terminals show the same line. A script can tell a command that finished from one whose tunnel went away by its exit code. Run it again once the agent has reconnected.

A node whose address changes (a new DHCP lease, a mobile link that failed over) loses its tunnel the same way. The agent notices within 45 seconds and redials a second or two later; an agent older than 0.18.0 can take two and a half minutes.

!!! danger "Re-apply after any kubemg upgrade that touches RBAC"
    When kubemg adds a ClusterRole the agent depends on (as it did for `kubemg-crd-discovery` and the custom-resource roles), existing installs **must re-apply their manifests**. Until then, CRD discovery answers 403 and Explore shows no custom resources, with no other symptom: the tunnel stays up and pods, services and nodes keep working. If custom-resource sections are unexpectedly empty, re-apply first.

## Rotating the registration token

The token is the agent's only credential: whoever presents it can hold the cluster's tunnel. Rotate it if it may have leaked (an old install URL in a log, a copied Secret, a departing administrator) or on a schedule.

Use **the cluster's dashboard → ⋯ → Rotate agent token** (admin only, agent-mode clusters; direct mode answers `409`). There is **no grace window**:

1. The new token replaces the old one, and every outstanding install URL stops working.
2. The attached agent is **disconnected immediately** (its log says `registration token rotated: re-apply the agent install package`) and reconnects with the old token are refused. On a multi-replica install, a tunnel held by another replica closes within 30 seconds.
3. The **Agent install** sheet opens with the new package. Every console session, `kubectl` call and browser shell on the cluster is down until you apply it:

   ```bash
   kubectl apply -f https://your-kubemg/install/<download-ticket>/agent.yaml
   ```

The rotation is audited as `agent-token-rotate`. Issued kubeconfigs are not affected, since they authenticate to kubemg, not to the agent.

## When a connection displaces the agent

A cluster has one tunnel and the newest connection wins. A rolling Deployment briefly runs two pods, and anybody else holding the token takes the tunnel the same way. So every takeover is recorded in the audit trail as **`agent-displaced`**, rollover or not:

| Field | What it says |
|---|---|
| Source address | Where the **new** connection came from |
| Path | The new agent's version and connection time, and the previous connection's address, version and connection time |
| Duration | How long the displaced connection had been up |

A rollover of your own Deployment usually comes from the same network, runs the same version and replaces a connection that was hours old. A new address, a different version, or a takeover seconds after a reconnect is worth a look. To be paged, create an [alarm rule](../audit/alarms.md) on the audit trail with the verb `agent-displaced`.

## How quickly a lost agent is noticed

An agent that leaves in an orderly way shows as disconnected at once. One that vanishes (a power cut, a network that went away) is noticed within **45 seconds** of its last answer, because kubemg pings every 20 seconds and waits for two missed answers. Until then the cluster still reads as healthy. The interval is not configurable today.

## Air-gapped / mirrored registries

The agent image is public at `ghcr.io/kubemg/kubemg-agent` (amd64 and arm64, no login needed). The **cluster**, not kubemg, must reach wherever it is pulled from. With no route to `ghcr.io`, mirror the image and point `KUBEMG_AGENT_IMAGE` at the mirror:

```dotenv
KUBEMG_AGENT_IMAGE=registry.internal/kubemg/kubemg-agent:0.17.4
```

If the mirror needs authentication, name a pull secret under **Admin → Settings → Agent → Image pull secret** (or `KUBEMG_AGENT_IMAGE_PULL_SECRET`). The manifest names it, and the install package's first step creates it from credentials in your shell; kubemg never holds them. For sites that receive images on physical media, `make save-images` writes every image an install needs into one `docker load` tarball. See [Air-gapped installs](../install/air-gapped.md).

To build the image yourself:

```bash
make agent-image AGENT_VERSION=0.17.4     # builds ghcr.io/kubemg/kubemg-agent:0.17.4 locally
make agent-image-check                    # proves the amd64+arm64 matrix builds
make agent-push AGENT_VERSION=0.17.4      # requires docker login; pushes both arches
```

`REGISTRY` in the `Makefile` (default `ghcr.io/kubemg`) is what an air-gapped site overrides to retag both kubemg images under an internal registry. Building from source and the wire protocol are in the developer guide's [The agent module](../dev/agent.md).

## Uninstalling

```bash
kubectl delete -k kubemg-agent            # if applied via the Kustomize package
kubectl delete -f agent.yaml              # if applied via the flat manifest
```

This removes the namespace, ServiceAccount, Secret, ClusterRoles, bindings and Deployment, and nothing else. The cluster's registration and history stay in kubemg until you remove the cluster from **Admin → Clusters** ([Managing a cluster](managing.md)).

## Troubleshooting: agent will not attach

The agent reconnects forever with exponential backoff (1s to 60s, jittered), so a transient failure is harmless. For a persistent one, read `kubectl -n kubemg-system logs deploy/kubemg-agent`.

=== "x509: certificate signed by unknown authority"

    The agent cannot verify kubemg's certificate. kubemg is self-signed or on an internal CA but the Secret's `bastion-ca` is empty or wrong, usually because the manifest was rendered before the certificate existed. Open **the cluster's dashboard → ⋯ → Agent install** and re-apply; the current CA is baked in at render time.

    If you see `bastion certificate verification is disabled; the tunnel can be intercepted`, `KUBEMG_BASTION_INSECURE_SKIP_VERIFY=true` is set on the agent. That is for hand-running against a development kubemg only.

=== "agent speaks an unsupported tunnel protocol version"

    The agent image is far out of date relative to kubemg (the protocol changes only on a breaking wire change). Re-apply the manifest with the current `KUBEMG_AGENT_IMAGE`.

=== "dial bastion: … (401 Unauthorized)" or "unknown agent registration token"

    The token does not match any cluster. Causes: it was [rotated](#rotating-the-registration-token), a stale Secret from a re-registered cluster, a typo in a hand-edited manifest, or the cluster was deleted and re-created (which mints a new token). Re-fetch the package for the current cluster and re-apply.

=== "registration token rotated: re-apply the agent install package"

    An administrator rotated the token and kubemg closed this tunnel. Apply the package **Agent install** now renders.

=== "this cluster is registered for direct API access, not for an agent"

    The token belongs to a cluster registered in **direct** mode. Re-register it in agent mode, or use direct mode's own health check.

=== "dial bastion: … (connection refused / timeout / i/o timeout)"

    The agent's pod cannot reach `KUBEMG_PUBLIC_URL`. Check:

    - A `NetworkPolicy` in `kubemg-system` blocking egress.
    - A corporate proxy in front of outbound HTTPS. Make sure `NO_PROXY` does not exclude kubemg's own host.
    - A public URL that is unreachable from *inside* the cluster (`localhost`, or an address that resolves only from your laptop). This is the most common cause; see [Quickstart](../getting-started/quickstart.md#3-give-the-bastion-an-address-your-cluster-can-reach).

### Log lines worth watching

The agent logs structured JSON to stdout.

| Line | Meaning |
|---|---|
| `"kubemg agent starting"` | Carries `version`, `namespace` and `kubernetes_url`; confirms which build and API server a pod is using. |
| `"agent handshake failed"` | kubemg rejected the hello, usually a protocol mismatch or a bad or reused token. See [Troubleshooting](../reference/troubleshooting.md). |
| `"agent stopped"` with an `error` | The process is exiting. A cancelled context is a normal shutdown and is not logged as an error. |
| `"cluster API certificate verification is disabled"` | Printed once at startup when `KUBEMG_INSECURE_SKIP_VERIFY=true`. |

On the kubemg side, a failed handshake logs `agent handshake failed  cluster=<name> error="..."` and a good one logs `agent tunnel established  cluster=<name> cluster_id=<id> agent_version=<v> kubernetes_version=<v>`.

`GET /readyz` on the agent's port answers `503 tunnel is not connected` whenever the tunnel is down. Liveness is separate on purpose: restarting the pod would not fix an unreachable kubemg, so a down tunnel must never fail liveness.
