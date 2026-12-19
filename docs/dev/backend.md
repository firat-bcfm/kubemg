# Backend internals

Go, Gin, GORM, PostgreSQL 16, module `github.com/kubemg/kubemg/backend`. One
binary: it serves the API, the tunnel, the proxy and - in a production build -
the console itself out of `pkg/webui`.

## The store

`pkg/db` holds the models and the query layer. Six of them carry the access
model: `User`, `Cluster`, `UserClusterAccess`, `Group`, `UserGroup`,
`GroupClusterAccess`.

Three rules there are easy to break by accident:

- **The join tables pin their own `TableName()`.** GORM would otherwise
  pluralise `user_cluster_access`, `user_groups` and `group_cluster_access` into
  names the schema does not have.
- **`User.Role` is derived from `User.SystemRole`.** Always set SystemRole and
  let normalisation fill in Role. Writing Role directly produces an account
  whose JWT and whose stored privilege disagree.
- **`AccessForUser` returns *effective* access**, direct grants merged with
  everything inherited from the caller's groups, the more permissive grant
  winning. Nothing should re-derive that merge itself.

`backend/migrations/` is reference DDL that nothing executes. AutoMigrate
applies the schema at boot and the Go models win any disagreement.

### Credentials at rest

Every column holding a credential KubeMG must read back is tagged
`serializer:secret` (`pkg/db/secrets.go`), sealed with `pkg/secretbox`
(AES-256-GCM, random 12-byte nonce, `enc:v1:` + base64 of nonce‖ciphertext‖tag,
the prefix as additional data) under `KUBEMG_SECRET_KEY`. **The tag is the only
list**: the serializer, the map-update callback and the boot migration all read
it off the schema, and a test asserts the expected columns carry it and are
`json:"-"`.

- **Why a serializer *and* a callback.** GORM applies a field serializer to
  struct `Create`/`Save`/`Updates(struct)`, but `Updates(map)` and
  `Update(col, v)` put map values into the SET clause untouched. The
  `kubemg:seal_secrets` callback (before `gorm:update`, registered in `db.Open`)
  seals tagged columns in a map update, so a store method that writes a
  credential through a map cannot land it in the clear. A raw `Exec`/`Raw` is
  still outside both - do not write a credential that way. The dry-run tests in
  `secrets_test.go` pin all three write paths.
- **The key is process state** (`db.UseSecretBox`), set in `main` before the
  first query: a GORM serializer has no other way to reach it.
- **`clusters.agent_token` is encrypted, not hashed**, because the install sheet
  re-renders the package from it without rotating it. The handshake cannot
  search ciphertext, so `agent_token_hash` (SHA-256, `db.HashAgentToken`) is the
  lookup key; `ClusterByAgentToken` finds the row by it and the caller still
  compares the decrypted token with `bastion.SameToken`. Every write of the
  token writes the hash (`CreateCluster`, `RotateClusterAgentToken`, and the
  callback for any map update).
- **Boot** (`sealStoredSecrets` in `cmd/server`, over `db.MigrateSecrets`):
  malformed key → refuse; every stored value is opened, so ciphertext under
  another key or with no key → refuse (`ErrSecretKeyMismatch`), never
  passthrough; with a key, plaintext is sealed in place (idempotent - sealed
  values are only checked); the agent-token hash is backfilled with or without
  a key. No key → plaintext and a warning, plus a `secret-key` posture check.
  `Open` passes unprefixed values through, which is what lets a key be turned on
  over an existing database.
- Hashed-only values (passwords, machine tokens, install and WebSocket tickets)
  do not go through here: nothing needs them back.

### The minted certificate is a server secret

`server_secrets` holds two rows the server mints for itself: the JWT signing
key and, since the Helm chart, the listener's self-signed certificate pair
(`tls_self_signed_pair` - certificate PEM then key PEM, one value so the two
are never stored half each). `certs.EnsureKept` owns the rules and
`resolveTLS` in `cmd/server` calls it; `db.Store` satisfies `certs.PairStore`
(`StoredTLSPair`, `EnsureTLSPair`, `KeepTLSPair`).

- **The disk is a working copy.** A pair on disk is served and the row
  follows it (`Kept`); an empty disk gets the row written back (`Restored`);
  only when both are empty is a pair minted, through `EnsureServerSecret`'s
  conditional insert, so racing replicas converge on the winner's pair.
- **Only a self-signed pair is kept.** It is the one agents pin; a CA-issued
  key has no business in the database.
- **Refuse rather than re-mint.** An unreadable row or an unreadable store
  fails the boot - minting over either is a silent fleet-wide re-pin.
  `KUBEMG_TLS_SELF_SIGNED=false` never consults the row.
- **`KeepTLSPair` is an upsert through `Create`**, so the value passes the
  column's serializer; `TestKeptTLSPairIsSealed` pins that path.

This is what lets the chart mount `/etc/kubemg/tls` on an `emptyDir` and never
generate a certificate itself - see `make chart-test` in
[Building and testing](verify.md).

## Configuration and settings

`pkg/config` reads the environment at boot. But an environment variable is a
**default**, not the value: most of them are overridable at runtime from the
settings surface, and code must read through the settings accessor rather than
the config struct it was booted with. Reading `s.publicURL` directly is the bug;
`s.settings(ctx)` is the fix.

The [Environment reference](../install/environment.md) and
[Runtime settings](../reference/settings.md) in the user guide are the
authoritative lists of both halves. A variable `pkg/config` starts reading needs
a row in the first, or a chart template that sets it; `make chart-test` fails
on one with neither.

## Routes and authorisation

The surface is documented in full in the [REST API reference](api.md). What
matters when adding to it:

- Every list handler goes through the shared paged-response helper rather than
  writing JSON itself. Reads page because the agent caps a response frame, and
  an **empty page with a continue token is not the end of a list**. A compacted
  continue token comes back as `410 Gone`, which means truncation rather than
  failure.
- A caller can never delete, disable, or change the system role of **their own**
  account, and only a super admin manages another super admin.
- Read surfaces that are narrowed rather than refused - the audit trail, the
  kubeconfig register, terminal sessions - narrow a non-admin to their own rows
  silently, and a query parameter **cannot widen** that. Somebody else's row
  answers **404, not 403**: a 403 confirms the row exists.
- Routes with a literal segment that could be mistaken for an id are registered
  **before** the parameterised route. `POST /kubeconfigs/revoke-all` is
  registered before `/:id` so "revoke-all" is never read as an id.
- CORS must keep `Authorization` in the allowed headers, `PUT` and `PATCH` in
  the allowed methods, and `Cache-Control` in the allowed headers - the last one
  because it is how the console bypasses the read cache.

## Reading cluster state

`pkg/api/resources.go` and its neighbours answer every resource read through
`bastion.Proxy.Call`, which means the same impersonation, the same namespace
scope and the same audit record as a `kubectl` call. There is no second path
into a cluster, and adding one is the thing to avoid above all else.

Two rules there produce real bugs when missed:

- **All-namespaces and a single namespace are two different reads.** An
  unscoped caller gets the cluster-wide path. A namespace-scoped grant reads
  each granted namespace individually and merges. Answering all-namespaces for a
  scoped grant with a cluster-wide path leaks.
- **ConfigMaps and Secrets return keys only.** No value ever enters a response,
  and the describe walker reaches `spec` and `status` but never a Secret's
  `data`.

Counts are read at `limit=1` and taken from the API server's own
`remainingItemCount`, so their cost is flat in cluster size, and they are read
lazily rather than on a tick.

## Writes

Workload actions - scale, restart, suspend - are **read-modify-write, not a
patch**: the object is read, changed, and sent back with its `resourceVersion`,
so a concurrent change becomes a 409 rather than a silent overwrite. A request
for a state the object already holds is answered rather than written.

Deletes carry `propagationPolicy=Background` and the response says "marked for
deletion", not "deleted". There is deliberately **no bulk route**: a selection of
eight objects is eight sequential calls, each with its own audit record.

`debugPodContainer` (`pkg/api/resources_debug.go`) is the same shape for a
pod: the pod is read, an ephemeral container is appended to
`spec.ephemeralContainers`, and the object is written back to the
`ephemeralcontainers` subresource - still a PUT of the whole object, because
that subresource takes a `Pod`, not a smaller shape the way `scale` does. The
image is resolved from settings (`debug_image` / `KUBEMG_DEBUG_IMAGE`),
following the same boot-default-then-override pattern as the browser shell's
image, minus the shell's separate enable switch. The exec that follows
addresses the ephemeral container's own generated name, never the target
container it shares a process namespace with.

`resizePod` (`pkg/api/resources_pod_resize.go`) is that shape again, on the pod's
`resize` subresource, which drops every change but the containers' resources.
Whether a cluster serves it is read from `/api/v1` discovery
(`showPodOperations`), **never from the version**: a feature gate decides, not
the number. The write being accepted is not the resize having happened, so the
pod's row carries `resize` (`podResizeOf`, off the `PodResizePending` and
`PodResizeInProgress` conditions) until the node is done.

`addPodContainer` and `removePodContainer`
(`pkg/api/resources_pod_containers.go`) write the pod's `dynamic` subresource,
Kubernetes 1.38's alpha. Two things differ from the actions above. A 409 is
retried against a fresh read, because the kubelet rewrites the pod's status on
every container change and each write names one container. And only
`managedFields` is stripped, since this subresource keeps the metadata it is
sent. `showPodOperations` offers it to a `cluster-admin` grant alone; the agent's
manifests deliberately do not grant `pods/dynamic` to `kubemg:edit`.

## The observability query path

`pkg/observability/query.go` is the one read where authorisation cannot be
delegated to the cluster, because the datasource has no idea who the caller is.

- **The browser never sends a query.** It sends a chart name, a window and a
  scope; the server writes the PromQL, LogsQL or LogQL.
- Names are validated against an anchored RFC 1123 pattern rather than escaped.
- A cluster-wide chart is refused to a namespace-scoped caller.
- The window is capped at 30 days.

## Audit

Every proxied call is recorded, refusals included, and a streaming call is
recorded twice - once when it opens and once when it closes. Persistence is
asynchronous and **drops on a full queue rather than blocking the proxy**.

A refusal the API layer makes **before** the tunnel - a namespace outside the
grant, `requireClusterScope`, a kind kubemg will not create, a manifest
addressed at another namespace, a scoped caller asking the query path for a
cluster-wide chart - is recorded by one middleware, `auditRefusals`
(`pkg/api/audit_refusals.go`), not at the forty call sites that answer it. It
sits on `/clusters/:id/resources` (and the `/:id/resources/...` routes
registered outside that group), `/:id/metrics`, `/:id/shell`, `/:id/proxy`,
and the observability query, alert and silence routes. It writes a row for a
4xx answer, with `refused_by: "kubemg"`, the message the caller was given as
the error, and the verb the tunnel call would have carried (`scale` is an
`update`). Never a 401 (no identity), never a 5xx.

"Already in the trail" is decided per status. The request carries a
`bastion.Attempt` on its context, and every record written through the proxy's
or the API's auditor (both wrapped by `bastion.NoteAttempts`) notes its status
on it. The middleware stays quiet only when the status it is answering with was
already recorded under the request - the cluster's own 403 carried back through
`Proxy.Call`, the proxy's namespace check, a guardrail - so one refusal is never
two rows. *Any* earlier refusal is deliberately not enough: Helm discovery
404ing an absent group, then the pre-flight refusing with 403, would otherwise
hide KubeMG's refusal behind an unrelated one. A same-status collision loses the
second reason, never the fact of a refusal. The proxy marks its
own refusals (namespace, guardrail, SPDY, oversized body) `refused_by: "kubemg"`
too; an empty `refused_by` on a refused row means the cluster or the tunnel
answered.

Left out on purpose: kubeconfig issuance and the cluster's KubeMG-side
configuration (consoles, cost rates, CRD visibility, datasource settings) -
those reach neither a cluster nor its data, and the acts that matter there have
verbs of their own.

Selective audit (`pkg/auditpolicy`) publishes an immutable snapshot the gateway
reads without a lock. Three things no selection suppresses: a refusal or error,
any streaming call, and kubemg's own replay and recording routes. An empty
selection means "every verb", not "none".

Forwarding (`pkg/auditforward`) is a fourth auditor that pushes the **complete**
trail as RFC 5424 syslog. It is deliberately not an alarm channel: the alarm
dispatcher deduplicates, cools off and drops, all of which lose records.
Selective audit is deliberately not applied to it, for the same reason it is not
applied to the structured log.

## Assistant tools

`pkg/aitools` is everything an AI assistant may ask, and `pkg/api/mcp.go` is
where one asks it. **A tool is a read that already exists**: a name, a
one-sentence description, a list of arguments, and a `GET` of this server's own
API, trimmed. The package holds no store, no tunnel and no grant. It is handed a
`Reader`, and the one the server gives it dispatches in process through the
router with the caller's verified claims on the context (`auth.WithCaller`), so
the route's own middleware and handler decide what the person may see. Two
things follow, and both are rules:

- **There is no second authorization path.** A tool that queried the store or
  called the proxy would be one.
- **Nothing here writes.** `RequireAuth` refuses an in-process caller for any
  method but `GET`, whatever a tool asks for.

To add one: put a `Tool` in `registry` (`tools.go`), with the arguments as
`param`s. The schema an assistant sees and the validation its call goes through
are both built from that list. Mark an argument that names something in
Kubernetes `object: true`, which holds it to the characters such a name may
have. Name the tool in `mcpInstructions`, which a test checks, and add its route
to the allow list in `TestNoToolReachesARouteThatHandsOutACredential`.

What every answer goes through, in this order:

1. **The scrubber** (`scrub.go`): known token formats, private keys, URL
   passwords, and values under a credential's name in JSON, YAML, an environment
   entry or an assignment. A best effort, and documented as one. A cut made
   before it would leave half a credential it no longer recognises, so a log is
   scrubbed and then shortened.
2. **Pruning**: nulls and empty strings go, `false` and `0` stay.
3. **`fit`**: the longest list loses rows from its end until the answer is under
   `maxAnswer`, with `<list>_omitted` and `truncated: true` beside what was cut.
   A server's own `truncated` is passed on. An answer that is short and does not
   say so is the one mistake an assistant cannot notice.

A failure is the server's own sentence, and says who refused: `bastion.Verdict`
remembers whether a `4xx` came from the cluster or from kubemg.

The endpoint adds what the router cannot. The **revocation snapshot** is checked
before any tool runs and again before each read, because the gateway's check
covers only calls that reach the gateway and the cluster list never does. **One
`assistant-tool` record** is written per call, because a repeated read is served
by the cache and leaves no row of its own. And **`bastion.WithVia`** marks that
record and everything recorded beneath it.

## The model client

`pkg/aimodel` asks the one model an administrator connected. It speaks two
protocols and knows no provider: the presets on the settings page only fill the
form in.

- **Anthropic Messages** goes through the official Go SDK, with
  `WithoutEnvironmentDefaults`: an `ANTHROPIC_API_KEY` in the server's
  environment must not decide who is billed. The key is sent as `x-api-key`,
  the one header every address takes a key in; the SDK's own bearer token reads
  as a Microsoft Entra sign-in on Foundry. Amazon Bedrock refuses the current
  `anthropic-version` for older Claude models, so a `400` from a Bedrock host is
  asked once more in the previous version.
- **OpenAI Chat Completions** is written out over `net/http`. The official
  library brings two cloud SDKs with it, and what matters here is being
  forgiving about servers that are only nearly compatible: whole calls sent
  under one index, calls without an id, no closing line, `max_tokens` in place
  of `max_completion_tokens`.

What holds for both, and must keep holding:

- **A conversation is append-only.** `Reply.Turn` holds the model's message as
  it arrived and goes back unchanged. Claude ties its thinking to the
  conversation it came from and refuses an edited one.
- **Nothing optional is sent**: no `tool_choice`, thinking, effort or sampling
  settings. Each is refused by some model in use.
- **A retry never repeats text.** A `429` or a `5xx` is asked again up to twice,
  and only while nothing has been handed to the caller.
- **An answer without its end is an error** (`ErrCutOff`), never a short answer.
- **A redirect is refused**, so the key and the question cannot follow one.

`Check` is the settings page's test. It wants a tool call and an answer built on
the result, since a greeting would pass for a model that cannot read a cluster.

## Investigate

`pkg/api/investigate.go` is the loop behind the console's button: the tools
above on one side, the model client on the other. `diagnose` runs first, before
the model has said anything, and everything after it goes through the same
`runTool` as the MCP endpoint.

- **Everything is bounded, because each round sends the conversation again**:
  rounds and output tokens by the administrator, calls at once, bytes of
  evidence and minutes by constants. At the last round the model is told to
  answer with what it has, and only one that goes on reading is cut off.
- **Every call gets an answer**, refused ones included. A provider refuses a
  conversation with a call left open.
- **The cluster is not the model's to choose.** `Tool.HeldSchema` leaves it out
  of what is offered, and `hold` refuses another one.
- **The conversation is the browser's.** A follow-up brings the earlier questions
  and answers back as plain text. The server writes one `ai-investigate` record,
  also when the person has gone, and never the words.
- **The day's count is one conditional upsert** (`SpendAIQuestion`), so replicas
  cannot both give out the last question.

The answer is text from a model that has been reading logs, so the console never
hands it to a Markdown renderer. `parseAnswer` cuts it into headings, lists,
paragraphs and code, all drawn as text. The only thing that can be pressed is a
reference, `[[kind/namespace/name#view]]`, and `parseReference` accepts one only
when it names an object the console can open.

## Caching

`pkg/cache` is a short-TTL read cache, five seconds by default, keyed on a hash
of cluster, user, role, path and sorted query. Three properties keep it honest:
an entry is **never served to another identity**, only a `200` is stored, and any
non-GET invalidates the whole cluster scope. A negative TTL turns caching off
entirely.

The cache is not a limiter and must not be read as one: a path that varies at
all bypasses it, and a write loop does not merely evade it but empties it for
everyone on that cluster.

## Pacing

`pkg/bastion/ratelimit.go` is a token bucket per **(identity, cluster)** - the
resource it protects is a cluster's API server, not this process. Saved
accounts are keyed by id; an unsaved `kubemg:` service identity by name, so the
alarm and event watchers never share an operator's budget. `Handle`, `Call`,
`Watch`, `ServeShell` and `ExecOnce` each spend one token, after the grant and
guardrail checks (which cost the cluster nothing) and before the tunnel lookup
(so a refusal does not depend on an agent being attached). The unit is a call
down the tunnel, not a request to kubemg: one console page is up to fifty.

- **Wait, then refuse.** A call over budget is held up to `maxThrottleWait`
  (2s); only a queue deeper than that is refused, `429` + `Retry-After`, a
  `refused_by: kubemg` row. On the kubectl path the body is a Kubernetes
  `Status` (`reason: TooManyRequests`, `details.retryAfterSeconds`), which
  client-go honours by retrying. A refused or abandoned reservation gives its
  token back.
- **Streams are never touched** once open - only the handshake spends.
- **On by default, never off.** `proxy_rate_limit_per_second`/`_burst`
  (defaults 50/300, kubectl's own client-side numbers) are runtime settings with
  no environment variable; `0` is the default. Published by `publishRateLimit` on
  save and on the audit policy's 30s timer; a failed settings read keeps the
  budget in force rather than resetting it.
- `kubemg_proxy_throttled_total{outcome=delayed|refused}`.

## Leases

Several background jobs must run on exactly one replica: the alarm watcher, the
GitOps drift watcher, the Helm index sync, the browser shell reaper, the password
notices, the vulnerability-report summariser, the KEV/EPSS sync. Each takes a conditional-upsert lease
in the database rather than a Postgres advisory lock, so the holder survives a
connection blip. **A store error while taking the lease means do not run**, not
run anyway.

## Vulnerability findings

`pkg/api/vuln_findings.go` summarises Trivy Operator's `VulnerabilityReport`s
behind `db.LeaseVulnWatcher`, every 10 minutes, into `vuln_workload_summaries`
(one row per workload, replaced whole per cluster in one transaction; a failed
pass writes only `summary_message` and leaves the last good summary). Reports
are paged at `limit=20` (they carry every finding) up to 5000. A report on a
ReplicaSet folds into its Deployment through the pods' `pod-template-hash`
(`podOwner`); a ReplicaSet with no pods is a retired revision and is dropped.
Exposure = a `LoadBalancer`/`NodePort` Service, or a Service an Ingress or
HTTPRoute backs, selecting the workload's pods; a refused exposure read is a
note, never a failed pass. Level: `danger` = fixable critical + exposed, `warn`
= fixable critical/high, else `none`. The audience (`vulnVisible`: admin or an
unscoped `cluster-admin` grant) is decided in the handler and answered `404`
otherwise. `summarizeVulnReports` takes a `trafficReader`, so the whole rule is
tested over `fakeCluster`.

Priority (`vuln_priority.go`, `vuln_intel.go`, `db/vuln_intel.go`,
`db/vuln_acceptance.go`): KEV and EPSS are server-wide tables replaced whole by
a download (behind `db.LeaseVulnIntel`, daily, only sources with `enabled`) or
an upload that parsed; a failure records `status`/`message` on
`vuln_intel_sources` and keeps the list. EPSS below `db.EpssKeepThreshold` is
not stored. `summarizeVulnReports` takes a `vulnIntel` (KEV map, nil = unknown;
live acceptances): an accepted CVE leaves every count on that workload, a KEV
CVE is `danger`. The `vulnerability_kev` alarm compares the pass with the
previous summaries' `kev_ids`, and only when the previous pass also had KEV
(`ClusterVulnScanning.KEVWatermark`) - so the first list never bursts. A failed
acceptance read fails the pass (accepted findings would otherwise page); a
failed KEV read reads as unknown and fires nothing.

The pass also reads `clustervulnerabilityreports` (optional: 404 = none, a
refusal is a sentence in the message, not an exposure note) into one row of
kind `Kubernetes` (`vulnKindKubernetes`), namespace empty, named by the
report's container label, never exposed.

The same "fail closed on nothing" rule governs every published snapshot in the
backend: a failed refresh keeps the previous value. It never empties and never
inverts.
