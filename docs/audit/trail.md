# Audit trail

The audit trail records every call kubemg proxies to a cluster, plus kubemg's own sensitive actions. Use it to answer "who did what, to which cluster, and did it work", in the console or in a SIEM.

## What is recorded

- Every call the bastion proxies for a user: list, get, watch, create, update, patch, delete and the streaming verbs.
- kubemg's own sensitive acts: watching or deleting a [session recording](session-recording.md), and every [JIT](../access/jit.md) workflow event (`jit-request`, `jit-approve`, `jit-reject`, `jit-revoke`, `jit-expire`).
- Second-factor events: `mfa-enroll`, `mfa-remove`, `mfa-reset` (the administrator as the user, the account reset as the impersonated user), `mfa-recovery-used` and `mfa-recovery-regenerate`. See [Two-factor authentication](../access/mfa.md#in-the-audit-trail).
- Password events: `password-change` (an account changing its own password) and `password-expire` (an administrator forcing somebody's to be changed - the administrator as the user, the account as the impersonated user). See [Password expiry](../access/password-expiry.md#in-the-audit-trail).
- Accepted risk: `risk-accept` and `risk-withdraw`, for a vulnerability accepted on a workload or put back in the counts. The resource names the workload and the CVE, and `risk-accept` carries the reason in the error column. See [Vulnerability alerts](../clusters/vulnerability-alerts.md#accepting-a-risk).
- CLI sign-in events: `cli-login` (an approved `kubemg login`, with the machine and source address in the path query) and `cli-session-revoke`. See [The kubemg command line](../access/cli.md#in-the-audit-trail).
- Read-only mode: `read-only-on` and `read-only-off`, with the clusters and the end in the path query. See [Read-only access](../access/read-only.md#in-the-audit-trail).
- Every call an AI assistant makes: `assistant-tool`. See [Calls an assistant made](#calls-an-assistant-made).
- Every question put to the model through **Investigate**: `ai-investigate`. See [Calls an assistant made](#calls-an-assistant-made).
- Agent tunnels coming up and going down (`agent-connected`, `agent-disconnected`, under the user `kubemg:agent`). A disconnect carries how long the tunnel was up, and is recorded as `200` when the agent left on its own, `401` when its token was rotated and `500` with the cause when the connection was lost. If kubemg itself stops, the disconnects are not recorded: the trail shows the agents connecting again after it starts.
- Agent credential events: an administrator rotating a registration token (`agent-token-rotate`), and a new connection taking over a cluster's tunnel (`agent-displaced`, under the user `kubemg:agent`, with both agents' versions, connection times and addresses in the path query). See [The agent](../clusters/agent.md#when-a-connection-displaces-the-agent).

A refusal is recorded like a success: a guardrail block, a namespace-scope violation, a tunnel failure. There is no separate "denied" table. A denial is a row whose `status` is 4xx/5xx or whose `error` is set.

### Refusals kubemg makes itself

The trail records every attempt, not only the calls that reached a cluster. When kubemg refuses a request before asking the cluster, that refusal is a row too. Examples:

- A namespace outside your grant.
- A cluster-wide list (nodes, persistent volumes, storage classes) asked for under a namespace-scoped grant.
- A kind kubemg will not create (roles, bindings, nodes).
- A manifest addressed at a different namespace from the one it is being created in.
- A metrics or logs chart that would cover namespaces outside your grant.
- A `kubectl` call on a cluster you hold no grant on.
- A call over your [rate limit](../reference/settings.md#proxy_rate_limit_per_second-and-proxy_rate_limit_burst) for that cluster (`status` `429`). A call that only waited for its turn is recorded as normal.
- A `kubectl` call whose query has more parameters than Go's `net/url` reads, 10,000 by default (`status` `400`). Past that, whether the cluster reads the query depends on the Go its API server was built with, so kubemg cannot tell whether the call is a watch. The row names the verb the call asked for.

These rows carry `refused_by: kubemg` and the message you were given as `error`. They carry no impersonated identity, because nothing was asserted to the cluster. A refusal the cluster gave has no `refused_by` and is recorded once, by the call that carried it.

Not recorded:

- A request with no valid session (`401`). There is no account to put on the row.
- A server error (`5xx`). That is a failure, not a refusal. Calls that reached a cluster are recorded either way.
- Refusals on kubemg's own configuration pages for a cluster (consoles, cost rates, sidebar curation, datasource settings) and on kubeconfig generation. These reach neither the cluster nor its data.

## The record

| Field | Meaning |
|---|---|
| `at` | When the call happened |
| `user_id` / `username` | The kubemg account that made the call |
| `cluster_id` / `cluster` | Which cluster |
| `verb` / `method` | The Kubernetes verb (`list`, `get`, `create`, `exec`, ...) and the raw HTTP method. See [Verb naming](#verb-naming) |
| `path` | The full API path with its query string |
| `namespace` / `resource` | Parsed out of the path when it looks like a Kubernetes API URL |
| `name` | The object the call addressed. Taken from the path for every verb that names its object there. A `create` names only the collection in its path, so its name is the one the cluster answered with - including a name the cluster generated. A list or watch names one object only through its field selector: an exact `metadata.name` term is read as the API server reads it, and that name is the one RBAC checks (`kubectl get pod web-0 -w` sends `fieldSelector=metadata.name=web-0`). Empty on a create the cluster refused (nothing was made), on any other list or watch, and on rows written before kubemg recorded it |
| `impersonated_user` / `impersonated_groups` | The identity kubemg asserted to the cluster. It ties a kubemg account to the Kubernetes subject that acted |
| `status` | The HTTP status the call ended with |
| `duration_ms` | How long the call took |
| `streaming` / `phase` | Whether the call is long-lived, and whether this row is its open or its close |
| `bytes_out` / `bytes_in` | On a stream's closing record: what came back from the cluster, and what the user sent in |
| `session_id` | Links the two records of one interactive session, and the session's recording |
| `guardrail_policy` / `guardrail_action` | Which [guardrail](../access/guardrails.md) matched and what it did (`block` or `warn`) |
| `source_addr` / `user_agent` | Where the call came from. See [Where a call came from](#where-a-call-came-from) |
| `error` | Set when the call never reached the API server |
| `refused_by` | `kubemg` when kubemg refused the call itself instead of asking the cluster. See [Refusals kubemg makes itself](#refusals-kubemg-makes-itself) |
| `via` | `mcp` or `console-assistant` when an assistant made the call in this person's name; absent when their own client did. See [Calls an assistant made](#calls-an-assistant-made) |
| `diff` | Field-level diff of a manifest write. Only when [manifest diff recording](#manifest-diff-recording) is on |

<figure markdown>
  ![One record from the audit trail](../assets/screenshots/audit-trail.png)
  <figcaption>One record from the trail. The identities crossed - the kubemg account and the subject it was impersonated as - are what joins a person to what the cluster saw.</figcaption>
</figure>

## Where a call came from

- `source_addr` is the client address the server resolved, honouring `X-Forwarded-For` and `X-Real-IP` only from a proxy named in [`KUBEMG_TRUSTED_PROXIES`](../install/environment.md#client-addresses-behind-a-proxy) (default: none, so behind a proxy you see the proxy, and a caller cannot write its own address). It carries no port.
- `user_agent` is the client's own claim (`kubectl`, a browser, a CI runner), truncated to 256 characters. It is untrusted, but a credential used by something other than what it was issued to shows up here first.

Both read "not recorded" in the console for calls with no caller (for example the JIT expirer closing a grant) and for rows written before these columns existed. Old rows cannot be backfilled.

## Calls an assistant made

An AI assistant reads as the person who connected it, so its records carry that person's name. Two things tell them apart from the person's own work:

- **`via`** is set on every record the assistant caused. The trail marks those rows beside the name, and the client filter (**Any client**) keeps only them. The field is in the log, the CSV export and a forwarded record under the same name.
- **`assistant-tool`** is one record per call the assistant made: the tool and its arguments in the path query, the cluster, namespace and object it was about, and how it ended. A read that had to go to the cluster also leaves its usual record beneath it. A repeated read is answered from a short-lived cache and leaves only the `assistant-tool` record, so that verb is the complete list of what an assistant was shown.

[Investigate](../observability/investigate.md) adds a third: **`ai-investigate`**, one record per question, with the object it was about, and in the path query the model, its host, the tokens used, the number of rounds and the outcome (`answered`, `refused`, `cut_short`, `stopped` or `failed`). Neither the question nor the answer is recorded.

A refused call leaves both records, so a count of refusals counts it twice. Assistants that connect from outside are turned off with [`mcp_enabled`](../reference/settings.md#mcp_enabled), Investigate by [disconnecting the model](../observability/ai-model.md#disconnecting).

## Taking the trail out of the console

`GET /api/v1/audit/export` returns the filtered trail as CSV. See the [REST API reference](../dev/api.md).

- It takes the same parameters as `GET /api/v1/audit`, so an export reproduces the screen. `limit` and `offset` are ignored.
- A non-admin exports only their own rows.
- It stops at 5000 rows, adds a trailing comment row saying so, and sets `X-Kubemg-Export-Truncated`. The console warns about a truncated export instead of reporting success.
- Exporting is not itself audited.

## Verb naming

A call is named by the Kubernetes verb it performs, not its HTTP method.

- `GET` is `list` for a collection, `get` for one object, and `watch` whenever the API server will watch a collection: `?watch=true`, or any other value but `0` and `false` (`watch=1`, `watch=t`, a bare `?watch`). A `watch` is a streaming call, so no verb selection drops it. On a named object the API server reads no `watch` and answers once, so that call is a `get`, as RBAC sees it.
- `POST`/`PUT`/`PATCH`/`DELETE` are `create`/`update`/`patch`/`delete`.
- A subresource names the call instead: `exec`, `attach`, `portforward`, and `GET` on `pods/log` is `log`. A shell in a production pod is never filed as a plain `get`.

## Streaming calls: recorded twice

`exec`, `attach`, `watch`, `logs -f` and `port-forward` are recorded when they open (`phase: "open"`) and when they end (`phase: "close"`). The closing record carries the final `status`, `duration_ms` and both byte counts. Without the opening record, an hour-long session would be invisible until it ended.

## Manifest diff recording

Setting `record_manifest_diffs` (off by default, see [Settings](../reference/settings.md)) stores a field-level diff on the `update` row of a manifest write.

- It is never computed for a Secret.
- It is stored only for a successful write, never for a refusal, a guardrail block or a tunnel failure.

It is off by default because a manifest body can hold values as sensitive as a Secret, such as an inlined token in a ConfigMap or a Deployment's environment variables.

## Reading the trail

`GET /api/v1/audit` takes:

| Parameter | Meaning |
|---|---|
| `cluster_id`, `user_id` | Exact match |
| `verb` | One value, or a set (`?verb=create,delete` or repeated) |
| `status` | One exact HTTP status code |
| `namespace`, `resource`, `name` | Exact match. `resource` is the plural, such as `deployments` |
| `via` | `mcp` or `console-assistant`. Anything else is refused |
| `streaming` | `true` keeps only long-lived calls |
| `failed` | `true` keeps only refusals and errors (a stream's opening `101` is not a failure) |
| `since` / `until` **or** `from` / `to` | RFC 3339 timestamps. Both pairs are accepted, so saved links keep working |
| `range` | Fixed preset resolved on the server: `15m`, `1h`, `6h`, `24h`, `7d`, `30d`, or `all` |
| `q` | Free text against path, username, resource, namespace, name |
| `limit` / `offset` | Paging, capped at 100 rows per page |

- An explicit `from`/`since` wins over a `range` preset. `range=all` means no lower bound.
- The console's trail page reads `namespace` from its address too, and shows it as a chip you can remove. **Access since disclosure** on a vulnerability opens the trail that way: see [Vulnerability alerts](../clusters/vulnerability-alerts.md#access-since-disclosure).
- An unrecognised verb is dropped, not refused, so an old bookmark narrows to nothing instead of erroring.

### The narrowing rule

Everyone can read the trail, but a non-admin only ever sees their own rows. The `user_id` parameter cannot widen that. `GET /api/v1/audit/summary` (last-24-hour totals) is admin-only, because its numbers are fleet-wide.

## Selective audit (`audit_verbs`)

On a busy fleet most rows are `list`/`get` that nobody reads. Selective audit narrows what the queryable **table** keeps. Set it at **Admin → Settings → Audit**, where verbs are grouped as reads, writes and sessions.

Suppressible verbs: `get`, `list`, `watch`, `create`, `update`, `patch`, `delete`, `log`, `exec`, `attach`, `portforward`.

- It applies only to the database table, never to the structured log or a forwarder.
- **Never suppressed:** any refusal or error, any streaming call, and kubemg's own `replay`, `recording-get`, `recording-delete`, `jit-*`, `agent-connected`, `agent-disconnected`, `agent-token-rotate`, `agent-team-groups`, `group-k8s-name`, `agent-displaced`, `mfa-reset`, `mfa-remove`, `mfa-recovery-used`, `read-only-on`, `read-only-off`, `assistant-tool` and `ai-investigate`.
- An agent on an unstable link writes two rows every time it reconnects, and no selection hides them.
- A verb this build does not recognise is always recorded.
- An empty selection means "record every verb again", not "record nothing".

## Retention

`audit_retention_days` (1 to 3650, default 30) sets how long a row survives. An out-of-bounds stored value reads as unset. The same pass also prunes decided [JIT](../access/jit.md) requests and [session recordings](session-recording.md) past their own windows.

Shortening retention takes effect without a restart.

??? info "How pruning runs"
    The pruner runs every 12 hours and once at boot, re-reading the window each pass. It deletes the oldest rows 5,000 at a time with a short pause between batches, so shortening retention on a large trail does not hold one long transaction against the table every proxied call writes to. A database error on one pass is logged and retried on the next; the batches before it stay deleted. A 30-second tick republishes the audit-verb and recording selection so replicas pick up a change saved through a sibling.

## Forwarding the trail

The trail already exists in two places: the table the audit page queries, and the server's structured log (a JSON line per record to stderr, always complete, no selection applied). A **forwarder** is the third, and the only one that pushes: it sends the complete trail to a syslog collector. Use it when a SIEM cannot read the container's log stream (Logsign, Splunk, QRadar, anything that speaks syslog). The three paths are independent.

!!! warning "Not an alarm channel"
    An [alarm channel](alarms.md) deduplicates, holds a per-rule cool-off and drops signals when its queue backs up. Each of those loses records. A forwarder applies none of it: every record, every verb, one delivery each. Do not point an unfiltered alarm rule at a SIEM and call it forwarding. To push only specific conditions, use an alarm channel's raw webhook.

Neither the log nor a forwarder applies the `audit_verbs` selection.

### What is sent

RFC 5424 syslog, with one JSON object per record as the message:

```
<134>1 2026-08-25T09:14:02.913Z bastion-0 kubemg - kubemg-audit - {"audit":"kubemg.proxy","timestamp":"2026-08-25T09:14:02.913Z","user_id":7,"username":"ada","cluster_id":4,"cluster":"prod-eu","verb":"delete","method":"DELETE","uri":"/api/v1/namespaces/checkout/pods/checkout-7d9f","namespace":"checkout","resource":"pods","name":"checkout-7d9f","impersonate_user":"kubemg:u:ada","impersonate_groups":"kubemg:edit","status_code":403,"duration_ms":4,"source_addr":"10.4.1.9","user_agent":"kubectl/v1.31.0","error":"refused by guardrail"}
```

The JSON field names are the structured log's, so one parser reads both. **The manifest diff is never forwarded.**

| Header field | Value |
|---|---|
| Priority | `facility × 8 + severity`. Facility is configurable (`local0` to `local7`). Severity is `6` normally and `4` (warning) for a refusal or error |
| Version | `1` |
| Timestamp | The record's own instant, UTC, with nanoseconds |
| Hostname | This process's hostname, or `-` |
| App name | `kubemg` by default. Filter your SIEM rules on it |
| Procid | `-` |
| Msgid | `kubemg-audit` |
| Structured data | `-` |

### Configuring one

**Settings → Audit → Destinations**, or the API. Everything is **admin-only, including reading**, because a forwarder sends every username, cluster and namespace to an address someone types in.

| Route | |
|---|---|
| `GET /api/v1/audit/forwarders` | List, with the vocabularies |
| `POST /api/v1/audit/forwarders` | Create |
| `PUT /api/v1/audit/forwarders/:id` | Edit |
| `DELETE /api/v1/audit/forwarders/:id` | Remove |
| `POST /api/v1/audit/forwarders/:id/test` | Deliver one synthetic record |

| Field | |
|---|---|
| `host` | A hostname or IP on its own. A scheme or embedded port is refused by name |
| `port` | Blank takes the default: **515** for `tcp`/`tls`, **514** for `udp` |
| `protocol` | `tcp`, `udp` or `tls` |
| `facility` | `local0` to `local7` |
| `app_name` | Printable ASCII, no spaces. A space is refused, not stripped |
| `octet_counting` | RFC 6587 length-prefix framing instead of a trailing newline. Set it only if the collector expects it |
| `tls_ca_bundle` | PEM, TLS only. A bundle with no certificate is refused rather than falling back to system roots |
| `tls_insecure_skip_verify` | TLS only |
| `enabled` | Off keeps the configuration and stops delivery. Nothing is queued while off |

There is no credential field. Syslog authenticates by network position or TLS, so the row reads back whole, including the CA bundle.

### Which transport

- **`tcp`**: a stream. A record arrives whole or the failure is reported. Prefer it.
- **`tls`**: TCP inside TLS. Use it for anything beyond a datacentre link, since records name people and clusters.
- **`udp`**: fire-and-forget. Supported because many collectors only listen on it. Oversized records are truncated and a dead collector looks the same as a working one. A UDP **Test** only says the address resolved.

**Logsign** ingests syslog on UDP 514 or TCP 515 and parses JSON. Create a JSON-format log source listening on the TCP port, point a `tcp` forwarder at it, and map the field names above.

### Delivery health

Every flush records `last_status`, `last_message` and `last_attempt_at` on the row, and the console shows them in the list. Watch it: a forwarder that stopped working is otherwise invisible. A change in outcome is written at once, an unchanged one at most once a minute.

??? info "What it costs and what it does not guarantee"
    A forwarder never blocks or fails a proxied call. The queue holds 4096 records. Past that, records are **dropped**, logged, and counted on `kubemg_audit_records_dropped_total{sink="forward"}` when [metrics](../install/metrics.md#dropped-audit-records) are enabled. It is not a durable queue: if delivery must survive a collector outage, put a buffer between the two. With no destination configured it costs nothing per call. The destination list is re-read every 30 seconds, and a failed read keeps the previous list.
