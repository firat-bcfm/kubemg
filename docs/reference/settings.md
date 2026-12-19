# Runtime settings

The settings an administrator can change at runtime from the Settings pages,
without a redeploy, with their defaults, ranges and refusals. Both
`GET /api/v1/settings` and `PUT /api/v1/settings` are admin-only; see the
[REST API](../dev/api.md).

## Resolution rule

Every setting below follows the same rule:

1. The **environment variable** supplies the boot-time default.
2. A **stored override**, written through `PUT /api/v1/settings`, takes
   effect at the next read and wins over the default.
3. **An empty override means "use the default"** - that is how a setting is
   cleared. Sending `""` (or, for a numeric setting, `0`) removes the
   override rather than storing an empty value.
4. If the database cannot be reached, the **boot-time environment value** is used
   rather than failing the request.

`GET /api/v1/settings` returns all three views at once:

```json
{
  "effective": { "...": "what the server is actually using right now" },
  "overrides": { "...": "what is stored in the database; empty means the default applies" },
  "defaults":  { "...": "the environment-supplied fallback, so clearing a field shows what it restores" },
  "warnings":  ["..."]
}
```

## Settings

### `public_url`

| | |
|---|---|
| Meaning | The address a **target cluster** must be able to reach this bastion at. Baked into every generated agent install command and manifest, and into every generated agent kubeconfig's server address. |
| Environment default | `KUBEMG_PUBLIC_URL` (falls back to `http://localhost:8080` if unset) |
| Validation | Must be an absolute `http://` or `https://` address with a host |
| Unset behaviour | n/a - always resolves to the environment default when cleared |

This is the outside view of the bastion, not its listen address. A loopback or
private value means an agent inside a target cluster can never dial back in.

Its **host** is also what every [security key](../access/mfa.md#where-a-security-key-works)
is bound to. Keys work only when the public URL is `https` and a domain name, and
only on a console opened at this address; changing the host retires every key
registered under the old one.

### `agent_image`

| | |
|---|---|
| Meaning | The container image installed into a target cluster when it registers in agent mode. |
| Environment default | `KUBEMG_AGENT_IMAGE` (falls back to the build's own default, currently `ghcr.io/kubemg/kubemg-agent:0.17.4`) |
| Validation | none beyond trimming |

### `agent_namespace`

| | |
|---|---|
| Meaning | The namespace the agent is installed into on a target cluster. |
| Environment default | `KUBEMG_AGENT_NAMESPACE` (falls back to `kubemg-system`) |
| Validation | Must be a valid Kubernetes name (lowercase letters, digits, dashes; not leading/trailing dash) if non-empty |

### `agent_image_pull_secret`

| | |
|---|---|
| Meaning | The name of a `docker-registry` Secret, in the agent namespace on each target cluster, that the agent and browser shell images are pulled with - for a mirror that requires authentication. |
| Environment default | `KUBEMG_AGENT_IMAGE_PULL_SECRET` (falls back to none) |
| Validation | Must be a valid Secret name (lowercase letters, digits, dashes and dots) if non-empty - the name, never the credential |
| Unset behaviour | no pull secret is named, and the install sheet offers no step to create one |

kubemg stores only the name. With one set, the install sheet's first step
creates the Secret from credentials in the operator's own shell. Debug
containers do not use it: an ephemeral container pulls with the pod it joins.
See [Air-gapped installs](../install/air-gapped.md#a-mirror-that-requires-authentication).

### `debug_image`

| | |
|---|---|
| Meaning | The image an [ephemeral debug container](../clusters/terminals-and-logs.md#debugging-a-pod-with-no-shell) runs - `kubectl debug`'s trick for a pod whose own containers have no shell to exec into. |
| Environment default | `KUBEMG_DEBUG_IMAGE` (falls back to `busybox:1.36`) |
| Validation | none beyond trimming |
| Unlike `shell_image` | there is no matching enable switch - any grant that can already exec into a pod can already ask for a debug container, and the cluster's own RBAC decides whether the write lands |

### `audit_retention_days`

| | |
|---|---|
| Meaning | How many days a proxied call stays in the audit table before the background pruner removes it. |
| Environment default | `KUBEMG_AUDIT_RETENTION_DAYS` (falls back to `30`) |
| Range | 1–3650 |
| Unusable stored value | Read as unset (the environment default applies), never guessed at |
| Clear with | `0` |

The pruner re-reads this setting on every pass, so shortening retention
takes effect without a restart.

### `session_recording_retention_days`

| | |
|---|---|
| Meaning | How long a terminal session recording (the `.cast.gz` file plus its index row) is kept. |
| Default | The **audit retention window** - not an independent environment variable |
| Range | 1–3650 when set explicitly |
| Ceiling | **Clamped down to `audit_retention_days` on read**, not refused on write, so a value that was legal when saved never becomes an error because the audit window later shortened. |
| Clear with | `0` (falls back to following the audit window) |

A recording must not outlive the audit record that says the shell was opened.

### `audit_verbs`

| | |
|---|---|
| Meaning | The comma-separated set of verbs that reach the audit **table**. Narrows a busy fleet's trail, which is overwhelmingly `list`/`get` calls nobody reads back. |
| Environment default | none - unset means every verb is recorded |
| Validation | Each entry must be one of the suppressible verbs listed in [Audit trail](../audit/trail.md#selective-audit-audit_verbs); an unrecognised verb in a submitted list is refused |
| Empty submission | Means **"back to every verb"**, never "record nothing" - the floor below still records regardless of this setting |
| Applies to | The audit table only. The structured log and any [forwarder](../audit/trail.md) still carry every verb |

Three things this selection can never suppress, whatever verbs are chosen: a
refusal or error, any streaming call (`exec`/`attach`/`portforward`/`log
-f`), and kubemg's own `replay`/`recording-get`/`recording-delete` records.

### `record_exec_sessions`

| | |
|---|---|
| Meaning | Runtime switch for interactive session recording (asciinema casts of `exec`/`attach`). |
| Environment gate | Can only be **on** if the server was started with a recording directory (`KUBEMG_SESSION_RECORDING_DIR`); `recording_available` in the response reports whether that is true |
| Effect of turning off | Stops the *next* shell from being recorded; a shell already running keeps recording |
| Effect of turning on with no directory configured | No effect - a process with nowhere to write cannot be talked into recording by a database row |

### `record_manifest_diffs`

| | |
|---|---|
| Meaning | Stores the field-level diff of a manifest write on its `update` audit row. |
| Default | **off**, with no environment variable behind it |
| Why it defaults off | A manifest can carry values as sensitive as a Secret (an inlined token in a ConfigMap, a password in a Deployment's env), so recording diffs is retained data an operator opts into |

### `kubeconfig_max_ttl_hours`

| | |
|---|---|
| Meaning | The longest a generated kubeconfig may be asked to live, in hours. |
| Default | 24 hours; no environment variable |
| Absolute ceiling | 90 days. The setting moves the ceiling within that bound, never past it |
| Range | 1 hour to 2160 hours |
| Unusable stored value | Read as unset (the 24-hour default applies) |
| Clear with | `0` |
| Stored in | **Hours**, not days, so an install can go below a day (an eight-hour shift) as well as up to a quarter |

### `mfa_enforcement`

| | |
|---|---|
| Meaning | Whose password sign-in also needs a [second factor](../access/mfa.md): `off`, `admins` or `all`. Covers local and LDAP accounts only. |
| Default | `off`; no environment variable |
| Unusable stored value | Read as `off` - a mistyped row never locks anyone out |
| Clear with | `""` |
| Takes effect | At the next sign-in. Sessions already open run to their own expiry |

### `cli_session_max_hours`

| | |
|---|---|
| Meaning | How long a `kubemg login` lasts before it has to be done again - and with it the second factor. See [The kubemg command line](../access/cli.md#how-long-it-lasts). |
| Default | 12 hours; no environment variable |
| Range | 1 to 720 hours |
| Clamped to | `kubeconfig_max_ttl_hours` at the point of use - a CLI session never outlives what a downloaded file could |
| Clear with | `0` |

### `kubeconfig_issuance`

| | |
|---|---|
| Meaning | `allowed` or `cli_only`. Under `cli_only` no agent-mode kubeconfig file is handed out; kubectl reaches agent-mode clusters through the CLI only. |
| Default | `allowed`; no environment variable |
| Not affected | Direct-mode downloads (no CLI session governs a cluster-minted token), the browser shell, machine accounts |
| Unusable stored value | Read as `allowed` |
| Clear with | `""` |

### `mcp_enabled`

| | |
|---|---|
| Meaning | Whether AI assistants may connect to kubemg's MCP endpoint. In the console: **Settings → General → AI assistants** |
| Default | On; no environment variable |
| Unusable stored value | Read as off |
| Takes effect | At once, for assistants already connected too |

[Investigate](../observability/investigate.md) does not go through it: that is on while a model is connected.

See [AI assistants](../access/assistants.md) for how one is connected. An assistant reads with the access of the person who connected it: their
clusters, their role, their namespaces. Nothing it is offered changes anything,
and every call it makes is in the [audit trail](../audit/trail.md#calls-an-assistant-made).

!!! warning "What an assistant reads leaves kubemg"
    Pod logs, manifests and events go to whatever model the assistant runs on.
    A Secret's values are never among them, and kubemg removes what looks like a
    credential from everything else: known token formats, private keys, values
    under a name like `DB_PASSWORD`. That is **a best effort**. A password
    written into a sentence, or under a name that does not say what it is, is
    not recognised.

### `password_max_age_days`

| | |
|---|---|
| Meaning | How many days a password held by kubemg lasts before its owner must choose a new one. Local accounts only. See [Password expiry](../access/password-expiry.md). |
| Default | Off; no environment variable |
| Range | 1 to 3650 days |
| Unusable stored value | Read as off |
| Clear with | `0` |
| Takes effect | At once, counted from each password's last change. An open console session whose password is now past due is held at the change screen at its next request |

### `proxy_rate_limit_per_second` and `proxy_rate_limit_burst`

| | |
|---|---|
| Meaning | How many calls one account may make into one cluster through kubemg: a steady rate per second, and a burst that may go at once before the rate applies. Every call counts - a `kubectl` command, each read behind a console page (one page across every namespace is up to fifty), a CLI session, a machine token, a shell being opened |
| Default | 50 per second, bursts of 300 - the same as kubectl's own client-side limit, so one kubectl never notices it. No environment variable |
| Range | 1 to 10000 per second; 1 to 100000 for the burst |
| Unusable stored value | Read as the default |
| Clear with | `0` |
| Takes effect | At once, for budgets already in use too |

**The limit cannot be turned off.** It protects the clusters' API servers, and
a limit somebody has to remember to enable protects nobody. The top of the range
is as far out of the way as it goes.

What happens to a call over budget:

- **It waits** for its turn, up to two seconds. The console's reads and a Helm
  install's applies are paced rather than failed.
- **Past that, it is refused** with `429 Too Many Requests` and a `Retry-After`
  header. kubectl waits that long and retries on its own; the console shows the
  message. The refusal is in the [audit trail](../audit/trail.md#refusals-kubemg-makes-itself).
- **An open stream is never cut off.** A shell, `exec`, `logs -f`, watch or
  `port-forward` spends one call when it opens and nothing after.

Each account has its own budget per cluster. kubemg's own background reads (the
alarm and event watchers) have budgets of their own, so a busy operator cannot
starve them. `kubemg_proxy_throttled_total` on the [metrics port](../install/metrics.md)
counts calls that were held back or refused.

## Branding (a separate surface, on purpose)

The console's own identity - your organisation's name and mark, an environment
banner, and a footer notice - is stored alongside the settings above but is
**not** part of `GET|PUT /api/v1/settings`. It has its own pair of routes:

| Route | Auth | Purpose |
|---|---|---|
| `GET /api/v1/branding` | **none** | What the console should draw. |
| `PUT /api/v1/branding` | admin | Writes it. |

Branding differs from a setting in three ways:

- **No environment default.** A value is either stored or absent.
- **It changes nothing the server does.** These five fields are only drawn.
- **The read is unauthenticated**, so an environment banner shows on the
  sign-in page, before anyone types a password. It carries no version, provider,
  address or cluster.

| Field | Bound | Notes |
|---|---|---|
| `organisation_name` | 60 characters | Drawn beside the `kubemg` lockup - on the sign-in page and at the top of the sidebar - never instead of it. |
| `organisation_mark` | 64 KB decoded | A base64 `data:` URI. **A URL is refused** (an air-gapped console cannot fetch it, and a remote image would beacon from the sign-in page). PNG, JPEG, GIF and WebP only; **SVG is refused** because it can carry script. |
| `banner_text` | 120 characters | Empty means no banner, which is the default. Whitespace runs are folded to one space - a pasted newline would push every page's content down. |
| `banner_tone` | `neutral`, `caution`, `critical` | A tone stored without text is not reported as a banner. |
| `footer_notice` | 160 characters | The classification or handling line, beside the release number in the footer. |
| `feedback_hidden` | true / false | Hides the footer's **Feedback** link, which opens a pre-filled public discussion on the kubemg GitHub repository. Shown by default; turn it off for an install that should not send its users there. |

An omitted field is left alone and a field sent empty is cleared - the same
convention the settings routes use.

## Mail relay and AI model (also separate)

Both hold a credential, so each has a page, a route and an encrypted row of its
own rather than a key among the settings above.

| In the console | Route | See |
|---|---|---|
| **Settings → Email** | `/api/v1/settings/smtp` | [Password expiry](../access/password-expiry.md#email-reminders) |
| **Settings → AI model** | `/api/v1/settings/ai` | [The assistant's model](../observability/ai-model.md) |

## Deployment posture (read-only, not a setting)

`GET /api/v1/settings/deployment` (admin only) reports facts about the running
process that no setting can change; they are fixed at boot:

- Whether HTTPS is enabled, and whether the certificate being served is
  self-signed, operator-supplied, or minted by kubemg itself.
- Whether the JWT signing key came from `JWT_SECRET` or was generated and
  stored in the database.
- Whether an explicit agent CA bundle (`KUBEMG_AGENT_CA_BUNDLE`) is set.
- Whether session recording is enabled, and whether the recording encryption
  key is configured.

Each fact comes back as a check with a `key`, `title`, `severity`
(`ok`/`warn`/`blocked`), `detail`, and a literal `fix` line naming the
environment variable or file to change. It is the same read the setup wizard's
preflight step shows, so you can find these facts again after onboarding.

## First-run setup routes

| Route | Auth | Purpose |
|---|---|---|
| `GET /api/v1/setup/state` | none | Reports `{"required": bool}`: whether this install still needs first-run setup. Unauthenticated because the sign-in page renders before a session exists. A database failure reads as "not required". |
| `GET /api/v1/setup/preflight` | admin | Everything the wizard cannot fix through a form: `admin_password_pristine` (the seeded administrator still holds its original password), the deployment `checks` above, and the settings `warnings` below. |
| `POST /api/v1/setup/complete` | admin | Stamps setup as finished. **Refuses (409)** while the bootstrap administrator's password is unchanged. |

## The kubeconfig policy endpoint

`GET /api/v1/kubeconfig/policy` (any authenticated user) reports
`min_ttl_seconds`, `default_ttl_seconds` and `max_ttl_seconds` - the
resolved ceiling from `kubeconfig_max_ttl_hours` above. Anyone who can generate
a kubeconfig can read it, so the form never learns the ceiling by being refused.
The kubeconfig drawer offers a fixed ladder (1h through 90d) filtered by it.

## Warnings disclosed in the console

Warnings are computed from the **effective** settings and shown verbatim on the
General Settings page and in the setup wizard's preflight step.

- **A raised kubeconfig ceiling.** Whenever the effective
  `kubeconfig_max_ttl_hours` exceeds the 24-hour default, the console shows:

    > "Kubeconfigs may be issued for up to `{duration}`. Through an agent
    > tunnel that is safe to revoke - every call re-reads the caller's grant -
    > but a direct-mode kubeconfig carries a token minted on the cluster,
    > which keeps working until it expires however the grant changes."

    This is a **disclosure**, not a refusal: the ceiling is yours to choose, and
    the console states the consequence each time.

- **A loopback public URL:**

    > "The server URL is a loopback address. An agent running inside a
    > cluster resolves it to its own pod, so it will never reach kubemg -
    > set the address the cluster can reach."

- **A plain-HTTP public URL** (when the host is not loopback):

    > "The server URL is plain http. Agent traffic and kubectl exec both
    > need TLS in production."

See also [Production checklist](../install/production-checklist.md) and
[Environment variables](../install/environment.md) for the full list of
boot-time configuration this page's defaults are drawn from.
