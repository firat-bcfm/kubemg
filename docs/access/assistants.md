# AI assistants

Let Claude Code, Claude Desktop, Cursor or another assistant answer "why is this pod crashing?" from your clusters. It reads through kubemg **as you**: your role, your namespaces, your name in the audit trail. It cannot change anything.

The assistant starts the `kubemg` command line on your machine, which passes its questions to the server. You bring the assistant and its model; kubemg brings the clusters.

## Connecting one

1. Install the [`kubemg` command line](cli.md#installing-it) and sign in: `kubemg login --server https://kubemg.example.com`. With Claude Desktop's extension you can skip the install.
2. Open **My credentials → Connect an AI assistant**, choose yours, and copy what it shows. Your server's address is already in it.
3. Ask something: *"Which deployments in production are not healthy, and why?"*

When the sign-in ends, after a working day by default, the assistant is told the command to run. Run it in a terminal and ask again; the assistant does not need a restart.

### Claude Code

```bash
claude mcp add --scope user kubemg -- kubemg mcp --server https://kubemg.example.com
```

`--scope user` makes it available in every project. Without it, Claude Code adds it to the current project only.

### Claude Desktop

**The extension**, for macOS and Windows, is one file with the `kubemg` binary inside. Download it from **My credentials → Connect an AI assistant**, or as `kubemg_<version>.mcpb` from the [releases page](https://github.com/kubemg/kubemg/releases), and open it. Claude Desktop asks for the address of your kubemg server. Then ask anything: if you are not signed in, the answer gives the command to run in a terminal.

**Or the configuration file**, on any system: **Settings → Developer → Edit Config** opens `claude_desktop_config.json`.

```json
{
  "mcpServers": {
    "kubemg": {
      "command": "kubemg",
      "args": ["mcp", "--server", "https://kubemg.example.com"]
    }
  }
}
```

Claude Desktop's *custom connectors* take an address instead of a command. They connect from Anthropic's cloud rather than from your machine, so they cannot reach a kubemg on an internal network, and kubemg has no sign-in for them.

### Cursor

**Add to Cursor** on the same page opens Cursor and asks whether to add the server. By hand, it goes into `~/.cursor/mcp.json`, or `.cursor/mcp.json` for one project:

```json
{
  "mcpServers": {
    "kubemg": {
      "type": "stdio",
      "command": "kubemg",
      "args": ["mcp", "--server", "https://kubemg.example.com"]
    }
  }
}
```

### Another assistant

Anything that speaks the Model Context Protocol over standard input and output can run `kubemg mcp --server https://kubemg.example.com`.

!!! tip "The assistant says it cannot find kubemg"
    A desktop application may not see the same `PATH` as your terminal. Put the full path in `command`: `which kubemg` prints it, or `where kubemg` on Windows.

## In CI

An agent in a pipeline has no browser to sign in with. Give it a [machine account](machine-accounts.md) token, and it reads the one cluster that token is for:

```bash
export KUBEMG_TOKEN=kmgm_…
kubemg mcp --server https://kubemg.example.com [--ca-file ca.pem]
```

`--ca-file` is for a server whose certificate the machine does not already trust. A person's sign-in needs neither: it holds the certificate trusted at `kubemg login`.

## For a whole team

Each person still signs in as themselves. What an administrator can do is put the server in front of them, and decide which others may run.

**Claude Desktop.** An owner of a Team or Enterprise plan can [upload the extension once](https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop) for everybody.

**Claude Code.** A `managed-mcp.json` on each machine, in the same form as the configuration above, gives everyone the server. It goes in `/Library/Application Support/ClaudeCode/` on macOS, `/etc/claude-code/` on Linux and `C:\Program Files\ClaudeCode\` on Windows. To allow it beside others instead, name the exact command in the [managed settings](https://code.claude.com/docs/en/managed-mcp):

```json
{
  "allowedMcpServers": [
    { "serverCommand": ["kubemg", "mcp", "--server", "https://kubemg.example.com"] }
  ]
}
```

The command has to match word for word, the address included.

**Cursor.** On an Enterprise plan, add a command entry to the [MCP allowlist](https://cursor.com/docs/enterprise/model-and-integration-management) in the team settings, for example `kubemg mcp *`. It allows the server and does not install it.

**Turning it off.** [`mcp_enabled`](../reference/settings.md#mcp_enabled) stops every assistant at once, the ones already connected too.

**Paying for it.** An assistant runs on the plan of the person who uses it. A Claude Team plan also includes monthly API credits, which an owner claims on claude.ai; with a key from the Claude Console they can pay for [Investigate](../observability/investigate.md) in the console, for people who have no assistant of their own.

## What it reads

Each tool is something the console already shows, cut down to what answers a question.

| Tool | What it reads |
|---|---|
| `clusters_list` | The clusters you may reach, your role and namespaces on each, and whether the agent is connected |
| `diagnose` | One workload or pod in one answer: conditions, events, container states, the log before the last restart, what it depends on, recent changes made through kubemg |
| `resources_list` | The objects of one kind, cluster events and custom resources included |
| `resource_describe`, `resource_yaml` | One object's conditions and events, or its manifest. Never a Secret's values |
| `pod_logs`, `workload_logs` | The last lines of one container, or of a workload's pods together |
| `dependencies` | What a workload needs, and which of it is missing |
| `traffic_map` | The way from a route or a Service to its pods, and the hop that is broken |
| `metrics` | The console's own charts, by name |
| `logs_search` | The cluster's log datasource, gone pods included |
| `alerts_list` | Alerts firing now |
| `audit_search` | Who did what through kubemg. Only your own calls, unless you are an administrator |
| `helm_releases` | Releases with chart, version, revision and status |
| `waste_report`, `capacity` | Over-asked requests and unused storage, and each node's room. `capacity` needs access to the whole cluster |
| `vulnerabilities` | Workloads with known vulnerabilities, where a scanner is connected |

A long answer is cut, and says so. `metrics`, `logs_search` and `alerts_list` need the [datasource](../observability/datasources.md) they read.

## What it can never do

- **Change anything.** No tool writes, opens a shell or forwards a port, whatever it is told by a person or by a line in a log.
- **Read a Secret's value**, or a Helm release's values.
- **Reach further than you.** It holds no access of its own: take away your grant, and it has lost it too.
- **Ask without leaving a record.**

## What holds while it reads

- **It sees what you see.** A namespace outside your grant is refused, and the assistant is told whether kubemg or the cluster refused. It can suggest a command; you run it.
- **Logs and manifests are filtered.** They pass through a filter for things that look like credentials, which is a best effort: see [what an assistant reads leaves kubemg](../reference/settings.md#mcp_enabled).
- **Everything it asks is recorded**, under your name and marked as an assistant's. See [Calls an assistant made](../audit/trail.md#calls-an-assistant-made).
- **Ending your sign-in ends it.** `kubemg logout`, or **End** under **My credentials → CLI sessions**, and the next question is refused.

!!! warning "An assistant in a terminal also has your kubectl"
    Claude Code and Cursor can run commands, and `kubectl` on the same machine does whatever you may do. Connecting kubemg does not change that. Give the terminal [read-only access](read-only.md) as well.
