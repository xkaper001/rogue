# Database

Each workspace has one SQLite file, `case.sqlite`. The records are described in [Actions and data](04-actions-and-data.md#records). This doc gives their exact shape.

## Rules

- Every table has an integer `id`. People see the readable number (`E-014`), taken from `counters` in the same transaction, so two actions finishing together never share one.
- Times are UTC. The interface shows local time.
- Foreign keys are on. Nothing that evidence or the log refers to can be deleted by accident.
- Whether something is in scope is worked out from the current scope, never stored on an asset.
- Commands store a [placeholder](02-safety.md#credentials-in-commands) in place of any credential the operator gave Rogue.
- Lists of allowed values, such as states, are enforced by the database as well as the code.

## Tables

### Scope

| Table | Main columns |
|---|---|
| `scope_revisions` | number, created at, created by, permission type, client reference, expires at (optional), testing hours and time zone (optional) |
| `targets` | `T-` number, type (`ip`, `cidr`, `domain`, `wildcard`, `app`), value, first and last address for ranges |
| `scope_entries` | revision, target, rule (include or exclude), covers (website or whole server), web ports, confirmed addresses |
| `name_lookups` | name, its last known addresses, the name it points to, when. Used when a [lookup fails](02-safety.md#exclusions) |
| `counters` | the last number given out for `T-`, `E-`, `F-` and `R-` |

Revisions and their entries can be added, never changed.

### What was seen

| Table | Main columns |
|---|---|
| `assets` | kind (host, domain, app), value, first seen, last seen |
| `associations` | domain asset, address asset, evidence, state (pending, allowed, excluded), decided by, decided at |
| `services` | asset, port, protocol |
| `service_observations` | service, state (including not tested), product, version, seen at, evidence, observed or inferred |
| `web_pages` | asset, URL, status, size, title, redirect, technologies (what the site is built with), evidence |
| `leads` | evidence, asset, service, title, suggested severity, state (new, used, dismissed) |

The current state of a service is its newest observation. Older ones stay as history.

### Work

| Table | Main columns |
|---|---|
| `jobs` | goal, chat, mode, scope revision, brief, limits, who let it start first and when (stored as `plan_approved_by` and `plan_approved_at`), amount used, state, reason, started, ended |
| `plan_steps` | job, position, what, why, depends on (only in goals from an older Rogue), state, result, reason |
| `plan_changes` | job, step, what changed, reason, time |
| `actions` | job, plan step, actor, kind, exact command or MCP call, tools host, asset, risk, state, scope revision, time limit, tool path, version and hash, started, ended, reason |
| `action_targets` | action, address or name, scope result |
| `approvals` | action, exact command, tools host, answer, answered by, answered at |
| `declines` | target, kind, the name it came from, who, when, and when the operator [asked for it again](02-safety.md#agent) |
| `always_allowed` | kind, target, fields, field limits, scope revision, who, when, ends at |
| `credentials` | name, where it is kept (keychain or environment variable), the name to look it up by. Never the value |
| `settings` | the workspace's own answers, such as whether tools may run without the gateway, and which MCP servers are on |
| `blocked_connections` | action, address, port, time |
| `ai_usage` | job, chat, provider, model, tokens, cost, time |

The monthly spending limit covers every workspace, so its total is kept in `~/.rogue`, not here.

### Evidence and findings

| Table | Main columns |
|---|---|
| `evidence` | `E-` number, action, kind (output, import, note, screenshot), file path, SHA-256, size, incomplete, sensitive, type (what a server calls a result that is not text), deleted at, deleted by, reason |
| `findings` | `F-` number, written by, title, summary, severity, state, discarded, what is uncertain, fix, asset, service, scope revision |
| `finding_evidence` | finding, evidence, lines |
| `finding_revisions` | finding, what changed, who, when |
| `finding_draft` | the answers of the one finding that is not finished |
| `reports` | `R-` number, title |
| `report_revisions` | report, text as JSON (title, who it is for, one text for each section, paths), saved at, who (operator or agent) |
| `report_findings` | report revision, finding, finding revision |
| `report_draft` | what the operator is writing, as JSON, saved at. One row, gone once it is saved as a version |
| `checklist` | target, item, state (done, skipped), reason, who, when. Only what a person decided: what the case proves is worked out each time |

### Agent, graph and log

| Table | Main columns |
|---|---|
| `chats` | target, or none for the whole engagement, the AI that read it last, the first turn it may read |
| `chat_shared` | chat, what the operator lets the agent read there without asking again |
| `chat_turns` | chat, job, role, text, time, and for a summary the last turn it covers |
| `tool_calls` | chat turn, tool, input, result, state, action |
| `tool_call_evidence` | tool call, evidence it quoted, so that deleting evidence can also clear the copy |
| `aliases` | kind (`HOST` or `DOMAIN`), number, the real name. Used in [what the AI sees](05-agent-and-decisions.md#the-agent) and in [exports](04-actions-and-data.md#reports-and-exports) |
| `graph_nodes` | type, label, the record it came from |
| `graph_links` | from, to, label, confidence, evidence |
| `graph_pins` | type and label of what a person pinned |
| `log` | time, actor, event, details, hash of the entry before, own hash |

- The log can be added to, never changed. Someone with the file could still edit it, so each entry includes the hash of the one before, and every report and export prints the latest hash. A change made after a report was issued can then be detected. A change made before it cannot.
- The graph can always be rebuilt from the other tables. Rogue builds it in memory each time and leaves `graph_nodes` and `graph_links` empty. Only what a person pinned is saved. A credential node never holds the secret itself.

### Search

One full-text index covers assets, services, findings, notes and evidence text. It serves `Ctrl+K`.

## Indexes

Index every foreign key, plus: asset value, service by asset, port and protocol (unique), observations by service and time, actions by state, evidence by SHA-256, findings by state, links by both ends, and the log by time.

## Deleting

- A person may delete the content of one piece of evidence, after a clear warning. The agent never can.
- The number, SHA-256, who deleted it, when and why are kept, and the deletion is logged.
- Everything copied from it goes too: search text, tool results in chats, and copies in backups. Turn on SQLite's `secure_delete` and also the full-text index's own `secure-delete`, which is separate. Do not promise that the data is gone from the disk: SSDs and backups made outside Rogue may keep copies.
- Findings that used it return to Needs review. Facts that came only from it are removed.
- Say plainly that Rogue cannot remove it from reports already exported, or from an AI provider it was already sent to.
- A person may also delete a whole workspace, after typing its name.
