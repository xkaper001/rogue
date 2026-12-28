# Actions and case data

## The action engine

```
request → resolve → scope check → policy → approval → run → evidence → parse → case update → event
```

An **action** has an ID, actor (`operator` or `agent`), kind, exact command or MCP call, tools host, selected asset, risk (`passive`, `active`, `intrusive`), declared targets and state.

States: `proposed`, `waiting_approval`, `queued`, `held`, `running`, `done`, `failed`, `refused`, `declined`, `skipped`, `interrupted`, `cancelled`.

- **Typed actions first.** Provide the built-in actions in the [action catalogue](10-action-catalogue.md), which build an argument list from validated fields. Their targets are known, not guessed. Pass arguments as an array locally, and quote each one safely for SSH.
- **Raw shell second.** Free-form commands are allowed but go through `cmdscan`.
- **Calls to an MCP server** are actions of the kind `server_call`. They run on the operator's computer, never on the tools host, and take no credentials. Rogue asks the server for its tools again before each call, so a tool that changed is refused. The input is limited to 64 KB, and saved with its secrets hidden. The default time limit is 5 minutes. A call that only reads does not wait for the VPN or for other actions.
- Check scope again after any edit, and again immediately before running.
- An approval covers one exact command on one host. If either changes, or a name now leads elsewhere, the action is refused with the reason and has to be started again. "Always allow" is [narrower than it sounds](02-safety.md#agent).
- Several actions can run at once. Limit concurrency per tools host (default 3) and queue the rest.
- Cancelling must stop the whole process tree, including on the SSH host. Killing only the local `ssh` client is not enough.
- Commands get no stdin, and run in an empty folder as another user. A target file named in a command is copied there, so it must be in the current folder and named without a path. Default time limit for hand-written commands: 10 minutes, configurable. Built-in actions have [their own](10-action-catalogue.md#fields-time-limits-and-results).
- What a server answers is saved before anything reads it: its text as one piece of evidence, and each picture or other file as another. Those files are never shown or sent to the AI.
- If evidence cannot be saved, mark the action failed and say so clearly. Never drop it silently.

Who is asked before an action runs is defined in [Safety](02-safety.md#who-gets-asked).

## Case data

```
<workspace>/
  .rogue/workspace.json   settings and references
  .rogue/case.sqlite      scope, records, chats and the log
  .rogue/vpn/
  evidence/  reports/  exports/
```

- User-level files stay in `~/.rogue` (`ROGUE_HOME`). Workspaces default to `~/Rogue/Workspaces`, or the folder chosen in Settings (`ROGUE_WORKSPACES`). `~/.rogue` also holds `drafts/`, for workspaces that are not finished, and `recent.json`, which is what Home shows without opening each case. `lab.json` remembers where the practice lab runs and which workspace belongs to it.
- See the record list below. The exact tables are in [Database](11-database.md).
- Use numbered migrations in transactions. Back up `case.sqlite` before migrating it. Use one database per workspace, SQLite full-text search for `Ctrl+K`, and keep large output as files.
- Keep readable IDs: `T-001`, `E-001`, `F-001`, `R-001`. Create them safely when several actions finish together.
- Private files use mode 600. Write JSON atomically.
- Rogue does not encrypt cases itself. It relies on disk encryption, checks for it on this computer and on each tools host, which briefly holds tool output, and warns clearly when it is off or cannot be confirmed.

**Imports:** content is sniffed, not trusted by extension. Nmap XML must reject DTDs and external entities. Importing the same file twice for one target adds nothing. Imports are all-or-nothing. What a file says about an excluded host stays in the original only. Rogue imports nmap XML, ffuf and nuclei JSON, and gobuster text.

**Parser limits:** every parser has a size and a time limit. When one is reached, keep the raw evidence, mark the parsing as incomplete and tell the operator. A parser must never crash the engine.

**Port history:** a newer *closed* replaces *open* but keeps history. A port missing from a scan is "last seen open", never closed. A port the gateway blocked is "not tested", which says nothing about the port.

**Graph:** typed nodes (host, service, domain and finding so far) and labelled links between them, each with an evidence ID where there is one. It answers neighbours, shortest paths and reachability, with an 8-hop default limit and protection against loops. It is made from the case in memory each time somebody needs it, so it can never disagree with the case. The agent and the screens use the same code, and the agent's copy never holds anything excluded.

### Records

| Record | Holds |
|---|---|
| Target | what the operator is allowed to test |
| Asset | a host, domain or app that was seen |
| Action | who asked, exact command, host, risk, state |
| Approval | which exact action was allowed, by whom, when |
| Evidence | raw output or import, SHA-256, where it came from |
| Service observation | port, state, product, version, when seen, evidence ID, and whether the service was observed or inferred |
| Association | an IP linked to a domain, waiting for review |
| Finding | who wrote it (person or agent), title, summary, severity, [state](#finding-states), what is uncertain, fix, evidence IDs, scope revision |
| Report | text, saved revisions, the findings used |
| Chat | turns and tool calls for each target and for the engagement |
| Graph | nodes and links built from the records above |

### Finding states

| State | Meaning |
|---|---|
| **Needs review** | new, whoever wrote it, or confirmed earlier but its evidence has changed since |
| **Confirmed** | a person says the evidence supports it |
| **Fixed** | a person says the problem is gone, with evidence from a new check |

- Only a person can move a finding between states. The one exception is that Rogue moves a confirmed finding back to Needs review when its evidence changes.
- A discarded finding leaves the board but is kept in the case, so the agent does not suggest it again.
- Every finding has one number, such as `F-005`, for its whole life.

## Reports and exports

- Reports from findings, with saved revisions, `$EDITOR` support and flags when a finding has changed since.
- What can be exported: the report as PDF, HTML or Markdown, the findings as CSV, JSON or Markdown, the evidence as a zip, and everything as a zip. A report is always the last version that a person saved. A finding that nobody confirmed is only named by its number.
- A file goes to `exports/` in the workspace with mode 600. It is written completely or not at all, and never over another file. What is left when Rogue is killed halfway is removed when the workspace opens again. Each export is written to the log with the name and the SHA-256 of the file.
- **Hide passwords and keys** is on for every export. It replaces the workspace's own credentials and [whatever looks like a secret](05-agent-and-decisions.md#the-agent), in text, commands, file names and the manifest. Turning it off needs a second yes after a warning, counts for one export, and is written to the log. It can miss unusual formats, so read a file before you send it.
- **Replace names with aliases** is off unless asked for. It uses the same aliases as the text for the AI, also in evidence. It is not a guarantee.
- A zip holds `manifest.json`, with the SHA-256 of each file and of the original it was made from, and whether they differ. It also lists deleted evidence, and what was left out and why.
- While something is hidden or replaced, evidence that is not text, or is over 4 MB, stays out, because Rogue cannot check it. Colours are taken out of evidence and other hidden characters are written as `\u001b`. Without hiding, evidence is copied exactly.
- VPN profiles, credentials, the database, settings, drafts and chats are never exported.
- Text from a target means nothing in any format: no formula in a CSV cell, no tag in HTML, no link or image in Markdown or PDF. The HTML page is one file with no scripts, and its own policy lets it load nothing. Evidence always ends in `.txt`, so it never opens as a page.
- A character that the PDF's font does not have, such as a Chinese one, is written as `\u4e2d`.

## Command line

```
rogue [workspace]
rogue new | open | import <workspace> <file>
rogue run <workspace> <action> <target>     # same engine and approvals
rogue run <workspace> command "<command>"   # your own command
rogue graph | changes | export <workspace>
rogue vpn <workspace> add | connect | status | disconnect
rogue mcp list                              # the MCP servers you added
rogue inventory | runner | version
rogue completion bash | zsh | fish | nushell | powershell   # for your shell
rogue man                                   # a manual page, for man
```

Add `--json` where output is useful to scripts. If approval is needed and there is no terminal, refuse and do not run.

- Help and errors have colours only in a terminal, and none if `NO_COLOR` has any value. What `rogue runner` prints is for Rogue itself and stays plain.
- `rogue new` asks one question at a time. With `--permission` it asks nothing and takes every answer from flags, for scripts.
- `rogue`, `rogue <workspace>` and `rogue open` show the screens. Without a terminal, or with `--json`, the last two print the scope, ports and last actions instead.
- `rogue run` connects the workspace's VPN first. `rogue vpn <workspace> connect` shows what the VPN reaches, and stays connected until you press Ctrl-C.
- `rogue graph` prints each connection and the evidence for it. `rogue changes` compares the last scan of each host with the one before.
- `rogue export` writes everything as a zip, or what `--as` names, and prints where the file is. `--aliases` replaces names. `--with-passwords` hides nothing, and needs a yes in a terminal.
- `rogue mcp list` contacts no server. Servers are added, and their tools allowed, only in the screens.
- Built-in actions print what was found. Your own commands print their output, without control characters.
- Every command that opens a workspace says **not enforced** while there is no gateway.
