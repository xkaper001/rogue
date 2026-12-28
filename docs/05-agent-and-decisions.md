# Agent and decisions

A main AI model plans and explains. Plain code enforces the limits. People confirm the results.

## The agent

- One session per target, plus one for the whole engagement. Save every turn and tool call, so a restart loses nothing. An action interrupted by a crash is marked interrupted and never re-run automatically.
- A goal becomes a visible [plan](#plans) of short steps. The operator can pause, stop, redirect or take over at any time.
- Set limits for each goal: steps, time and money. Warn at 90%, then stop and report when one is reached. The usual limits are 100 requests to the AI, 2 hours of work and $5. Time spent waiting for the operator does not count. A question outside a goal has the same limits. A limit is checked before each request, so a tool that is already running may finish. Before a request, the length of the answer is cut to what the money that is left can pay, and to the most that the model writes, if the service says it.
- The operator can let a goal that reached a limit use as much again.
- A goal needs Assist, and is worked on in the chat about the whole engagement. In Direct the agent answers questions and suggests single steps.
- One goal at a time in a workspace, and the agent does one thing at a time. A message written while it works is read before its next step.
- Limit AI spending per job and per month. Count retries and compaction too. A money limit needs the model's price. Take it from the service's own list of models where that is certain, and ask for it otherwise, see [What a service says about a model](#what-a-service-says-about-a-model). Without a price, use a limit of 1 million tokens per job, which can be changed.
- Notice repetition with plain rules, such as the same action on the same target with no new result. Then pause the step and say so: after the same call with the same result three times, or six things in a row that did not work.
- Do not retry a refused or declined action in a different form. Rogue [enforces this](02-safety.md#agent), rather than only asking the model.
- If the AI service is busy, try again up to three times, with a longer wait each time.
- Claims about the case must cite evidence IDs. Rogue checks that cited IDs exist.

**Tools:** `case_summary`, `what_changed`, `list_ports`, `port_history`, `get_evidence`, `list_findings`, `propose_finding`, `graph_paths`, `load_skill`, `vpn_status`, `run_action` (typed), `shell` (raw), and read-only `read`, `grep`, `find`, `ls` limited to the workspace. File tools must block path traversal, symlinks that lead out, and `.rogue/`. They follow no link at all. Reading any file asks first, as for evidence, and evidence itself is read only through `get_evidence`. What Rogue already read out of evidence, such as ports and pages, needs no question.

**First draft of a report:** only when the operator asks, the AI gets one request with one tool, `write_report_draft`, and no other. It sees the scope, the open ports, what was run and the findings that a person confirmed, all through the same filter. The draft becomes a version of its own that is marked as the agent's. It never replaces a person's text, and it is not exported until a person goes on from it and saves it. In Autonomous mode it is refused, because no brief covers it.

Evidence in a format Rogue reads, such as an nmap scan, is given only as those records if the original also holds something excluded.

**Outbound text:** apply, in order, exclusion filtering, secret redaction, optional pseudonyms (`HOST-1`, `DOMAIN-1`) and size limits. Secret hiding cannot be turned off. This happens right before every request, to the whole conversation, so an exclusion added later also counts for older messages. If the scope or a credential cannot be read, nothing is sent.

- **Exclusions:** in results that Rogue can read, the records about excluded systems are left out. In any other output, a line that names one is dropped, with the lines after it that name no other machine. In a short message only the name is replaced.
- A subdomain of an excluded name is hidden too, unless it is in scope by itself. So is a name that is known to lead to an excluded address.

**Sharing evidence:** Ask before sharing evidence, on by default. The question shows the exact text. The operator can share this text, everything from this evidence in this chat, or nothing. Autonomous asks once, in the brief, and only for evidence from that job.

**Sift:** shrink long output only for the model. Keep errors and warnings, say what was left out, and name the evidence ID with the full copy.

**Compaction:** at 80% of the context window, summarise older turns. Rebuild scope, ports, findings and evidence IDs from the database, never from the model's memory. Archive the full history. If that is not enough, the oldest tool results are left out.

**Untrusted text:** every tool result is sent between tags with a random name that changes with each piece of work, and the instructions say that nothing between them is an order. This only helps the model. What protects the targets is that the action engine checks every step, whatever the model believes.

**Output styles:** Terse, Concise (default), Detailed, Report.

**Who pays for AI:** the first version includes no free AI. People use their own key or a local model, and Learn's built-in lessons and hints work without either. When setting up an online service, suggest setting a spending limit with that provider.

**Providers:** custom base URL, model list with a search and manual entry, key from an environment variable, keychain or none, context window, and reasoning level. "Test connection" sends only synthetic data, and checks that the model can use tools. The address must use https, unless it is this computer or a private address, and redirects are not followed, so neither the key nor the case can end up elsewhere. What the service says about price and size is [taken over where it is certain](#what-a-service-says-about-a-model). Changing provider or model asks what earlier context to share: the chat so far, or nothing. What an earlier AI was not shown stays hidden from the next one.

**What counts as a secret:** private keys, authorisation and cookie headers, bearer tokens, passwords and API keys in `name=value` form, common cloud and code-host key formats, JWTs, password hashes and email addresses. Pseudonyms are off until the operator turns them on. They stay the same within a workspace, longer names are replaced before shorter ones, and replies are turned back into real names only on the operator's screen.

### Addresses Rogue knows

The address field suggests these, so that nobody has to look one up. A key is sent there, so each one comes from the service's own documentation, read on 28 December 2026. Any other address can be typed.

| Service | Address | Documentation |
|---|---|---|
| OpenRouter | `https://openrouter.ai/api/v1` | [Quickstart](https://openrouter.ai/docs/quickstart) |
| OpenAI | `https://api.openai.com/v1` | [API reference](https://developers.openai.com/api/reference/python/) |
| Groq | `https://api.groq.com/openai/v1` | [OpenAI compatibility](https://console.groq.com/docs/openai) |
| Experiential Labs | `https://api.experientiallabs.ai/v1` | [Developer resources](https://www.experientiallabs.ai/agents) |
| Vercel AI Gateway | `https://ai-gateway.vercel.sh/v1` | [AI Gateway](https://vercel.com/docs/ai-gateway) |
| Mistral | `https://api.mistral.ai/v1` | [Migration guides](https://docs.mistral.ai/resources/migration-guides) |
| Together | `https://api.together.ai/v1` | [OpenAI compatibility](https://docs.together.ai/docs/inference/openai-compatibility) |
| DeepInfra | `https://api.deepinfra.com/v1/openai` | [Chat completions](https://docs.deepinfra.com/chat/overview) |
| Ollama, on this computer | `http://localhost:11434/v1` | [OpenAI compatibility](https://docs.ollama.com/api/openai-compatibility) |
| LM Studio, on this computer | `http://localhost:1234/v1` | [OpenAI compatibility](https://lmstudio.ai/docs/developer/openai-compat) |

### What a service says about a model

Rogue asks a service for its list of models when the operator chooses one, and reads from the same answer what a model costs, how much it reads and how much it writes at most. It asks nobody else: there is no price list in Rogue, and no third service learns which model is used.

The spending limit counts with the price, so **a wrong price is worse than none**:

- The unit comes from the service's documentation of that shape, or from the name of the field if that says it, never from how large a number is. In any other shape the price is not known.
- Both prices must be there, as a plain decimal number. Where the unit is one token, only as text. Below zero, not a number, or over $10,000 for a million tokens means not known. So does 0, unless the service marks the model as free in a way it documents.
- If the price depends on the length of a request or on the time of day, the highest one counts and the screens say "up to". The limit is then reached too early rather than too late. A discount is not counted either.
- If the service also charges for something that Rogue does not count, such as a fee for each request, the price is not known, and Rogue says why. Prices for what Rogue never asks for do not matter: pictures, sound, web searches and keeping a text for later.
- Two different entries for one model mean that neither is certain.
- **What the operator typed wins.** The same model or a new list never replaces a typed price or context window, and Rogue says so when the service says something else. Another model starts with its own.
- Each price is kept with where it came from and when. Rogue never refreshes one in the background. When the model page opens again and the service has another price for a model whose price came from it, Rogue takes the new one and says so.
- One strange entry or field counts as missing and spoils nothing else.

| Service | What Rogue reads | Where its documentation says so, on 28 December 2026 |
|---|---|---|
| OpenRouter | `pricing.prompt`, `completion` and `internal_reasoning` in dollars for one token, `overrides` for long requests and hours of the day, `request`, `-1` for a price that varies, `:free` for free models, `context_length`, `top_provider`, `name` | its API description in [OpenRouterTeam/typescript-sdk](https://github.com/OpenRouterTeam/typescript-sdk/blob/main/.speakeasy/in.openapi.yaml), and [Models](https://openrouter.ai/docs/guides/overview/models) |
| Vercel AI Gateway | `pricing.input` and `output` in dollars for one token, `input_tiers` and `output_tiers`, `context_window`, `max_tokens`, `name` | [REST API](https://vercel.com/docs/ai-gateway/sdks-and-apis/rest-api) |
| Groq | `context_window`, `max_completion_tokens`, `name`, `supported_features`, and `pricing` in the shape of OpenRouter | [API reference](https://console.groq.com/docs/api-reference) for the first. The rest is from its real list on that day, where the prices are those of [its page of models](https://console.groq.com/docs/models) |
| Experiential Labs | `input_cost_per_million_tokens_usd` and `output_cost_per_million_tokens_usd`, the same in billionths of a dollar in `pricing` with `long_context`, `context_window_tokens`, `maximum_output_tokens`, `uncensored`, `supports_…`, `data_policy` | its real list on that day. The name of each field says its unit |
| Together | the bare list, `context_length`, `display_name`. Its prices are numbers without a documented unit, so they are not read | [togethercomputer/together-py](https://github.com/togethercomputer/together-py) |
| Mistral | `max_context_length`, `name`. It gives no price | [Models](https://docs.mistral.ai/api/endpoint/models) |
| DeepInfra | `metadata.context_length`. Its prices are not read, because the documentation does not describe them | [Models](https://docs.deepinfra.com/api-reference/models/openai-models) |
| vLLM | `max_model_len` | [vllm-project/vllm](https://github.com/vllm-project/vllm) |

**What a model can do** also comes from that list, where a service says it: whether it chats, uses tools, thinks and reads pictures, whether the service marks it as uncensored, whether what is sent is kept, and whether it may train a model. This only informs. It never blocks a choice, because a service can be wrong, and the test with a tool decides. Silence is not a no, so Rogue then shows nothing.

**Rate limits** are not in that list. Some services write them beside an answer, in `x-ratelimit-limit-requests` and `x-ratelimit-limit-tokens`. Rogue reads these two from the answer to its own test message and sends nothing more for them. Only whole positive numbers count. The headers do not say for how long a limit counts, and it differs: [Groq](https://console.groq.com/docs/rate-limits) counts requests for a day and tokens for a minute, others count both for a minute. So Rogue never names a time. The limits only inform and change nothing the agent does.

## Plans

A goal becomes a plan: a short list of steps, kept as structured data outside the model so it can be shown, resumed and checked. This probably matters more to results than which model is used.

**Each step holds:** what it does, why, which steps it depends on, its state, its actions, the evidence it produced and a one-line result. States are `waiting`, `running`, `needs you`, `done`, `skipped`, `failed` and `interrupted`. Skipped and failed steps always give a reason.

**Approval:** in Assist and Autonomous, the operator approves the plan before it starts. To write the plan, the agent may only read the case. If the plan changed after it was shown, the approval does not count. The operator can remove, reorder or edit steps first.

- Approving a plan approves its direction, not its commands. In Assist, each step that reaches a target is still asked about, as [Safety](02-safety.md#who-gets-asked) says.
- In Autonomous, the plan is approved after the brief, and work starts once both are approved.
- Without a goal, the agent in Autonomous only reads the case and answers. A goal set in Assist cannot go on in Autonomous, because it has no brief. One with a brief can go on in Assist, where each step is asked about.
- Time that Rogue waits for the agreed testing hours does not count as work. A new scope revision stops the running tool, and the goal stands still until the operator looks at the brief again.
- In Learn, the plan is only a suggestion, and the person starts each step.

**Changes:** the agent may add, remove or reorder steps as results arrive. Show each change with a short reason, and keep finished steps. This needs no new approval while the goal stays the same, because step approvals and the brief still apply. A new goal needs a new plan and a new approval.

**Resuming:** save the plan after every change. After Rogue closes or disconnects, show the plan and wait for the operator to continue. Ask before repeating an interrupted step.

**Ending:** stop when the goal is met, a limit is reached or no step can continue. Then say what was done, what was found and what is left.

## MCP and skills

- MCP over stdio and Streamable HTTP, plus the older SSE. There are presets for Burp Suite and Ghidra.
- The Ghidra preset fits LaurieWired's GhidraMCP 2.0.0 and only reads and annotates programs that are open in Ghidra. Rogue does not install it. The operator gives the command that starts it, or its address.
- Every tool has a risk label. Unlabelled tools count as active. Servers are off for new workspaces.
- Stdio servers get a minimal environment. Plain HTTP is allowed only for local or private addresses.
- MCP calls pass through the action engine. Servers that contact targets send their traffic through Rogue's [traffic proxy](#traffic-proxy), so the gateway covers it wherever the server runs.
- Allow a server's tools by name. New or unknown tools start switched off. So does a tool whose description or fields changed, until the operator looks at it. A label comes from a preset or the operator, never from the server.
- The agent has two tools for all servers together: one lists what is allowed, with the server's own words as untrusted text, and one makes a call. A server never adds a tool of the agent.
- Rogue reads the target of a call only where a preset says how. Otherwise it is [unclear](02-safety.md#who-gets-asked). A call that names anything excluded, in any spelling, is refused.
- Signing in to a server with OAuth is not supported. A token goes to the keychain.
- A server that cannot use the traffic proxy is outside the gateway. Say so in the interface. It may contact targets only in Assist, with approval for each call. In Autonomous, those steps are skipped and listed.
- **Skills** are folders of instructions (`SKILL.md`) from the separate `rogue-skills` repo. They contain no scripts and grant no permissions.
- The skills index is signed. Check its Ed25519 signature against a trusted key built into Rogue, check each file's SHA-256, refuse an index older than the last one seen, and keep a copy for offline use.
- Skills for a tool install when Rogue finds that tool on the host, and skills for an MCP server when the operator adds that server. Skills marked intrusive start switched off.
- Keep trusted public keys in a list so they can be rotated. A build without any trusted key downloads nothing.
- Every file is checked again each time the agent reads it. A plugin that becomes intrusive in a newer version switches off.
- **The index** is `index.json`, with its signature beside it in `index.json.sig`. That file is `{"keyId": …, "sig": …}`. `sig` is the signature in base64, over the exact bytes of the index. Nobody signed `keyId`, so Rogue ignores it and tries each key it trusts.

| Field | What it holds |
|---|---|
| `schema` | `1` |
| `generated` | the date and time. An index with an earlier one than Rogue has seen is refused |
| `plugins` | for each: `name`, `displayName`, `version`, `description`, `risk`, `tools` it belongs to (each with `id` and `bin`), `autoInstall`, `mcp` (a list of server presets it belongs to, today `burp`), `baseUrl` (https), `skills` and `files` |
| `skills` | `name`, `description` and `risk`, which may not be higher than the risk of its plugin. The text is in `skills/<name>/SKILL.md` |
| `files` | `path`, `sha256` and `size`. Rogue gets each from `baseUrl` followed by the path. Only `.md` files, at most 256 KB each |

- `autoInstall` counts only for passive plugins.
- Other fields are ignored. That includes `minRogue` and the versions in `tools`: Rogue has no release number yet, and only shows what a tool says about its own version.

### Traffic proxy

Burp Suite and similar servers may run on the operator's computer, which is a different network from the tools host. There, the same address can be a different machine. So their traffic goes through Rogue:

```
Burp ──▶ Rogue on this computer ──▶ SSH ──▶ helper behind the gateway on the tools host ──▶ target
         (login, scope check)              (firewall, name lookups, VPN)
```

- The proxy speaks SOCKS5, and only its part for connections. On this computer it listens only on the local address, at a random port, with a random username and password for each workspace and each start. It is there only while a server that needs it is on.
- **Two checks.** Rogue first checks the name or address and the port against the scope. Only what is clearly in scope passes: excluded, unclear and not yet confirmed destinations are refused. It checks again once it is known which address a name led to. Then the traffic leaves through the [gateway](02-safety.md#the-gateway) like that of any other tool, so scope, exclusions, VPN, testing hours, speed limits and the list of blocked connections apply there on their own. Names are looked up there too. How it gets there is in the [runner protocol](12-runner-protocol.md#the-traffic-proxy).
- **Whole websites only.** The proxy sees no pages. Where one page is excluded, or only some pages are allowed, it refuses the website.
- **Name lookups for the check** are used again for up to a minute. If an excluded name has moved, the gateway gets the new address then.
- A new scope closes the connections it no longer allows, at once. If the proxy, SSH, the VPN or the gateway stops, or the testing hours end, the server has no connection. Nothing falls back to a direct one. What was open is never resumed. The proxy itself comes back with the connection or the VPN, with the same login, but not after an emergency stop: then a person or the next request starts it.
- **Room:** it may open 50 connections a second, and tools share the rest of what the workspace may send. While one large scan uses everything, the proxy waits.
- **Log:** each destination is noted once while the proxy is on, whether it was reached or refused, and never what was sent. After 500 destinations the log only says that there are more.
- **Set once:** when the server connects, Rogue's own code points it at the proxy, turns on name lookups through it, empties every list that sends traffic another way, and reads the settings back. If a part of them is missing, has an unknown shape or did not change, the server is not connected and the operator is told why. The settings tools are never offered to the agent.
- **Watch, do not re-check:** when a server says that it sent a request of the agent, that request must have shown up at the proxy, as a new connection to that name and port or as something sent on an open one. If it did not, someone has changed the settings: switch the server off in this workspace, pause the agent and tell the operator. A request that the server refused, or did not answer in time, proves nothing and raises no alarm. The operator's own browsing to the same website at the same moment can hide a miss. The next request then shows it.
- **Site names:** the proxy cannot see inside HTTPS. Before sending a request for the agent, compare its `Host` header and address with scope, and refuse it if they do not match. A website with an excluded page is refused as a whole.
- **One workspace at a time** for each server, also between two Rogue programs, because the setting covers everything the server sends, including the operator's own browsing through Burp.
- **Afterwards:** ask before restoring the server's old settings, because open tabs could then reach targets directly. Without a yes it stays pointed at a proxy that is gone, and has no connection. After a crash, Rogue asks when it opens again. Old settings that hold a password are kept in the keychain only. Settings that someone changed since are left alone.
- It needs a tools host with the gateway on. Without one, the server can only be read.

**Burp Suite:** the operator must turn on "Enable tools that can edit your config" in Burp's MCP tab, and allow the target hosts there so that Burp's own popup does not stall unattended work. While that setting is on, any program on this computer may be able to change Burp's settings. Rogue sets both the user's and the project's settings, because a project can override the user's. An extension in Burp that opens connections by itself, without Burp's own functions, does not take the proxy, so use only extensions you know. Collaborator may not work, because it needs an outside server, and its tools start switched off. Until the [real Burp test](17-burp-test.md) passes, Burp uses the proxy but contacts targets only in Assist, with approval for each call.
