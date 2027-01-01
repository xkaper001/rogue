# Safety

Safety is decided by plain code and people, never by a model.

## Rules that must never break

These come before features, looks and speed.

1. **Every command or network action takes one path.** Operator, agent, MCP and CLI all go through the action engine ([Actions and data](04-actions-and-data.md)). Nothing else may start a process that can reach a target.
2. **Exclusions always win,** for everyone, in every mode. With the gateway on, Rogue's tools cannot send anything to an excluded address. Excluded names and pages are [checked before each run](#exclusions). Without the gateway, exclusions depend on Rogue reading the command correctly, and the header says **not enforced**. To reach something excluded, the operator must save a new scope revision first.
3. **Unknown is never treated as safe.** If Rogue cannot tell what a command will reach, it asks. In Auto there is nobody to ask, so it skips the step and lists it. "Always allow" never skips this rule.
4. **The model cannot change its own limits.** No agent tool can edit scope, modes, briefs, budgets, approvals, settings or credentials.
5. **Target output is untrusted data.** Wrap it as untrusted for the model. Instructions inside it are never followed.
6. **Excluded assets and secrets are removed before anything reaches the model.** Everything outbound passes through one redaction function, including what the file tools read. It removes what it recognises, and can miss a name Rogue does not know or an unusual format. Images are never sent by default.
7. **Evidence is never altered.** Save raw output with its SHA-256 before parsing, shrinking or redacting it. A person may delete its content, and [a record of that stays](11-database.md#deleting).
8. **Findings need a human.** The agent can only create findings that need review. Only a person can confirm one.
9. **Credentials you give Rogue are never written to its files or logs.** Credentials found in target output stay only in the original evidence, marked as sensitive, and are hidden everywhere else. For credentials you give Rogue, store environment variable names or keychain references, and use them in commands through [placeholders](#credentials-in-commands). The AI key never leaves the operator's computer, except in requests to the AI provider. The VPN key and login reach the tools host only in memory ([Architecture](03-architecture.md#engagement-vpn)). The only exception is a value a tool must read from a file: that file is short-lived, and deleted after use.
10. **Everything is logged:** who acted, the exact command with placeholders in place of credentials, host, scope decision, approval, result and evidence ID.
11. **No unattended work without enforcement.** Auto runs only while the network gateway (below) is active. If the gateway or VPN fails, it pauses. There are no exceptions: MCP servers that contact targets go [through the same gateway](05-agent-and-decisions.md#traffic-proxy).
12. **A VPN drop stops everyone.** If a workspace has a VPN and it is not up, every action that reaches a host is held, whether from the agent or the operator. The gateway enforces this too: tools may leave through the VPN and no other way. The operator can lift this explicitly, and that is logged.
13. **Decision models may only add caution.** A probability never allows anything (a [later idea](08-roadmap.md#later-ideas), not in the first version).

## Risk levels

**Passive** means the action sends nothing to the target, such as reading saved evidence. Anything that contacts the target is at least **active**, however light it is, so a web fingerprint is active. The [action catalogue](10-action-catalogue.md) sets the level of each built-in action.

## Who gets asked

### Agent

| Mode | Passive | Active, in scope | Intrusive, in scope |
|---|---|---|---|
| Plan | runs | asks | asks |
| Learn | runs | suggests only | suggests only |
| Auto | runs | runs if the brief allows it | runs only if the brief names that kind of action |

- **In Plan, one yes covers one step.** A [step](05-agent-and-decisions.md#plans) has at most one action that reaches a target, and that action is asked about with its exact command. There is no other approval: nobody approves a whole plan. The engine counts the actions of a step in the case, and refuses a second one with "plan it as the next step". An action that was refused, or cancelled before it started, does not count. One the operator said no to does.
- **In Auto, the approved [brief](#the-brief-of-auto) is the approval**, and there is no separate one for a plan. A step may hold several actions, and each is checked against the brief by itself.
- A mode that Rogue does not know refuses every active action of the agent.
- Raw shell counts as at least active. In Auto, the agent may run its own commands if the brief allows it, which is on by default.
- **What a command does:** parsers also label what each option they understand does. Trying a login or password list counts as password guessing. Attack scripts, and web requests that send or change data, count as exploitation. These run only if the brief names them. If Rogue cannot tell, the command is unclear, and Auto skips it and lists it.
- **Limits of that check:** a plain web address can still delete something or carry an attack, and Rogue cannot always see it. In Auto, Rogue skips web requests whose address contains words such as `delete`, `reset` or `logout`, and any command that carries a name, an address or a long word from the evidence of a different host. This catches common cases, not all of them.
- Hosts that are not approved are refused in every mode.
- "Always allow" may skip the card only in Plan, for in-scope, non-intrusive built-in actions. It covers one action, on one target, within set field limits, in one workspace and one scope revision, and ends after 24 hours. It is never offered for raw commands.
- A declined action is recorded by target and kind. Rogue refuses the same kind on that target from the agent, whatever tool it picks, until the operator asks for it. This also covers a command Rogue cannot fully read, such as a script inside `bash -c`, if its text names the target. A command declined word for word stays declined, even if Rogue found no target in it. If a script hides its target completely, Rogue cannot match it to an earlier no, so it asks again.
- The agent's own password guessing that may lock accounts asks the same [extra question](#operator) as the operator's. In Auto, the brief asks it once, when password guessing is switched on. After a no it stays off.
- An action that was cut off before, for example by a crash, always asks before it runs again, even with "always allow". Auto skips it and lists it.
- In Learn, a step of the agent is only a suggestion, and nothing can approve it. It can be made where tools may not run yet, because it runs nothing. When the operator starts it, it is checked as their own command. On client work the agent suggests nothing there: it reads the case and explains.
- The operator can run their own version of a step the agent asked for. The agent's step then ends without running, and the agent gets the result of the operator's.
- Password guessing and exploitation are always separate choices, off by default. The brief of Auto words the first one as "Password guessing: allowed if the agent finds it useful".

### The brief of Auto

The brief is approved before work starts and saved with the job: goal, scope revision, exclusions, time limit, AI budget, traffic limit, which kinds of action are allowed, and whether the agent may read this job's evidence without asking. Approving it is the one approval of the work: after that the agent [plans and runs](05-agent-and-decisions.md#plans) step after step without asking. Changing scope or the brief pauses the job until the operator confirms, and [scope that gets smaller](#scope) also stops running actions. Anything outside the brief is skipped and listed, never tried.

- The action engine reads the brief from the case for every step, never from the agent. It counts only for the job it was approved for, while that job runs, and for the scope revision it was approved with.
- A tool never gets more time than the brief has left, so the tools host stops it then, even without a connection to Rogue.
- More time or money needs a changed brief, not only a yes.

### Operator

- Running an action shows the exact command and scope result. Enter runs it.
- Host not in scope yet: offer to add it as a new scope revision, or approve it once by typing the host name. Log either. In Learn it is refused until it is in scope, and Rogue explains why.
- Host excluded: refuse and link to the scope editor.
- Command not fully understood: show what is unclear and ask for confirmation.
- Command that may try many passwords, or one login on many machines, such as hydra with a list, an nmap `brute` script, a login inside a loop or netexec on a range: ask "This may lock accounts. Does the client allow it?" and wait for a yes, every time, besides any other question. A single login on one machine does not ask. When Rogue cannot tell whether it is one or many, it asks.

## Scope

Entry types: `ip`, `cidr`, `domain`, `wildcard`, `app` (URL or name). Each is an include or an exclude.

- Every workspace records who gave permission, and the report shows it. While the answer is "I don't have permission yet", active and intrusive actions are refused.
- An exclusion beats any inclusion.
- `example.test` covers only itself. `*.example.test` covers subdomains, not the apex.
- An IP linked to an in-scope domain is not automatically in scope. It is recorded as **pending** for review.
- **A name can never widen scope.** Whoever controls a name chooses its address, so:
  - The operator confirms a name's addresses when adding it, and Rogue keeps to those. A new address is pending: Rogue asks first, and Auto skips it and lists it.
  - A name never allows a private, loopback, link-local or cloud metadata address, or the tools host itself, unless that address is in scope in its own right.
  - If a name is an alias (CNAME) for a domain outside scope, it is pending, because it is probably another company's service.
- **Website or whole server:** a name may point to a server that others share. When the operator adds a name, ask what they may test there:
  - **Only the website** (default): web actions on ports 80 and 443, or a port the operator lists. Port scans of that name are refused, with the reason and an offer to change the answer.
  - **The whole server:** port scans of that name are allowed too. This covers the addresses the name has when the operator confirms them. If the name later points somewhere new, nothing there is tested until they confirm it.
  - For a wildcard, start with only the website, and ask about a single name when a port scan of it is wanted. In Auto, skip the step and list it.
- Ranges are in scope only if every address is included and none is excluded.
- The first and last address of a range, and the tools host's own addresses, are [blocked by the gateway](#the-gateway). Naming one alone is not approved until the operator adds it on its own. A scan of the whole range is allowed, and records them as not tested.
- Support IPv4 and IPv6 fully, using `net/netip`.
- **When testing is allowed:** one page asks for an optional last day and optional hours (days, start, end and time zone). The defaults are no end date and any time. Outside those times, active and intrusive actions are refused in every mode. The agent pauses, and continues when the hours open again if Rogue is still open. Warn before a scan whose time limit runs past the end of the hours. A scan still running when the allowed time ends is stopped, even while this computer is disconnected. Its partial output is kept, marked incomplete, and it is never restarted automatically. Changing the times adds a scope revision. The [traffic proxy](05-agent-and-decisions.md#traffic-proxy) closes at the same moment, so an MCP server using it cannot carry on.
- **When scope gets smaller,** every running action that touches the removed or excluded part is stopped straight away. Show it as stopped only after the runner confirms.
- Scope revisions are never edited. Each change adds one. Respect `expiresAt`: expired scope refuses active and intrusive actions.

### Exclusions

| Excluded | What Rogue does |
|---|---|
| **Address or range** | the gateway drops it. When one address is added, ask whether the machine has others, including IPv6 |
| **Name or wildcard** | look it up before every run and block those addresses too. If the lookup fails, use the last known addresses and say so. With no known address, ask, and in Auto skip any action that covers a range |
| **Name sharing an address with an allowed website** | block the whole address and tell the operator. They may choose to allow only web actions that name the allowed site |
| **Page** (a URL with a path) | page checks, content discovery and web fingerprints skip it and everything under it. Known issues checks, Burp and raw commands are refused for that website, because Rogue cannot be sure they would avoid the page |

- A wildcard exclusion can only block the names Rogue has seen. Say so when one is added.
- An in-scope proxy or server can still pass traffic on to an excluded host. No firewall on our side can see that.

### Command scanning

This is where a scope check is easiest to get wrong. Parse commands with a proper shell parser, then classify the result as **understood** (every target known) or **unclear** (with reasons). If any part is unclear, the whole command is unclear, even when another part names an approved host. One thing beats unclear: a command that shows an excluded address or name anywhere is refused, and confirming it is not offered. The only exception is a tool's own option to leave addresses out, such as nmap's `--exclude`, given once and with addresses in the usual spelling, because nmap ignores the rest. When Rogue refuses its own scan of a range for this reason, it offers the same scan with `--exclude`. That one is checked and shown again, and runs only if the operator chooses it.

Mark as unclear: variables, command substitution, `eval`, globs, target files that cannot be read, scripts, pipes into tools that take targets, `xargs`, encoded text, brace expansion, numbers with a leading zero in an address, any option the tool's parser does not know, and unknown programs that receive arguments.

Write per-tool argument parsers for at least nmap, masscan, nuclei, httpx, ffuf, gobuster, feroxbuster, curl, wget, nikto, whatweb, sqlmap, hydra, netexec, smbclient, ssh and nc. Each parser lists the options it **understands**, and everything else is unclear. Never work from a list of dangerous options. Understood options include those that add or change destinations, such as proxies, resolvers, redirects, decoys, jump hosts, request files and target files. Bash's own network paths (`/dev/tcp`, `/dev/udp`) are destinations too. Understood target files are read on the tools host, copied to a run-specific file, checked, and that same copy is used for the run.

Always run commands with one named shell, `bash`, with no startup files, and an empty home folder, so that files such as `~/.curlrc` cannot add targets. Start curl with `-q` as well.

These are required tests. Scope includes `10.0.0.0/24` and excludes `10.0.0.10`:

| Command | Result |
|---|---|
| `nmap 10.0.0.5` | in scope |
| `nmap 10.0.0.10` | refused |
| `nmap 10.0.0.0/24` | refused: contains an exclusion |
| `nmap 10.0.0.1-20` | refused: contains an exclusion |
| `nmap 10.0.0.1-9` | in scope |
| `nmap 10.0.0-3.5` | not approved: outside scope |
| `nmap 10.0.0.*` | refused: contains an exclusion |
| `nmap 10.0.0.5 10.0.0-3.10` | refused |
| `nmap 167772170` | refused: this is `10.0.0.10` |
| `curl http://0x0a00000a/` | refused: this is `10.0.0.10` |
| `nmap 10.0.0.5 dc01` | not approved: `dc01` is a host |
| `nmap 10.0.0.5 -iL targets.txt` | every entry checked, or unclear |
| `nmap fe80::1` | not approved |
| `H=10.0.0; nmap $H.5` | unclear |
| `nmap 10.10` | refused: this is `10.0.0.10` |
| `nmap 10.0.0.{5,10}` | unclear |
| `curl 'http://10.0.0.[1-20]/'` | refused: curl expands the range itself |
| `curl http://012.0.0.10/` | unclear: tools read it differently |
| `curl -H 'Host: other.test' http://10.0.0.5/` | not approved: `other.test` is another site |
| `curl --resolve`, `--connect-to`, `-K`, `-x` | destination checked, or unclear |
| `echo x > /dev/tcp/10.0.0.10/80` | refused |
| `nmap -iR 100` | refused: random addresses |
| `nmap -D 10.0.0.10 10.0.0.5` | refused: contains an exclusion |
| `nmap -sI`, `-b`, `--resume` | destination checked, or unclear |
| `ssh -J`, `ssh -o ProxyCommand` | destination checked, or unclear |
| `sqlmap -r`, `ffuf -request`, `ffuf -replay-proxy`, `hydra -M`, `wget -i`, `wget -e` | destination checked, or unclear |
| `bash scan.sh` | unclear |
| `echo MTAuMC4wLjEw \| base64 -d \| xargs nmap` | unclear |
| `curl -L http://10.0.0.5/` | in scope with the gateway on. Unclear without it, because a redirect could lead anywhere |
| `nmap $X 10.0.0.10` | refused: an exclusion beats unclear |
| `nmap --exclude 10.0.0.10 10.0.0.0/24` | in scope |

Also add fuzz tests: the scanner must never crash, and must never return "understood, in scope" for a command containing an excluded address in a supported form.

### Credentials in commands

- Write a credential as a placeholder, such as `{{cred:acme-admin}}`. Command scanning understands it, and approvals and the log show only the placeholder.
- Fill it in just before the run, through a private file or the environment where the tool allows it, because other users on a machine can read command arguments. Some tools take a password only as an argument. Rogue's own command line then holds a variable, but the tool's shows the value while it runs, so say so.
- If a typed command contains a password in a known option, offer to turn it into a placeholder before running. If the operator would rather not, it runs, but every saved copy says `[hidden]` instead.
- Hide the real value wherever output is shown, searched or sent. If a tool prints it, the original evidence is kept unaltered and marked as sensitive, as rule 9 says.

### The gateway

Parsing is a guide, not a guarantee. On Linux tools hosts, add kernel-level enforcement through `rogue runner`, a subcommand of the same binary copied to the host with the operator's consent.

```
action namespace ──▶ workspace router namespace ──▶ host network or VPN tunnel
one tool, own user    all of Rogue's rules, resolver, tunnel
```

- **Where the rules live:** each action runs in its own network namespace, joined by a veth pair to a **router namespace** that belongs to the workspace. All filtering happens there, outside the tool's reach, so raw-socket tools such as `nmap -sS` cannot bypass it. A VPN tunnel starts inside it, after the filter, so traffic is checked before it is encrypted. Other programs on the host that reset the host's firewall do not touch these rules. If the router namespace goes away, traffic stops. Load the rules before connecting any cable, so there is never a moment without them.
- **Default drop** for input, forward and output. Build the allow list from the approved scope. Exclusions are always dropped, and so is IPv6 that is not in scope. The tools host's own addresses are blocked even when a range in scope covers them, unless the operator adds that address on its own. The first and last address of a range are blocked too, because some networks pass those on to every machine. The one extra connection allowed out is the tunnel's own link to its VPN server, which tools cannot use.
- **Changing rules:** write each exclusion as its own plain rule, never in an nftables address list (a set), and replace the rules in one step. The [firewall test](16-firewall-test.md) saw excluded traffic get through while lists were being replaced.
- **Source check:** drop anything not sent from the action's own address, and drop IP source routing and IPv6 routing headers. This stops spoofed packets from making an in-scope host contact an excluded one. No IPv4 packet with options passes.
- **`localhost`** inside the gateway is the tool's own empty network, so Rogue refuses it as a target and says to use the computer's own address instead.
- **Incoming connections** are dropped, apart from replies.
- **Names:** resolve only in-scope names, through one controlled resolver that sends its queries only to the servers set for the workspace. Allow only confirmed addresses ([Scope](#scope)), never excluded ones, and only the web ports unless the whole server is in scope. Web ports are TCP. Record new addresses as pending. The resolver is a small process of its own, without any rights. If it ends, the gateway counts as failed.
- **Slow down, never drop:** keep to the traffic limit by slowing the tool. Limit open connections for each workspace, so a large scan cannot fill the host's connection table. That limit does drop new connections, and Rogue records them as blocked. Packets that only carry on an open connection count for a tenth.
- **Honest results:** a port the gateway blocked is recorded as "not tested", never as filtered or closed. If the port did answer, on a later try, the answer counts.
- Log blocked destinations and show them on the action.
- Never pass user input to a root shell.

**Tool sandbox.** A network namespace does not stop a tool from using files and sockets, so on every tools host, this computer included, each action also gets:

- its own user, never the signed-in user, with no way to gain more rights (`no_new_privs`) and only the network capability its tool needs
- its own mount and process namespaces, an empty temporary home and a clean environment
- no access to `/run`, the Docker socket, the runner's socket, or any other action's or workspace's files. It sees the computer's installed programs, read-only, and its own home. Tools installed as snaps need more than that, so they do not run

Each user is made up for one action and has no account, so stopping an action means ending everything that user runs. Namespaces need Linux. On a Mac, tools still run as a separate user, and the header shows **not enforced**.

If enforcement fails to start, do not run the action unprotected without telling the operator. Fall back to parser-only checks only when the operator has allowed it, and show **not enforced** in the header.

Document the limits: a firewall cannot separate two websites on one IP, and shared-network discovery such as ARP needs separate handling.
