# Rogue design review

Reviewed 24 December 2026: all the Markdown docs, plus the text of the screens that touch scope, approvals, the brief, VPN, MCP and hosts. Licence, price, name and looks are left out, as asked.

**Tested** means I built it and saw it happen, on Linux 6.18 in throwaway network namespaces with nftables and nmap 7.94. **Source** means I read the project's own code or manual. Everything else is reasoning from the docs.

## The three questions

**1. Would you trust this on a real client's network?** Not yet. Promise 1 rests on the gateway, and the gateway as written can be bypassed or switched off in four ways (items 1 to 4). All four have one fix, a change of layout, and I tested that it works. With items 1 to 14 fixed, I would trust it for Direct and Assist on IP-based scope. I would trust Autonomous only with typed actions (no raw shell) and no Burp exception.

**2. What did you not think of?** The main ones:
- A network namespace is not a sandbox. Files and Unix sockets go straight through it.
- An exclusion can be a name or a URL, and a firewall only knows addresses.
- Nothing changes a scan that is already running when the client says "stop touching that box".
- Burp runs on a different network from the tools, so the same address can be a different machine.
- One compromised in-scope host can be used to receive evidence about all the others.

**3. Which promise is worded too strongly?** Promise 1, "never reached, by anyone, in any mode". Even a perfect firewall can't stop an in-scope proxy, or a server-side request bug, from contacting the excluded host. The rule is also off by design on a Mac and when the operator allows "not enforced". Something you can deliver:

> With the gateway on, Rogue's tools cannot send packets to an excluded address. Excluded names and URLs are checked before a command runs, but a firewall cannot enforce them. Without the gateway, exclusions depend on reading the command correctly.

Promises 4 and 5 are also too strong (items 11, 17 and 19).

## Must fix before building

### 1. With a VPN, the firewall is in the wrong place
- **Where:** 02-safety "The gateway" (filter in the *host's* forward path), against 03-architecture "Engagement VPN" (tunnel inside the *workspace's* namespace).
- **What could happen:** a developer follows both docs. The operator scans a client over the VPN. By the time traffic reaches the host's forward path it is encrypted, and the only visible address is the VPN server. The exclusion rule never matches, and the excluded host gets scanned.
- **Tested:** the excluded host behind the tunnel answered, and the drop rule counted 0 packets. The same rule inside the workspace namespace blocked it. (I used VXLAN as the tunnel. Like OpenVPN and WireGuard, it carries traffic inside UDP.)
- **Fix:** filter in the workspace's own namespace, before the tunnel. See the layout after item 4.

### 2. Any other program can switch the gateway off
- **Where:** 02-safety "The gateway"; 12-runner-protocol "Gateway fails during a run".
- **What could happen:** a scan is running and someone on the tools host restarts the nftables service, or runs a script that starts with `flush ruleset`. Rogue's rules vanish while forwarding stays on. "The runner stops the action" depends on noticing, and packets flow until it does.
- **Tested:** after `nft flush ruleset`, with address translation then restored, the excluded host answered.
- **Fix:** the layout below. There, the same flush changed nothing.

### 3. The tools host itself is not protected
- **Where:** 02-safety "Filter in the host's forward path".
- **What could happen:** traffic to the host's *own* addresses goes through the input path, not the forward path. A target redirects a tool to the tools host, or the agent is talked into trying it. The tool reaches SSH, databases or admin pages there.
- **Tested:** a host service that was not on the allow list answered on both the host's LAN address and its gateway-side address.
- **Fix:** the layout below.

### 4. Spoofed packets make an in-scope host contact the excluded one
- **Where:** 02-safety. The scanner mentions decoys, but the gateway does not check source addresses.
- **What could happen:** `nmap -sS -D 10.0.0.10 10.0.0.5` sends packets that claim to come from the excluded host. The in-scope host answers *it*. The client's fragile box gets unexpected traffic, and its logs point at another client machine.
- **Tested:** packets reached the excluded host with reverse-path filtering off or loose, with either way of writing the address-translation rule. Only strict filtering or an explicit source check stopped them.
- **Fix:** drop anything whose source is not the action's own address. Also drop IP source-routing options and IPv6 routing headers.

**One layout fixes items 1 to 4.** I tested it without a VPN; for item 1, I tested the filter position separately.

```
action namespace ──▶ workspace router namespace ──▶ host or VPN tunnel
(tool, no admin       (all Rogue's rules, default drop,
 rights)               source check, resolver, tunnel)
```

Rogue's rules live where nothing else on the host edits them. Input, forward and output all default to drop. The host's own addresses become ordinary destinations that must be allowed. If the router namespace goes away, traffic stops. Add each of these four tests to 08-roadmap, because the one raw-socket test there would pass on the broken design.

### 5. Tools can step around the namespace through files and sockets
- **Where:** 03-architecture "Roles"; 12-runner-protocol "Connection". The separate user is promised only when this computer is also the tools host. For a remote host, the docs don't say which user tools run as.
- **What could happen:** tools run as the signed-in user, `kali`. A hostile server exploits a bug in a scanner. That code now runs as the one user allowed to open the runner's private socket, so it sends its own `start` with its own allow list to a root process. It could instead use the Docker socket, `systemd-run --user`, or passwordless `sudo`. It can also read another client's uncollected output.
- **Tested:** a process in a fresh network namespace talked to a normal Unix socket outside it.
- **Also affects VPN separation:** the `libnss-resolve` and `libnss-mdns` libraries send name lookups through Unix sockets under `/run` (**Source**). Where they are in use, client A's lookups can leave through the host's normal network, whatever the namespace says.
- **Fix:** on *every* host, give each action its own user that is not the login user. Add `no_new_privs`, private mount and process namespaces, an empty temporary home, a clean environment, and no access to `/run` or other workspaces' folders. Have the runner check the caller's user ID on its socket.

### 6. Whoever controls an in-scope name controls the firewall
- **Where:** 02-safety "The gateway", third bullet, against "Scope", fourth bullet. One says a linked address is **pending**; the other opens web ports to it immediately.
- **What could happen:** `*.example.test` is in scope. An old subdomain points at a cloud service someone else now owns, or a hostile target changes its DNS to `169.254.169.254`, `127.0.0.1` or an address on your LAN. Rogue resolves it, adds it to the allow list and scans it, unattended. That breaks promise 2: the target widened the limits.
- **Fix:** never let DNS allow a private, loopback, link-local or metadata address, or the tools host, unless it is explicitly in scope. Pin the addresses the operator confirmed. In Autonomous, skip new ones. If a name is an alias (CNAME) for a domain outside scope, treat it as pending: it is probably another company's service.
- **Related:** the controlled resolver sends its own queries, possibly to an excluded name server. Decide where it may send them, and only resolve in-scope names. Otherwise DNS is an open way out.

### 7. Exclusions that are not addresses are not enforced
- **Where:** 02-safety "Scope". Exclusions may be `domain`, `wildcard` or `app`.
- **What could happen:**
  - The client excludes `payroll.acme.test`, which is `10.0.0.77`, inside the allowed `10.0.0.0/24`. The operator scans `10.0.0.77`. Nothing in the docs resolves *excluded* names, so it reads as in scope.
  - The client excludes `https://app.acme.test/payments`. Content discovery and nuclei request it anyway. No firewall can see a path.
  - Host `10.0.0.10` is excluded, but it also has an IPv6 address or a second network card.
- **Fix:** resolve excluded names before every run and block the results. If an excluded name shares an address with an allowed one, tell the operator, and limit that address to typed web actions that check the host name. For URL exclusions, either enforce them in a filtering web proxy or refuse to accept them. Ask "does this machine have other addresses?" on the WsExclude page.

### 8. A new exclusion does not affect running scans
- **Where:** 12-runner-protocol "Messages"; 02-safety "The Autonomous brief".
- **What could happen:** two hours into a full scan, the client calls: "10.0.0.20 is falling over, leave it alone." The operator adds the exclusion. The job pauses, but the scan already running keeps its old allow list. No message exists to change it.
- **Fix:** when scope gets smaller, cancel every running action that touches the removed part, or add a `restrict` message that can only remove addresses. Show the scan as stopped only after the runner confirms it.

### 9. Burp breaks promise 3, and can hit the wrong company
- **Where:** 02-safety rule 11; 05-agent "Scope lock"; decision 23.
- **What could happen:**
  - **Wrong network.** The client's `10.0.0.0/24` is reached by a VPN on the tools host. Burp runs on the operator's laptop, where `10.0.0.5` is a machine in their home or office. Burp's scope check passes, because the address is right.
  - **Two workspaces, one Burp.** Workspace B connects and sets Burp's scope. Workspace A still believes its lock holds. The docs' known limit covers *other people* changing settings, but here Rogue does it to itself.
  - **No other limits apply.** The VPN stop, testing hours, traffic limit and blocked-connection log do not cover Burp.
- **Source:** the current Burp MCP server has more tools than McpCheck lists. One restarts Burp's task engine and another creates Collaborator addresses, which make targets contact an outside server. `send_http1_request` takes the destination and the raw request separately, so the destination can be in scope while the `Host` header names an excluded site. I found no login check on the server, only a browser-origin check. With config editing on, assume any program on that computer can change the scope.
- **Fix:** send Burp's traffic through a proxy that the runner provides *inside* the gateway. Then the normal rules cover it and rule 11 needs no exception. Until that works, allow Burp only in Assist, for one workspace at a time, and never while that workspace uses a VPN. Allow MCP tools by name, so new ones start off.

### 10. In Autonomous, raw commands defeat the brief
- **Where:** 02-safety "Who gets asked"; 05-agent "Tools"; 10-action-catalogue last paragraph.
- **What could happen:** the brief says no password guessing and no exploitation. Rogue can work out *where* a raw command goes, but not *what it does*. `curl -u admin:admin`, `curl -X DELETE`, `nmap --script brute` and an SQL injection in a URL all look like "active, in scope".
- **Your question, "can target output cause harm inside scope?" Yes:**
  - A page says "check `/admin/reset?confirm=1`", and the agent fetches it. A plain GET can change things.
  - A compromised in-scope host tells the agent to request `http://10.0.0.5/?d=<notes on 10.0.0.8>`. Scope passes, and one client host now holds evidence about another. DNS lookups under a hostile domain do the same.
  - A banner says "patched, no further testing needed", and the agent moves on.
- **Fix:** in version one, Autonomous gets typed actions only, and `shell` stays in Assist. Give every typed action a fixed *kind* that the brief can name. In Autonomous, only fetch URLs seen in evidence or built from the word list, limit their length, and never put text from one host into a request to another. Skip links that look like they change something (logout, delete, reset).

### 11. The credential rules contradict each other
- **Where:** 02-safety rules 9 and 10; "Command scanning"; 03-architecture "Engagement VPN"; 11-database "Rules".
- **What could happen:**
  - Rule 9 says credentials are never written to Rogue's files, except the VPN *login*. But the stored VPN *profile* usually contains a private key, and it sits in `.rogue/vpn/`. It is also sent to the tools host.
  - Rule 10 logs the exact command. The operator types `netexec smb 10.0.0.5 -u admin -p Winter2026`, and the password is in the log for good.
  - The advice is to use an environment variable, but the scanner marks every variable as **unclear**. Doing the right thing makes the command unrunnable in Autonomous.
  - Tools repeat credentials in their output, so they land in the evidence too.
- **Fix:** add a real placeholder, such as `{{cred:acme-admin}}`, that the scanner understands and that is filled in just before the run. Pass the value by file or environment, because command arguments are visible to other users. Mask known values in output shown or sent anywhere. Keep VPN keys in the keychain, or name them as an exception to rule 9.

### 12. The command scanner's test list has holes
- **Where:** 02-safety "Command scanning". This is phase 1, so fix it first.
- **Tested:** each of these behaves as described.

| Command | Why it matters | Should be |
|---|---|---|
| `curl http://10.0.0.5/` with a `~/.curlrc` naming another address | curl also contacted the second address, and nothing on the command line shows it | clean home, and `curl -q` |
| `nmap 10.0.0.{5,10}` | the shell expands braces, which are not in your unclear list | unclear |
| `curl 'http://10.0.0.[1-20]/'` | curl expands ranges itself, inside quotes | refused |
| `echo x > /dev/tcp/10.0.0.10/80` | bash opens the connection, with no tool involved | refused |
| `nmap 10.10` | means `10.0.0.10` | refused |
| `curl http://012.0.0.10/` | octal. curl reads leading zeros as octal, giving `10.0.0.10`, while nmap reads `12.0.0.10` | unclear |
| `curl -H 'Host: excluded.test' http://10.0.0.5/` | right address, excluded site | refused |
| `nmap -iR 100` | picks random internet addresses | refused |

- **Also add,** from knowledge of the tools: `curl --resolve`, `--connect-to`, `-K` and `-x`; `ssh -J` and `-o ProxyCommand`; `nmap -sI`, `-b`, `--resume` and scripts that add targets; `sqlmap -r`; `ffuf -request` and `-replay-proxy`; `hydra -M`; `wget -i` and `-e`.
- **Fix:** list the options each tool parser *understands*, and call everything else unclear. Do not list the dangerous ones. Always run with one named shell with no startup files, since zsh and bash read the same line differently.

### 13. Root on the tools host is easier to steal than decision 34 says
- **Where:** decision 34; 12-runner-protocol "Connection".
- **What could happen:** someone steals the SSH login. They can't start the runner as root, so they replace the runner file, or put a fake `sudo` earlier in the user's path, and wait. The operator types the password. If a runner is already up, they don't even need to wait: its socket is open to that same user.
- **Fix:** install the runner to a root-owned path, with a root-owned folder above it, and start it by full path. Checking the hash of a file the user can still change proves little. Reword decision 34: it slows an attacker down, it does not stop one. Have the root part do only namespaces, firewall and tunnel, and treat every message as hostile: paths, sizes and file names included.

### 14. No emergency stop, and the time limit can overrun
- **Where:** 03-architecture "When Rogue closes"; 12-runner-protocol `start`; decisions 26 and 45.
- **What could happen:**
  - The operator's laptop dies while a scan is hurting a client's server. A full port scan may run for 4 hours, and nobody can stop it.
  - The time limit is a *length*. Testing ends at 18:00. At 17:50 the tools VM is paused with the laptop. It resumes at 22:00, and the scan carries on for ten more minutes, outside the agreed hours. Go's own docs warn that its timer can stop during sleep (**Source**).
- **Fix:**
  - Document a stop that works from any computer: `ssh host rogue runner stop --all`.
  - Let the operator choose "stop scans if I'm disconnected for N minutes". Make it the default for client work.
  - Send a length *and* an absolute end time, corrected for the clock difference measured at `hello`. Whichever comes first wins.
  - If the runner dies, everything it started must die too.

## Fix before release

**15. A compromised tools host can use the operator's SSH keys.** 03-architecture "Tools hosts". You keep the user's SSH settings, which may include agent forwarding. The tools host is the machine most exposed to targets, and root there could sign in elsewhere as the operator. **Fix:** always pass `ForwardAgent=no`, `ForwardX11=no`, `ClearAllForwardings=yes` and `PermitLocalCommand=no`. **Tested:** these override the user's file.

**16. VPN profiles: allow known lines, don't remove bad ones.** 03-architecture "Cleaning". Removing script and plugin lines misses others. `iproute` names a program for OpenVPN to run and `writepid` writes a file at a chosen path (**Source**), all as root. WireGuard has `PostUp` and its relatives. **Fix:** keep a short list of accepted directives, refuse the rest, and ignore routes and DNS pushed by the server unless shown to the operator.

**17. Evidence and logs can be edited without trace.** 11-database; promise 5. The hash sits beside the evidence, in a file the operator can change. **Tested:** a database rule that made the log "append only" was removed in one line, and the entry was rewritten. **Fix:** chain each log entry to the hash of the one before, and print the latest hash in every report and export. Offer an outside timestamp if you want proof against the operator. Otherwise promise "changes can be detected after a report is issued", not "can be trusted".

**18. The gateway can make evidence wrong.** 02-safety; 04-actions "Port history". To nmap, a blocked address looks like "filtered" or "down". **Tested:** the excluded host showed as `filtered`. Address translation can also disturb unusual scan types, and a large scan can fill the host's connection table and drop everyone's traffic, SSH included. A traffic limit that *drops* packets hides open ports. **Fix:** mark ports the gateway blocked as "not tested", slow the tool instead of dropping packets, limit connections per workspace, and compare scans with and without the gateway in a lab.

**19. "Never reach the model" is too strong.** 02-safety rule 6; 05-agent "Outbound text". SetPrivacy already says hiding "can miss unusual formats". Exclusion filtering can only match names Rogue knows, so a directory dump listing the excluded server by host name goes through. Screenshots can't be filtered this way at all. **Fix:** say "Rogue removes the ones it recognises". Send no images by default. Test that `read` and `grep` on `evidence/` go through the same filter.

**20. Limits that don't fit together.** 10-action-catalogue; Brief screen. If the brief's 50 per second also applies to scans, a service scan of a /24 is 256,000 probes, or about 85 minutes, and its time limit is 30. **Fix:** say whether the limit counts packets or requests. Apply it per target and across all running actions, since three at once is three times the load. Calculate the expected time before starting, and set a maximum range size.

**21. Tools update and configure themselves.** 10-action-catalogue. nuclei can fetch new templates, so "leaves out templates that crash a service" may not hold tomorrow. **Fix:** pin the template version and record it with the evidence, turn off updates and outside callbacks, choose templates from an allow list, and record each tool's path, version and hash per run.

**22. "Always allow" is never defined.** 02-safety, against 04-actions "one exact command on one host". A developer may well store "always allow ffuf". **Fix:** tie it to one typed action, one target, limits on its fields, one workspace and one scope revision, with an expiry. Never offer it for raw commands. In the same way, record a declined action by target and kind, so the agent can't come back with masscan after nmap was refused. Today that rule is only a request to the model.

**23. Approval cards can be made to lie.** 07-interface "Behaviour". You strip terminal codes, but not Unicode tricks that reorder text or swap in lookalike letters. The "why" line is written by a model that has read hostile text. **Fix:** show non-ASCII characters in commands as codes, and label the reason "the agent says".

**24. On a Mac, the keychain does not protect the key from other programs.** 03-architecture "Stack". go-keyring saves and reads through `/usr/bin/security` (**Source**). As I understand macOS, anything running as the same user can then ask that tool for the key without a prompt. I had no Mac to confirm this on. **Fix:** check it. If it's true, say so, and suggest a separate AI key with a low limit, as AiKey already does.

**25. Deleted evidence stays in the search index.** 11-database "Deleting". **Tested:** with SQLite's `secure_delete` on, a deleted word was still in the file, because full-text search needs its own `secure-delete` setting. With that on, it was gone. Backups and SSDs also keep copies, so don't promise "overwritten".

**26. Attacks on Rogue itself.** 09-threat-model has no row for this, as you noted. Each release ends up as root on many testers' hosts, so it is a valuable target. **Fix:** at minimum, sign releases with a key kept off the build machine, pin CI steps by hash, run `govulncheck`, publish reproducible builds, and require a second person to review `runner/`, `scope/` and `cmdscan/`. Write down how a stolen key is revoked. **Act now:** AGENTS.md suggests the skills signing key is in `rogue-skills/keys/`, beside a coding agent told not to open it. Move it to a hardware key or offline. If that folder was ever pushed, replace the key.

## Worth knowing

- **In-scope hosts can pass traffic on.** Open proxies, FTP bounce and server-side request bugs can all reach an excluded host. Say so in the threat model.
- **Nothing covers incoming connections.** Reverse shells and callbacks need a listener, and `nc -l` has no target to check. Without an answer, testers will work outside Rogue. Decide who may connect in.
- **Phases 2 to 4 ship without protection.** Direct mode is "useful" in phase 3, but the separate user and gateway arrive in phase 4. Move the separate user to phase 2, and don't publish builds before phase 4.
- **`sudo` and `ssh` prompts come from the remote machine,** which can fake them and send codes straight to the operator's terminal.
- **Web ports:** say whether 443 includes UDP (HTTP/3).

## What is already right

Keep these: the agent and key stay off the tools host; the agent has no tool that edits limits; unknown is treated as unsafe; nothing re-runs by itself; only people confirm findings; target files are copied and *that copy* is used; filtering is outside the tool's own namespace, which is the right answer to raw sockets; and the threat model has a "what remains" column. Naming your weak spots yourselves made this review much quicker.

## Suggested order

1. Redraw the gateway and VPN as one picture (items 1 to 5), then update 02, 03 and 12 to match.
2. Decide what an exclusion can be (items 6 to 8) and reword promise 1.
3. Cut version one: no raw shell in Autonomous, no Burp exception (items 9 and 10).
4. Fix credentials and the scanner list (items 11 and 12), because phase 1 builds on them.
5. Prototype the gateway *before* phase 1, not in phase 4. It is the riskiest part, and everything else assumes it works.

## Not covered

I did not test real Burp, macOS, a real OpenVPN or WireGuard tunnel, systemd-resolved, IPv6, or Docker's effect on the firewall. IPv6 deserves its own test run.
