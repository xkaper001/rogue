# Architecture

Rogue is one binary with two roles: the app on the operator's computer, and the runner on the tools host. The agent, the case and every key stay on the operator's computer. The tools host only runs tools.

## Roles

```
 THIS COMPUTER                      TOOLS HOST
 rogue ──▶ AI provider
 screens, engine, agent,
 scope, live case, keys ── SSH ──▶ rogue runner ──▶ target
```

- **App** (`rogue`): one program holding the screens and the engine. The **engine** is the part that owns the live case, action engine and agent. It is separate in the code, not a separate process, and it opens no network port. The one exception is the local, password-protected [traffic proxy](05-agent-and-decisions.md#traffic-proxy), only while a server such as Burp is using it.
- **Runner** (`rogue runner`): starts tools inside the gateway. It is started over SSH and never listens on the network. It receives one approved action at a time, with only the allow list and files that action needs. It never receives the AI key, the case or the agent's messages.

On every tools host, each action runs as its **own user**, inside the [tool sandbox](02-safety.md#the-gateway). When this computer is also the tools host, tools must not be able to read the app's memory, case files or AI key.

**One writer.** Only the engine writes to a live case. A lock lets only one copy of Rogue open a workspace at a time, including `rogue run`. A second one says where it is already open.

**Tool output** is held on the tools host only until the engine has copied it and checked its SHA-256. It is then deleted from the host. Before first use of a remote host, say that commands and their output pass through it. On client work, remind the operator that the client may need to agree.

## When Rogue closes or this computer disconnects

The agent stops when Rogue is closed, or when this computer sleeps, shuts down or loses its connection to the tools host. There is no background program and no setting to keep the agent running elsewhere. If work is running, quitting asks first and says what will stop.

- Nothing new starts on the tools host while it is disconnected.
- A scan already running continues for up to **30 minutes** without a connection. Then the runner stops it, keeps the partial output and marks it incomplete. Reconnecting in time resets the clock. The time can be changed in Settings, including "always let them finish". The end of the [allowed testing time](02-safety.md#scope) always stops it, whatever this setting says. If the scan is likely to need longer than that when quitting, say so. The runner keeps the gateway and the action's time limit in force without the engine, and holds the output until the engine returns. Rogue cannot stop it while disconnected, but `ssh <host> rogue runner stop --all` works from any computer that can sign in to the host. Show that command before Autonomous starts and before any long scan.
- On return, collect the output of finished scans as normal evidence and reconnect to any still running. Mark anything that was cut off as interrupted, and never re-run it automatically. The agent waits for the operator to continue.
- Before Autonomous starts, say that Rogue must stay open and this computer awake and connected.
- Unattended jobs always have a time limit and an AI budget.
- After the operator has been away from a job, show the "While you were away" summary: findings to review, new services, skipped steps and blocked connections.

The messages between the app and the runner are in [Runner protocol](12-runner-protocol.md).

```
cmd/rogue/            entry point
internal/
  learn/              lessons, hints, progress
  lab/                the practice lab in Docker
  scope/              pure scope rules, no I/O
  cmdscan/            finds what a shell command may reach
  engine/             owns the case and jobs, handles disconnects, collects tool output and checks its hashes
  action/             the action engine
  runner/             separate user, namespaces, firewall
  casefile/           workspace folder, SQLite, migrations, queries
  evidence/           raw files, hashes
  parse/              nmap, nuclei, ffuf, gobuster, generic
  sift/               shrinks long output for the model
  graph/              graph store, paths, reachability
  agent/              Fantasy, sessions, tools, compaction
  redact/             secrets
  alias/              pseudonyms, for the AI and for exports
  export/             writes reports, findings and zips, and knows nothing about the case
  mcp/                the client for MCP servers
  servers/            the list of servers, their tools and labels
  burp/               reads requests for Burp Suite and its settings
  skills/  vpn/  hosts/  providers/  method/
  app/                link between screens and engine: commands in, events out
  ui/                 Bubble Tea only
testdata/
docs/decisions.md
```

- `ui` talks only to `app`, and `app` talks to the engine. `ui` never opens the database, starts a process or calls a model.
- `app` publishes typed events (action started, output, approval needed, finding saved). The UI and CLI subscribe.
- Everything except `ui` must be testable without a terminal.
- Pass `context.Context` through all long work so it can be cancelled.

## Tools hosts

Treat every host the same way, whether it is a VM, a cloud server or a spare computer. For remote hosts, show the address targets will see, and remind the operator to check their cloud provider's rules on scanning.

- This computer, an address, or an `~/.ssh/config` entry. Never edit the user's SSH files. Install or update the runner only with consent, over SSH, to a folder only root can change (`/opt/rogue`), and always start it by its full path.
- Always turn off agent, X11 and port forwarding and local commands (`ForwardAgent=no`, `ForwardX11=no`, `ClearAllForwardings=yes`, `PermitLocalCommand=no`), as well as tunnels, passing on Kerberos sign-ins and changes to the user's list of known hosts, whatever the user's SSH settings say, so a hacked tools host cannot sign in elsewhere as the operator. Use Rogue's own shared connection, never one the user already has open.
- The runner for a Linux host is a file that comes beside Rogue, one for each kind of processor. Until there are [signed releases](#releases-and-updates), `scripts/runners.sh` builds them. Rogue compares the file's SHA-256 before and after copying it.
- Honour jump hosts, agents, `HostKeyAlias` and custom known-hosts files.
- Show the SHA-256 host key fingerprint on first connection, and say whether the user's own SSH files already know it. Rogue keeps the confirmed key in its own folder, and from then on accepts only that one. A changed key fails with Cancel as the default.
- Try without a password first. Only if `ssh` or `sudo` really needs one, Rogue asks for it in [a box of its own](07-interface.md#passwords-for-ssh-and-sudo) and passes it on. See [Passwords of ssh and sudo](#passwords-of-ssh-and-sudo).
- Reuse connections with ControlMaster. Keep socket paths short enough for macOS.
- Take a read-only inventory of installed tools and versions. If a tool is missing, explain how to get it. Rogue never includes or installs nmap.
- Probe host health live and back off when it is unreachable.

### Passwords of ssh and sudo

In the screens, Rogue asks for the password itself and hands it to the program that asked. It holds the password only for that. It does not save it, remember it for a second question, put it in the keychain, log it, or send it to an AI or another tools host.

- **ssh** starts a helper when it needs an answer (`SSH_ASKPASS` with `SSH_ASKPASS_REQUIRE=force`). The helper is the Rogue program itself, under the name `rogue-askpass`. It reaches the running Rogue through a socket in a private folder under `/tmp`, with a random token that is good for one run of `ssh`, and it can only pass on one question and one answer. OpenSSH before 8.4 does not know that setting, so there Rogue offers the terminal.
- **sudo on this computer** gets it from the same helper (`sudo -A`), because its input is the input of the runner.
- **sudo on a tools host** gets it through its input (`sudo -S`), over the connection that is already open. Rogue sends it only after a prompt with a random marker that it set itself for this one run, and once for each prompt. Where `sudo` needs no password, no prompt comes and nothing is sent.
- **Every start asks.** Rogue tells `sudo` not to use a password it remembers from before (`-k`), as [decided](decisions.md).
- **Never** in an argument, an environment variable, a file or a shell line. The environment of `ssh` and `sudo` holds only where the helper finds Rogue, and the token.
- **What they print** is collected, limited in size, and shown escaped when something fails. A line that repeats the password is left out.
- **Who may ask:** only what the operator just started. The right to ask travels with that one piece of work and ends with it. A reconnect in the background, Autonomous and every step of the agent have no such right, so they say that signing in is needed.
- **Host keys:** the box never answers a question about the key of a machine.
- **Where the box cannot work,** as with a `sudo` that insists on a terminal (`requiretty`), Rogue says so and offers to go on in the terminal, after a yes.
- **Wiping:** Rogue overwrites the buffers it controls as soon as the answer is passed on. Go may have made copies, and a text field cannot be wiped with certainty, so parts can stay in Rogue's memory until it closes, and the system may write memory to its swap space.

The command line without screens (`rogue run` and the others) lets `ssh` and `sudo` ask in the terminal themselves.

## Engagement VPN

Labs and many client tests need a VPN. Each workspace can keep one profile, OpenVPN or WireGuard, used on a Linux tools host. Several workspaces can have their VPN up at once, one each.

- **Kept apart:** each workspace has its own runner, [router namespace](02-safety.md#the-gateway), tunnel, routes, name lookups and firewall rules on the tools host. Nothing is forwarded between workspaces, so two clients may use the same addresses. A drop holds only that workspace's work.
- **Same profile twice:** warn if another workspace has the same profile, because some servers allow one connection per account.

- **Adding one:** give a path, or drop the file on the terminal. Certificates beside the profile are pulled into the stored copy, which only the user can read (mode 600). Private keys in it move to the keychain. The questions of a new workspace can take one too. Until the workspace is made, only the path, the chosen name servers and the user name are kept. A VPN added there first connects when the operator asks, never by itself.
- **Cleaning:** keep only directives on a short accepted list, and say which were removed. The lines are shown in full once. After that Rogue remembers only the first word of each, because the rest may hold a password. Refuse the profile if it cannot work without them. Ignore routes and name servers pushed by the VPN server until the operator has seen them.
- **Login and key:** ask for a login only when the profile needs one. Store both in the keychain only, and hand them to the VPN program through pipes, so they are in no file and no argument. Some Linux versions also let `openvpn` and `wg` read only their usual folders. If the server rejects the login, forget it and ask again. One-time codes, keys locked with a password, proxies and bridged (tap) profiles are refused with the reason.
- **Root:** starting a tunnel needs root. Rogue uses a small, narrow helper that the operator can read before allowing. If `sudo` needs a password for that, Rogue asks for it and [passes it on](#passwords-of-ssh-and-sudo).
- **Isolation:** run the tunnel inside the workspace's router namespace, after the firewall rules, so a profile that redirects all traffic can never cut SSH or the engine's own connection.
- **Program:** Rogue uses the `openvpn` or `wg` that is installed on the tools host. OpenVPN runs in the tool sandbox as a user of its own, with no rights.
- **Drops:** stop what runs, retry with growing gaps for 10 minutes, then stop and ask. The kill-switch in [Safety](02-safety.md) applies the whole time.
- **Names:** as without a VPN, unless the operator chooses the name servers the profile or server offers. Then the names of tools, and Rogue's own checks of them, go through the tunnel and nowhere else. The address of the VPN server itself is always looked up on the operator's computer.
- **Host unreachable is not VPN down.** Say "unknown", hold actions, and back off until the host answers.
- **Routes** reachable through the VPN are information, never scope.
- The header shows the VPN state of the open workspace and this side's address (LHOST).

## Releases and updates

**Making a release**

- The owner approves every outside change before it goes in.
- Library versions are fixed, with checksums, and checked for known security problems before each release.
- Every release is signed. The public keys are built into Rogue.
- Anyone can rebuild a release from the source and get the same file. Pin the build service's steps by hash.
- When there is a second trusted person, they also review every change to `runner/`, `scope/` and `cmdscan/`.
- The keys that sign releases and the skills index are kept offline, never with the code or in the build service. Write down how to replace a lost or stolen key before the first release.

**Updating itself**

- Automatic updates are on by default, and can be turned off in Settings.
- Rogue looks for a new version when it starts, downloads it in the background and installs it the next time Rogue starts. It never updates while an agent, scan or other Rogue window is running.
- Check the signature and the file's hash before installing. If either is wrong, keep the current version and say so. Never install an older version than the current one.
- The check asks only for the latest version. It sends nothing about the person or their work, though the download site sees an internet address, as with any website. No internet means no update, not an error.
- Keep the previous version, and go back to it if the new one does not start. Copy a case's database before changing its format.
- After an update, show one line saying what changed.
- If Rogue was installed by a package manager such as Homebrew, leave updating to it.
- The runner on a tools host is still updated only with [consent](#tools-hosts). An older runner that no longer fits is refused, with an offer to update it.

## Stack

| Need | Use |
|---|---|
| UI | `charm.land/bubbletea/v2`, `charm.land/lipgloss/v2`, `charm.land/bubbles/v2` |
| Questions | `charm.land/huh/v2`: its input and its list, inside Rogue's own pages |
| Markdown | `charm.land/glamour/v2` |
| Agent and models | `charm.land/fantasy`, with its `openaicompat` provider for custom endpoints |
| MCP | `github.com/modelcontextprotocol/go-sdk` |
| Database | `modernc.org/sqlite` (no cgo), WAL mode, foreign keys on |
| Shell parsing | `mvdan.cc/sh/v3/syntax` |
| CLI | `github.com/spf13/cobra`, with `charm.land/fang/v2` for its help and errors |
| Keychain | `github.com/zalando/go-keyring` |
| PDFs | `codeberg.org/go-pdf/fpdf`, with a font that is part of Rogue |
| Lesson files | `github.com/goccy/go-yaml` |
| Firewall (Linux runner) | `github.com/google/nftables`, `github.com/vishvananda/netlink` |

Rules:

- Use the current stable releases and pin them in `go.mod`. Check each library's real API in its source or docs before using it. Do not guess from memory, and do not use Bubble Tea v1 examples.
- Build with `CGO_ENABLED=0` as one binary for macOS and Linux, amd64 and arm64.
- Use the system `ssh` binary, so the user's `~/.ssh/config`, agent and jump hosts keep working.
- Use what Bubble Tea and Bubbles already provide before writing a component. The graph, notices, confirmations, choices and small charts need custom work.
- Fantasy is pre-1.0. Only `internal/agent` may import it.
- Only `internal/mcp` may import the MCP SDK. It is a client, and uses no other part of it.
- **Crush** (`github.com/charmbracelet/crush`) is a good example of a large Bubble Tea app. Study its ideas, but **do not fork it or copy its code**. Its licence (FSL-1.1-MIT) limits competing commercial use.
- Ask before adding a large dependency that is not listed here.
