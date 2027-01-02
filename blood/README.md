# Rogue in Blood

The same app as the Go one in this repository, written in [Blood](https://github.com/anomalyco/blood) 0.0.30. It reads and writes the same workspaces. The docs in `../docs/` describe the Go app; this page says where the Blood app is different.

It has **no firewall**. Nothing on the network keeps a tool inside the scope, so the header always says **not enforced**, and Rogue asks for your permission once per workspace before it runs tools. What protects an excluded machine is that Rogue reads every command first and refuses what it cannot read or what is excluded. **Auto cannot be started**, because it needs the firewall.

## Build and run

You need Blood 0.0.30, a C compiler for linking, and Linux or a Mac. It was built, started and tested on a Mac with Apple silicon.

```bash
cd blood
blood build --release rogue.main -o rogue
```

```bash
./rogue
```

`./rogue --help` lists the commands. `ROGUE_HOME` and `ROGUE_WORKSPACES` choose other folders than `~/.rogue` and `~/Rogue/Workspaces`.

For a tools host with another system or processor than this computer, put a Blood build for it next to `rogue`, named `rogue-linux-amd64` or `rogue-linux-arm64`. The program uses the C library of the host, so build it on a system that is not newer.

On a Mac, `./runner.sh` builds Rogue and the one for ARM Linux together. Use it after each change, because both have to be the same version. It needs a folder beside this repository, `linux-build`, or the one that `ROGUE_LINUX_KIT` names:

- `bin/ld.lld`: a linker that can make Linux programs. The one of Homebrew works, and brings LLVM with it.
- `sysroot`: the packages `libc6`, `libc6-dev`, `libgcc-12-dev`, `libgcc-s1`, `libcrypt-dev` and `linux-libc-dev` of Debian 12 for arm64, unpacked. Programs made with them also run on newer systems.
- `sysroot/usr/bin/clang`: a script that runs `/usr/bin/clang` with `--target=aarch64-unknown-linux-gnu`, `--sysroot` and `--ld-path`. It has to be there, because Blood trusts the headers in `../include` beside its compiler.

## Test

```bash
./check.sh
```

It needs Blood, Go, Python 3, OpenSSL and curl. It does this:

- It checks types and style.
- `mac.sh` looks for calls that a Mac does not have. It needs no Mac.
- `compare/colours.sh` runs all tests, and compares every screen that they draw with the Go app: each letter, its colour, its background and whether it is bold or reversed. Some screens are compared in all eight themes and with few colours.
- `compare/compare.sh` gives both apps the same 603,424 inputs, lets them work on the same cases in turns, and lets each one save the settings of the other. `MORE=1 ./compare/compare.sh` compares more commands.
- `web.sh` and `live.sh` talk to made-up services on this computer.

The last part starts real tools as other users. It runs only on a throwaway machine, needs root and an SSH server, and leaves the runner in `/opt/rogue-blood`:

```bash
ROGUE_LIVE_TESTS=1 CI=true ./check.sh
```

Every test uses made-up data and its own temporary folder. [TESTS.md](TESTS.md) lists the Go tests that have no counterpart here, with the reason. [LICENCES.md](LICENCES.md) lists what the program is built from.

## Where things are

The folders have the names of the packages in `../internal`. `screens` is `ui`, `byhand` is `cmd/rogue`, and `mcplink` is `mcp`. Some are new, because Blood has no library for it: `shell` reads commands like bash, `dns` looks up names, `helper` and `web` do slow work in a second process, `vault` asks the keychain of a Mac, `tunnel` looks at VPNs, `vpnfile` reads their files, and `digest`, `files`, `text` and `window` are small. `screens` talks only to `app`, `app` to the engine, and only the engine writes to a case. `compare/` is the comparison with Go.

## What is done

Scope and exclusions, reading commands, the case with its log and evidence, the runner that starts each tool as its own user, built-in actions and own commands, the command line, all screens, the agent in Plan and Learn, lessons and the coach, the practice lab, findings, reports and exports, tools hosts over SSH, the password box, skills, and MCP servers.

## What is left out

| Left out | What you see instead |
|---|---|
| Network gateway, firewall, sandbox of tools, limits on how fast tools send | "not enforced", and a question before tools run |
| Auto, its brief, unattended work and "While I'm away" limits | Auto is in the list of modes, with the reason why it is not here |
| Connecting a VPN for tools on this computer, and WireGuard files | You connect it yourself, and Rogue watches it: see [VPN](#vpn). A tools host connects OpenVPN files |
| Sending through Burp Suite, and Burp's own settings | Burp can be connected and read. The tools that send are off: [docs/12](../docs/12-runner-protocol.md) says never without the gateway |
| Keychain on Linux, and tokens of MCP servers | see below |
| `rogue version --licences`, shell completion | nothing |

**The keychain works on a Mac only.** Blood has no library for it, so Rogue asks the `security` command of macOS, in the same way and under the same names as the Go app. Values go to it through a pipe, never in its arguments, and Rogue reads each one back to see that it was kept. As with the Go app, other programs that you run can ask `security` for them too. If the keychain is locked, macOS asks for its password, and Rogue waits for up to a minute.

On Linux there is none, and the docs forbid keys in files. So the key of an AI service has to be in a variable of the environment there, and you give Rogue its name. A password in a command cannot be turned into a placeholder; it runs as it is, and every saved copy says `[hidden]`. If a case from the Go app has a credential in the keychain, Rogue cannot know what to hide, so it refuses to send text of that case to an AI or to export it.

An MCP server that needs a token does not work yet, on a Mac either.

## VPN

### On a tools host

Give Rogue the `.ovpn` file: when a new workspace asks about a VPN, later with **VPN** in the search, or with `rogue vpn <workspace> add <file>`. The runner on the tools host connects it with the `openvpn` that is installed there.

- **When:** it connects when you open the workspace, so SSH or sudo may ask for a password then. `esc` skips that, and you can still read and write in the workspace. The first tool tries again. On the command line it connects when a tool starts. Tools wait for it. It ends once the workspace is closed and no tool runs any more, or when Rogue was away for 30 minutes.
- **The file** is written afresh with only the options on Rogue's list (`vpnfile`), so nothing in it can run a program as root. The runner checks that again. Rogue names what it left out. The file and the login are in the keychain, and reach OpenVPN through pipes.
- **Nothing keeps tools inside the VPN.** It belongs to the whole tools host. If it drops, what runs goes on, and may use the normal network. Nothing new starts until it is back.
- **All traffic:** a VPN that wants all traffic of the tools host is refused, because that could cut off Rogue itself.
- **Names** inside the client's network are not looked up through the VPN. Use addresses, or `/etc/hosts` on the tools host.

### On this computer

Connect the VPN outside Rogue, for example with OpenVPN Connect. Then choose it: **VPN** in the search, or `rogue vpn <workspace> use <address>`. Setting up a workspace asks whether it needs one, `rogue new` has `--needs-vpn` for it, and a workspace that needs one in the Go app needs one here too.

- **Before a run** Rogue asks the system which way traffic to every address would leave. That sends nothing. If one address would not go through the chosen VPN, nothing starts.
- **During a run** it looks again every half a second, at up to 64 of the addresses. If the VPN dropped or the way changed, the tool is stopped, and what arrived is marked incomplete.
- **The VPN is known by this computer's address in it**, because names such as `utun4` change. If it gets another address, nothing runs until you choose it again. Another VPN, such as one for privacy, does not count.
- **What Rogue cannot tell is refused:** a command it cannot read, a name that leads nowhere, more than 65,536 addresses, `nmap -e`, and masscan, which does not always take the way that the system chose.

This is weaker than in the Go app, where the gateway lets nothing leave another way. Here a few packets can leave on the normal network before Rogue notices a drop, and so can the name lookups of tools and of Rogue. Two clients can also give you the same address, and Rogue cannot tell their VPNs apart.

## Differences from the docs

### Commands and scope
- Blood reads commands with its own shell parser. It refuses a little more than Go: a carriage return or a zero byte, more than 200 levels of nesting, a keyword split over two lines, and placeholders inside backquotes. Text in a here-document is also looked at without its backslashes.
- Without the firewall, commands get no rate limit and no raw sockets, so nmap connects in full and does not guess the system.
- A tool can read every file that all users of this computer can read, as on a Mac.
- JSON that is nested deeper than 128 levels counts as broken.
- Names are looked up by Rogue's own small resolver. It uses UDP only and ignores search domains. Checking a command in the run dialog does not wait for it, starting one does.
- When the scope gets a new excluded name, the name is looked up before Rogue decides which actions to stop.

### Case files
- Before a migration Rogue copies the database file, where Go uses `VACUUM INTO`.
- Deleted evidence and chats are wiped with `VACUUM`, at once, and when a case closes. The library has no `secure_delete`.
- Blood keeps its own search index. If Rogue crashes in the middle of a migration or a cleaning, open the case with the Blood app once before the Go app, or adding evidence in Go fails.
- AWS-LC makes every hash. Blood calls its own bindings to it unaudited; the library itself is the audited one.

### Running tools
- If output of a tool is missing, Rogue asks the runner for it again. If that fails, the evidence is marked incomplete and the action fails.
- The runner refuses messages with the same JSON field twice.
- On a Mac the runner finds processes with `ps`. Its tests pass there, but nobody has checked a real tool that runs as another user on a Mac.
- On a tools host the runner lives in `/opt/rogue-blood`, so it never meets the one of the Go app. There is no firewall there either, so the same question is asked. The version of the kernel does not matter.
- If the scope changes while a host cannot be reached, you get a note. Those actions are not in the list of stopped ones.

### Agent and AI
- **`r` offers the phases of a test** in Plan: passive recon, active recon, finding weaknesses, exploitation and the report. A phase is a goal with fixed words (`agent/phases.blood`), so the case needs no other record of it, and the Go app can open it. Each one shows whether it is done and which comes next. `R`, or "Run one tool", opens the list of single tools. Without an AI a phase shows its tools. In Learn `r` opens the list, as before.
- **Passive recon sends nothing to the target.** Rogue refuses everything but DNS lookups there. What the other phases leave out is only told to the agent: each tool is still asked about.
- **The question of a step names the tool first,** such as "I want to run nmap on 10.0.0.5". The exact command is below it, and has to be on the screen before `enter` counts.
- Every request to an AI, a download, and each step with SSH or sudo runs in a second copy of Rogue. It ends with Rogue.
- `HTTPS_PROXY` and `SSL_CERT_FILE` are ignored. Redirects are refused, also for the skills.
- An answer that ends without saying why, and holds nothing, counts as stopped in the middle.
- While the AI judges an answer in Learn, you cannot send it another message.
- In a case that was left in Auto the agent only talks. It gets the tools that read and the one that proposes a finding.

### MCP servers
- A connection lives in a helper process. Stopping a call, or a call that takes too long, ends the connection.
- A server works on one call at a time. Calls do not count as one of the three actions that may run together.
- A program gets 0.8 seconds to end, and then another 0.8 after it is told to. Go gives it two and two.
- An answer larger than 64 MB counts as a broken connection.
- A redirect is followed only to the same place, and only with the codes 307 and 308.
- The agent gets no preview of a call before it asks. You see all of it before it runs.
- A server that the Go app connected to Burp, and that still has Burp's old settings, cannot be removed here. Do that in the Go app.

### Exports
- PDFs use the standard Helvetica. Other letters than those of Western Europe appear as codes such as `\u4e2d`, with a note that says so.
- A zip is made in memory: up to 256 MB, and 64 MB for one file. Its files have no time.
- The order of the keys in `export --json` is different.
- If the log cannot record an export, the file is removed again.

### Screens and command line
- Screens wait while the timeline, checklist, graph or report are read, and while exporting.
- The password box only adds, deletes the last letter, or clears, because the text stays in memory that can be wiped.
- The text area has no undo.
- The title of the window and the status of the terminal stay as they are. Rogue does not use the newer keyboard protocol.
- Lines are never wider than they may be. In the Go app a word with a dash can stick out and lose its end.
- In very narrow panes the sign of a list has a line of its own.
- After a window gets narrower, a text field moves its text at once. In the Go app it does so with the next key.
- A note at the bottom has up to five lines, in the Go app four.
- The goal **Get the flag** is in Plan, Learn and the search. Auto has no goals, because it cannot be started.
- Texts about the gateway, Auto, the keychain and tokens say what this version can do.
- Help on the command line is plain text. Ctrl-C at a question ends Rogue.
- An unknown time zone counts as UTC.
- A custom word list must be UTF-8.
- A lesson file with YAML aliases is refused.
