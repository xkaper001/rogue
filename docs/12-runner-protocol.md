# Runner protocol

How Rogue on the operator's computer talks to the runner on the tools host. When both are the same machine, the messages are identical and only SSH is left out.

## Connection

- Rogue connects over SSH and exchanges messages through that connection. The runner opens no network port. Connections of the [traffic proxy](#the-traffic-proxy) travel over SSH too, and leave from a network of their own behind the workspace's router.
- The runner needs root to build the gateway. `sudo` asks for the password each time the runner starts. In the screens Rogue takes it in [a box of its own](03-architecture.md#passwords-of-ssh-and-sudo) and passes it to `sudo` alone: it is no message of this protocol, and the runner never receives it. Never install a permanent permission. If the host already lets this user run `sudo` without a password, say so and leave it unchanged.
- The part that runs as root only makes namespaces, firewall rules and the tunnel, and starts tools as their own users. It treats every message as hostile, including paths, sizes and file names.
- Each workspace has its own runner, with its own socket, folder and network namespace. One runner never touches another's rules, VPN or output.
- The runner starts when a workspace first needs the host and stays while Rogue is connected or a scan is running. A reconnect joins the same runner through a private socket. The runner checks which user is calling, and accepts only the signed-in user. Tools run as [other users](02-safety.md#the-gateway) and cannot reach it.
- When Rogue closes and nothing runs, it removes its own namespaces and rules, closes its own VPN and exits. If the connection dropped instead, it waits for 30 minutes first, so that a reconnect needs no password. Output that has not been collected stays in a private folder, also when the host restarts. The next runner of that workspace hands it over.
- Both sides say something at least every 15 seconds. After 45 seconds of silence the connection counts as lost. A new connection from the same user takes the place of an older one.
- Messages are JSON, one per line, each with an ID and a size limit. A malformed message ends the connection.
- On this computer Rogue talks to the runner directly, and closing Rogue stops every tool.

## Messages

| From Rogue | Meaning |
|---|---|
| `hello` | version and workspace ID |
| `inventory` | list installed tools and versions |
| `start` | run one action |
| `allow` | what the gateway may let through from now on. Sent again whenever the scope or a confirmed address changes. An older list never replaces a newer one |
| `cancel` | stop an action and everything it started. Sent for each affected action when [scope gets smaller](02-safety.md#scope) |
| `status` | list running and finished actions |
| `follow` | say again what happened to an action so far, after a reconnect |
| `fetch` | send output from a given position |
| `delete` | remove output that has been collected and checked. The answer is `deleted` |
| `ping` | still here. The answer is `pong` |
| `bye` | Rogue is closing. Running tools go on for as long as they may |
| `proxy_start` | start the helper of the [traffic proxy](#the-traffic-proxy). It carries the same limits and list as `start`, and never a command, a file or a variable |
| `proxy_data`, `proxy_more` | bytes for the helper, and how many more the runner may send |
| `stop` | the [emergency stop](#rules), the only message a second connection may send |
| `vpn_start`, `vpn_stop` | control the workspace's tunnel. `vpn_start` carries [what was kept of the profile](03-architecture.md#engagement-vpn), its keys, the addresses of its servers and the name servers the operator chose |
| `lookup` | ask the name servers in force for the addresses of a name, through the VPN if the operator chose its name servers |

| From the runner | Meaning |
|---|---|
| `hello` | version, the host's clock, the number of the list in force, whether the gateway and VPN are ready and if not, why, the host's own addresses, and anything the operator should know about the host |
| `allowed` | the new list is in place |
| `started` | the gateway is up and the tool is running |
| `output`, `fetched` | a piece of output and its position |
| `blocked` | the addresses, protocols and ports the gateway stopped during an action, and whether there were more than it could list. Sent just before `ended` |
| `ended` | exit code, reason, output size and SHA-256, and the new addresses that names led to |
| `vpn_state` | off, connecting, up, retrying or down, and why. Also this side's address, what the server says it reaches, the name servers it offers, and the last lines of the VPN program |
| `looked_up` | the addresses of that name, or why there are none |
| `proxy_data`, `proxy_more` | bytes from the helper, and how many more Rogue may send |
| `error` | what failed, in plain words, with a code |

`start` carries the action ID, the command as a list of arguments, needed files, allowed addresses, excluded addresses, time limit, disconnect limit and traffic limit. If testing times are set, the time limit is cut to the time left. The limit is sent both as a length and as an end time, corrected for the clock difference measured at `hello`. Whichever comes first wins, so a paused or sleeping host cannot carry on after the agreed time. It never carries the AI key, findings or chats.

## The traffic proxy

What a program such as Burp sends goes to a [proxy](05-agent-and-decisions.md#traffic-proxy) on the operator's computer. From there each connection travels to a small helper on the tools host, which makes it.

- **The helper is started like a tool.** It is a hidden subcommand of Rogue with its own user, the tool sandbox and its own network from the gateway. So the scope, exclusions, web ports, the VPN, the speed and connection limits, the name server for tools and the list of what was blocked all hold for it without any code of their own. The router's own network would not do: the firewall rules are for traffic that passes through the router, not for what starts there. The sandbox does not show Rogue's program, so the helper is started from a file that was opened before.
- **The runner reads nothing.** To it, `proxy_data` is bytes. SOCKS is read on the operator's computer, and only the helper reads the streams. A name goes to the helper as a name, and is looked up there.
- **Limits.** One helper for each workspace. At most 256 KB is on its way in each direction. Whoever sends more loses the proxy, and nothing else. Inside, there are at most 256 connections with 128 KB each way, so one that nobody reads stops only itself. Neither side ever waits for the proxy while it reads messages, so a download cannot hold up a scan for longer than those 256 KB take.
- **It ends** with the connection to Rogue, the gateway, the VPN, the time limit and the emergency stop. The tools host enforces the end of the testing hours, as for tools. Nothing of it is resumed, listed in `status` or kept: after a reconnect Rogue starts a new one.
- **Never without the gateway,** also if the operator allowed tools without it.

## Rules

- **Emergency stop.** `rogue runner stop --all`, run on the tools host by the signed-in user, stops everything in every workspace without a password. Nothing starts again until Rogue has connected to a new runner. On a Mac there is no runner to reach this way: closing Rogue stops every tool.
- **Nothing outlives the runner.** If the runner dies, every tool it started dies too. A second small process waits for that, and ends everything that belongs to the tools' users.
- **Never run twice.** A `start` with an action ID the runner has already seen returns that action's status.
- **The host's own firewall.** Some hosts refuse to pass traffic on, for example when Docker is installed. The runner then adds rules that let only its own router namespaces through, says so, and removes them when it exits. If another program wipes them, work stops safely and the runner puts them back within seconds.
- **No gateway, no run.** If the gateway cannot start, the runner refuses. Running without it needs a separate flag, which Rogue sends only when the operator has allowed it.
- **Exclusions win here too.** If an address is both allowed and excluded, it is blocked.
- **Collect, check, then delete.** Rogue copies output, compares the SHA-256, saves it as evidence, and only then sends `delete`.

## When something goes wrong

| Problem | What happens |
|---|---|
| Connection lost | Rogue notices within 45 seconds, starts nothing new and retries with growing gaps. Running scans continue until they finish, reach their time limit or pass the [disconnect limit](03-architecture.md#when-rogue-closes-or-this-computer-disconnects), 30 minutes by default |
| Reconnected | `hello`, then `status`, then `fetch` from the last position received |
| Versions differ | nothing runs. Rogue offers to update the runner |
| Host restarted | running actions are marked interrupted and never re-run automatically |
| Gateway fails during a run | the runner stops the action and reports it |
| VPN drops during a run | the same, because what a tool reports from then on would be wrong. The runner tries to connect again for 10 minutes. OpenVPN's server decides how fast a drop is noticed. For WireGuard it takes up to 2.5 minutes |
| Output does not match its SHA-256 | fetch it again once. If it still differs, save it marked incomplete and tell the operator |
| Disk full on the host | stop the action, keep what was saved and say so |
