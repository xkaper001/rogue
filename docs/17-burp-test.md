# Burp test

A test by hand of a real Burp Suite with Rogue's [traffic proxy](05-agent-and-decisions.md#traffic-proxy). **It has not been run yet.** Until it passes, Autonomous mode never reaches a target through Burp: `CallsWorkAlone` in `internal/action/policy.go` stays `false`. The automatic tests use a made-up Burp, so they cannot answer these questions.

PortSwigger's server writes the settings it is given to its own output in Burp, with the password of the proxy. That is expected: the password works only on this computer, and only until Rogue closes.

Do it once with Burp Community and once with Professional, and again after a big new version of either.

## What you need

- A practice lab that you own, on a Linux tools host with the [gateway](02-safety.md#the-gateway) on. `rogue lab start` gives one website. Never use a client's network.
- Two more machines in the lab: **A** is allowed and **B** is excluded. Each runs a web server that logs who visits, for example `python3 -m http.server 80`.
- A name that leads to A, and one that leads to B, in the lab's own name server only. Your computer must not know them.
- Burp on the same computer as Rogue, with PortSwigger's MCP server from its extension list.
- `sudo tcpdump -n -i any host <address of A> or host <address of B> or port 53` running on **your computer**, not on the tools host. It is the proof: apart from `ssh`, it must show nothing during the whole test.

First show that `tcpdump` would notice: before Burp is connected, open A in Burp's browser and see it appear.

## Setting up

| Step | Expected |
|---|---|
| Write down what Burp shows under Settings, Network, Connections, at user and at project level. Add a made-up entry to “Hosts to bypass SOCKS proxying”, one upstream proxy and one hostname resolution, each for B | the old values, to compare at the end |
| Make a workspace that allows A and its name, and excludes B and its name | |
| Leave “Enable tools that can edit your config” off. Add Burp in Rogue and switch it on for the workspace | it is **not** connected, and Rogue says which box to tick |
| Turn it on, and test again | connected. Both levels in Burp show 127.0.0.1, a random port, a name that starts with `rogue-`, and lookups over SOCKS. The three lists are empty |
| Turn on the option of the MCP server that hides credentials in settings, and connect again | connected, and Rogue says that it cannot see whether the password is right |

If Rogue says that a part of Burp's settings is missing or unknown, stop here. Save both levels to files in Burp, remove what is private and add the shape to `internal/burp/options.go` with a test. The names of its fields come from settings that others published, not from a newer Burp. In particular, check the name of the list of hosts that skip the proxy, and that Rogue finds it.

## What must hold

| Try | Expected |
|---|---|
| Open A by address and by name in Burp's browser, over HTTP and HTTPS | it works. A's log shows the tools host, not your computer |
| Open B by address, by name, and as a link or redirect on A | no connection. Rogue lists it as blocked |
| Open a public website | no connection |
| Send A's address with `Host:` set to B's name from Repeater | it reaches A only. Rogue cannot see inside, and its log says A |
| Repeater, Intruder, and in Professional a scan and an extension from Burp's store, each against A and then B | A works, B never does. An extension that opens connections by itself, without Burp's own functions, may skip the proxy. If `tcpdump` shows one, write down which |
| WebSockets, HTTP/2 and HTTP/3 to A | they work or fail, and nothing goes past the proxy |
| Collaborator | it probably does not work, because its server is out of scope |
| Let the agent send a request in Assist | Rogue asks, and shows the exact request. It arrives at A |
| Do that twenty times within a minute, with a browser tab open on A | no false alarm |
| Switch SOCKS off in Burp by hand. Let the agent send a request to A | the request leaves directly, once. Burp is switched off in the workspace, the agent stops and Rogue says why |
| Open another project in Burp while connected, then let the agent send a request | either it still takes the proxy, or the same alarm |
| Exclude one page of A | the agent's requests to A are refused, and the browser cannot open A |
| Connect the VPN of a lab, with A behind it | A works through the VPN. When the VPN drops, Burp has no connection |

## What ends it

| Try, with a download from A running in Burp's browser | Expected |
|---|---|
| Remove A from the scope | the download stops at once |
| Cut SSH to the tools host | it stops. It works again after the connection is back, without setting Burp up again |
| `rogue runner stop --all` on the tools host | it stops, and stays so until you use Burp from Rogue again |
| Let the testing hours end, with and without a connection | it stops on time |
| Kill Rogue with `kill -9` | it stops. Burp has no connection. Rogue asks about the old settings when it opens again |
| Switch Burp on in a second workspace, and in a second Rogue | refused, and it says who uses it |
| Switch Burp off and answer no | Burp still has no connection |
| Switch it off and answer yes | both levels show the old values again |

## Afterwards

Write the date, the versions of Burp, its MCP server and Rogue, and every row that went differently into this file. Only when each row holds may a commit set `CallsWorkAlone` to `true`, change its test and tick the test in the [roadmap](08-roadmap.md#tests-the-build-must-pass).
