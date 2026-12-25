# Firewall test

A throwaway test of [the gateway](02-safety.md#the-gateway) design, run on 24 December 2026 before any building. Its code is not part of Rogue. The security review asked for it, because everything else relies on the gateway.

It ran in made-up networks on two Linux kernels: 6.18 (IPv4 only) and Ubuntu's 6.8 (IPv4 and IPv6). There were three workspaces, one direct, one through WireGuard and one through OpenVPN. All three clients used the same addresses, with one machine allowed and one excluded. Each attack also ran with the firewall off, to prove the test could see a leak.

## Result

**The design holds.** With the changes below, nothing reached the excluded machine.

| Tried | Result |
|---|---|
| Ordinary connections, nmap raw and UDP scans, hand-made packets, fragments | blocked, direct and through both VPNs |
| Faked sender address, source routing | blocked |
| Excluding a machine while a connection to it is open | the connection is cut |
| Another program wiping the host's firewall | the excluded machine stays blocked |
| VPN dropping during a scan, with the route then pointing at the normal network | nothing leaks |
| Three clients with the same addresses | each workspace reaches only its own |
| The tools host's own services | blocked |
| A target connecting back to the tool | blocked |
| The router namespace disappearing | all traffic stops |
| A sandboxed tool trying to reach the runner's socket, other files or processes, become root or enter the router | blocked. nmap's raw scan still works |

## What it changed

| Found | Now in the design |
|---|---|
| **Excluded traffic got through while rules were being replaced**, when exclusions were kept in an nftables address list (a set). Which way of replacing them leaked depended on the kernel. With plain rules, nothing got through on either | [exclusions are plain rules](02-safety.md#the-gateway) |
| The last address of a range (`10.0.0.255`) can reach every machine, including an excluded one, if the client's router passes it on | [both ends of a range are blocked](02-safety.md#the-gateway) |
| A range in scope can include the tools host itself | [its own addresses are blocked](02-safety.md#the-gateway) unless added on their own |
| Docker's default of not passing traffic on stops all of Rogue's work, though safely | [the runner adds its own host rules](12-runner-protocol.md#rules) |
| In the sandbox, nmap can use raw sockets only if the runner hands it that one right when starting it, and tells nmap it has it (`NMAP_PRIVILEGED`) | for phase 4 |

## Not tested

- real Burp, a Mac, a real tools host or a real client network
- Docker itself. The test only copied its rule that turns forwarding off
- the controlled name lookups, traffic limits and very large scans
- the finished runner. Phase 4 [repeats this with Rogue's own code](#repeated-with-rogues-own-code)

## Repeated with Rogue's own code

Phase 4 repeats the attacks in the automatic checks, on every push. Each one must fail with the gateway on, and must get through without it.

| Where | What |
|---|---|
| Ubuntu 22.04 and 24.04, IPv4 and IPv6 | hand-made packets, fragments, faked senders, source routing, the last address of a range, scope changes during a flood, another program wiping the host's firewall, two workspaces with the same addresses, a killed runner |
| Ubuntu's newest version on GitHub, with Docker running | sixteen attacks with real tools, mostly nmap, through the finished runner and sandbox. Docker is started again halfway. A tool tries to leave its sandbox, change its network, and reach the tools host. A scan of an allowed machine finds the same ports with and without the gateway |
| The same newest version, with WireGuard and OpenVPN (phase 5) | two workspaces with their VPNs up at once, both clients and the network next to the tools host using the same addresses. nmap, fragments, pings, hand-made packets and faked senders against the excluded machine of each. One VPN server is killed during a scan |
| The same newest version, through a real SSH server on that machine (phase 5) | connections and nmap against an excluded machine, on a runner that Rogue installed and started over SSH, after the connection was cut and came back |

A real client network and very large scans are still not tested.
