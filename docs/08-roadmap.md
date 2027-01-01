# Roadmap

The docs are agreed. Build one phase at a time, by the ground rules in [AGENTS.md](../AGENTS.md#ground-rules). **Phases 1 to 9 are finished. Phase 10 is built, and waits for the [Burp test](17-burp-test.md) by hand.**

## Still to define

All of these are done.

- [x] **Threat model:** done, see [Threat model](09-threat-model.md).
- [x] **Action catalogue:** done, see [Action catalogue](10-action-catalogue.md).
- [x] **Database schema:** done, see [Database](11-database.md).
- [x] **Runner protocol:** done, see [Runner protocol](12-runner-protocol.md).
- [x] **Plan format:** done, see [Plans](05-agent-and-decisions.md#plans).
- [x] **Lesson format:** done, with "Your first scan" in full, see [Lessons](13-lessons.md).
- [x] **Decision interface:** not needed. Decision models are a [later idea](#later-ideas).
- [x] **Missing screens:** done, see [the screens](design/README.md).
- [x] **Shared addresses:** done, see [Scope](02-safety.md#scope).
- [x] **Testing hours:** done, see [Scope](02-safety.md#scope).
- [x] **VPN and running scans:** done. Each workspace has its own VPN, so nothing needs to switch, see [Engagement VPN](03-architecture.md#engagement-vpn).
- [x] **Security review:** done on 24 December 2026, see the [review](reviews/2026-12-24-security-review.md) and the [brief](15-security-review.md) it answered. The clear fixes are in the docs.
- [x] **Decisions from the review:** all settled.
  - [x] Burp (item 9): its traffic goes through Rogue's [traffic proxy](05-agent-and-decisions.md#traffic-proxy)
  - [x] raw commands when the agent works alone (item 10): [allowed, with checks](02-safety.md#agent)
  - [x] stopping scans after a long disconnect (item 14): [after 30 minutes](03-architecture.md#when-rogue-closes-or-this-computer-disconnects)
  - [x] exclusions that are names or web addresses, and the wording of rule 2 (item 7): see [Exclusions](02-safety.md#exclusions)
  - [x] a firewall prototype before phase 1: done, see [Firewall test](16-firewall-test.md)

## Questions for the owner

- [x] **Licence:** free and open source, see [Licence and money](01-vision.md#licence-and-money).
- [x] **Money:** every feature is free. Income comes from [sponsors and supporters](01-vision.md#sponsors).
- [x] **Supporters:** a shared code, see [Sponsors](01-vision.md#sponsors).
- [x] **AI for beginners:** their own key or a local model, see [Providers](05-agent-and-decisions.md).
- [x] **Nmap's licence:** no lawyer check needed, see [Licences](14-licences.md#nmap-and-whatweb).

## Later ideas

**Team features**, such as shared workspaces. Wait and see whether testers ask for them.

**Decision models** pick from given options and return probabilities instead of text. One could rank next steps, notice the agent going in circles, or choose a hint. They are left out of the first version because the main AI and plain rules can do these jobs.

If one is ever added:

- It can only make Rogue more careful, never less. It never decides scope, approvals, findings or severity.
- Prefer one that runs locally, because its input can contain client evidence.
- Run it silently on practice labs first, and turn it on only where it clearly helps.
- Research collected on 23 December 2026, to check again before using: [cost against tasks finished](https://arxiv.org/html/2610.13092v1), [effect on stronger models](https://arxiv.org/html/2611.39088v1), [a pentesting trial](https://arxiv.org/pdf/2609.28940), [stale or reversed answers](https://arxiv.org/pdf/2610.14404), [models and hardware](https://datarootlabs.com/blog/jev-alternatives).

## Build order

The modes were called Direct, Assist, Learn and Autonomous while these phases were built. They are [Plan, Learn and Auto](01-vision.md#the-three-modes) now.

Finish one phase at a time. A phase is done only when its tests pass and the app runs. Phase 1 has no app, so its tests are the proof.

1. **Foundation:** scope, command scanning, case database, evidence, migrations. Every row of the command table in [Safety](02-safety.md) passes.
2. **Engine:** engine and screens as separate code in one program, action engine, local runner with a separate user for tools, policy, approvals, cancellation, audit log, basic CLI. Everything runs on one computer.
3. **Direct mode**: Home, workspace, new workspace questions, scope, run action, search, explain, evidence and findings. Rogue must already be useful here, with no agent.
4. **Gateway:** `rogue runner`, router and action namespaces, tool sandbox, firewall, blocked-traffic reporting. No public builds before this phase is done.
5. **Remote hosts:** SSH, installing the runner, collecting output, disconnects, VPN.
6. **Assist mode:** providers, sessions, tools, goals, approvals, redaction, sift, compaction, spending limits, and basic versions of the graph and skill loading that the agent's tools need.
7. **Learn mode:** first launch, the practice lab, coach, hints, levels, progress and lesson list. Build **one complete lesson, "Your first scan", and let the owner try it with a beginner** before writing the rest.
8. **Autonomous mode:** brief, limits, unattended work, "While you were away".
9. **Case work:** timeline, full graph screen, checklist, report, exports.
10. **Connections:** MCP, the traffic proxy, skills settings and remaining settings.
11. **Release:** themes, notifications, packaging, signed releases, automatic updates, licence notices, documentation.

Until phase 4 is complete, show **not enforced** in the header and treat unclear commands with extra caution. Where the gateway cannot run, such as tools on a Mac, keep showing it and leave Auto unavailable, with the reason.

## Tests the build must pass

- Unit tests for scope, scanning, policy, redaction, parsers, migrations and layout. Fuzz tests for scope, scanning and parsers.
- Test the UI with golden screens at 160×45, 100×30 and 60×20.
- Test that an update with a wrong signature or hash, or an older version, is refused, that nothing updates during work, and that a version that does not start is rolled back.
- Test that sponsor messages never appear on the screens or in the files the [sponsor rules](01-vision.md#sponsors) forbid, never reach the AI, and cause no network traffic.
- Use a mock model server, mock MCP server and fake `ssh`. The automatic checks also start a real SSH server that only they can reach, and connect to it from the same machine. Automated tests must never contact a real target or paid API.
- Test that in Plan nothing reaches a target before its own yes, that a second action under the same yes is refused, and that the next step is planned only after the result of the one before.
- Test that cases, preferences and goals saved with the older mode names open in the right mode, start nothing and keep their log intact.
- Test that closing at every setup question and reopening returns to the same place with nothing lost, and that a draft never contacts a target.
- Test two workspaces with their VPNs up at once and the same address range on both sides. No traffic or name lookup may cross, and dropping one VPN must not affect the other.
- Test that a running scan stops when the allowed testing time ends, both connected and disconnected.
- Test that disconnecting, reconnecting, restarting the host and losing the gateway or VPN each behave as [Architecture](03-architecture.md) says. Test that tools cannot read the app's memory, files or key, and that the AI key and case are never sent to a tools host.
- Test that Auto refuses to start without the gateway, stops at its limits and skips anything outside the brief, and that it stops when nothing new comes out. Without password guessing or exploitation in the brief, these are skipped: `curl -u admin:admin`, `curl -X DELETE`, `nmap --script brute`, `sqlmap`, and a request for `/admin/reset?confirm=1`.
- Test the gateway with local network namespaces. An excluded address must stay unreachable by a raw socket, through a VPN tunnel, after another program resets the host's firewall, and with a spoofed source address. The tools host's own services must be unreachable too. Change rules during a flood, and use a host where Docker is installed. Repeat all of this for IPv6, on every Linux version Rogue supports. The [firewall test](16-firewall-test.md) lists what to repeat.
- Test that a tool cannot reach the runner's socket, the Docker socket, `/run` or another workspace's files, and that name lookups cannot leave through them.
- Test every row of the [exclusions table](02-safety.md#exclusions): an excluded name inside an allowed range, one that shares an address with an allowed site, and a page whose website is allowed.
- Test that a name pointing to a private, metadata or new address is not scanned, and that adding an exclusion stops a running scan.
- Test that a paused and resumed host does not scan past the agreed time, that the emergency stop works, that a scan stops after 30 minutes without a connection but survives a shorter drop, and that tools die with the runner.
- Test that a deleted word is gone from the database file and the search index, that an edited log entry is detected, and that the file tools' output is redacted.
- Compare scans with and without the gateway in a lab. Check what other programs can read from the keychain on a Mac.
- Test against a real Burp Suite, by hand on a local lab ([the steps](17-burp-test.md)), that all its traffic, including name lookups, goes through the traffic proxy; that excluded and out-of-scope hosts are blocked; that it works through a VPN; and that stopping the proxy leaves Burp with no connection. Auto may not use Burp until this passes.
- Run `go vet`, `staticcheck`, `govulncheck` and `go test -race ./...` in CI on Linux for every push, and also on macOS for `dev` and `main`.
- For manual end-to-end checks, use only deliberately vulnerable local labs such as OWASP Juice Shop.
