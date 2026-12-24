# Security review brief

For the person reviewing Rogue's design. Thank you for doing this.

## What Rogue is

A terminal app, planned in Go, for **authorised** penetration testing. A person can work alone, or let an AI agent plan and run scans. Rogue checks scope, limits traffic with a firewall on the tools host, keeps evidence and builds a report.

**No code exists yet.** You are reviewing the plan, so that mistakes are found while they are cheap to fix.

## The promises to break

1. An excluded host is never reached, by anyone, in any mode.
2. The agent cannot widen its own limits, whatever a target, skill or MCP server tells it.
3. Nothing runs unattended without enforced limits.
4. Credentials, excluded assets and the AI key stay where the docs say they stay.
5. Evidence and the log can be trusted later.

## Read in this order

1. [Safety](02-safety.md)
2. [Threat model](09-threat-model.md)
3. [Architecture](03-architecture.md)
4. [Runner protocol](12-runner-protocol.md)
5. [Agent](05-agent-and-decisions.md)
6. If you have time: [Action catalogue](10-action-catalogue.md), [Database](11-database.md) and [required tests](08-roadmap.md#tests-the-build-must-pass)

[Decisions](decisions.md) explains why things are the way they are. You may disagree with any of them.

## Where we are least sure

- **The gateway:** can a tool, raw socket, IPv6, name lookup or container get around the per-action network namespace and firewall?
- **Root on the tools host:** the runner starts with `sudo`. Is what it does with root small enough, and can a hostile scan result or argument reach it?
- **Without the gateway:** on a Mac, or when the operator allows it, only command checking protects exclusions. Does promise 1 still hold, or does it say too much?
- **Names and shared servers:** addresses can change between the check and the scan. "Only the website" limits ports, but cannot separate two sites on one address.
- **MCP scope lock:** Rogue sets and checks a server's scope once, not on every call, and that traffic is outside the gateway. It is untested with a real Burp.
- **Agent manipulation:** can target output lead the agent to do harm while staying inside scope and its brief?
- **Disconnecting:** a running scan continues, and the operator cannot stop it until they reconnect or its time limit ends.
- **Several VPNs at once:** can traffic or name lookups cross between two clients' workspaces?
- **Automatic updates:** a stolen release key or a harmful change nobody notices would reach everyone. Are the [release and update rules](03-architecture.md#releases-and-updates) enough?

## What to send back

For each problem:

- **Where:** the doc and section
- **What could happen,** as a short story: who does what, and what goes wrong
- **How bad:** *must fix before building*, *fix before release*, or *worth knowing*
- **A suggested fix,** if you have one

Then answer three questions:

1. Would you trust this design on a real client's network? If not, what is the main reason?
2. What did we not think of?
3. Which promise is worded more strongly than the design can deliver?

Licence, price, name and looks are not part of this review.
