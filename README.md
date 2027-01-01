# Rogue

A terminal app for **authorised** penetration testing. A tool and an AI harness that share one case, for everyone from first-day beginners to working professionals.

**Status: phase 10 built: the modes Plan, Learn and Auto, the report, and connections to Burp Suite, Ghidra and other MCP servers.** Run `rogue` to set up a workspace, scan, read the evidence and confirm findings by hand. Or add your own AI service, or a model on your own computer, and let the agent plan with you, one step at a time. It asks before each step that reaches a target. New to this? In Learn a coach asks what you would do and why, and guides you through your first scan, also without an AI, on your own machine or on a practice lab that Rogue starts in Docker. The other nine lessons are still being written. Tools run on this computer or on a Linux machine you reach over SSH, and each workspace can use its own VPN there. On Linux, the [gateway](docs/02-safety.md#the-gateway) keeps every tool inside your scope. On a Mac nothing on the network does, and the header says **not enforced**. In Auto the agent works alone for a few hours, inside a [brief](docs/02-safety.md#the-brief-of-auto) you approve first. It needs the gateway, so it does not work with tools on a Mac. The timeline shows everything that happened and what changed between scans, the checklist what is not tested yet, and the graph how things connect. Write a [report](docs/04-actions-and-data.md#reports-and-exports) from the findings you confirmed, and export it with passwords hidden. Connect [Burp Suite, Ghidra or another MCP server](docs/05-agent-and-decisions.md#mcp-and-skills), and choose which of its tools the agent may use. What Burp sends goes through the gateway too, so it needs a Linux tools host to send anything. This was built without a real Burp, and [the test by hand](docs/17-burp-test.md) is still to do. A release comes next in the [build order](docs/08-roadmap.md#build-order).

| Read | For |
|---|---|
| [docs/01-vision.md](docs/01-vision.md) | what Rogue is, who it is for, the three modes |
| [docs/02-safety.md](docs/02-safety.md) | rules that must never break, approvals, scope, the gateway |
| [docs/03-architecture.md](docs/03-architecture.md) | screens, engine, runner, hosts, VPN, stack |
| [docs/04-actions-and-data.md](docs/04-actions-and-data.md) | how an action runs, case data, reports, command line |
| [docs/05-agent-and-decisions.md](docs/05-agent-and-decisions.md) | the AI agent, plans, MCP, skills |
| [docs/06-learn-mode.md](docs/06-learn-mode.md) | how Rogue teaches |
| [docs/07-interface.md](docs/07-interface.md) | brand, logo, layout, keys, behaviour |
| [docs/08-roadmap.md](docs/08-roadmap.md) | what is left to define, tests, build order |
| [docs/09-threat-model.md](docs/09-threat-model.md) | who might attack or misuse Rogue, and what covers it |
| [docs/10-action-catalogue.md](docs/10-action-catalogue.md) | the built-in actions |
| [docs/11-database.md](docs/11-database.md) | what each case stores, and deleting evidence |
| [docs/12-runner-protocol.md](docs/12-runner-protocol.md) | how Rogue talks to the tools host |
| [docs/13-lessons.md](docs/13-lessons.md) | the lesson format, and the first lesson in full |
| [docs/14-licences.md](docs/14-licences.md) | licences of every library and tool Rogue plans to use |
| [docs/15-security-review.md](docs/15-security-review.md) | brief for an outside security reviewer |
| [docs/16-firewall-test.md](docs/16-firewall-test.md) | what the firewall prototype proved, and what it changed |
| [docs/17-burp-test.md](docs/17-burp-test.md) | the test by hand of a real Burp Suite, not run yet |
| [docs/decisions.md](docs/decisions.md) | what was decided and why |
| [docs/design/](docs/design/README.md) | the approved screens |

Agents: start with [AGENTS.md](AGENTS.md).
