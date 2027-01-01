# For the agent working on Rogue

## Where things stand

Phases 1 to 9 of the [build order](docs/08-roadmap.md#build-order) are finished, and phase 10 is built. It is finished once the owner has done the [Burp test](docs/17-burp-test.md) by hand. So far there are: scope, command scanning, case database, evidence and migrations, then the engine, local runner, policy, approvals, credentials, result parsers and a basic command line, then the screens for working by hand, then the gateway and the tool sandbox, then tools hosts over SSH and VPNs, then the agent that plans and asks, then Learn with one lesson, then the agent that works alone, then the timeline, checklist, graph, report and exports, then MCP servers with the traffic proxy, and the remaining settings. The gateway needs Linux. On a Mac nothing on the network enforces the scope.

The gateway is in `internal/runner/gateway`, SSH in `internal/hosts` and the reading of VPN files in `internal/vpn`. Tests whose names start with `TestRoot` build networks and run tools as root. They run only in the automatic checks, never on the owner's computer.

The agent is in `internal/agent`, and only `model.go` there may use Fantasy. Its tests use a made-up model, never a real service. `attack_test.go` holds the ones where the model or a target tries to break the rules: add to it whenever the agent gets a new tool.

The modes are Plan, Learn and Auto. Cases store Plan as `assist` and Auto as `autonomous`, because saved history is never rewritten. `internal/app/agent.go` reads the older names, and a test fails if a text names an old mode. In Plan the agent plans one step at a time, and `internal/engine` refuses a second action that reaches a target in the same step. What ends a plan that could grow forever is in `internal/agent/progress.go`.

Auto is in `internal/agent/alone.go`, `internal/engine/unattended.go` and `internal/casefile/brief.go`. The engine reads the brief from the case for every step, never from the agent.

MCP is in `internal/mcp`, which alone may use the SDK, and the list of servers with their tools and labels in `internal/servers`. Every call takes the path of any other action, in `internal/engine/call.go`: never call a server from somewhere else. The traffic proxy is in `internal/proxy`, `internal/engine/traffic.go`, `internal/engine/passes.go` and `internal/runner/carry.go`. Burp's requests and settings are read in `internal/burp`, which refuses whatever it does not understand. Tests use the made-up servers in `internal/mcp/fake_test.go`, `internal/burp/burptest` and `internal/app/apptest`. `CallsWorkAlone` in `internal/action` keeps Burp out of Auto, and only the Burp test may change that.

The report is in `internal/app/report.go` and `reportdoc.go`, and exports in `internal/app/export.go`. They hide passwords before `internal/export` writes any format. `internal/app/exports_test.go` puts a secret of every form in every place and looks for it in every export: add to it whenever an export gets something new. The checklist's items are data in `internal/method`.

Lessons are files in `internal/learn/lessons`, and the other nine wait until a beginner has tried the first. The practice lab is in `internal/lab`. Its tests use a made-up Docker, and the real one starts only in the automatic checks.

The screens in `internal/ui` talk only to `internal/app`. Their tests type into them with fake tools and compare saved pictures in `internal/ui/testdata`. After a change to a screen, look at the difference before saving it with `go test ./internal/ui -update`.

**Do not start a phase until the owner says to start it.** Until then, setting up the repository is fine and application code is not.

## What to do first

1. Read every file in `docs/`, then look at the screens in `docs/design/`. `docs/decisions.md` says why things are the way they are.
2. Tell the owner, briefly, anything that is wrong, contradictory or risky.
3. If the repository is not set up yet, do [First setup](#first-setup).
4. Give a short plan for the current phase, as a list of small pieces of work. Wait for the owner to agree.

## Ground rules

**Branches**

1. `main` holds finished phases only. Nothing goes in without the owner's OK.
2. `dev` always builds and passes every test. If it breaks, fix that before anything new.
3. Each piece of work gets its own short branch from `dev`, and joins `dev` only once its checks pass.

**Commits**

4. Commit small and often: one finished idea per commit, with its tests and any doc change.
5. Say what changed and why, starting with the part it touches: `scope: refuse ranges that contain an exclusion`. Never `wip`, `fixes` or `update`.
6. Push after every work session. Never rewrite the history of `main` or `dev`.

**Quality**

7. In safety code (`scope/`, `cmdscan/`, `runner/`, `redact/`, approvals), write the test first. Never delete or loosen a test just to make it pass.
8. Every push is checked automatically: formatting, `go vet`, linting, tests with the race detector, known security holes (`govulncheck`) and leaked secrets. The Mac jobs run only on `dev` and `main`. Run the same checks before pushing.
9. Ask before adding a library that is not in the [stack](docs/03-architecture.md) or [licences](docs/14-licences.md). Fix its version, and add its licence to the list.

**Working with the owner**

10. One phase at a time. At the end, show what works and what does not, including any failed or skipped test. The owner decides whether to go on.
11. The docs stay true. If the code needs to differ from them, ask first, then change both in the same commit and add a row to `docs/decisions.md`.
12. Never commit keys, client data or real scan results. Tests use made-up data only, and never contact a real machine.

## How to work with the owner

- Keep replies short and in plain words. Give one recommendation and the reason, not a long menu.
- Ask one question at a time.
- Do not weaken a rule in `docs/02-safety.md` without asking.
- If a screen and a doc disagree about behaviour or safety, the doc wins. For layout and wording, the screen wins.
- The brand, name, logo and wordmark are settled. Do not redesign them.
- Never design one long form. Follow [Asking for input](docs/07-interface.md#asking-for-input).
- Keep each fact in one doc and link to it from the others.

## First setup

1. Ask the owner which repository to use, if they have not said. It holds only the contents of this `rogue/` folder.
2. Check that it is **private**. It stays private until phase 4 is done, then the owner decides when to make it public.
3. Look at what is already in it before changing anything. Never overwrite existing work.
4. Commit the docs to `main` first, then create `dev` from it.
5. On a branch from `dev`, add the `LICENSE` file (AGPLv3, the official text) and the automatic checks from rule 8, on both Linux and macOS. The Go checks start working when phase 1 adds the first code.

## The folders around this one

These may sit beside `rogue/` on the owner's computer. None of them goes into Rogue's repository.

| Folder | What it is | What you may do |
|---|---|---|
| `rogue-ts/` | an earlier, separate app with the same name | leave it alone: do not edit, port, copy from it or design around it |
| `rogue-skills/` | the skills repo, which stays separate | read its README for the skill and index format; do not change it |
| `firewall-test/` | the throwaway test behind [Firewall test](docs/16-firewall-test.md) | read it for phase 4; do not copy its code into Rogue |

Everything Rogue needs is written in `docs/`. If something seems missing, propose it to the owner and define it there instead of looking it up in `rogue-ts/`. The docs must make sense to someone who has never seen that app, so do not mention it in them.

Never open, print, copy or commit any private key, including anything in `rogue-skills/keys/`.
