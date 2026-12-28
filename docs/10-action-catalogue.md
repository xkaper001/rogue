# Action catalogue

The built-in actions a person or the agent can pick instead of writing a command. How an action runs is in [Actions and data](04-actions-and-data.md), and risk levels are defined in [Safety](02-safety.md#risk-levels).

| Action | Tool | What it does | Risk |
|---|---|---|---|
| Find live hosts | nmap | sees which addresses answer | active |
| DNS lookup | dig | finds the addresses behind a name | active |
| Service scan | nmap | common ports and what runs on them | active |
| Full port scan | nmap | all 65,535 TCP ports | active |
| UDP scan | nmap | the most common UDP ports | active |
| Web fingerprint | whatweb | what a website is built with | active |
| Page check | curl | fetches one page, without following redirects | active |
| Content discovery | ffuf | pages and folders that are not linked | active |
| Known issues check | nuclei | tests for known weaknesses | active |

- A DNS lookup is active because it can reach the client's own name servers.
- The known issues check leaves out templates that can crash a service, guess passwords or call outside servers. Templates come from an accepted list at a fixed version, which is saved with the evidence. The tool's own updates and outside callbacks are turned off.
- There are no built-in actions for password guessing or exploitation in the first version. People can still write their own command, with the usual checks.

## Fields, time limits and results

| Action | Fields | Time limit | Saved to the case |
|---|---|---|---|
| Find live hosts | address or range, what to leave out | 10 min | which hosts answered |
| DNS lookup | name, record type | 1 min | addresses found, as associations waiting for review |
| Service scan | address or range, number of ports (default 1,000), what to leave out | 30 min | open ports, services, versions |
| Full port scan | one address | 4 hours | open ports |
| UDP scan | one address, number of ports (default 100) | 1 hour | open ports, or "open or filtered" when unclear |
| Web fingerprint | web address | 5 min | technologies and versions, page title |
| Page check | web address | 1 min | status, title, headers, where a redirect points |
| Content discovery | web address, word list, speed | 1 hour | pages found, with status and size |
| Known issues check | web address, minimum severity, speed | 2 hours | possible issues, saved as leads |

- **Defaults:** the target comes from the selection, and every other field has a default, so usually Enter is enough.
- **Speed:** at most 50 a second to each target, and 300 a second across everything running in the workspace. Scans count packets, and web actions count requests. These are starting values, to check in a lab. An action waits until enough of the 300 is free. A hand-written command gets 50 for each target it names, at most 300, and the [gateway](02-safety.md#the-gateway) holds it to that. Without the gateway, Rogue cannot limit its speed.
- **Size:** a service scan takes at most 256 addresses, and finding live hosts at most 4,096. Before starting, show how long it should take, and ask for a smaller range if that is longer than the time limit.
- **Who sets them:** the person or the agent may change fields and time limits before a run. The agent can never go beyond the scope, the brief or the spending and traffic limits.
- **Known targets:** check every field before building the command, so the targets are known and never guessed.
- **Time limits** replace the general default for commands. When time runs out, keep the partial output as evidence and mark it incomplete.
- **Leads are not findings.** A person or the agent may draft a finding from a lead, and a person confirms it.
- **Missing tool:** keep the action visible but unavailable, and name the tool it needs. The same goes for a UDP scan where nmap may not send its own packets, which includes every Mac, and for the known issues check until there are accepted templates.
- **Names:** a scan or page check uses the address that was checked, so a name that changes in between leads nowhere new.
- **Word list:** Rogue brings a short one. You can name a file of your own on this computer instead, up to 1 MB. Words that lead to an excluded page are left out, and Rogue says how many.
- **Parsers** read each tool's structured output where it has one. Check the exact flags against the real tools when building.

## Goals that use several actions

A goal such as "start reconnaissance" lets the agent choose the actions, their order and their fields, and adjust the plan as results arrive. Who starts each step depends on the mode ([Safety](02-safety.md#who-gets-asked)). If no built-in action fits, the agent may propose its own command, with the usual checks.
