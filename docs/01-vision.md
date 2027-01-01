# Vision

Rogue is **a tool and a harness that share one case**.

- **Tool:** a person selects a target, service or finding and runs an action on it.
- **Harness:** an AI agent plans and runs actions towards a goal.
- **Case:** both write to the same scope, evidence, assets, findings and reports.

It is not a chat app. The case is the main screen, and a text box appears only when the person asks, searches, writes or answers the coach.

## Who it is for

Everyone doing authorised security testing: people learning on their own lab, people on training platforms, and professionals on client engagements. Beginners and professionals use the same app and the same case, not separate versions.

## The three modes

All four use the same case, the same action engine and the same safety rules. A person can switch at any time without losing work.

| Mode | Who does the work | The agent |
|---|---|---|
| **Plan** (default) | both | plans one step at a time, and asks before each one that reaches a target |
| **Learn** | the learner | asks what they would do and why, and never starts an active action |
| **Auto** | the agent | plans, runs and reads step after step, alone, inside a brief the operator approved |

Running things by hand works in every mode, also without an AI, so it needs no mode of its own.

First launch asks one question, "How do you want to start?": **Plan with me**, **Teach me** or **Do it for me**.

## What Rogue believes

- **Permission first.** Nothing reaches a target until someone has said what they are allowed to test.
- **Evidence over claims.** Every statement about a target points to saved evidence.
- **People confirm, machines suggest.** The AI drafts findings; a person decides whether they are real.
- **Limits are enforced, not requested.** Code and the network gateway hold the line, not the AI's good behaviour.
- **Plain words first, technical term second.**
- **Work belongs to the person.** Cases are ordinary folders on their own machines, and they choose the AI provider.

## What Rogue will never do

- Knowingly let anyone reach something excluded, in any mode.
- Let the AI change its own limits.
- Report a finding that no person has confirmed.
- Work unattended without enforced limits.
- Hide what it ran.

## Not now

- A Docker toolbox. Tools run on any Linux machine over SSH, or on this computer.
- Teams sharing one live case.
- A web or desktop version.

## Licence and money

Rogue is **free and open source under AGPL version 3**. That covers all three modes, every safety feature and all reports, including ones with the tester's own branding. Nobody has to pay to use any feature. Income comes from sponsors and from people who choose to support Rogue.

Outside contributors sign an agreement before their code is accepted, so the owner can still change the licence later.

### Sponsors

A sponsor may appear in two places:

- **AI setup screens:** an AI provider may be listed first, but is never chosen by default.
- **The waiting line:** one short line of plain text under the spinner while the AI is thinking.

The waiting line is on by default. People who support Rogue with a small payment, through a page such as Buy Me a Coffee, can turn it off in Settings with the **supporter code** from the thank-you message. All supporters share one code. Rogue checks it on this computer and sends nothing. If the code changes, older codes keep working. Rogue shows that page only as a link, handles no payment itself, and never nags.

Rules for both:

- Always labelled "Sponsored", and easy to tell apart from Rogue's own words and from tool output.
- Never on a page that asks for approval, shows a warning or error, or sets scope or a brief. Never in evidence, findings, reports, exports, logs or notifications. A sponsor line never hides, delays or replaces anything, and disappears when the wait ends.
- No tracking and no ad network. Sponsor messages ship inside each release, so they work offline, and Rogue sends sponsors nothing. Which message appears never depends on the target, the case or the chat.
- A link is only text. Rogue never opens it by itself.
- The AI never sees sponsor messages.
- The owner checks each sponsor first, and for an AI provider, whether it keeps or trains on what people send, because that may include client evidence.
- Sponsorship never changes a safety rule, a warning or what the agent does.
