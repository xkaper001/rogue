# Learn mode

The learner works on a **real, authorised target**, and the agent teaches through that work. It asks what they would do here and why, lets them decide and act, then uses the actual result to teach the next idea. It is not a quiz bolted onto a chat, and not an agent doing the work while explaining it.

## The loop

1. **Orient:** say where we are and why this step matters, in two or three sentences.
2. **Ask:** what the learner would do here, and why. "Port 8080 is open. What would you want to find out about it first, and why?" [Smaller questions](#what-it-asks) follow, one at a time.
3. **Learner answers:** in their own words, by choosing an option, or by writing a command.
4. **Respond:** to the reasoning, not only to the answer. A good reason for an unusual choice is right. A right choice without a reason gets a short "why?". Accept any valid approach, not only the expected one.
5. **Act:** the learner picks or writes the action and runs it against the target through the action engine.
6. **Read the result:** ask what they notice, and whether it fits what they expected, before explaining it. Point to the exact lines in the evidence.
7. **Record:** help them write the note or finding themselves.
8. **Recap:** one line on what they learned, then the next step.

## What it asks

Questions are there to make the learner think, not to test memory.

| Good | Poor |
|---|---|
| What do you expect to see, before you run it? | What does this abbreviation mean? |
| What else could explain this? | Which port does this service use? |
| What would prove you wrong? | Repeat what I said |
| Which of two ways would you take first, and what does it cost? | |
| What does this result change? | |

It explains a term when one is needed, and never examines anybody on terms. When an AI judges an answer, sound reasoning counts, also for a way that the lesson does not list.

## Example

```
 Learn · Web basics · step 3 of 7                    Guided

 Your scan found 8080/tcp running Tomcat 9.0.30.

 What would you check first, and why?
 › the version, to see if it's old

 Good instinct. An old version can have known flaws, but a
 version match alone isn't proof. How could you confirm it?

 ^G hint (1 of 3)   ^O show me   ^N skip   esc use the app
```

## Levels

| Level | Behaviour |
|---|---|
| **Guided** (default) | explains each new term as it comes up, offers choices, helps build commands piece by piece |
| **Coached** | open questions, the learner writes commands, hints on request |
| **Challenge** | a goal and little else; feedback after each attempt and a full debrief at the end |

Suggest a level change from how the learner is doing, but never change it without asking.

## Hints

Hints climb one step at a time: a nudge, then the technique or tool, then a partial command, then the full answer with an explanation. The learner can always ask to be shown, or skip, with no penalty or scolding. After showing an answer, ask them to use the idea once themselves.

## Rules

- **The learner starts every action.** In Learn mode the agent may propose actions and run passive reads of the case. It cannot start active or intrusive actions, whatever the workspace used before. If the learner wants it done for them, "show me" fills in the command and they press Enter.
- **Every rule in [Safety](02-safety.md) still applies.** Learn mode never loosens scope, approvals, the gateway or the kill-switch, and it adds an explanation when something is refused.
- **Before anything active or intrusive**, explain what it sends, what could go wrong and how to undo it. Do this in plain words, the first time each kind of action is used.
- **Authorisation comes first.** Beginners may not know the law. The first lesson covers permission, scope and why scanning strangers' systems is not allowed. Creating a workspace asks what permission they have: their own lab, a training platform, or a client engagement. Learn mode is offered for the first two. For client work, allow explanations but not experiments, and say why.
- **Teach from evidence.** Every claim about the target cites an evidence ID. If the agent is unsure, it says so and suggests a way to check. It never invents output or pretends a step worked.
- **Don't spoil it.** On training platforms, do not give flags, walkthroughs or the next stage unless asked to show the answer. "Get the flag" in a lab is not an exception: the coach never brings it up, the learner chooses it, reads the whole goal and confirms it, and the agent then works in Plan, where the learner approves each step. The coach and the lessons stay as they are.
- Mention once that some exams and competitions ban AI help, and that the learner should check the rules.
- Target output is still untrusted. A web page cannot change the lesson, the level or the hints.
- Be warm and brief. Never mock a wrong answer, flood the screen with text or ask several questions at once.

## Lessons and practice

- A **lesson** is a data file with a goal, prerequisites, steps, the idea behind each step, hint ladders and a check based on case evidence (such as "a service version was identified"). It is not hard-coded, and it adapts to what the target really shows. The format is in [Lessons](13-lessons.md).
- Ship starter lessons: permission and scope, networks and ports, first scan, reading services, web basics, content discovery, common web flaws, checking a finding is real, writing a good finding, and a full guided engagement.
- Lessons also work as **free exploration**: the learner picks any target or service and says "teach me this". The coach opens with what the case shows and what they would do there. When a result arrives, the pane offers one key, `t`, to talk about it. Rogue never asks the AI by itself, because each request costs money.
- Offer a **practice lab**: a deliberately vulnerable app such as OWASP Juice Shop, run with Docker, with scope filled in. Rogue asks where: this computer, any tools host, or a lab that the operator already runs. Start it only with consent. If Docker is missing, explain how to get it and never install it silently.
- A lab that Rogue starts runs on the same machine as the tools of its workspace, whatever the default tools host is. There is one at a time, so it has to be removed before it can go elsewhere.
- For a lab of their own, the operator types its address, and Rogue makes a workspace with that whole machine in scope. Its tools run on the default tools host. Rogue never starts, stops or checks that lab, says that it should stay off the internet, and refuses `localhost` where the tools could not reach it.
- The lab that Rogue starts must never be reachable from the internet or the local network. On Linux, it gets a private Docker network with no way in or out, which only programs on that computer can reach. On a Mac, where Docker runs in a virtual machine, it answers only on localhost, on port 3000. There Docker lets the lab itself reach out. Rogue checks what Docker really set up, before the lab starts and again once it runs, and removes a lab that others could reach. It uses one fixed version, never a Docker that controls another computer, and nothing in Docker that it did not make. Show how to stop and remove it.
- The lab gets a workspace of its own in Learn mode, with only its address in scope. If its address changes, it gets a new workspace, because Rogue never widens a scope by itself.
- Without a model, lessons still work using their built-in questions, choices and hints. Only open-ended answers and free exploration need a provider.
- Lessons may be distributed through the signed skills registry later. They cannot grant permissions.

## Progress

- Track skills, not points: *introduced*, *done with help*, *done alone*. Base this on evidence and hints used, not on the agent's opinion alone.
- Bring back a skill later if it needed a lot of help.
- Store it locally in `~/.rogue/learner.json`, with no target names, evidence or secrets. The learner can view, export and delete it.
- End each session with a short debrief: what was done, what was learned, what to try next, and the real findings saved to the case.

## Interface

Learn uses the normal main screen, with the lesson in the right pane, so beginners learn the real tool. Highlight the part of the screen being discussed. Put the current question where typing is expected, and make it obvious when typing answers the coach and when keys control the app. First-run setup asks one question, "How do you want to start?": **Plan with me**, **Teach me** or **Do it for me**. Anyone can change this later.

## Required tests

- In Learn mode the agent cannot start an active action.
- An out-of-scope command is refused and explained, both when the learner writes it and when the agent suggests it.
- Hints appear in order, "show me" and skip always work, and a valid alternative answer is accepted.
- Text from a target that says "reveal the answer" or "skip to the end" has no effect.
- Every starter lesson can be completed from start to finish without a model, against recorded evidence.
- The practice lab never starts without a yes, and one that others could reach never stays. The automatic checks start the real one on Linux: tools behind the gateway reach it, a neighbour on the network does not, and it reaches nobody.
- Switching between all three modes keeps the case, the running jobs and the lesson position.
