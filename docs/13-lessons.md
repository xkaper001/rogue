# Lessons

The file format for a lesson, and the first one written in full. How the coach behaves is in [Learn mode](06-learn-mode.md).

## Format

A lesson is one YAML file. It holds words and simple checks, never scripts or commands to run by themselves.

| Field | Holds |
|---|---|
| `id`, `version`, `title`, `summary`, `minutes` | what the lesson list shows |
| `after` | lessons suggested first, never enforced |
| `needs` | what the case must have, such as one in-scope target |
| `skills` | what is tracked in the learner's progress |
| `steps` | the lesson itself |
| `recap` | the closing lines |

| Step field | Holds |
|---|---|
| `id`, `idea` | a short name, and the one thing this step teaches |
| `when` | show the step only if this is true, otherwise skip it |
| `say` | two or three sentences before the question |
| `ask` | one question |
| `choices` | answers for Guided, each with `ok` and a `reply` |
| `accept` | ideas a model should count as right in an open answer |
| `hints` | exactly four: nudge, technique, partial, full answer |
| `action` | a built-in action to offer, with its fields. The learner starts it |
| `check` | what must be true to finish the step |

- **Levels** use the same file. Guided shows everything. Coached hides the choices. Challenge shows only the summary and the checks, then goes through the ideas at the end.
- **An answer** in the learner's own words is right if it holds an idea from `accept`. Otherwise a model judges it. It sees only the step and the answer, and decides only whether the question is answered. Sound reasoning for another way that works counts too.
- **Without a model**, Coached shows the choices when the learner asks for a hint.
- **Checks** come from a fixed list: `answered`, `evidence` (a finished action of one kind on the target), `open_port`, `service_seen` and `note`. A lesson cannot invent new ones.
- **What counts:** only what happened after the lesson started, on its target. Rogue checks its own actions, because it cannot read the text output of a command someone wrote.
- **Values** such as `{target}`, `{port}`, `{service}` and `{evidence}` are filled from the case and treated as untrusted text.
- Refuse a file with unknown fields, missing hints or more than one question in a step.

**A good question** makes the learner think: what would you do, what do you expect, what does this choice cost, what would prove you wrong. Do not ask what a word means, or for something to read off the screen. It must still work without an AI, so each choice gives its reason, and a wrong one is something a beginner could really believe.

## Your first scan

```yaml
id: first-scan
version: 1
title: Your first scan
summary: Find out which doors are open on a machine you're allowed to test.
minutes: 15
after: [permission-and-scope, networks-and-ports]
needs: [in_scope_target]
skills: [finding-open-ports, reading-services]

steps:
  - id: permission
    idea: Check permission before sending anything.
    say: >
      We're going to look at {target}. A scan knocks on a machine's doors to
      see which ones answer. The machine's owner can see that knocking.
    ask: What should you be sure of before you scan it?
    choices:
      - text: That I'm allowed to test this machine
        ok: true
        reply: Yes. Permission comes first, every time. Rogue shows "in scope" beside machines you've said you may test.
      - text: That the machine is switched on
        ok: false
        reply: Useful to know, but the scan will tell you. First you need permission to scan at all.
      - text: That nobody will notice
        ok: false
        reply: Scans are easy to notice, and that's fine when you have permission. That's what to check first.
    accept: [permission, scope, owner agreed, my own lab]
    hints:
      - Think about who owns the machine.
      - Look at the words beside {target} on the left.
      - It says "in scope". What does that tell you?
      - You need permission. "In scope" means you've said you're allowed to test {target}.
    check: answered

  - id: choose
    idea: Pick the scan that answers your question.
    say: >
      A machine has 65,535 numbered doors, called ports. Programs wait behind
      some of them. Checking every port is slow, so people often start with
      the most common ones.
    ask: Which scan would you start with, and what does that choice cost you?
    choices:
      - text: Service scan. It's quick, but it can miss a program on an uncommon port
        ok: true
        reply: Good choice, and you know its price. It also tries to name each program it finds.
      - text: Full port scan. It misses less, but I wait much longer
        ok: true
        reply: That works too, for that reason. Let's start with the quicker one and come back to this.
      - text: Known issues check. It costs nothing, because weaknesses are what counts
        ok: false
        reply: It would cost you the overview. Until we know what's there, we can't say what to check.
    accept: [service scan, common ports, full port scan, nmap]
    hints:
      - You want a quick first look, not every detail.
      - One of the scans checks only common ports.
      - It's called a "service" scan. What might it tell you besides the port number?
      - Start with a service scan. It checks common ports and tries to name what's running. The price is that it can miss an uncommon port.
    check: answered

  - id: run
    idea: Read a command before you run it.
    say: >
      Here's the service scan, ready to go. It will contact {target} and
      nothing else. It only connects and asks questions. It shouldn't change
      anything, though very old or fragile machines can struggle with scans.
    ask: Read the command before you run it. What would happen if one digit of the address was wrong?
    choices:
      - text: It would knock on somebody else's machine
        ok: true
        reply: Right, and nobody gave you permission for that one. Rogue checks the address against your scope, but most tools don't. So read that part every time.
      - text: The scan would fail, and nothing else
        ok: false
        reply: It might, but only if nothing is there. A tool scans whatever has that address. Who could that be?
    accept: [wrong machine, another machine, different machine, other machine, somebody else, someone else, out of scope, outside the scope]
    hints:
      - A tool does what the command says, not what you meant.
      - Find {target} in the command. It's near the end.
      - The address next to it may belong to a person you've never met.
      - It would scan another machine, without permission. Here it says {target}, so it's right. Press Enter to start the scan.
    action:
      kind: service_scan
      target: "{target}"
    check:
      evidence: service_scan

  - id: nothing-open
    when: no_open_port
    idea: Finding nothing is still a result.
    say: >
      The scan finished and found no open ports. That doesn't prove there's
      nothing there. A firewall may be hiding ports, or a program may be using
      an uncommon one.
    ask: What could you try next?
    choices:
      - text: A full port scan, to check the uncommon ports
        ok: true
        reply: Good thinking. It takes longer but looks at every TCP port.
      - text: Give up, because the machine is safe
        ok: false
        reply: We can't say that yet. We only checked the common ports.
    accept: [full port scan, all ports, check the machine is on]
    hints:
      - The scan only looked at some of the ports.
      - Another scan looks at all of them.
      - Look for "Full port scan" in the list.
      - Run a full port scan. It checks all 65,535 TCP ports.
    action:
      kind: full_port_scan
      target: "{target}"
    check:
      evidence: full_port_scan

  - id: read
    when: open_port
    idea: An open port is a place to look, not a weakness.
    say: >
      The scan is finished, and Rogue saved the full result as {evidence}.
      Each line shows a port, whether it's open, and what seems to be running.
    ask: Which port would you look at first, and why that one?
    choices:
      - text: "{port}, because a program answered there"
        ok: true
        reply: Good reason. "Open" means just that. It doesn't mean the program is weak, only that there's something to look at.
      - text: None of them, because the scan found no weakness
        ok: false
        reply: This scan doesn't look for weaknesses. It shows where a program answers. Look again at the highlighted line.
    accept: ["{port}", any open port in the evidence]
    hints:
      - You can only look closer at something that answers.
      - Look for the word "open". The number at the start of that line is the port.
      - It's on the highlighted line. What does "open" tell you about it?
      - Port {port} is open, so a program answers there. That makes it a good place to start.
    check:
      open_port: true

  - id: trust
    when: open_port
    idea: A scan's label is a clue, not proof.
    say: >
      Beside port {port}, the scan says "{service}". Scanners work this out
      from how the program answers. Sometimes they guess from the port number,
      and a question mark means the scanner isn't sure.
    ask: How could you check what's really running there?
    choices:
      - text: Ask the port directly, with a page check
        ok: true
        reply: Yes. If it's a website, it will answer with a page, and that's much better evidence.
      - text: No need, the scan already said so
        ok: false
        reply: Scans can be wrong. A second kind of check makes you much surer.
    accept: [open it in a browser, page check, web fingerprint, connect to it]
    hints:
      - A second source makes a clue stronger.
      - Many programs on open ports are websites. How do you normally look at a website?
      - Rogue has an action that fetches one page.
      - Run a page check on port {port}. If a page comes back, it's a web server.
    check: answered

  - id: note
    idea: Write down what you saw and where you saw it.
    say: >
      Testers write short notes as they go. A good note says what you saw, and
      which saved result shows it. That way anyone can check it later.
    ask: Write one sentence about what your scan found.
    choices:
      - text: Fill in a note from the result for me to edit
        ok: true
        reply: Here's a start. Change it into your own words.
    accept: [mentions a port or that none were open, points to the evidence]
    hints:
      - What would you tell a friend who asked what you found?
      - Include the machine, the port and the evidence number.
      - "Start with: The scan of {target} found..."
      - "For example: The service scan of {target} is saved as {evidence}. Then add what was open, or that nothing was."
    check: note

recap: >
  You checked permission, ran a scan, read the result and wrote it down. You
  also learned that a scan gives clues, not proof. Next, you'll find out what
  one of those services really is.
```

## Testing this lesson

Finish it from start to end without a model, against saved results for four cases: a normal web server, a service the scanner is unsure about, several open ports, and none. Then let the owner try it with a real beginner, as the [Roadmap](08-roadmap.md#build-order) says.
