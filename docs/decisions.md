# Decisions

Newest at the bottom. Add a row whenever something is settled, and do not rewrite old ones: add a new row that replaces them.

| # | Decision | Why |
|---|---|---|
| 1 | The name, emblem, wordmark and Rose theme stay | They already give Rogue a clear identity |
| 2 | Rogue is a new, independent project in its own repo | The ideas carry over; no earlier code, data or workspace support does |
| 3 | Finish the docs before building | Changing a document is cheaper than changing an app |
| 4 | For everyone, with four modes on one case | Beginners grow into the same tool professionals use |
| 5 | Case first, no permanent prompt box | Rogue is an app with an agent inside, not a chat |
| 6 | Go, as a single binary | Easy to copy to any tools host, with strong SSH, networking and process support |
| 7 | Bubble Tea for the interface | Mature, same language as the engine, and covers most components needed |
| 8 | Do not fork Crush | Its licence limits competing use, and it is shaped around chat. Study it only |
| 9 | SQLite, one database per workspace | No server, one file to copy and back up, and search built in |
| 10 | Screens, engine and runner are separate roles | Work continues after disconnecting, and tools cannot read the AI key |
| 11 | Tools host means any Linux machine over SSH | A VM, cloud server or spare computer are treated the same. Docker comes later |
| 12 | Everything continues on disconnect, by default | Long scans should not depend on a laptop staying open. It can be changed |
| 13 | A network gateway enforces scope | Reading commands can be fooled; a firewall is much harder to fool |
| 14 | The VPN kill-switch also covers the operator | A dropped tunnel should not send anyone's traffic over the wrong network |
| 15 | One question per page, saved on Enter, reviewed at the end | Long forms are tiring, and lose work when something goes wrong |
| 16 | Few boxes, full-width rows, dark tint for the selected row | The owner preferred this cleaner layout |
| 17 | Emblem and wordmark only on Welcome and Home | Working screens need the space |
| 18 | Decision models are optional advisers, added late | Useful for ranking and routing, but probabilities must never decide safety |
| 19 | Skills stay in their own repo | They are useful to other agents too, and release separately |
| 20 | Passive means the action sends nothing to the target | Passive actions run without asking, so none of them may contact a target |
| 21 | Rely on disk encryption for saved cases, and warn when it is off or cannot be confirmed | Encryption inside Rogue makes cases harder to open, back up and recover, and unattended jobs would need the key on the tools host |
| 22 | Rule 9 covers credentials given to Rogue. Ones found in target output stay only in the original evidence, marked sensitive | Evidence is saved unaltered, so the old wording could not be kept |
| 23 | Autonomous may use an MCP server outside the gateway once Rogue has set and checked its scope lock. No scope or settings check on each call | The owner wants Burp usable in unattended work, with scope set once at the start. The known limit is written down |
| 24 | The agent, engine, case and AI key stay on the operator's computer. The tools host only runs tools | The tools host is the machine most exposed to targets, so it should hold as little as possible |
| 25 | The agent stops when the operator's computer disconnects, with no setting to change it. Replaces 12, and the "work continues" reason in 10 | Follows from 24. One simple behaviour, and a smaller attack surface |
| 26 | When the operator's computer disconnects, a scan already running finishes | It was approved, and the gateway and time limit still hold. A short network drop should not lose a long scan |
| 27 | The threat model says plainly what Rogue cannot stop | People should know where the protection ends |
| 28 | Nine built-in actions in the first version, all active, with none for password guessing or exploitation | They cover finding, identifying and checking services. Riskier work stays a deliberate, hand-written command |
| 29 | Each built-in action has default fields and its own time limit. The agent may adjust them within the operator's limits | Goals such as "start reconnaissance" should work without setup, and long scans should not be cut off at 10 minutes |
| 30 | No Drafts column. Every new finding starts in Needs review, then goes to Confirmed and Fixed, and keeps one `F-` number | Most findings will be written by the agent, so drafts and needs review meant the same thing |
| 31 | A person may delete the content of one piece of evidence. Its number, SHA-256, who, when and why are kept | Clients may ask for data to be removed, and the case should still show what happened |
| 32 | Scope, chats and the log live in the case database, not in separate files | Everything saves together, so a crash cannot leave them disagreeing, and backup and deletion are simpler |
| 33 | Rogue is one program. Closing it stops the agent, and running scans finish. Replaces the separate engine in 10 | No hidden program holds the AI key, and there is less to build and attack |
| 34 | The tools host asks for the admin password each time the runner starts, with no permanent permission | A stolen SSH login alone should not be enough to start the runner as root |
| 35 | The operator approves the agent's plan before it starts, in Assist and Autonomous | The owner wants to see and agree the direction first. Step approvals still apply in Assist |
| 36 | The practice lab runs on the same machine as the tools, reachable only from there | Tools on another machine could not reach a lab on the operator's computer |
| 37 | A lesson is one YAML file of words and simple checks, used by all three levels, with four hints per question | Lessons work without AI, are easy to write, and cannot run anything by themselves |
| 38 | No decision models in the first version. Replaces the plan in 18 to add them late | Users would not notice them, the evidence is mixed, and they add more to build and secure |
| 39 | First launch has an AI step that can be skipped | Otherwise someone could choose "Do it for me" and finish setup with no AI to do the work |
| 40 | All missing screens are drawn and approved, and older ones updated to match decisions 23 to 39 | The screens and docs now describe the same app |
| 41 | Rogue is closed source | The owner's choice. It keeps control of the product, so the licences of the tools it relies on need checking |
| 42 | Keep nmap, and have a lawyer confirm its licence before building or releasing the parts that use it | It is the strongest scanner for these actions, but its licence may not allow use in a closed-source product |
| 43 | When a name is added to scope, ask whether only the website or the whole server may be tested. Only the website is the default | The operator knows what the client owns, and a shared server may belong to others |
| 44 | One page asks when testing is allowed: an optional last day and optional hours. The defaults are no end date and any time | Most people have no limits to enter, so they press Enter once |
| 45 | Scans still running when the allowed testing time ends are stopped, even while disconnected | Testing past the agreed time could break the agreement with the client. This limits decision 26 |
| 46 | Several workspaces can have their VPN up at once, one per workspace, each in its own network namespace. Replaces the one-tunnel rule | Clients stay separate, and opening one workspace never cuts off a scan in another |
| 47 | Beginners use their own AI key or a local model. The first version includes no free AI | Free AI would mean paying for every user, running accounts and possibly handling client data. Learn's built-in lessons work without AI |
| 48 | Basic graph and skills move to phase 6, first launch and the practice lab to phase 7, and the lawyer's answer comes before phase 3 | Each phase now has what it needs when it starts |
| 49 | Rogue is open core: the core is open source under AGPL version 3, and paid extras are closed source. Replaces decision 41 | People can check a tool that asks for admin rights, and competitors cannot turn it into a closed product. Decision 42 still applies, because open source alone does not settle nmap's licence |
| 50 | No features for schools. Team features are only a later idea | Rogue is built for one person working alone |
| 51 | AI providers may pay to be shown on the AI setup screens, labelled, never the default, and with no tracking | Extra income that does not touch people's work or privacy |
| 52 | Users are never charged. Everything is free under AGPL, including branded reports. Replaces the paid extras in decision 49 | The owner wants income from businesses, not from the people using Rogue |
| 53 | A labelled sponsor line may appear under the spinner while the AI is thinking, with no ad network and no tracking. Extends decision 51 | Income without charging users, kept away from safety screens and client work |
| 54 | The sponsor line is on by default, and people who support Rogue with a small payment can turn it off | Every feature stays free, and supporters get something back |
| 55 | One shared supporter code turns off the sponsor line, checked on the person's own computer | It needs no accounts, server or tracking. Some people will share the code, and that is acceptable |
| 56 | No lawyer check for nmap or WhatWeb, and phase 3 no longer waits for one. Replaces that part of decisions 42 and 48 | Rogue is free and open source, and only runs the copy people installed themselves. It never includes or installs nmap |
| 57 | Outside changes need the owner's approval, library versions are fixed, releases are signed, and signing keys stay offline | Rogue is open source and asks for admin rights, so it is worth attacking |
| 58 | Rogue updates itself automatically, on by default, using signed releases and never during work | People get fixes without thinking about it. Anyone who prefers to choose can turn it off |
| 59 | Building waits for the security review | Phase 1 is what everything else depends on, so mistakes there are the most expensive |
| 60 | All firewall rules live in a router namespace for each workspace, before any VPN tunnel, with default drop and a source check | The security review showed four ways around the earlier layout, and tested this one |
| 61 | Every action runs as its own user in a sandbox, on every tools host. The runner sits in a folder only root can change | A hacked tool could otherwise control the runner. Corrects decision 34: asking for `sudo` slows an attacker with a stolen login but does not stop them |
| 62 | A name can never widen scope. New addresses wait for the operator. Tightens decision 43 | Whoever controls a name could otherwise point Rogue at another machine |
| 63 | Making scope smaller stops the running actions it affects | "Leave that server alone" must work at once |
| 64 | Credentials in commands are placeholders | Otherwise passwords end up in the log and evidence |
| 65 | Command parsers list what they understand, and treat the rest as unclear | A list of dangerous options is never complete |
| 66 | Time limits are sent as a length and an end time, and an emergency stop works without Rogue | A sleeping host could scan outside the agreed hours. Changes the length-only limit behind decision 45 |
| 67 | Rule 6 and the log promise now say what they can really do | People should not rely on more than Rogue can deliver |
| 68 | Burp and similar servers send their traffic through Rogue's own proxy, which comes out inside the gateway on the tools host. Replaces the scope lock in decision 23 | The owner's idea. Burp keeps its place in Autonomous, reaches the right machine, works with VPNs, and rule 11 needs no exception |
| 69 | In Autonomous, the agent may run its own commands when the brief allows it, on by default. Rogue checks what the options do as well as where they go | The owner's choice, against the review's advice to leave raw commands to Assist. The remaining risk is in the threat model |
| 70 | Running scans stop after 30 minutes without a connection. This can be changed in Settings. Limits decisions 26 and 33 | Nobody can watch or stop a scan that is harming a client while the operator is cut off. Short drops lose nothing |
| 71 | Exclusions can be addresses, names or pages, each with its own protection. Rule 2 now says what the firewall can and cannot do | A firewall only understands addresses, and people should not rely on more than Rogue can deliver |
| 72 | Exclusions are plain firewall rules, never address lists. The tools host's own addresses and both ends of a range are blocked. The runner adds its own rules on hosts such as Docker's that do not pass traffic on | Found by the [firewall test](16-firewall-test.md), which otherwise confirmed the design |
| 73 | Ground rules for building: `main` for finished phases, `dev` always working, small commits, tests first for safety code, automatic checks. The repository stays private until phase 4 is done | Agreed before any code. The rules are in [AGENTS.md](../AGENTS.md#ground-rules) |
| 74 | A command that shows an excluded address or name is always refused, even when the rest is unclear | An operator may confirm an unclear command, so `nmap $X 10.0.0.10` could have reached an excluded host |
| 75 | A command that follows redirects is unclear until the gateway is on | One unclear part makes the whole command unclear, and a redirect can lead anywhere |
| 76 | The ends of a range and the tools host's own addresses are not approved when named alone, and "not tested" in a larger scan | The scope check and the gateway now give the same answer |
| 77 | The database keeps the last known addresses of each name, and which evidence each tool call quoted. "Always allow" and declined actions get their tables in the phases that use them | Excluded names must still be blocked when a lookup fails, and deleting evidence must find every copy |
| 78 | Phase 1 is judged by its tests alone | It holds only the parts under the app, so there is nothing to run until phase 2 |
| 79 | A declined action is matched by group: a command typed by hand counts as the same kind as any built-in action its program could do, and a declined name covers its address too | The agent must not get round a "no" by picking another tool or spelling |
| 80 | There is no UDP scan on a Mac, and connect scans replace raw ones there | nmap needs root for them on a Mac, and tools never run as root |
| 81 | Each action gets a made-up user ID without an account, instead of one shared `rogue` user | Two tools cannot touch each other, and nothing a tool starts can hide from being stopped |
| 82 | Tests that start or stop real programs run only on the machines that check every push | A mistake there could end the programs of the person building Rogue |
| 83 | A password typed into a command is replaced by `[hidden]` in everything that is saved | Rogue promises never to write down a credential the operator gave it |
| 84 | Rogue asks once for each workspace before it runs tools without the gateway, and refuses until then | The gateway comes in phase 4, and the safety doc allows running without it only when the operator said so |
| 85 | `rogue new --without-gateway` answers the question from row 84 in advance | Scripts have no terminal to ask in. The operator still types it, and it is logged |
| 86 | Before a command the operator types that may try many passwords, Rogue asks "This may lock accounts. Does the client allow it?" and waits for a yes. A single login does not ask | Locked accounts hurt the client, and are easy to cause by accident |
| 87 | The Autonomous brief words the choice as "Password guessing: allowed if the agent finds it useful", off by default | It says who decides when to guess, so the operator knows what they are allowing |
| 88 | The lock warning from row 86 also covers one login sent to more than one machine | Machines often share accounts, so one wrong password on a range can lock an account for everyone |
| 89 | Until the gateway exists, the "Never touch" page says "Rogue refuses any command it sees would touch these." Phase 4 brings back "These are always blocked, for you and for the agent." | Nothing on the network blocks a tool that goes astray before phase 4, and the screens must not promise it |
| 90 | Allowing an address that a name led to covers only that website. If the address is private, the address itself is added to the scope, and the screen says that this allows the whole machine | A name never allows a private address, so the website alone could not be tested |
| 91 | Archiving hides a workspace on Home. It moves and deletes nothing | Hiding is easy to undo |
| 92 | A refused scan of a range with an exclusion in it comes with the same scan without the excluded part, using nmap's own `--exclude`. The refusal itself stays | Most client ranges hold something off limits, and refusing alone would leave the operator to write the command by hand |
| 93 | A command that does not fit in the window scrolls, and Enter shows the rest of it before it can run | In a small window a warning could otherwise stay out of sight |
| 94 | With the gateway on, "This is always blocked, for you and for the agent." appears for excluded addresses. For a single excluded name or page the screens keep saying that Rogue refuses commands it sees | The gateway sees addresses. Names and pages on a shared address are only checked before a run |
| 95 | A blocked port becomes "not tested" only if it never answered. "Not tested" does not replace an older result | An answer proves that something reached the port, and "not tested" says nothing about it |
| 96 | `allow` and `allowed` join the runner's messages, and `blocked` comes once for each action, with ports in ranges | The scope can change while a tool runs. A scan can be blocked on 65,535 ports, and one message each would be a flood |
| 97 | Rogue answers name lookups with a small resolver of its own, in a process without rights | It needs only a few record types, and no library had to be added |
| 98 | Packets that only carry on an open connection may go ten times as fast as new ones | A download is not a scan. At 50 packets a second it would take minutes |
| 99 | A hand-written command that runs nmap may send raw packets when the gateway is on, and only then | nmap needs them for most scans, and the gateway checks every packet |
| 100 | Tools see the computer's installed programs read-only and nothing else of its files. Tools installed as snaps do not run | Snaps need `/run`, the system's services and more rights, which the sandbox exists to keep away |
| 101 | The Mac checks run only on `dev` and `main`. The Linux ones still run on every push | GitHub charges about ten times as much for a Mac minute, and Macs were about three quarters of the cost. A problem only Macs have can now reach `dev` before a check finds it |
| 102 | The repository is public since 25 December 2026. Checks on code from outside contributors wait for the owner's approval | Phase 4 is done and Rogue is open source anyway. GitHub's standard machines are free for public repositories |
| 103 | A script builds the Linux runners and puts them beside Rogue, until signed releases exist | Rogue on a Mac needs a Linux program to copy to the tools host, and no doc said where it comes from |
| 104 | The automatic checks use a real SSH server on their own machine, as well as a fake `ssh` | A fake cannot show that the real program accepts what Rogue asks of it |
| 105 | When the connection drops, an idle runner waits 30 minutes before it ends. When Rogue closes, it ends at once | Every new runner asks for the `sudo` password, and a short drop should not |
| 106 | Rogue keeps the confirmed key of each tools host in its own folder and accepts only that one | It never edits the user's SSH files, so it needs a place of its own, and a changed key there must not pass unseen |
| 107 | Each workspace names its tools host, and asks once before its first tool runs on a remote one | Two clients may need different machines, and one may not allow a third party in between |
| 108 | After a lost connection, an action stays "running" in the case until Rogue has asked the host about it. Nothing new starts there before that | Rogue would otherwise guess, and could run too much at once |
| 109 | A workspace with a VPN may use nothing else, and its gateway enforces that, not only the queue | A check before each start would miss a VPN that drops a moment later |
| 110 | VPN keys and logins go to the VPN program through pipes, not through a short-lived file | Stricter, and Ubuntu 25.04 and later let `openvpn` and `wg` read only their usual folders |
| 111 | Name servers offered by a VPN are used only after the operator chooses them. Then Rogue's own checks use them too | They see every name that is looked up. And a name inside a client's network means nothing, or something else, outside it |
| 112 | The first tool or VPN connection of a workspace asks about its remote tools host, and opening a workspace connects its VPN only after that | Opening something should not contact a machine nobody agreed to |
| 113 | An AI service is reached over https, except on this computer or a private address. Redirects are refused, and what a service writes in an error is not shown | The key and everything the agent reads go there. An error can repeat them |
| 114 | A changed AI key is kept apart until the change is saved, and changing the address asks for the key again | A key must never reach a service it was not typed for |
| 115 | Everything for the AI is cleaned again right before each request, including older messages. Nothing is sent if the scope or a credential cannot be read | One place is easier to test than many, and an exclusion added today must also count for yesterday's chat |
| 116 | In output Rogue cannot read as a format, a line that names something excluded is dropped with the lines after it, up to a line about another machine or an empty one | Tools print a name once and then list what they found there |
| 117 | The basic graph is built in memory from the case each time it is needed | It cannot disagree with the case, and nothing yet adds links by hand |
| 118 | The agent's file tools ask before any file is read, follow no links, and send evidence through its own tool | A note or an export can hold the same client data as evidence |
| 119 | A no also covers commands Rogue cannot fully read, if they name the target, and the same words again | Otherwise a script inside `bash -c` was only asked about again, not refused |
| 120 | The question about locked accounts also appears for the agent's own steps | The risk to the client is the same whoever wrote the command |
| 121 | Editing the agent's step runs it as the operator's own action, and the agent's step ends | The log then says truly who wrote what ran |
| 122 | Usual limits for a goal: 100 requests to the AI, 2 hours without waiting for the operator, and $5. The length of each answer is cut to what is left | A limit checked only afterwards could be passed by one long answer |
| 123 | One goal at a time in a workspace, and the agent does one thing at a time | Two at once would share one budget and could work against each other |
| 124 | The agent has its own loop instead of the one in Fantasy | Rogue has to stop between any two steps, save each one first, and count every attempt |
| 125 | The operator can share one text, or everything from that evidence in that chat | The text on the screen can be a part of the evidence, so a yes to it is not a yes to the rest |
| 126 | The format of the skills index is written down in Rogue's own docs | Both repos need one description to follow, and Rogue refuses anything else |
| 127 | Text from a signed skill is not marked as untrusted, but it still cannot change a rule or a permission | Otherwise the model would ignore the advice it asked for |
| 128 | The agent may suggest a step in Direct where tools may not run yet | A suggestion runs nothing, and the operator is asked before the first tool runs |
| 129 | Goals are worked on in the chat about the whole engagement | A goal often covers several targets, and one place to look is easier to follow |
| 130 | A plan does not say which steps will ask first | A step is only words until the agent works on it, and a wrong promise is worse than none |
| 131 | `c` opens the chat | It had no key, and search alone was too far away |
| 132 | Rogue reads the skills index in the format the skills repo already publishes. This changes the format from row 126, not the strictness | That index is live and signed, and other tools may read it too |
| 133 | A plugin installs for everyone only if it is passive, and a guide may not be riskier than its plugin | The risk of the plugin decides what starts switched off, so it must never look lower than it is |
| 134 | Lesson files are read with `goccy/go-yaml` | Fantasy already brings it into Rogue, so it adds nothing new to trust |
| 135 | Without an AI, an answer in the learner's own words counts if it holds one of the ideas in `accept`. Otherwise Rogue shows the choices | It cannot judge more than that, and it must not call a good answer wrong |
| 136 | The place in a lesson is a file in the workspace, not a row in the case | It is about the learner and not evidence, so it does not belong in the audit log |
| 137 | A model that judges an answer gets no other tool, no evidence and no chat | Even if it is fooled, it can only say that one question was answered |
| 138 | Lessons are about one machine in scope, on the learner's own lab or a training platform | The first lesson scans a whole machine, so a single website or a range does not fit |
| 139 | In Learn mode the operator cannot approve a host outside the scope once, only add it to the scope | A beginner may not see what is at stake, and the scope keeps the answer for later |
| 140 | On Linux the practice lab has no open port at all, only a Docker network without a way in or out. Programs on that computer can still reach it | Even a wrong firewall setting then does not open it to the network, and tools behind the gateway need a real address |
| 141 | On a Mac the practice lab answers on `127.0.0.1:3000`, and can itself reach the internet | Docker offers no port on a closed network there |
| 142 | Rogue names the practice lab's download by its exact content, and raises it by hand | A new version could change what the lessons expect, or be a bad one |
| 143 | `docker` runs as the signed-in user, never through sudo or the runner | Docker can do everything root can, so Rogue does not hand that out |
| 144 | In Autonomous, the question about locked accounts is asked once, in the brief, when password guessing is switched on | Nobody is there to answer it later |
| 145 | In Autonomous, a step that was cut off before is skipped and listed | It may have done half its work, and only a person can decide that |
| 146 | A tool in Autonomous may run only as long as the brief has time left | The limit then holds on the tools host too, also without a connection |
| 147 | A goal with a brief can go on in Assist, but a goal from Assist never in Autonomous | Assist is stricter, so taking over loses nothing. The other way there is no brief |
| 148 | The mode changes to Autonomous once the brief is started, not when it is chosen in the menu | Until then nothing may work alone, and closing the questions halfway leaves the workspace as it was |
| 149 | In Autonomous, the list on the left starts with "Overview": what runs, findings to review and recent activity | The design shows these in the middle, but the middle also has to show a chosen target |
| 150 | "While you were away" opens when the agent stopped after a minute without a key, or on opening the workspace. The first key only shows that somebody is back | A key that was meant for something else should not close it |
| 151 | A scan is compared with the last one before it that looked at the same host and the same protocol, by when the ports were seen, not when the file was imported | A UDP scan says nothing about TCP, and an old file imported today is still old |
| 152 | A scan that finished without seeing a port counts as a scan. One that failed or was cut off without seeing any does not | "Not seen this time" would otherwise be missing where it matters most, or appear where nothing was looked at |
| 153 | The timeline shows the newest 10,000 entries of the log | Nobody scrolls further, and the whole log stays in the workspace |
| 154 | The `checklist` table names its target in words, not as an asset, and keeps no open items | A target from the scope may be something nobody has seen yet, and ticking it should not make it look seen. The table had never been used |
| 155 | "Encryption settings reviewed" and "Security headers reviewed" can only be ticked by a person | Rogue has no action that reviews them, and a finding about something else on the same port would be a false proof |
| 156 | A name and the addresses it leads to share what was looked at, unless one is excluded | A web app is scanned by its address and opened by its name |
| 157 | The agent cannot read the checklist yet | It gets the same facts from its other tools, and a tool more costs tokens in every request |
| 158 | The graph screen also makes the graph in memory, as in row 117. Only pins are saved, in a table of their own, and not in the log | Two copies of the same facts would drift apart. A pin only changes how the graph is drawn |
| 159 | Details of the chosen item are below the map, not beside it as in the design | Four columns need the whole width, and it works the same in a small window |
| 160 | In a low window the map draws one line for each item instead of a box | At 100×30 boxes would show four rows |
| 161 | A workspace has one report, and its versions are numbered from 1 | Nobody asked for more than one, and one is easier to follow |
| 162 | The findings, scope and dates in a report are read from the case each time, also for an older version, which says what changed since. A version keeps only the words and which findings were in it | A finding that lost its evidence must not stay in a report because an old version had it |
| 163 | The text of a report knows only paragraphs and lines that begin with `- `. Nothing else has a meaning | Text that came from a target can then never become a link, an image or a heading |
| 164 | A path is left out of the report as long as a finding on it is not confirmed or something on it must not be touched. A path with a step without evidence cannot be added | The report holds only what the case shows |
| 165 | The operator's editor runs outside the action engine, with the file in a folder of its own inside `.rogue/`, which is removed afterwards and again when the workspace opens | It is the operator's own program on their own text, and what an editor leaves beside its file must not stay. The operator's own folders are never swept |
| 166 | Hidden characters are taken out of what an editor or a paste brings, and the operator is told. Text over 64 KB or that is not UTF-8 is refused | Refusing one bad character would throw away good work |
| 167 | The agent drafts a report in one request with one tool, not in a chat | It then cannot do anything else while it writes, and the draft is never cut off by a plan or a limit on steps |
| 168 | No draft in Autonomous mode, also not beside a goal with a brief | A brief lists what the agent may do alone, and writing a report is not in it |
| 169 | The findings that nobody confirmed are not sent for a draft | The AI cannot put into the report what it never saw |
| 170 | PDFs are written with fpdf from Codeberg, in Noto Sans, and `rogue version --licences` prints both notices | MIT and the Open Font License fit AGPL. The project moved from GitHub, where it is no longer maintained. Without a font of its own a PDF can hold only Western letters |
| 171 | Exports hide secrets before a format is written, not in the finished file | A format can split or escape a password so that nothing recognises it any more, and Rogue's own hashes stay readable |
| 172 | An export of the report is always a saved version that a person wrote. The screen offers to save first | It is then always known what was sent, and the agent cannot write to a client |
| 173 | While hiding is on, evidence that is not text or is over 4 MB stays out, and the manifest says why | Nothing can look for a password in a picture, and searching a very large file takes minutes |
| 174 | Turning off hiding counts for one export | Nobody then leaves it off by accident |
| 175 | A credential whose value cannot be read is named in the notes of the export, and does not stop it | It may be on another computer or deleted, and its shape is still looked for |
| 176 | The files in a zip have fixed names made by Rogue, and evidence always ends in `.txt` | A name or a page from a target can then do nothing on the client's computer |
| 177 | The screen offers the four formats of the design. The findings and the evidence alone are on the command line, and in the zip | The design wins on layout, and they are mostly for scripts |
| 178 | Colours in pasted or edited text are taken out whole | What was left of a colour could split a password, so that an export did not recognise it |
| 179 | The manifest gives the hash of the original also for the report and the findings, as they would be without hiding | The rule is the same for every file. It proves a file only together with the workspace |
| 180 | The agent has two tools for all MCP servers, one that lists and one that calls | A server can then never add a tool of the agent, or take the name of one |
| 181 | A new or changed tool of a server is off, and labels come only from Rogue or the operator | What a server says about itself may be a lie, and may change after it was allowed |
| 182 | A call to a server is a kind of action, and never allowed for good | It takes the one path that everything takes, and no two inputs of a call are alike enough for a standing yes |
| 183 | A request for Burp is written again from what was read, and refused if it could be read in two ways | Burp changes line ends itself, so a second `Host` could hide in what was approved |
| 184 | A call that Rogue cannot read is still searched for anything excluded, also after undoing the encoding | It can only refuse more than needed, never less |
| 185 | The words of a server are never the reason of an action | The log holds no content, and a server could write anything there |
| 186 | A suggested or skipped call can be started only while Rogue stays open | What is saved has its secrets hidden, so it is not what was suggested |
| 187 | The helper of the traffic proxy is started like a tool, in a network of its own | The router's own network is not filtered as forwarded traffic is, and this way every rule for tools holds without new code |
| 188 | The operator's computer reads SOCKS and the helper reads the streams. The part that runs as root reads neither | Less to attack where it matters most |
| 189 | The traffic proxy refuses a whole website if one of its pages is excluded | It cannot see which page is asked for |
| 190 | The traffic proxy never starts without the gateway, also where tools may | The gateway is what makes it safe to let another program send anything |
| 191 | Rogue sets Burp's proxy in the user's and in the project's settings, and knows every field or refuses | A project can override the user, and a field Rogue does not know could send traffic another way |
| 192 | A missed request switches Burp off in the workspace, not only for the moment | Someone changed Burp by hand, so a person has to look |
| 193 | Burp's old settings are never restored without a yes, also not after a crash | Its open tabs would reach targets directly, outside the gateway |
| 194 | Rogue connects to a server when it is switched on, tested or first used, not when a workspace opens | Opening a workspace then never changes Burp's settings or asks for a password |
| 195 | A call to a server can only be allowed or refused, never edited | What is sent has a form that Rogue checks. The operator tells the agent what to change |
| 196 | `rogue mcp` only lists. Adding a server and allowing its tools happen in the screens | A script then cannot give a server more than a person saw |
| 197 | A name finds a workspace also in the folders used before, and no two may have the same name there | Changing the folder moves nothing, so older workspaces must stay easy to open |
| 198 | The limits for work alone in Settings only fill in the brief. They start at 4 hours and $5 | The operator still approves each brief, and nothing changes for somebody who never opens Settings |
| 199 | Compact spacing and hidden key hints are taken out of the finished screen, in one place | They then work on every screen, also on later ones |
| 200 | Rogue asks where the practice lab runs: this computer, a tools host, or a lab the operator already runs. The tools of its workspace run beside a lab that Rogue starts. Changes decision 36 | People have Docker in different places. A lab that Rogue starts still never opens to a network |
| 201 | A page may ask two questions when both are very small and belong together. Changes decision 15 | A page for each half of one answer is slower and no clearer. Everything else in decision 15 stays |
| 202 | Fang draws the help and errors of the command line, but not those of `rogue runner` | The help is easier to read. Rogue reads what the runner writes, so nothing may come between |
| 203 | `Enter` alone moves on in every question, also in lists and to skip. `Tab` never does | In workspace setup the key changed halfway, which nobody expects. `Tab` is then free to complete what is typed |
| 204 | The screens take a word list file from this computer, as `rogue run` did already | Rogue reads and checks the words here before they go to the tools host, and the screens asked for a list they then refused |
| 205 | New workspace asks whether the work needs a VPN, and `No` is one `Enter`. Making the workspace does not connect it | Without the question, the first tool may run on the wrong network, where the same addresses belong to somebody else |
| 206 | Huh holds the text fields and the questions with fixed answers. Lists, questions with several answers, reviews and yes-or-no questions stay Rogue's own | Huh's forms know nothing of drafts, escaping or the pause before a yes. Its list of several answers cannot refuse one of them, and turns two lines with the same text on together |
| 207 | The preview of a report draws the written sections as Markdown, and nothing else does. Titles and texts of findings stay plain | The owner writes that way. A finding can hold the words of a target, which must not look like a heading or a table of the report |
| 208 | In the screens, Rogue asks for the passwords of `ssh` and `sudo` in a box of its own and passes them on. Until now they asked in the terminal, and Rogue saw nothing | Being thrown out of the screens and back for each connection was confusing. The price is that a bug in Rogue could now leak a password, and the threat model says so |
| 209 | These passwords are asked each time, never remembered and not in the keychain, and `sudo` is told not to use one it remembers. Keeps decision 34 | Something that was never kept cannot be stolen later |
| 210 | `ssh`, and `sudo` on this computer, get the password from a helper that is Rogue itself, through a private socket with a token for one run. `sudo` on a tools host gets it through its input, after a prompt with a random marker | It is then in no argument, environment or file, and where `sudo` needs no password, nothing is sent to what it starts |
| 211 | The right to open the box travels with the work the operator just started. Nothing else has it, also not while such work runs | A setting for the whole workspace would let a reconnect or a step of the agent ask at the wrong moment |
| 212 | Where the box cannot work, Rogue asks before it hands over the terminal. Questions about the key of a machine on the way are only answered there | Leaving the screens without a word is what this replaces, and Rogue must not answer for a machine nobody confirmed |
| 213 | Opening a workspace whose VPN connects by itself counts as something the operator just did, so it may open the box | It asked for the password in the terminal before, and without it that VPN could not come up |
| 214 | Three modes: Plan (default), Learn and Auto. Replaces 4, and the names Direct, Assist and Autonomous in all older rows | The owner found four modes cluttered, and a new person would not get used to them. Working by hand is possible in every mode, so it needs none of its own |
| 215 | The agent plans one step at a time, and in Plan one yes for each step that reaches a target is the only approval. Replaces 35 for Plan | Approving a whole plan and then each step again was two approvals for one thing, and nobody knows the later steps yet |
| 216 | In Plan, a step has at most one action that reaches a target, and the engine enforces it | One yes never covers more than what was shown |
| 217 | In Auto, the approved brief replaces the approval of a plan. Replaces 35 for Auto | The owner does not want to be asked after the start. The brief is what the engine checks each step against |
| 218 | The start of Auto is the goal and one review page, which also shows the command that stops everything | Careful defaults are already there, and two confirmations in a row teach people to press Enter |
| 219 | Work on a goal pauses after four steps in a row that brought nothing new, and a goal has at most 50 steps | A plan that grows has no last step, so it must not use up the budget for nothing |
| 220 | The stored values of Plan and Auto stay `assist` and `autonomous` | Saved history is never rewritten, and the log is a hash chain |
| 221 | Learn asks what the learner would do and why, answers the reasoning, and never examines anybody on terms | The owner wants people to learn to think, not to remember |
| 222 | In Learn, a result is talked about only when the learner presses `t` | Each message to the AI costs the learner money |
| 223 | The chosen row is a filled block with white text, with `›` still in front. Where the keys are in another pane only `›` stays. | One look shows where the keys go, and it is still clear without colours. |
| 224 | Stamps use the theme's Primary in Rose and its Deep in the other themes. | White text on Primary is not readable enough in the other themes. A test holds all eight at 4.5 to 1 or more. |
| 225 | Yellow stamps mean only that something waits for the operator. | They stay rare, so they are noticed. |
| 226 | Only Rogue's own short words are in capitals. Text from a target, tool, model or the operator keeps its case. | Names and commands can depend on it, and a target must not look like Rogue. |
| 227 | Popups, cards and fields are flat backgrounds without an edge. With 16 colours or none they get a thin edge, and stamps are in reverse video. | Calmer where colours work, still visible where they do not. |
| 228 | Steps that may come later are not drawn, in Plan or in Auto. | Rogue does not know them yet. |
| 229 | The widths of the panes belong to the person and are saved in the settings, when a drag ends or a second after the last key | They fit a window and a pair of eyes, not a case, and a write for each step would make dragging slow |
| 230 | A window that is too small squeezes the panes, but the wish stays and counts again when the window grows | Otherwise one small window would undo what the operator chose |
| 231 | The run dialog takes its size from the window, never from what it shows | It jumped with every action, and a box that moves makes it easy to press Enter on the wrong thing |
| 232 | While an action is checked, the lower half is empty, and Enter runs only the check that was drawn | Less blinking must never mean showing the check of another action |
| 233 | XML and JSON get a view of their own, "Laid out", beside the original | The original must stay as it was saved, and a tab says clearly which one is shown |
| 234 | Rogue lays out XML and JSON with small readers of its own that keep every character of a value | The usual parsers expand entities, join names that come twice and round big numbers, so two different originals could look the same |
| 235 | A document that is cut, broken or too big is shown as it is, without an error | It is common in evidence, and half a layout would be a claim about what it says |
| 236 | In an own lab or on a training platform Rogue suggests the goal "Get the flag", and nowhere else | It is what people do there, and at a client's it would be the wrong thing to suggest |
| 237 | The operator sees the whole suggested goal and sets it with Enter. Plan and Auto then work on it as on any other goal | A suggestion is not a permission, and a lab is no reason to skip one |
| 238 | The suggested goal names a target only if it is chosen or the only one, and never an excluded one | Rogue should not guess what to attack |
| 239 | Prices, context and longest answer come from the service's own list of models, or from the operator. Rogue holds no price list and asks no third service | A list in Rogue would be wrong soon, and nobody else should learn which model is used |
| 240 | A price counts only in a shape whose documentation gives the unit. Anything else is not known, also when a number looks likely | The spending limit counts with it. A price that is a million times too low would switch the limit off without a word |
| 241 | Where a price depends on the length or the hour, the highest one counts, shown as "up to". A discount is not counted | The limit is then reached too early rather than too late |
| 242 | A price of 0 counts as free only where the service documents a mark for free models. A fee that Rogue does not count makes the price not known | Both would make a limit in dollars useless |
| 243 | A typed price or context window stays when the same model is chosen again. A price from the service is replaced when the model page opens and the service has another one. Rogue says both, and never looks in the background | The operator may know better, such as their own contract. Prices change, and a new one must not come unseen |
| 244 | Rate limits are read only from the answer to the test message, and shown without a time | The headers do not say for how long they count, and services differ. A guess would mislead |
| 245 | In a list with a search every letter goes into the field, so `?` explains nothing there | Model names are typed, and a letter that sometimes moves instead is worse than one missing explanation |
| 246 | A context window of exactly 128,000 tokens from before Rogue kept where it came from counts as Rogue's own start value, not as typed | It is what every model got whose service did not say. If the service says something else now, Rogue takes it and says so |
| 247 | The list of models shows only the name and a rounded price with `↓` and `↑`. How much a model reads, the exact price and the rest stand in a box beside it | The owner asked for it. A line with four facts is hard to compare, and the box has room for all of them |
| 248 | Prices for a million tokens are read where the name of the field says that unit, as Experiential Labs writes them | The unit is certain then, also without a page that documents it |
| 249 | Rogue shows what a service says a model can do, but blocks nothing because of it. "Uncensored" is red | A service can be wrong, and the test with a tool decides. The operator should see at once that a model has no restraint of its own |

Rows 1 to 73 were settled during planning, up to 24 December 2026. Later rows come from building.
