# Interface and brand

The name, emblem, wordmark and colours are settled.

Follow [the approved screens](design/README.md). Calm, open and quick: full-width rows, few boxes, one accent colour, grey for secondary text. Severity and scope never rely on colour alone.

## Identity

- Header mark: `💀 ROGUE`, with `◉ ROGUE` when `ROGUE_NO_EMOJI` is set or symbols are off in Settings.
- The braille emblem and block wordmark appear **only on Welcome and Home**. The exact characters are below.
- Selected rows use a dark tint of the accent and `›`. Do not use titled boxes or a `▌` bar.
- Status: `●` in scope, `◌` needs review, `×` excluded, always beside a word.
- Themes: Rose (default), Zinc, Blue, Green, Orange, Violet, Yellow, Red.
- The working line uses the sand-glass spinner and phrases such as "Sifting the dunes…". Stop all movement with `ROGUE_NO_ANIM`. While the AI is thinking, one [sponsor line](01-vision.md#sponsors) may appear under it.

### The emblem

A skull inside a ringed crosshair, in braille: 7 rows, 20 cells wide. Keep the spaces exactly, and never retype it by hand.

```text
      ⢀⡠⠤⢾⡷⠤⢄⡀      
    ⢀⡔⠉ ⣠⣤⣤⣄ ⠉⢢⡀    
    ⡎ ⢀⣾⠿⢿⡿⠿⣷⡀ ⢱    
━━ ⢾⡷⠶⠘⣇⡀⣸⣇⢀⣸⠃⠶⢾⡷ ━━
    ⢇  ⠈⠻⠷⠾⠟⠁  ⡸    
    ⠈⠣⣀ ⠈⠒⠒⠁ ⣀⠜⠁    
      ⠈⠑⠒⢾⡷⠒⠊⠁      
```

Colour mask, cell for cell. `r` is the ring, in the theme's primary colour. `s` is the skull, in bone `#ece6da`.

```text
      rrrrrrrr      
    rrr ssss rrr    
    r ssssssss r    
rr rrrssssssssrrr rr
    r  ssssss  r    
    rrr ssss rrr    
      rrrrrrrr      
```

### The wordmark

Two rows, in the theme's primary colour, centred under the emblem.

```text
█▀█ █▀█ █▀▀ █ █ █▀▀
█▀▄ █▄█ █▄█ █▄█ ██▄
```

### Colours

| Theme | Primary | Bright | Soft | Deep | Text on primary |
|---|---|---|---|---|---|
| Rose (default) | `#e11d48` | `#fb7185` | `#fda4af` | `#9f1239` | `#fff1f2` |
| Zinc | `#d4d4d8` | `#fafafa` | `#a1a1aa` | `#3f3f46` | `#18181b` |
| Blue | `#3b82f6` | `#60a5fa` | `#93c5fd` | `#1e40af` | `#eff6ff` |
| Green | `#22c55e` | `#4ade80` | `#86efac` | `#166534` | `#052e16` |
| Orange | `#f97316` | `#fb923c` | `#fdba74` | `#9a3412` | `#fff7ed` |
| Violet | `#8b5cf6` | `#a78bfa` | `#c4b5fd` | `#5b21b6` | `#f5f3ff` |
| Yellow | `#facc15` | `#fde047` | `#fef08a` | `#a16207` | `#422006` |
| Red | `#ef4444` | `#f87171` | `#fca5a5` | `#991b1b` | `#fef2f2` |

| Shared colour | Value |
|---|---|
| background | `#0b0b0e` |
| text | `#f4f4f5` |
| secondary text | `#a1a1aa` |
| lines | `#2e2e35` |
| selected row, Rose | `#3a1320` with text `#ffe4e6` |
| good, in scope | `#4ade80` |
| needs attention | `#fbbf24` |
| danger | `#f87171` |
| information | `#38bdf8` |

## Layout

- **Left:** targets, then the case: findings, evidence, timeline, graph, checklist, report.
- **Centre:** the selected item.
- **Right:** the coach in Learn, the agent in Assist, the brief and plan in Autonomous. Hidden in Direct unless the operator asks something.
- **Header:** workspace, tools host, firewall, mode. Show problems first, in plain words.
- **Bottom:** only the keys that work now.

Three panes at 110+ columns, two from 80 to 109 with the right pane as an overlay, and one below 80. Support 60×20, and show a clear message below that. On small screens hide the emblem first.

The operator can make the panes wider and narrower, by dragging the line between two of them or with `<`, `>` and `=`. The line lights up while it is held. The centre keeps at least 40 columns, the left 18 and the right 30, and as an overlay the right pane leaves at least 20 of what is below it. In a smaller window the panes give way, and the wish counts again once the window grows. The list beside Evidence works the same. The widths belong to the person, not to the case: they are saved in the settings when a drag ends or shortly after the last key.

## Screens

| Group | Design files |
|---|---|
| First launch | Splash, Start, ToolsHost, HostUser, HostCheck, AiChoice, AiAddress, AiKey, AiModel, AiCheck, Engagement |
| Home | Home |
| Modes | Main (Direct), Learn, Plan, Assist, Autonomous |
| Popups | RunAction, Search, Explain, Blocked, Welcome |
| New workspace | WsName, WsGoal, WsPermission, WsReference, WsWhen, WsTargets, WsCovers (names only), WsExclude, WsExcludeMore (addresses only), WsVpn, WsReview |
| Autonomous brief | BriefGoal, BriefTime, BriefSpend, BriefAllowed, Brief (review) |
| Case | Graph, GraphPath, Findings, Evidence, Timeline, Report, Checklist |
| Setup | Scope, VPN |
| Work and chat | Chat, ChatWaiting, Jobs |
| Import | ImportFile, ImportCheck |
| New finding | FindingTitle, FindingSaw, FindingSeverity, FindingEvidence, FindingReview |
| Add an MCP server | McpChoice, McpPrepare, McpCheck |
| Learning | Lessons |
| Settings | SetGeneral, SetSupport, SetAppearance, SetProviders, SetHosts, Settings (while I'm away), SetPrivacy, SetSkills, SetMCP, SetLearning |
| Small terminals | Narrow, Small |
| Parts | Components, States (empty, loading and error) |

Adding a tools host reuses ToolsHost, HostUser and HostCheck. Adding an AI provider reuses the Ai screens. Second tabs that are not drawn, such as the findings list, follow the lists in Components.

Points that are easy to miss:

- **Home** has no header. Show about six workspaces, most recent first, then scroll. With none, offer to create one, open a folder or start the practice lab (`p`, which also works in the list of lessons).
- **Welcome** shows only Enter. `Esc` still skips setup quietly.
- **Blocked** commands always explain why and offer a safe alternative when there is one.
- **Findings:** three columns: Needs review, Confirmed and Fixed. Findings written by the agent are labelled, ask "Does the evidence support this?" and say what has not been checked. Accepting one confirms it.
- **Evidence** has the views Reader, Laid out, Original, and What the AI sees. The last is the exact outbound text. Reader is what Rogue understood, and opens first.
- **Laid out** is there only for one whole XML or JSON document, or JSON with a document on each line. It opens first where Rogue did not understand the format. Each element or field has a line, long lines go on below, and names, values and signs have quiet colours. Only the space between the parts changes: entities, names that come twice, their order and long numbers stay as they are written, nothing is expanded or loaded, and hidden characters are shown as codes. It says that only the layout was changed. A document that is cut, does not parse, is nested deeper than 64 or has more than 50,000 lines or 256 kB on one line is shown as it is. Credentials are hidden before anything is laid out. The AI, the exports and the saved file never get this text.
- **Timeline** reads the log, evidence and findings when it opens and when the case changes. An action and its evidence are one line, and Rogue's own bookkeeping is left out. The words of a note come from its evidence, so deleting that removes them here too.
- **What changed** compares a scan with the one before it of the same host. A service missing from the newer scan is "Not seen this time", never "closed". One that the firewall blocked is "Not tested this time". The Changes tab lists only scans that saw something else than the one before.
- **Checklist** has one list per target, with the tabs Network and Web app. The items are data in `internal/method`. Rogue works out what the case proves each time and never saves it, so its tick goes away with the evidence. Work that failed, was cut off or was blocked proves nothing. Only what a person ticks or skips is saved, always with a reason. The checklist never starts anything.
- **Plan** shows the reason under each step, not whether it asks first. A step is only words until the agent works on it, so Rogue cannot know yet.
- **VPN** appears under "Case" once the workspace has one. Before that, search adds it. There is no ping time, because Rogue does not measure one.
- **MCP servers** are added in Settings: which one, what to turn on in it, then a check that shows its tools. Nothing in the program changes until the server is used in a workspace. "On in" counts the workspaces as they were when each was closed. Tools that change a server's own settings are only counted, because the agent never gets them. A server that is on appears under "Case".
- **Old settings of Burp:** while Burp still points at Rogue's traffic proxy and no workspace uses it, Rogue asks what to do: leave it without a connection, give it its old settings back, or forget them. It asks at the start, when Burp is switched off and before Rogue closes, and `Esc` changes nothing.
- **Report** includes only confirmed and fixed findings, and names whatever was left out. Under Write the operator chooses a section, writes in it, or opens it in their own editor. Rogue adds who gave permission, the dates, the scope, the table of findings, the evidence behind them and the latest hash of the log. If the log was changed, the report says so at the top. "Before you send it" lists what is missing. What is typed is kept as a draft within a second and survives a crash. `^S` saves a version, which never changes. Under Versions, `u` goes on from an older one or from what the agent wrote. Preview draws the written sections as Markdown. Only that view changes: Write, the saved versions and every export keep the text as it was typed, so an export prints the stars of `**bold**`. Tags, entities and anything else that Markdown would leave out stay visible.
- **Export** is on the right of the report: PDF, web page, Markdown or everything as a zip, then what to hide. `Tab` goes there, `Enter` chooses and `^E` exports. If the text is not saved yet, it asks to save a version first. Afterwards it says where the file is, its SHA-256 and what was left out. The other formats are on the [command line](04-actions-and-data.md#command-line). What an export holds and hides is in [Reports and exports](04-actions-and-data.md#reports-and-exports).
- **Graph** has a Map and a Path view, uses straight lines and fixed columns, groups low-interest items, and offers the same content as a tree. Hosts nobody knows anything about and most ports without a finding are the low-interest items, and `Enter` opens a group. Below 92 columns the map is always the tree.
- **Path** is the shortest way with at most eight steps. Each step says how Rogue knows and which evidence shows it, or that none is saved. Nothing excluded is ever on a path or at its end.

## Asking for input

**Never build one long form.** Ask one question per page, or two when both are very small and belong together, such as a user name and its password. Each is still answered, checked and saved by itself, and its problem shows below its own input.

- Each question is plain, with one line of help and one input or set of choices.
- `Enter` checks the answer, **saves it** and moves on, on every kind of page. In a list it adds what was typed, and on an empty line it goes on. On an empty optional question it skips. `Tab` never moves on. Explain a problem beside the input, and never clear what was typed.
- Answers are saved as a draft at every step. After closing or crashing, Home shows "Finish setting up" and returns to the same question.
- `Esc` goes back without losing anything. Optional questions can be skipped, and questions that do not apply are not shown. For example, only client work asks for a reference.
- Where a path on this computer is typed, show the names that fit and let `Tab` complete as much as is certain. Rogue reads only names, never a file, and gives up on very large folders. Hidden files show after a `.` is typed. A path on a tools host gets no suggestions.
- Show the steps along the top, with a tick on finished ones.
- For lists, such as targets, add and save one item at a time, and also accept a pasted list.
- End with a review page. Choosing a line goes to that question and then straight back to the review.
- **Saving a draft never starts anything.** No target is contacted, and no agent runs, until the operator confirms on the review page. Drafts never contain passwords or keys.

First launch, new workspace, the Autonomous brief, and adding a host, provider, MCP server, VPN or finding all follow this. First launch has four steps: mode, tools host, AI and first workspace. It shows only to somebody with no workspace, tools host or AI yet, goes on where it was left, and never comes back once it is finished or skipped. Autonomous cannot be chosen where the gateway cannot run, and Rogue says why. Any [sponsored provider](01-vision.md#sponsors) is labelled and never preselected. The AI step can be skipped: Learn then uses its built-in lessons, Direct works fully, and Assist and Autonomous ask for an AI before the agent can start. Step 4 runs the same questions as New workspace. The last of them is whether the work needs a VPN, and only a yes leads to the questions about it. If the operator has no permission yet, they can prepare the workspace, but nothing that reaches a target will run.

Settings pages are lists, not forms: each change is saved by itself. `/` finds a page or a setting.

- **General:** what opens at the start, the mode and the folder of new workspaces, the mouse, the key hints and the editor. A new folder moves nothing, and older workspaces stay in the list. `ROGUE_WORKSPACES` wins over it. The editor chosen here comes before `VISUAL` and `EDITOR`.
- **Appearance:** without movement nothing turns while Rogue works. Without symbols the mark is `◉ ROGUE`, the emblem is left out and what turns is a plain character. Compact leaves out the lines under the header and over the keys, on every screen.
- **Tools hosts:** `i` lists the tools Rogue found there.
- **While I’m away:** the longest run and the AI budget only fill in new briefs. `w` changes them for the open workspace. An AI without a known price still counts tokens.

### Passwords for ssh and sudo

Connecting to a tools host, starting the part that runs tools and looking at a practice lab elsewhere never leave the screens. If no password is needed, only the last line says what goes on, and `Esc` stops it. If one is needed, a box opens:

- It says in Rogue's own words which program asks, on which machine, for which tools host, and why.
- What the program or the other machine said stands below, with codes for everything that is not plain text, at most three lines, a bar in front of each, and a line above that these are not Rogue's words.
- Input is shown as dots. `Enter` sends it and `Esc` stops: the waiting `ssh` or `sudo` ends, and nothing was started. An empty answer is held back, because it would count as a wrong password. A pasted text may end with a line break but not hold one.
- After a wrong password it opens again, empty, and says so, as often as `ssh` or `sudo` allow. `sudo` does not say whether it wants the password again or one more thing, such as a code, so the box names both.
- One question at a time. If the connection ends while it is open, it closes and Rogue says why.
- It opens only for something the operator just did, and ignores keys until nothing was pressed for 300 ms.
- A security key that wants to be touched gets a box without a field, if `ssh` announces it. While `sudo` waits for a finger or a key, only the last line shows, because `sudo` says nothing that Rogue could show.
- Where the box cannot work, Rogue says why and asks **Go on in the terminal?** No is the default. After a problem while adding a tools host, `p` asks the same.

## Keys

| Key | Does |
|---|---|
| arrows, `j`, `k` | move |
| `Tab` / `Shift+Tab` | next pane, or next view on screens with tabs |
| `Enter` | open |
| `Esc` | close or go back, never quit |
| `r` | actions for the selection |
| `a` | ask about the selection |
| `g` | give the agent a goal; in a lab, choose first between "Get the flag" and your own |
| `c` | chat with the agent about the selected target |
| `f` | new finding from the selection |
| `x` | stop the selected job (asks first) |
| `l` | choose a lesson |
| `m` | change mode |
| `/` | filter this list |
| `<` / `>` | make the pane that has the keys narrower or wider |
| `=` | give all panes their usual width again |
| `Ctrl+K` | search everything and run any command |
| `?` | explain the selection; press again for all keys |
| `p`, `t`, `b` | in Autonomous: pause or go on, take over, edit the brief. `x` stops everything there |
| `Ctrl+C` | quit the screens; ask first if work is running, and say what will stop |

In Settings, MCP servers, `u` switches a server on or off in the open workspace, `Space` allows a tool, `l` changes its label, `t` tests the connection, `n` adds a server, `x` removes one and `r` answers the question about Burp's old settings.

In the timeline, `w` changes whose events are listed, `n` writes a note and `v` compares with another earlier scan. In the checklist, `Space` ticks, `s` skips, each a second time takes it back, and `t` changes the target. In the graph, `f` filters, `p` pins, `l` changes between map and tree, and on a path `f` and `t` choose where it starts and ends, `e` opens the evidence and `+` adds the path to the report. In the report, `^S` saves a version, `^E` exports, `^O` opens the section in your editor, `p` shows the preview, `v` the versions, `a` asks the agent for a first draft, `n` asks for its title and who it is for, and `x` takes a path out.

A screen may add its own keys, shown along the bottom, and its own meaning wins there. Do not use `h` or `l` for movement, because `l` is used by screens. Never bind `Ctrl+H`, `Ctrl+I` or `Ctrl+M`: terminals send them as Backspace, Tab and Enter. In the coach's text box, use `Ctrl+G` for a hint, `Ctrl+O` for show me and `Ctrl+N` for skip.

Single-letter keys never fire while a text field has focus. Everything works without a mouse. The wheel scrolls the pane under the pointer, and dragging the line between two panes moves it. A click anywhere else does nothing.

## Terminal features

Use these where the terminal supports them, and lose nothing where it does not:

- **Desktop notifications** when the operator is needed or a job ends, only while another window has focus. Never include target names or findings by default.
- **Program status and progress** in the terminal tab: working, waiting, done, failed.
- **Clipboard** for copying commands and findings. Copy only on request.
- **Handing over the terminal** to `$EDITOR`, and restoring it afterwards. To ssh or sudo only after a yes, where the [password box](#passwords-for-ssh-and-sudo) cannot work.
- **Images** for saved screenshots, with a text fallback.
- **Resume** after a terminal restart.

## Behaviour

- `a` opens a small prompt that already knows the selection. The answer appears in the agent panel. In Direct, `Esc` closes that panel again, and in Learn it goes back to the coach.
- **Get the flag:** in a workspace for an own lab or a training platform, and nowhere else, `g` first asks whether the agent should get the flag or a goal of the operator's own. "Get the flag" opens the usual goal field, filled in, with the whole text below it. It names the chosen target or the only one there is, never an excluded one, and otherwise says "in this lab". Only `Enter` in that field sets the goal, and `Esc` sets nothing. In Learn and Direct Rogue asks about Assist first and remembers the choice. In Autonomous the brief starts with this goal if it has none yet. While there is no goal, the agent's pane says so in one quiet line, and `Ctrl+K` finds it. After that it is a goal like any other, with the same plan, limits and approvals.
- **Learn:** the coach has the right pane. While it has the keys and waits for words, every letter goes into its box, and `Esc` gives the keys back to the app. When a step is about a port, Rogue selects it and marks its line in the evidence.
- A new workspace opens in the mode chosen at first launch, and in Direct before there is one. The mode is saved with the workspace. Changing it stops what the agent does.
- **Autonomous:** choosing it opens the questions of the brief. The list on the left then starts with **Overview**, which shows what runs, findings to review and recent activity. Each skipped step says why, and `Enter` opens it as a command for the operator to check and run. Before the work starts, Rogue says that it must stay open, with the computer awake and connected, and shows the command that stops everything. Taking over switches to Assist, where the same goal goes on step by step.
- **"While you were away"** lists findings to review, new services, skipped steps and blocked connections. It opens when the agent stopped and nobody pressed a key for a minute, or when the workspace opens again. The first key only shows that somebody is back.
- `r` lists actions that fit the selection, then shows the exact command, where it runs, what it reaches and its scope result.
- **The run dialog holds still.** Its size comes from the window, never from what it shows. The actions are above, with the help for the chosen one in a line of its own, the command and what it reaches are below, and the keys are on the last line. Editing a command puts the field where the list was, and `Esc` goes back to the same action. `PgUp`, `PgDn` and the wheel scroll the lower half. While a new action is checked, the lower half is empty and never shows the action before. "Checking…" appears only after 150 ms. A newer check stops an older one, and `Enter` runs only a check that is on the screen and was shown to its end. A call to a server gets the same frame.
- **Approvals never steal focus or accept a key typed for something else.** Show a badge and the card in the agent panel. It must be focused before Enter works, and it ignores input for the first 300 ms.
- An approval card shows the full command, host, targets, scope result, risk and reason. The reason is labelled "the agent says", because the model may have read hostile text. Any non-ASCII character in a command is shown as a code, so lookalike or reordered text cannot hide anything. Long commands scroll and are never cut without saying so.
- For a call to a server, the card shows the server, the tool with its exact name, everything that is sent, and whether the traffic goes through Rogue's firewall. A call cannot be edited: say no, and tell the agent what you want instead.
- Work continues in the background. New data appears without moving the selection.
- Streaming never blocks input. Batch updates to about 30 frames a second, and draw only visible rows in long lists.
- Strip or escape terminal control sequences from **all** tool, target and model output before display. Text that a library draws, such as Markdown, is escaped before and filtered after: only colours and styles pass, no links, and no picture is ever loaded.
- Use plain words first and the technical term second. Pressing `?` on a port, service, tool, flag, severity or scope label explains it in one or two sentences, in every mode. These explanations are built in and work without a model.
- Every screen has useful empty, loading and error states. Errors say what happened and what to do next.
- Restore the terminal after quitting, crashing, or handing it to `$EDITOR`, ssh or sudo.

## Code rules

- One top-level Bubble Tea model. Components are plain structs with methods, not nested programs.
- `Update` never does I/O. Use commands and messages.
- Keep layout maths in one tested function that returns rectangles.
- Keep files under about 500 lines.
- Respect `NO_COLOR`, `ROGUE_NO_ANIM` and `ROGUE_NO_EMOJI`.
