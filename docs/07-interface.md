# Interface and brand

The name, emblem, wordmark and colours are settled.

Follow [the approved screens](design/README.md). Dark, flat and bold: what matters now is a filled block, everything else is plain text with empty lines around it. One accent colour, grey for secondary text, and no boxes drawn with lines, except in the map of the graph. Severity and scope never rely on colour alone.

## Identity

- Header mark: `💀 ROGUE`, with `◉ ROGUE` when `ROGUE_NO_EMOJI` is set or symbols are off in Settings.
- The braille emblem and block wordmark appear **only on Welcome and Home**. The exact characters are below.
- **Stamps** are filled blocks with bold text. The name of the selected row is one, with `›` in front of it. Where the keys go to another pane, its row keeps only `›`. On Home and Welcome a few key words are stamps too. What waits for the operator is a yellow stamp with dark text: `? waits for you` in the header, `RUN THIS?` on the approval card and, in Auto, how many findings there are to review. Use few, so that they stay easy to find.
- **Capitals** are for Rogue's own short words: tabs, headings and stamps. Names, commands, results and everything else from a target, a tool, a model or the operator keep their spelling. Labels beside a value are small letters.
- **Tabs** have a line below them, thick under the chosen one. The header shows the three modes like this where they fit, and only the current one elsewhere.
- **Flat boxes** for popups, the approval card and text fields: a lighter background and no edge. Between sections stands an empty line, not a drawn one. Only panes have a line between them. Do not use titled boxes or a `▌` bar.
- Signs: `▸` stands before what to do now, `●` is a step that is over, `◆` one that runs or waits. Bars are `▓` for what is used and `╱` for the rest.
- With 16 colours or none, stamps are in reverse video, and popups and text fields get a thin edge. When symbols are off, plain characters take the place of the signs.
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
| stamp | Primary in Rose, Deep in the other themes, with text `#ffffff` |
| stamp of what waits | `#fbbf24` with text `#0b0b0e` |
| popup, approval card | `#191817` |
| text field | `#2a2826` |
| line the coach asks about, Rose | `#3a1320` with text `#ffe4e6` |
| good, in scope | `#4ade80` |
| needs attention | `#fbbf24` |
| danger | `#f87171` |
| information | `#38bdf8` |

## Layout

- **Left:** targets, then the case: findings, evidence, timeline, graph, checklist, report.
- **Centre:** the selected item.
- **Right:** the agent and its steps in Plan, the coach in Learn, the brief and the steps in Auto. Without an AI it is hidden in Plan.
- **Header:** workspace, tools host, firewall, mode. Show problems first, in plain words.
- **Bottom:** only the keys that work now.

Three panes at 110+ columns, two from 80 to 109 with the right pane as an overlay, and one below 80. Support 60×20, and show a clear message below that. On small screens hide the emblem first.

The operator can make the panes wider and narrower, by dragging the line between two of them or with `<`, `>` and `=`. The line lights up while it is held. The centre keeps at least 40 columns, the left 18 and the right 30, and as an overlay the right pane leaves at least 20 of what is below it. In a smaller window the panes give way, and the wish counts again once the window grows. The list beside Evidence works the same. The widths belong to the person, not to the case: they are saved in the settings when a drag ends or shortly after the last key.

## Screens

| Group | Design files |
|---|---|
| First launch | Splash, Start, ToolsHost, HostUser, HostCheck, AiChoice, AiAddress, AiKey, AiModel, AiCheck, Engagement |
| Home | Home |
| Modes | Main (Plan without an AI), Plan (between two steps), Assist (Plan, a step waits), Learn, Autonomous (Auto) |
| Popups | RunAction, Search, Explain, Blocked, Welcome |
| New workspace | WsName, WsGoal, WsPermission, WsReference, WsWhen, WsTargets, WsCovers (names only), WsExclude, WsExcludeMore (addresses only), WsVpn, WsReview |
| Start of Auto | BriefGoal, Brief (review), and one page for each line: BriefTime, BriefSpend, BriefAllowed |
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

- **Home** has no header. Below the emblem it says in three lines what Rogue is for. Show about six workspaces, most recent first, then scroll. With none, offer to create one, open a folder or start the practice lab (`p`, which also works in the list of lessons).
- **Welcome** shows only Enter. `Esc` still skips setup quietly.
- **Blocked** commands always explain why and offer a safe alternative when there is one.
- **Findings:** three columns: Needs review, Confirmed and Fixed. Findings written by the agent are labelled, ask "Does the evidence support this?" and say what has not been checked. Accepting one confirms it.
- **Evidence** has the views Reader, Laid out, Original, and What the AI sees. The last is the exact outbound text. Reader is what Rogue understood, and opens first.
- **Laid out** is there only for one whole XML or JSON document, or JSON with a document on each line. It opens first where Rogue did not understand the format. Each element or field has a line, long lines go on below, and names, values and signs have quiet colours. Only the space between the parts changes: entities, names that come twice, their order and long numbers stay as they are written, nothing is expanded or loaded, and hidden characters are shown as codes. It says that only the layout was changed. A document that is cut, does not parse, is nested deeper than 64 or has more than 50,000 lines or 256 kB on one line is shown as it is. Credentials are hidden before anything is laid out. The AI, the exports and the saved file never get this text.
- **Timeline** reads the log, evidence and findings when it opens and when the case changes. An action and its evidence are one line, and Rogue's own bookkeeping is left out. The words of a note come from its evidence, so deleting that removes them here too.
- **What changed** compares a scan with the one before it of the same host. A service missing from the newer scan is "Not seen this time", never "closed". One that the firewall blocked is "Not tested this time". The Changes tab lists only scans that saw something else than the one before.
- **Checklist** has one list per target, with the tabs Network and Web app. The items are data in `internal/method`. Rogue works out what the case proves each time and never saves it, so its tick goes away with the evidence. Work that failed, was cut off or was blocked proves nothing. Only what a person ticks or skips is saved, always with a reason. The checklist never starts anything.
- **Plan** shows the reason under each step, not whether it asks first. A step is only words until the agent works on it, so Rogue cannot know yet.
- **AiModel** shows in the list only the name and what a model costs, `↓` for what is sent and `↑` for what it writes, in dollars for a million tokens and rounded. A box beside the list has everything else the service says about the chosen one, with the exact price and how much it reads. In a window under 96 columns the most important of it stands below the list. A model that the service marks as uncensored says so in red. A model that reads too little for the agent is refused there, with the reason.
- **VPN** appears under "Case" once the workspace has one. Before that, search adds it. There is no ping time, because Rogue does not measure one.
- **MCP servers** are added in Settings: which one, what to turn on in it, then a check that shows its tools. Nothing in the program changes until the server is used in a workspace. "On in" counts the workspaces as they were when each was closed. Tools that change a server's own settings are only counted, because the agent never gets them. A server that is on appears under "Case".
- **Old settings of Burp:** while Burp still points at Rogue's traffic proxy and no workspace uses it, Rogue asks what to do: leave it without a connection, give it its old settings back, or forget them. It asks at the start, when Burp is switched off and before Rogue closes, and `Esc` changes nothing.
- **Report** includes only confirmed and fixed findings, and names whatever was left out. Under Write the operator chooses a section, writes in it, or opens it in their own editor. Rogue adds who gave permission, the dates, the scope, the table of findings, the evidence behind them and the latest hash of the log. If the log was changed, the report says so at the top. "Before you send it" lists what is missing. What is typed is kept as a draft within a second and survives a crash. `^S` saves a version, which never changes. Under Versions, `u` goes on from an older one or from what the agent wrote. Preview draws the written sections as Markdown. Only that view changes: Write, the saved versions and every export keep the text as it was typed, so an export prints the stars of `**bold**`. Tags, entities and anything else that Markdown would leave out stay visible.
- **Export** is on the right of the report: PDF, web page, Markdown or everything as a zip, then what to hide. `Tab` goes there, `Enter` chooses and `^E` exports. If the text is not saved yet, it asks to save a version first. Afterwards it says where the file is, its SHA-256 and what was left out. The other formats are on the [command line](04-actions-and-data.md#command-line). What an export holds and hides is in [Reports and exports](04-actions-and-data.md#reports-and-exports).
- **Graph** has a Map and a Path view, uses straight lines and fixed columns, groups low-interest items, and offers the same content as a tree. Hosts nobody knows anything about and most ports without a finding are the low-interest items, and `Enter` opens a group. Below 92 columns the map is always the tree.
- **Path** is the shortest way with at most eight steps, drawn as names with arrows between them, without boxes. Each step says how Rogue knows and which evidence shows it, or that none is saved. Nothing excluded is ever on a path or at its end.

## Asking for input

**Never build one long form.** Ask one question per page, or two when both are very small and belong together, such as a user name and its password. Each is still answered, checked and saved by itself, and its problem shows below its own input.

- Each question is plain, with one line of help and one input or set of choices.
- `Enter` checks the answer, **saves it** and moves on, on every kind of page. In a list it adds what was typed, and on an empty line it goes on. On an empty optional question it skips. `Tab` never moves on. Explain a problem beside the input, and never clear what was typed.
- Answers are saved as a draft at every step. After closing or crashing, Home shows "Finish setting up" and returns to the same question.
- `Esc` goes back without losing anything. Optional questions can be skipped, and questions that do not apply are not shown. For example, only client work asks for a reference.
- Where a path on this computer is typed, show the names that fit and let `Tab` complete as much as is certain. Rogue reads only names, never a file, and gives up on very large folders. Hidden files show after a `.` is typed. A path on a tools host gets no suggestions.
- Show the steps along the top, with a tick on finished ones.
- **A list with a search**, for a question with many answers, such as the AI model. The field stands above the list and has the focus, so every letter goes into it, also `j`, `k` and `?`. Only `↑` `↓` `PgUp` `PgDn` move in the list. Several words match in any order. An exact name comes first, then where each word begins a part of the name, then the rest. Say how many match. The last line, for an answer that is not in the list, is always there and takes over what was typed. `Esc` first clears the search, then goes back.
- For lists, such as targets, add and save one item at a time, and also accept a pasted list.
- End with a review page. Choosing a line goes to that question and then straight back to the review.
- **Saving a draft never starts anything.** No target is contacted, and no agent runs, until the operator confirms on the review page. Drafts never contain passwords or keys.

First launch, new workspace, the start of Auto, and adding a host, provider, MCP server, VPN or finding all follow this. First launch has four steps: mode, tools host, AI and first workspace. It shows only to somebody with no workspace, tools host or AI yet, goes on where it was left, and never comes back once it is finished or skipped. Auto cannot be chosen where the gateway cannot run, and Rogue says why. Any [sponsored provider](01-vision.md#sponsors) is labelled and never preselected. The AI step can be skipped: in Plan you then work by hand, Learn uses its built-in lessons, and Auto asks for an AI before it can start. Step 4 runs the same questions as New workspace. The last of them is whether the work needs a VPN, and only a yes leads to the questions about it. If the operator has no permission yet, they can prepare the workspace, but nothing that reaches a target will run.

Settings pages are lists, not forms: each change is saved by itself. `/` finds a page or a setting.

- **General:** what opens at the start, the mode and the folder of new workspaces, the mouse, the key hints and the editor. A new folder moves nothing, and older workspaces stay in the list. `ROGUE_WORKSPACES` wins over it. The editor chosen here comes before `VISUAL` and `EDITOR`.
- **Appearance:** without movement nothing turns while Rogue works. Without symbols the mark is `◉ ROGUE`, the emblem is left out and what turns is a plain character. Compact leaves out the empty lines under the header and over the keys, on every screen, and the header then names only the current mode.
- **AI providers:** each price stands with where it came from, the service or the operator, and when. Limits on requests and tokens stand with when they were read, and without a time they count for, because the service does not say it there.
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
| `p`, `t`, `b` | in Auto: pause or go on, take over, edit the brief. `x` stops everything there |
| `t` | in Learn, after a result without a lesson: talk about it with the coach |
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

- `a` opens a small prompt that already knows the selection. The answer appears in the agent panel. In Learn, `Esc` goes back to the coach.
- **Get the flag:** in a workspace for an own lab or a training platform, and nowhere else, `g` first asks whether the agent should get the flag or a goal of the operator's own. "Get the flag" opens the usual goal field, filled in, with the whole text below it. It names the chosen target or the only one there is, never an excluded one, and otherwise says "in this lab". Only `Enter` in that field sets the goal, and `Esc` sets nothing. In Learn Rogue asks about Plan first and remembers the choice. In Auto the brief starts with this goal if it has none yet. While there is no goal, the agent's pane says so in one quiet line, and `Ctrl+K` finds it. After that it is a goal like any other, with the same steps, limits and approvals.
- **Learn:** the coach has the right pane. While it has the keys and waits for words, every letter goes into its box, and `Esc` gives the keys back to the app. When a step is about a port, Rogue selects it and marks its line in the evidence.
- A new workspace opens in the mode chosen at first launch, and in Plan before there is one. The mode is saved with the workspace. Changing it stops what the agent does.
- **Plan:** the right pane shows the goal and one growing list: the steps that are over, each with its one-line result, then the one that runs or waits. A step that waits has its approval card below the list, and that is the only approval. Later steps are never shown. Before the first thing in a workspace whose tools would run without the firewall, Rogue asks once whether that is fine.
- **Auto:** choosing it asks for the goal, then shows one review page, filled in with careful defaults. Each line opens its own page and comes back. `Enter` on **Start** starts, and it is chosen at first only if all the lines fit on the screen. The list on the left then starts with **Overview**, which shows how much of the brief is used, the steps along a line, what runs, findings to review and recent activity. Each skipped step says why, and `Enter` opens it as a command for the operator to check and run. The review page says that Rogue must stay open, with the computer awake, and shows the command that stops everything. After it, nothing is asked. Taking over switches to Plan, where the same goal goes on step by step.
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
