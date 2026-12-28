# Licences

Every library and tool Rogue plans to use, with its licence. Read from each project's own licence file on 24 December 2026. This is a list of facts, not legal advice.

Rogue's own licence is in [Licence and money](01-vision.md#licence-and-money).

## Nmap and WhatWeb

Rogue runs both as separate programs, using the copy the person already installed.

| Item | Licence | Why this is accepted |
|---|---|---|
| **Nmap** | Nmap Public Source License 0.95 | it calls apps made to run nmap and read its results "derivative", but also says it "does not purport to control" software that does not need its permission, such as apps that run a copy the user already installed |
| **WhatWeb** | GPL version 2 | running a separate, unchanged program is not restricted |

- Rogue never includes or installs nmap or its data files.
- A small risk remains with nmap, and the owner accepts it. Emailing the nmap project before the first public release is optional.
- Look at this again before selling Rogue or including nmap in it.

## Built into Rogue

These become part of the Rogue program, so they must work with AGPL version 3. All of these licences are generally accepted for that, as long as their notices are included.

| Library | Version checked | Licence |
|---|---|---|
| Bubble Tea, Lip Gloss, Bubbles, Glamour | 2.4.1, 2.1.1, 2.2.2, 2.1.0 | MIT |
| Fantasy | 0.48.6 | Apache 2.0 |
| MCP Go SDK | 1.9.1 | Apache 2.0 and MIT |
| modernc SQLite | 1.64.0 | BSD 3-clause. SQLite itself is public domain |
| mvdan sh | 3.15.0 | BSD 3-clause |
| Cobra | 1.10.2 | Apache 2.0 |
| Fang | 2.1.0 | MIT |
| Huh | 2.0.3 | MIT |
| go-keyring | 0.2.9 | MIT |
| go-yaml, from goccy | 1.19.2 | MIT |
| Go's own x/sys | 0.51.0 | BSD 3-clause |
| fpdf, for PDFs | 0.12.0 | MIT |
| nftables, netlink (with its own netns, 0.0.5) | 0.3.0, 1.3.1 | Apache 2.0 |

**Font:** PDFs are written in Noto Sans, Regular and Bold (Latin, Greek and Cyrillic, copyright 2022 The Noto Project Authors), under the SIL Open Font License 1.1. Both files and their notice are part of the program (`internal/export/font` and `internal/export/notices`). `rogue version --licences` prints the notices of the font and of fpdf, which were read on 27 December 2026. fpdf comes from `codeberg.org/go-pdf/fpdf`, where it is still maintained; the older address on GitHub is not. Its main package uses only Go's own library, so nothing comes with it.

**Libraries they bring in:** these list 185 more between them. The real number in Rogue will be smaller, because some are only for tests or unused parts.

- 181 use MIT, Apache 2.0, BSD or ISC.
- 4 from HashiCorp, listed by Fantasy, use the Mozilla Public License 2.0. If any ends up in Rogue, its source must stay available, and so must any changes to it.
- None uses only GPL or AGPL.
- Fantasy, as it is built into Rogue, brings in: openai-go (Charm's copy) under Apache 2.0; mapstructure, jsonpointer, jsonschema, go-brrr, gjson, match, pretty, sjson and Charm's slice under MIT; websocket under ISC; uuid, uritemplate, x/net and x/text under BSD 3-clause. The four from HashiCorp are not among them.
- The MCP Go SDK, as it is built into Rogue, brings in: Google's jsonschema-go and segmentio's encoding and asm under MIT; x/oauth2 and x/time under BSD 3-clause; uritemplate as above. Read on 27 December 2026. Rogue uses only its client.
- Fang brings in: mango, mango-cobra, mango-pflag and roff under MIT, and tone under Apache 2.0. Read on 28 December 2026.
- Huh brings in: catppuccin's Go colours, hashstructure, and Charm's ordered and strings, all under MIT. Its tests name four more, also MIT, which are not part of Rogue. Read on 28 December 2026.
- Glamour brings in: goldmark, goldmark-emoji, chroma, regexp2 and douceur under MIT; bluemonday, gorilla's css, oksvg, rasterx and x/image under BSD 3-clause. Its tests name three more, under MIT and BSD, which are not part of Rogue. Read on 28 December 2026.

## Run as separate programs

Rogue does not include these. The customer has them already, or installs them.

| Tool | Used for | Licence |
|---|---|---|
| ffuf | content discovery | MIT |
| nuclei and its templates | known issues check | MIT |
| curl | page check | curl licence, similar to MIT |
| dig (BIND) | DNS lookup | Mozilla Public License 2.0 |
| OpenVPN | VPN | GPL version 2 |
| WireGuard tools | VPN | GPL version 2 |
| OpenSSH | tools hosts | BSD and similar |
| Docker (Moby) | practice lab | Apache 2.0. Docker Desktop is a separate product with its own terms |
| OWASP Juice Shop 20.5.0 | practice lab, downloaded from Docker Hub only after a yes | MIT |

**Connected over MCP:** PortSwigger's Burp MCP server uses GPL version 3, and Burp Suite has its own commercial terms. Ghidra uses Apache 2.0. The customer sets these up.

## Used to check the code

These run on each push and are never part of Rogue.

| Tool | Version | Licence |
|---|---|---|
| gitleaks | 8.30.1 | MIT |
| staticcheck | 0.8.2 | MIT |
| govulncheck | 1.11.0 | BSD 3-clause |

## Other content

| Item | Licence |
|---|---|
| Rogue Skills | Apache 2.0, with its own notice file |
| Word lists | none chosen yet. SecLists uses MIT |

## Rules

- Check the licence before adding any library, tool, word list or image, and add it here.
- Never build in code that is GPL version 2 only, or that limits commercial use.
- Every release includes the licence notices of everything built into it.
- Before each release, make the list again from the libraries actually built in. This page is a plan, not the final list.
