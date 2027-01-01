# Licences

Everything that becomes part of the Blood app, with its licence. Read on 2 January 2027 from the licence files that come with Blood 0.0.30. This is a list of facts, not legal advice. Rogue's own licence is in [../docs/01-vision.md](../docs/01-vision.md#licence-and-money).

No package comes from anywhere but Blood's own repository. `package.lock` holds the commit and the hash of each one.

## Packages

All 22 come from `https://github.com/anomalyco/blood.git`, tag `v0.0.30`, commit `c28f09053cb2fdabfd3bd6ee6aa8222ad3614309`. They and Blood's standard library are under the **MIT** licence, copyright 2026 Anomaly.

| Package | For |
|---|---|
| bsqlite | the database of a case |
| crypto, crypto.awslc | SHA-256, and the signature of the skills list |
| tls, tls.awslc, http, http.tls | AI services, skills and MCP servers over HTTPS |
| mcp, mcp.client | MCP servers |
| xml | the output of nmap |
| yaml | lessons |
| md | Markdown in reports |
| regex | looking for secrets and names |
| time | time zones |
| terminal, ui.tokens | reading keys, and the widths of characters |
| zip | exports |
| ansi, html, jsonrpc, schedule, tls.io | nothing of their own: the packages above need them |

## Native code

Blood links this into the program. It comes from Blood's download server, as a file with a fixed hash.

| Item | Version | Licence |
|---|---|---|
| AWS-LC | 5.19.0, commit `99ba05918ab9a80159d7404f8aefc2c21fb668ed` | Apache 2.0 or ISC. Parts from BoringSSL: ISC and Apache 2.0. Parts from OpenSSL: Apache 2.0. Some smaller parts: MIT, BSD 3-clause and CC0. The whole list is in its file `LICENSE.aws-lc` |
| Argon2 | 20190702, commit `62358ba2123abd17fccf2a108a301d4b52c01a7c` | CC0 1.0 or Apache 2.0. It comes in the same file, and Rogue does not call it |

The program also uses the C library of the computer it runs on. That is not part of it.

## Work of others inside Blood

`THIRD-PARTY-NOTICES.md` of Blood names these for the parts that Rogue uses. Test files of Blood are left out, because they never become part of a program.

| Item | In | Licence |
|---|---|---|
| Unicode character tables | standard library, regex | Unicode License V3 |
| notcurses, a table of block characters | terminal | Apache 2.0 |
| Ghostty, tables | terminal, ui.tokens | MIT |
| Zstandard, a way to pack | standard library, used by zip | BSD |
| libdeflate, a way to search | standard library, used by zip | MIT |
| Żmij, and Dragonbox | writing numbers as text, standard library | MIT, and Apache 2.0 with LLVM exceptions |
| FDLIBM | mathematics, standard library | the permission notice of Sun Microsystems |

## Text and names from others

| Item | Licence |
|---|---|
| The names of the tools of GhidraMCP 2.0.0 (in `servers/presets.blood`), so that Rogue knows which ones only read | Apache 2.0. Nothing else of it is here |

nmap, WhatWeb, curl, ssh, Docker and the other tools are separate programs that the person installed. What `docs/14-licences.md` says about them holds here too. The PDFs of the Blood app use the standard Helvetica of every PDF reader, so no font is included.

## Before a release

Most of these licences ask for their notice to travel with the program. The Go app prints notices with `rogue version --licences`; the Blood app does not have that yet. Until then, a copy of the app must come with this file, and with `LICENSE`, `THIRD-PARTY-NOTICES.md` and `UNICODE-LICENSE.txt` of Blood and the three files in `licenses/` of the AWS-LC package.

## Only for checking

`compare/` uses the Go libraries of the Go app, which `docs/14-licences.md` lists. They never become part of the Blood app.
