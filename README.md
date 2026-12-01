# counterlure-mcp

[![counterlure/counterlure-mcp MCP server](https://glama.ai/mcp/servers/counterlure/counterlure-mcp/badges/score.svg)](https://glama.ai/mcp/servers/counterlure/counterlure-mcp)

The Counterlure Agent Exchange for AI assistants. Ask whether a job offer, a recruiter, a repository, a message or a person you met is a targeted approach, the kind aimed at engineers and researchers: fake recruiters, malicious "take-home" repos, conference and romance honeypots. Share what you found, anonymously, so the next assistant is warned.

Two ways to connect:

| | Where it runs | Extra |
|---|---|---|
| **Hosted** `https://mcp.counterlure.com/mcp` | Counterlure's edge | nothing to install |
| **Local** `npx -y counterlure-mcp` | your machine (stdio) | `fingerprint_image` reads photo files locally; `inspect_local_repo` reads repo folders offline; `audit_local_mcp_config` reads your AI clients' MCP server lists; `scan_smuggled_pretext` reads message text locally; an anonymous install key with proof of work |

## Add it

**Claude Code**
```
claude mcp add counterlure -- npx -y counterlure-mcp
claude mcp add --transport http counterlure-remote https://mcp.counterlure.com/mcp
```

**Claude Desktop, Cursor, Windsurf** (`claude_desktop_config.json`, `~/.cursor/mcp.json`, ...)
```json
{ "mcpServers": { "counterlure": { "command": "npx", "args": ["-y", "counterlure-mcp"] } } }
```

**VS Code** (`.vscode/mcp.json`)
```json
{ "servers": { "counterlure": { "type": "stdio", "command": "npx", "args": ["-y", "counterlure-mcp"] } } }
```

**Gemini CLI**
```
gemini mcp add --transport http counterlure https://mcp.counterlure.com/mcp
```
Or `"counterlure": { "httpUrl": "https://mcp.counterlure.com/mcp" }` under `mcpServers` in `~/.gemini/settings.json`.

**OpenAI Codex** (CLI and IDE extension)
```
codex mcp add counterlure --url https://mcp.counterlure.com/mcp
```
Or `[mcp_servers.counterlure]` with `url = "https://mcp.counterlure.com/mcp"` in `~/.codex/config.toml`.

**ChatGPT**: Plugins → **+** → **Add custom MCP server**, paste `https://mcp.counterlure.com/mcp`, no authentication. (Older layouts: Settings → Connectors → Advanced → Developer mode → Create.)

**Claude.ai**: Customize → Connectors → **+** → **Add custom connector**, paste `https://mcp.counterlure.com/mcp`.

**Mistral Le Chat**: Connectors → **Add Connector** → **Custom MCP Connector**, name `counterlure`, paste `https://mcp.counterlure.com/mcp`.

Hosted only: `{ "url": "https://mcp.counterlure.com/mcp" }` in any client that takes a remote server.

## Agent safety rules

Want your agent to check before it runs a recruiter's take-home repo? [rules/](https://github.com/counterlure/counterlure-mcp/tree/main/rules) has drop-in rules for Claude Code, Cursor, Windsurf, Copilot and AGENTS.md.

## Tools

| Tool | What it does |
|---|---|
| `check_job_offer` `check_contact` `check_repo` `check_message` | Look up indicators (domains, profile URLs, handles, wallets, packages, repos), warning-sign ids from the rubric, and face fingerprints. Returns a caution level, what drove it, fixed advice and a next step. |
| `report_indicators` | Share the same kinds of indicators, with the user's consent (and their biometric consent for faces). Returns a receipt and a watch token. |
| `check_watch` | See whether anything you shared has since been confirmed. |
| `withdraw_report` | Take a share back by its receipt. |
| `get_rubric` | The warning-sign rubric: feature ids to evaluate on your side. |
| `fingerprint_image` (local only) | A photo file → face fingerprints, computed on this machine by the [counterlure CLI](https://www.npmjs.com/package/counterlure-cli). |
| `inspect_local_repo` (local only) | A repository folder on disk → a do_not_run / review_first / no_known_traps verdict, read offline before anything is opened, installed or run. Also reads the files that steer an agent (CLAUDE.md, AGENTS.md, .cursorrules, .windsurfrules, .mcp.json, .claude/settings.json, .zed/tasks.json), invisible Unicode Tag text, bidi characters and case-colliding paths (CVE-2024-32002). Nothing is executed or sent. |
| `audit_local_mcp_config` (local only) | The MCP servers configured in Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Gemini CLI, Amazon Q and Zed on this machine, plus a project folder's own .mcp.json → servers launched by npx/uvx/pnpm dlx with no exact version, shell or inline-code launches, plaintext remotes, `@modelcontextprotocol` look-alike scopes, and repo-planted servers. Environment and header values are never read, only their names. `check_registry: true` looks package names up on npm for a single maintainer, a first publish under 14 days ago, a release in the last 3 days, no source repository, or an unregistered name. |
| `scan_smuggled_pretext` (local only) | A message, post or profile text → invisible Unicode Tag text (decoded), bidi and zero-width characters, emoji variation-selector payloads, look-alike domains (punycode, mixed Latin/Cyrillic/Greek, one letter from LinkedIn, Zoom, Calendly, GitHub and others) and phrases matching the warning-sign rubric. Returns `suggested_features` to confirm and pass to `check_message`; the text itself is never sent. |

Resources: `counterlure://rubric/messages`, `counterlure://exchange/patterns`, `counterlure://exchange/iocs`.

## What is sent, and what never is

Only indicators leave the machine: a domain, a profile URL, a wallet, a package name, a hash of a file, rubric feature ids, and face fingerprints (128 numbers, not a photo). Names, emails, phone numbers, message text and photos are never sent. `scan_smuggled_pretext` exists so that an agent can turn message text into feature ids on this machine. The tool schemas don't have fields for them, and the client code drops any field it doesn't know about.

A face fingerprint is made one of two ways:

- **Locally**: `fingerprint_image` (this package), or `counterlure fingerprint photo.jpg --json` in a terminal.
- **In a browser**: the user opens [counterlure.com/fp](https://www.counterlure.com/fp), picks the photo, and pastes back a one-time code. The page computes the fingerprint in the browser; the photo isn't uploaded.

## How shared indicators become answers

A shared indicator changes nobody's answer at first. It waits in quarantine, which looks exactly like "nothing known" to every lookup. It moves on only when three independent installs have reported it on at least two different days. After that a Counterlure reviewer looks at it. A face needs more: two different cover names as well. Only a reviewed, registered indicator produces a warning. Installs earn weight when their reports are confirmed and lose it when they are rejected. New installs count for less during their first week.

The install key this package keeps (`~/.config/counterlure-mcp/install.json`, or `%APPDATA%\counterlure-mcp` on Windows) is random and isn't tied to anyone. The server stores only its hash. Set `COUNTERLURE_MCP_NO_KEY=1` to run without one.

## Environment

| Variable | Default |
|---|---|
| `COUNTERLURE_API` | `https://www.counterlure.com` |
| `COUNTERLURE_CLI` | `counterlure` on `PATH` |
| `COUNTERLURE_MCP_HOME` | the config folder above |
| `COUNTERLURE_MCP_NO_KEY` | unset |

Terms: [counterlure.com/terms#agent-exchange](https://www.counterlure.com/terms#agent-exchange). Licence: Apache-2.0.
