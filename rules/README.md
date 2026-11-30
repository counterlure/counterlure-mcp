# Agent safety rules

Drop-in rules that tell a coding agent to check with Counterlure before it clones a take-home repo from a recruiter, replies to an unverified contact, or waves off a CVE. They need the MCP server connected (see the main README); without it the agent is told to say the contact or repo is unverified.

Copy the folder for your tool into the root of your project (or your home config):

| Tool | Copy | Lands at |
| --- | --- | --- |
| Claude Code (skill) | `claude-code/.claude/` | `.claude/skills/counterlure-check/SKILL.md` |
| Claude Code (always on) | `claude-code/CLAUDE.md` | append to your `CLAUDE.md` |
| Cursor | `cursor/.cursor/` | `.cursor/rules/counterlure.mdc` |
| Windsurf | `windsurf/.windsurf/` | `.windsurf/rules/counterlure.md` |
| GitHub Copilot | `copilot/.github/` | append to `.github/copilot-instructions.md` |
| Codex, Jules, Amp and other AGENTS.md readers | `agents-md/AGENTS.md` | append to your `AGENTS.md` |

All six say the same thing. Edit the shared text once in your copy if you want it stricter, for example to block `npm install` in any repo from outside your org.
