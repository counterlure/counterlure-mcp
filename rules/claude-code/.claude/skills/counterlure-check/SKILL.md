---
name: counterlure-check
description: Use before cloning, installing or running a repo from a recruiter, take-home test or new contact, before replying to an unverified recruiter or investor, and when triaging a CVE. Checks indicators against Counterlure over MCP.
---

# Counterlure check

## When to check with Counterlure

Before you do any of these, call the Counterlure MCP server (`https://mcp.counterlure.com/mcp`, no key):

- **Clone, install or run an unfamiliar repo** that came from a recruiter, a "take-home test", a client or a new contact: call `inspect_interview_repo` (static scan; it never runs code) and `check_repo`. Do not run `npm install`, `pip install`, `make`, VS Code tasks or any script in it until the user has seen the result.
- **Reply to, or open links from, an unverified recruiter, investor, journalist or partner**: call `check_job_offer` or `check_contact` with their domain, profile URL or handle, and `inspect_contact_domain` for a domain you have not seen before.
- **A CVE comes up in a dependency update or advisory**: call `check_cve_weaponization` before deciding it can wait.

## Rules

- Send indicators only: domains, profile URLs, handles, wallets, package names, repo URLs, file SHA-256s. Never send names, emails, phone numbers, message text or photos. The server refuses them anyway.
- `no_known_signal` means nothing has been reported. It is not a clearance. Still apply the repo scan result and normal caution.
- Never call `report_indicators` without the user saying yes to sharing.
- If the server is unreachable, say so and treat the repo or contact as unverified. Do not proceed silently.

