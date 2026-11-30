# Security policy

## Supported versions

Only the latest release on npm (`counterlure-mcp`) and the remote server at `https://mcp.counterlure.com/mcp` get security fixes.

## Reporting a vulnerability

Please don't open a public issue. Email **overwatch@counterlure.com** with:

- what you found and where (package version, tool name, or endpoint);
- steps to reproduce, or a proof of concept;
- what an attacker could do with it.

We reply within 3 business days and keep you updated until it's fixed. Credit is given in the release notes unless you'd rather stay anonymous.

## In scope

- The npm package: tool handlers, the install key, local face fingerprinting.
- The remote MCP and A2A endpoints at `mcp.counterlure.com`.
- Any way to make the server accept a name, email, phone number, message text or photo, or to read another install's reports.
- Ways to push an indicator past quarantine without independent reports and review.

## Out of scope

- Volumetric denial of service, and rate-limit tuning.
- Reports from automated scanners without a demonstrated impact.
- `no_known_signal` answers for real scams: that is a missing report, not a vulnerability. Use the false-negative issue form instead.
