# Contributing

Thanks for helping. Bug reports, wrong answers and tool-design feedback are all welcome.

## Issues

- **Bug:** something crashed or returned an error. Use the bug form.
- **Wrong answer:** a lookup flagged something legitimate, or missed a known scam. Use the wrong-answer form. Share indicators only (a domain, handle, repo URL or file hash): never names, emails, phone numbers, message text or photos.
- **Security:** don't open an issue. See [SECURITY.md](SECURITY.md).

## Pull requests

1. Fork, branch from `main`, and keep each PR to one change.
2. `npm test` must pass. CI runs the same on Node 22 and 24.
3. Don't add tool fields that can carry personal data. The schemas take indicators only, and that is a design rule, not an oversight.
4. Describe what changed and why in the PR. Note any change to a tool's name, inputs or output shape, because clients depend on them.

## Releases

Each version published to npm gets a matching `vX.Y.Z` tag and GitHub release, with `package.json`, `server.json` and the release notes in step.

## Conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).
