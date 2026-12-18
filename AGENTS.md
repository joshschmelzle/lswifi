# Agent notes

- On macOS, run lswifi from a venv built from the code-signed python.org Python (`/Library/Frameworks/Python.framework/Versions/3.13/bin/python3 -m venv .venv`). macOS hides SSIDs, BSSIDs and information elements from unsigned interpreters, so a scan from any other Python looks redacted and can't be used to verify scan behavior.
- Don't bump the version unless asked. A version change merged to `main` publishes a release.
- No vendor, product, or chipset names in PR text. The test suite checks code, tests, fixture names and commit messages.
- Don't design for rare or future cases nobody asked about. Untrusted input and crash paths are not rare cases.
- If you find a bug unrelated to the changes you're making, mention it briefly and open a new issue to track it. Don't stop to fix it.
- When reviewing, report a finding only when it would materially prevent or mislead a user doing ordinary work with lswifi, such as scanning, reading the decoded output, or parsing `--json`, or when it could cause data loss, a security hole, or a crash. Write the scenario first: the task, the normal steps, and what the user loses. If you can't write a concrete scenario, drop the finding.
- Label each finding with one word: Blocker (fix it in this change), Follow-up (file an issue, leave the code alone), or Drop (don't report it). A rare data-loss, security, or crash bug is always a Blocker.
- A change to `tests/contracts/json_keys.json` that the PR body does not name counts as user impact. Don't report style, naming, or docs. A review with no comments is fine.
