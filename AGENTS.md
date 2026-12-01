# Agent notes

- `--json` output, including `--watchevents --json`, is parsed by third-party tools. Adding keys or events is safe at any time. A change that renames, removes, or retypes a key or event, or that changes the top-level shape, is allowed when it improves the output. Call it out in the PR body with the old and new form. The release that ships it bumps the minor version, and its `HISTORY.md` entry names the old and new form.
- No vendor, product, or chipset names in code, tests, new fixture names, commit messages, or PR text. Platform and OS names are fine.
- No unnecessary code comments.
- Run the full pytest suite and mypy before pushing.
- On macOS, run lswifi from a venv built from the code-signed python.org Python (`/Library/Frameworks/Python.framework/Versions/3.13/bin/python3 -m venv .venv`). macOS hides SSIDs, BSSIDs and information elements from unsigned interpreters, so a scan from any other Python looks redacted and can't be used to verify scan behavior.
- Don't bump the version unless asked. A version change merged to `main` publishes a release.
- Don't design for rare or future cases nobody asked about. Untrusted input and crash paths are not rare cases.
- When reviewing, report a finding only when it would materially prevent or mislead a user doing ordinary work with lswifi, such as scanning, reading the decoded output, or parsing `--json`, or when it could cause data loss, a security hole, or a crash. Write the scenario first: the task, the normal steps, and what the user loses. If you can't write a concrete scenario, drop the finding.
- After the scenario, label the finding with one word: Blocker (fix it in this change), Follow-up (file an issue, leave the code alone), or Drop (don't report it). A rare data-loss, security, or crash bug never drops below Blocker just because it's rare.
- A change that renames, removes, or retypes a `--json` key without saying so in the PR body counts as user impact.
- Don't report style, naming, docs, or rare future cases nobody asked about. A review with no comments is fine.
