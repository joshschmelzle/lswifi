lswifi docs
===========

Scanning and decoding docs for lswifi. Basic usage lives in the [README](../README.md#usage).

Platform notes
--------------

- [MACOS.md](MACOS.md): CoreWLAN scanning, the Location Services grant and its states, known limitations, the macOS --watchevents event list.
- [LINUX.md](LINUX.md): nl80211 scanning, root and cached-scan behavior, known limitations, the Linux --watchevents event list.

Reference
---------

- [RSSI_STATS.md](RSSI_STATS.md): how --rssi-stats counts samples, computes summaries, and writes --json.
- [TAB_COMPLETION.md](TAB_COMPLETION.md): completion script setup for bash, zsh, fish, and PowerShell.
- [CAPABILITY_LOGIC.md](CAPABILITY_LOGIC.md): the information element and capability rules behind the SECURITY, AUTH, ENCRYPTION, PMF, and amendments columns. The three platforms decode with these rules.
- [KNOWN_ISSUES.md](KNOWN_ISSUES.md): reproducible driver and API bugs with field reports; the entries are Windows-era. Per-platform limitations are in MACOS.md and LINUX.md instead.

Contributing
------------

- [STYLEGUIDE.md](STYLEGUIDE.md): output, dependency, and naming rules for code changes.

Maintainer procedures
---------------------

- [internal/WORKFLOW.md](internal/WORKFLOW.md): dev loop, tox, lint, typing, and the release handoff.
- [internal/PUBLISHING.md](internal/PUBLISHING.md): exe builds, PyPI upload, tagging, releases.

Working notes
-------------

Scratch files kept for project history, not documentation. Some entries predate the Python 3.11 floor and the macOS and Linux backends.

- [internal/TODO.md](internal/TODO.md)
- [internal/IDEAS.md](internal/IDEAS.md)
- [internal/NOTES.md](internal/NOTES.md): radio reference notes, largely unrelated to lswifi code.

Assets
------

- The GIFs and logo PNGs at this level are pinned by exact raw URLs in both readmes; do not move them.
- [assets/](assets/): the 2022 MP4 render sources behind those GIFs, and the ffmpeg recipe that regenerated the GIFs in 2023.
- [known_issues/](known_issues/): evidence screenshot for one KNOWN_ISSUES.md entry.
