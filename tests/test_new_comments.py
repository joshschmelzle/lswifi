import io
import re
import subprocess
import tokenize
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
CHECKED_TREES = ("lswifi", "tests")
ALLOWED = re.compile(
    r"#\s*(type:|noqa|pragma|fmt:|mypy:|ruff:|-\*-)"
    r"|https?://"
    r"|802\.11[a-z]*(-\d{4})?\s+(clause\s+)?\d+(\.\d+)+",
    re.IGNORECASE,
)
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)


def _git(*args):
    return subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, check=False
    )


def _added_lines(base):
    added: dict[str, set[int]] = {}
    diff = _git("diff", "-U0", base, "--", *CHECKED_TREES)
    path = None
    for line in diff.stdout.splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line != "+++ /dev/null" else None
        elif path and (hunk := HUNK.match(line)):
            start, count = int(hunk.group(1)), int(hunk.group(2) or 1)
            added.setdefault(path, set()).update(range(start, start + count))
    untracked = _git("ls-files", "--others", "--exclude-standard", *CHECKED_TREES)
    for path in untracked.stdout.splitlines():
        added[path] = set(range(1, 1_000_000))
    return {path: lines for path, lines in added.items() if path.endswith(".py")}


def _comments(path):
    source = (ROOT / path).read_text(encoding="utf-8")
    tokens = tokenize.generate_tokens(io.StringIO(source).readline)
    return [
        (tok.start[0], tok.string) for tok in tokens if tok.type == tokenize.COMMENT
    ]


def test_branch_adds_no_explanatory_comments():
    base = _git("merge-base", "HEAD", "origin/main")
    if base.returncode != 0:
        pytest.skip("origin/main is not available")
    new_comments = [
        f"{path}:{line}: {text}"
        for path, lines in _added_lines(base.stdout.strip()).items()
        if (ROOT / path).exists()
        for line, text in _comments(path)
        if line in lines and not ALLOWED.search(text)
    ]
    assert not new_comments, (
        "New code comments must not restate the code or narrate the change. "
        "Rename, extract a function, or add a test instead. Comments with a "
        "source link, an 802.11 clause number, or a tool directive pass.\n"
        + "\n".join(new_comments)
    )
