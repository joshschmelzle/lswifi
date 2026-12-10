import contextlib
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
BASELINE_PATH = Path(__file__).parent / "contracts" / "vendor_names_baseline.json"
CHECKED_TREES = ("lswifi", "tests")
VENDOR_NAME_DIGESTS = frozenset(
    {
        "08e2207d9765",
        "17840323ea59",
        "1be463f912c9",
        "23ee73604094",
        "25aec3597b11",
        "2fcc9256ec11",
        "3530139612ca",
        "35ab2b8fa9e0",
        "373ac021a2c0",
        "3b75b3d1a0e3",
        "55f83af98ca9",
        "5d7f056e9310",
        "676cb75018ed",
        "69a56cdf2ee4",
        "6e3551b92f29",
        "7ae9124bce80",
        "87358859430d",
        "8e62f45fc6ee",
        "9054966f3df0",
        "96eebba49dbb",
        "af69032f4a93",
        "b14895ea4707",
        "b81c8201acfc",
        "c7ce67c76457",
        "d5ba5dbdf6f9",
        "d7aba0f660c4",
        "da2f417984df",
        "db041e4c61cf",
        "de09c12648bc",
        "e24d458051bb",
        "e383b7c53698",
        "e73b79a0b10f",
        "f0ece703585e",
        "f31639a23c74",
        "feed58daa315",
    }
)
WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
RULE = (
    "No vendor, product, or chipset names in code, tests, fixture names, or commit "
    "messages. Platform and OS names are fine."
)


def digest(word):
    return hashlib.sha256(word.encode()).hexdigest()[:12]


def vendor_names_in(text):
    words = [word.lower() for word in WORD.findall(text)]
    candidates = words + [a + b for a, b in zip(words, words[1:], strict=False)]
    return Counter(word for word in candidates if digest(word) in VENDOR_NAME_DIGESTS)


def _git(*args):
    return subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, check=False
    )


def _tracked_files():
    listing = _git("ls-files", "-z", *CHECKED_TREES)
    if listing.returncode != 0:
        pytest.skip("not a git checkout")
    return [ROOT / name for name in listing.stdout.split("\0") if name]


def current_counts():
    counts: dict[str, dict[str, int]] = {}
    for path in _tracked_files():
        relative = path.relative_to(ROOT).as_posix()
        if relative == BASELINE_PATH.relative_to(ROOT).as_posix():
            continue
        found = vendor_names_in(relative)
        with contextlib.suppress(UnicodeDecodeError, FileNotFoundError):
            found += vendor_names_in(path.read_text(encoding="utf-8"))
        if found:
            counts[relative] = {digest(name): n for name, n in sorted(found.items())}
    return counts


def test_no_new_vendor_names_in_tree():
    baseline = json.loads(BASELINE_PATH.read_text())
    added = [
        f"{path}: {count - baseline.get(path, {}).get(key, 0)} more"
        for path, found in current_counts().items()
        for key, count in found.items()
        if count > baseline.get(path, {}).get(key, 0)
    ]
    assert not added, (
        f"{RULE} Rename the code, test or fixture. When decoded output must show a "
        "vendor name that the OUI table already holds, read the name from "
        "lswifi.constants instead of writing the name again.\n" + "\n".join(added)
    )


def test_no_vendor_names_in_branch_commit_messages():
    base = _git("merge-base", "HEAD", "origin/main")
    if base.returncode != 0:
        pytest.skip("origin/main is not available")
    log = _git("log", "--format=%h%x01%B%x00", f"{base.stdout.strip()}..HEAD")
    commits = [entry.strip().split("\x01", 1) for entry in log.stdout.split("\0")]
    offending = [
        f"{sha}: {sorted(vendor_names_in(message))}"
        for sha, message in (commit for commit in commits if len(commit) == 2)
        if vendor_names_in(message)
    ]
    assert not offending, f"{RULE}\n" + "\n".join(offending)


if __name__ == "__main__":
    for name in sys.argv[1:]:
        print(digest(name.lower().replace("-", "")))
