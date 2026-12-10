import shutil
import subprocess
from pathlib import Path

import pytest


def wireless_interfaces(wlanapi):
    """Return wireless interfaces, or skip when the WLAN service is unavailable.

    Hosted Windows runners load wlanapi.dll, but WLAN AutoConfig is often
    stopped, so WlanOpenHandle fails before a scan can start.
    """
    try:
        return wlanapi.WLAN.get_wireless_interfaces()
    except Exception as exc:
        pytest.skip(f"WLAN service unavailable: {exc}")


def run_git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=root, capture_output=True, text=True, check=False
    )


def require_git_checkout(root: Path) -> None:
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    toplevel = run_git(root, "rev-parse", "--show-toplevel")
    if (
        toplevel.returncode != 0
        or Path(toplevel.stdout.strip()).resolve() != root.resolve()
    ):
        pytest.skip(f"{root} is not a git checkout, for example an unpacked sdist")


def branch_base(root: Path) -> str:
    require_git_checkout(root)
    shallow = run_git(root, "rev-parse", "--is-shallow-repository")
    if shallow.stdout.strip() == "true":
        pytest.skip(
            "shallow clone, run git fetch --unshallow to compare with origin/main"
        )
    base = run_git(root, "merge-base", "HEAD", "origin/main")
    if base.returncode != 0:
        pytest.skip("origin/main is not available, run git fetch origin main")
    return base.stdout.strip()
