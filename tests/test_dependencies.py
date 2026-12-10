import ast
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).parent.parent
PACKAGE = ROOT / "lswifi"
MACOS_BINDINGS = {"CoreWLAN", "CoreLocation", "Foundation", "objc"}
MACOS_MODULES = {"macos.py", "macos_events.py", "macos_location.py"}
MACOS_MARKER = 'sys_platform == "darwin"'


def _imported_roots(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            yield node.lineno, node.module.split(".")[0]


def _allowed(path, root):
    if root in sys.stdlib_module_names or root == "lswifi":
        return True
    return path.name in MACOS_MODULES and root in MACOS_BINDINGS


def test_package_imports_only_stdlib():
    third_party = [
        f"{path.relative_to(ROOT)}:{line} imports {root}"
        for path in sorted(PACKAGE.rglob("*.py"))
        for line, root in _imported_roots(path)
        if not _allowed(path, root)
    ]
    assert not third_party, (
        "lswifi runs on the Python standard library. The one exception is the "
        "PyObjC CoreWLAN and CoreLocation bindings in the macOS backend modules.\n"
        + "\n".join(third_party)
    )


def test_runtime_dependencies_are_macos_only():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    unmarked = [dep for dep in project["dependencies"] if MACOS_MARKER not in dep]
    assert not unmarked, (
        f"Windows and Linux installs stay stdlib-only; {unmarked} lacks the "
        f"'{MACOS_MARKER}' marker."
    )
