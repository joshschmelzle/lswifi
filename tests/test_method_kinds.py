import ast
from pathlib import Path

import pytest

import lswifi

PACKAGE = Path(lswifi.__file__).parent


def _undecorated_selfless_methods(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for cls in (node for node in tree.body if isinstance(node, ast.ClassDef)):
        for method in cls.body:
            if not isinstance(method, ast.FunctionDef):
                continue
            positional = method.args.posonlyargs + method.args.args
            first = positional[0].arg if positional else None
            decorators = {getattr(d, "id", None) for d in method.decorator_list}
            if first not in ("self", "cls") and not decorators & {
                "staticmethod",
                "classmethod",
            }:
                yield f"{path.name}:{method.lineno} {cls.name}.{method.name}"


@pytest.mark.parametrize("path", sorted(PACKAGE.rglob("*.py")), ids=lambda p: p.name)
def test_methods_without_self_are_staticmethods(path):
    undecorated = list(_undecorated_selfless_methods(path))
    assert not undecorated, (
        "A method whose first parameter is not self or cls needs @staticmethod:\n"
        + "\n".join(undecorated)
    )
