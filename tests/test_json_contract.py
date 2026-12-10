import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from lswifi import app
from lswifi.backends.base import BssRecord
from lswifi.elements import WirelessNetworkBss
from lswifi.watchjson import COMMON_KEYS
from tests.test_backends import ARUBA, Session, parse

ROOT = Path(__file__).parent
CONTRACT_PATH = ROOT / "contracts" / "json_keys.json"
PCAPS = sorted(
    path
    for folder in ("caps", "ap-names")
    for path in (ROOT / folder).iterdir()
    if path.suffix in (".pcap", ".pcapng")
)
BREAKING_CHANGE_STEPS = (
    "A --json key or event was renamed, removed or retyped. Third-party tools parse "
    "this output. If the change is intended: update tests/contracts/json_keys.json, "
    "name the old and new form in the PR body and in the HISTORY.md entry, and ship "
    "the change in a minor version bump."
)


def _type_name(value):
    if value is None:
        return "null"
    return {bool: "bool", int: "number", float: "number", str: "string"}.get(
        type(value), type(value).__name__
    )


def _record_types(rows):
    types: dict[str, set[str]] = {}
    for row in rows:
        for key, value in row.items():
            types.setdefault(key, set()).add(_type_name(value))
    return types


def _json_lines(stdout):
    return [line for line in stdout.splitlines() if line.startswith("[")]


def _decode_rows(work_dir):
    rows = []
    for pcap in PCAPS:
        completed = subprocess.run(
            [sys.executable, "-m", "lswifi", "-decode", str(pcap), "--json"],
            capture_output=True,
            text=True,
            cwd=work_dir,
            env={**os.environ, "PYTHONPATH": str(ROOT.parent)},
            check=True,
        )
        for line in _json_lines(completed.stdout):
            document = json.loads(line)
            assert isinstance(document, list), f"{pcap.name}: top level is not a list"
            rows.extend(document)
    return rows


def _scan_file_document(tmp_path):
    path = tmp_path / "scan.json"
    args = parse(["-all", "--json", str(path)])
    session = Session([WirelessNetworkBss(BssRecord(**ARUBA, ie_source="beacon"))])
    session.last_scan_time_iso = "2026-01-01T00:00:00.000+00:00"
    app.lswifi().parse_bss_list(session, app.ApNames.OFF, "", str(path), args)
    return json.loads(path.read_text())


def current_contract(tmp_path):
    scan_document = _scan_file_document(tmp_path)
    return {
        "decode_row": {
            key: sorted(names)
            for key, names in _record_types(_decode_rows(tmp_path)).items()
        },
        "scan_file_top_level": sorted(scan_document),
        "scan_file_row": {
            key: sorted(names)
            for key, names in _record_types(scan_document["scan_data"]).items()
        },
        "watchevents_common_keys": list(COMMON_KEYS),
    }


def _missing_or_retyped(expected, actual):
    problems = []
    for key, types in expected.items():
        if key not in actual:
            if "absent" not in types:
                problems.append(f"{key}: removed")
        elif not set(actual[key]) <= set(types):
            problems.append(f"{key}: {types} -> {actual[key]}")
    return problems


def test_json_keys_match_contract(contract_now):
    expected = json.loads(CONTRACT_PATH.read_text())
    actual = contract_now

    problems = []
    for section in ("decode_row", "scan_file_row"):
        problems += [
            f"{section}.{p}"
            for p in _missing_or_retyped(expected[section], actual[section])
        ]
    if actual["scan_file_top_level"] != expected["scan_file_top_level"]:
        problems.append(
            f"scan_file_top_level: {expected['scan_file_top_level']} -> "
            f"{actual['scan_file_top_level']}"
        )
    kept = actual["watchevents_common_keys"][: len(expected["watchevents_common_keys"])]
    if kept != expected["watchevents_common_keys"]:
        problems.append(
            f"watchevents_common_keys: {expected['watchevents_common_keys']} -> "
            f"{actual['watchevents_common_keys']}"
        )

    assert not problems, BREAKING_CHANGE_STEPS + "\n" + "\n".join(problems)


@pytest.fixture(scope="module")
def contract_now(tmp_path_factory):
    return current_contract(tmp_path_factory.mktemp("contract"))


@pytest.mark.parametrize("section", ["decode_row", "scan_file_row"])
def test_contract_lists_every_key(contract_now, section):
    expected = json.loads(CONTRACT_PATH.read_text())
    new_keys = sorted(set(contract_now[section]) - set(expected[section]))
    assert not new_keys, (
        f"New {section} keys {new_keys}: adding keys is safe. Add them to "
        "tests/contracts/json_keys.json."
    )
