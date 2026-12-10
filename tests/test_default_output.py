import subprocess
import sys

import pytest

from tests.test_json_contract import PCAPS, ROOT

DEFAULT_COLUMNS = [
    "SSID",
    "BSSID",
    "RSSI",
    "PHY",
    "CHANNEL",
    "FREQ.",
    "SS",
    "AMENDMENTS",
    "SECURITY",
    "AUTH",
    "ENCRYPTION",
    "PMF",
]
MAX_WIDTH = 140


def _table(pcap, work_dir):
    completed = subprocess.run(
        [sys.executable, "-m", "lswifi", "-decode", str(pcap)],
        capture_output=True,
        text=True,
        cwd=work_dir,
        check=True,
    )
    lines = completed.stdout.splitlines()
    if len(lines) < 2:
        pytest.skip(f"{pcap.name} has no beacon to show")
    return lines


@pytest.mark.parametrize("pcap", PCAPS, ids=[pcap.name for pcap in PCAPS])
def test_default_columns(pcap, tmp_path):
    header = _table(pcap, tmp_path)[1].split()
    assert header == DEFAULT_COLUMNS, (
        "Every default column must hold a value for every BSS, so a column that "
        "only some networks fill (QBSS load, for example) stays behind a flag. "
        "Change DEFAULT_COLUMNS only on purpose."
    )


@pytest.mark.parametrize("pcap", PCAPS, ids=[pcap.name for pcap in PCAPS])
def test_default_output_fits_without_wrapping(pcap, tmp_path):
    wide = [line for line in _table(pcap, tmp_path) if len(line) > MAX_WIDTH]
    assert not wide, (
        f"Default output must fit {MAX_WIDTH} columns, a 1080p screen at 150% "
        f"scaling, without wrapping:\n" + "\n".join(wide)
    )
