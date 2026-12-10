import subprocess
import sys

import pytest

from lswifi.helpers import uptime_available
from tests.test_json_contract import PCAPS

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
UPTIME_COLUMNS = ["AP", "UPTIME"] if uptime_available() else []
MAX_WIDTH = 152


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
    assert header == DEFAULT_COLUMNS + UPTIME_COLUMNS, (
        "Every default column must hold a value for every BSS, so a column that "
        "only some networks fill (QBSS load, for example) stays behind a flag. "
        "Change DEFAULT_COLUMNS only on purpose."
    )


@pytest.mark.parametrize("pcap", PCAPS, ids=[pcap.name for pcap in PCAPS])
def test_default_output_fits_without_wrapping(pcap, tmp_path):
    wide = [line for line in _table(pcap, tmp_path) if len(line) > MAX_WIDTH]
    assert not wide, (
        f"Default output must stay within {MAX_WIDTH} columns, the widest default "
        f"line on Windows today:\n" + "\n".join(wide)
    )
