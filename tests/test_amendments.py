import pytest

from tests.test_elements import _bss_with_ies

RSN_PSK_CCMP = bytes.fromhex("30140100000fac040100000fac040100000fac02")
WMM_PARAMETER = bytes.fromhex("dd180050f2020101000003a4000027a4000042435e0062322f00")

AMENDMENT_TRIGGERS = [
    ("d", "Country", bytes.fromhex("070655532001 0b1e".replace(" ", ""))),
    ("e", "WMM parameter vendor element", WMM_PARAMETER),
    ("h", "Power Constraint", bytes([32, 1, 3])),
    ("h", "TPC Report", bytes([35, 2, 17, 0])),
    ("h", "Quiet", bytes([40, 6, 1, 1, 0, 0, 0, 0])),
    ("i", "RSN", RSN_PSK_CCMP + b"\x00\x00"),
    ("k", "RM Enabled Capabilities", bytes([70, 5, 0x72, 0, 0, 0, 0])),
    ("r", "Mobility Domain", bytes([54, 3, 0x34, 0x12, 0x01])),
    ("s", "Mesh Configuration", bytes([113, 7, 1, 1, 1, 1, 1, 0, 0])),
    ("u", "Interworking", bytes([107, 1, 0x10])),
    ("v", "Extended Capabilities BSS Transition bit", bytes([127, 3, 0, 0, 0x08])),
    ("w", "RSN with MFPC", RSN_PSK_CCMP + b"\x80\x00"),
]


@pytest.mark.parametrize(
    "letter, element, ies",
    AMENDMENT_TRIGGERS,
    ids=[f"{letter}-{element}" for letter, element, _ in AMENDMENT_TRIGGERS],
)
def test_element_sets_amendment(letter, element, ies):
    assert letter in _bss_with_ies(b"amendment", ies).amendments


@pytest.mark.parametrize(
    "letter, ies",
    [
        ("e", bytes([11, 5, 1, 0, 0x10, 0, 0])),
        ("v", bytes([127, 3, 0, 0, 0x00])),
        ("w", RSN_PSK_CCMP + b"\x00\x00"),
    ],
    ids=["e-not-from-BSS-Load", "v-needs-BSS-Transition", "w-needs-MFPC-or-MFPR"],
)
def test_element_alone_does_not_set_amendment(letter, ies):
    assert letter not in _bss_with_ies(b"amendment", ies).amendments
