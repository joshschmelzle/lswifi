#
# lswifi - a CLI-centric Wi-Fi scanning tool for Windows
# Copyright (c) 2025 Josh Schmelzle
# SPDX-License-Identifier: BSD-3-Clause
#  _              _  __ _
# | |_____      _(_)/ _(_)
# | / __\ \ /\ / / | |_| |
# | \__ \\ V  V /| |  _| |
# |_|___/ \_/\_/ |_|_| |_|

"""
lswifi.phy
~~~~~~~~~~

schema definition for phytype
"""

from .out import *

_PHY_RANK = {
    "OFDM": 1,
    "HR-DSSS": 1,
    "ERP": 2,
    "HT": 3,
    "VHT": 4,
    "HE": 5,
    "EHT": 6,
    "UHR": 7,
}


class PHYType:
    """Base class for PHY Type"""

    def __init__(self, phy_name: str | None):
        """
        :param phy_name: PHY name from the OS, e.g. Windows DOT11_PHY_TYPE_DICT
          value "HE (802.11ax)". None when the OS has no such enum; the name is
          then taken from the IEs.
        """
        self.value = phy_name if phy_name is not None else ""
        self.from_os = bool(phy_name)
        self.header = Header("PHY")
        self.subheader = SubHeader(".11")

    def promote(self, name: str) -> None:
        """Record name when it outranks the PHY already stored."""
        if _PHY_RANK.get(name, 0) > _PHY_RANK.get(self.value, 0):
            self.value = name

    def out(self):
        return OUT_TUPLE(self.__str__(), self.header, self.subheader)

    def __str__(self):
        return str(self.amendment)

    @property
    def generation(self):
        """Get the WFA Generation"""
        return self.get_wfa_generation()

    @property
    def amendment(self):
        """Get the 802.11 amendment"""
        return self.get_amendment()

    @property
    def name(self):
        """Get the current name"""
        return self.value

    @name.setter
    def name(self, value):
        self.value = value

    def get_amendment(self):
        if self.value == "UHR":
            return "bn"
        if self.value == "EHT":
            return "be"
        if self.value == "HE":
            return "ax"
        if self.value == "VHT":
            return "ac"
        if self.value == "HT":
            return "n"
        if self.value == "ERP":
            return "g"
        if self.value.replace("-", "") == "HRDSSS":
            return "b"
        if self.value == "OFDM":
            return "a"
        return ""

    def get_wfa_generation(self):
        """
        https://www.wi-fi.org/discover-wi-fi/wi-fi-certified-6
        """
        if self.value == "UHR":
            return "8"
        if self.value == "EHT":
            return "7"
        if self.value == "HE":
            return "6"
        if self.value == "VHT":
            return "5"
        if self.value == "HT":
            return "4"
        if self.value == "ERP":
            return "3"
        if self.value.replace("-", "") == "HRDSSS":
            return "2"
        if self.value == "OFDM":
            return "1"
        return "-"

    def __repr__(self):
        return self.value
