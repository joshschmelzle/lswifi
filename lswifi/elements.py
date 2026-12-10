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
lswifi.elements
~~~~~~~~~~~~~~~

code used to parse 802.11 information elements from a scan result or capture
"""

import logging
import math
import os
import struct
import sys
from collections import namedtuple
from dataclasses import dataclass
from datetime import timedelta
from struct import unpack_from

from lswifi.backends.base import BssRecord
from lswifi.constants import *
from lswifi.constants import (
    _40MHZ_CHANNEL_LIST,
    _80MHZ_CHANNEL_LIST,
    _160MHZ_CHANNEL_LIST,
)
from lswifi.helpers import *
from lswifi.helpers import is_six_band
from lswifi.schemas.auth import Auth
from lswifi.schemas.band import *
from lswifi.schemas.beacon import *
from lswifi.schemas.bssid import *
from lswifi.schemas.capabilities import *
from lswifi.schemas.channel import *
from lswifi.schemas.encryption import Encryption
from lswifi.schemas.modes import *
from lswifi.schemas.out import *
from lswifi.schemas.phy import *
from lswifi.schemas.pmf import *
from lswifi.schemas.rates import *
from lswifi.schemas.rnr import *
from lswifi.schemas.security import *
from lswifi.schemas.security import SecurityGeneration
from lswifi.schemas.signalquality import *

DOT11_SSID_MAX_LENGTH = 32


class InformationElement:
    """Data class for an 802.11 Information Element"""

    def __init__(self, eid, name, length, decoded, body, pbody):
        self.eid = eid
        self.name = name
        self.length = length
        self.decoded = decoded
        self.body = body
        self.pbody = pbody

    def __str__(self):
        return f"Element ID: {self.eid}\nName: {self.name}\nLength: {self.length}\nDecoded: {self.decoded}\nBody: {self.body}\nPretty Body: {self.pbody}"


def iter_elements(buffer):
    """Yield (element id, length, body) for each element in an IE TLV chain.

    A trailing byte with no length after it is ignored. A truncated last
    element is yielded with the body bytes that are there, unless there are
    none.
    """
    data = bytes(buffer)
    offset = 0
    while offset + 2 <= len(data):
        element_id, length = data[offset], data[offset + 1]
        body = data[offset + 2 : offset + 2 + length]
        if length and not body:
            return
        yield element_id, length, body
        offset += 2 + length


class WirelessNetworkBss:
    def __init__(
        self,
        bss: BssRecord,
        is_byte_input_file=False,
        is_bytes_arg=False,
        is_pcap=False,
        pcap_ies=None,
    ):
        """
        :param bss: platform-neutral scan record from a backend or a capture
        :param is_byte_input_file: decoding a .bss file; there are no IEs
        :param is_bytes_arg: only keep the raw bytes, do not decode IEs
        :param is_pcap: decoding a capture
        :param pcap_ies: IE buffer to decode instead of bss.ies (captures)
        """
        # init values before parsing IEs
        self.log = logging.getLogger(__name__)
        self.is_byte_file = is_byte_input_file
        try:
            _ssid = bss.ssid[:DOT11_SSID_MAX_LENGTH].decode("utf-8")
        except UnicodeDecodeError:
            _ssid = bss.ssid[:DOT11_SSID_MAX_LENGTH].decode("latin-1")
        try:
            # print("LEN: {}, SSID: {}".format(len(_ssid), _ssid))
            self.ssid = OutObject(
                value=_ssid,
                header="SSID",
                align=Alignment.RIGHT,
                subheader="[Network Name]",
            )
            self.channel_number = ChannelNumber(bss.frequency_mhz)
            self.channel_frequency = OutObject(
                value=f"{bss.frequency_mhz}",
                header="FREQ.",
                subheader="[GHz]",
            )
            self.bssid = BSSID(
                bss.bssid, bss.connected, header="BSSID", subheader="[MAC Address]"
            )
            self.phy_id = bss.phy_id
            self.bss_type = OutObject(value=bss.bss_type, header="TYPE")
            self.phy_type = PHYType(bss.phy_name)
            self.rssi = OutObject(value=bss.rssi_dbm, header="RSSI", subheader="dBm")
            self.signal_quality = SignalQuality(value=bss.link_quality, header="QUAL")
            self.has_country_code = bss.in_reg_domain
            self.timestamp = bss.tsf
            self.host_timestamp = bss.host_timestamp
            self.last_seen = bss.last_seen
            self.uptime = OutObject(
                value=self.convert_timestamp_to_uptime(self.timestamp),
                header="AP UPTIME",
                subheader="[approx.]",
            )
            self.beacon_period = bss.beacon_interval_tu
            self.beacon_interval = BeaconInterval(
                value=bss.beacon_interval_tu, header="BEACON", subheader="[ms]"
            )
            self.channel_number_marked = ChannelNumber(bss.frequency_mhz)
            self.channel_frequency = OutObject(
                value=f"{bss.frequency_mhz}",  # initially unit is MHz but converted to GHz after IEs are parsed below
                header="FREQ.",
                subheader="[GHz]",
            )
            # self.is_5ghz is used because sometime 2.4 GHz networks include VHT IEs
            self.is_5ghz = is_five_band(int(self.channel_frequency.value) / 1000)

            # the OS-reported width only fills in when there are no IEs to parse
            self.channel_width = OutObject(
                value=(bss.channel_width_mhz if not bss.ies else None) or 20,
                header="WIDTH",
                subheader="[MHz]",
            )
            if bss.rate_set is not None:
                self.wlanrateset = Rates(bss.rate_set)
            else:
                self.wlanrateset = Rates.from_ies(bss.ies)
            self.ie_rates = OutObject(
                header="SUPPORTED RATES",
                align=Alignment.CENTER,
                subheader="(B): basic rates [Mbit/s]",
            )
            self.transmit_power = OutObject(
                header="TPC",
                subheader="dBm",
            )
            self.capabilities = Capabilities(bss.capability)
            self.ie_size = len(bss.ies)
            self.country_code = OutObject(value="--", header="CC", subheader="A2")
            self.apname = OutObject(header="AP NAME")
            self.security = Security(self.capabilities)
            self.auth = Auth(self.capabilities)
            self.encryption = Encryption()
            self.security_generation = SecurityGeneration()
            self.pmf = PMF()
            self.spatial_streams = OutObject(value=1, header="SS", subheader="#")
            self.stations = OutObject(header="QBSS", subheader="STA")
            self.utilization = OutObject(header="QBSS", subheader="CU")
            self.ie_numbers = OutList(header="IEs")
            self.exie_numbers = OutList(header="EXT IEs")
            self.amendments = OutList(header="AMENDMENTS", subheader="[802.11]")
            self.modes = Modes(header="MODES")
            # backend-native record bytes for -bytes / -exportraw; IEs otherwise
            self.bssbytes = bss.raw if bss.raw is not None else bytes(bss.ies)
            self.bsscolor = OutList(header="BSS", subheader="COLOR")
            self.channel_marking = ""
            self.channel_list = self.channel_number.value
            self.dtim = OutObject(header="DTIM")
            self.voice_acm = OutObject(header="AC_VO")
            self.video_acm = OutObject(header="AC_VI")
            self.besteffort_acm = OutObject(header="AC_BE")
            self.background_acm = OutObject(header="AC_BK")
            self.has_rnr = False
            self.rnrs: list = []
            if not is_byte_input_file:
                ie_buffer = pcap_ies if is_pcap else bss.ies
                self.iesbytes = bytearray(ie_buffer)

                # if we're going to print out bytes we don't want to process yet as we could have a malformed IE that needs to be decoded and handled correctly
                if not is_bytes_arg:
                    self.information_elements = (
                        WirelessNetworkBss.process_information_elements(
                            self, ie_buffer=ie_buffer
                        )
                    )
                    self._derive_phy_from_ies()
                    self.security_generation.resolve(
                        self.capabilities.ci.bits.PRIVACY == 1,
                        is_six_band(self.channel_frequency.value),
                    )

                    ##########################################
                    # Do stuff now that IEs have been parsed #
                    ##########################################

                    # convert channel frequency unit from MHz to GHz
                    # 2412 to 2.412
                    # 5825 to 5.825
                    # 6855 to 6.855
                    self.channel_frequency.value = (
                        f"{int(self.channel_frequency.value) / 1000:.3f}"
                    )

                    # if self.dtim.value:
                    #    print(f"dtim {self.dtim.value} present for {self.bssid}")
                    # else:
                    #    print(f"dtim not present for {self.bssid}")
                    self.ie_rates.value = self.parse_rates(self.ie_rates)
                    if len(self.channel_number_marked) == 1:
                        self.channel_number_marked.value = (
                            f"  {self.channel_number_marked}"
                        )
                    if len(self.channel_number_marked) == 2:
                        self.channel_number_marked.value = (
                            f" {self.channel_number_marked}"
                        )

                    self.channel_number_marked.value = f"{self.channel_number}@{self.channel_width}{self.channel_marking}"

            self.band = Band(self.channel_frequency.value)
        except Exception:
            if self.bssid:
                self.log.error(
                    f"Caught unexpected error while parsing information elements for BSSID {self.bssid} on channel {self.channel_number} ({self.channel_frequency.value})"
                )
            exception_type, exception_object, exception_traceback = sys.exc_info()
            if exception_traceback is not None:
                fname = os.path.split(exception_traceback.tb_frame.f_code.co_filename)[
                    1
                ]
                lineno = exception_traceback.tb_lineno
            else:
                fname, lineno = "unknown", 0
            self.log.error(f"{exception_object} {exception_type} {fname}:{lineno}")
            raise

    @staticmethod
    def convert_timestamp_to_uptime(timestamp) -> str:
        """
        converts timestamp field from the 802.11 beacon or probe response frame to a
        human readable format. This frame is received by the WLAN interface.

        :param timestamp: unix integer representing an uptime timestamp
        :return: human readable uptime string
        """
        timestamp = timedelta(microseconds=timestamp)
        timestamp = timestamp - timedelta(microseconds=timestamp.microseconds)
        return (
            f"{str(timestamp.days).strip().zfill(2)}d "
            f"{str(timestamp).rpartition(',')[2].strip()}"
        )

    # BSS membership selector names for parse_rates filtering
    BSS_MEMBERSHIP_SELECTOR_NAMES = {
        "ht phy",
        "vht phy",
        "glk",
        "epd",
        "sae-h2e",
        "he phy",
        "eht phy",
        "uhr phy",
    }

    @staticmethod
    def _rate_items(text: str) -> list[str]:
        names = sorted(
            WirelessNetworkBss.BSS_MEMBERSHIP_SELECTOR_NAMES,
            key=len,
            reverse=True,
        )
        items: list[str] = []
        remaining = text.strip()
        while remaining:
            lowered = remaining.lower()
            for name in names:
                if lowered.startswith(name) and (
                    len(lowered) == len(name) or lowered[len(name)] == " "
                ):
                    items.append(remaining[: len(name)])
                    remaining = remaining[len(name) :].strip()
                    break
            else:
                token, _, rest = remaining.partition(" ")
                items.append(token)
                remaining = rest.strip()
        return items

    @staticmethod
    def _format_rate_list(decoded: str) -> str:
        return f"{', '.join(WirelessNetworkBss._rate_items(decoded))} Mbit/s"

    @staticmethod
    def parse_rates(ie_rates) -> str:
        """
        takes a list of rates including basic rates, and orders them.
        BSS membership selectors are preserved but not sorted with rates.

        :param ie_rates: list of unordered rates
        :return: str of ordered rates followed by BSS membership selectors
        """
        if len(ie_rates.value) > 0:
            ie_rates.value = ie_rates.value.replace("(b)", "*")
            basics = []
            supported = []
            selectors = []
            for rate in WirelessNetworkBss._rate_items(ie_rates.value):
                rate_lower = rate.lower()
                if rate_lower in WirelessNetworkBss.BSS_MEMBERSHIP_SELECTOR_NAMES:
                    selectors.append(rate)
                elif "*" in rate_lower or "(b)" in rate_lower:
                    rate_clean = rate_lower.replace("*", "").replace("(b)", "")
                    basics.append(
                        float(rate_clean) if "." in rate_clean else int(rate_clean)
                    )
                else:
                    supported.append(
                        float(rate_lower) if "." in rate_lower else int(rate_lower)
                    )
            rates = basics + supported
            rates.sort(key=float)

            rates_out = [str(s) for s in rates]
            basics_out = [str(s) for s in basics]
            for index, value in enumerate(rates_out):
                if value in basics_out:
                    rates_out[index] = f"{value}(B)"
            if selectors:
                rates_out.extend(selectors)
            return " ".join(rates_out)
        return ""

    @staticmethod
    def printoutlist(outlist):
        outstring = ""
        index = 0
        for i in outlist[0]:
            max_len = max(len(str(x)) for x in [y[index] for y in outlist])
            outstring += f"{{{index}:{max_len}}}  "
            index += 1

        for i in outlist:
            print(outstring.format(*tuple(i)))

    def __repr__(self):
        stuff = [
            f"ssid=({self.ssid.value})",
            self.bssid.value,
            f"{self.rssi} dBm",
            self.bss_type.value,
            self.phy_type.amendment,
            self.phy_type.name,
            self.security.value,
            self.country_code.value,
            f"{self.beacon_interval.value}ms",
            self.uptime.value,
        ]
        return ", ".join(x for x in stuff)

    def __str__(self):
        outlist = []
        outlist.append(
            [
                "SSID",
                "BSSID",
                "RSSI",
                "TYPE",
                "AMEND.",
                "PHY",
                "SECURITY",
                "COUNTRY",
                "BEACON",
                "UPTIME",
            ]
        )
        outlist.append(
            [
                self.ssid.value,
                self.bssid.value,
                f"{self.rssi} dBm",
                self.bss_type.value,
                self.phy_type.amendment,
                self.phy_type.name,
                self.security.value,
                self.country_code.value,
                f"{self.beacon_interval.value}ms",
                self.uptime.value,
            ]
        )
        self.printoutlist(outlist)
        print()
        outlist = []  # TODO: revisit
        outlist.append(["CHANNEL", "WIDTH", "FREQ.", "AMENDMENTS", "SS"])
        outlist.append(
            [
                f"[{self.channel_list}]",
                f"{self.channel_width.value} MHz",
                self.channel_frequency.value,
                f"{self.amendments}",
                f"{self.spatial_streams}",
            ]
        )
        self.printoutlist(outlist)

        out = ""
        out += "\n"
        out += f"Capabilities: {self.capabilities.hex}\n"
        out += (
            f".... .... .... ...{self.capabilities.ess} ESS capabilities\n"
            if self.capabilities.ess
            else ""
        )
        out += (
            f".... .... .... ..{self.capabilities.ibss}. IBSS status\n"
            if self.capabilities.ibss
            else ""
        )
        out += (
            f".... .... .... .{self.capabilities.cf_pollable}.. CF pollable\n"
            if self.capabilities.cf_pollable
            else ""
        )
        out += (
            f".... .... .... {self.capabilities.cf_pollable}... CF pollable\n"
            if self.capabilities.cf_pollable
            else ""
        )
        out += (
            f".... .... ...{self.capabilities.privacy} .... Privacy\n"
            if self.capabilities.privacy
            else ""
        )
        out += (
            f".... .... ..{self.capabilities.short_preamble}. .... Short Preamble\n"
            if self.capabilities.short_preamble
            else ""
        )
        out += (
            f".... .... .{self.capabilities.pbcc}.. .... PBCC\n"
            if self.capabilities.pbcc
            else ""
        )
        out += (
            f".... .... {self.capabilities.channel_agility}... .... Channel Agility\n"
            if self.capabilities.channel_agility
            else ""
        )
        out += (
            f".... ...{self.capabilities.spectrum_management} .... .... Spectrum Management\n"
            if self.capabilities.spectrum_management
            else ""
        )
        out += (
            f".... ..{self.capabilities.qos}. .... .... QoS\n"
            if self.capabilities.qos
            else ""
        )
        out += (
            f".... .{self.capabilities.short_slot_time}.. .... .... Short Slot Time\n"
            if self.capabilities.short_slot_time
            else ""
        )
        out += (
            f".... {self.capabilities.automatic_power_save_delivery}... .... .... Automatic Power Save Delievery (APSD) \n"
            if self.capabilities.automatic_power_save_delivery
            else ""
        )
        out += (
            f"...{self.capabilities.radio_measurement} .... .... .... Radio Measurement\n"
            if self.capabilities.radio_measurement
            else ""
        )
        out += (
            f"..{self.capabilities.dsss_ofdm}. .... .... .... DSSS-OFDM\n"
            if self.capabilities.dsss_ofdm
            else ""
        )
        out += (
            f".{self.capabilities.delayed_block_ack}.. .... .... .... Delayed Block Ack\n"
            if self.capabilities.delayed_block_ack
            else ""
        )
        out += (
            f"{self.capabilities.immediate_block_ack}... .... .... .... Immediate Block Ack\n"
            if self.capabilities.immediate_block_ack
            else ""
        )
        out += "\n"
        # out += f"{len(self.ie_numbers.list)} INFORMATION ELEMENTS ({self.ie_size} bytes):\n"
        if not self.is_byte_file:
            eid_len = get_attr_max_len(self.information_elements, "eid")
            length_len = get_attr_max_len(self.information_elements, "length")
            names_len = get_attr_max_len(self.information_elements, "name")
            get_attr_max_len(self.information_elements, "decoded")
            if length_len < len("SIZE"):
                length_len = len("SIZE")
            # pbody_len = get_attr_max_len(self.information_elements, "pbody")
            out += "{0:<{length_len}}  {1:<{eid_len}}  {2:<{names_len}}  {3}\n".format(
                "SIZE",
                "ID",
                f"{len(self.ie_numbers)} ELEMENTS ({self.ie_size} bytes)",
                "DECODED",
                length_len=length_len,
                eid_len=eid_len,
                names_len=names_len,
            )
            for ie in self.information_elements:
                out += (
                    "{0:<{length_len}}  {1:<{eid_len}}  {2:<{names_len}}  {3}\n".format(
                        ie.length,
                        ie.eid,
                        ie.name,
                        ie.decoded,  # ie.pbody and ie.body
                        length_len=length_len,
                        eid_len=eid_len,
                        names_len=names_len,
                    )
                )
            # out += "{0:<{names_len}}  {1}}\n".format(
            #    "INFORMATION ELEMENT",
            #    "DECODED",
            #    names_len=names_len
            # )

            # for ie in self.information_elements:
            #    out += "{0:<{names_len}}  {1}}\n".format(
            #        ie.name,
            #        ie.decoded,
            #        names_len=names_len
            #    )
        return out

    def _append_information_elements(
        self, element_id, element_length, element_data, information_elements
    ):
        # we're working with a new information element
        parsed_ie = WirelessNetworkBss._parse_information_element(
            self, element_id, element_length, element_data
        )
        if parsed_ie.length == 1:
            parsed_ie_length = f"{parsed_ie.length} byte"
        else:
            parsed_ie_length = f"{parsed_ie.length} bytes"
        # handle pretty printing decoded strings
        if parsed_ie:
            decoded_list = parsed_ie.decoded.splitlines()  # split("\n")
            if len(decoded_list) > 1:
                decoded_list_len = len(decoded_list) - 1
                for index, information_element in enumerate(decoded_list):
                    if index == 0:
                        information_elements.append(
                            InformationElement(
                                parsed_ie.eid,
                                parsed_ie.name,
                                parsed_ie.length,
                                information_element,
                                parsed_ie.body,
                                f"{parsed_ie.pbody} ({parsed_ie_length})",
                            )
                        )
                    else:
                        if index == decoded_list_len:
                            information_elements.append(
                                InformationElement(
                                    "", "", "", information_element, "", ""
                                )
                            )
                            # add a blank line
                            information_elements.append(
                                InformationElement("", "", "", "", "", "")
                            )
                        else:
                            information_elements.append(
                                InformationElement(
                                    "", "", "", information_element, "", ""
                                )
                            )
            else:
                information_elements.append(
                    InformationElement(
                        parsed_ie.eid,
                        parsed_ie.name,
                        parsed_ie.length,
                        parsed_ie.decoded,
                        parsed_ie.body,
                        f"{parsed_ie.pbody} ({parsed_ie_length})",
                    )
                )

    def _derive_phy_from_ies(self) -> None:
        """Fill in a PHY the OS did not report, from the highest IE that applies."""
        if self.phy_type.from_os:
            return
        ofdm_rates = {12, 18, 24, 36, 48, 72, 96, 108}
        hrdsss_rates = {2, 4, 11, 22}
        eids = set()
        ext_ids = set()
        rates = set()
        for ie in self.information_elements:
            eid = ie.eid
            if not isinstance(eid, int):
                continue
            eids.add(eid)
            body = ie.body
            if eid == 255 and body:
                ext_ids.add(body[0])
            elif eid in (1, 50) and body:
                for octet in body:
                    value = octet & 0x7F
                    if 0 < value < 120:
                        rates.add(value)
        if 151 in ext_ids:
            name = "UHR"
        elif 106 in ext_ids:
            name = "EHT"
        elif 35 in ext_ids:
            name = "HE"
        elif self.is_5ghz and (191 in eids or 192 in eids):
            name = "VHT"
        elif 45 in eids or 61 in eids:
            name = "HT"
        elif is_two_four_band(self.channel_frequency.value):
            if 42 in eids or (rates & ofdm_rates):
                name = "ERP"
            elif rates and rates <= hrdsss_rates:
                name = "HR-DSSS"
            else:
                return
        elif eids and (
            is_five_band(self.channel_frequency.value)
            or is_six_band(self.channel_frequency.value)
        ):
            name = "OFDM"
        else:
            return
        self.phy_type.promote(name)

    def process_information_elements(self, ie_buffer):
        """
        :param ie_buffer: IE TLV chain as bytes, or a ctypes c_char array
        """
        self.log.debug(f"Processing information elements for BSSID {self.bssid}")
        information_elements = []
        for element_id, element_length, element_data in iter_elements(ie_buffer):
            self.log.debug(
                f"IE {element_id}: length={element_length}, hex={element_data.hex()}"
            )
            self._append_information_elements(
                element_id, element_length, element_data, information_elements
            )
        return information_elements

    @staticmethod
    def decode_bytefile_ies(bytes):
        information_elements = []
        for eid, elength, edata in iter_elements(bytes):
            # self is None: there is no BSS to record parsed fields on
            parsed_ie = WirelessNetworkBss._parse_information_element(
                None, eid, elength, edata
            )
            str_len = f"{parsed_ie.length} bytes"
            for count, item in enumerate(parsed_ie.decoded.split("\n")):
                if count == 0:
                    information_elements.append(
                        InformationElement(
                            parsed_ie.eid,
                            parsed_ie.name,
                            str_len,
                            item,
                            parsed_ie.body,
                            parsed_ie.pbody,
                        )
                    )
                else:
                    information_elements.append(
                        InformationElement("", "", "", item, "", "")
                    )
        return information_elements

    @staticmethod
    def get_eid_name(eid):
        """
        gets and returns name of element based on id
        """
        name = ""
        try:
            name = IE_DICT[eid]
        except KeyError:
            name = "Undecoded"
        return name

    @staticmethod
    def _extension_ie_name(ext_name):
        if isinstance(ext_name, int):
            return f"Extension {ext_name}"
        if not ext_name:
            return WirelessNetworkBss.get_eid_name(255)
        return WirelessNetworkBss.get_eid_name(255) + f": {ext_name}"

    @staticmethod
    def _format_basic_eht_mcs_nss(mcs):
        # IEEE 802.11be: low nibble is Rx NSS, high nibble is Tx NSS. 0 is not supported.
        ranges = ("MCS 0-7", "MCS 8-9", "MCS 10-11", "MCS 12-13")
        lines = [f"Basic EHT-MCS And NSS Set: {format_bytes_as_hex(mcs)}"]
        for label, octet in zip(ranges, mcs, strict=True):
            rx = octet & 0x0F
            tx = (octet & 0xF0) >> 4
            if rx == 0 and tx == 0:
                lines.append(f"  {label}: not supported")
            else:
                rx_text = f"{rx} SS" if rx else "not supported"
                tx_text = f"{tx} SS" if tx else "not supported"
                lines.append(f"  {label}: Rx {rx_text}, Tx {tx_text}")
        return "\n".join(lines)

    def __parse_eht_operation(self, element_data):
        """EHT Operation (ext 106), sized like ieee80211_eht_oper_size_ok().

        The kernel helper applies to the octets after the Element ID Extension:
        1 parameter octet + 4 basic MCS/NSS octets, plus 3 operation-info octets
        when Operation Information Present (0x01) is set, plus a 2-octet
        Disabled Subchannel Bitmap when that bit (0x02) is also set.
        """
        if self is not None:
            self.phy_type.promote("EHT")
            if "be" not in self.modes:
                self.modes.append("be")

        data = bytes(element_data[1:])
        if not data:
            raw = format_bytes_as_hex(element_data)
            if raw:
                return f"truncated (raw {raw})"
            return "truncated extension element"

        params = data[0]
        info_present = bool(params & 0x01)
        bitmap_present = bool(params & 0x02)
        lines = [
            f"EHT Operation Parameters: 0x{params:02x}",
            f"  Operation Information Present: {params & 0x01}",
            f"  Disabled Subchannel Bitmap Present: {(params & 0x02) >> 1}",
            f"  Default PE Duration: {(params & 0x04) >> 2}",
            f"  Group Addressed BU Indication Limit: {(params & 0x08) >> 3}",
            f"  Group Addressed BU Indication Exponent: {(params & 0x30) >> 4}",
        ]
        if params & 0x40:
            lines.append("  MCS 15 Disable: 1 (MCS 15 disabled)")
        else:
            lines.append("  MCS 15 Disable: 0")

        def truncated(rest):
            raw = format_bytes_as_hex(rest)
            if raw:
                return f"truncated (raw {raw})"
            return "truncated"

        if len(data) < 5:
            lines.append(truncated(data[1:]))
            return "\n".join(lines)

        lines.append(WirelessNetworkBss._format_basic_eht_mcs_nss(data[1:5]))
        offset = 5
        if info_present:
            if len(data) < offset + 3:
                lines.append(truncated(data[offset:]))
                return "\n".join(lines)
            control = data[offset]
            ccfs0 = data[offset + 1]
            ccfs1 = data[offset + 2]
            offset += 3
            eht_cbw_value = control & 0x7
            eht_cbw = "20"
            if eht_cbw_value == 1:
                eht_cbw = "40"
            if eht_cbw_value == 2:
                eht_cbw = "80"
            if eht_cbw_value == 3:
                eht_cbw = "160"
            if eht_cbw_value == 4:
                eht_cbw = "320"
            lines.append(
                f"Channel Width: {eht_cbw} MHz, CCFS 0: {ccfs0}, CCFS 1: {ccfs1}"
            )
            if self is not None:
                self.channel_width.value = eht_cbw
            if bitmap_present:
                if len(data) < offset + 2:
                    lines.append(truncated(data[offset:]))
                    return "\n".join(lines)
                bitmap = int.from_bytes(data[offset : offset + 2], "little")
                lines.append(
                    WirelessNetworkBss._format_subchannel_bitmap(
                        "Disabled Subchannel Bitmap", bitmap
                    )
                )
        return "\n".join(lines)

    @staticmethod
    def _format_subchannel_bitmap(label, bitmap):
        punctured = [str(bit) for bit in range(16) if bitmap & (1 << bit)]
        if punctured:
            which = ", ".join(punctured)
            return f"{label}: 0x{bitmap:04x} (punctured 20 MHz subchannels: {which})"
        return f"{label}: 0x{bitmap:04x} (no 20 MHz subchannels punctured)"

    @staticmethod
    def _truncated_text(rest):
        raw = format_bytes_as_hex(rest)
        if raw:
            return f"truncated (raw {raw})"
        return "truncated"

    @staticmethod
    def _eht_nss_line(label, octet):
        # IEEE 802.11be: low nibble is Rx NSS, high nibble is Tx NSS. 0 is not supported.
        rx = octet & 0x0F
        tx = (octet & 0xF0) >> 4
        if rx == 0 and tx == 0:
            return f"  {label}: not supported"
        rx_text = f"{rx} SS" if rx else "not supported"
        tx_text = f"{tx} SS" if tx else "not supported"
        return f"  {label}: Rx {rx_text}, Tx {tx_text}"

    @staticmethod
    def _eht_mcs_nss_groups(he_phy0, eht_phy0, from_ap):
        """Bandwidth groups of the Supported EHT-MCS And NSS Set.

        Same selection as ieee80211_eht_mcs_nss_size(). he_phy0 is HE PHY
        Capabilities Information octet 0: 0x02 (40 MHz in 2.4 GHz) selects
        only the 3-octet <= 80 MHz map; 0x04 and 0x08 add the <= 80 MHz and
        160 MHz maps. eht_phy0 bit 0x02 (320 MHz in 6 GHz) adds the 320 MHz
        map. With none of those bits set, an AP uses the 3-octet map and a
        non-AP STA uses the 4-octet 20 MHz-only map.
        """
        le80 = ("<= 80 MHz", ("MCS 0-9", "MCS 10-11", "MCS 12-13"))
        bw160 = ("160 MHz", ("MCS 0-9", "MCS 10-11", "MCS 12-13"))
        bw320 = ("320 MHz", ("MCS 0-9", "MCS 10-11", "MCS 12-13"))
        only20 = ("20 MHz only", ("MCS 0-7", "MCS 8-9", "MCS 10-11", "MCS 12-13"))
        if he_phy0 & 0x02:
            return (le80,)
        groups = []
        if he_phy0 & 0x04:
            groups.append(le80)
        if he_phy0 & 0x08:
            groups.append(bw160)
        if eht_phy0 & 0x02:
            groups.append(bw320)
        if groups:
            return tuple(groups)
        if from_ap:
            return (le80,)
        return (only20,)

    @staticmethod
    def _format_supported_eht_mcs(mcs, he_phy0, eht_phy0, ppe_present, from_ap):
        """Return decoded MCS/NSS lines and the max NSS, or None if unsized."""
        if he_phy0 is None:
            raw = format_bytes_as_hex(mcs)
            lines = [f"Supported EHT-MCS And NSS Set: {raw}"] if raw else []
            return lines, None
        lines = []
        offset = 0
        short = False
        parsed = bytearray()
        for name, labels in WirelessNetworkBss._eht_mcs_nss_groups(
            he_phy0, eht_phy0, from_ap
        ):
            need = len(labels)
            if offset + need > len(mcs):
                lines.append(WirelessNetworkBss._truncated_text(mcs[offset:]))
                short = True
                break
            chunk = mcs[offset : offset + need]
            offset += need
            parsed.extend(chunk)
            lines.append(
                f"Supported EHT-MCS And NSS Set ({name}): {format_bytes_as_hex(chunk)}"
            )
            for label, octet in zip(labels, chunk, strict=True):
                lines.append(WirelessNetworkBss._eht_nss_line(label, octet))
        max_nss = None
        if parsed:
            max_nss = 0
            for octet in parsed:
                max_nss = max(max_nss, octet & 0x0F, (octet & 0xF0) >> 4)
        if not short:
            tail = mcs[offset:]
            if ppe_present:
                if tail:
                    lines.append(f"PPE Thresholds: {format_bytes_as_hex(tail)}")
                else:
                    lines.append("PPE Thresholds: truncated")
            elif tail:
                lines.append(f"trailing (raw {format_bytes_as_hex(tail)})")
        return lines, max_nss

    def _he_phy_cap0(self):
        """HE PHY Capabilities Information octet 0 from this BSS, if present."""
        ies = getattr(self, "iesbytes", None) if self is not None else None
        if not ies:
            return None
        data = bytes(ies)
        index = 0
        end = len(data)
        while index + 2 <= end:
            eid = data[index]
            length = data[index + 1]
            body = index + 2
            nxt = body + length
            if nxt > end:
                return None
            # Extension id, 6 MAC octets, then PHY octet 0.
            if eid == 255 and length >= 8 and data[body] == 35:
                return data[body + 7]
            index = nxt
        return None

    @staticmethod
    def _eht_stream_text(encoded, active):
        if not active:
            return "reserved"
        return f"{encoded + 1} SS"

    def __parse_eht_capabilities(self, element_data):
        """EHT Capabilities (ext 108).

        Fixed fields are 2 EHT MAC octets and 9 EHT PHY octets (IEEE 802.11be).
        The Supported EHT-MCS And NSS Set that follows is sized with
        ieee80211_eht_mcs_nss_size() from the HE Capabilities PHY octet 0 and
        the 320 MHz in 6 GHz bit. Scan results are AP elements, so the no-width
        fallback is the 3-octet map. Without an HE Capabilities element the
        remaining octets are shown raw. PPE thresholds, when present, are raw.
        """
        if self is not None:
            self.phy_type.promote("EHT")
            if "be" not in self.modes:
                self.modes.append("be")

        data = bytes(element_data[1:])
        if len(data) < 2:
            return WirelessNetworkBss._truncated_text(data)

        mac0 = data[0]
        mac1 = data[1]
        mpdu = {0: "3895", 1: "7991", 2: "11454"}.get((mac0 & 0xC0) >> 6, "reserved")
        lines = [
            f"EHT MAC Capabilities: {format_bytes_as_hex(data[:2])}",
            f"  EPCS Priority Access: {int(bool(mac0 & 0x01))}",
            f"  OM Control: {int(bool(mac0 & 0x02))}",
            f"  Triggered TXOP Sharing Mode 1: {int(bool(mac0 & 0x04))}",
            f"  Triggered TXOP Sharing Mode 2: {int(bool(mac0 & 0x08))}",
            f"  Restricted TWT: {int(bool(mac0 & 0x10))}",
            f"  SCS Traffic Description: {int(bool(mac0 & 0x20))}",
            f"  Max MPDU Length: {mpdu}",
            f"  Max A-MPDU Length Exponent Extension: {mac1 & 0x01}",
            f"  EHT TRS: {int(bool(mac1 & 0x02))}",
            f"  TXOP Return Support: {int(bool(mac1 & 0x04))}",
            f"  Two BQRs: {int(bool(mac1 & 0x08))}",
            f"  EHT Link Adaptation: {(mac1 & 0x30) >> 4}",
            f"  Unsolicited EPCS Priority Access: {int(bool(mac1 & 0x40))}",
        ]
        if len(data) < 11:
            lines.append(WirelessNetworkBss._truncated_text(data[2:]))
            return "\n".join(lines)

        phy = data[2:11]
        lines.append(f"EHT PHY Capabilities: {format_bytes_as_hex(phy)}")
        phy0 = phy[0]
        su_beamformer = bool(phy0 & 0x20)
        su_beamformee = bool(phy0 & 0x40)
        supports_320 = bool(phy0 & 0x02)
        lines.extend(
            [
                f"  320 MHz In 6 GHz: {int(supports_320)}",
                f"  242-tone RU In BW Wider Than 20 MHz: {int(bool(phy0 & 0x04))}",
                f"  NDP With 4x EHT-LTF And 3.2 us GI: {int(bool(phy0 & 0x08))}",
                f"  Partial Bandwidth UL MU-MIMO: {int(bool(phy0 & 0x10))}",
                f"  SU Beamformer: {int(su_beamformer)}",
                f"  SU Beamformee: {int(su_beamformee)}",
            ]
        )
        he_phy0 = WirelessNetworkBss._he_phy_cap0(self)
        # 160 MHz beamformee/sounding fields are reserved on a 2.4 GHz STA
        # (HE PHY cap0 0x02) and unless HE PHY cap0 0x08 is set. None means
        # the HE element was not available to decide.
        if he_phy0 is None:
            supports_160 = None
        else:
            supports_160 = not bool(he_phy0 & 0x02) and bool(he_phy0 & 0x08)
        ss80 = ((phy[0] & 0x80) >> 7) | ((phy[1] & 0x03) << 1)
        ss160 = (phy[1] & 0x1C) >> 2
        ss320 = (phy[1] & 0xE0) >> 5
        dim80 = phy[2] & 0x07
        dim160 = (phy[2] & 0x38) >> 3
        dim320 = ((phy[2] & 0xC0) >> 6) | ((phy[3] & 0x01) << 2)
        lines.extend(
            [
                "  Beamformee SS <= 80 MHz: "
                + WirelessNetworkBss._eht_stream_text(ss80, su_beamformee),
                "  Beamformee SS 160 MHz: "
                + WirelessNetworkBss._eht_stream_text(
                    ss160, su_beamformee and supports_160 is not False
                ),
                "  Beamformee SS 320 MHz: "
                + WirelessNetworkBss._eht_stream_text(
                    ss320, su_beamformee and supports_320
                ),
                "  Sounding Dimensions <= 80 MHz: "
                + WirelessNetworkBss._eht_stream_text(dim80, su_beamformer),
                "  Sounding Dimensions 160 MHz: "
                + WirelessNetworkBss._eht_stream_text(
                    dim160, su_beamformer and supports_160 is not False
                ),
                "  Sounding Dimensions 320 MHz: "
                + WirelessNetworkBss._eht_stream_text(
                    dim320, su_beamformer and supports_320
                ),
                f"  Partial Bandwidth DL MU-MIMO: {int(bool(phy[4] & 0x01))}",
                "  EHT MU PPDU With 4x EHT-LTF And 0.8 us GI: "
                f"{int(bool(phy[4] & 0x08))}",
                f"  PPE Thresholds Present: {int(bool(phy[5] & 0x08))}",
                f"  EHT-MCS 15 52+26 and 106+26-tone MRU: {int(bool(phy[6] & 0x08))}",
                f"  EHT-MCS 15 80 MHz: {int(bool(phy[6] & 0x10))}",
                f"  EHT-MCS 15 160 MHz: {int(bool(phy[6] & 0x20))}",
                f"  EHT-MCS 15 320 MHz: {int(bool(phy[6] & 0x40))}",
                f"  EHT DUP In 6 GHz (MCS 14): {int(bool(phy[6] & 0x80))}",
            ]
        )

        mcs_lines, max_nss = WirelessNetworkBss._format_supported_eht_mcs(
            data[11:], he_phy0, phy0, bool(phy[5] & 0x08), True
        )
        lines.extend(mcs_lines)

        mcs14 = "yes" if phy[6] & 0x80 else "no"
        mcs15 = "yes" if phy[6] & 0x78 else "no"
        nss_text = "unknown" if max_nss is None else str(max_nss)
        lines.append(
            f"Max NSS: {nss_text}, 320 MHz: {'yes' if supports_320 else 'no'}, "
            f"MCS 14: {mcs14}, MCS 15: {mcs15}"
        )
        return "\n".join(lines)

    DBE_BANDWIDTHS = {
        1: "40 MHz",
        2: "80 MHz",
        3: "160 MHz",
        4: "320 MHz-1",
        5: "320 MHz-2",
    }

    @staticmethod
    def _format_duo_operation(data):
        if len(data) < 1:
            return None
        bsrp = data[0] & 0x1F
        lines = [
            f"DUO Operation Parameters: 0x{data[0]:02x}",
            f"  Max Standalone DUO BSRP: {bsrp + 1} (raw {bsrp})",
        ]
        return lines, 1

    @staticmethod
    def _format_dps_operation(data):
        if len(data) < 4:
            return None
        value = int.from_bytes(data[:4], "little")
        parameterized = bool(value & 0x00020000)
        lines = [
            f"DPS Operation Parameters: {format_bytes_as_hex(data[:4])}",
            f"  DPS Padding Delay: {(value & 0x3F) * 4} us",
            f"  DPS Transition Delay: {((value >> 8) & 0x3F) * 4} us",
            f"  ICF Required: {(value >> 16) & 0x01}",
            f"  Parameterized Mode: {int(parameterized)}",
        ]
        if parameterized:
            lc_width = {0: "20", 1: "40", 2: "80", 3: "160", 4: "320"}.get(
                (value >> 18) & 0x07
            )
            lc_width_text = "reserved" if lc_width is None else f"{lc_width} MHz"
            lines.extend(
                [
                    f"  LC Mode Bandwidth: {lc_width_text}",
                    f"  LC Mode Nss: {((value >> 21) & 0x0F) + 1} SS",
                    f"  LC Mode MCS: {(value >> 25) & 0x0F}",
                ]
            )
        lines.append(f"  Mobile AP DPS Static HCM: {(value >> 29) & 0x01}")
        return lines, 4

    @staticmethod
    def _format_npca_operation(data):
        if len(data) < 4:
            return None
        value = int.from_bytes(data[:4], "little")
        bitmap_present = bool(value & 0x08000000)
        size = 6 if bitmap_present else 4
        if len(data) < size:
            return None
        lines = [
            f"NPCA Operation Parameters: {format_bytes_as_hex(data[:size])}",
            f"  NPCA Primary Channel: {value & 0xFF}",
            f"  NPCA Minimum Duration Threshold: {512 + ((value >> 8) & 0x0F) * 128} us",
            f"  NPCA Switching Delay: {((value >> 12) & 0x3F) * 4} us",
            f"  NPCA Switching Back Delay: {((value >> 18) & 0x3F) * 4} us",
            f"  Initial NPCA QSRC: {(value >> 24) & 0x03}",
            f"  MOPLEN NPCA: {(value >> 26) & 0x01}",
        ]
        if bitmap_present:
            bitmap = int.from_bytes(data[4:6], "little")
            lines.append(
                "  "
                + WirelessNetworkBss._format_subchannel_bitmap(
                    "NPCA Disabled Subchannel Bitmap", bitmap
                )
            )
        return lines, size

    @staticmethod
    def _format_pedca_operation(data):
        if len(data) < 2:
            return None
        value = int.from_bytes(data[:2], "little")
        ecw_min = value & 0x07
        ecw_max = (value >> 3) & 0x07
        lines = [
            f"P-EDCA Operation Parameters: 0x{value:04x}",
            f"  P-EDCA ECWmin: {ecw_min} (CWmin {2**ecw_min - 1})",
            f"  P-EDCA ECWmax: {ecw_max} (CWmax {2**ecw_max - 1})",
            f"  P-EDCA AIFSN: {(value >> 6) & 0x07}",
            f"  CW DS: {(value >> 9) & 0x03}",
            f"  P-EDCA PSRC Threshold: {(value >> 11) & 0x07}",
            f"  P-EDCA QSRC Threshold: {(value >> 14) & 0x03}",
        ]
        return lines, 2

    @staticmethod
    def _format_dbe_operation(data):
        if len(data) < 1:
            return None
        params = data[0]
        bitmap_present = bool(params & 0x08)
        envelope_count = (params & 0x70) >> 4
        bandwidth = WirelessNetworkBss.DBE_BANDWIDTHS.get(params & 0x07, "reserved")
        lines = [
            f"DBE Operation Parameters: 0x{params:02x}",
            f"  DBE Bandwidth: {bandwidth}",
            f"  Transmit Power Envelope Elements For DBE: {envelope_count}",
        ]
        offset = 1
        if bitmap_present:
            if len(data) < offset + 2:
                return None
            bitmap = int.from_bytes(data[offset : offset + 2], "little")
            lines.append(
                "  "
                + WirelessNetworkBss._format_subchannel_bitmap(
                    "DBE Disabled Subchannel Bitmap", bitmap
                )
            )
            offset += 2
        for _ in range(envelope_count):
            if len(data) < offset + 2:
                return None
            end = offset + 2 + data[offset + 1]
            if len(data) < end:
                return None
            body = data[offset + 2 : end]
            if data[offset] == 195:
                envelope = WirelessNetworkBss.__parse_tx_power_envelope(body)
                lines.append("  DBE Transmit Power Envelope:")
                lines.extend(f"    {line}" for line in envelope.splitlines())
            else:
                lines.append(
                    f"  DBE Element {data[offset]}: {format_bytes_as_hex(body)}"
                )
            offset = end
        return lines, offset

    def __parse_uhr_operation(self, element_data):
        """UHR Operation (ext 151).

        A 2-octet UHR Operation Control field, then the DUO, DPS, NPCA,
        P-EDCA and DBE Operation Parameters fields in that order, each only
        when the matching present bit is set. Beacons carry none of them.
        """
        if self is not None:
            self.phy_type.promote("UHR")
            if "bn" not in self.modes:
                self.modes.append("bn")

        data = bytes(element_data[1:])
        if len(data) < 2:
            return WirelessNetworkBss._truncated_text(data)

        control = int.from_bytes(data[:2], "little")
        dbe_enabled = bool(control & 0x0008)
        lines = [
            f"UHR Operation Control: 0x{control:04x}",
            f"  DPS Enabled: {control & 0x0001}",
            f"  NPCA Enabled: {(control & 0x0002) >> 1}",
            f"  P-EDCA Enabled: {(control & 0x0004) >> 2}",
            f"  DBE Enabled: {int(dbe_enabled)}",
        ]
        if dbe_enabled:
            bandwidth = WirelessNetworkBss.DBE_BANDWIDTHS.get(
                (control & 0x0070) >> 4, "reserved"
            )
            lines.append(f"  DBE Bandwidth: {bandwidth}")
        lines.extend(
            [
                f"  ELR Rx Enabled: {(control & 0x0080) >> 7}",
                f"  DUO Operation Parameters Present: {(control & 0x0100) >> 8}",
                f"  DPS Operation Parameters Present: {(control & 0x0200) >> 9}",
                f"  NPCA Operation Parameters Present: {(control & 0x0400) >> 10}",
                f"  P-EDCA Operation Parameters Present: {(control & 0x0800) >> 11}",
                f"  DBE Operation Parameters Present: {(control & 0x1000) >> 12}",
                f"  AP PUO Enabled: {(control & 0x2000) >> 13}",
            ]
        )

        offset = 2
        for present_bit, formatter in (
            (0x0100, WirelessNetworkBss._format_duo_operation),
            (0x0200, WirelessNetworkBss._format_dps_operation),
            (0x0400, WirelessNetworkBss._format_npca_operation),
            (0x0800, WirelessNetworkBss._format_pedca_operation),
            (0x1000, WirelessNetworkBss._format_dbe_operation),
        ):
            if not control & present_bit:
                continue
            formatted = formatter(data[offset:])
            if formatted is None:
                lines.append(WirelessNetworkBss._truncated_text(data[offset:]))
                return "\n".join(lines)
            field_lines, size = formatted
            lines.extend(field_lines)
            offset += size
        if offset < len(data):
            lines.append(f"trailing (raw {format_bytes_as_hex(data[offset:])})")
        return "\n".join(lines)

    @staticmethod
    def __parse_tx_power_indication(element_data):
        """Tx Power Indication (ext 159).

        One octet. B0-B4 hold the AP Conducted Tx Power, in units where
        the power is -20 + 2 * value dBm per 20 MHz. Value 31 is reserved.
        """
        data = bytes(element_data[1:])
        if len(data) < 1:
            return WirelessNetworkBss._truncated_text(data)
        value = data[0] & 0x1F
        power = "reserved" if value == 31 else f"{2 * value - 20} dBm/20 MHz"
        lines = [f"AP Conducted Tx Power: {power} (raw {value})"]
        if len(data) > 1:
            lines.append(f"trailing (raw {format_bytes_as_hex(data[1:])})")
        return "\n".join(lines)

    SECURITY_PROFILES = {
        0: "EPPKE, GCMP-256, encrypted (Re)Association",
        1: "EPPKE with SAE-GDH, GCMP-256, encrypted (Re)Association",
        2: "EPPKE with FT-SAE-GDH, GCMP-256, encrypted (Re)Association",
        3: ".1X-SHA256, GCMP-256, .1X in Authentication frames, "
        "encrypted (Re)Association",
        4: "FT-.1X, GCMP-256, .1X in Authentication frames, encrypted (Re)Association",
        5: ".1X-SHA384, GCMP-256, .1X in Authentication frames, "
        "encrypted (Re)Association",
        6: "FT-.1X-SHA384, GCMP-256, .1X in Authentication frames, "
        "encrypted (Re)Association",
        7: ".1X-CNSA-SHA384, GCMP-256, .1X in Authentication frames, "
        "encrypted (Re)Association",
        8: "OWE, GCMP-256",
        9: "SAE-GDH, GCMP-256",
        10: "FT-SAE-GDH, GCMP-256",
        11: ".1X-SHA256, GCMP-256",
        12: "FT-.1X, GCMP-256",
        13: ".1X-SHA384, GCMP-256",
        14: "FT-.1X-SHA384, GCMP-256",
        15: ".1X-CNSA-SHA384, GCMP-256",
    }

    EXTENDED_RSN_CAPABILITY_BITS = (
        (4, "Protected TWT Operations Support"),
        (5, "SAE Hash-To-Element"),
        (18, "KEK In PASN"),
        (37, "SMD"),
    )

    @staticmethod
    def __parse_security_profile(element_data):
        """Security Profile (ext 162).

        Reduced RSN Capabilities (1 octet), Security Profile Indication
        (1 octet: bitmap length in B0-B3, vendor profile count in B4-B7),
        the Security Profile Bitmap, 4-octet vendor profiles (OUI and
        type), then the Extended RSN Capabilities field.
        """
        data = bytes(element_data[1:])
        if len(data) < 2:
            return WirelessNetworkBss._truncated_text(data)
        reduced = data[0]
        indication = data[1]
        bitmap_length = indication & 0x0F
        vendor_count = indication >> 4
        lines = [
            f"Reduced RSN Capabilities: 0x{reduced:02x}",
            f"  Extended Key ID: {reduced & 0x01}",
            f"  OCVC: {(reduced & 0x02) >> 1}",
            f"Security Profile Indication: 0x{indication:02x}",
            f"  Security Profile Bitmap Octets: {bitmap_length}",
            f"  Vendor Specific Security Profiles: {vendor_count}",
        ]
        offset = 2
        if len(data) < offset + bitmap_length:
            lines.append(WirelessNetworkBss._truncated_text(data[offset:]))
            return "\n".join(lines)
        if bitmap_length:
            bitmap = data[offset : offset + bitmap_length]
            lines.append(f"Security Profile Bitmap: {format_bytes_as_hex(bitmap)}")
            value = int.from_bytes(bitmap, "little")
            for number in range(bitmap_length * 8):
                if value >> number & 0x01:
                    name = WirelessNetworkBss.SECURITY_PROFILES.get(number, "reserved")
                    lines.append(f"  Security Profile {number}: {name}")
            offset += bitmap_length
        for _ in range(vendor_count):
            if len(data) < offset + 4:
                lines.append(WirelessNetworkBss._truncated_text(data[offset:]))
                return "\n".join(lines)
            oui = ":".join(f"{octet:02x}" for octet in data[offset : offset + 3])
            lines.append(
                f"Vendor Specific Security Profile: OUI {oui}, Type {data[offset + 3]}"
            )
            offset += 4
        if offset < len(data):
            field_length = (data[offset] & 0x0F) + 1
            if len(data) < offset + field_length:
                lines.append(WirelessNetworkBss._truncated_text(data[offset:]))
                return "\n".join(lines)
            field = data[offset : offset + field_length]
            value = int.from_bytes(field, "little")
            lines.append(f"Extended RSN Capabilities: {format_bytes_as_hex(field)}")
            for position, label in WirelessNetworkBss.EXTENDED_RSN_CAPABILITY_BITS:
                lines.append(f"  {label}: {value >> position & 0x01}")
            offset += field_length
        if offset < len(data):
            lines.append(f"trailing (raw {format_bytes_as_hex(data[offset:])})")
        return "\n".join(lines)

    UHR_OMP_UPDATE_TIMEOUTS = {
        0: "0",
        1: "128 us",
        2: "256 us",
        3: "512 us",
        4: "1 TU",
        5: "2 TU",
        6: "4 TU",
        7: "8 TU",
        8: "16 TU",
        9: "32 TU",
        10: "64 TU",
        11: "128 TU",
    }

    @staticmethod
    def _uhr_mac_capability_lines(mac):
        value = int.from_bytes(mac, "little")

        def bit(position):
            return (value >> position) & 0x01

        timeout = WirelessNetworkBss.UHR_OMP_UPDATE_TIMEOUTS.get(
            (value >> 22) & 0x0F, "reserved"
        )
        return [
            f"UHR MAC Capabilities: {format_bytes_as_hex(mac)}",
            f"  DPS Support: {bit(0)}",
            f"  DPS Assisting Support: {bit(1)}",
            f"  DPS AP Static HCM Support: {bit(2)}",
            f"  NPCA Support: {bit(4)}",
            f"  Enhanced BSR Support: {bit(5)}",
            f"  Additional Mapped TID Support: {bit(6)}",
            f"  EOTSP Support: {bit(7)}",
            f"  DSO Support: {bit(8)}",
            f"  P-EDCA Support: {bit(9)}",
            f"  DBE Support: {bit(10)}",
            f"  UL LLI Support: {bit(11)}",
            f"  Peer-to-peer LLI Support: {bit(12)}",
            f"  PUO Support: {bit(13)}",
            f"  AP PUO Support: {bit(14)}",
            f"  DUO Support: {bit(15)}",
            f"  OM Control UL MU Data Disable Rx Support: {bit(16)}",
            f"  AOM Support: {bit(17)}",
            f"  IFCS Location Support: {bit(18)}",
            f"  TXSPG Support: {bit(20)}",
            f"  TXOP Return Support In TXSPG: {bit(21)}",
            f"  UHR Operating Mode And Parameters Update Timeout: {timeout}",
            "  Parameter Update Adv Notification Interval: "
            f"{(value >> 26) & 0x1F} TBTTs",
            f"  Update Indication In TIM Interval: {(value >> 31) & 0x1F} TBTTs",
            f"  Bounded ESS: {bit(36)}",
            f"  BTM Assurance: {bit(37)}",
            f"  Co-BF Support: {bit(38)}",
            f"  Co-SR Support: {bit(39)}",
            f"  MAPC Enhanced Measurement Support: {bit(40)}",
            f"  Extended Channel Usage Support: {bit(42)}",
        ]

    @staticmethod
    def _uhr_phy_capability_lines(phy):
        value = int.from_bytes(phy, "little")

        def bit(position):
            return (value >> position) & 0x01

        def sounding_nss(position):
            return "up to 8 SS" if bit(position) else "up to 4 SS"

        def ueqm_nss(position):
            encoded = (value >> position) & 0x03
            return f"{encoded + 1} SS" if encoded else "not supported"

        return [
            f"UHR PHY Capabilities: {format_bytes_as_hex(phy)}",
            f"  Max Nss Rx For Sounding NDP (<= 80 MHz): {sounding_nss(0)}",
            f"  Max Nss Rx For Sounding NDP (160 MHz): {sounding_nss(2)}",
            f"  Max Nss Rx For Sounding NDP (320 MHz): {sounding_nss(4)}",
            f"  ELR Tx Support: {bit(6)}",
            f"  ELR Rx Support: {bit(7)}",
            f"  Partial BW UL MU-MIMO Support: {bit(9)}",
            f"  MCS 15 Support: {bit(10)}",
            f"  2xLDPC Tx Support: {bit(11)}",
            f"  2xLDPC Rx Support: {bit(12)}",
            f"  UEQM Tx Max Nss: {ueqm_nss(13)}",
            f"  UEQM Rx Max Nss: {ueqm_nss(15)}",
            f"  Co-BF Joint Sounding Support: {bit(18)}",
            f"  IM Tx Support: {bit(19)}",
            f"  IM Rx Support: {bit(20)}",
            f"  Co-SR Mode 1 Support: {bit(21)}",
            f"  Co-SR Mode 2 Support: {bit(22)}",
            f"  DRU DBW=20 In PBW=20 MHz Support: {bit(23)}",
            f"  DRU DBW=40 In PBW=40 MHz Support: {bit(24)}",
            f"  DRU DBW=80 In PBW=80 MHz Support: {bit(25)}",
            f"  DRU DBW=80 In PBW=160 MHz Support: {bit(26)}",
            f"  DRU DBW=80 In PBW=320 MHz Support: {bit(27)}",
            f"  DRU DBW=20 In PBW>=80 MHz Support: {bit(28)}",
            f"  DRU DBW=40 In PBW>=80 MHz Support: {bit(29)}",
            f"  DRU DBW=60 In PBW>=80 MHz Support: {bit(30)}",
            f"  DRU+RRU Hybrid Mode Support: {bit(31)}",
        ]

    @staticmethod
    def _dbe_bandwidth_capability_lines(width, data):
        mcs = data[:3]
        caps = data[3]
        lines = [
            f"DBE Capabilities ({width} MHz): {format_bytes_as_hex(data)}",
            f"  EHT-MCS Map ({width} MHz): {format_bytes_as_hex(mcs)}",
        ]
        for label, octet in zip(
            ("MCS 0-9", "MCS 10-11", "MCS 12-13"), mcs, strict=True
        ):
            lines.append("  " + WirelessNetworkBss._eht_nss_line(label, octet))
        lines.extend(
            [
                f"  Sounding Dimensions: {(caps & 0x07) + 1} SS",
                f"  Non-OFDMA UL MU-MIMO: {(caps & 0x08) >> 3}",
                f"  MU Beamformer: {(caps & 0x10) >> 4}",
                f"  Beamformee SS: {((caps & 0xE0) >> 5) + 1} SS",
            ]
        )
        return lines

    @staticmethod
    def _dbe_capability_lines(data):
        if len(data) < 3:
            return [WirelessNetworkBss._truncated_text(data)], len(data)
        value = int.from_bytes(data[:3], "little")
        max_width = {1: "40 MHz", 2: "80 MHz", 3: "160 MHz", 4: "320 MHz"}.get(
            value & 0x07, "reserved"
        )
        lines = [
            f"DBE Capability Parameters: {format_bytes_as_hex(data[:3])}",
            f"  Max Supported DBE Bandwidth: {max_width}",
            f"  Max DBE Bandwidth Switch Time: {(value >> 8) & 0xFF} TU",
            f"  DBE Mode Change Interval: {(value >> 16) & 0xFF} min",
        ]
        offset = 3
        for present_bit, width in ((0x08, "160"), (0x10, "320")):
            if not value & present_bit:
                continue
            if len(data) < offset + 4:
                lines.append(WirelessNetworkBss._truncated_text(data[offset:]))
                return lines, len(data)
            lines.extend(
                WirelessNetworkBss._dbe_bandwidth_capability_lines(
                    width, data[offset : offset + 4]
                )
            )
            offset += 4
        return lines, offset

    def __parse_uhr_capabilities(self, element_data):
        """UHR Capabilities (ext 152).

        6 UHR MAC octets and 5 UHR PHY octets, then the DBE Capability
        Parameters field when the DBE Support bit is set. Fields reserved for
        an AP are not shown.
        """
        if self is not None:
            self.phy_type.promote("UHR")
            if "bn" not in self.modes:
                self.modes.append("bn")

        data = bytes(element_data[1:])
        if len(data) < 6:
            return WirelessNetworkBss._truncated_text(data)
        mac = data[:6]
        lines = WirelessNetworkBss._uhr_mac_capability_lines(mac)
        if len(data) < 11:
            lines.append(WirelessNetworkBss._truncated_text(data[6:]))
            return "\n".join(lines)
        lines.extend(WirelessNetworkBss._uhr_phy_capability_lines(data[6:11]))

        offset = 11
        if mac[1] & 0x04:
            dbe_lines, size = WirelessNetworkBss._dbe_capability_lines(data[offset:])
            lines.extend(dbe_lines)
            offset += size
        if offset < len(data):
            lines.append(f"trailing (raw {format_bytes_as_hex(data[offset:])})")
        return "\n".join(lines)

    @staticmethod
    def _format_eml_capabilities(value):
        """EML Capabilities (2 octets), IEEE 802.11be Tables 9-417i through 9-417m."""
        emlsr = bool(value & 0x0001)
        emlmr = bool(value & 0x0080)
        padding = {
            0: "0 us",
            1: "32 us",
            2: "64 us",
            3: "128 us",
            4: "256 us",
        }.get((value & 0x000E) >> 1, "reserved")
        delay = (value & 0x0070) >> 4
        emlsr_delay = {
            0: "0 us",
            1: "16 us",
            2: "32 us",
            3: "64 us",
            4: "128 us",
            5: "256 us",
        }.get(delay, "reserved")
        emlmr_delay = {
            0: "0 us",
            1: "32 us",
            2: "64 us",
            3: "128 us",
            4: "256 us",
        }.get(delay, "reserved")
        timeout = {
            0: "0",
            1: "128 us",
            2: "256 us",
            3: "512 us",
            4: "1 TU",
            5: "2 TU",
            6: "4 TU",
            7: "8 TU",
            8: "16 TU",
            9: "32 TU",
            10: "64 TU",
        }.get((value & 0x7800) >> 11, "reserved")
        lines = [
            f"EML Capabilities: 0x{value:04x}",
            f"  EMLSR Support: {int(emlsr)}",
            f"  EML Padding Delay: {padding}",
        ]
        if emlsr:
            lines.append(f"  EMLSR Transition Delay: {emlsr_delay}")
        if emlmr:
            lines.append(f"  EMLMR Transition Delay: {emlmr_delay}")
        if not emlsr and not emlmr:
            lines.append(f"  EML Transition Delay: {delay}")
        lines.extend(
            [
                f"  EMLMR Support: {int(emlmr)}",
                f"  Transition Timeout: {timeout}",
            ]
        )
        return lines

    @staticmethod
    def _format_mld_capabilities(value):
        tid = (value & 0x0060) >> 5
        tid_name = {
            0: "not supported",
            1: "same link set",
            2: "reserved",
            3: "different link sets",
        }[tid]
        max_links = value & 0x000F
        return [
            f"MLD Capabilities And Operations: 0x{value:04x}",
            f"  Max Simultaneous Links: {max_links + 1} (raw {max_links})",
            f"  SRS Support: {(value & 0x0010) >> 4}",
            f"  TID-To-Link Mapping Negotiation: {tid} ({tid_name})",
            f"  Frequency Separation: {(value & 0x0F80) >> 7}",
            f"  AAR Support: {(value & 0x1000) >> 12}",
            f"  Link Reconfiguration Support: {(value & 0x2000) >> 13}",
            f"  Aligned TWT Support: {(value & 0x4000) >> 14}",
        ]

    @staticmethod
    def _format_extended_mld_capabilities(value):
        recommended = (value & 0x001E) >> 1
        recommended_text = (
            "not specified" if recommended == 15 else str(recommended + 1)
        )
        ba_bitmap = (value & 0x1C00) >> 10
        ba_bitmap_text = {1: "512", 2: "1024"}.get(ba_bitmap, "reserved")
        lines = [
            f"Extended MLD Capabilities And Operations: 0x{value:04x}",
            f"  Operation Parameter Update: {value & 0x0001}",
            f"  Recommended Max Simultaneous Links: {recommended_text} (raw {recommended})",
            f"  NSTR Link Pair Update: {(value & 0x0020) >> 5}",
            f"  EMLSR Enabled On One Link: {(value & 0x0040) >> 6}",
            f"  BTM MLD Recommendation For Multiple APs: {(value & 0x0080) >> 7}",
        ]
        if value & 0x0100:
            lines.append("  Multi-Link Power Management Support: 1")
        if ba_bitmap:
            lines.append(
                f"  Max DL BA Bitmap Length: {ba_bitmap_text} (raw {ba_bitmap})"
            )
        if value & 0x2000:
            lines.append("  DL Dual BA Support: 1")
        return lines

    @staticmethod
    def _format_enhanced_critical_updates(value):
        update_type = {
            0: "no UHR update",
            1: "UHR mode update",
        }.get((value >> 4) & 0x07, "reserved")
        lines = [
            "Enhanced Critical Updates Information:",
            f"  Enhanced BSS Parameter Change Count: {value & 0x0F}",
            f"  Critical Update Type: {update_type}",
        ]
        if value & 0x80:
            lines.append("  Enhanced All Updates Included")
        return lines

    @staticmethod
    def _format_age_of_bss_load(value):
        age = {
            0: "under 5000 TUs",
            1: "5000 to 10000 TUs",
            2: "10000 to 20000 TUs",
            3: "20000 to 30000 TUs",
            4: "30000 to 60000 TUs",
            5: "60000 TUs or more",
        }.get(value, "reserved")
        return f"Age Of BSS Load: {age} (raw {value})"

    def __parse_multi_link(self, element_data):
        """Multi-Link (ext 107).

        Octets after the Element ID Extension are the 2-octet Multi-Link
        Control (type in bits 0-2, presence bitmap in bits 4-15). Type Basic
        (0) common info follows ieee80211_mle_get_mld_capa_op() order:
        length, MLD MAC address, then each present optional field. Other
        types and per-STA profiles are left as raw hex.
        """
        data = bytes(element_data[1:])
        if len(data) < 2:
            return WirelessNetworkBss._truncated_text(data)

        control = int.from_bytes(data[:2], "little")
        ml_type = control & 0x0007
        type_name = {
            0: "Basic",
            1: "Probe Request",
            2: "Reconfiguration",
            3: "TDLS",
            4: "Priority Access",
        }.get(ml_type, f"Unknown ({ml_type})")
        lines = [
            f"Multi-Link Control: 0x{control:04x}",
            f"  Type: {type_name}",
            f"  Presence: 0x{control & 0xFFF0:04x}",
        ]
        if ml_type != 0:
            raw = format_bytes_as_hex(data[2:])
            if raw:
                lines.append(f"  raw {raw}")
            return "\n".join(lines)

        rest = data[2:]
        if not rest:
            lines.append("truncated")
            return "\n".join(lines)

        declared = rest[0]
        lines.append(f"Common Info Length: {declared}")
        available = rest[:declared] if declared <= len(rest) else rest
        if len(available) < 7:
            lines.append(WirelessNetworkBss._truncated_text(available[1:]))
            if declared == 0:
                tail = rest[1:]
            elif declared <= len(rest):
                tail = rest[declared:]
            else:
                tail = b""
            if tail:
                lines.append(f"Per-STA Profiles: {format_bytes_as_hex(tail)}")
            return "\n".join(lines)

        lines.append(
            "MLD MAC Address: " + convert_mac_address_to_string(list(available[1:7]))
        )
        offset = 7
        incomplete = False
        fields = (
            (0x0010, 1, "link"),
            (0x0020, 1, "bss"),
            (0x0040, 2, "med"),
            (0x0080, 2, "eml"),
            (0x0100, 2, "mld"),
            (0x0200, 1, "mld_id"),
            (0x0400, 2, "ext"),
            (0x0800, 1, "enh"),
            (0x1000, 1, "age"),
        )
        for mask, size, kind in fields:
            if control & mask == 0:
                continue
            if offset + size > len(available):
                lines.append(WirelessNetworkBss._truncated_text(available[offset:]))
                incomplete = True
                break
            chunk = available[offset : offset + size]
            offset += size
            if kind == "link":
                lines.append(f"Link ID: {chunk[0] & 0x0F}")
            elif kind == "bss":
                lines.append(f"BSS Parameters Change Count: {chunk[0]}")
            elif kind == "med":
                med = int.from_bytes(chunk, "little")
                duration = med & 0x00FF
                ed = (med & 0x0F00) >> 8
                lines.extend(
                    [
                        f"Medium Synchronization Delay: 0x{med:04x}",
                        f"  Duration: {duration} ({duration * 32} us)",
                        f"  OFDM ED Threshold: {ed} ({-72 + ed} dBm)",
                        f"  Max Number Of TXOPs: {(med & 0xF000) >> 12}",
                    ]
                )
            elif kind == "eml":
                lines.extend(
                    WirelessNetworkBss._format_eml_capabilities(
                        int.from_bytes(chunk, "little")
                    )
                )
            elif kind == "mld":
                lines.extend(
                    WirelessNetworkBss._format_mld_capabilities(
                        int.from_bytes(chunk, "little")
                    )
                )
            elif kind == "mld_id":
                lines.append(f"AP MLD ID: {chunk[0]}")
            elif kind == "ext":
                lines.extend(
                    WirelessNetworkBss._format_extended_mld_capabilities(
                        int.from_bytes(chunk, "little")
                    )
                )
            elif kind == "enh":
                lines.extend(
                    WirelessNetworkBss._format_enhanced_critical_updates(chunk[0])
                )
            elif kind == "age":
                lines.append(WirelessNetworkBss._format_age_of_bss_load(chunk[0]))
        if not incomplete and offset < len(available):
            lines.append(
                "Additional Common Info: " + format_bytes_as_hex(available[offset:])
            )
        if declared > len(rest) and not incomplete:
            lines.append("truncated")
        elif declared <= len(rest):
            tail = rest[declared:]
            if tail:
                lines.append(f"Per-STA Profiles: {format_bytes_as_hex(tail)}")
        return "\n".join(lines)

    @staticmethod
    def _parse_information_element(self, element_id, element_length, element_data):
        if self is not None:
            self.ie_numbers.append(element_id)

        # 802.11-2016 9.4.2.2 SSID element
        if element_id == 0:
            decoded = WirelessNetworkBss.__parse_ssid_element(element_data)
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.3 Supported Rates
        if element_id == 1:
            decoded = WirelessNetworkBss.__parse_rates(element_data)
            if self:
                b_rates = ["1", "1(B)", "2", "2(B)", "5.5", "5.5(B)", "11", "11(B)"]
                if any(any(b == rate for b in b_rates) for rate in decoded.split(" ")):
                    self.modes.append("b")
                self.ie_rates.value = decoded
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                WirelessNetworkBss._format_rate_list(decoded),
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.4 DSSS Parameter Set element
        if element_id == 3:
            decoded = WirelessNetworkBss.__parse_dsss_parameter_set_element(
                element_data
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.6 TIM Element
        if element_id == 5:
            decoded = WirelessNetworkBss.__parse_tim_element(self, element_data)
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        if element_id == 7:
            decoded = WirelessNetworkBss.__parse_country_information_element(
                self, element_data
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.28 BSS Load element (QBSS) (11)
        if element_id == 11:
            decoded = WirelessNetworkBss.__parse_bss_load_element(self, element_data)
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.14 Power Constraint (32)
        if element_id == 32:
            decoded = WirelessNetworkBss.__parse_power_constraint_element(
                self, element_data
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.17 TPC Report Element: Transmit Power (35)
        if element_id == 35:
            decoded = WirelessNetworkBss.__parse_tpc_report_element(self, element_data)
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.23 Quiet Element: (40)
        if element_id == 40:
            decoded = WirelessNetworkBss.__parse_quiet_element(self, element_data)
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.12 ERP element: (42)
        if element_id == 42:
            decoded = WirelessNetworkBss.__parse_erp_element(self, element_data)
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.56 HT Capabilities (45)
        if element_id == 45:
            decoded = WirelessNetworkBss.__parse_ht_capabilities_element(
                self, element_data
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.25 RSNE: RSN Information (48)
        if element_id == 48:
            decoded = WirelessNetworkBss.__parse_rsn_element(self, element_data)
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.13 Extended Supported Rates (50)
        if element_id == 50:
            decoded = WirelessNetworkBss.__parse_rates(element_data)
            if self:
                self.ie_rates.value += decoded
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                WirelessNetworkBss._format_rate_list(decoded),
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 AP Channel Report element (51)
        if element_id == 51:
            decoded = WirelessNetworkBss.__parse_ap_channel_report_element(
                element_data, element_length
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.47 Mobility Domain element (MDE) (54)
        if element_id == 54:
            decoded = WirelessNetworkBss.__parse_mobility_domain_element(
                self, element_data
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2020 9.4.2.53 Supported Operating Classes element (59)
        if element_id == 59:
            decoded = WirelessNetworkBss.__parse_supported_operating_classes_element(
                element_data
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.57 HT Operation element: HT Information (61)
        if element_id == 61:
            decoded = WirelessNetworkBss.__parse_ht_operation_element(
                self, element_data
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        if element_id == 69:
            decoded = WirelessNetworkBss.__parse_time_advertisement(self, element_data)
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.45 RM Enabled Capabilities element (70)
        if element_id == 70:
            decoded = WirelessNetworkBss.__parse_rm_enabled_capabilities_element(
                self, element_data
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2020 9.4.2.45 Multiple BSSID element (71)
        if element_id == 71:
            decoded = WirelessNetworkBss.__parse_multiple_bssid_element(element_data)
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.59 Overlapping BSS Scan Parameters (74)
        if element_id == 74:
            decoded = (
                WirelessNetworkBss.__parse_overlapping_bss_scan_parameters_element(
                    element_data
                )
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2020 9.4.2.54 Management MIC element (76)
        if element_id == 76:
            decoded = WirelessNetworkBss.__parse_management_mic(element_data)
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2020 9.4.2.91 Interworking (107)
        if element_id == 107:
            decoded = WirelessNetworkBss.__parse_interworking_element(
                self, element_data
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.98 Mesh Configuration element (113)
        if element_id == 113:
            decoded = WirelessNetworkBss.__parse_mesh_configuration(self, element_data)
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.27 Extended Capabilities element (127)
        if element_id == 127:
            decoded = WirelessNetworkBss.__parse_extended_capabilities(
                self, element_data
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # Cisco Vendor IE
        if element_id == 133:
            decoded = WirelessNetworkBss.__parse_cisco_ccx1_ckip_device_name(
                self, element_data
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.26 Vendor Specific element - Symbol Proprietary (173)
        if element_id == 173:
            decoded = WirelessNetworkBss.__parse_symbol_proprietary(element_data)
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.158.2 VHT Capabilities (191)
        if element_id == 191:
            decoded = WirelessNetworkBss.__parse_vht_capabilities_element(
                self, element_data
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 VHT Operation (192)
        if element_id == 192:
            decoded = WirelessNetworkBss.__parse_vht_operation_element(
                self, element_data
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2020 Tx Power Envelope (195)
        if element_id == 195:
            decoded = WirelessNetworkBss.__parse_tx_power_envelope(element_data)
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        if element_id == 201:
            decoded = WirelessNetworkBss.__parse_reduced_neighbor_report(
                self, element_data
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 9.4.2.26 Vendor Specific element (221)
        if element_id == 221:
            decoded = WirelessNetworkBss.__parse_vendor_specific_element(
                self, element_data
            )
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2020 9.4.2.241 RSN eXtension element (244)
        if element_id == 244:
            decoded = WirelessNetworkBss.__parse_rsn_extension(element_data)
            return InformationElement(
                element_id,
                WirelessNetworkBss.get_eid_name(element_id),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        # 802.11-2016 Element ID Extension field (255)
        if element_id == 255:
            try:
                ext_name, decoded = WirelessNetworkBss.__parse_extension_tag_element(
                    self, element_data
                )
            except IndexError:
                raw = format_bytes_as_hex(element_data)
                if element_data:
                    ext_name = EXTENSION_IE_DICT.get(element_data[0], element_data[0])
                    decoded = f"truncated (raw {raw})"
                else:
                    ext_name = None
                    decoded = "truncated extension element"
            return InformationElement(
                element_id,
                WirelessNetworkBss._extension_ie_name(ext_name),
                element_length,
                decoded,
                element_data,
                format_bytes_as_hex(element_data),
            )

        if self is not None:
            self.log.debug(
                f"No parser built for IE {element_id} detected from {self.ssid.value} ({self.bssid.value}) on channel {self.channel_number} ({self.channel_frequency.value}) {self.rssi} dBm"
            )
        return InformationElement(
            element_id,
            WirelessNetworkBss.get_eid_name(element_id),
            element_length,
            "Parser not implemented. Contact developer if you want this supported.",
            element_data,
            format_bytes_as_hex(element_data),
        )

    def __parse_mobility_domain_element(self, element_data):
        if self is not None:
            self.amendments.append("r")
        return ""

    @staticmethod
    def __parse_supported_operating_classes_element(element_data):
        body = list(memoryview(element_data))
        return f"Current Operating Class: {body[0]}"

    def __parse_rm_enabled_capabilities_element(self, element_data):
        if self is not None:
            self.amendments.append("k")
        return ""

    @staticmethod
    def __parse_multiple_bssid_element(element_data):
        body = list(memoryview(element_data))
        return f"Max BSSID Indicator: {body[0]}"

    def __parse_extended_capabilities(self, element_data):
        out = ""
        body = list(memoryview(element_data))
        out = f"Octets: {len(body)}, 0x{element_data.hex()}"
        if len(body) > 2:
            if get_bit(body[2], 3):  # octet 3, bit 4 ... (or bit 19 for BSS Transition)
                if self is not None:
                    self.amendments.append("v")
        return out

    @staticmethod
    def __parse_symbol_proprietary(element_data):
        body = list(memoryview(element_data))
        zero, one, two = [body[i] for i in [0, 1, 2]]
        convert_mac_address_to_string([zero, one, two])
        sub_body = [element_data[i : i + 1] for i in range(len(element_data))]
        out = ""
        # https://github.com/wireshark/wireshark/commit/44129c6ded87914461d48190918fb2b29dd93105
        if len(body) < 3:
            return f"length {len(body)} wrong must be >= 3"

        assoc_clients = int(body[3] + body[4])
        load_kbps = int.from_bytes(sub_body[5] + sub_body[6], "little")
        load_pps = int.from_bytes(sub_body[7] + sub_body[8], "little")
        client_txpower = int(body[9] + body[10])
        timestamp = ""  # this is 4 bytes following the previous
        out += f"Associated Clients {assoc_clients}, Load {load_kbps} Kbps, Load {load_pps} pkt/s"
        out += f"\nDesired Client Tx Power: {client_txpower}, Timestamp (developer did not do this yet)"
        # if mac == "00:a0:f8":  # Zebra Technologies
        #     pass

        return out

    def __parse_cisco_ccx1_ckip_device_name(self, element_data):
        body = list(memoryview(element_data))
        clients = body[26]
        apname = body[10:]
        apname = "".join([chr(i) for i in apname[:-5]])
        if self is not None:
            if not self.apname.value or len(apname) > len(self.apname.value):
                self.apname.value = apname
        return f"AP Name: {apname}, Clients: {clients}"

    def __parse_reduced_neighbor_report(self, element_data):
        if self is not None:
            self.has_rnr = True

        body = list(memoryview(element_data))
        reserved_lengths = {0, 3, 4, 10, 14, 15}
        offset = 0
        blocks = []

        while offset + 4 <= len(body):
            header = body[offset]
            tbtt_info_field_type = header & 0x03
            filtered_neighbor_ap = (header & 0x04) >> 2
            reserved = (header & 0x08) >> 3
            tbtt_information_count = (header >> 4) & 0x0F
            tbtt_information_length = body[offset + 1]
            operating_class = body[offset + 2]
            channel_number = body[offset + 3]
            offset += 4

            lines = [
                f"TBTT Info Field Type: {tbtt_info_field_type}",
                f"Filtered Neighbor AP: {filtered_neighbor_ap}",
                f"Reserved: {reserved}",
                f"TBTT Info Count: {tbtt_information_count}",
                f"TBTT Info Length: {tbtt_information_length}",
                (
                    f"Operating Class: {operating_class}, "
                    f"Channel number: {channel_number}"
                ),
            ]
            raw_tbtt = (
                tbtt_info_field_type != 0 or tbtt_information_length in reserved_lengths
            )
            truncated = False
            for tbtt_count in range(tbtt_information_count + 1):
                end = offset + tbtt_information_length
                if tbtt_information_length and end > len(body):
                    truncated = True
                    break
                chunk = body[offset:end]
                offset = end
                if raw_tbtt:
                    shown = format_bytes_as_hex(bytes(chunk))
                    if shown:
                        lines.append(f"TBTT {tbtt_count}: {shown}")
                    else:
                        lines.append(f"TBTT {tbtt_count}:")
                    continue
                # self is None when called from decode_bytefile_ies
                parsed_info = WirelessNetworkBss._parse_tbtt_info_field(
                    self, chunk, tbtt_count, operating_class, channel_number
                )
                if parsed_info:
                    lines.append(parsed_info.removeprefix("\n"))
                else:
                    lines[-1] += ", problem"
            blocks.append("\n".join(lines))
            if truncated:
                break

        return "\n".join(blocks)

    def _parse_tbtt_info_field(
        self, tbtt_info, tbtt_count, operating_class, channel_number
    ):
        """Parse a single TBTT information field based on its length."""
        if len(tbtt_info) == 0:
            return ""

        offset = 0
        base_out = f"\nTBTT {tbtt_count}:"

        # TBTT Offset (always present, 1 octet)
        neighbor_ap_tbtt_offset = tbtt_info[offset]
        offset += 1

        if neighbor_ap_tbtt_offset == 255:
            base_out += "\n  TBTT Offset: Unknown (255)"
        else:
            base_out += f"\n  TBTT Offset: {neighbor_ap_tbtt_offset}"

        bssid = ""
        shortssid = ""
        twentymhzpsd = 0
        same_ssid = False
        multiple_bssid = False
        transmitted_bssid = False
        unsolicited_probe_resp_active = False
        co_located_ap = False

        # MLD parameters (Wi-Fi 7)
        ap_mld_id = None
        link_id = None
        bss_params_change_count = None
        all_updates_included = False
        disabled_link_indication = False

        # BSSID (6 octets, if present)
        if offset + 6 <= len(tbtt_info):
            bssid_bytes = tbtt_info[offset : offset + 6]
            bssid = convert_mac_address_to_string(list(bssid_bytes))
            base_out += f", BSSID: {bssid}"
            offset += 6

        # Short SSID (4 octets, if present)
        if offset + 4 <= len(tbtt_info):
            shortssid_bytes = tbtt_info[offset : offset + 4]
            shortssid = f"0x{int.from_bytes(shortssid_bytes, byteorder='little'):08x}"
            base_out += f", Short SSID: {shortssid}"
            offset += 4

        # BSS Parameters (1 octet, if present)
        if offset < len(tbtt_info):
            bss_params = tbtt_info[offset]
            offset += 1

            oct_recommended = bool(bss_params & 0x01)
            same_ssid = bool(bss_params & 0x02)
            multiple_bssid = bool(bss_params & 0x04)
            transmitted_bssid = bool(bss_params & 0x08)
            ess_with_2g_or_5g_co_located_ap = bool(bss_params & 0x10)
            unsolicited_probe_resp_active = bool(bss_params & 0x20)
            co_located_ap = bool(bss_params & 0x40)

            if oct_recommended:
                base_out += ", OCT recommended"
            if same_ssid:
                base_out += ", Same SSID"
            if multiple_bssid:
                base_out += ", Multiple BSSID"
            if transmitted_bssid:
                base_out += ", Transmitted BSSID"
            if ess_with_2g_or_5g_co_located_ap:
                base_out += ", member of ESS With 2.4/5 GHz Co-Located AP"
            if unsolicited_probe_resp_active:
                base_out += ", Unsolicited Probe Resp Active"
            if co_located_ap:
                base_out += ", Co-Located AP"

        # 20 MHz PSD (1 octet, if present)
        if offset < len(tbtt_info):
            psd_raw = tbtt_info[offset]
            offset += 1
            psd_signed = twos(psd_raw, 1)
            twentymhzpsd = psd_signed * 0.5
            if psd_signed == 127:
                base_out += "\n  20 MHz PSD: no limit"
            elif psd_signed == -128:
                base_out += "\n  20 MHz PSD: cannot be used"
            else:
                base_out += f"\n  20 MHz PSD: {twentymhzpsd} dBm/MHz"

        # MLD Parameters (3 octets, if present - Wi-Fi 7)
        if offset + 3 <= len(tbtt_info):
            mld_bytes = tbtt_info[offset : offset + 3]
            mld_params = int.from_bytes(mld_bytes, byteorder="little")

            ap_mld_id = mld_params & 0xFF  # B0-B7
            link_id = (mld_params >> 8) & 0x0F  # B8-B11
            bss_params_change_count = (mld_params >> 12) & 0xFF  # B12-B19
            all_updates_included = bool(mld_params & (1 << 20))  # B20
            disabled_link_indication = bool(mld_params & (1 << 21))  # B21
            # B22-B23 are reserved

            base_out += "\n  MLD Parameters:"
            base_out += f"\n    AP MLD ID: {ap_mld_id}"
            base_out += f"\n    Link ID: {link_id}"
            base_out += f"\n    BSS Parameters Change Count: {bss_params_change_count}"
            if all_updates_included:
                base_out += "\n    All Updates Included"
            if disabled_link_indication:
                base_out += "\n    Disabled Link Indication"

            offset += 3

            if offset < len(tbtt_info):
                for line in WirelessNetworkBss._format_enhanced_critical_updates(
                    tbtt_info[offset]
                ):
                    base_out += f"\n  {line}"
                offset += 1

        if self is None:
            return base_out

        # Determine channel width
        width = "--"
        if operating_class == 1:
            width = "20"
        if operating_class == 2:
            width = "20"
        if operating_class == 3:
            width = "20"
        if operating_class == 4:
            width = "20"
        if operating_class == 5:
            width = "20"
        if operating_class == 12:
            width = "20"
        if operating_class == 22:
            width = "40"
        if operating_class == 23:
            width = "40"
        if operating_class == 24:
            width = "40"
        if operating_class == 25:
            width = "40"
        if operating_class == 26:
            width = "40"
        if operating_class == 27:
            width = "40"
        if operating_class == 28:
            width = "40"
        if operating_class == 29:
            width = "40"
        if operating_class == 30:
            width = "40"
        if operating_class == 31:
            width = "40"
        if operating_class == 32:
            width = "40"
        if operating_class == 33:
            width = "40"
        if operating_class == 81 or operating_class == 82:
            width = "20"
        elif operating_class == 83 or operating_class == 84:
            width = "40"
        elif operating_class == 115:
            width = "20"
        elif operating_class == 116 or operating_class == 117:
            width = "40"
        elif operating_class == 118:
            width = "20"
        elif operating_class == 119 or operating_class == 120:
            width = "40"
        elif operating_class == 121:
            width = "20"
        elif operating_class == 122 or operating_class == 123:
            width = "40"
        elif operating_class == 124 or operating_class == 125:
            width = "20"
        elif operating_class == 126 or operating_class == 127:
            width = "40"
        elif operating_class == 128:
            width = "80"
        elif operating_class == 129:
            width = "160"
        elif operating_class == 130:
            width = "80"
        elif operating_class == 131:
            width = "20"
        elif operating_class == 132:
            width = "40"
        elif operating_class == 133:
            width = "80"
        elif operating_class == 134:
            width = "160"
        elif operating_class == 135:
            width = "80+80"
        elif operating_class == 136:
            width = "20"

        rnr_shortssid = RNR_SHORT_SSID(shortssid)
        rnr_bssid = RNR_BSSID(bssid)
        rnr_channel = RNR_CHANNEL(channel_number, width)
        rnr_freq = RNR_FREQ(channel_number, operating_class)

        try:
            rnr_freq.value = f"{float(int(rnr_freq.value) / 1000):.3f}"
        except ValueError:
            rnr_freq.value = "0.000"

        rnr_twentymhzpsd = RNR_TWENTY_MHZ_PSD(twentymhzpsd)
        rnr_samessid = RNR_SAME_SSID(same_ssid)
        rnr_multiplebssid = RNR_MULTIPLE_BSSID(multiple_bssid)
        rnr_transmittedbssid = RNR_TRANSMITTED_BSSID(transmitted_bssid)
        rnr_upractive = RNR_UPR_ACTIVE(unsolicited_probe_resp_active)
        RNR_TBTT(tbtt_count)
        rnr_tbtt_offset = RNR_TBTT_OFFSET(neighbor_ap_tbtt_offset)
        rnr_colocatedap = RNR_COLOCATED_AP(co_located_ap)

        oob_bssid = OOB_BSSID(self.bssid.value if self.bssid else "--")
        oob_rssi = OOB_RSSI(self.rssi.value if self.rssi else "--")
        oob_ssid = OOB_SSID(self.ssid.value if self.ssid else "")
        oob_channel = OOB_CHANNEL(
            self.channel_number.value if self.channel_number else "--"
        )

        rnr_mld_id = RNR_AP_MLD_ID(ap_mld_id)
        rnr_link_id = RNR_LINK_ID(link_id)
        rnr_bss_params_change_count = RNR_BSS_PARAMS_CHANGE_COUNT(
            bss_params_change_count
        )
        rnr_all_updates_included = RNR_ALL_UPDATES_INCLUDED(all_updates_included)
        rnr_disabled_link = RNR_DISABLED_LINK(disabled_link_indication)

        rnr = RNR(
            oob_ssid,
            oob_bssid,
            oob_rssi,
            oob_channel,
            rnr_channel,
            rnr_freq,
            rnr_tbtt_offset,
            rnr_bssid,
            rnr_shortssid,
            rnr_samessid,
            rnr_multiplebssid,
            rnr_transmittedbssid,
            rnr_upractive,
            rnr_colocatedap,
            rnr_twentymhzpsd,
            rnr_mld_id,
            rnr_link_id,
            rnr_bss_params_change_count,
            rnr_all_updates_included,
            rnr_disabled_link,
        )

        self.rnrs.append(rnr)

        return base_out

    @staticmethod
    def __parse_rsn_extension(element_data):
        body = list(memoryview(element_data))

        supported = []

        # field length
        # get_bit(body[0], 0)
        # get_bit(body[0], 1)
        # get_bit(body[0], 2)
        # get_bit(body[0], 3)

        # protected TWT operations support
        protected_twt = get_bit(body[0], 4)
        if protected_twt:
            supported.append("Protected TWT Operations Support")
        # sae hash-to-element
        sae_hash_to_element = get_bit(body[0], 5)
        if sae_hash_to_element:
            supported.append("SAE hash-to-element")

        # reserved
        # get_bit(body[0], 6)
        # get_bit(body[0], 7)

        return ", ".join(supported)

    @dataclass
    class WPS_Data_Element:
        description: str
        id: str
        length: int
        data: str

    @staticmethod
    def __parse_vendor_specific_element(self, element_data):
        """
        the IEEE has assigned organizationally unique IDs both of 24-bit length (OUI and CID)
        and longer length. In the latter case specific OUI values are shared over
        multiple organizations, e.g., using 36-bit length identifiers (OUI-36)
        (see IEEE Registration Authority [B19], [B20]).

        the length of the Organization Identifier field (j) is the minimum number of octets
        required to contain the entire organizationally unique identifier,
        and the first 3 octets contain the OUI or CID portion of the identifier.

        thus, the Organization Identifier field is 3 octets in length if the organizationally
        unique identifier is an OUI, or 5 octets in length if the organizationally unique
        identifier is an OUI-36.

        field: element id | length | organization identifier | vendor specific content
        octet: 1          | 1      | j                       | variable

        if the length of the organizationally unique identifier is not an integer number of octets,
         the least significant bits of the last octet are specified by the organization identified.

        notE—For example, for the organizationally unique identifier 0x0050C24A4,
        the Organization Identifier field would contain 0x0050C24A4y where y represents the
        four least significant bits of the fifth octet of the field.

        the value of y is specified by the organization whose identifier is 0x0050C24A4.
        """
        log = logging.getLogger(__name__)
        memoryview_body = list(memoryview(element_data))

        if len(memoryview_body) < 4:
            log.debug(f"Vendor IE too short: {len(memoryview_body)} bytes")
            return "truncated vendor IE"

        zero, one, two, three = [memoryview_body[i] for i in [0, 1, 2, 3]]
        oui3 = convert_mac_address_to_string([zero, one, two]).upper()
        oui = convert_mac_address_to_string([zero, one, two, three])
        element_body = [element_data[i : i + 1] for i in range(len(element_data))]
        vendor_oui_type = int.from_bytes(element_body[3], "little")
        out = ""
        apname = ""
        if "8c:fd:f0" in oui:
            out = f"Qualcomm Inc, Subtype: {vendor_oui_type}"
            return out
        if "50:6f:9a:0a" in oui:
            out = "Wi-Fi Alliance"
            return out
        if "50:6f:9a:09" in oui:  # Wi-Fi Alliance P2P
            out = "Wi-Fi Alliance: P2P"
            return out
        if "50:6f:9a:16" in oui:  # Wi-Fi Alliance MBO
            out = "Wi-Fi Alliance: Multi Band Operation (MBO)"
            return out
        if "50:6f:9a:1c" in oui:  # Wi-Fi Alliance OWE Transition Mode
            o1, o2, o3, o4, o5, o6 = [memoryview_body[i] for i in [4, 5, 6, 7, 8, 9]]
            owe_bssid = convert_mac_address_to_string([o1, o2, o3, o4, o5, o6])
            int(memoryview_body[10])
            owe_ssid = "".join([chr(i) for i in memoryview_body[11:]])
            out = "Wi-Fi Alliance: OWE Transition Mode"
            out += f"\n  BSSID: {owe_bssid}, SSID: {owe_ssid}"
            return out
        if "00:0b:86" in oui:  # Aruba
            out = "OUI: 00:0b:86 (HPE Aruba Networking)"
            if vendor_oui_type == 1:
                oui_subtype = int.from_bytes(element_body[4], "little")
                if oui_subtype == 1:  # CAC
                    out += f", Version: {vendor_oui_type}, Subtype {oui_subtype}, CAC"
                elif oui_subtype == 2:  # Mesh
                    out += f", Version: {vendor_oui_type}, Subtype {oui_subtype}, Mesh"
                elif oui_subtype == 3:  # AP Name
                    # element_body[5]
                    apname = remove_control_chars(
                        "".join([chr(i) for i in memoryview_body[6:]])
                    )
                    # EID 221 (len=20): OUI: 00:0b:86 Subtype: 1 Data b'\x00\x0b\x86\x01\x03\x00Josh_Schmelzle'
                    out += f", Version: {vendor_oui_type}, Subtype {oui_subtype}, AP Name: {apname}"
                    if self is not None:
                        self.apname.value = apname
                elif oui_subtype == 4:  # ARM
                    ie_subtype = int.from_bytes(element_body[5], "little")
                    out += f", Version: {vendor_oui_type}, Subtype {oui_subtype}, ARM"
                    if ie_subtype == 8:
                        out += " from a beacon"
                        log.debug(
                            f"ARM IE version {vendor_oui_type}, type {oui_subtype}, subtype {ie_subtype}, from a beacon"
                        )
                    elif ie_subtype == 4:
                        eirp_raw = memoryview_body[6] & 0xFF
                        eirp_dbm = eirp_raw * 4
                        if eirp_raw > 50:
                            log.warning(
                                f"Unusual EIRP value in ARM IE: raw={eirp_raw}, calculated={eirp_dbm:.1f} dBm"
                            )
                            out += f" EIRP: {eirp_dbm:.1f} dBm (raw: {eirp_raw})"
                        else:
                            out += f" EIRP: {eirp_dbm:.1f} dBm"
                        log.debug(
                            f"ARM IE version {vendor_oui_type}, type {oui_subtype}, subtype {ie_subtype}, EIRP {eirp_dbm}"
                        )
                elif oui_subtype == 5:  # SLB
                    out += f", Version: {vendor_oui_type}, Subtype {oui_subtype}, SLB"
                elif oui_subtype == 6:  # SJ_LOOP_PROTECT
                    out += f", Version: {vendor_oui_type}, Subtype {oui_subtype}, SJ_LOOP_PROTECT"
                elif oui_subtype == 7:  # Auto mesh
                    out += f", Version: {vendor_oui_type}, Subtype {oui_subtype}, Auto Mesh"
                elif oui_subtype == 8:  # LCI
                    out += f", Version: {vendor_oui_type}, Subtype {oui_subtype}, LCI"
                elif oui_subtype == 9:  # GPS
                    gps = ""
                    try:
                        data_start = 6

                        if len(memoryview_body) >= data_start + 51:
                            length = int(memoryview_body[data_start])
                            subversion = memoryview_body[data_start + 1]
                            hop = memoryview_body[data_start + 2]

                            # Extract doubles (8-byte values)
                            latitude_bytes = bytes(
                                memoryview_body[data_start + 3 : data_start + 11]
                            )
                            longitude_bytes = bytes(
                                memoryview_body[data_start + 11 : data_start + 19]
                            )
                            major_axis_bytes = bytes(
                                memoryview_body[data_start + 19 : data_start + 27]
                            )
                            minor_axis_bytes = bytes(
                                memoryview_body[data_start + 27 : data_start + 35]
                            )
                            orientation_bytes = bytes(
                                memoryview_body[data_start + 35 : data_start + 43]
                            )
                            distance_bytes = bytes(
                                memoryview_body[data_start + 43 : data_start + 51]
                            )

                            # Unpack network byte order (big-endian) doubles
                            latitude = struct.unpack(">d", latitude_bytes)[0]
                            longitude = struct.unpack(">d", longitude_bytes)[0]
                            major_axis = struct.unpack(">d", major_axis_bytes)[0]
                            minor_axis = struct.unpack(">d", minor_axis_bytes)[0]
                            orientation = struct.unpack(">d", orientation_bytes)[0]
                            distance = struct.unpack(">d", distance_bytes)[0]

                            valid_data = (
                                -90 <= latitude <= 90
                                and -180 <= longitude <= 180
                                and major_axis >= 0
                                and minor_axis >= 0
                                and 0 <= orientation <= 360
                            )
                            if valid_data:
                                # gps = (f"length: {length}, subversion: {subversion}, hop: {hop}, "
                                #     f"lat: {latitude:.6f}, long: {longitude:.6f}, "
                                #     f"major_axis: {major_axis:.2f}m, minor_axis: {minor_axis:.2f}m, "
                                #     f"orientation: {orientation:.2f}°, distance: {distance:.2f}m")
                                gps = (
                                    f"length: {length}, subver: {subversion}, hop: {hop}, "
                                    f"coords: [{latitude:.6f}, {longitude:.6f}], "
                                    f"ellipse: [{major_axis:.2f}m x {minor_axis:.2f}m, {orientation:.2f}°], "
                                    f"distance: {distance:.2f}m"
                                )
                            else:
                                gps = "invalid GPS data values"
                        else:
                            gps = "not enough expected data"
                    except Exception as e:
                        gps = "parsing error"
                        log.warning(
                            f"{self.bssid if self is not None else '-- BSSID'}: couldn't parse GPS ellipse IE: {str(e)}"
                        )
                    out += f", Version: {vendor_oui_type}, Subtype {oui_subtype}, GPS Ellipse: {gps}"
                elif oui_subtype == 10:  # AP Health
                    check = memoryview_body[5:]
                    if len(check) >= 5:
                        health_bytes = bytes(memoryview_body[6:10])
                        health_value = int.from_bytes(health_bytes, byteorder="big")
                        if health_value > 0xFFFFFFFF:
                            log.warning(
                                f"Input data exceeds 32 bits: 0x{health_value:x} ({health_value.bit_length()} bits)"
                            )
                            log.warning(
                                "AP Health IE specification only supports 32-bit values"
                            )
                            out += f", Version: {vendor_oui_type}, Subtype {oui_subtype}, AP Health IE: parser error"
                            return out

                        binary_repr = format(health_value, "032b")[::-1]
                        log.debug(f"AP Health IE value: 0x{health_value:08x}")
                        log.debug(f"Binary representation: {binary_repr}")

                        bit_positions = "Bit:   "
                        for i in range(0, 32):
                            bit_positions += f"{i:2d} "
                        log.debug(f"{bit_positions}")

                        binary_display = "Value: "
                        for bit in binary_repr:
                            binary_display += f" {bit} "
                        log.debug(f"{binary_display}")

                        field_ranges = [
                            ("v", 2, 0),  # version
                            ("i", 3, 3),  # ip_protocol
                            ("u", 4, 4),  # uplink
                            ("t", 7, 5),  # uplink_type
                            ("n", 11, 8),  # network_layer
                            ("p", 13, 12),  # proxy_server
                            ("a", 17, 14),  # activate
                            ("c", 20, 18),  # central
                            ("r", 31, 21),  # reserved
                        ]

                        field_markers = "Field: "
                        for i in range(0, 32):
                            field_char = " "
                            for code, high, low in field_ranges:
                                if low <= i <= high:
                                    field_char = code
                                    break
                            field_markers += f" {field_char} "
                        log.debug(f"{field_markers}")

                        log.debug(
                            "Legend: v=version (2-0), i=ip_protocol (3), u=uplink (4), t=uplink_type (7-5),"
                        )
                        log.debug(
                            "        n=network_layer (11-8), p=proxy_server (13-12), a=activate (17-14),"
                        )
                        log.debug("        c=central (20-18), r=reserved (31-21)")

                        version = health_value & 0x7  # bits 2-0
                        ip_protocol = (health_value >> 3) & 0x1  # bit 3
                        uplink = (health_value >> 4) & 0x1  # bit 4
                        uplink_type = (health_value >> 5) & 0x7  # bits 7-5
                        network_layer = (health_value >> 8) & 0xF  # bits 11-8
                        proxy_server = (health_value >> 12) & 0x3  # bits 13-12
                        activate = (health_value >> 14) & 0xF  # bits 17-14
                        central = (health_value >> 18) & 0x7  # bits 20-18
                        reserved = (health_value >> 21) & 0x7FF  # bits 31-21

                        version_map = {
                            0: "1",
                            1: "Reserved",
                            2: "Reserved",
                            3: "Reserved",
                            4: "Reserved",
                            5: "Reserved",
                            6: "Reserved",
                            7: "Reserved",
                        }
                        ip_protocol_map = {0: "IPv4", 1: "IPv6"}
                        uplink_map = {0: "Uplink existed", 1: "No uplink"}
                        uplink_type_map = {
                            0: "Ethernet",
                            1: "Modem",
                            2: "Mesh",
                            3: "Wi-Fi uplink",
                            4: "Reserved",
                            5: "Reserved",
                            6: "Reserved",
                            7: "Reserved",
                        }
                        network_layer_map = {
                            0: "Success",
                            1: "Missing IP",
                            2: "No IP address (PPPoE failure)",
                            3: "No IP address (DHCP failure)",
                            4: "Missing DGW IP address",
                            5: "Failed ARP/ND for DGW",
                            6: "NTP date & time sync failure",
                            7: "HCM status down",
                            8: "Reserved",
                            9: "Reserved",
                            10: "Reserved",
                            11: "Reserved",
                            12: "Reserved",
                            13: "Reserved",
                            14: "Reserved",
                            15: "Failure at previous layer",
                        }
                        proxy_server_map = {
                            0: "Success",
                            1: "Authentication failure",
                            2: "Proxy server connection error",
                            3: "Failure at previous layer",
                        }
                        activate_map = {
                            0: "Success",
                            1: "Unable to resolve A/AAAA",
                            2: "IP connection failure",
                            3: "HTTPS (TLS) failure",
                            4: "Mandatory upgrade failure",
                            5: "Slow mandatory upgrade",
                            6: "No provisioning rule",
                            7: "Invalid activate response",
                            8: "Reserved",
                            9: "Reserved",
                            10: "Reserved",
                            11: "Reserved",
                            12: "Reserved",
                            13: "Reserved",
                            14: "Reserved",
                            15: "Failure at previous layer",
                        }
                        central_map = {
                            0: "Success",
                            1: "Unable to resolve A/AAAA",
                            2: "IP connection failure",
                            3: "HTTPS (TLS) failure",
                            4: "Websocket (WSS) failure",
                            5: "No AP license",
                            6: "Other failure",
                            7: "Failure at previous layer",
                        }

                        ap_health_map = {
                            "version": {
                                "val": version,
                                "meaning": version_map.get(
                                    version, f"Unknown ({version})"
                                ),
                            },
                            "ip_protocol": {
                                "val": ip_protocol,
                                "meaning": ip_protocol_map.get(
                                    ip_protocol, f"Unknown ({ip_protocol})"
                                ),
                            },
                            "uplink": {
                                "val": uplink,
                                "meaning": uplink_map.get(
                                    uplink, f"Unknown ({uplink})"
                                ),
                            },
                            "uplink_type": {
                                "val": uplink_type,
                                "meaning": uplink_type_map.get(
                                    uplink_type, f"Unknown ({uplink_type})"
                                ),
                            },
                            "network_layer": {
                                "val": network_layer,
                                "meaning": network_layer_map.get(
                                    network_layer, f"Unknown ({network_layer})"
                                ),
                            },
                            "proxy_server": {
                                "val": proxy_server,
                                "meaning": proxy_server_map.get(
                                    proxy_server, f"Unknown ({proxy_server})"
                                ),
                            },
                            "activate": {
                                "val": activate,
                                "meaning": activate_map.get(
                                    activate, f"Unknown ({activate})"
                                ),
                            },
                            "central": {
                                "val": central,
                                "meaning": central_map.get(
                                    central, f"Unknown ({central})"
                                ),
                            },
                            "reserved": {"val": reserved},
                        }

                        reconstructed_value = (
                            version
                            | (ip_protocol << 3)
                            | (uplink << 4)
                            | (uplink_type << 5)
                            | (network_layer << 8)
                            | (proxy_server << 12)
                            | (activate << 14)
                            | (central << 18)
                            | (reserved << 21)
                        )

                        log.debug("AP Health IE extracted fields:")
                        log.debug(
                            f"  version (v): {version} -> {version_map.get(version, f'Unknown ({version})')}"
                        )
                        log.debug(
                            f"  ip_protocol (i): {ip_protocol} -> {ip_protocol_map.get(ip_protocol, f'Unknown ({ip_protocol})')}"
                        )
                        log.debug(
                            f"  uplink (u): {uplink} -> {uplink_map.get(uplink, f'Unknown ({uplink})')}"
                        )
                        log.debug(
                            f"  uplink_type (t): {uplink_type} -> {uplink_type_map.get(uplink_type, f'Unknown ({uplink_type})')}"
                        )
                        log.debug(
                            f"  network_layer (n): {network_layer} -> {network_layer_map.get(network_layer, f'Unknown ({network_layer})')}"
                        )
                        log.debug(
                            f"  proxy_server (p): {proxy_server} -> {proxy_server_map.get(proxy_server, f'Unknown ({proxy_server})')}"
                        )
                        log.debug(
                            f"  activate (a): {activate} -> {activate_map.get(activate, f'Unknown ({activate})')}"
                        )
                        log.debug(
                            f"  central (c): {central} -> {central_map.get(central, f'Unknown ({central})')}"
                        )
                        log.debug(f"  reserved (r): {reserved}")

                        ap_health = [
                            # f"Version: {ap_health_map['version']['meaning']}",
                            f"IP protocol: {ap_health_map['ip_protocol']['meaning']}",
                            f"Uplink: {ap_health_map['uplink']['meaning']}",
                            f"Uplink type: {ap_health_map['uplink_type']['meaning']}",
                            f"Network layer: {ap_health_map['network_layer']['meaning']}",
                            f"Proxy server: {ap_health_map['proxy_server']['meaning']}",
                            f"Activate: {ap_health_map['activate']['meaning']}",
                            f"Central: {ap_health_map['central']['meaning']}",
                            # f"Reserved: {ap_health_map['reserved']['val']}"
                        ]

                        summary = ""
                        for v in ap_health:
                            summary += f"\n  {v}"

                    else:
                        log.warning(
                            "Not enough data to extract AP Health IE from HPE Aruba Networking frame"
                        )
                        out += f", Version: {vendor_oui_type}, Subtype {oui_subtype}, AP Health IE: parser error"
                        return out

                    out += f", Version: {vendor_oui_type}, Subtype {oui_subtype}, AP Health: 0x{element_data[6:].hex()}{summary}"
            return out
        if "00:13:92" in oui:  # Ruckus
            out = f"OUI: {oui} (Ruckus Wireless)"
            if vendor_oui_type == 3:  # Ruckus AP name
                apname = remove_control_chars(
                    "".join([chr(i) for i in memoryview_body[4:]])
                )
                out += f", AP Name: {apname}"
                if self is not None:
                    self.apname.value = apname
            return out
        if "00:0c:42" in oui:  # MikroTik / Routerboard
            out = f"OUI: {oui} (MikroTik (Routerboard))"
            # log.debug(f"element_body type: {type(element_body)}, len: {len(element_body)}")
            # log.debug(f"element_body: {element_body.hex() if hasattr(element_body, 'hex') else element_body}")
            # log.debug(f"memoryview_body type: {type(memoryview_body)}")
            if vendor_oui_type == 0:
                pos = 6
                while pos + 2 <= len(element_body):
                    raw_subtype = element_body[pos]
                    raw_sublength = element_body[pos + 1]
                    # log.debug(f"pos: {pos}, raw_subtype: {raw_subtype} (type: {type(raw_subtype)}), raw_sublength: {raw_sublength} (type: {type(raw_sublength)})")
                    subtype = (
                        raw_subtype if isinstance(raw_subtype, int) else raw_subtype[0]
                    )
                    sublength = (
                        raw_sublength
                        if isinstance(raw_sublength, int)
                        else raw_sublength[0]
                    )
                    # log.debug(f"subtype: {subtype}, sublength: {sublength}")
                    if subtype == 1 and sublength == 30:
                        apname = remove_control_chars(
                            "".join(
                                [
                                    chr(i)
                                    for i in memoryview_body[
                                        pos + 12 : pos + 2 + sublength
                                    ]
                                ]
                            )
                        )
                        out += f", AP Name: {apname}"
                        if self is not None:
                            self.apname.value = apname
                        break
                    pos = pos + 2 + sublength
            return out
        if "00:19:77" in oui:  # Aerohive / Extreme
            out = f"OUI: {oui} (Extreme (Aerohive))"
            if vendor_oui_type == 33:  # Aerohive AP name
                version = int.from_bytes(element_body[4], "little")
                if version == 1:
                    apname = remove_control_chars(
                        "".join([chr(i) for i in memoryview_body[7:]])
                    )
                    out += f", AP Name: {apname}"
                    if self is not None:
                        self.apname.value = apname
                return out
        if "00:a0:f8" in oui:  # Zebra Technologies / WiNG / Extreme
            # EID 221 (len=18): OUI: 00:a0:f8 Subtype: 1 Data b'\x00\xa0\xf8\x01\x03\x01\x0f\xc0\x00\x00\x00\x06ap8533'
            out = f"OUI: {oui} (Extreme (WiNG))"
            if vendor_oui_type == 1:  # AP name
                # offset = element_body[4, 5, 6, 7, 8, 9, 10] #offset is 7 then + 1 for ap length
                element_body[11]
                apname = remove_control_chars(
                    "".join([chr(i) for i in memoryview_body[12:]])
                )
                out += f", AP Name: {apname}"
                if self is not None:
                    self.apname.value = apname
            return out
        if "5c:5b:35:01" in oui:  # Mist
            apname = remove_control_chars(
                "".join([chr(i) for i in memoryview_body[4:]])
            )
            out = (
                f"OUI: {oui} (Mist), Subtype: {memoryview_body[:1]}, AP Name: {apname}"
            )
            if self is not None:
                self.apname.value = apname
            return out
        if "84:80:94:00" in oui:  # Meter
            apname = remove_control_chars(
                "".join([chr(i) for i in memoryview_body[4:]])
            )
            out = (
                f"OUI: {oui} (Meter), Subtype: {memoryview_body[:1]}, AP Name: {apname}"
            )
            if self is not None:
                self.apname.value = apname
            return out
        if "00:11:74" in oui:  # Arista / Mojo
            out = f"OUI: {oui} (Arista (Mojo))"
            if vendor_oui_type == 0:
                subtype = memoryview_body[4]
                if subtype == 6:  # AP name
                    apname = remove_control_chars(
                        "".join([chr(i) for i in memoryview_body[6:]])
                    )
                    if self is not None:
                        self.apname.value = apname
                    out += f", Subtype: {subtype}, AP Name: {apname}"
                else:
                    out += f", Subtype: {subtype}"
            else:
                out += f", Vender OUI Type: {vendor_oui_type}"
            return out
        if "00:15:6d:01" in oui:  # Ubiquiti
            apname = remove_control_chars(
                "".join([chr(i) for i in memoryview_body[4:]])
            )
            out = f"OUI: {oui} (Ubiquiti), Subtype: {memoryview_body[:1]}, AP Name: {apname}"
            if self is not None:
                self.apname.value = apname
            return out
        if "dc:08:56" in oui:  # Alcatel-Lucent
            out = f"OUI: {oui} (Alcatel-Lucent)"
            if vendor_oui_type == 1:  # AP Name
                apname = remove_control_chars(
                    "".join([chr(i) for i in memoryview_body[4:]])
                )
                out += f", AP Name: {apname}"
                if self is not None:
                    self.apname.value = apname
            return out
        if "00:40:96" in oui:  # Cisco
            if vendor_oui_type == 0:
                out = "Cisco Aironet (0)"
            if vendor_oui_type == 1:
                out = "Cisco Aironet (1)"
            if vendor_oui_type == 3:
                out = "Cisco Aironet (3)"
            if vendor_oui_type == 11:
                out = "Cisco Aironet (11)"
            if vendor_oui_type == 20:
                out = "Cisco Aironet (20)"
            if vendor_oui_type == 47:  # Cisco AP Name v2
                apname = remove_control_chars(
                    "".join([chr(i) for i in memoryview_body[4:]])
                )
                out = f"OUI: {oui} (Cisco), Subtype: AP Name v2, AP Name: {apname}"
                if self is not None:
                    self.apname.value = apname
            return out
        if "00:50:f2:04" in oui:  # Device name here
            out = "Microsoft WPS"
            """
            Access Points must provide the Wi-Fi Protected Setup IE in all beacon and probe-response frames.
            Stations may provide the Wi-Fi Protected Setup IE in all probe-request frames

            Page 50 of spec:
            ----------------

            Wi-fi Protected Setup encodes information as attributes in a binary type identifier,
            length and value (TLV) format.

            The TLV format uses fields as defined in the TLV Format Table.
            TLVs are transmitted and/or saved in big endian byte order.

            The overall size occupied by each attribute will include an additional 4 bytes.

            - 2 bytes for the ID
            - 2 bytes for the length

            | Byte Offset | Field Length   | Field Name    | Description                    |
            | ----------- | -------------  | ------------- | ------------------------------ |
            | 0           | 2 Bytes        | AttributeType | Type identifier for attribute  |
            | 2           | 2 Bytes        | DataLength    | Length in bytes of data field  |
            | 4           | 0-0xFFFF bytes | Data          | Attribute data                 |

            Most Wi-Fi Protected Setup attributes are simple data structures. Some are nested data structures that
            contain other TLV attributes.

            here are a few:

            | Description                | ID (Type) | DataLength |
            | -------------------------- | --------- | ---------- |
            | Version                    | 0x104a    | 2B         |
            | WiFi Protected Setup State | 0x1044    | 2B         |
            | Vendor Extension           | 0x1049    | 2B         |
            | Device Name                | 0x1011    | 2B         |
            | Primary Device Type        | 0x1054    | 2B         |
            | Device Name                | 0x1011    | <= 32B     |
            | Model Number               | 0x1024    | <= 32B     |
            | Model Name                 | 0x1023    | <= 32B     |
            | Serial Number              | 0x1042    | <= 32B     |
            """

            WPS_Attribute_Tuple = namedtuple(
                "WPS_Attribute_Tuple", ["desc", "lenbytes"]
            )
            WPS_Attributes = {
                "104a": WPS_Attribute_Tuple(desc="Version", lenbytes="1B (int)"),
                "1044": WPS_Attribute_Tuple(
                    desc="WiFi Protected Setup State", lenbytes="1B"
                ),
                "1049": WPS_Attribute_Tuple(
                    desc="Vendor Extension", lenbytes="<=1024B"
                ),
                "1054": WPS_Attribute_Tuple(desc="Primary Device Type", lenbytes="8B"),
                "103b": WPS_Attribute_Tuple(desc="Response Type", lenbytes="1B"),
                "1041": WPS_Attribute_Tuple(desc="Selected Registrar", lenbytes="Bool"),
                "103c": WPS_Attribute_Tuple(desc="RF Bands", lenbytes="1B"),
                "1011": WPS_Attribute_Tuple(desc="Device Name", lenbytes="<32B"),
                "1047": WPS_Attribute_Tuple(desc="UUID-E", lenbytes="16B"),
                "1057": WPS_Attribute_Tuple(desc="AP Setup Locked", lenbytes="Bool"),
                "1021": WPS_Attribute_Tuple(desc="Manufacturer", lenbytes="<= 64B"),
                "1023": WPS_Attribute_Tuple(desc="Model Name", lenbytes="<= 32B"),
                "1024": WPS_Attribute_Tuple(desc="Model Number", lenbytes="<= 32B"),
                "1012": WPS_Attribute_Tuple(desc="Device Password ID", lenbytes="2B"),
                "1042": WPS_Attribute_Tuple(desc="Serial Number", lenbytes="<= 32B"),
                "1053": WPS_Attribute_Tuple(
                    desc="Selected Registrar Config Methods", lenbytes="2B"
                ),
                "1008": WPS_Attribute_Tuple(desc="Config Methods", lenbytes="2B"),
                "1058": WPS_Attribute_Tuple(
                    desc="Application Extension", lenbytes="<= 512B"
                ),
            }

            ln = len(memoryview(element_data[4:]))
            element_data_iterator = iter(element_data[4:])

            idx = 0

            def get_next_hex(it: iter):
                return f"{next(it):02x}"

            for _ in range(ln):
                attribute_id = ""
                for _ in range(2):  # id is two bytes
                    attribute_id += get_next_hex(element_data_iterator)

                wps_attribute = WPS_Attributes.get(attribute_id)

                if wps_attribute is None:
                    out = f"couldn't decode WPS attribute {attribute_id}"
                    log.warning(
                        f"{self.bssid}: couldn't decode WPS attribute {attribute_id}"
                    )
                    break

                attribute_length = ""
                for _ in range(2):  # len is two bytes
                    attribute_length += get_next_hex(element_data_iterator)

                attribute_length = int(attribute_length, 16)

                data = ""

                for _ in range(attribute_length):  # data is variable length
                    data += get_next_hex(element_data_iterator)

                # print(f"{attribute_id} {wps_attribute.desc} {bytes.fromhex(data).decode('ISO-8859-1')}")
                if wps_attribute.desc == "Version":
                    """
                    Version specifies the Easy Setup version.
                    The one-byte field is broken into a four-bit major part using the top MSBs and
                    four-bit minor part using the LSBs. As an example, version 3.2 would be 0x32.
                    """
                    out += f"\n  Version: 0x{data}"

                decoded = bytes.fromhex(data).decode("ISO-8859-1")

                if wps_attribute.desc == "Application Extension":
                    out += "\n  Application Extension parser not implemented. Contact developer if you want this supported."

                if wps_attribute.desc == "Manufacturer":
                    out += f"\n  Manufacturer: {decoded}" if data == 0 else ""

                if wps_attribute.desc == "Model Name":
                    out += f"\n  Model Name: {decoded}" if data == 0 else ""

                if wps_attribute.desc == "Model Number":
                    out += f"\n  Model Number: {decoded}" if data == 0 else ""

                if wps_attribute.desc == "Serial Number":
                    out += f"\n  Serial Number: {decoded}" if data == 0 else ""

                if wps_attribute.desc == "Device Name":
                    apname = remove_control_chars(bytes.fromhex(data).decode("utf-8"))
                    out += f"\n  Device Name: {apname}"
                    if self is not None:
                        self.apname.value = apname

                idx += 4 + attribute_length
                if idx >= ln:
                    break
            return out
        if "00:50:f2:11" in oui:
            out = "Microsoft"
            return out
        if "00:50:f2:01" in oui:
            return WirelessNetworkBss.__parse_wpa_element(self, element_data)
        if (
            "00:50:f2:02" in oui
        ):  # WMM Information Element and # WMM/WME Parameter Element
            if vendor_oui_type == 2:
                if self is not None:
                    if "e" not in self.amendments:
                        self.amendments.append("e")
                oui_subtype = int.from_bytes(element_body[4], "little")
                version = int.from_bytes(element_body[5], "little")
                qos = element_body[6]
                if oui_subtype == 0:  # WMM Information Element
                    # print(
                    #    f"oui_subtype 0 under WMM information element for {self.bssid}"
                    # )
                    U_APSD = get_bit(memoryview_body[0], 7)
                    RESERVED = (
                        get_bit(memoryview_body[0], 6)
                        + get_bit(memoryview_body[0], 5)
                        + get_bit(memoryview_body[0], 4)
                    )
                    PARAMETER_SET = (
                        get_bit(memoryview_body[0], 3)
                        + get_bit(memoryview_body[0], 2)
                        + get_bit(memoryview_body[0], 1)
                        + get_bit(memoryview_body[0], 0)
                    )
                    out += (
                        f"Subtype {oui_subtype}, Version {version}, QoS 0x{qos.hex()}\n"
                    )
                    U_APSD = int(get_bit(memoryview_body[6], 7))
                    PARAMETER_SET_FIELD0 = int(get_bit(memoryview_body[6], 0))
                    PARAMETER_SET_FIELD1 = int(get_bit(memoryview_body[6], 1))
                    PARAMETER_SET_FIELD2 = int(get_bit(memoryview_body[6], 2))
                    PARAMETER_SET_FIELD3 = int(get_bit(memoryview_body[6], 3))
                    PARAMETER_SET = "0x{}".format(
                        int(
                            f"{PARAMETER_SET_FIELD3}{PARAMETER_SET_FIELD2}{PARAMETER_SET_FIELD1}{PARAMETER_SET_FIELD0}",
                            2,
                        )
                    )
                    QOS_RESERVED_FIELD4 = int(get_bit(memoryview_body[6], 4))
                    QOS_RESERVED_FIELD5 = int(get_bit(memoryview_body[6], 5))
                    QOS_RESERVED_FIELD6 = int(get_bit(memoryview_body[6], 6))
                    QOS_RESERVED = "0x{}".format(
                        int(
                            f"{QOS_RESERVED_FIELD6}{QOS_RESERVED_FIELD5}{QOS_RESERVED_FIELD4}",
                            2,
                        )
                    )
                    out += f"{U_APSD}... .... U-APSD\n"
                    out += f".... {PARAMETER_SET_FIELD3}{PARAMETER_SET_FIELD2}{PARAMETER_SET_FIELD1}{PARAMETER_SET_FIELD0} Parameter Set Count: {PARAMETER_SET}\n"
                    out += f".{QOS_RESERVED_FIELD6}{QOS_RESERVED_FIELD5}{QOS_RESERVED_FIELD4} .... Reserved: {QOS_RESERVED}"
                    if self is not None:
                        pass  # print(f"{self.bssid}({self.ssid.value}): WMM subtype 0 - {memoryview_body}\n{out}")

                if oui_subtype == 1:  # WMM/WME Parameter Element
                    out += (
                        f"Subtype {oui_subtype}, Version {version}, QoS 0x{qos.hex()}\n"
                    )
                    U_APSD = get_bit(memoryview_body[6], 7)
                    PARAMETER_SET_FIELD0 = get_bit(memoryview_body[6], 0)
                    PARAMETER_SET_FIELD1 = get_bit(memoryview_body[6], 1)
                    PARAMETER_SET_FIELD2 = get_bit(memoryview_body[6], 2)
                    PARAMETER_SET_FIELD3 = get_bit(memoryview_body[6], 3)
                    PARAMETER_SET = "0x{}".format(
                        int(
                            f"{int(PARAMETER_SET_FIELD3)}{int(PARAMETER_SET_FIELD2)}{int(PARAMETER_SET_FIELD1)}{int(PARAMETER_SET_FIELD0)}",
                            2,
                        )
                    )
                    QOS_RESERVED_FIELD4 = get_bit(memoryview_body[6], 4)
                    QOS_RESERVED_FIELD5 = get_bit(memoryview_body[6], 5)
                    QOS_RESERVED_FIELD6 = get_bit(memoryview_body[6], 6)
                    QOS_RESERVED = "0x{}".format(
                        int(
                            f"{int(QOS_RESERVED_FIELD6)}{int(QOS_RESERVED_FIELD5)}{int(QOS_RESERVED_FIELD4)}",
                            2,
                        )
                    )
                    out += "  {}... .... U-APSD: {}\n".format(
                        int(U_APSD), "Enabled" if U_APSD else "Disabled"
                    )
                    out += f"  .... {int(PARAMETER_SET_FIELD3)}{int(PARAMETER_SET_FIELD2)}{int(PARAMETER_SET_FIELD1)}{int(PARAMETER_SET_FIELD0)} Parameter Set Count: {PARAMETER_SET}\n"
                    out += f"  .{int(QOS_RESERVED_FIELD6)}{int(QOS_RESERVED_FIELD5)}{int(QOS_RESERVED_FIELD4)} .... Reserved: {QOS_RESERVED}\n"
                    RESERVED = int.from_bytes(element_body[7], "little")
                    out += f"Reserved: {hex(RESERVED)}"

                    def PARSE_AC_PARAMETER(memview_body, element_body):
                        AIFSN_FIELD0 = get_bit(memview_body[0], 0)
                        AIFSN_FIELD1 = get_bit(memview_body[0], 1)
                        AIFSN_FIELD2 = get_bit(memview_body[0], 2)
                        AIFSN_FIELD3 = get_bit(memview_body[0], 3)
                        AIFSN = int(
                            f"{int(AIFSN_FIELD3)}{int(AIFSN_FIELD2)}{int(AIFSN_FIELD1)}{int(AIFSN_FIELD0)}",
                            2,
                        )
                        ACM = get_bit(memview_body[0], 4)
                        ACI_FIELD5 = get_bit(memview_body[0], 5)
                        ACI_FIELD6 = get_bit(memview_body[0], 6)
                        ACI = int(f"{int(ACI_FIELD6)}{int(ACI_FIELD5)}", 2)

                        def GET_ACI_TO_AC(ACI):
                            if ACI == 0:
                                return ["Best Effort", "BE"]
                            if ACI == 1:
                                return ["Background", "BK"]
                            if ACI == 2:
                                return ["Video", "VI"]
                            if ACI == 3:
                                return ["Voice", "VO"]
                            return ["Unknown", "NA"]

                        ACI_NAME = GET_ACI_TO_AC(ACI)

                        if self is not None:
                            if ACI == 0:
                                self.besteffort_acm.value = int(ACM)
                            if ACI == 1:
                                self.background_acm.value = int(ACM)
                            if ACI == 2:
                                self.video_acm.value = int(ACM)
                            if ACI == 3:
                                self.voice_acm.value = int(ACM)

                        get_bit(memview_body[0], 7)
                        element_body[0]

                        ECWmin0 = get_bit(memview_body[1], 0)
                        ECWmin1 = get_bit(memview_body[1], 1)
                        ECWmin2 = get_bit(memview_body[1], 2)
                        ECWmin3 = get_bit(memview_body[1], 3)

                        ECWmin = int(
                            f"{int(ECWmin3)}{int(ECWmin2)}{int(ECWmin1)}{int(ECWmin0)}",
                            2,
                        )

                        CWmin = 2**ECWmin - 1

                        ECWmax4 = get_bit(memview_body[1], 4)
                        ECWmax5 = get_bit(memview_body[1], 5)
                        ECWmax6 = get_bit(memview_body[1], 6)
                        ECWmax7 = get_bit(memview_body[1], 7)

                        ECWmax = int(
                            f"{int(ECWmax7)}{int(ECWmax6)}{int(ECWmax5)}{int(ECWmax4)}",
                            2,
                        )

                        CWmax = 2**ECWmax - 1

                        element_body[1]
                        TXOP_LIMIT = int.from_bytes(
                            element_body[2] + element_body[3], "little"
                        )

                        out = ""
                        out += "\n ACI {} ({}/{}):\n  ACM: {}, AIFSN: {}, ECWmin/ECWmax: {}/{} (CWmin/max {}/{}), TXOP Limit: {}".format(
                            ACI,
                            ACI_NAME[0],
                            ACI_NAME[1],
                            # BE_ACI_AIFSN.hex(),
                            "Enabled" if ACM else "Disabled",
                            AIFSN,
                            ECWmin,
                            ECWmax,
                            CWmin,
                            CWmax,
                            TXOP_LIMIT,
                        )
                        return out

                    out += "\nAC Parameters:"
                    out += PARSE_AC_PARAMETER(memoryview_body[8:], element_body[8:])
                    out += PARSE_AC_PARAMETER(memoryview_body[12:], element_body[12:])
                    out += PARSE_AC_PARAMETER(memoryview_body[16:], element_body[16:])
                    out += PARSE_AC_PARAMETER(memoryview_body[20:], element_body[20:])
                if oui_subtype == 2:  # TSPEC Element
                    pass
                return out

        if oui3 in VENDOR_SPECIFIC_DICT:
            vendor = VENDOR_SPECIFIC_DICT[oui3].friendly
            return f"Vendor OUI: {oui3} ({vendor}) - {' '.join(d.hex() for d in element_body[3:])}"
        if self is not None:
            self.log.debug(
                f"Unknown vendor OUI ({oui}) in vendor specific IE (221) detected on {self.ssid.value} ({self.bssid.value}) on channel {self.channel_number} ({self.channel_frequency.value}) {self.rssi} dBm"
            )
        return f"OUI: {oui}"

    def __parse_extension_tag_element(self, element_data):
        """
        elements are defined to have a common general format consisting of a 1 octet Element ID field, a 1 octet
        length field, an optional 1 octet Element ID Extension field, and a variable-length element-specific
        information field. Each element is identified by the contents of the Element ID and, when present, Element
        id Extension fields as defined in this standard. An Extended Element ID is a combination of an Element ID
        and an Element ID Extension for those elements that have a defined Element ID Extension. The Length field
        specifies the number of octets following the Length field.

        the presence of the Element ID Extension field is determined by the Element ID field.
        """
        if not element_data:
            return None, "truncated extension element"

        eid_ext = element_data[0]
        body = list(memoryview(element_data))
        out = ""
        ext_tag_name = EXTENSION_IE_DICT.get(eid_ext, None)

        if self is not None:
            self.exie_numbers.append(str(eid_ext))

        if ext_tag_name is None:
            raw = format_bytes_as_hex(element_data)
            decoded = (
                "Parser not implemented. Contact developer if you want this supported."
            )
            if raw:
                decoded = f"{decoded} {raw}"
            return eid_ext, decoded

        six_ghz_width = ""
        six_ghz_channel = ""
        six_ghz_frequency = ""
        bss_color = ""

        # based on Aruba AP515 802.11ax pcap.
        if eid_ext == 35:  # HE Capabilities
            he_mac_cap_oct1 = 1
            he_mac_cap_oct3 = 3
            he_mac_cap_oct5 = 5
            he_mac_cap_oct6 = 6

            caps = []
            if get_bit(body[he_mac_cap_oct1], 0):
                caps.append("+HTC HE Supported")
            if get_bit(body[he_mac_cap_oct1], 1):
                caps.append("TWT Requester")
            if get_bit(body[he_mac_cap_oct1], 2):
                caps.append("TWT Responder")
            if get_bit(body[he_mac_cap_oct3], 2):
                caps.append("TRS Supported")
            if get_bit(body[he_mac_cap_oct3], 3):
                caps.append("BSR Supported")
            if get_bit(body[he_mac_cap_oct3], 4):
                caps.append("Broadcast TWT Support")
            if get_bit(body[he_mac_cap_oct5], 2):
                caps.append("BQR Support")
            if get_bit(body[he_mac_cap_oct5], 3):
                caps.append("PSR Responder")
            if get_bit(body[he_mac_cap_oct6], 6):
                caps.append("Punctured Sounding Support")

            he_phy_cap_oct1 = 7

            # print("hacky test")
            # print(f"bit 0: {get_bit(body[he_phy_cap_oct1], 0)}")
            # print(f"bit 1: {get_bit(body[he_phy_cap_oct1], 1)}")
            # print(f"bit 2: {get_bit(body[he_phy_cap_oct1], 2)}")
            # print(f"bit 3: {get_bit(body[he_phy_cap_oct1], 3)}")
            # print(f"bit 4: {get_bit(body[he_phy_cap_oct1], 4)}")
            # print(f"bit 5: {get_bit(body[he_phy_cap_oct1], 5)}")
            # print(f"bit 6: {get_bit(body[he_phy_cap_oct1], 6)}")
            # print(f"bit 7: {get_bit(body[he_phy_cap_oct1], 7)}")

            get_bit(body[he_phy_cap_oct1], 0)
            # reserved = octet7bit0

            get_bit(body[he_phy_cap_oct1], 1)

            octet7bit2 = get_bit(body[he_phy_cap_oct1], 2)
            forty_and_eighty_in_5g_and_6g = octet7bit2

            octet7bit3 = get_bit(body[he_phy_cap_oct1], 3)
            onesixty_in_5g_and_6g = octet7bit3

            twenty_in_6ghz = False

            if not forty_and_eighty_in_5g_and_6g and not onesixty_in_5g_and_6g:
                twenty_in_6ghz = True

            get_bit(body[he_phy_cap_oct1], 4)
            onesixty_or_eighty_plus_eighty_in_5g_and_6g = octet7bit3

            get_bit(body[he_phy_cap_oct1], 5)
            # reserved = octet7bit5

            octet7bit6 = get_bit(body[he_phy_cap_oct1], 6)
            twofourtwo_tone_in_5g_and_6g = octet7bit6
            if twofourtwo_tone_in_5g_and_6g:
                caps.append("242 tone RU supported")
            if get_bit(body[he_phy_cap_oct1 + 2], 6):
                caps.append("Full BW UL MU-MIMO")
            if get_bit(body[he_phy_cap_oct1 + 3], 7):
                caps.append("SU Beamformer")
            if get_bit(body[he_phy_cap_oct1 + 4], 1):
                caps.append("MU Beamformer")
            out = ", ".join(caps)

            he_mcs_oct1 = 18
            he_mcs_oct2 = 19
            eighty_mhz_ss = 0

            def binary_to_int(a: bool, b: bool) -> int:
                """Converts binary octet to integer value to help determin NSS"""
                return int(f"000000{int(b)}{int(a)}", 2)

            def nss_map(octet_number: int, a: int, b: int) -> int:
                """
                The Max HE-MCS For n SS subfield (where n = 1, …, 8) is encoded as follows:
                    — 0 indicates support for HE-MCS 0-7 for n spatial streams
                    — 1 indicates support for HE-MCS 0-9 for n spatial streams
                    — 2 indicates support for HE-MCS 0-11 for n spatial streams
                    — 3 indicates that n spatial streams is not supported for HE PPDUs
                """
                bit_a = get_bit(body[octet_number], a)
                bit_b = get_bit(body[octet_number], b)
                return binary_to_int(bit_a, bit_b)

            if forty_and_eighty_in_5g_and_6g or twenty_in_6ghz:
                max_mcs = nss_map(he_mcs_oct1, 0, 1)
                if max_mcs < 3:
                    eighty_mhz_ss += 1
                max_mcs = nss_map(he_mcs_oct1, 2, 3)
                if max_mcs < 3:
                    eighty_mhz_ss += 1
                max_mcs = nss_map(he_mcs_oct1, 4, 5)
                if max_mcs < 3:
                    eighty_mhz_ss += 1
                max_mcs = nss_map(he_mcs_oct1, 6, 7)
                if max_mcs < 3:
                    eighty_mhz_ss += 1
                max_mcs = nss_map(he_mcs_oct2, 0, 1)
                if max_mcs < 3:
                    eighty_mhz_ss += 1
                max_mcs = nss_map(he_mcs_oct2, 2, 3)
                if max_mcs < 3:
                    eighty_mhz_ss += 1
                max_mcs = nss_map(he_mcs_oct2, 4, 5)
                if max_mcs < 3:
                    eighty_mhz_ss += 1
                max_mcs = nss_map(he_mcs_oct2, 6, 7)
                if max_mcs < 3:
                    eighty_mhz_ss += 1

            he_mcs_oct3 = 22
            he_mcs_oct4 = 23
            one_sixty_mhz_ss = 0

            if onesixty_in_5g_and_6g:
                max_mcs = nss_map(he_mcs_oct3, 0, 1)
                if max_mcs < 3:
                    one_sixty_mhz_ss += 1
                max_mcs = nss_map(he_mcs_oct3, 2, 3)
                if max_mcs < 3:
                    one_sixty_mhz_ss += 1
                max_mcs = nss_map(he_mcs_oct3, 4, 5)
                if max_mcs < 3:
                    one_sixty_mhz_ss += 1
                max_mcs = nss_map(he_mcs_oct3, 6, 7)
                if max_mcs < 3:
                    one_sixty_mhz_ss += 1
                max_mcs = nss_map(he_mcs_oct4, 0, 1)
                if max_mcs < 3:
                    one_sixty_mhz_ss += 1
                max_mcs = nss_map(he_mcs_oct4, 2, 3)
                if max_mcs < 3:
                    one_sixty_mhz_ss += 1
                max_mcs = nss_map(he_mcs_oct4, 4, 5)
                if max_mcs < 3:
                    one_sixty_mhz_ss += 1
                max_mcs = nss_map(he_mcs_oct4, 6, 7)
                if max_mcs < 3:
                    one_sixty_mhz_ss += 1

            if self is not None:
                streams = max(eighty_mhz_ss, one_sixty_mhz_ss)
                if streams > 0:
                    self.spatial_streams.value = streams
                if forty_and_eighty_in_5g_and_6g:
                    # cannot use this bit to determine channel
                    # D8 std says indicates support for 40 and 80 not one or the other
                    pass
                if onesixty_in_5g_and_6g or onesixty_or_eighty_plus_eighty_in_5g_and_6g:
                    # this is a capability bit, doesn't indicate actual channel in use
                    pass
                self.phy_type.promote("HE")
                if "ax" not in self.modes:
                    self.modes.append("ax")

        if eid_ext == 36:  # HE Operation
            vht_operation_ie_present = get_bit(body[2], 6)
            co_hosted_bss = get_bit(body[2], 7)
            six_ghz_operation_ie_present = get_bit(body[3], 1)

            # BSS Color Information is 1 octet
            octet4bit0 = get_bit(body[4], 0)
            octet4bit1 = get_bit(body[4], 1)
            octet4bit2 = get_bit(body[4], 2)
            octet4bit3 = get_bit(body[4], 3)
            octet4bit4 = get_bit(body[4], 4)
            octet4bit5 = get_bit(body[4], 5)
            octet4bits = bools_to_binary_string(
                [octet4bit5, octet4bit4, octet4bit3, octet4bit2, octet4bit1, octet4bit0]
            )
            bss_color = binary_string_to_int(octet4bits)
            partial_bss_color = int(get_bit(body[4], 6))
            bss_color_disabled = int(get_bit(body[4], 7))
            out = (
                f"BSS Color: {bss_color}, "
                f"Partial BSS Color: {partial_bss_color}, "
                f"BSS Color Disabled: {bss_color_disabled}"
            )
            if get_bit(body[1], 3):
                out += ", TWT Required"

            # 6 GHz Operation Information is 0 or 5 octets

            six_ghz_ops_ie_position = 7
            if vht_operation_ie_present:
                six_ghz_ops_ie_position += 3
            if co_hosted_bss:
                six_ghz_ops_ie_position += 1
            if six_ghz_operation_ie_present:
                # primary channel in the 6 ghz band
                primary_channel_pos = six_ghz_ops_ie_position
                primary_channel = body[primary_channel_pos]
                six_ghz_channel = primary_channel
                out += f", 6G Channel: {six_ghz_channel}"
                six_ghz_frequency = primary_channel * 5 + 5950
                out += f", Freq.: {six_ghz_frequency}"

                # control field
                six_control_field = six_ghz_ops_ie_position + 1

                # control field bits 1 and 2 is the channel width field:
                ## The Channel Width field indicates the BSS channel width and is
                ## set to 0 for 20 MHz, 1 for 40 MHz, 2 for 80 MHz, and 3 for 80+80 or 160 MHz.
                six_control_field_bit0 = get_bit(body[six_control_field], 0)
                six_control_field_bit1 = get_bit(body[six_control_field], 1)
                channel_width_bits = bools_to_binary_string(
                    [six_control_field_bit1, six_control_field_bit0]
                )
                channel_width_value = binary_string_to_int(channel_width_bits)
                six_ghz_width = "20"
                if channel_width_value == 1:
                    six_ghz_width = "40"
                if channel_width_value == 2:
                    six_ghz_width = "80"

                # channel center frequency segment 0
                six_channel_center_freq_seg_0 = body[six_ghz_ops_ie_position + 2]
                out += f", CCFS 0: {six_channel_center_freq_seg_0}"

                # channel center frequency segment 1
                six_channel_center_freq_seg_1 = body[six_ghz_ops_ie_position + 3]
                out += f", CCFS 1: {six_channel_center_freq_seg_1}"

                if channel_width_value == 3:
                    six_ghz_width = "80"
                    if six_channel_center_freq_seg_1:
                        gap = abs(
                            six_channel_center_freq_seg_1
                            - six_channel_center_freq_seg_0
                        )
                        if gap == 8:
                            six_ghz_width = "160"
                        else:
                            six_ghz_width = "80+80"

                out += f", Width: {six_ghz_width} MHz"

                duplicate_beacon = int(get_bit(body[six_control_field], 2))
                regulatory_info = (body[six_control_field] & 0x78) >> 3
                regulatory_names = {
                    0: "Indoor AP",
                    1: "Standard Power AP",
                    2: "Very Low Power AP",
                    3: "Indoor Enabled AP",
                    7: "AP Role Not Relevant",
                    8: "Indoor Standard Power AP",
                }
                regulatory_name = regulatory_names.get(regulatory_info, "Reserved")
                out += f", Duplicate Beacon: {duplicate_beacon}"
                out += f", Regulatory Info: {regulatory_name}"

                # minimum rate in units of 1 Mbps that a non-AP STA is allowed to use
                minimum_rate = body[six_ghz_ops_ie_position + 4]
                out += f", Min STA Rate: {minimum_rate} Mbps"

            if self is not None:
                if six_ghz_width:
                    self.channel_width.value = six_ghz_width
                if six_ghz_channel:
                    self.channel_number.value = six_ghz_channel
                    self.channel_number_marked.value = six_ghz_channel
                if six_ghz_frequency:
                    self.channel_number.frequency = six_ghz_frequency
                    self.channel_number_marked.frequency = six_ghz_frequency
                    self.channel_frequency.value = six_ghz_frequency
                    self.channel_list = six_ghz_channel
                    self.bsscolor.value = bss_color
                if "ax" not in self.modes:
                    self.modes.append("ax")

        if eid_ext == 59:  # HE 6 GHz Band Capabilities
            pass

        if eid_ext == 106:  # Wi-Fi 7/BE/EHT Operation
            out = WirelessNetworkBss.__parse_eht_operation(self, element_data)

        if eid_ext == 107:  # BE Multi-Link
            out = WirelessNetworkBss.__parse_multi_link(self, element_data)

        if eid_ext == 108:  # BE EHT Capabilities
            out = WirelessNetworkBss.__parse_eht_capabilities(self, element_data)

        if eid_ext == 151:
            out = WirelessNetworkBss.__parse_uhr_operation(self, element_data)

        if eid_ext == 152:
            out = WirelessNetworkBss.__parse_uhr_capabilities(self, element_data)

        if eid_ext == 159:
            out = WirelessNetworkBss.__parse_tx_power_indication(element_data)

        if eid_ext == 162:
            out = WirelessNetworkBss.__parse_security_profile(element_data)

        if eid_ext == 110:  # BE Multi-Link Traffic Indication
            pass

        if eid_ext == 113:  # BE QoS Characteristics
            pass

        return ext_tag_name, out

    def __parse_vht_capabilities_element(self, edata):
        """VHT Capabilities Info (4 octets) and the supported VHT-MCS and NSS set."""

        if self is not None:
            if self.is_5ghz:
                if "ac" not in self.modes:
                    self.modes.append("ac")

        if len(edata) < 12:
            return WirelessNetworkBss._truncated_text(bytes(edata))

        cap = int.from_bytes(edata[0:4], "little")
        mpdu = ("3895", "7991", "11454", "reserved")[cap & 0x3]
        width = (
            "neither 160 MHz nor 80+80",
            "160 MHz",
            "160 MHz and 80+80",
            "reserved",
        )[(cap >> 2) & 0x3]
        rx_stbc = (
            "not supported",
            "1 SS",
            "1-2 SS",
            "1-3 SS",
            "1-4 SS",
            "reserved",
            "reserved",
            "reserved",
        )[(cap >> 8) & 0x7]
        lines = [
            f"VHT Capabilities Info: 0x{cap:08x}",
            f"  Max MPDU Length: {mpdu}",
            f"  Supported Channel Width Set: {width}",
            f"  Rx LDPC: {int(bool(cap & 0x10))}",
            f"  Short GI for 80 MHz: {int(bool(cap & 0x20))}",
            f"  Short GI for 160 MHz and 80+80 MHz: {int(bool(cap & 0x40))}",
            f"  Tx STBC: {int(bool(cap & 0x80))}",
            f"  Rx STBC: {rx_stbc}",
            f"  SU Beamformer: {int(bool(cap & 0x800))}",
            f"  SU Beamformee: {int(bool(cap & 0x1000))}",
            f"  MU Beamformer: {int(bool(cap & 0x80000))}",
            f"  MU Beamformee: {int(bool(cap & 0x100000))}",
            f"  Extended NSS BW: {(cap >> 30) & 0x3}",
            "MCS Set",
        ]
        lines.extend(
            WirelessNetworkBss._vht_mcs_map_lines(
                "Rx", int.from_bytes(edata[4:6], "little")
            )
        )
        lines.extend(
            WirelessNetworkBss._vht_mcs_map_lines(
                "Tx", int.from_bytes(edata[8:10], "little")
            )
        )
        return "\n".join(lines)

    @staticmethod
    def _vht_mcs_map_lines(direction, mcs_map):
        names = ("MCS 0-7", "MCS 0-8", "MCS 0-9", "not supported")
        lines = [
            f"  {direction} MCS Map: 0x{mcs_map:04x}",
            f"    0b{mcs_map:016b}",
        ]
        for ss in range(8):
            lines.append(
                f"    {direction} {ss + 1} SS: {names[(mcs_map >> (2 * ss)) & 0x3]}"
            )
        return lines

    def _information_element(self, element_id):
        data = bytes(getattr(self, "iesbytes", b"") or b"")
        index = 0
        while index + 2 <= len(data):
            eid = data[index]
            length = data[index + 1]
            end = index + 2 + length
            if end > len(data):
                break
            if eid == element_id:
                return data[index + 2 : end]
            index = end
        return None

    def _vht_secondary_center(self, ccfs1):
        ccfs2 = 0
        ht_op = self._information_element(61)
        if ht_op is not None and len(ht_op) >= 4:
            operation_mode = ht_op[2] | (ht_op[3] << 8)
            ccfs2 = (operation_mode & 0x1FE0) >> 5

        support_160 = True
        support_80_80 = True
        vht_cap = self._information_element(191)
        if vht_cap is not None and len(vht_cap) >= 4:
            info = int.from_bytes(vht_cap[:4], "little")
            supp_chwidth = (info >> 2) & 0x3
            ext_nss_bw = (info >> 30) & 0x3
            key = (supp_chwidth << 4) | ext_nss_bw
            if key == 0x01:
                ccfs1 = ccfs2
                support_80_80 = False
            elif key in (0x02, 0x03):
                ccfs1 = ccfs2
            elif key in (0x11, 0x12) and not ccfs1:
                ccfs1 = ccfs2
            elif key not in (0x10, 0x11, 0x12, 0x13, 0x20, 0x23):
                ccfs1 = 0
                support_160 = False
                support_80_80 = False
        return ccfs1, support_160, support_80_80

    def _vht_operating_width(self, chan_width, ccfs0, ccfs1):
        if chan_width == 2:
            return "160"
        if chan_width == 3:
            return "80+80"
        if chan_width != 1:
            return None
        center, support_160, support_80_80 = self._vht_secondary_center(ccfs1)
        if center:
            gap = abs(center - ccfs0)
            if gap == 8 and support_160:
                return "160"
            if gap > 8 and support_80_80:
                return "80+80"
        return "80"

    def __parse_vht_operation_element(self, edata):
        """
        bits 2 and 3 of the VHT Operation Info are for the Supported Channel Width Set.
        """

        if self is not None:
            if self.is_5ghz:
                if "ac" not in self.modes:
                    self.modes.append("ac")

        body = list(memoryview(edata))
        vht_channel_width = bool(body[0])
        out = f"VHT Channel Width: {vht_channel_width}, "
        channel_center_frequency_segment_zero = body[1]
        out += f"Center Freq. 0: {channel_center_frequency_segment_zero}, "
        channel_center_frequency_segment_one = body[2]
        out += f"Center Freq. 1: {channel_center_frequency_segment_one}"
        if self is None or not vht_channel_width:
            return out
        if is_two_four_band(self.channel_frequency.value):
            return out

        width = self._vht_operating_width(
            body[0],
            channel_center_frequency_segment_zero,
            channel_center_frequency_segment_one,
        )
        if width is None:
            return out
        self.channel_width.value = width
        self.vht_channel_width = True
        self.channel_marking = ""
        segments = _160MHZ_CHANNEL_LIST if width == "160" else _80MHZ_CHANNEL_LIST
        for channels in segments.values():
            if self.channel_number.value in channels:
                self.channel_list = " ".join(channels)
                break
        return out

    @staticmethod
    def __parse_tx_power_envelope(edata):
        """
        802.11-2020 Tx Power Envelope (9.4.2.161)
        """
        body = list(memoryview(edata))
        if not body:
            return "truncated"

        info = body[0]
        count = info & 0x07
        interpret = (info & 0x38) >> 3
        category = (info & 0xC0) >> 6
        interpretations = (
            "Local EIRP",
            "Local EIRP PSD",
            "Regulatory Client EIRP",
            "Regulatory Client EIRP PSD",
            "Additional regulatory client EIRP",
            "Additional regulatory client EIRP PSD",
            "Reserved",
            "Reserved",
        )
        categories = ("Default", "Subordinate", "Reserved", "Reserved")
        interpretation = interpretations[interpret]
        category_name = categories[category]
        powers = body[1:]

        def signed_half_db(byte):
            signed = byte - 256 if byte > 127 else byte
            return signed / 2

        def eirp_text(byte):
            return f"{signed_half_db(byte):.1f} dBm"

        def psd_text(byte):
            signed = byte - 256 if byte > 127 else byte
            if signed == 127:
                return "No maximum PSD is specified for channel"
            if signed == -128:
                return "Channel cannot be used for transmission"
            return f"{signed / 2:.1f} dBm/MHz"

        lines = [
            (
                f"Max Tx Pwr Count: {count}, "
                f"Unit Interpretation: {interpretation}, "
                f"Category: {category_name}"
            )
        ]

        if interpret in (0, 2, 4):
            labels = ("20 MHz", "40 MHz", "80 MHz", "160 MHz")
            value_count = count + 1
            for index, label in enumerate(labels):
                if index >= value_count or index >= len(powers):
                    break
                lines.append(f"  {label}: {eirp_text(powers[index])}")
            if len(powers) > value_count:
                lines.append(f"  320 MHz: {eirp_text(powers[value_count])}")
        elif interpret in (1, 3, 5):
            value_count = 1 if count == 0 else 1 << (count - 1)
            shown = min(value_count, len(powers))
            if count == 0 and shown:
                lines.append(f"  Max Tx Power Spectral Density: {psd_text(powers[0])}")
            else:
                for index in range(shown):
                    lines.append(
                        f"  20 MHz Channel #{index}: {psd_text(powers[index])}"
                    )
            if len(powers) > value_count:
                extension = powers[value_count]
                extension_count = extension & 0x0F
                lines.append(f"  Extension Count: {extension_count}")
                for index in range(extension_count):
                    power_index = value_count + 1 + index
                    if power_index >= len(powers):
                        break
                    channel = value_count + index
                    lines.append(
                        f"  20 MHz Channel #{channel}: {psd_text(powers[power_index])}"
                    )

        return "\n".join(lines)

    @staticmethod
    def __parse_overlapping_bss_scan_parameters_element(edata):
        """
        the Overlapping BSS Scan Parameters element is used by an AP to indicate the values to be used by BSS
        members when performing OBSS scan operations.
        """
        obss_scan_passive_dwell = edata[0] + edata[1]
        obss_scan_active_dwell = edata[2] + edata[3]
        bss_channel_width_trigger_scan_interval = edata[4] + edata[5]
        obss_scan_passive_total_per_channel = edata[6] + edata[7]
        obss_scan_active_total_per_channel = edata[8] + edata[9]
        bss_width_channel_transition_delay_factor = edata[10] + edata[11]
        obss_scan_activity_threshold = edata[12] + edata[13]
        return f"Scan Passive Dwell: {obss_scan_passive_dwell}\nScan Active Dwell: {obss_scan_active_dwell}\nChannel Width Trigger Scan Interval: {bss_channel_width_trigger_scan_interval}\nScan Passive Total Per Channel: {obss_scan_passive_total_per_channel}\nScan Active Total Per Channel: {obss_scan_active_total_per_channel}\nWidth Channel Transition Delay Factor: {bss_width_channel_transition_delay_factor}\nScan Activity Threshold: {obss_scan_activity_threshold}"

    @staticmethod
    def __parse_management_mic(edata):
        """
        Parse Management MIC element (MME) per 802.11-2020 9.4.2.54.

        The MME provides message integrity and replay protection for group
        addressed robust Management frames and protected Beacon frames.

        Structure:
            - Key ID (2 octets): bits 0-11 identify IGTK (4-5) or BIGTK (6-7)
            - IPN/BIPN (6 octets): replay counter as little-endian unsigned integer
            - MIC (8 or 16 octets): integrity code, length depends on cipher suite
        """
        body = list(memoryview(edata))

        # Key ID: 2 octets, little-endian. Bits 0-11 = key ID, bits 12-15 reserved
        key_id_raw = body[0] | (body[1] << 8)
        key_id = key_id_raw & 0x0FFF  # Extract bits 0-11

        # Determine key type based on Key ID value
        if key_id in (4, 5):
            key_type = "IGTK"
        elif key_id in (6, 7):
            key_type = "BIGTK"
        else:
            key_type = "Reserved"

        # IPN/BIPN: 6 octets, little-endian unsigned integer
        ipn = 0
        for i in range(6):
            ipn |= body[2 + i] << (8 * i)

        # MIC: remaining bytes (8 for BIP-CMAC-128, 16 for others)
        mic_bytes = bytes(body[8:])
        mic = mic_bytes.hex()

        return f"KeyID: {key_id} ({key_type}), IPN: 0x{ipn:012x}, MIC: {mic}"

    def __parse_interworking_element(self, edata):
        """
        9.4.2.91 Interworking element (802.11u)
        """
        body = list(memoryview(edata))
        network_type_bi_string = bools_to_binary_string(
            [
                get_bit(body[0], 3),
                get_bit(body[0], 2),
                get_bit(body[0], 1),
                get_bit(body[0], 0),
            ]
        )
        network_type_val = int(network_type_bi_string, 2)

        network_type = INTERWORKING_NETWORK_TYPE.get(network_type_val, "Unknown")

        internet = get_bit(body[0], 4)
        ASRA = get_bit(body[0], 5)
        ESR = get_bit(body[0], 6)
        UESA = get_bit(body[0], 7)

        if self is not None:
            self.amendments.append("u")
        return f"Access Network Type: {network_type}, Internet: {internet}, ASRA: {ASRA}, ESR: {ESR}, UESA: {UESA}"

    def __parse_mesh_configuration(self, edata):
        """
                the Mesh Configuration element shown in Figure 9-451 is used to advertise mesh services. It is contained in
        Beacon frames and Probe Response frames transmitted by mesh STAs and is also contained in Mesh Peering
        Open and mesh Peering Confirm frames.
        """
        if self is not None:
            self.amendments.append("s")
        return ""

    @staticmethod
    def __parse_ap_channel_report_element(edata, elength):
        """
        the AP Channel Report element contains a list of channels where a STA is likely to find an AP.
        :"""
        operating_class = edata[0]
        count = 1
        # channel_list = ""
        channel_list = []
        while count < elength:
            channel_list.append(edata[count])
            count += 1
        # out = list(map(int, channel_list))

        # count = 1
        # out = ""
        # for channel in channel_list:
        #     if channel is not channel_list[0]:
        #         out += "{}, ".format(channel)
        #     else:
        #         out += "[{}, ".format(channel)
        #     if channel == channel_list[-1]:
        #         out += "]".format(channel)
        #         break
        #     if count % 15 == 0:
        #         out += "\n"
        #     count += 1
        return f"Operating Class {operating_class}, Channel List: \n{channel_list}"

    def __parse_ht_operation_element(self, edata):
        body = list(memoryview(edata))
        primary_channel = body[0]
        secondary_channel_offset1 = bools_to_binary_string(
            [get_bit(body[1], 1), get_bit(body[1], 0)]
        )
        secondary_channel_offset = binary_string_to_int(secondary_channel_offset1)
        sta_channel_width = get_bit(body[1], 2)
        # set to 1 (SCA) if the secondary channel is above the primary channel
        # print(f"{self.ssid} {primary_channel} {sta_channel_width} {secondary_channel_offset} {secondary_channel_offset1}")
        if secondary_channel_offset == 1:
            if self is not None:
                # self.channel.number = self.channel.number + ",+1"
                self.channel_marking = "+"
                self.channel_width.value = "40"
        # set to 3 (SCB) if the secondary channel is below the primary channel
        if secondary_channel_offset == 3:
            if self is not None:
                # self.channel.number = self.channel.number + ",-1"
                self.channel_marking = "-"
                self.channel_width.value = "40"
        # set to 0 for a single primary 20 MHz channel width
        if secondary_channel_offset == 0:
            if self is not None:
                self.channel_width.value = "20"
        # set to 1 allows use of any channel width in the
        # supported channel width set
        if sta_channel_width == 1:
            if self is not None:
                # print(f"{self.channel_number.value + self.channel_marking}")
                if self.channel_width.value == "20":
                    self.channel_list = self.channel_number.value
                else:
                    channels = _40MHZ_CHANNEL_LIST.get(
                        self.channel_number.value + self.channel_marking, ""
                    )
                    self.channel_list = " ".join(channels)
        # print(f"{self.bssid} {self.ssid} {self.channel_width.value}")
        summary = (
            f"Primary Channel: {primary_channel}, "
            f"HT Channel Width: {sta_channel_width}, "
            f"Secondary Channel Offset: {secondary_channel_offset}"
        )
        if len(body) >= 4:
            operation_mode = body[2] | (body[3] << 8)
            protection = (
                "No protection mode",
                "HT non-member protection mode",
                "20 MHz protection mode",
                "non-HT mixed mode",
            )[operation_mode & 0x3]
            summary += (
                f", HT Protection: {protection}, "
                f"Non-greenfield STAs Present: {get_bit(body[2], 2)}, "
                f"CCFS2: {(operation_mode & 0x1FE0) >> 5}"
            )
        return summary

    def __parse_time_advertisement(self, element_data):
        """
        9.4.2.59 Time Advertisement element

        The Time Advertisement element, shown in Figure 9-468, specifies fields describing the source of time
        corresponding to a time standard, an external clock (external time source), an estimate of the offset between
        that time standard and the TSF timer, and an estimate of the standard deviation of the error in the offset
        estimate. This information is used by a receiving STA to align its own estimate of the time standard based on
        that of another STA.
        """
        body = list(memoryview(element_data))
        out = f"Octets: {len(body)}, 0x{element_data.hex()}"
        return out

    def __parse_ht_capabilities_element(self, edata):
        """
        9.4.2.56 HT Capabilities element

        an HT AP declares its channel width capability (20 MHz only or 20/40 MHz) in the Supported Channel Width
        set subfield of the HT Capabilities element.
        """

        if self is not None:
            if "n" not in self.modes:
                self.modes.append("n")

        body = list(memoryview(edata))

        supported_channel_width_set = get_bit(body[0], 1)

        ss = str(round((body[3] + body[4] + body[5] + body[6]) / 255))
        rx_stbc = ("not supported", "1 SS", "1-2 SS", "1-3 SS")[body[1] & 0x03]
        details = (
            f"Supported Channel Width Set: {supported_channel_width_set}\n"
            f"LDPC: {get_bit(body[0], 0)}\n"
            f"SGI 20: {get_bit(body[0], 5)}\n"
            f"SGI 40: {get_bit(body[0], 6)}\n"
            f"Tx STBC: {get_bit(body[0], 7)}\n"
            f"Rx STBC: {rx_stbc}\n"
            f"40 MHz Intolerant: {get_bit(body[1], 6)}\n"
        )

        if self is not None:
            # set to 0 if only 20 MHz operation is supported
            # set to 1 if both 20 MHz and 40 MHz operation is support.
            if get_bit(body[0], 1):
                self.ht_channel_width = True
                # self.channelwidth = "40"

            if ss == "0":
                self.spatial_streams.value = 1
            else:
                self.spatial_streams.value = ss

            return details + f"Spatial Streams: {self.spatial_streams}"
        return details + f"Spatial Streams: {ss}"

    def __record_security_suites(self, akm_list, pairwise_list, group_name):
        """Fill auth/encryption/security. A second suite (WPA beside RSN) is merged."""

        def merge(existing, names):
            merged = []
            for name in [*existing.split(","), *names]:
                if name and name not in merged:
                    merged.append(name)
            return merged

        if "/" in str(self.security.value):
            existing_akm, existing_pairwise, existing_group = str(
                self.security.value
            ).split("/", 2)
            akm_list = merge(existing_akm, akm_list)
            pairwise_list = merge(existing_pairwise, pairwise_list)
            group_name = ",".join(merge(existing_group, [group_name]))
        self.auth.value = ",".join(akm_list)
        if "".join(pairwise_list) == group_name:
            self.encryption.value = "".join(pairwise_list)
        else:
            self.encryption.value = "{}/{}".format(",".join(pairwise_list), group_name)
        self.security.value = "{}/{}/{}".format(
            ",".join(akm_list),
            ",".join(pairwise_list),
            group_name,
        )

    def __parse_wpa_element(self, element_data):
        """
        WPA Information Element (vendor IE 221, OUI 00:50:F2, type 1).

        Same suite layout as the RSNE through the AKM list. There is no RSN
        Capabilities field.
        """
        body = list(memoryview(element_data))
        if len(body) < 10:
            return "Microsoft WPA"
        version = body[4] + body[5]
        group_cipher_suite = body[9]
        try:
            group_name = f"{CIPHER_SUITE_DICT[group_cipher_suite]}"
        except KeyError:
            group_name = f"--({group_cipher_suite})"
        index = 10
        pairwise_list = []
        pairwise_cipher_suite = 0
        if index + 1 < len(body):
            pairwise_count = body[index] + body[index + 1]
            index += 2
            count = 0
            while count < pairwise_count and index + 3 < len(body):
                pairwise_cipher_suite = body[index + 3]
                try:
                    pairwise_list.append(f"{CIPHER_SUITE_DICT[pairwise_cipher_suite]}")
                except KeyError:
                    pairwise_list.append(f"--({pairwise_cipher_suite})")
                index += 4
                count += 1
        if pairwise_cipher_suite == 0:
            pairwise_list.append(f"{CIPHER_SUITE_DICT[pairwise_cipher_suite]}")
        akm_list = []
        akm_ids = []
        akm_suite = 0
        if index + 1 < len(body):
            akm_count = body[index] + body[index + 1]
            index += 2
            count = 0
            while count < akm_count and index + 3 < len(body):
                akm_suite = body[index + 3]
                akm_ids.append(akm_suite)
                try:
                    akm_list.append(f"{AKM_SUITE_DICT[akm_suite]}")
                except KeyError:
                    akm_list.append(f"--({akm_suite})")
                index += 4
                count += 1
        if akm_suite == 0:
            akm_list.append(f"{AKM_SUITE_DICT[akm_suite]}")
        if self is not None:
            self.__record_security_suites(akm_list, pairwise_list, group_name)
            self.security_generation.record_wpa()
        return (
            "Microsoft WPA Version: {} AKM: {} {}, Pairwise/Unicast: {} {}, Group: {} {}"
        ).format(
            str(version) + ",",
            "/".join(akm_list),
            f"({'/'.join(map(str, akm_ids))})",
            "/".join(pairwise_list),
            f"({pairwise_cipher_suite})",
            group_name,
            f"({group_cipher_suite})",
        )

    def __parse_rsn_element(self, edata):
        """
        the RSNE contains the information required to establish an RSNA

        RSNE size is limited by size of an element which is 255 octets.

        the RSNE contains up to and including the Version field. All fields after the Version field are optional.
        if any nonzero-length field is absent, then none of the subsequent fields is included.

        the Version field indicates the version number of the RSN protocol. Version 1 is defined in 802.11-2016.
        """
        if self is not None:
            self.amendments.append("i")
        body = list(memoryview(edata))
        version = body[0] + body[1]
        group_cipher_oui = convert_mac_address_to_string(
            [body[i] for i in [2, 3, 4]]
        ).upper()
        group_cipher_suite = body[5]
        pairwise_cipher_suite_count = body[6] + body[7]
        pairwise_cipher_suite = 0
        index = 8
        pairwise_list = []
        pairwise_ids = []
        count = 0
        while count < pairwise_cipher_suite_count:
            # print("pairwise loop {} {}".format(count, self.bssid))
            pairwise_cipher_oui = convert_mac_address_to_string(
                [body[i] for i in [index, index + 1, index + 2]]
            )
            pairwise_cipher_suite = body[index + 3]
            pairwise_ids.append(pairwise_cipher_suite)
            # print(pairwise_cipher_suite)
            try:
                pairwise_list.append(f"{CIPHER_SUITE_DICT[pairwise_cipher_suite]}")
            except KeyError:
                pairwise_list.append(f"--({pairwise_cipher_suite})")
            index += 4
            count += 1
        if pairwise_cipher_suite == 0:
            pairwise_list.append(f"{CIPHER_SUITE_DICT[pairwise_cipher_suite]}")
        akm_cipher_suite_count = body[index] + body[index + 1]
        index += 2
        akm_list = []
        count = 0
        akm_ids = []
        akm_suite = 0
        # print("akm before index {}".format(index))
        # print("akm counter value {}".format(akm_cipher_suite_count))
        akm_ouis = []
        while count < akm_cipher_suite_count:
            akm_oui = convert_mac_address_to_string(
                [body[i] for i in [index, index + 1, index + 2]]
            )
            akm_ouis.append(akm_oui)
            akm_suite = body[index + 3]
            akm_ids.append(akm_suite)
            try:
                akm_list.append(f"{AKM_SUITE_DICT[akm_suite]}")
            except KeyError:
                akm_list.append(f"--({akm_suite})")
            index += 4
            count += 1
        if akm_suite == 0:
            akm_list.append(f"{AKM_SUITE_DICT[akm_suite]}")
        if self is not None:
            self.__record_security_suites(
                akm_list,
                pairwise_list,
                CIPHER_SUITE_DICT[group_cipher_suite],
            )
        rsn_akms = [
            s for o, s in zip(akm_ouis, akm_ids, strict=True) if o == "00:0f:ac"
        ]
        akm_ids = "/".join(map(str, akm_ids))
        akm_ouis = "/".join(map(str, akm_ouis))
        out = "Version: {} AKM: {} {}, Pairwise/Unicast: {} {}, Group: {} {}\n".format(
            str(version) + ",",
            "/".join(akm_list),
            f"({akm_ids})",
            "/".join(pairwise_list),
            f"({pairwise_cipher_suite})",
            CIPHER_SUITE_DICT[group_cipher_suite],
            f"({group_cipher_suite})",
        )
        PREAUTH = get_bit(body[index], 0)
        NO_PAIRWISE = get_bit(body[index + 1], 1)
        PTKSA1 = get_bit(body[index], 2)
        PTKSA2 = get_bit(body[index], 3)
        GTKSA1 = get_bit(body[index], 4)
        GTKSA2 = get_bit(body[index], 5)
        MFPR = get_bit(body[index], 6)
        MFPC = get_bit(body[index], 7)
        JOINT_MULTIBAND_RSNA = get_bit(body[index + 1], 0)
        PEERKEY_ENABLED = get_bit(body[index + 1], 1)
        group_mgmt_cipher_suite = 6
        offset = index + 2
        if len(body) >= offset + 2:
            offset += 2 + 16 * (body[offset] | body[offset + 1] << 8)
            suite = body[offset : offset + 4]
            if len(suite) == 4 and suite[:3] == [0x00, 0x0F, 0xAC]:
                group_mgmt_cipher_suite = suite[3]
        # out += "{}{}{}{}{}{}{}{}{}{}\n".format(
        #    int(PEERKEY_ENABLED),
        #    int(JOINT_MULTIBAND_RSNA),
        #    int(MFPC),
        #    int(MFPR),
        #    int(GTKSA2),
        #    int(GTKSA1),
        #    int(PTKSA2),
        #    int(PTKSA1),
        #    int(NO_PAIRWISE),
        #    int(PREAUTH),
        # )
        RSN_CAP0 = "{}".format(
            int(
                f"{int(MFPC)}{int(MFPR)}{int(GTKSA2)}{int(GTKSA1)}{int(PTKSA2)}{int(PTKSA1)}{int(NO_PAIRWISE)}{int(PREAUTH)}",
                2,
            )
        )
        RSN_CAP1 = "{}".format(
            int(f"{int(PEERKEY_ENABLED)}{int(JOINT_MULTIBAND_RSNA)}", 2)
        )
        if MFPC:
            if self is not None:
                if "w" not in self.amendments:
                    self.amendments.append("w")
        if MFPR:
            if self is not None:
                if "w" not in self.amendments:
                    self.amendments.append("w")
        if self is not None:
            if MFPC:
                self.pmf.value = "{}".format("Required" if MFPR else "Capable")
            else:
                self.pmf.value = "Disabled"
            self.security_generation.record_rsn(
                rsn_akms,
                pairwise_ids,
                group_cipher_suite,
                group_mgmt_cipher_suite,
                MFPC,
                MFPR,
            )
            # self.pmf.value = "{}/{}".format("Y" if MFPC else "N", "Y" if MFPR else "N")
        out += "RSN Capabilities: 0x{:02x}{:02x}, PMF Capable (MFPC): {}, PMF Required (MFPR): {}\n".format(
            int(RSN_CAP1),
            int(RSN_CAP0),
            "Yes" if MFPC else "No",
            "Yes" if MFPR else "No",  # , body[index + 1], body[index]
        )
        return out

    def __parse_quiet_element(self, edata):
        """
        The Quiet element defines an interval during which no transmission occurs in the current channel.
        This interval might be used to assist in making channel measurements without interference from
        other STAs in the BSS.
        """
        if self is not None:
            if "h" not in self.amendments:
                self.amendments.append("h")
        quiet_count = edata[0]
        quiet_period = edata[1]
        quiet_duration = edata[2] + edata[3]
        quiet_offset = edata[4] + edata[5]
        return (
            f"Count: {quiet_count}, "
            f"Period: {quiet_period}, "
            f"Duration: {quiet_duration}, "
            f"Offset: {quiet_offset}"
        )

    def __parse_erp_element(self, edata):
        """
        The ERP element contains information on the presence of Clause 15 or Clause 16 STAs in the BSS that are
        not capable of Clause 18 (ERP-OFDM) data rates. It also contains the requirement of the ERP element
        sender (AP, IBSS STA, or mesh STA) as to the use of protection mechanisms to optimize BSS performance
        and as to the use of long or short Barker preambles.

        B0 - NonERP_Present
        B1 - Use_Protection
        B2 - Barker_Preamble_Mode
        B3 - B7 reserved

        :param edata: raw element data
        :return: data for verbose output
        """
        body = list(memoryview(edata))
        nonERP_present = get_bit(body[0], 0)
        use_protection = get_bit(body[0], 1)
        barker_preamble_mode = get_bit(body[0], 2)
        if self is not None:
            if "ax" not in self.modes:
                self.modes.append("g")

        return (
            f"Non-ERP Present: {int(nonERP_present)}, "
            f"Use Protection: {int(use_protection)}, "
            f"Barker Preamble Mode: {int(barker_preamble_mode)}"
        )

    def __parse_tpc_report_element(self, edata):
        link_margin = edata[1]
        transmit_power = edata[0]
        if self is not None:
            self.transmit_power.value = str(transmit_power)
            if "h" not in self.amendments:
                self.amendments.append("h")
        return f"Transmit Power: {transmit_power}, Link Margin: {link_margin}"

    def __parse_power_constraint_element(self, edata):
        if self is not None:
            if "h" not in self.amendments:
                self.amendments.append("h")
        return f"{int.from_bytes(edata, 'little')} dBm"

    def __parse_bss_load_element(self, edata):
        sta_count, channel_utilization, available_admission_capacity = struct.unpack(
            "<HBH", edata
        )
        channel_utilization = math.ceil((channel_utilization / 255) * 100)
        # TODO: calculate us/s per capacity e.g. 30625 (980000 us/s)
        if self is not None:
            self.stations.value = str(sta_count)
            self.utilization.value = f"{channel_utilization}%"
        return (
            f"Station count: {sta_count}, "
            f"Utilization: {channel_utilization}%, "
            f"Available Admission Capacity: {available_admission_capacity}"
        )

    def __parse_country_information_element(self, edata):
        country_string = unpack_from("3s", edata)[0]
        country = country_string[:2].decode("utf-8").strip()
        environment = country_string[2:3]
        if self is not None:
            self.country_code.value = country
            self.amendments.append("d")
        return f"{country}"

    @staticmethod
    def __parse_dsss_parameter_set_element(edata):
        return f"{int.from_bytes(edata, 'little')}"

    def __parse_tim_element(self, edata):
        body = list(memoryview(edata))
        dtim = body[1]
        if self is not None:
            self.dtim.value = dtim
        return f"DTIM Period: {dtim}"

    # BSS membership selector values (bits 0-6, without MSB)
    # Per IEEE 802.11-2020 Table 9-93 and 802.11ax/be/bn amendments
    BSS_MEMBERSHIP_SELECTORS = {
        127: "HT PHY",
        126: "VHT PHY",
        125: "GLK",
        124: "EPD",
        123: "SAE-H2E",
        122: "HE PHY",
        121: "EHT PHY",
        120: "UHR PHY",
    }

    @staticmethod
    def __parse_rates(edata):
        """
        Parse Supported Rates and BSS Membership Selectors element (IE 1 or IE 50).

        Per IEEE 802.11-2020 Section 9.4.2.3:
        - Each octet encodes either a rate or a BSS membership selector
        - MSB (bit 7) set to 1 indicates basic rate or basic BSS membership selector
        - Bits 6-0 contain the rate value (in 500 kb/s units) or selector value
        - BSS membership selector values are 120-127 (see Table 9-93)
        """
        supported_rates = ""
        for _byte in list(memoryview(edata)):
            is_basic = get_bit(_byte, 7)
            value = trim_most_significant_bit(_byte)

            # Check if this is a BSS membership selector (values 120-127)
            if value in WirelessNetworkBss.BSS_MEMBERSHIP_SELECTORS:
                selector_name = WirelessNetworkBss.BSS_MEMBERSHIP_SELECTORS[value]
                supported_rates += f" {selector_name}"
            else:
                # This is a rate value
                if is_basic:
                    supported_rates += f" {format_rate(rate_to_mbps(value))}(B)"
                else:
                    supported_rates += f" {format_rate(rate_to_mbps(_byte))}"
        return supported_rates

    @staticmethod
    def __parse_ssid_element(edata):
        """
        The SSID element indicates the identity of an ESS or IBSS.
        The SSID field is between 0 and 32 octets.
        Escape control characters
        """
        ssid_name = escape_control_chars(edata)
        return f"Length: {len(edata)}, SSID: {ssid_name}"
