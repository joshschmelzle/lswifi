# -*- encoding: utf-8

import asyncio
import csv
import json
import logging
import sys

import pytest

import lswifi
import lswifi.elements
from lswifi import app
from lswifi.backends.base import BssRecord
from tests.test_backends import ARUBA, JSON_KEYS, UNIFI, FakeBackend, Session, parse

# WirelessNetworkBss


def _bss_with_ies(ssid, ie_bytes, capability=0x0011):
    ies = bytes([0, len(ssid)]) + ssid + bytes([1, 1, 0x82]) + ie_bytes
    return lswifi.elements.WirelessNetworkBss(
        BssRecord(
            ssid=ssid,
            bssid="02:00:00:00:00:10",
            frequency_mhz=2437,
            capability=capability,
            ies=ies,
        )
    )


SELECTORS = (
    (127, "HT PHY"),
    (126, "VHT PHY"),
    (125, "GLK"),
    (124, "EPD"),
    (123, "SAE-H2E"),
    (122, "HE PHY"),
    (121, "EHT PHY"),
    (120, "UHR PHY"),
)


def _rates_record(elements, bssid="02:00:00:00:00:20"):
    ssid = b"rates"
    ies = bytes([0, len(ssid)]) + ssid
    for element_id, body in elements:
        body = bytes(body)
        ies += bytes([element_id, len(body)]) + body
    return BssRecord(
        ssid=ssid,
        bssid=bssid,
        frequency_mhz=2437,
        capability=0x0011,
        ies=ies,
        rssi_dbm=-40,
    )


def _rates_bss(elements, bssid="02:00:00:00:00:20"):
    return lswifi.elements.WirelessNetworkBss(_rates_record(elements, bssid))


class TestElements:
    def test_parse_rates(self):
        test1 = lswifi.elements.OutObject(
            value="1(b) 2(b) 5.5(b) 11(b) 6(b) 9 12(b) 18 24(b) 36 48 54"
        )

        test2 = lswifi.elements.OutObject(
            value="1(b) 2(b) 5.5(b) 11(b) 18 24 36 54 6 9 12 48"
        )

        test3 = lswifi.elements.OutObject(value="6(b) 9 12(b) 18 24(b) 36 48 54")

        assert (
            lswifi.elements.WirelessNetworkBss.parse_rates(test1)
            == "1(B) 2(B) 5.5(B) 6(B) 9 11(B) 12(B) 18 24(B) 36 48 54"
        )
        assert (
            lswifi.elements.WirelessNetworkBss.parse_rates(test2)
            == "1(B) 2(B) 5.5(B) 6 9 11(B) 12 18 24 36 48 54"
        )
        assert (
            lswifi.elements.WirelessNetworkBss.parse_rates(test3)
            == "6(B) 9 12(B) 18 24(B) 36 48 54"
        )

    @pytest.mark.parametrize("name", [name for _, name in SELECTORS])
    def test_parse_rates_places_selector_after_rates(self, name):
        parsed = lswifi.elements.WirelessNetworkBss.parse_rates(
            lswifi.elements.OutObject(value=f"54 {name} 6(b) 5.5(b) 9 12(b)")
        )
        assert parsed == f"5.5(B) 6(B) 9 12(B) 54 {name}"

    def test_parse_rates_keeps_every_selector_name(self):
        parsed = lswifi.elements.WirelessNetworkBss.parse_rates(
            lswifi.elements.OutObject(
                value="12(b) HT PHY 9 SAE-H2E 6(b) EHT PHY GLK 24 EPD VHT PHY HE PHY"
            )
        )
        assert parsed == "6(B) 9 12(B) 24 HT PHY SAE-H2E EHT PHY GLK EPD VHT PHY HE PHY"

    @pytest.mark.parametrize(("value", "name"), SELECTORS)
    @pytest.mark.parametrize(
        "element_id",
        [1, 50],
        ids=["supported-rates", "extended-supported-rates"],
    )
    def test_selector_in_rates_element(self, value, name, element_id):
        octet = bytes([0x80 | value])
        if element_id == 1:
            elements = [(1, bytes.fromhex("8c1298") + octet)]
            decoded = f"6(B), 9, 12(B), {name} Mbit/s"
            element_name = "Supported Rates"
        else:
            elements = [
                (1, bytes.fromhex("8c12")),
                (50, bytes.fromhex("98") + octet),
            ]
            decoded = f"12(B), {name} Mbit/s"
            element_name = "Extended Supported Rates"
        bss = _rates_bss(elements)
        assert bss.ie_rates.value == f"6(B) 9 12(B) {name}"
        ie = next(ie for ie in bss.information_elements if ie.eid == element_id)
        assert ie.name == element_name
        assert ie.decoded == decoded
        assert name in str(bss)

    def test_numeric_rates_element_is_unchanged(self):
        bss = _rates_bss([(1, bytes.fromhex("8c129824"))])
        assert bss.ie_rates.value == "6(B) 9 12(B) 18"
        ie = next(ie for ie in bss.information_elements if ie.eid == 1)
        assert ie.decoded == "6(B), 9, 12(B), 18 Mbit/s"

    def test_phy_selector_bss_stays_in_scan_results(self, tmp_path, capsys, caplog):
        caplog.set_level(logging.ERROR)
        sae = _rates_record([(1, bytes.fromhex("8c1298fb"))], "02:00:00:00:00:21")
        ht = _rates_record([(1, bytes.fromhex("8c1298ff"))], "02:00:00:00:00:22")
        extended = _rates_record(
            [(1, bytes.fromhex("8c12")), (50, bytes.fromhex("98ff"))],
            "02:00:00:00:00:23",
        )
        backend = FakeBackend([sae, ht, extended])
        session = backend.open_session(parse(["-all"]), backend.list_interfaces()[0])
        asyncio.run(session.scan())
        assert "skipping BSS" not in caplog.text
        assert [str(bss.bssid) for bss in session.data] == [
            "02:00:00:00:00:21",
            "02:00:00:00:00:22",
            "02:00:00:00:00:23",
        ]
        by_bssid = {str(bss.bssid): bss for bss in session.data}
        assert by_bssid["02:00:00:00:00:21"].ie_rates.value == "6(B) 9 12(B) SAE-H2E"
        assert by_bssid["02:00:00:00:00:22"].ie_rates.value == "6(B) 9 12(B) HT PHY"
        assert by_bssid["02:00:00:00:00:23"].ie_rates.value == "6(B) 9 12(B) HT PHY"
        assert (
            next(
                ie.decoded
                for ie in by_bssid["02:00:00:00:00:22"].information_elements
                if ie.eid == 1
            )
            == "6(B), 9, 12(B), HT PHY Mbit/s"
        )
        assert (
            next(
                ie.decoded
                for ie in by_bssid["02:00:00:00:00:23"].information_elements
                if ie.eid == 50
            )
            == "12(B), HT PHY Mbit/s"
        )

        json_path = tmp_path / "scan.json"
        csv_path = tmp_path / "scan.csv"
        args = parse(["-all", "--json", str(json_path), "--csv", str(csv_path)])
        scanner = app.lswifi()
        out, _rnr, length, bssids, names, json_out, new = scanner.parse_bss_list(
            Session(session.data),
            app.ApNames.OFF,
            str(csv_path),
            str(json_path),
            args,
        )
        listed = {cell.value for row in out for cell in row}
        assert "02:00:00:00:00:21" in listed
        assert "02:00:00:00:00:22" in listed
        assert "02:00:00:00:00:23" in listed
        rows = {row["bssid"]: row for row in json_out}
        assert set(rows) == {
            "02:00:00:00:00:21",
            "02:00:00:00:00:22",
            "02:00:00:00:00:23",
        }
        assert set(rows["02:00:00:00:00:22"]) == set(rows["02:00:00:00:00:21"])
        for row in rows.values():
            assert row["rates_basic"] == ["6", "12"]
            assert row["rates_data"] == ["9"]
            assert all(
                value is not None for key, value in row.items() if key != "uptime"
            )
        scanner.print_bss_list(
            out,
            length,
            "00:11:22:33:44:55",
            bssids,
            False,
            names,
            json_out,
            new,
            args,
        )
        printed = json.loads(capsys.readouterr().out)
        assert {row["bssid"] for row in printed} == set(rows)
        with csv_path.open(newline="") as handle:
            csv_rows = list(csv.DictReader(handle))
        assert {row["bssid"] for row in csv_rows} == set(rows)
        for row in csv_rows:
            assert row["rates_basic"] == "6/12"
            assert row["rates_data"] == "9"

        table_args = parse(["-all"])
        table, _rnr, length, bssids, names, json_out, new = scanner.parse_bss_list(
            Session(session.data),
            app.ApNames.OFF,
            "",
            "",
            table_args,
        )
        scanner.print_bss_list(
            table,
            length,
            "00:11:22:33:44:55",
            bssids,
            False,
            names,
            json_out,
            new,
            table_args,
        )
        text = capsys.readouterr().out
        assert "02:00:00:00:00:22" in text
        assert "02:00:00:00:00:23" in text

    def test_convert_timestamp_to_uptime(self):
        assert (
            lswifi.elements.WirelessNetworkBss.convert_timestamp_to_uptime(
                13667420576596
            )
            == "158d 4:30:20"
        )
        assert (
            lswifi.elements.WirelessNetworkBss.convert_timestamp_to_uptime(179295494144)
            == "02d 1:48:15"
        )
        assert (
            lswifi.elements.WirelessNetworkBss.convert_timestamp_to_uptime(285837076)
            == "00d 0:04:45"
        )

    @pytest.mark.parametrize(
        "wpa_ie, auth, encryption, security",
        [
            pytest.param(
                "dd160050f20101000050f20201000050f20201000050f202",
                "PSK",
                "TKIP",
                "PSK/TKIP/TKIP",
                id="wpa-psk-tkip",
            ),
            pytest.param(
                "dd160050f20101000050f20401000050f20401000050f201",
                ".1X",
                "CCMP-128",
                ".1X/CCMP-128/CCMP-128",
                id="wpa-1x-ccmp",
            ),
        ],
    )
    def test_legacy_wpa_ie(self, wpa_ie, auth, encryption, security):
        bss = _bss_with_ies(b"legacy", bytes.fromhex(wpa_ie))
        assert (str(bss.auth), str(bss.encryption), str(bss.security)) == (
            auth,
            encryption,
            security,
        )
        decoded = next(ie.decoded for ie in bss.information_elements if ie.eid == 221)
        assert decoded.startswith("Microsoft WPA Version: 1,")
        assert auth in decoded
        assert encryption.split("/")[0] in decoded

    def test_legacy_wpa_alongside_rsn(self):
        rsn = bytes.fromhex("30140100000fac020100000fac040100000fac020000")
        wpa = bytes.fromhex("dd160050f20101000050f20201000050f20201000050f202")
        bss = _bss_with_ies(b"mixed", rsn + wpa)
        assert str(bss.auth) == "PSK"
        assert str(bss.encryption) == "CCMP-128,TKIP/TKIP"
        assert str(bss.security) == "PSK/CCMP-128,TKIP/TKIP"
        decoded = next(ie.decoded for ie in bss.information_elements if ie.eid == 221)
        assert "TKIP" in decoded and "PSK" in decoded

    @pytest.mark.parametrize(
        "akm, auth",
        [
            (1, ".1X"),
            (3, "FT-.1X"),
            (5, ".1X-SHA256"),
            (6, "PSK-SHA256"),
            (12, ".1X-CNSA-SHA384"),
            (13, "FT-.1X-CNSA-SHA384"),
        ],
    )
    def test_rsn_akm_names(self, akm, auth):
        rsn = bytes.fromhex("30140100000fac040100000fac040100000fac") + bytes(
            [akm, 0, 0]
        )
        bss = _bss_with_ies(b"rsn", rsn)
        assert str(bss.auth) == auth
        assert str(bss.security) == f"{auth}/CCMP-128/CCMP-128"

    def test_short_extended_capabilities_does_not_crash(self):
        bss = _bss_with_ies(b"short", bytes([127, 2, 0x00, 0x00]))
        assert "v" not in bss.amendments
        bss = _bss_with_ies(b"btm", bytes([127, 3, 0x00, 0x00, 0x08]))
        assert "v" in bss.amendments

    def test_short_vendor_ie_does_not_crash(self):
        bss = _bss_with_ies(b"short", bytes([221, 2, 0x00, 0x50]))
        decoded = next(ie.decoded for ie in bss.information_elements if ie.eid == 221)
        assert decoded == "truncated vendor IE"


def _ext(body):
    return bytes([255, len(body)]) + body


def _ie_text(bss, name):
    lines = []
    capture = False
    for ie in bss.information_elements:
        if ie.name == name:
            capture = True
            lines.append(ie.decoded)
            continue
        if capture:
            if ie.eid == "" and ie.decoded:
                lines.append(ie.decoded)
                continue
            break
    return "\n".join(lines)


class TestExtensionElements:
    def test_empty_extension_element_keeps_the_rest_of_the_ie_list(self):
        bss = _bss_with_ies(b"empty", bytes([255, 0, 3, 1, 8]))
        ext = next(ie for ie in bss.information_elements if ie.eid == 255)
        assert ext.name == "Extension"
        assert "None" not in ext.name
        assert ext.decoded == "truncated extension element"
        assert list(bss.exie_numbers) == []
        assert 3 in [ie.eid for ie in bss.information_elements]

    def test_trailing_empty_extension_element(self):
        bss = _bss_with_ies(b"empty", bytes([255, 0]))
        ext = [ie for ie in bss.information_elements if ie.eid == 255]
        assert len(ext) == 1
        assert ext[0].name == "Extension"
        assert ext[0].decoded == "truncated extension element"

    def test_unknown_extension_id_shows_number_and_body_hex(self):
        bss = _bss_with_ies(b"unk", _ext(bytes.fromhex("c8dead")))
        ext = next(ie for ie in bss.information_elements if ie.eid == 255)
        assert ext.name == "Extension 200"
        assert ext.decoded == (
            "Parser not implemented. Contact developer if you want this supported. "
            "C8 DE AD"
        )
        assert list(bss.exie_numbers) == ["200"]
        assert "Extension 200" in str(bss)
        assert "C8 DE AD" in str(bss)

    def test_truncated_extension_does_not_drop_later_elements(self):
        ies = _ext(bytes.fromhex("6a01")) + _ext(bytes.fromhex("23")) + bytes([3, 1, 8])
        bss = _bss_with_ies(b"short", ies)
        eids = [ie.eid for ie in bss.information_elements if ie.eid != ""]
        assert eids.count(255) == 2
        assert 3 in eids
        eht = _ie_text(bss, "Extension: (106) EHT Operation")
        assert "Operation Information Present: 1" in eht
        assert "MCS 15 Disable: 0" in eht
        assert "Basic EHT-MCS" not in eht
        assert "Channel Width:" not in eht
        assert "truncated" in eht
        he = _ie_text(bss, "Extension: (35) HE Capabilities")
        assert he.startswith("truncated (raw ")
        assert "23" in he
        assert "be" in bss.modes

    def test_truncated_eht_operation_keeps_complete_fields(self):
        partial_mcs = _bss_with_ies(b"mcs", _ext(bytes.fromhex("6a0111")))
        text = _ie_text(partial_mcs, "Extension: (106) EHT Operation")
        assert "EHT Operation Parameters: 0x01" in text
        assert "truncated (raw 11)" in text
        assert "Basic EHT-MCS" not in text

        partial_info = _bss_with_ies(b"info", _ext(bytes.fromhex("6a011100000004")))
        text = _ie_text(partial_info, "Extension: (106) EHT Operation")
        assert "Basic EHT-MCS And NSS Set: 11 00 00 00" in text
        assert "MCS 0-7: Rx 1 SS, Tx 1 SS" in text
        assert "truncated (raw 04)" in text
        assert "Channel Width:" not in text
        assert partial_info.channel_width.value == 20

        short_bitmap = _bss_with_ies(
            b"bitmap", _ext(bytes.fromhex("6a0311000000040f1f02"))
        )
        text = _ie_text(short_bitmap, "Extension: (106) EHT Operation")
        assert "Channel Width: 320 MHz, CCFS 0: 15, CCFS 1: 31" in text
        assert "truncated (raw 02)" in text
        assert "Disabled Subchannel Bitmap: 0x" not in text
        assert short_bitmap.channel_width.value == "320"

    def test_eht_operation_parameter_bits_and_mcs_nss(self):
        bss = _bss_with_ies(b"bits", _ext(bytes.fromhex("6a7c11000000")))
        text = _ie_text(bss, "Extension: (106) EHT Operation")
        assert "EHT Operation Parameters: 0x7c" in text
        assert "Operation Information Present: 0" in text
        assert "Disabled Subchannel Bitmap Present: 0" in text
        assert "Default PE Duration: 1" in text
        assert "Group Addressed BU Indication Limit: 1" in text
        assert "Group Addressed BU Indication Exponent: 3" in text
        assert "MCS 15 Disable: 1 (MCS 15 disabled)" in text
        assert "Basic EHT-MCS And NSS Set: 11 00 00 00" in text
        assert "MCS 0-7: Rx 1 SS, Tx 1 SS" in text
        assert "MCS 8-9: not supported" in text
        assert "MCS 10-11: not supported" in text
        assert "MCS 12-13: not supported" in text
        assert "Channel Width:" not in text
        assert "truncated" not in text
        assert bss.channel_width.value == 20

    def test_bitmap_without_operation_info_is_not_decoded(self):
        bss = _bss_with_ies(b"nobitmap", _ext(bytes.fromhex("6a02110000000200")))
        text = _ie_text(bss, "Extension: (106) EHT Operation")
        assert "Disabled Subchannel Bitmap Present: 1" in text
        assert "Operation Information Present: 0" in text
        assert "Disabled Subchannel Bitmap: 0x" not in text
        assert "Channel Width:" not in text
        assert "truncated" not in text
        assert bss.channel_width.value == 20

    @pytest.mark.parametrize(
        "body, width, bitmap, punctured",
        [
            ("6a0300000000040f1f0200", "320", "0x0002", "1"),
            ("6a03000000000300000500", "160", "0x0005", "0, 2"),
        ],
    )
    def test_disabled_subchannel_bitmap(self, body, width, bitmap, punctured):
        bss = _bss_with_ies(b"puncture", _ext(bytes.fromhex(body)))
        text = _ie_text(bss, "Extension: (106) EHT Operation")
        assert f"Channel Width: {width} MHz, CCFS 0:" in text
        if bitmap == "0x0002":
            assert "Channel Width: 320 MHz, CCFS 0: 15, CCFS 1: 31" in text
        assert (
            f"Disabled Subchannel Bitmap: {bitmap} "
            f"(punctured 20 MHz subchannels: {punctured})"
        ) in text
        assert "truncated" not in text
        assert bss.channel_width.value == width

    def test_zero_bitmap_reports_no_punctured_subchannels(self):
        bss = _bss_with_ies(b"full", _ext(bytes.fromhex("6a0300000000020f1f0000")))
        text = _ie_text(bss, "Extension: (106) EHT Operation")
        assert "Channel Width: 80 MHz, CCFS 0: 15, CCFS 1: 31" in text
        assert (
            "Disabled Subchannel Bitmap: 0x0000 (no 20 MHz subchannels punctured)"
            in text
        )

    def test_wifi7_fixture_eht_operation(self):
        aruba = lswifi.elements.WirelessNetworkBss(BssRecord(**ARUBA))
        text = _ie_text(aruba, "Extension: (106) EHT Operation")
        assert "EHT Operation Parameters: 0x40" in text
        assert "MCS 15 Disable: 1 (MCS 15 disabled)" in text
        assert "Operation Information Present: 0" in text
        assert "Default PE Duration: 0" in text
        assert "Group Addressed BU Indication Exponent: 0" in text
        assert "Basic EHT-MCS And NSS Set: 11 00 00 00" in text
        assert "MCS 0-7: Rx 1 SS, Tx 1 SS" in text
        assert "Channel Width:" not in text
        assert aruba.channel_width.value == "20"
        assert "MCS 15 disabled" in str(aruba)
        assert "Extension: (106) EHT Operation" in str(aruba)

        unifi = lswifi.elements.WirelessNetworkBss(BssRecord(**UNIFI))
        text = _ie_text(unifi, "Extension: (106) EHT Operation")
        assert "EHT Operation Parameters: 0x04" in text
        assert "Default PE Duration: 1" in text
        assert "MCS 15 Disable: 0" in text
        assert "MCS 15 disabled" not in text
        assert "Basic EHT-MCS And NSS Set: 11 00 00 00" in text
        assert "Channel Width:" not in text

    def test_malformed_extension_json_stays_one_document(self, tmp_path, capsys):
        ies = (
            bytes([255, 0])
            + _ext(bytes.fromhex("6a01"))
            + _ext(bytes.fromhex("97aa"))
            + bytes([3, 1, 8])
        )
        bss = _bss_with_ies(b"mix", ies)
        path = tmp_path / "out.json"
        args = parse(["--json", str(path)])
        scanner = app.lswifi()
        out, _rnr, length, bssids, names, json_out, new = scanner.parse_bss_list(
            Session([bss]), app.ApNames.OFF, "", str(path), args
        )
        scanner.print_bss_list(
            out, length, "00:11:22:33:44:55", bssids, False, names, json_out, new, args
        )
        printed = json.loads(capsys.readouterr().out)
        assert printed == json_out
        document = json.loads(path.read_text())
        assert set(document) == {"lswifi", "scan_data"}
        assert document["scan_data"] == json_out
        row = document["scan_data"][0]
        assert set(row) == JSON_KEYS
        assert isinstance(row["ies"], list)
        assert isinstance(row["ies_extension"], list)
        assert all(isinstance(item, str) for item in row["ies_extension"])
        assert "106" in row["ies_extension"]
        assert "151" in row["ies_extension"]
        assert 255 in row["ies"]
        assert 3 in row["ies"]

    def test_wifi7_fixture_eht_capabilities_and_multi_link(self):
        unifi = lswifi.elements.WirelessNetworkBss(BssRecord(**UNIFI))
        eht = _ie_text(unifi, "Extension: (108) EHT Capabilities")
        assert "EHT MAC Capabilities: 07 00" in eht
        assert "EPCS Priority Access: 1" in eht
        assert "OM Control: 1" in eht
        assert "EHT TRS: 0" in eht
        assert "TXOP Return Support: 0" in eht
        assert "Max MPDU Length: 3895" in eht
        assert "Max A-MPDU Length Exponent Extension: 0" in eht
        assert "320 MHz In 6 GHz: 0" in eht
        assert "242-tone RU In BW Wider Than 20 MHz: 0" in eht
        assert "NDP With 4x EHT-LTF And 3.2 us GI: 0" in eht
        assert "SU Beamformer: 1" in eht
        assert "SU Beamformee: 1" in eht
        assert "Beamformee SS <= 80 MHz: 8 SS" in eht
        assert "Beamformee SS 160 MHz: 8 SS" in eht
        assert "Beamformee SS 320 MHz: reserved" in eht
        assert "Sounding Dimensions <= 80 MHz: 4 SS" in eht
        assert "Sounding Dimensions 160 MHz: 4 SS" in eht
        assert "Partial Bandwidth UL MU-MIMO: 0" in eht
        assert "Partial Bandwidth DL MU-MIMO: 0" in eht
        assert "EHT MU PPDU With 4x EHT-LTF And 0.8 us GI: 1" in eht
        assert "PPE Thresholds Present: 0" in eht
        assert "EHT-MCS 15 80 MHz: 0" in eht
        assert "EHT-MCS 15 160 MHz: 0" in eht
        assert "EHT-MCS 15 320 MHz: 0" in eht
        assert "EHT DUP In 6 GHz (MCS 14): 1" in eht
        assert "Supported EHT-MCS And NSS Set (<= 80 MHz): 44 44 44" in eht
        assert "Supported EHT-MCS And NSS Set (160 MHz): 44 44 44" in eht
        assert "Supported EHT-MCS And NSS Set (320 MHz):" not in eht
        assert "MCS 0-9: Rx 4 SS, Tx 4 SS" in eht
        assert "MCS 10-11: Rx 4 SS, Tx 4 SS" in eht
        assert "MCS 12-13: Rx 4 SS, Tx 4 SS" in eht
        assert "PPE Thresholds:" not in eht.replace("PPE Thresholds Present: 0", "")
        assert "Max NSS: 4, 320 MHz: no, MCS 14: yes, MCS 15: no" in eht
        assert "Extension: (108) EHT Capabilities" in str(unifi)

        ml = _ie_text(unifi, "Extension: (107) Multi-Link")
        assert "Multi-Link Control: 0x01b0" in ml
        assert "Type: Basic" in ml
        assert "Presence: 0x01b0" in ml
        assert "Common Info Length: 13" in ml
        assert "MLD MAC Address: 94:2a:6f:42:e4:77" in ml
        assert "Link ID: 0" in ml
        assert "BSS Parameters Change Count: 117" in ml
        assert "EML Capabilities: 0x4001" in ml
        assert "EMLSR Support: 1" in ml
        assert "EMLMR Support: 0" in ml
        assert "MLD Capabilities And Operations: 0x0021" in ml
        assert "Max Simultaneous Links: 2 (raw 1)" in ml
        assert "Per-STA Profiles:" not in ml

        aruba = lswifi.elements.WirelessNetworkBss(BssRecord(**ARUBA))
        eht = _ie_text(aruba, "Extension: (108) EHT Capabilities")
        assert "OM Control: 1" in eht
        assert "Max MPDU Length: 11454" in eht
        assert "Max A-MPDU Length Exponent Extension: 1" in eht
        assert "EHT TRS: 0" in eht
        assert "TXOP Return Support: 0" in eht
        assert "242-tone RU In BW Wider Than 20 MHz: 1" in eht
        assert "NDP With 4x EHT-LTF And 3.2 us GI: 1" in eht
        assert "SU Beamformer: 1" in eht
        assert "SU Beamformee: 0" in eht
        assert "Sounding Dimensions <= 80 MHz: 4 SS" in eht
        assert "Sounding Dimensions 160 MHz: reserved" in eht
        assert "Supported EHT-MCS And NSS Set (<= 80 MHz): 44 44 44" in eht
        assert "Supported EHT-MCS And NSS Set (160 MHz):" not in eht
        assert "MCS 0-9: Rx 4 SS, Tx 4 SS" in eht
        assert "Max NSS: 4, 320 MHz: no, MCS 14: no, MCS 15: no" in eht
        ml = _ie_text(aruba, "Extension: (107) Multi-Link")
        assert "MLD MAC Address: 98:8f:00:9c:c4:60" in ml
        assert "Link ID: 2" in ml
        assert "EML Capabilities: 0x4001" in ml
        assert "EMLSR Support: 1" in ml
        assert "MLD Capabilities And Operations: 0x0062" in ml
        assert "Max Simultaneous Links: 3 (raw 2)" in ml
        assert "TID-To-Link Mapping Negotiation: 3 (different link sets)" in ml

    def test_eht_mcs_nss_size_matches_kernel(self):
        groups = lswifi.elements.WirelessNetworkBss._eht_mcs_nss_groups

        def size(he_phy0, eht_phy0, from_ap):
            return sum(
                len(labels) for _name, labels in groups(he_phy0, eht_phy0, from_ap)
            )

        assert size(0x02, 0x02, True) == 3
        assert groups(0x02, 0x02, True)[0][0] == "<= 80 MHz"
        assert size(0x04, 0x00, True) == 3
        assert size(0x08, 0x00, True) == 3
        assert [name for name, _labels in groups(0x0C, 0x00, True)] == [
            "<= 80 MHz",
            "160 MHz",
        ]
        assert size(0x0C, 0x02, True) == 9
        assert size(0x00, 0x02, True) == 3
        assert size(0x10, 0x00, True) == 3
        assert size(0x00, 0x00, True) == 3
        assert size(0x00, 0x00, False) == 4
        only20 = groups(0x00, 0x00, False)[0]
        assert only20[0] == "20 MHz only"
        assert only20[1] == ("MCS 0-7", "MCS 8-9", "MCS 10-11", "MCS 12-13")

        lines, nss = lswifi.elements.WirelessNetworkBss._format_supported_eht_mcs(
            bytes.fromhex("44332211"), 0, 0, False, False
        )
        assert lines[0] == "Supported EHT-MCS And NSS Set (20 MHz only): 44 33 22 11"
        assert "MCS 0-7: Rx 4 SS, Tx 4 SS" in lines[1]
        assert "MCS 8-9: Rx 3 SS, Tx 3 SS" in lines[2]
        assert "MCS 10-11: Rx 2 SS, Tx 2 SS" in lines[3]
        assert "MCS 12-13: Rx 1 SS, Tx 1 SS" in lines[4]
        assert nss == 4

    def test_eht_capabilities_width_forms_and_ppe(self):
        def he(phy0):
            return _ext(bytes([35, 0, 0, 0, 0, 0, 0, phy0]))

        def eht(phy0, phy5, tail):
            phy = bytearray(9)
            phy[0] = phy0
            phy[5] = phy5
            return _ext(bytes([108, 0x00, 0x00]) + bytes(phy) + tail)

        early = _bss_with_ies(
            b"early", he(0x02) + eht(0x02, 0x00, bytes.fromhex("444444444444"))
        )
        text = _ie_text(early, "Extension: (108) EHT Capabilities")
        assert "320 MHz In 6 GHz: 1" in text
        assert "Supported EHT-MCS And NSS Set (<= 80 MHz): 44 44 44" in text
        assert "Supported EHT-MCS And NSS Set (320 MHz):" not in text
        assert "trailing (raw 44 44 44)" in text
        assert "Max NSS: 4, 320 MHz: yes, MCS 14: no, MCS 15: no" in text

        wide = _bss_with_ies(
            b"wide",
            he(0x0C) + eht(0x02, 0x00, bytes.fromhex("111111222222333333")),
        )
        text = _ie_text(wide, "Extension: (108) EHT Capabilities")
        assert "Supported EHT-MCS And NSS Set (<= 80 MHz): 11 11 11" in text
        assert "Supported EHT-MCS And NSS Set (160 MHz): 22 22 22" in text
        assert "Supported EHT-MCS And NSS Set (320 MHz): 33 33 33" in text
        assert "MCS 0-9: Rx 3 SS, Tx 3 SS" in text
        assert "Max NSS: 3, 320 MHz: yes, MCS 14: no, MCS 15: no" in text

        twenty = _bss_with_ies(
            b"ap20", he(0x00) + eht(0x00, 0x00, bytes.fromhex("112200"))
        )
        text = _ie_text(twenty, "Extension: (108) EHT Capabilities")
        assert "Supported EHT-MCS And NSS Set (<= 80 MHz): 11 22 00" in text
        assert "MCS 0-9: Rx 1 SS, Tx 1 SS" in text
        assert "MCS 10-11: Rx 2 SS, Tx 2 SS" in text
        assert "MCS 12-13: not supported" in text
        assert "20 MHz only" not in text
        assert "MCS 0-7:" not in text

        ppe = _bss_with_ies(
            b"ppe", he(0x04) + eht(0x00, 0x08, bytes.fromhex("444444abcd"))
        )
        text = _ie_text(ppe, "Extension: (108) EHT Capabilities")
        assert "PPE Thresholds Present: 1" in text
        assert "PPE Thresholds: AB CD" in text
        assert "MCS 0-9: Rx 4 SS, Tx 4 SS" in text
        assert "trailing" not in text

        missing_he = _bss_with_ies(b"nohe", eht(0x00, 0x00, bytes.fromhex("444444")))
        text = _ie_text(missing_he, "Extension: (108) EHT Capabilities")
        assert "Supported EHT-MCS And NSS Set: 44 44 44" in text
        assert "MCS 0-9:" not in text
        assert "MCS 0-7:" not in text
        assert "Max NSS: unknown, 320 MHz: no, MCS 14: no, MCS 15: no" in text

        eht_first = _bss_with_ies(
            b"order", eht(0x00, 0x00, bytes.fromhex("444444")) + he(0x04)
        )
        text = _ie_text(eht_first, "Extension: (108) EHT Capabilities")
        assert "Supported EHT-MCS And NSS Set (<= 80 MHz): 44 44 44" in text
        assert "Max NSS: 4, 320 MHz: no, MCS 14: no, MCS 15: no" in text

        short_mcs = _bss_with_ies(
            b"shortmcs", he(0x04) + eht(0x00, 0x00, bytes.fromhex("44"))
        )
        text = _ie_text(short_mcs, "Extension: (108) EHT Capabilities")
        assert "truncated (raw 44)" in text
        assert "MCS 0-9:" not in text
        assert "Max NSS: unknown" in text

    @pytest.mark.parametrize(
        "value, extra",
        [
            (0x0000, []),
            (
                0x0100 | (1 << 10),
                [
                    "  Multi-Link Power Management Support: 1",
                    "  Max DL BA Bitmap Length: 512 (raw 1)",
                ],
            ),
            (
                (2 << 10) | 0x2000,
                [
                    "  Max DL BA Bitmap Length: 1024 (raw 2)",
                    "  DL Dual BA Support: 1",
                ],
            ),
            (
                0x0100 | (5 << 10) | 0x2000,
                [
                    "  Multi-Link Power Management Support: 1",
                    "  Max DL BA Bitmap Length: reserved (raw 5)",
                    "  DL Dual BA Support: 1",
                ],
            ),
        ],
    )
    def test_extended_mld_capabilities_uhr_bits(self, value, extra):
        lines = lswifi.elements.WirelessNetworkBss._format_extended_mld_capabilities(
            value
        )
        assert lines[6:] == extra

    @pytest.mark.parametrize(
        "ecu, age, update_type, all_included, age_text",
        [
            (0x93, 1, "UHR mode update", True, "5000 to 10000 TUs (raw 1)"),
            (0x05, 0, "no UHR update", False, "under 5000 TUs (raw 0)"),
            (0x7F, 5, "reserved", False, "60000 TUs or more (raw 5)"),
            (0x00, 6, "no UHR update", False, "reserved (raw 6)"),
        ],
    )
    def test_multi_link_uhr_common_info_fields(
        self, ecu, age, update_type, all_included, age_text
    ):
        basic = (
            bytes.fromhex("6b001809112233445566")
            + bytes([ecu, age])
            + bytes.fromhex("aabb")
        )
        text = _ie_text(
            _bss_with_ies(b"uhrml", _ext(basic)), "Extension: (107) Multi-Link"
        )
        assert "Presence: 0x1800" in text
        assert "Enhanced Critical Updates Information:" in text
        assert f"Enhanced BSS Parameter Change Count: {ecu & 0x0F}" in text
        assert f"Critical Update Type: {update_type}" in text
        assert ("Enhanced All Updates Included" in text) is all_included
        assert f"Age Of BSS Load: {age_text}" in text
        assert "Additional Common Info" not in text
        assert "Per-STA Profiles: AA BB" in text

    def test_multi_link_age_of_bss_load_without_critical_updates(self):
        basic = bytes.fromhex("6b00100811223344556602aabb")
        text = _ie_text(
            _bss_with_ies(b"uhrml", _ext(basic)), "Extension: (107) Multi-Link"
        )
        assert "Enhanced Critical Updates" not in text
        assert "Age Of BSS Load: 10000 to 20000 TUs (raw 2)" in text
        assert "Per-STA Profiles: AA BB" in text

    def test_multi_link_optional_fields_and_other_types(self):
        basic = bytes.fromhex(
            "6b"
            "f007"  # type Basic, presence through extended MLD caps
            "12"
            "112233445566"
            "03"
            "09"
            "ac10"
            "0140"
            "2100"
            "07"
            "8100"
            "aabb"
        )
        # control is little-endian on the wire: f0 07 is 0x07f0
        assert basic[1:3] == bytes.fromhex("f007")
        text = _ie_text(
            _bss_with_ies(b"full", _ext(basic)), "Extension: (107) Multi-Link"
        )
        assert "Type: Basic" in text
        assert "Presence: 0x07f0" in text
        assert "MLD MAC Address: 11:22:33:44:55:66" in text
        assert "Link ID: 3" in text
        assert "BSS Parameters Change Count: 9" in text
        assert "Medium Synchronization Delay: 0x10ac" in text
        assert "Duration: 172 (5504 us)" in text
        assert "OFDM ED Threshold: 0 (-72 dBm)" in text
        assert "Max Number Of TXOPs: 1" in text
        assert "EML Capabilities: 0x4001" in text
        assert "MLD Capabilities And Operations: 0x0021" in text
        assert "Max Simultaneous Links: 2 (raw 1)" in text
        assert "AP MLD ID: 7" in text
        assert "Extended MLD Capabilities And Operations: 0x0081" in text
        assert "Operation Parameter Update: 1" in text
        assert "Recommended Max Simultaneous Links: 1 (raw 0)" in text
        unspecified = "\n".join(
            lswifi.elements.WirelessNetworkBss._format_extended_mld_capabilities(0x001E)
        )
        assert (
            "Recommended Max Simultaneous Links: not specified (raw 15)" in unspecified
        )
        assert "BTM MLD Recommendation For Multiple APs: 1" in text
        assert "Per-STA Profiles: AA BB" in text
        assert "STA Control" not in text

        emlmr = bytes.fromhex("6b8000091122334455669200")
        text = _ie_text(
            _bss_with_ies(b"emlmr", _ext(emlmr)), "Extension: (107) Multi-Link"
        )
        assert "EML Capabilities: 0x0092" in text
        assert "EMLSR Support: 0" in text
        assert "EMLMR Support: 1" in text
        assert "EML Padding Delay: 32 us" in text
        assert "EMLMR Transition Delay: 32 us" in text
        assert "EMLSR Transition Delay:" not in text

        short_common = bytes.fromhex("6b10000711223344556605")
        text = _ie_text(
            _bss_with_ies(b"shortci", _ext(short_common)),
            "Extension: (107) Multi-Link",
        )
        assert "MLD MAC Address: 11:22:33:44:55:66" in text
        assert "Link ID:" not in text
        assert "truncated" in text
        assert "Per-STA Profiles: 05" in text

        for body, type_name in (
            ("6b0100dead", "Probe Request"),
            ("6b0200dead", "Reconfiguration"),
            ("6b0300dead", "TDLS"),
            ("6b0400dead", "Priority Access"),
            ("6b0700aa", "Unknown (7)"),
        ):
            text = _ie_text(
                _bss_with_ies(b"oth", _ext(bytes.fromhex(body))),
                "Extension: (107) Multi-Link",
            )
            assert f"Type: {type_name}" in text
            assert "MLD MAC Address:" not in text
            assert "raw " in text

    @pytest.mark.parametrize(
        "ies",
        [
            bytes([255, 1, 107]),
            bytes([255, 1, 108]),
            bytes([255, 2, 107, 0xB0]),
            bytes([255, 4, 107, 0xB0, 0x01, 0x0D]),
            bytes([255, 6, 107, 0x10, 0x00, 0xFF, 0x11, 0x22]),
            bytes([255, 2, 108, 0x07]),
            bytes([255, 5, 108, 0x07, 0x00, 0xE0, 0x1F]),
            bytes([255, 3, 108, 0x82, 0x01]),
        ],
    )
    def test_truncated_multilink_and_eht_do_not_raise(self, ies):
        bss = _bss_with_ies(b"bad", ies + bytes([3, 1, 6]))
        text = str(bss)
        assert "Traceback" not in text
        assert 3 in [ie.eid for ie in bss.information_elements]
        assert "truncated" in text

    def test_wifi7_fixture_json_stays_one_document(self, tmp_path, capsys):
        records = [
            lswifi.elements.WirelessNetworkBss(BssRecord(**ARUBA)),
            lswifi.elements.WirelessNetworkBss(BssRecord(**UNIFI)),
        ]
        path = tmp_path / "out.json"
        args = parse(["--json", str(path)])
        scanner = app.lswifi()
        out, _rnr, length, bssids, names, json_out, new = scanner.parse_bss_list(
            Session(records), app.ApNames.OFF, "", str(path), args
        )
        scanner.print_bss_list(
            out, length, "00:11:22:33:44:55", bssids, False, names, json_out, new, args
        )
        printed = json.loads(capsys.readouterr().out)
        assert printed == json_out
        document = json.loads(path.read_text())
        assert list(document) == ["lswifi", "scan_data"]
        assert document["scan_data"] == json_out
        assert len(document["scan_data"]) == 2
        for row in document["scan_data"]:
            assert set(row) == JSON_KEYS
            assert isinstance(row["ies_extension"], list)
            assert all(isinstance(item, str) for item in row["ies_extension"])
            assert "107" in row["ies_extension"]
            assert "108" in row["ies_extension"]


def _tpe(info, powers):
    payload = bytes([info, *powers])
    return bytes([195, len(payload)]) + payload


def _nss_map(streams):
    value = 0
    for index in range(8):
        if index >= streams:
            value |= 0b11 << (2 * index)
    return value.to_bytes(2, "little")


def _he_capabilities(mac4=0, phy0=0, rx80=2, tx80=0, rx160=0):
    mac = bytes(4) + bytes([mac4, 0])
    phy = bytes([phy0]) + bytes(10)
    body = bytes([35]) + mac + phy + _nss_map(rx80) + _nss_map(tx80) + _nss_map(rx160)
    body += bytes(2)
    return _ext(body)


def _he_operation(
    *,
    color=0,
    primary=37,
    control=0,
    ccfs0=39,
    ccfs1=0,
    minimum_rate=6,
    params2=0,
    vht=b"",
    cohosted=b"",
):
    params3 = 0x02
    body = bytes([36, 0x00, params2, params3, color, 0x00, 0x00])
    body += vht + cohosted
    body += bytes([primary, control, ccfs0, ccfs1, minimum_rate])
    return _ext(body)


class TestTransmitPowerEnvelope:
    @pytest.mark.parametrize(
        "count, powers, expected",
        [
            (0, [40], ["20 MHz: 20.0 dBm"]),
            (1, [40, 255], ["20 MHz: 20.0 dBm", "40 MHz: -0.5 dBm"]),
            (
                3,
                [40, 46, 34, 28],
                [
                    "20 MHz: 20.0 dBm",
                    "40 MHz: 23.0 dBm",
                    "80 MHz: 17.0 dBm",
                    "160 MHz: 14.0 dBm",
                ],
            ),
        ],
    )
    def test_eirp_count_is_one_more_than_n(self, count, powers, expected):
        bss = _bss_with_ies(b"tpe", _tpe(count, powers))
        text = _ie_text(bss, "Tx Power Envelope")
        assert (
            "Max Tx Pwr Count: "
            f"{count}, Unit Interpretation: Local EIRP, Category: Default"
        ) in text
        for line in expected:
            assert f"  {line}" in text
        assert text.count("MHz:") == len(expected)

    def test_regulatory_client_eirp_and_subordinate_category(self):
        info = 3 | (2 << 3) | (1 << 6)
        bss = _bss_with_ies(b"tpe", _tpe(info, [40, 46, 34, 28, 36]))
        text = _ie_text(bss, "Tx Power Envelope")
        assert "Unit Interpretation: Regulatory Client EIRP" in text
        assert "Category: Subordinate" in text
        assert "160 MHz: 14.0 dBm" in text
        assert "320 MHz: 18.0 dBm" in text
        assert "63.5" not in text

    def test_reserved_category_is_labeled(self):
        bss = _bss_with_ies(b"tpe", _tpe(0xC0, [40]))
        text = _ie_text(bss, "Tx Power Envelope")
        assert "Unit Interpretation: Local EIRP, Category: Reserved" in text
        assert "20 MHz: 20.0 dBm" in text

    def test_psd_count_zero_is_one_bss_value(self):
        bss = _bss_with_ies(b"tpe", _tpe(1 << 3, [20]))
        text = _ie_text(bss, "Tx Power Envelope")
        assert "Unit Interpretation: Local EIRP PSD, Category: Default" in text
        assert "Max Tx Power Spectral Density: 10.0 dBm/MHz" in text
        assert "20 MHz Channel" not in text
        assert "dBm\n" not in text

    @pytest.mark.parametrize(
        "count, channels",
        [(1, 1), (2, 2), (3, 4)],
    )
    def test_psd_value_count(self, count, channels):
        info = count | (3 << 3)
        powers = [10] * channels
        bss = _bss_with_ies(b"tpe", _tpe(info, powers))
        text = _ie_text(bss, "Tx Power Envelope")
        assert "Unit Interpretation: Regulatory Client EIRP PSD" in text
        for index in range(channels):
            assert f"20 MHz Channel #{index}: 5.0 dBm/MHz" in text
        assert f"20 MHz Channel #{channels}:" not in text
        assert "Extension Count" not in text

    def test_psd_no_limit_and_unusable_channel(self):
        bss = _bss_with_ies(b"tpe", _tpe(1 << 3, [127]))
        text = _ie_text(bss, "Tx Power Envelope")
        assert "No maximum PSD is specified for channel" in text
        assert "63.5" not in text

        bss = _bss_with_ies(b"tpe", _tpe((1 << 3) | 2, [10, 0x80]))
        text = _ie_text(bss, "Tx Power Envelope")
        assert "20 MHz Channel #0: 5.0 dBm/MHz" in text
        assert "20 MHz Channel #1: Channel cannot be used for transmission" in text
        assert "-64.0" not in text

    def test_psd_extension_count(self):
        info = 3 | (1 << 3) | (1 << 6)
        powers = [10, 254, 30, 40, 0xF2, 127, 0x80]
        bss = _bss_with_ies(b"tpe", _tpe(info, powers))
        text = _ie_text(bss, "Tx Power Envelope")
        assert "Unit Interpretation: Local EIRP PSD, Category: Subordinate" in text
        assert "20 MHz Channel #0: 5.0 dBm/MHz" in text
        assert "20 MHz Channel #1: -1.0 dBm/MHz" in text
        assert "20 MHz Channel #2: 15.0 dBm/MHz" in text
        assert "20 MHz Channel #3: 20.0 dBm/MHz" in text
        assert "Extension Count: 2" in text
        assert "20 MHz Channel #4: No maximum PSD is specified for channel" in text
        assert "20 MHz Channel #5: Channel cannot be used for transmission" in text
        assert "63.5" not in text
        assert "-64.0" not in text


class TestHeOperation6GHz:
    def test_color_zero_min_rate_and_regulatory_info(self):
        control = 0x01 | 0x04 | (1 << 3)
        bss = _bss_with_ies(
            b"heop",
            _he_operation(color=0, control=control, minimum_rate=6),
        )
        text = _ie_text(bss, "Extension: (36) HE Operation")
        assert text.startswith(
            "BSS Color: 0, Partial BSS Color: 0, BSS Color Disabled: 0, "
        )
        assert (
            ", 6G Channel: 37, Freq.: 6135, CCFS 0: 39, CCFS 1: 0, Width: 40 MHz"
            in text
        )
        assert "Duplicate Beacon: 1" in text
        assert "Regulatory Info: Standard Power AP" in text
        assert "Min STA Rate: 6 Mbps" in text
        assert "11 Mbps" not in text
        assert bss.channel_width.value == "40"
        assert bss.channel_number.value == 37

    @pytest.mark.parametrize(
        "regulatory, name",
        [
            (0, "Indoor AP"),
            (1, "Standard Power AP"),
            (2, "Very Low Power AP"),
            (3, "Indoor Enabled AP"),
            (4, "Reserved"),
            (7, "AP Role Not Relevant"),
            (8, "Indoor Standard Power AP"),
            (9, "Reserved"),
        ],
    )
    def test_regulatory_info_names(self, regulatory, name):
        control = (regulatory << 3) | 0x02
        bss = _bss_with_ies(
            b"heop", _he_operation(color=0xC5, control=control, minimum_rate=12)
        )
        text = _ie_text(bss, "Extension: (36) HE Operation")
        assert "BSS Color: 5, Partial BSS Color: 1, BSS Color Disabled: 1" in text
        assert "Duplicate Beacon: 0" in text
        assert f"Regulatory Info: {name}" in text
        assert "Width: 80 MHz" in text
        assert "Min STA Rate: 12 Mbps" in text

    def test_min_rate_follows_optional_fields(self):
        bss = _bss_with_ies(
            b"heop",
            _he_operation(
                color=1,
                params2=0xC0,
                vht=bytes([0xAA, 0xBB, 0xCC]),
                cohosted=bytes([0x03]),
                control=0x02,
                ccfs0=39,
                ccfs1=0,
                minimum_rate=24,
            ),
        )
        text = _ie_text(bss, "Extension: (36) HE Operation")
        assert "6G Channel: 37" in text
        assert "CCFS 0: 39, CCFS 1: 0, Width: 80 MHz" in text
        assert "Min STA Rate: 24 Mbps" in text
        assert "15 Mbps" not in text

    @pytest.mark.parametrize(
        "ccfs1, width",
        [(42, "160"), (70, "80+80")],
    )
    def test_channel_width_logic_unchanged(self, ccfs1, width):
        bss = _bss_with_ies(
            b"heop",
            _he_operation(control=0x03, ccfs0=50, ccfs1=ccfs1, minimum_rate=6),
        )
        text = _ie_text(bss, "Extension: (36) HE Operation")
        assert f"CCFS 0: 50, CCFS 1: {ccfs1}, Width: {width} MHz" in text
        assert bss.channel_width.value == width
        assert "Min STA Rate: 6 Mbps" in text


class TestHeCapabilitiesNss:
    def test_bqr_and_psr_bits(self):
        bqr = _bss_with_ies(b"he", _he_capabilities(mac4=0x04))
        text = _ie_text(bqr, "Extension: (35) HE Capabilities")
        assert "BQR Support" in text
        assert "PSR Responder" not in text

        psr = _bss_with_ies(b"he", _he_capabilities(mac4=0x08))
        text = _ie_text(psr, "Extension: (35) HE Capabilities")
        assert "PSR Responder" in text
        assert "BQR Support" not in text

        both = _bss_with_ies(b"he", _he_capabilities(mac4=0x0C))
        text = _ie_text(both, "Extension: (35) HE Capabilities")
        assert "BQR Support" in text
        assert "PSR Responder" in text

    def test_rx_160_map_and_spatial_streams_use_the_max(self):
        higher_80 = _bss_with_ies(
            b"he",
            _he_capabilities(phy0=0x0C, rx80=4, tx80=1, rx160=2),
        )
        assert higher_80.spatial_streams.value == 4

        higher_160 = _bss_with_ies(
            b"he",
            _he_capabilities(phy0=0x0C, rx80=2, tx80=8, rx160=4),
        )
        assert higher_160.spatial_streams.value == 4
        text = _ie_text(higher_160, "Extension: (35) HE Capabilities")
        assert "truncated" not in text

        no_160 = _bss_with_ies(
            b"he",
            _he_capabilities(phy0=0x04, rx80=2, tx80=8, rx160=8),
        )
        assert no_160.spatial_streams.value == 2

    def test_json_extension_order_and_spatial_streams(self, tmp_path, capsys):
        ies = (
            _ext(bytes([151, 0xAA]))
            + _ext(bytes([106, 0x00]))
            + _he_capabilities(phy0=0x0C, rx80=2, tx80=8, rx160=4)
            + _tpe(3, [40, 46, 34, 28])
        )
        bss = _bss_with_ies(b"mix", ies)
        assert list(bss.exie_numbers) == ["151", "106", "35"]
        json_path = tmp_path / "out.json"
        csv_path = tmp_path / "out.csv"
        args = parse(["--json", str(json_path), "--csv", str(csv_path)])
        scanner = app.lswifi()
        out, _rnr, length, bssids, names, json_out, new = scanner.parse_bss_list(
            Session([bss]), app.ApNames.OFF, str(csv_path), str(json_path), args
        )
        scanner.print_bss_list(
            out,
            length,
            "00:11:22:33:44:55",
            bssids,
            False,
            names,
            json_out,
            new,
            args,
        )
        printed = json.loads(capsys.readouterr().out)
        assert printed == json_out
        document = json.loads(json_path.read_text())
        assert list(document) == ["lswifi", "scan_data"]
        assert document["scan_data"] == json_out
        row = document["scan_data"][0]
        assert set(row) == JSON_KEYS
        assert row["ies_extension"] == ["35", "106", "151"]
        assert all(isinstance(item, str) for item in row["ies_extension"])
        assert row["spatial_streams"] == "4"
        with csv_path.open(newline="") as handle:
            csv_row = next(csv.DictReader(handle))
        assert csv_row["ies_extension"] == "35/106/151"
        assert csv_row["spatial_streams"] == "4"


def _rnr_decoded(bss):
    lines = []
    capture = False
    for ie in bss.information_elements:
        if ie.eid == 201:
            capture = True
        elif capture and ie.eid != "":
            break
        if capture:
            lines.append(ie.decoded)
    return "\n".join(lines)


def _neighbor_ap(
    field_type, filtered, reserved, count, length, op_class, channel, fields
):
    header = (
        (field_type & 0x03)
        | (0x04 if filtered else 0)
        | (0x08 if reserved else 0)
        | ((count & 0x0F) << 4)
    )
    body = bytes([header, length, op_class, channel])
    for field in fields:
        body += field
    return bytes([201, len(body)]) + body


def _rnr_column(row, header):
    return [item.value for item in row if str(item.header) == header]


RNR_JSON_KEYS = {
    "20_mhz",
    "all_updates",
    "ap_mld",
    "bss_params",
    "bssid",
    "co-located",
    "disabled",
    "discovery",
    "link",
    "multiple",
    "neighbor",
    "neighbor_bssid",
    "rssi",
    "same",
    "short_ssid",
    "ssid",
    "tbtt",
    "transmitted",
    "upr",
}


class TestReducedNeighborReport:
    def test_wifi7_fixtures_decode_every_neighbor(self, capsys):
        aruba = lswifi.elements.WirelessNetworkBss(BssRecord(**ARUBA))
        text = _rnr_decoded(aruba)
        assert "Channel number: 101" in text
        assert "Channel number: 100" in text
        assert "TBTT Info Field Type: 0" in text
        assert "Filtered Neighbor AP: 0" in text
        assert "Reserved: 0" in text
        assert "TBTT Info Count: 0" in text
        assert "TBTT Info Length: 16" in text
        assert "Link ID: 1" in text
        assert "BSS Parameters Change Count: 4" in text
        assert "20 MHz PSD: -0.5 dBm/MHz" in text
        channels = {_rnr_column(row, "NEIGHBOR")[0] for row in aruba.rnrs}
        assert channels == {"101@160", "100@80"}
        second = next(
            row for row in aruba.rnrs if "100@80" in _rnr_column(row, "NEIGHBOR")
        )
        assert _rnr_column(second, "LINK") == [1]
        assert _rnr_column(second, "BSS PARAMS") == [4]

        unifi = lswifi.elements.WirelessNetworkBss(BssRecord(**UNIFI))
        unifi_text = _rnr_decoded(unifi)
        assert unifi_text.count("Operating Class:") == 1
        assert "TBTT Info Count: 1" in unifi_text
        assert "TBTT 0:" in unifi_text
        assert "TBTT 1:" in unifi_text
        assert "BSSID: 94:2a:6f:42:e4:7b" in unifi_text
        assert "BSSID: 9a:2a:6f:42:e4:7b" in unifi_text
        assert "20 MHz PSD: 17.0 dBm/MHz" in unifi_text
        assert len(unifi.rnrs) == 2

        args = parse(["--rnr"])
        records = [aruba, unifi]
        scanner = app.lswifi()
        _out, rnr_results, _length, _bssids, _names, _json_out, _new = (
            scanner.parse_bss_list(Session(records), app.ApNames.OFF, "", "", args)
        )
        assert len(rnr_results) == 4
        scanner.print_rnr_list(rnr_results, "00:11:22:33:44:55", args)
        printed = capsys.readouterr().out
        assert "101@160" in printed
        assert "100@80" in printed
        assert "85@160" in printed

    def test_reserved_tbtt_length_is_dumped_raw(self):
        ie = _neighbor_ap(
            0,
            True,
            True,
            0,
            3,
            81,
            6,
            [bytes.fromhex("102022")],
        )
        bss = _bss_with_ies(b"rnr", ie)
        text = _rnr_decoded(bss)
        assert "Filtered Neighbor AP: 1" in text
        assert "Reserved: 1" in text
        assert "TBTT Info Length: 3" in text
        assert "TBTT 0: 10 20 22" in text
        assert "20 MHz PSD" not in text
        assert "17.0" not in text
        assert bss.rnrs == []

        body = bytes([0x00, 0, 81, 1, 0x00, 1, 81, 6, 0x0A])
        ie = bytes([201, len(body)]) + body
        text = _rnr_decoded(_bss_with_ies(b"rnr", ie))
        assert "Channel number: 1" in text
        assert "Channel number: 6" in text
        assert "TBTT Offset: 10" in text

        field = bytes.fromhex("0a0200000000011122334400220000007f")
        assert len(field) == 17
        ie = _neighbor_ap(0, False, False, 0, 17, 128, 36, [field])
        text = _rnr_decoded(_bss_with_ies(b"rnr", ie))
        assert "20 MHz PSD: 17.0 dBm/MHz" in text
        assert "no limit" not in text
        assert "7F" not in text

    @pytest.mark.parametrize(
        "ecu, count, update_type, all_included",
        [
            (0x93, 3, "UHR mode update", True),
            (0x05, 5, "no UHR update", False),
            (0x7F, 15, "reserved", False),
        ],
    )
    def test_enhanced_critical_updates_octet(
        self, ecu, count, update_type, all_included
    ):
        field = bytes.fromhex("0a020000000001112233444022") + bytes(
            [0x01, 0x20, 0x00, ecu]
        )
        ie = _neighbor_ap(0, False, False, 0, 17, 131, 37, [field])
        text = _rnr_decoded(_bss_with_ies(b"rnr", ie))
        assert "Co-Located AP" in text
        assert "AP MLD ID: 1" in text
        assert "BSS Parameters Change Count: 2" in text
        assert "Enhanced Critical Updates Information:" in text
        assert f"Enhanced BSS Parameter Change Count: {count}" in text
        assert f"Critical Update Type: {update_type}" in text
        assert ("Enhanced All Updates Included" in text) is all_included

    def test_sixteen_octet_tbtt_has_no_enhanced_critical_updates(self):
        field = bytes.fromhex("0a020000000001112233444022010000")
        ie = _neighbor_ap(0, False, False, 0, 16, 131, 37, [field])
        text = _rnr_decoded(_bss_with_ies(b"rnr", ie))
        assert "AP MLD ID: 1" in text
        assert "Enhanced Critical Updates" not in text

    def test_nonzero_tbtt_field_type_is_raw(self):
        ie = _neighbor_ap(
            1,
            False,
            False,
            0,
            7,
            81,
            1,
            [bytes.fromhex("05112233445566")],
        )
        bss = _bss_with_ies(b"rnr", ie)
        text = _rnr_decoded(bss)
        assert "TBTT Info Field Type: 1" in text
        assert "TBTT 0: 05 11 22 33 44 55 66" in text
        assert "BSSID:" not in text
        assert bss.rnrs == []

    def test_psd_sentinels_stay_numeric_in_rnr_json(self, tmp_path, capsys):
        ie = _neighbor_ap(
            0,
            False,
            False,
            2,
            9,
            131,
            5,
            [
                bytes.fromhex("0a020000000001007f"),
                bytes.fromhex("0a0200000000020080"),
                bytes.fromhex("0a0200000000030022"),
            ],
        )
        bss = _bss_with_ies(b"psd", ie)
        lines = [
            line.strip()
            for line in _rnr_decoded(bss).splitlines()
            if "20 MHz PSD" in line
        ]
        assert lines == [
            "20 MHz PSD: no limit",
            "20 MHz PSD: cannot be used",
            "20 MHz PSD: 17.0 dBm/MHz",
        ]
        assert [_rnr_column(row, "20 MHz") for row in bss.rnrs] == [
            [63.5],
            [-64.0],
            [17.0],
        ]

        path = tmp_path / "rnr.json"
        args = parse(["--rnr", "--json", str(path)])
        scanner = app.lswifi()
        _out, rnr_results, _length, _bssids, _names, _json_out, _new = (
            scanner.parse_bss_list(Session([bss]), app.ApNames.OFF, "", str(path), args)
        )
        scanner.print_rnr_list(rnr_results, "00:11:22:33:44:55", args)
        rows = json.loads(capsys.readouterr().out)
        assert [set(row) for row in rows] == [
            RNR_JSON_KEYS,
            RNR_JSON_KEYS,
            RNR_JSON_KEYS,
        ]
        assert [row["20_mhz"] for row in rows] == ["63.5", "-64.0", "17.0"]
        assert all(isinstance(row["20_mhz"], str) for row in rows)
        assert all(row["20_mhz"] not in {"no limit", "cannot be used"} for row in rows)


def _uhr_operation(control, *fields):
    return _ext(bytes([151]) + control.to_bytes(2, "little") + b"".join(fields))


def _uhr_capabilities(mac, phy, dbe=b""):
    return _ext(
        bytes([152]) + mac.to_bytes(6, "little") + phy.to_bytes(5, "little") + dbe
    )


_DPS_PARAMS = (
    3 | (5 << 8) | (1 << 17) | (2 << 18) | (1 << 21) | (7 << 25) | (1 << 29)
).to_bytes(4, "little")
_NPCA_PARAMS = (
    37 | (2 << 8) | (5 << 12) | (6 << 18) | (1 << 24) | (1 << 26) | (1 << 27)
).to_bytes(4, "little") + (0x0004).to_bytes(2, "little")
_PEDCA_PARAMS = (2 | (3 << 3) | (1 << 6) | (1 << 9) | (2 << 11) | (1 << 14)).to_bytes(
    2, "little"
)
_DBE_PARAMS = (
    bytes([0x03 | 0x08 | (1 << 4)])
    + (0x0100).to_bytes(2, "little")
    + bytes([195, 3, 0x00, 0x28, 0x28])
)


class TestUhrElements:
    def test_beacon_uhr_operation(self):
        bss = _bss_with_ies(b"uhr", _uhr_operation(0x0000))
        text = _ie_text(bss, "Extension: (151) UHR Operation")
        assert "UHR Operation Control: 0x0000" in text
        assert "DPS Enabled: 0" in text
        assert "DBE Enabled: 0" in text
        assert "DBE Bandwidth" not in text
        assert "NPCA Operation Parameters Present: 0" in text
        assert "NPCA Primary Channel" not in text
        assert "truncated" not in text
        assert "trailing" not in text
        assert bss.phy_type.name == "UHR"
        assert "bn" in bss.modes
        assert list(bss.exie_numbers) == ["151"]

    def test_uhr_operation_control_bits(self):
        control = 0x0002 | 0x0008 | (3 << 4) | 0x0080 | 0x2000
        bss = _bss_with_ies(b"uhr", _uhr_operation(control))
        text = _ie_text(bss, "Extension: (151) UHR Operation")
        assert "UHR Operation Control: 0x20ba" in text
        assert "NPCA Enabled: 1" in text
        assert "P-EDCA Enabled: 0" in text
        assert "DBE Enabled: 1" in text
        assert "DBE Bandwidth: 160 MHz" in text
        assert "ELR Rx Enabled: 1" in text
        assert "AP PUO Enabled: 1" in text

    def test_probe_response_uhr_operation_parameters(self):
        control = 0x1F00 | 0x000F | (5 << 4)
        ie = _uhr_operation(
            control, b"\x04", _DPS_PARAMS, _NPCA_PARAMS, _PEDCA_PARAMS, _DBE_PARAMS
        )
        text = _ie_text(_bss_with_ies(b"uhr", ie), "Extension: (151) UHR Operation")
        for line in (
            "DBE Bandwidth: 320 MHz-2",
            "DUO Operation Parameters Present: 1",
            "DBE Operation Parameters Present: 1",
            "Max Standalone DUO BSRP: 5 (raw 4)",
            "DPS Padding Delay: 12 us",
            "DPS Transition Delay: 20 us",
            "ICF Required: 0",
            "Parameterized Mode: 1",
            "LC Mode Bandwidth: 80 MHz",
            "LC Mode Nss: 2 SS",
            "LC Mode MCS: 7",
            "Mobile AP DPS Static HCM: 1",
            "NPCA Primary Channel: 37",
            "NPCA Minimum Duration Threshold: 768 us",
            "NPCA Switching Delay: 20 us",
            "NPCA Switching Back Delay: 24 us",
            "Initial NPCA QSRC: 1",
            "MOPLEN NPCA: 1",
            "NPCA Disabled Subchannel Bitmap: 0x0004 (punctured 20 MHz subchannels: 2)",
            "P-EDCA ECWmin: 2 (CWmin 3)",
            "P-EDCA ECWmax: 3 (CWmax 7)",
            "P-EDCA AIFSN: 1",
            "CW DS: 1",
            "P-EDCA PSRC Threshold: 2",
            "P-EDCA QSRC Threshold: 1",
            "DBE Bandwidth: 160 MHz",
            "Transmit Power Envelope Elements For DBE: 1",
            "DBE Disabled Subchannel Bitmap: 0x0100 (punctured 20 MHz subchannels: 8)",
            "DBE Transmit Power Envelope:\n"
            "    Max Tx Pwr Count: 0, Unit Interpretation: Local EIRP, "
            "Category: Default\n"
            "      20 MHz: 20.0 dBm\n"
            "      320 MHz: 20.0 dBm",
        ):
            assert line in text
        assert "truncated" not in text
        assert "trailing" not in text

    def test_dbe_psd_envelope_and_other_element(self):
        dbe = (
            bytes([0x02 | (2 << 4)])
            + bytes([195, 3, 0x08 | 0x02, 0xFE, 0x7F])
            + bytes([7, 2, 0xAB, 0xCD])
        )
        ie = _uhr_operation(0x1000 | 0x0008 | (2 << 4), dbe)
        text = _ie_text(_bss_with_ies(b"uhr", ie), "Extension: (151) UHR Operation")
        assert "Unit Interpretation: Local EIRP PSD" in text
        assert "      20 MHz Channel #0: -1.0 dBm/MHz" in text
        assert "      20 MHz Channel #1: No maximum PSD is specified" in text
        assert "  DBE Element 7: AB CD" in text
        assert "truncated" not in text
        assert "trailing" not in text

    def test_npca_without_bitmap_is_four_octets(self):
        npca = (36 | (1 << 8)).to_bytes(4, "little")
        ie = _uhr_operation(0x0400 | 0x0800 | 0x0002, npca, _PEDCA_PARAMS)
        text = _ie_text(_bss_with_ies(b"uhr", ie), "Extension: (151) UHR Operation")
        assert "NPCA Primary Channel: 36" in text
        assert "NPCA Minimum Duration Threshold: 640 us" in text
        assert "NPCA Disabled Subchannel Bitmap" not in text
        assert "P-EDCA ECWmin: 2 (CWmin 3)" in text
        assert "truncated" not in text

    def test_truncated_uhr_operation_keeps_earlier_fields(self):
        ie = _uhr_operation(0x0100 | 0x0400, b"\x04", b"\x25\x00")
        bss = _bss_with_ies(b"uhr", ie + bytes([3, 1, 6]))
        text = _ie_text(bss, "Extension: (151) UHR Operation")
        assert "Max Standalone DUO BSRP: 5 (raw 4)" in text
        assert "NPCA Primary Channel" not in text
        assert "truncated (raw 25 00)" in text
        assert 3 in [ie.eid for ie in bss.information_elements]

    def test_uhr_capabilities_with_dbe(self):
        mac = (
            (1 << 4)
            | (1 << 10)
            | (1 << 15)
            | (4 << 22)
            | (3 << 26)
            | (2 << 31)
            | (1 << 36)
            | (1 << 39)
            | (1 << 42)
        )
        phy = (1 << 4) | (1 << 7) | (1 << 10) | (2 << 13) | (1 << 21) | (1 << 31)
        dbe = (
            (0x04 | 0x08 | (20 << 8) | (15 << 16)).to_bytes(3, "little")
            + bytes.fromhex("222222")
            + bytes([0x03 | 0x08 | 0x10 | (3 << 5)])
        )
        bss = _bss_with_ies(b"uhr", _uhr_capabilities(mac, phy, dbe))
        text = _ie_text(bss, "Extension: (152) UHR Capabilities")
        for line in (
            "DPS Support: 0",
            "NPCA Support: 1",
            "DBE Support: 1",
            "DUO Support: 1",
            "P-EDCA Support: 0",
            "UHR Operating Mode And Parameters Update Timeout: 1 TU",
            "Parameter Update Adv Notification Interval: 3 TBTTs",
            "Update Indication In TIM Interval: 2 TBTTs",
            "Bounded ESS: 1",
            "BTM Assurance: 0",
            "Co-SR Support: 1",
            "Extended Channel Usage Support: 1",
            "Max Nss Rx For Sounding NDP (<= 80 MHz): up to 4 SS",
            "Max Nss Rx For Sounding NDP (320 MHz): up to 8 SS",
            "ELR Tx Support: 0",
            "ELR Rx Support: 1",
            "MCS 15 Support: 1",
            "UEQM Tx Max Nss: 3 SS",
            "UEQM Rx Max Nss: not supported",
            "Co-SR Mode 1 Support: 1",
            "DRU+RRU Hybrid Mode Support: 1",
            "Max Supported DBE Bandwidth: 320 MHz",
            "Max DBE Bandwidth Switch Time: 20 TU",
            "DBE Mode Change Interval: 15 min",
            "DBE Capabilities (160 MHz): 22 22 22 7B",
            "MCS 0-9: Rx 2 SS, Tx 2 SS",
            "Sounding Dimensions: 4 SS",
            "Non-OFDMA UL MU-MIMO: 1",
            "MU Beamformer: 1",
            "Beamformee SS: 4 SS",
        ):
            assert line in text
        assert "DBE Capabilities (320 MHz)" not in text
        assert "trailing" not in text
        assert "truncated" not in text
        assert bss.phy_type.name == "UHR"
        assert "bn" in bss.modes

    def test_uhr_capabilities_without_dbe(self):
        bss = _bss_with_ies(
            b"uhr", _uhr_capabilities((1 << 0) | (1 << 19) | (1 << 41), 0)
        )
        text = _ie_text(bss, "Extension: (152) UHR Capabilities")
        assert "DPS Support: 1" in text
        assert "TRS Support" not in text
        assert "HG RTWT" not in text
        assert "DBE Support: 0" in text
        assert "UHR Operating Mode And Parameters Update Timeout: 0" in text
        assert "DBE Capability Parameters" not in text
        assert "trailing" not in text

    def test_truncated_uhr_capabilities(self):
        ie = _ext(bytes([152]) + bytes(6) + b"\x01\x02")
        text = _ie_text(_bss_with_ies(b"uhr", ie), "Extension: (152) UHR Capabilities")
        assert "UHR MAC Capabilities: 00 00 00 00 00 00" in text
        assert "truncated (raw 01 02)" in text
        assert "UHR PHY Capabilities" not in text

    @pytest.mark.parametrize(
        "octet, power",
        [
            (0x00, "-20 dBm/20 MHz (raw 0)"),
            (0x14, "20 dBm/20 MHz (raw 20)"),
            (0xFE, "40 dBm/20 MHz (raw 30)"),
            (0x1F, "reserved (raw 31)"),
        ],
    )
    def test_tx_power_indication(self, octet, power):
        ie = _ext(bytes([159, octet]))
        text = _ie_text(
            _bss_with_ies(b"uhr", ie), "Extension: (159) Tx Power Indication"
        )
        assert text == f"AP Conducted Tx Power: {power}"

    def test_truncated_tx_power_indication(self):
        text = _ie_text(
            _bss_with_ies(b"uhr", _ext(bytes([159]))),
            "Extension: (159) Tx Power Indication",
        )
        assert text == "truncated"

    def test_security_profile(self):
        body = (
            bytes([162, 0x03, 0x12])
            + (0x0202).to_bytes(2, "little")
            + bytes([0x00, 0x0F, 0xAC, 0x07])
            + (0x04 | (1 << 5) | (1 << 18) | (1 << 37)).to_bytes(5, "little")
        )
        bss = _bss_with_ies(b"uhr", _ext(body))
        text = _ie_text(bss, "Extension: (162) Security Profile")
        for line in (
            "Reduced RSN Capabilities: 0x03",
            "  Extended Key ID: 1",
            "  OCVC: 1",
            "  Security Profile Bitmap Octets: 2",
            "  Vendor Specific Security Profiles: 1",
            "Security Profile Bitmap: 02 02",
            "  Security Profile 1: EPPKE with SAE-GDH, GCMP-256, "
            "encrypted (Re)Association",
            "  Security Profile 9: SAE-GDH, GCMP-256",
            "Vendor Specific Security Profile: OUI 00:0f:ac, Type 7",
            "Extended RSN Capabilities: 24 00 04 00 20",
            "  Protected TWT Operations Support: 0",
            "  SAE Hash-To-Element: 1",
            "  KEK In PASN: 1",
            "  SMD: 1",
        ):
            assert line in text
        assert "truncated" not in text
        assert "trailing" not in text
        assert "162" in bss.exie_numbers

    def test_security_profile_reserved_number_and_no_extended_field(self):
        body = bytes([162, 0x00, 0x03]) + (1 << 20).to_bytes(3, "little")
        text = _ie_text(
            _bss_with_ies(b"uhr", _ext(body)), "Extension: (162) Security Profile"
        )
        assert "  Security Profile 20: reserved" in text
        assert "Extended RSN Capabilities" not in text
        assert "truncated" not in text

    @pytest.mark.parametrize(
        "body, raw",
        [
            (bytes([162, 0x00]), "truncated (raw 00)"),
            (bytes([162, 0x00, 0x02, 0x01]), "truncated (raw 01)"),
            (bytes([162, 0x00, 0x10, 0x00, 0x0F]), "truncated (raw 00 0F)"),
            (bytes([162, 0x00, 0x00, 0x02, 0x00]), "truncated (raw 02 00)"),
        ],
    )
    def test_truncated_security_profile(self, body, raw):
        text = _ie_text(
            _bss_with_ies(b"uhr", _ext(body)), "Extension: (162) Security Profile"
        )
        assert raw in text

    def test_uhr_json_row(self, tmp_path):
        ies = _uhr_capabilities(0, 0) + _uhr_operation(0x0000)
        bss = _bss_with_ies(b"uhr", ies)
        path = tmp_path / "out.json"
        args = parse(["--json", str(path)])
        _out, _rnr, _length, _bssids, _names, json_out, _new = (
            app.lswifi().parse_bss_list(
                Session([bss]), app.ApNames.OFF, "", str(path), args
            )
        )
        row = json_out[0]
        assert set(row) == JSON_KEYS
        assert row["phy_type"] == "bn"
        assert "bn" in row["modes"]
        assert row["ies_extension"] == ["151", "152"]
