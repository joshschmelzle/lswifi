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
lswifi.core
~~~~~~~~~~~

code to manage clients (interfaces), their data, and writing out results.
"""

# python imports
import asyncio
import concurrent.futures
import contextlib
import csv
import datetime
import enum
import json
import logging
import os
import struct
import sys
import time
import traceback
from ctypes import POINTER, cast, create_string_buffer
from dataclasses import dataclass
from time import sleep

# app imports
from lswifi import helpers, rssistats
from lswifi.__version__ import __version__
from lswifi.backends.base import BssRecord
from lswifi.constants import APNAMEJSONFILE, DECORS, DECORS_END, DECORS_START
from lswifi.elements import WirelessNetworkBss
from lswifi.helpers import (
    Base64Encoder,
    app_data_dir,
    format_bytes_as_hex,
    generate_pretty_separator,
    get_attr_max_len,
    get_index,
    is_five_band,
    is_six_band,
    is_two_four_band,
    remove_control_chars,
    strip_mac_address_format,
)
from lswifi.pcap import PCAP, parse_radiotap_header
from lswifi.schemas.out import OUT_TUPLE, SubHeader


def rssi_sort_key(rssi):
    """Sort key for RSSI; unknown (None, e.g. Linux drivers without dBm) sorts weakest"""
    return -1000 if rssi is None else rssi


def now_iso() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="milliseconds")


def rssi_marker_key(bss) -> tuple[str, str]:
    return (str(bss.bssid).strip(), str(bss.channel_frequency.value))


def export_rssi_sort_key(row):
    try:
        return rssi_sort_key(int(row["rssi"]))
    except ValueError:
        return rssi_sort_key(None)


def uptime_sort_key(uptime):
    try:
        days, clock = str(uptime).split("d", 1)
        hours, minutes, seconds = clock.strip().split(":")
        elapsed = (
            int(days) * 86400 + int(hours) * 3600 + int(minutes) * 60 + int(seconds)
        )
    except (ValueError, TypeError):
        return (1, 0)
    return (0, elapsed)


def rate_list(rates):
    text = str(rates).strip()
    return text.split(" ") if text else []


def exportraw_dir(path: str) -> str:
    target = os.path.abspath(path)
    if target.lower().endswith(".pcapng"):
        return os.path.dirname(target)
    return target


class RunMode(enum.Enum):
    DECODE_RAW = enum.auto()
    DECODE_PCAP = enum.auto()
    WATCH = enum.auto()
    LIST_INTERFACES = enum.auto()
    APPEND_ETHERS = enum.auto()
    DISPLAY_ETHERS = enum.auto()
    INTERFACE_INFO = enum.auto()
    SCAN = enum.auto()


def run_mode(args) -> RunMode:
    if args.decoderaw:
        return RunMode.DECODE_RAW
    if args.decode:
        return RunMode.DECODE_PCAP
    if args.event_watcher:
        return RunMode.WATCH
    if args.list_interfaces:
        return RunMode.LIST_INTERFACES
    if args.append:
        return RunMode.APPEND_ETHERS
    if args.display_ethers:
        return RunMode.DISPLAY_ETHERS
    if (
        args.get_interface_info
        or args.get_current_ap
        or args.get_current_channel
        or args.supported
    ):
        return RunMode.INTERFACE_INFO
    return RunMode.SCAN


class ApNames(enum.Enum):
    """Where the AP NAME column comes from, if there is one"""

    OFF = enum.auto()
    ETHERS = enum.auto()
    CACHE = enum.auto()


def ap_names_mode(args, acknowledged: bool) -> ApNames:
    if args.ethers:
        return ApNames.ETHERS
    if args.apnames and acknowledged:
        return ApNames.CACHE
    return ApNames.OFF


class RssiStage(enum.Enum):
    COLLECTING = enum.auto()
    SCANS_WRITTEN = enum.auto()
    REPORTED = enum.auto()


@dataclass(frozen=True)
class ScanPlan:
    scans: int = 1
    interval: float = 0.1
    duration: int = 0

    @property
    def timed(self) -> bool:
        return self.duration > 0

    @classmethod
    def from_args(cls, args) -> "ScanPlan":
        log = logging.getLogger(__name__)
        plan = cls(
            scans=int(args.scans) if args.scans else 1,
            interval=int(args.interval) if args.interval else 0.1,
            duration=int(args.time) if args.time else 0,
        )
        if args.interval:
            log.debug(f"interval between scans is {plan.interval}")
        if args.scans:
            log.debug(f"number of scans requested is {plan.scans}")
        if args.time:
            log.debug(
                f"duration of time for recurring scans is {plan.duration} seconds"
            )
        return plan


class lswifi:
    def __init__(self) -> None:
        self.rssi_samples: rssistats.RssiSamples = {}
        self.rssi_labels: rssistats.RssiLabels = {}
        self.rssi_readings: dict[str, list[tuple[str, int]]] = {}
        self.scans_completed = 0
        self.scan_total: int | None = None
        self.rssi_multi = False
        self.rssi_fresh: dict[str, rssistats.Freshness] = {}
        self.rssi_call_fresh: dict[str, bool] = {}
        self.rssi_json_out: list = []
        self.rssi_targets_printed: set[str] = set()
        self.rssi_iface_names: dict[str, str] = {}
        self.rssi_every_scan_noted = False
        self.rssi_stopped = False
        self.rssi_stage = RssiStage.COLLECTING

    def run(self, args, **kwargs):
        log = logging.getLogger(__name__)
        mode = run_mode(args)
        acknowledged = bool(args.apnames and kwargs.get("storedack"))
        if args.apnames:
            log.debug(
                f"has user provided ack for caching AP names on their local machine? {'Yes' if acknowledged else 'No'}"
            )
        ap_names = ap_names_mode(args, acknowledged)
        try:
            # Decoding a capture does not need a local adapter. Do it before
            # WlanOpenHandle, which fails when the WLAN service is stopped.
            if mode is RunMode.DECODE_RAW:
                self.decode_bytefile(args)
                sys.exit(0)

            if mode is RunMode.DECODE_PCAP:
                self.decode_pcap_file(args, ap_names)
                sys.exit(0)

            backend = kwargs.get("backend")
            if backend is None:
                from lswifi.backends.factory import get_backend

                backend = get_backend()

            if mode is RunMode.WATCH:
                self.watch_events(backend, args)
                sys.exit(0)

            iface_infos = {}
            clients = {}
            try:
                for index, iface in enumerate(backend.list_interfaces()):
                    iface_infos[index] = iface
                    clients[index] = backend.open_session(args, iface)
            except Exception as error:
                log.error("%s", error)

            if len(clients) == 0:
                log.error("no wireless interfaces found")
                sys.exit(-1)

            if mode is RunMode.LIST_INTERFACES:
                self.list_interfaces(clients, args)
            elif mode is RunMode.APPEND_ETHERS:
                self.appendEthers(args.append)
            elif mode is RunMode.DISPLAY_ETHERS:
                self.displayEthers()
            elif mode is RunMode.INTERFACE_INFO:
                self.interface_info(backend, iface_infos, args)
            else:
                self.run_scans(clients, iface_infos, ap_names, args)
        except KeyboardInterrupt:
            if mode is RunMode.SCAN:
                self.report_interrupted_scans(args)
            log.warning("keyboard interruption detected... stopping...")
            logging.shutdown()
            with contextlib.suppress(OSError):
                sys.stdout.flush()
            os._exit(130)
        except asyncio.CancelledError:
            raise

        sys.exit(0)

    def watch_events(self, backend, args) -> None:
        log = logging.getLogger(__name__)
        if not backend.supports_events:
            log.error(
                "--watchevents is unsupported on %s",
                getattr(backend, "platform_name", backend.name),
            )
            sys.exit(-1)
        if args.json:
            from lswifi.appsetup import BOOT_TIME

            # --watchevents --json is NDJSON on stdout, no file
            if args.json != f"lswifi_{BOOT_TIME}.json":
                log.warning(
                    "--watchevents --json writes events to stdout; "
                    "ignoring %s (redirect stdout to save them)",
                    args.json,
                )
        if hasattr(backend, "watch_events"):
            # macOS and Linux: blocks until Ctrl-C
            backend.watch_events(args)
            return
        sessions = {}
        while True:
            try:
                for iface in backend.list_interfaces():
                    if "disabled" not in iface.mac and iface.mac not in sessions:
                        sessions[iface.mac] = backend.open_session(args, iface)
            except Exception as error:
                log.error("%s", error)
                sys.exit(-1)
            sleep(2)

    def list_interfaces(self, clients, args) -> None:
        if args.json:
            interfaces = []
            for _index, client in clients.items():
                interfaces.append(
                    {
                        "connection_name": client.iface.connection_name,
                        "description": client.iface.description,
                        "guid": (
                            client.iface.guid_string.replace("{", "")
                            .replace("}", "")
                            .lower()
                            or None
                        ),
                        "mac": client.iface.mac,
                        "state": client.iface.state_string,
                    }
                )
            print(json.dumps({"interfaces": interfaces}, indent=args.json_indent))
            return
        print(f"There are {len(clients)} interfaces on this system:")
        for _index, client in clients.items():
            guid = client.iface.guid_string.replace("{", "").replace("}", "").lower()
            lines = (
                f"    Connection Name: {client.iface.connection_name}\n"
                f"    Description: {client.iface.description}\n"
            )
            if guid:
                lines += f"    GUID: {guid}\n"
            lines += (
                f"    MAC: {client.iface.mac}\n    State: {client.iface.state_string}\n"
            )
            print(lines)

    def interface_info(self, backend, iface_infos, args) -> None:
        log = logging.getLogger(__name__)
        explicit_json = None
        if getattr(args, "json", None):
            from lswifi.appsetup import BOOT_TIME

            if args.json != f"lswifi_{BOOT_TIME}.json":
                explicit_json = args.json
        json_documents = []
        for iface in iface_infos.values():
            text = backend.interface_info(args, iface)
            parsed = None
            if args.json and (
                args.get_interface_info
                or args.get_current_ap
                or args.get_current_channel
            ):
                with contextlib.suppress(json.JSONDecodeError):
                    parsed = json.loads(text)
            if parsed is None:
                print(text)
            else:
                json_documents.append(parsed)

        if json_documents:
            body = json_documents[0] if len(json_documents) == 1 else json_documents
            print(json.dumps(body, indent=args.json_indent))
            if explicit_json:
                log.info(f"exporting interface info as JSON to {explicit_json}")
                helpers.write_json(explicit_json, body, args.json_indent)

    def run_scans(self, clients, iface_infos, ap_names, args) -> None:
        log = logging.getLogger(__name__)
        if (
            args.rssi_stats
            and not rssistats.picks_targets(args)
            and not any(
                iface.state_string == "connected" for iface in iface_infos.values()
            )
        ):
            log.error(
                "--rssi-stats measures the connected BSSID, but no Wi-Fi interface is connected. connect to Wi-Fi, or add -bssid or -include to pick BSSIDs"
            )
            sys.exit(2)

        plan = ScanPlan.from_args(args)
        csv_file_name = ""
        json_file_name = ""
        if args.csv or args.json:
            csv_file_name = args.csv
            json_file_name = args.json

        self.scan_total = None if plan.timed else plan.scans
        self.rssi_multi = args.include is not None or (
            args.bssid is not None and not rssistats.is_full_bssid(args.bssid)
        )
        if args.rssi_stats:
            print(rssistats.format_waiting(self.rssi_multi), flush=True)

        started = time.time()
        while self.keep_scanning(plan, started, clients, args):
            if self.scans_completed and not plan.timed:
                time.sleep(plan.interval)
            self.scan(clients, ap_names, csv_file_name, json_file_name, args)
            self.scans_completed += 1
            if plan.timed and not self.rssi_stopped:
                time.sleep(plan.interval)

        if not args.rssi_stats:
            if self.scans_completed > 1:
                log.info(f"total number of completed scans is {self.scans_completed}")
            return

        if not plan.timed:
            self.warn_rssi_limits()
        summaries = self.finish_rssi_run(args)
        if not summaries:
            sys.exit(2)
        if args.json and rssistats.append_to_json_file(
            args.json, summaries, args.json_indent
        ):
            log.info(f"exporting rssi_stats as JSON to {args.json}")

    def keep_scanning(self, plan, started: float, clients, args) -> bool:
        if self.rssi_stopped:
            return False
        if plan.timed:
            return time.time() < started + plan.duration
        if args.rssi_stats:
            return not self.rssi_done(clients, plan.scans)
        return self.scans_completed < plan.scans

    def report_interrupted_scans(self, args) -> None:
        if not args.rssi_stats:
            if self.scans_completed > 1:
                logging.getLogger(__name__).info(
                    f"total number of completed scans during this session is {self.scans_completed}"
                )
            return
        if self.scans_completed:
            self.finish_rssi_run(args)

    def finish_rssi_run(self, args) -> list[rssistats.RssiSummary]:
        if self.rssi_stage is RssiStage.REPORTED:
            return []
        if self.rssi_stage is RssiStage.COLLECTING:
            if args.json:
                self.write_scans_json(args.json, self.rssi_json_out, args)
            self.rssi_stage = RssiStage.SCANS_WRITTEN
        summaries = self.report_rssi_stats(args)
        self.rssi_stage = RssiStage.REPORTED
        return summaries

    def scan(self, clients, ap_names, csv_file_name, json_file_name, args):
        """
        async func to perform a scan
        """
        log = logging.getLogger(__name__)
        try:
            iface_count = len(clients)
            if iface_count > 1:
                log.info(f"starting scans on {iface_count} interfaces")

            async def scanfunc(client):
                log.debug(
                    f"initializing scan on {client.iface.description} {client.iface.guid_string}"
                )
                await client.scan()
                log.debug(
                    f"initialized scan on {client.iface.description} {client.iface.guid_string}"
                )
                while not client.scan_finished:
                    time.sleep(0.1)

            failed = set()
            if clients:
                executor = concurrent.futures.ThreadPoolExecutor(
                    max_workers=len(clients)
                )
                futures = {
                    executor.submit(asyncio.run, scanfunc(client)): index
                    for index, client in clients.items()
                }
                pending = set(futures)
                try:
                    while pending:
                        _, pending = concurrent.futures.wait(pending, timeout=0.5)
                finally:
                    executor.shutdown(wait=not pending, cancel_futures=True)
                for future, index in futures.items():
                    error = future.exception()
                    if error is not None:
                        log.error("scan failed on %s: %s", clients[index].mac, error)
                        failed.add(index)
            clients = {
                k: clients[k] for k in sorted(clients)
            }  # sort by key (index) numerically
            failed |= {
                index
                for index, client in clients.items()
                if getattr(client, "failed", False)
            }
            for index in failed:
                clients[index].data = None
            if args.rssi_stats:
                for client in clients.values():
                    if getattr(client, "redacted", False):
                        if not self.rssi_samples:
                            log.error(client.hidden_bssid_message())
                            sys.exit(2)
                        log.warning(client.hidden_bssid_message())
                        self.rssi_stopped = True
                        return
            for index, client in clients.items():
                if index in failed:
                    if args.rssi_stats:
                        self.rssi_fresh.setdefault(
                            client.mac, rssistats.Freshness()
                        ).failed_call(time.perf_counter(), now_iso())
                elif client.data is None:
                    log.warning(f"no scan data for {client.mac}")
                    if args.rssi_stats:
                        self.rssi_readings[client.mac] = []
                        self.observe_rssi_scan(client)
                        self.report_rssi_progress(client, args)
                else:
                    if args.rssi_stats:
                        self.observe_rssi_scan(client)
                    (
                        out_results,
                        rnr_results,
                        bss_len,
                        bssid_list,
                        json_names,
                        json_out,
                        newapnames,
                    ) = self.parse_bss_list(
                        client,
                        ap_names,
                        csv_file_name,
                        json_file_name,
                        args,
                    )

                    if args.ies or args.bytes or args.export:
                        return
                    if args.rssi_stats:
                        self.report_rssi_progress(client, args)
                        if ap_names is ApNames.CACHE:
                            self.updateAPNames(json_names, newapnames)
                    elif args.rnr:
                        self.print_rnr_list(rnr_results, client.mac, args)
                    else:
                        self.print_bss_list(
                            out_results,
                            bss_len,
                            client.mac,
                            bssid_list,
                            ap_names is ApNames.CACHE,
                            json_names,
                            json_out,
                            newapnames,
                            args,
                        )
                    log.debug(f"finish parsing information elements for {client.mac}")

            ############################
            # old sync example working #
            ############################
            #
            # for _index, interface in interfaces.items():
            #     client = Client(args, interface)
            #     clients[_index] = client
            #     log.debug(
            #         f"initializing scan on {client.iface.description} {client.iface.guid_string}"
            #     )
            #     await client.scan()
            #     log.debug(
            #         f"initialized scan on {client.iface.description} {client.iface.guid_string}"
            #     )
            #     while not client.scan_finished:
            #         pass
            #     if client.data is None:
            #         log.debug(f"no scan data for {client.mac}")
            #     else:
            #         log.debug(f"start parsing bss ies for {client.mac}")
            #         parse_bss_list_and_print(client.data, client, args, **kwargs)
            #         log.debug(f"finish parsing bss ies for {client.mac}")

        except KeyboardInterrupt:
            raise

    def rssi_done(self, clients, scans: int) -> bool:
        trackers = [self.rssi_fresh.get(client.mac) for client in clients.values()]
        if self.rssi_multi:
            return all(
                tracker is not None
                and (
                    tracker.real_scans >= scans
                    or tracker.idle_streak >= rssistats.IDLE_LIMIT
                )
                for tracker in trackers
            )
        return all(
            tracker is not None
            and (
                tracker.samples >= scans
                or tracker.miss_streak >= rssistats.MISS_LIMIT
                or tracker.idle_streak >= rssistats.IDLE_LIMIT
            )
            for tracker in trackers
        )

    def warn_rssi_limits(self) -> None:
        for mac, tracker in self.rssi_fresh.items():
            if not self.rssi_multi and tracker.miss_streak >= rssistats.MISS_LIMIT:
                logging.getLogger(__name__).warning(
                    "not heard in the last %s scans on %s; stopping",
                    rssistats.MISS_LIMIT,
                    mac,
                )
            if tracker.idle_streak >= rssistats.IDLE_LIMIT:
                logging.getLogger(__name__).warning(
                    "the OS returned no new scan in the last %s scan calls on %s; stopping",
                    rssistats.IDLE_LIMIT,
                    mac,
                )

    def observe_rssi_scan(self, client) -> None:
        self.rssi_iface_names[client.mac] = str(
            getattr(getattr(client, "iface", None), "connection_name", "") or ""
        )
        markers = {
            rssi_marker_key(bss): getattr(bss, "last_seen", None)
            for bss in client.data or []
        }
        tracker = self.rssi_fresh.setdefault(client.mac, rssistats.Freshness())
        self.rssi_call_fresh[client.mac] = tracker.observe(
            markers,
            time.perf_counter(),
            getattr(client, "real_scan", None),
            client.last_scan_time_iso or now_iso(),
        )
        if not tracker.has_markers and not self.rssi_every_scan_noted:
            self.rssi_every_scan_noted = True
            logging.getLogger(__name__).info(rssistats.EVERY_SCAN_NOTE)

    def is_fresh_rssi_reading(self, client_mac: str, bss) -> bool:
        if not self.rssi_call_fresh.get(client_mac, True):
            return False
        tracker = self.rssi_fresh.get(client_mac)
        if tracker is None:
            return True
        return tracker.is_fresh_reading(
            rssi_marker_key(bss), getattr(bss, "last_seen", None)
        )

    def print_rssi_target(self, client_mac: str, args) -> None:
        if client_mac in self.rssi_targets_printed:
            return
        targets = sorted(key for key in self.rssi_labels if key[0] == client_mac)
        if not targets:
            return
        self.rssi_targets_printed.add(client_mac)
        duration = int(args.time) if args.time else None
        if self.rssi_multi:
            print(
                rssistats.format_plan(
                    len(targets),
                    len({band for _mac, _bssid, band in targets}),
                    self.scan_total,
                    duration,
                ),
                flush=True,
            )
            return
        for key in targets:
            print(
                rssistats.format_target(
                    *key,
                    self.rssi_labels[key],
                    self.rssi_iface_names.get(client_mac, ""),
                ),
                flush=True,
            )
        print(rssistats.format_measuring(self.scan_total, duration), flush=True)

    def report_rssi_progress(self, client, args) -> None:
        client_mac = client.mac
        self.print_rssi_target(client_mac, args)
        if not self.rssi_call_fresh.get(client_mac, True):
            return
        tracker = self.rssi_fresh.get(client_mac, rssistats.Freshness())
        at = tracker.ended_at
        readings = self.rssi_readings.get(client_mac, [])
        if self.rssi_multi:
            matched = {key for key in self.rssi_labels if key[0] == client_mac}
            tracker.record(True)
            text = rssistats.format_multi_progress(
                at,
                tracker.real_scans,
                self.scan_total,
                len(readings),
                len(matched),
                tracker.sample_gap,
            )
        else:
            tracker.record(bool(readings))
            show_band = len({band for band, _rssi in readings}) > 1
            text = (
                rssistats.format_progress(
                    at,
                    tracker.samples,
                    self.scan_total,
                    [
                        rssistats.format_reading(band, rssi, show_band)
                        for band, rssi in readings
                    ],
                    tracker.sample_gap,
                )
                if readings
                else rssistats.format_miss(at, tracker.misses)
            )
        if len(self.rssi_readings) > 1:
            text += f" on {client_mac}"
        print(text, flush=True)

    def report_rssi_stats(self, args) -> list[rssistats.RssiSummary]:
        log = logging.getLogger(__name__)
        fresh = {mac: tracker.real_scans for mac, tracker in self.rssi_fresh.items()}
        completed_scans = max(fresh.values(), default=0)
        for mac, tracker in self.rssi_fresh.items():
            log.debug(
                "%s: %s real scans from %s scan calls",
                mac,
                tracker.real_scans,
                tracker.scan_calls,
            )
        summaries = rssistats.summarize(
            self.rssi_samples,
            fresh,
            self.rssi_labels,
            {
                mac: rssistats.RunInfo(
                    scan_calls=tracker.scan_calls,
                    duration_s=tracker.duration_s(),
                    every_scan=not tracker.has_markers,
                    started_at=tracker.started_at,
                    ended_at=tracker.ended_at,
                )
                for mac, tracker in self.rssi_fresh.items()
            },
        )
        if not summaries and rssistats.picks_targets(args):
            log.error(
                "no samples matched %s in %s scans",
                rssistats.describe_targets(args),
                completed_scans,
            )
        elif not summaries:
            log.error("the connected BSSID was not seen in %s scans", completed_scans)
        else:
            repeated = rssistats.repeated_bssids(summaries)
            print(
                (
                    rssistats.format_table(summaries, self.rssi_iface_names)
                    if self.rssi_multi
                    else "\n\n".join(
                        rssistats.format_summary(summary) for summary in summaries
                    )
                ),
                flush=True,
            )
            warned = set()
            for summary in summaries:
                key = (summary.interface_mac, summary.bssid)
                if key in repeated and key not in warned:
                    warned.add(key)
                    log.warning(
                        rssistats.format_band_warning(
                            *key, repeated[key], self.rssi_multi
                        )
                    )
        return summaries

    def write_scans_json(self, json_file_name, json_out, args) -> None:
        log = logging.getLogger(__name__)
        if not json_out:
            log.info(f"nothing found to export as JSON to {json_file_name}")
            return
        log.info(f"exporting scans as JSON to {json_file_name}")
        if os.path.exists(json_file_name):
            with open(json_file_name) as file:
                file_data = json.load(file)
            flat = []
            for item in file_data["scan_data"]:
                if isinstance(item, list):
                    flat.extend(item)
                else:
                    flat.append(item)
            flat.extend(json_out)
            file_data["scan_data"] = flat
        else:
            file_data = {
                "lswifi": {"version": f"lswifi {__version__}"},
                "scan_data": json_out,
            }
        helpers.write_json(json_file_name, file_data, args.json_indent)

    def displayEthers(self):
        log = logging.getLogger(__name__)
        appdata_path = app_data_dir()
        is_path = os.path.isdir(appdata_path)
        if not is_path:
            log.info("nothing here")

        file = os.path.join(appdata_path, "ethers")

        try:
            if os.path.isfile(file):
                content = ""
                with open(file) as file_reader:
                    content = file_reader.readlines()
                content = [x.strip() for x in content]
                print("\n".join(content))
        except Exception:
            pass

    def appendEthers(self, data):
        log = logging.getLogger(__name__)
        appdata_path = app_data_dir()
        is_path = os.path.isdir(appdata_path)
        if not is_path:
            os.makedirs(appdata_path)

        file = os.path.join(appdata_path, "ethers")

        ethers = {}
        newethers = {}

        try:
            bssid, apname = data.split(",", 1)

            if not os.path.isfile(file):
                with open(file, "w") as outfile:
                    outfile.write(f"{bssid} {apname.strip().replace(' ', '')}\n")
                newethers[bssid] = apname
                return newethers

            if os.path.isfile(file):
                ethers = self.loadEthers()
                log.debug(f"<storedEthers>: {ethers}")
                if ethers.items():
                    for key, value in ethers.items():
                        if bssid in key:
                            newethers[key] = apname
                        else:
                            newethers[bssid] = apname
                            newethers[key] = value
                else:
                    newethers[bssid] = apname
                with open(file, "w") as outfile:
                    for key, value in newethers.items():
                        outfile.write(f"{key} {value.strip().replace(' ', '')}\n")

                log.debug(f"<newEthers>: {newethers}")
                return newethers
        except ValueError:
            log.error("could not process data (%s) to append to ethers", data)
            return newethers

    def loadEthers(self) -> dict:
        appdata_path = app_data_dir()
        is_path = os.path.isdir(appdata_path)
        if not is_path:
            os.makedirs(appdata_path)

        file = os.path.join(appdata_path, "ethers")
        ethers = {}
        if os.path.isfile(file):
            with open(file) as infile:
                for number, line in enumerate(infile, start=1):
                    mac, _, name = line.strip().partition(" ")
                    if not mac:
                        continue
                    if not name.strip():
                        logging.getLogger(__name__).warning(
                            "skipping %s line %s: expected a BSSID and an AP name",
                            file,
                            number,
                        )
                        continue
                    ethers[mac] = name.strip()

        return ethers

    def loadAPNames(self) -> dict:
        log = logging.getLogger(__name__)
        appdata_path = app_data_dir()
        is_path = os.path.isdir(appdata_path)
        if not is_path:
            os.makedirs(appdata_path)

        file = os.path.join(appdata_path, APNAMEJSONFILE)
        apnames = {}
        if os.path.isfile(file):
            with open(file) as fp, contextlib.suppress(json.decoder.JSONDecodeError):
                apnames = json.load(fp)

        log = logging.getLogger(__name__)
        log.debug(f"<loadAPNames>: len(json_names) {len(apnames)}")
        return apnames

    def updateAPNames(self, json_names, scan_names) -> None:
        log = logging.getLogger(__name__)
        appdata_path = app_data_dir()
        is_path = os.path.isdir(appdata_path)
        if not is_path:
            os.makedirs(appdata_path)

        file = os.path.join(appdata_path, "apnames.json")

        # if mac from updated is in current, check if ap name is different or the same.
        # if different, update it.
        # if the same. pass.

        newcount = 0
        for scan_bss, scan_name in scan_names.items():
            if scan_name != "":  # if not ""
                if scan_bss in json_names:  # if name from scan is in the json file
                    if (
                        json_names[scan_bss] != scan_name
                    ):  # if scan name is different from json name
                        old = json_names[scan_bss]
                        json_names[scan_bss] = scan_name  # update loadednames
                        log.debug(f"<updateAPNames> {old} updated to {scan_name}")
                        newcount += 1
                else:
                    json_names[scan_bss] = scan_name
                    log.debug(f"<updateAPNames> new value {scan_name} added")
                    newcount += 1
        log.debug(
            f"<updateAPNames> len(json_names) {len(json_names)} len(new_names) {len(scan_names)}"
        )
        if newcount > 0:
            with open(file, "w") as fp:
                json.dump(json_names, fp)
                log.debug(f"{len(scan_names.items())} new names written to {file}")
        else:
            log.debug("<updateAPNames> nothing to update")

    def parse_bss_list(self, client, ap_names, csv_file_name, json_file_name, args):
        rnr_results = []
        out_results = []
        bssid_list = []
        csv_out = []
        json_out = []

        wireless_network_bss_list = client.data

        log = logging.getLogger(__name__)
        show_uptime = helpers.uptime_available()

        if ap_names is ApNames.ETHERS:
            ethers = self.loadEthers()

        json_names = {}

        if ap_names is ApNames.CACHE:
            json_names = self.loadAPNames()

        exportpath = None
        exportraw_path = None
        pcap_path = None

        if args.exportraw:
            if args.export_path:
                exportraw_path = exportraw_dir(args.export_path)
            else:
                exportraw_path = os.path.join(
                    app_data_dir(),
                    str(datetime.date.today()),
                    str(datetime.datetime.now().replace(microsecond=0).time()).replace(
                        ":", ""
                    ),
                )
            exportpath = exportraw_path
            log.debug(f"raw byte files exported to {exportraw_path}")
            os.makedirs(exportraw_path, exist_ok=True)

        if args.export:
            # Build filename with optional BSSID suffix
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            if args.export != "all":
                # Strip characters not compatible with filenames (colons, etc.)
                bssid_clean = (
                    args.export.replace(":", "").replace("-", "").replace(".", "")
                )
                filename = f"lswifi_{bssid_clean}_{timestamp}.pcapng"
            else:
                filename = f"lswifi_{timestamp}.pcapng"

            if args.export_path:
                pcap_path = args.export_path
                if not os.path.isabs(pcap_path):
                    pcap_path = os.path.abspath(pcap_path)

                os.makedirs(os.path.dirname(pcap_path), exist_ok=True)
                if os.path.isdir(pcap_path):
                    pcap_path = os.path.join(pcap_path, filename)
            else:
                appdata_path = app_data_dir()
                is_path = os.path.isdir(appdata_path)
                if not is_path:
                    os.makedirs(appdata_path)

                pcap_path = os.path.join(appdata_path, filename)
            # print(datetime.date.today())
            # print(str(datetime.datetime.now().replace(microsecond=0).time()).replace(":",""))
            # print(datetime.datetime.now().replace(microsecond=0).isoformat().replace(":",""))

        newapnames = {}

        bss_len = len(wireless_network_bss_list)
        if args.rssi_stats:
            self.rssi_readings[client.mac] = []

        if args.bytes:
            for _index, bss in enumerate(wireless_network_bss_list):
                wlanapi_bss = str(bss.bssid).lower()
                if args.bytes:
                    user_bss = args.bytes.lower()
                if wlanapi_bss != user_bss:
                    # print("{} {}".format(wlanapi_bss, user_bss))
                    continue
                print(f"bss bytes:\n{bss.bssbytes}\n\n)")
                print(f"bss octets:\n{format_bytes_as_hex(bss.bssbytes)}\n")
                print("bss base64:")
                bssb64 = str(json.dumps(bss.bssbytes, cls=Base64Encoder)).replace(
                    '"', ""
                )
                print(f"{bssb64}\n")
                print(f"ies bytes:\n{bytes(bss.iesbytes)}\n")
                print(f"ies octets:\n{format_bytes_as_hex(bss.iesbytes)}\n")
                # iesb64 = str(base64.b64encode(bss.iesbytes)).replace("'","").replace("b","")
                iesb64 = str(
                    json.dumps(bytes(bss.iesbytes), cls=Base64Encoder)
                ).replace('"', "")
                print(f"ies base64:\n{iesb64}\n")
        else:
            # WirelessNetworkBss object
            for index, bss in enumerate(wireless_network_bss_list):
                if args.ies or args.exportraw:
                    wlanapi_bss = str(bss.bssid).lower()
                    if args.ies:
                        user_bss = args.ies.lower().replace("-", ":").replace(".", ":")
                    if args.bytes:
                        user_bss = args.bytes.lower()
                    if args.exportraw:
                        continue

                    # compare if bss from list is the same as the one the user wants details for
                    if wlanapi_bss != user_bss:
                        # print("{} {}".format(wlanapi_bss, user_bss))
                        continue
                    if args.ies:
                        log.info(
                            f"found requested bssid in the scan results from {client.mac}."
                        )
                        print(bss)
                    break

                # handle weakest rssi value we want to see displayed to the screen
                if args.all:
                    pass
                elif bss.rssi.value is not None and bss.rssi.value < args.sensitivity:
                    log.debug(
                        f"excluding {bss.bssid} ({bss.ssid}) because bss.rssi.value {bss.rssi.value} is < {args.sensitivity}"
                    )
                    continue

                # handle band filters
                if not args.a and not args.g and not args.six:
                    pass
                else:
                    # handle a band filter
                    if args.a and args.g and not args.six:
                        if is_two_four_band(bss.channel_frequency.value):
                            pass
                        if is_five_band(bss.channel_frequency.value):
                            pass
                        if is_six_band(bss.channel_frequency.value):
                            continue
                    if args.a and args.six and not args.g:
                        if is_two_four_band(bss.channel_frequency.value):
                            continue
                        if is_five_band(bss.channel_frequency.value):
                            pass
                        if is_six_band(bss.channel_frequency.value):
                            pass
                    if args.a and not args.six and not args.g:
                        if is_two_four_band(bss.channel_frequency.value):
                            continue
                        if is_five_band(bss.channel_frequency.value):
                            pass
                        if is_six_band(bss.channel_frequency.value):
                            continue
                    # handle g band filter
                    if args.g and args.six and not args.a:
                        if is_two_four_band(bss.channel_frequency.value):
                            pass
                        if is_five_band(bss.channel_frequency.value):
                            continue
                        if is_six_band(bss.channel_frequency.value):
                            pass
                    if args.g and not args.six and not args.a:
                        if is_two_four_band(bss.channel_frequency.value):
                            pass
                        if is_five_band(bss.channel_frequency.value):
                            continue
                        if is_six_band(bss.channel_frequency.value):
                            continue
                    # handle six band filter
                    if args.six and not args.a and not args.g:
                        if is_two_four_band(bss.channel_frequency.value):
                            continue
                        if is_five_band(bss.channel_frequency.value):
                            continue
                        if is_six_band(bss.channel_frequency.value):
                            pass

                # handle width filter
                if args.width is not None and str(args.width) != str(
                    bss.channel_width.value
                ):
                    continue

                # handle hidden ssid, and handle ssid filter
                if args.include is None or args.include in str(bss.ssid):
                    pass
                else:
                    continue

                # handle exclude filter
                if args.exclude and args.exclude in str(bss.ssid):
                    continue

                # directed scan on BSSID or OUI
                if args.bssid is not None:
                    input_mac = strip_mac_address_format(args.bssid)
                    bss_mac = strip_mac_address_format(str(bss.bssid))
                # print("{} {}".format(input_mac, bss_mac))
                if args.bssid is not None and not (
                    rssistats.matches_bssid(args.bssid, str(bss.bssid))
                    if args.rssi_stats
                    else input_mac in bss_mac
                ):
                    continue

                if (
                    args.rssi_stats
                    and not rssistats.picks_targets(args)
                    and not bss.bssid.connected
                ):
                    continue

                if args.rnr:
                    for rnr in bss.rnrs:
                        rnr_out = []
                        for obj in rnr:
                            rnr_out.append(obj.out())
                        rnr_results.append(rnr_out)
                    continue

                # this is a list to check for dup bssids (may be expected for some APs which share same BSSID on 2.4 and 5 GHz radios - Cisco for example)
                bssid_list.append(str(bss.bssid))

                if ap_names is ApNames.ETHERS:
                    if bss.bssid.value in ethers:
                        bss.apname.value = ethers[bss.bssid.value]
                elif ap_names is ApNames.CACHE:
                    scan_bssid = bss.bssid.value
                    scan_apname = remove_control_chars(bss.apname.value)

                    if (
                        json_names.get(scan_bssid) is not None
                    ):  # if bssid is in json dict
                        cachedAP = json_names[scan_bssid]
                        bss.apname.value = cachedAP  # start with cached
                        if (
                            scan_apname != "" and scan_apname != cachedAP
                        ):  # if current AP name is not empty and doesn't match cached
                            newapnames[scan_bssid] = (
                                scan_apname  # then 1) update new hash table with current AP name
                            )
                            bss.apname.value = scan_apname  # then 2) update the apname that will be displayed
                        log.debug(
                            f"BSSID from scan: {scan_bssid}, Name from cache: {cachedAP}, Name from scanned {scan_apname}"
                        )
                    elif scan_apname != "":  # working with new AP name
                        newapnames[scan_bssid] = (
                            scan_apname  # then 1) update new hash table with new AP name
                        )

                if args.rssi_stats:
                    bssid = str(bss.bssid).strip()
                    band = rssistats.band_of(str(bss.channel_frequency.value))
                    fresh_reading = self.is_fresh_rssi_reading(client.mac, bss)
                if args.rssi_stats and fresh_reading:
                    rssistats.add_sample(
                        self.rssi_samples,
                        client.mac,
                        bssid,
                        band,
                        client.last_scan_time_iso,
                        bss.rssi.value,
                    )
                if args.rssi_stats:
                    rssistats.add_label(
                        self.rssi_labels,
                        client.mac,
                        bssid,
                        band,
                        rssistats.RssiLabel(
                            ssid=str(bss.ssid).strip(),
                            ap_name=remove_control_chars(
                                str(bss.apname.value or "")
                            ).strip(),
                            channel=str(bss.channel_number.value or "").strip(),
                            channel_width=str(bss.channel_width.value or "").strip(),
                        ),
                    )
                    if fresh_reading and isinstance(bss.rssi.value, int):
                        self.rssi_readings[client.mac].append((band, bss.rssi.value))

                # bss.element.out() contains a tuple with the following values
                #   1. value, 2. header and alignment (left, center, right), 3. subheader

                if args.json:
                    uptime_text = str(bss.uptime).strip()
                    json_out.append(
                        {
                            "timestamp": client.last_scan_time_iso,
                            "interface_mac": client.mac,
                            "amendments": sorted(bss.amendments.elements),
                            "apname": str(bss.apname).strip(),
                            "bssid": str(bss.bssid).strip(),
                            "bss_type": str(bss.bss_type).strip(),
                            "channel_frequency": str(bss.channel_frequency).strip(),
                            "channel_number": str(bss.channel_number).strip(),
                            "channel_width": str(bss.channel_width).strip(),
                            "connected": bss.bssid.connected,
                            "country_code": str(bss.country_code).strip(),
                            "ies": sorted(bss.ie_numbers.elements),
                            "ies_extension": sorted(bss.exie_numbers.elements, key=int),
                            "modes": sorted(bss.modes.elements),
                            "pmf": str(bss.pmf).strip(),
                            "phy_type": str(bss.phy_type).strip(),
                            "rates_basic": rate_list(bss.wlanrateset.basic),
                            "rates_data": rate_list(bss.wlanrateset.data),
                            "rssi": str(bss.rssi),
                            "security": str(bss.security).strip(),
                            **(
                                {"security_generation": str(bss.security_generation)}
                                if bss.security_generation.value
                                else {}
                            ),
                            **(
                                {
                                    "security_nonconformant": list(
                                        bss.security_generation.nonconformant
                                    )
                                }
                                if bss.security_generation.nonconformant
                                else {}
                            ),
                            "spatial_streams": str(bss.spatial_streams),
                            "ssid": str(bss.ssid),
                            "stations": str(bss.stations),
                            **(
                                {"uptime": uptime_text}
                                if show_uptime and uptime_text != "--"
                                else {}
                            ),
                            "utilization": str(bss.utilization).strip(),
                        }
                    )
                if args.csv:
                    csv_row = {
                        "timestamp": client.last_scan_time_iso,
                        "interface_mac": client.mac,
                        "amendments": "/".join(sorted(bss.amendments.elements)),
                        "apname": str(bss.apname).strip(),
                        "bssid": str(bss.bssid).strip(),
                        "bss_type": str(bss.bss_type).strip(),
                        "channel_frequency": str(bss.channel_frequency).strip(),
                        "channel_number": str(bss.channel_number).strip(),
                        "channel_width": str(bss.channel_width).strip(),
                        "connected": bss.bssid.connected,
                        "country_code": str(bss.country_code).strip(),
                        "ies": "/".join(map(str, sorted(bss.ie_numbers.elements))),
                        "ies_extension": "/".join(
                            map(
                                str,
                                sorted(bss.exie_numbers.elements, key=int),
                            )
                        ),
                        "modes": "/".join(sorted(bss.modes.elements)),
                        "pmf": str(bss.pmf).strip(),
                        "phy_type": str(bss.phy_type).strip(),
                        "rates_basic": "/".join(rate_list(bss.wlanrateset.basic)),
                        "rates_data": "/".join(rate_list(bss.wlanrateset.data)),
                        "rssi": str(bss.rssi),
                        "security": str(bss.security).strip(),
                        "spatial_streams": str(bss.spatial_streams),
                        "ssid": bss.ssid,
                        "stations": str(bss.stations),
                        "utilization": str(bss.utilization).strip(),
                    }
                    if show_uptime:
                        csv_row["uptime"] = str(bss.uptime).strip()
                    csv_out.append(csv_row)
                columns = [
                    bss.ssid.out(),
                    bss.bssid.out(),
                    bss.rssi.out(),
                    bss.phy_type.out(),
                    bss.channel_number_marked.out(),
                    bss.channel_frequency.out(),
                    bss.spatial_streams.out(),
                    bss.amendments.out(),
                    # bss.security.out(),
                    bss.security_generation.out(),
                    bss.auth.out(),
                    bss.encryption.out(),
                    bss.pmf.out(),
                ]
                if show_uptime:
                    columns.append(bss.uptime.out())
                out_results.append(columns)

                if args.country:
                    # insert between amendments and auth columns
                    out_results[-1].insert(8, bss.country_code.out())

                if args.period:
                    out_results[-1].append(bss.beacon_interval.out())

                if args.tpc:
                    out_results[-1].append(bss.transmit_power.out())

                if args.qbss:
                    out_results[-1].append(bss.stations.out())
                    out_results[-1].append(bss.utilization.out())

                if ap_names is not ApNames.OFF:
                    out_results[-1].append(bss.apname.out())

        rnr_results = sorted(
            rnr_results,
            key=lambda x: rssi_sort_key(x[get_index("RSSI", rnr_results)].value),
            reverse=False,
        )

        if getattr(args, "uptime", False) and show_uptime:
            out_results = sorted(
                out_results,
                key=lambda x: uptime_sort_key(
                    x[get_index("UPTIME", out_results)].value
                ),
            )
            csv_out = sorted(csv_out, key=lambda row: uptime_sort_key(row["uptime"]))
            json_out = sorted(
                json_out, key=lambda row: uptime_sort_key(row.get("uptime"))
            )
        else:  # sort by RSSI
            out_results = sorted(
                out_results,
                key=lambda x: rssi_sort_key(x[get_index("RSSI", out_results)].value),
                reverse=False,
            )
            csv_out = sorted(csv_out, key=export_rssi_sort_key, reverse=True)
            json_out = sorted(json_out, key=export_rssi_sort_key, reverse=True)

        if args.json and args.rssi_stats:
            self.rssi_json_out.extend(json_out)
        elif args.json:
            self.write_scans_json(json_file_name, json_out, args)

        if args.csv:
            has_headings = False
            csv_file_exists = os.path.exists(csv_file_name)
            mode = "w"
            if csv_file_exists:
                mode = "a"
                with open(csv_file_name) as f:
                    try:
                        has_headings = csv.Sniffer().has_header(f.read(4096))
                    except csv.Error:
                        # The file seems to be empty
                        has_headings = False

            if not csv_out:
                log.info(f"nothing found to export as CSV to {csv_file_name}")
            else:
                log.info(f"exporting scans as CSV to {csv_file_name}")
                with open(csv_file_name, mode, newline="") as csvfile:
                    fieldnames = csv_out[-1].keys()
                    writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                    # log.debug("does csv file likely already have headings written? %s" % ('Yes' if has_headings else 'No'))
                    if not has_headings:
                        writer.writeheader()
                        has_headings = True
                    for result in csv_out:
                        writer.writerow(result)

        if args.export and len(wireless_network_bss_list) > 0:
            # First, collect matching BSS entries without creating the file
            matching_bss_list = []
            for bss in wireless_network_bss_list:
                if (
                    args.export != "all"
                    and str(bss.bssid).lower() != args.export.lower()
                ):
                    continue

                if (
                    not args.all
                    and bss.rssi.value is not None
                    and bss.rssi.value < args.sensitivity
                ):
                    continue

                if (args.a or args.g or args.six) and not self._bss_matches_band_filter(
                    bss, args
                ):
                    continue

                if args.width is not None and str(args.width) != str(
                    bss.channel_width.value
                ):
                    continue

                if args.include is not None and args.include not in str(bss.ssid):
                    continue

                if args.exclude and args.exclude in str(bss.ssid):
                    continue

                if args.bssid is not None:
                    input_mac = strip_mac_address_format(args.bssid)
                    bss_mac = strip_mac_address_format(str(bss.bssid))
                    if input_mac not in bss_mac:
                        continue

                matching_bss_list.append(bss)

            # Only create the file if we have matching networks
            if len(matching_bss_list) > 0:
                pcap = PCAP(pcap_path)
                try:
                    with pcap:
                        interface_id = pcap.add_interface(
                            name=client.iface.description,
                            description=f"{client.mac}",
                        )

                        for bss in matching_bss_list:
                            frame_data = pcap.create_radiotap_frame(bss)
                            pcap.write_packet(
                                interface_id, client.last_scan_time_epoch, frame_data
                            )

                    if args.export != "all":
                        log.info(f"Exported BSSID {args.export} to {pcap_path}")
                        print(f"Exported BSSID {args.export} to {pcap_path}")
                    else:
                        log.info(
                            f"Exported {len(matching_bss_list)} networks to {pcap_path}"
                        )

                except Exception as e:
                    log.error(f"Error exporting to pcapng: {str(e)}")
                    print(f"Error exporting to pcapng: {str(e)}")
            else:
                if args.export != "all":
                    log.info(f"BSSID {args.export} not found or filtered out")

        if args.exportraw:
            for index, bss in enumerate(wireless_network_bss_list):
                clean_wlanapi_bss = str(bss.bssid).lower()
                if args.exportraw != "all":
                    user_bss = args.exportraw
                    if clean_wlanapi_bss != user_bss:
                        if bss_len == (index + 1):
                            print(
                                f"No match for {args.exportraw} found in scan results. Please try again ..."
                            )
                        continue

                export_bss = clean_wlanapi_bss.replace(":", "-")

                bsspath = export_bss + ".bss"
                with open(os.path.join(exportpath, bsspath), "wb") as bssfile:
                    bssfile.write(bss.bssbytes)

                iespath = export_bss + ".ies"
                with open(os.path.join(exportpath, iespath), "wb") as iesfile:
                    iesfile.write(bss.iesbytes)

                if args.exportraw != "all":
                    log.info(
                        f"Found and exporting requested BSSID from the scan results of {client.mac}."
                    )
                    print(
                        f"Raw byte files for {args.exportraw} exported to {exportpath}"
                    )
                    break
                elif (bss_len - 1) == index:
                    log.info(
                        f"Found and exporting {bss_len} BSSIDs from the scan results of {client.mac}."
                    )
                    print(f"Files exported to {exportpath}")

        return (
            out_results,
            rnr_results,
            bss_len,
            bssid_list,
            json_names,
            json_out,
            newapnames,
        )

    def _bss_matches_band_filter(self, bss, args):
        """Check if a BSS matches the band filtering criteria"""
        if args.a and args.g and not args.six:
            if is_two_four_band(bss.channel_frequency.value):
                return True
            if is_five_band(bss.channel_frequency.value):
                return True
            if is_six_band(bss.channel_frequency.value):
                return False

        if args.a and args.six and not args.g:
            if is_two_four_band(bss.channel_frequency.value):
                return False
            if is_five_band(bss.channel_frequency.value):
                return True
            if is_six_band(bss.channel_frequency.value):
                return True

        if args.a and not args.six and not args.g:
            if is_two_four_band(bss.channel_frequency.value):
                return False
            if is_five_band(bss.channel_frequency.value):
                return True
            if is_six_band(bss.channel_frequency.value):
                return False

        if args.g and args.six and not args.a:
            if is_two_four_band(bss.channel_frequency.value):
                return True
            if is_five_band(bss.channel_frequency.value):
                return False
            if is_six_band(bss.channel_frequency.value):
                return True

        if args.g and not args.six and not args.a:
            if is_two_four_band(bss.channel_frequency.value):
                return True
            if is_five_band(bss.channel_frequency.value):
                return False
            if is_six_band(bss.channel_frequency.value):
                return False

        if args.six and not args.a and not args.g:
            if is_two_four_band(bss.channel_frequency.value):
                return False
            if is_five_band(bss.channel_frequency.value):
                return False
            if is_six_band(bss.channel_frequency.value):
                return True

        return True

    def decode_pcap_file(self, args, ap_names=None):
        """Parse scan results from a pcap/pcapng file"""
        log = logging.getLogger(__name__)
        if ap_names is None:
            ap_names = ap_names_mode(args, acknowledged=False)

        if not os.path.isfile(args.decode):
            print(f"{args.decode} file does not exist on file system... exiting...")
            sys.exit(-1)

        try:
            pcap = PCAP(args.decode, mode="r")
            networks = []

            with pcap:
                for (
                    _interface_id,
                    _interface_name,
                    timestamp,
                    packet_data,
                ) in pcap.get_packets():
                    # log.debug("\\\\\\")
                    try:
                        if len(packet_data) < 36:
                            continue

                        header_len = struct.unpack_from("<BBH", packet_data, 0)[2]

                        rt = parse_radiotap_header(packet_data)
                        header_len = rt["header_len"]

                        if header_len < 8 or header_len > len(packet_data):
                            continue

                        frame_data = packet_data[header_len:]

                        if len(frame_data) < 2:
                            continue

                        frame_control = struct.unpack("<H", frame_data[:2])[0]
                        frame_type = (frame_control & 0x000C) >> 2
                        frame_subtype = (frame_control & 0x00F0) >> 4

                        if frame_type != 0 or frame_subtype != 8:
                            continue

                        if len(frame_data) < 22:
                            continue

                        bssid = frame_data[16:22]

                        rssi = rt["rssi"]
                        freq = rt["frequency"]

                        ssid = b""
                        if len(frame_data) >= 38:
                            ie_offset = 36
                            if frame_data[ie_offset] == 0:
                                ie_len = frame_data[ie_offset + 1]
                                if ie_len <= 32 and ie_offset + 2 + ie_len <= len(
                                    frame_data
                                ):
                                    ssid = frame_data[
                                        ie_offset + 2 : ie_offset + 2 + ie_len
                                    ]

                        capabilities = 0
                        if len(frame_data) >= 36:
                            capabilities = struct.unpack("<H", frame_data[34:36])[0]

                        beacon_period = 100
                        if len(frame_data) >= 34:
                            beacon_period = struct.unpack("<H", frame_data[32:34])[0]

                        # check radiotap flags for FCS presence (bit 4 of flags field)
                        # fcs_present = False
                        # if present & RT_PRESENT_FLAGS:
                        #     flags_offset = 8
                        #     if present & RT_PRESENT_TSFT:
                        #         flags_offset += 8
                        #     if flags_offset < header_len:
                        #         flags = packet_data[flags_offset]
                        #         fcs_present = bool(flags & 0x10)

                        # strip FCS only if present
                        if rt["fcs_present"] and len(frame_data) > 40:
                            ies_data = frame_data[36:-4]
                        elif len(frame_data) > 36:
                            ies_data = frame_data[36:]
                        else:
                            ies_data = b""

                        bssid_str = ":".join(f"{b:02x}" for b in bssid)
                        record = BssRecord(
                            ssid=bytes(ssid),
                            bssid=bssid_str,
                            frequency_mhz=freq,
                            rssi_dbm=rssi,
                            beacon_interval_tu=beacon_period,
                            # capture timestamp, not the beacon TSF (unchanged)
                            tsf=timestamp,
                            capability=capabilities,
                            ies=bytes(ies_data),
                            ie_source="beacon",
                        )

                        # the IE parser walks a NUL-terminated c_char buffer
                        # for captures; keep that so the output is unchanged
                        buffer = create_string_buffer(bytes(ies_data))
                        buffer_type = POINTER(type(buffer))
                        pcap_ies = cast(buffer, buffer_type).contents

                        bss = WirelessNetworkBss(
                            record, is_pcap=True, pcap_ies=pcap_ies
                        )

                        bss.ssid.value = ssid.decode("utf-8", errors="replace")
                        bss.bssid.value = bssid_str
                        bss.rssi.value = rssi

                        # convert channel frequency unit from MHz to GHz
                        # 2412 to 2.412, 5825 to 5.825, 6855 to 6.855
                        bss.channel_frequency.value = f"{freq}"
                        bss.channel_frequency.value = (
                            f"{int(bss.channel_frequency.value) / 1000:.3f}"
                        )

                        bss.ie_rates.value = bss.parse_rates(bss.ie_rates)

                        if len(bss.channel_number_marked) == 1:
                            bss.channel_number_marked.value = (
                                f"  {bss.channel_number_marked}"
                            )
                        if len(bss.channel_number_marked) == 2:
                            bss.channel_number_marked.value = (
                                f" {bss.channel_number_marked}"
                            )

                        bss.channel_number_marked.value = f"{bss.channel_number}@{bss.channel_width}{bss.channel_marking}"

                        networks.append(bss)
                        # log.debug("///")
                    except Exception as e:
                        trace = traceback.format_exc()
                        line_number = traceback.extract_tb(sys.exc_info()[2])[-1][1]
                        error_msg = (
                            f"Error processing packet: {line_number}: {str(e)}\n{trace}"
                        )
                        log.error(error_msg)
                        # log.debug("///")
                        continue

            if networks:

                class TempClient:
                    def __init__(self, networks):
                        self.data = networks
                        self.mac = "pcap file"
                        self.iface = type(
                            "obj",
                            (object,),
                            {
                                "connection_name": "pcap file",
                                "description": "pcap file",
                                "guid_string": "pcap file",
                            },
                        )
                        self.last_scan_time_iso = datetime.datetime.now().isoformat()
                        self.last_scan_time_epoch = time.time()

                client = TempClient(networks)
                (
                    out_results,
                    rnr_results,
                    bss_len,
                    bssid_list,
                    json_names,
                    json_out,
                    newapnames,
                ) = self.parse_bss_list(
                    client,
                    ap_names,
                    args.csv if hasattr(args, "csv") else "",
                    args.json if hasattr(args, "json") else "",
                    args,
                )

                if args.rnr:
                    self.print_rnr_list(rnr_results, client.mac, args)
                else:
                    if not args.ies:
                        self.print_bss_list(
                            out_results,
                            bss_len,
                            client.mac,
                            bssid_list,
                            False,
                            json_names,
                            json_out,
                            newapnames,
                            args,
                        )
            else:
                log.info(f"No networks found in {args.decode}")

        except Exception as e:
            trace = traceback.format_exc()
            line_number = traceback.extract_tb(sys.exc_info()[2])[-1][1]
            error_msg = f"Error parsing pcap at line {line_number}: {str(e)}\n{trace}"
            log.error(error_msg)
            sys.exit(-1)

    def print_rnr_list(self, rnr_results: list, client_mac, args):
        log = logging.getLogger(__name__)
        if args.all:
            log.info(
                f"Reduced Neighbor Reports found in {len(rnr_results)} BSSIDs from scan results for {client_mac}."
            )
        else:
            log.info(
                f"display filter sensitivity {args.sensitivity}; "
                f"Reduced Neighbor Reports found in {len(rnr_results)} BSSIDs from scan results for {client_mac}."
            )

        if len(rnr_results) > 0:
            if args.json:
                json_rnr = []
                for row in rnr_results:
                    entry = {}
                    for tup in row:
                        key = str(tup.header).lower().replace(" ", "_")
                        entry[key] = tup.value
                    json_rnr.append(entry)
                print(json.dumps(json_rnr, indent=args.json_indent))
                return

            headers = []
            subheaders = []

            for tup in rnr_results[0]:
                headers.append(tup.header)
                subheaders.append(tup.subheader)

            result = ""

            rnr_results.insert(0, headers)
            rnr_results.insert(1, subheaders)

            border: tuple[str, ...] = ()
            rnr_results_len = len(rnr_results[0]) - 1
            for index, _item in enumerate(rnr_results[0]):
                max_len = max(len(x) for x in [y[index] for y in rnr_results])
                border = border + (
                    generate_pretty_separator(
                        max_len, DECORS, DECORS_START, DECORS_END
                    ),
                )

                align = [y[index] for y in rnr_results][0].alignment.value

                if index == rnr_results_len:
                    result += f"{{{index}}}"
                else:
                    result += f"{{{index}:{align}{max_len}}}  "

            rnr_results.insert(0, border)
            rnr_results.insert(3, border)

            for row in rnr_results:
                rnr_results = []
                for data in row:
                    if isinstance(data, OUT_TUPLE):
                        rnr_results.append(f"{data.value}")
                    else:
                        rnr_results.append(f"{data}")
                print(result.format(*tuple(rnr_results)))

    def print_bss_list(
        self,
        scan_results,
        bss_len,
        client_mac,
        bssid_list,
        update_cache,
        json_names,
        json_out,
        newapnames,
        args,
    ):
        log = logging.getLogger(__name__)
        if args.all:
            log.info(
                f"output includes {len(scan_results)} of {bss_len} BSSIDs detected in scan results for {client_mac}."
            )
        else:
            log.info(
                f"display filter sensitivity {args.sensitivity}; "
                f"output includes {len(scan_results)} of {bss_len} BSSIDs detected in scan results for {client_mac}."
            )

        if len(scan_results) > 0:
            connected = False
            headers = []
            subheaders = []

            # check for substring that indicates the scanning interface is also connected to a BSSID found in results
            for result in scan_results:
                for data in result:
                    if "(*)" in str(data):
                        connected = True

            for tup in scan_results[0]:
                headers.append(tup.header)

            for tup in scan_results[0]:
                if "BSSID" in tup.header.value and connected:
                    tup.subheader = SubHeader("(*): connected")
                subheaders.append(tup.subheader)

            result_indexes_string = ""

            # add column header and subheader
            scan_results.insert(0, headers)
            scan_results.insert(1, subheaders)

            scan_results_len = len(scan_results[0]) - 1
            border = ()
            for index, _item in enumerate(scan_results[0]):
                # print(index, item)
                max_len = max(len(x) for x in [y[index] for y in scan_results])
                border = border + (
                    generate_pretty_separator(
                        max_len, DECORS, DECORS_START, DECORS_END
                    ),
                )

                if index == scan_results_len:
                    result_indexes_string += f"{{{index}}}"
                else:
                    try:
                        first_item = [y[index] for y in scan_results][0]
                        if hasattr(first_item, "alignment") and hasattr(
                            first_item.alignment, "value"
                        ):
                            align = first_item.alignment.value
                        else:
                            align = "<"
                    except (AttributeError, IndexError):
                        align = "<"

                    result_indexes_string += f"{{{index}:{align}{max_len}}}  "

            scan_results.insert(0, border)
            scan_results.insert(3, border)

            # print results
            if not args.json:
                for result in scan_results:
                    scan_results = []
                    for data in result:
                        if isinstance(data, OUT_TUPLE):
                            scan_results.append(f"{data.value}")
                        else:
                            scan_results.append(f"{data}")

                    # print(type(result_indexes_string))
                    # print(result_indexes_string)
                    # print(scan_results)
                    print(result_indexes_string.format(*tuple(scan_results)))
            else:
                print(json.dumps(json_out))

        # an empty BSSID is one the OS withheld (macOS without location)
        duplicates = {x for x in bssid_list if x and bssid_list.count(x) > 1}
        if duplicates:
            log.warning("***BSSIDS WITH DUPLICATE MACs***")
            log.warning(duplicates)
            log.warning("***BSSIDS WITH DUPLICATE MACs***")

        if update_cache:
            self.updateAPNames(json_names, newapnames)

    def decode_bytefile(self, args):
        if os.path.isfile(args.decoderaw):
            extension = os.path.splitext(args.decoderaw)[1].lower()
            if extension not in (".ies", ".bss"):
                logging.getLogger(__name__).error(
                    "-decoderaw needs a .ies or .bss file: %s", args.decoderaw
                )
                sys.exit(-1)
            if extension == ".ies":
                with open(args.decoderaw, "rb") as fh:
                    _bytearray = bytearray(fh.read())
                print(
                    f"Raw Information Elements ({len(_bytearray)} "
                    f"bytes):\n{format_bytes_as_hex(_bytearray)}"
                )

                print()
                ies = WirelessNetworkBss.decode_bytefile_ies(_bytearray)

                out = "Decoded Information Elements:\n"

                length_len = get_attr_max_len(ies, "length")
                id_len = get_attr_max_len(ies, "eid")
                names_len = get_attr_max_len(ies, "name")
                data_len = get_attr_max_len(ies, "pbody")

                out += "{0:<{length_len}}  {1:<{id_len}}  {2:<{names_len}}  {3:<{data_len}}  {4}\n".format(
                    "Length",
                    "ID",
                    "Information Element",
                    "Raw Data",
                    "Decoded",
                    length_len=length_len,
                    data_len=data_len,
                    id_len=id_len,
                    names_len=names_len,
                )

                for ie in ies:
                    # if ie.element_id != 11:
                    #    continue
                    # Length, ID, Information Elements, Parsed, Details

                    # _hex = ""
                    # for _decimal in ie.body:
                    #    _hex = _hex + "{:02x} ".format(_decimal)
                    # _hex = _hex + "{}".format(hex(_decimal)[2:])
                    out += "{0:<{length_len}}  {1:<{id_len}}  {2:<{names_len}}  {3:<{data_len}}  {4}\n".format(
                        ie.length,
                        ie.eid,
                        ie.name,
                        ie.pbody,
                        ie.decoded,
                        length_len=length_len,
                        data_len=data_len,
                        id_len=id_len,
                        names_len=names_len,
                    )
                print(out)
                return

            if extension == ".bss":
                if sys.platform != "win32":
                    # a .bss file is a raw Windows WLAN_BSS_ENTRY; the ctypes
                    # layout (c_ulong size) only matches on Windows
                    logging.getLogger(__name__).error(
                        "decoding a .bss file requires Windows (WLAN_BSS_ENTRY "
                        "layout); decode the matching .ies file instead"
                    )
                    sys.exit(-1)
                from lswifi import wlanapi as WLAN_API
                from lswifi.backends.windows import bss_entry_to_record

                with open(args.decoderaw, "rb") as fh:
                    _bytearray = bytearray(fh.read())
                print(
                    f"Raw BSS ({len(_bytearray)} bytes):\n{format_bytes_as_hex(_bytearray)}"
                )
                print()
                print(
                    "Decoded BSS Information (NOTE: this is missing information found in .ies file):"
                )
                bss_entry = WLAN_API.WLANBSSEntry.from_buffer(_bytearray)
                # the IEs are not in a .bss file; IeOffset points past it
                record = bss_entry_to_record(bss_entry, include_ies=False)
                data = WirelessNetworkBss(record, is_byte_input_file=True)
                print(data)
        else:
            print(f"{args.decoderaw} file does not exist on file system... exiting...")
            sys.exit(-1)


def run(args, **kwargs) -> None:
    """Run the application."""
    lswifi().run(args, **kwargs)
