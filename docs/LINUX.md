Linux Notes
===========

`lswifi` scans on Linux through nl80211 (generic netlink), the same kernel interface `iw` uses. It reads the raw information elements from the kernel and decodes them with the same parsers as Windows and macOS. No extra packages are needed; it works with drivers that use cfg80211/mac80211, which is nearly all of them.

```bash
$ python3 -m pip install lswifi
$ sudo lswifi
```

Scanning and privileges
-----------------------

Triggering a scan needs root (`CAP_NET_ADMIN`). With `sudo`, `lswifi` starts a scan on each managed interface, waits for the kernel to finish (up to 30 seconds), and reads the results. Without it, `lswifi` warns and shows the kernel's cached results from the last scan anyone ran, which may be stale or incomplete. The kernel drops entries older than about 30 seconds, so if nothing has scanned recently the cache is empty and you get a warning saying so; `nmcli device wifi rescan` (no `sudo` needed on most desktops) fills it. The interface must be up (`sudo ip link set wlan0 up`); it does not need to be connected.

Known limitations
-----------------

- Only managed (station) and P2P client interfaces are scanned. Monitor, AP, and mesh interfaces are skipped.
- Whether 6 GHz networks show up depends on the adapter, its driver and firmware, and the regulatory domain (`iw reg get`). When the adapter lists a 6 GHz band, `lswifi` asks the kernel to also probe 6 GHz APs found in Reduced Neighbor Reports.
- The scan cache is shared with NetworkManager, iwd, and wpa_supplicant, so results include what they saw. A scan from `lswifi` does not use NetworkManager's scan MAC randomization setting. Scanning while connected can briefly pause traffic.
- Some drivers report signal only on a driver-specific 0-100 scale. Those networks show an unknown RSSI and are not filtered by `-t`.
- nl80211 has no PHY type or link quality field. The PHY column comes from the information elements (`be`/`ax`/`ac`/`n`/`g`/`b`/`a`).
- Bus info comes from sysfs, and Transmit Power is shown only when the driver reports it.
- `--supported` is not available on Linux.
- Some drivers keep reporting the last channel while an interface is down; `lswifi` ignores it when the interface is down.

--watchevents
-------------

`--watchevents` on Linux listens to the nl80211 `mlme` and `scan` multicast groups and prints a timestamped line for each connect, failed connect, roam, disconnect (with the reason code and whether it was locally generated), port authorized (the 4-way handshake is done), and channel switch. `auth_failed` prints when the AP rejects authentication (for example a wrong SAE password) or authentication times out, and `assoc_failed` when association times out; both carry the AP's `bssid`, and `status_code`/`status_text` or `timed_out`. An association the AP rejects is `connect_failed`. When the kernel runs the whole connection itself (a CONNECT request), `connect_failed` can follow `auth_failed` or `assoc_failed` for the same attempt. Scans print by default, including the station's own background scans: `scan_started` (with the frequency count when the kernel sent one), `scan_complete` (with the BSSID count), and `scan_aborted`. Those lines keep the current association (BSSID or AP MLD, frequency, and links) while the interface is associated, and leave those fields out when it is not. A roam stays the separate `disconnected` and `connected` lines. `connected` always adds `roam` (`yes` or `no`): `yes` when a locally generated disconnect from a different AP on the same SSID landed within about two seconds, or when the kernel sent a roam. A roam also adds `roam_type` (`ft`, `pmksa`, `sae`, or `full`, when the authentication frame and the reassociation request show which) and `roam_ms` from the disconnect, from the authentication start when there was no disconnect, or from the kernel roam when neither was recorded. `port_authorized` adds `since_connect_ms`, and `roam_total_ms` when that association was a roam: from the disconnect, or from the latest authentication or roam time when the kernel reported the roam itself. In `--json`, `roam` is a boolean on every `connected` event; `roam_type`, `roam_ms`, `since_connect_ms`, `roam_total_ms`, and `scan_frequency_count` are left out when they do not apply. The scan-finished event is `scan_complete` (the same name Windows uses; it used to be `scan_cache_updated`, and only with `--debug`). Joining these groups does not need root. Add `--json` for the same events as NDJSON on stdout (see the [Usage section](../README.md#usage) in the README).
