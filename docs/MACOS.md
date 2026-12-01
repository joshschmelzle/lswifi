macOS Notes
===========

`lswifi` scans on macOS through Apple's CoreWLAN framework; the CoreWLAN and CoreLocation bindings install alongside lswifi.

Before installing, pick a code-signed Python, such as the [python.org installer](https://www.python.org/downloads/macos/). macOS hides SSIDs, BSSIDs, and information elements unless the interpreter has a Location Services grant, and uv, Homebrew, and pyenv builds can't be granted (see the Location Services section).

```bash
$ python3 -m pip install lswifi
```

Location Services
-----------------

macOS hides SSIDs, BSSIDs, and information elements unless Python has a Location Services grant. `lswifi` checks before a scan and, when the choice is not determined, asks and runs the run loop so the prompt can appear. If no prompt appears, add the Python interpreter lswifi runs under in System Settings > Privacy & Security > Location Services with the + button, turn it on, and run lswifi again. The warning prints that interpreter's path. RSSI and channel still show. The warning is on stderr, so `--json` is still one document. `--get-interfaces` prints `Location Services:` and the state. `--get-interfaces --json` includes `location_authorization` (`authorized`, `denied`, `restricted`, `not_determined`, `not_registered`, `disabled`, or `unavailable`).

Enable Python in System Settings > Privacy & Security > Location Services. Without a grant, one warning names the state:

- **denied**: Python is turned off in Location Services.
- **not determined**: no choice yet; lswifi asks. If no prompt appears, add the interpreter named in the warning with the + button and turn it on.
- **not code-signed**: this Python can't be granted.
- **turned off**: Location Services is off system-wide.
- **restricted**: blocked by parental controls or device management.
- **unavailable**: CoreLocation couldn't load; reinstall lswifi.

Known limitations
-----------------

- On macOS, CoreWLAN has no public Capability Information field, so capability bits decode as 0 and `lswifi` can't tell open from WEP when there is no RSN or WPA element; those networks show `NONE?`. Windows reads the Privacy bit and is unaffected.
- The PHY column comes from the information elements (`be`/`ax`/`ac`/`n`/`g`/`b`/`a`). Supported rate set, link quality, and TSF are not exposed, so those columns are blank or `--`, and AP uptime is unavailable. Bus info is unsupported.
- Channel width comes from the information elements when they are available. CoreWLAN's own width tops out at 160 MHz and is only used when the elements are hidden.
- CoreWLAN does not say whether the elements came from a beacon or a probe response.
- `beaconInterval` is reported in TU (100 for a typical AP), despite the API docs saying milliseconds.

--watchevents
-------------

`--watchevents` on macOS prints a timestamped line for each CoreWLAN event: power on/off, connect and disconnect, roams (current values plus `old_bssid`, `old_freq`, `old_rssi` and `old_channel` fields), reconnects (a `connected` line gets `old_bssid` when it lands on a different AP), SSID, channel, mode and country code changes, and notable signal quality changes. Scan cache updates (`scan_cache_updated`, several a minute) print only with `--debug`, in text and JSON. If your account is an admin, it also reads airportd's log (`log stream`, no `sudo`) to add roam requests (`roam_requested` with `trigger`, `roam_target_bssid`, and `roam_target_channel`/`roam_reason` when macOS logs them), deauth/disassoc reason codes, join timing, and `system_sleep`, `system_wake` (`wake: dark|full`) and `lid_opened`/`lid_closed` markers; otherwise those lines are skipped. macOS powers Wi-Fi off while asleep (including Power Nap dark wakes), so a `disconnected`/`connected` pair to the same BSSID next to a `system_wake` line is sleep, not the AP. Without Location Services, BSSIDs and SSIDs are left out but link and power events still print. Add `--json` for the same events as NDJSON on stdout (see the [Usage section](../README.md#usage) in the README).
