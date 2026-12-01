![pypi-badge](https://img.shields.io/pypi/v/lswifi) ![pypi-format](https://img.shields.io/pypi/format/lswifi) ![pypi-implementation](https://img.shields.io/pypi/implementation/lswifi) ![pypi-version](https://img.shields.io/pypi/pyversions/lswifi) ![coverage-badge](https://raw.githubusercontent.com/joshschmelzle/lswifi/main/coverage.svg) [![Contributor Covenant](https://img.shields.io/badge/Contributor%20Covenant-2.1-4baaaa.svg)](https://github.com/joshschmelzle/lswifi/blob/main/CODE_OF_CONDUCT.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/joshschmelzle/lswifi/main/docs/lswifi_pink_crop.png" width="400">
  <img src="https://raw.githubusercontent.com/joshschmelzle/lswifi/main/docs/lswifi_orange_crop.png" width="400">
</picture>

`lswifi` is a CLI-centric Wi-Fi scanning tool for Windows, macOS, and Linux that provides more information about nearby Wi-Fi networks than built-in tools (e.g. `netsh wlan show networks`). Examples include Received Signal Strength Indicator (RSSI), showing security AKMs and ciphers, decoding 802.11 IEs, revealing 6 GHz Reduced Neighbor Reports, and more. With capable Wi-Fi adapters, lswifi can detect and show networks in 2.4 GHz, 5 GHz, and 6 GHz bands.

Note: Recent versions of Windows add OFDM rates, RSSI, AKMs and ciphers, QBSS, and limited RNR information to `netsh wlan` output. `lswifi` still offers additional information, parsing, filtering, and output options.

Installation
------------

Note: The Python Scripts directory must be added to the PATH environment variable.

``` {.sourceCode .bash}
> python -m pip install lswifi
```

![alt](https://raw.githubusercontent.com/joshschmelzle/lswifi/main/docs/pip_install.gif "animation showing install of lswifi")

macOS (preview)
---------------

`lswifi` can scan on macOS through Apple's CoreWLAN framework. Install as usual; the CoreWLAN bindings come with it:

``` {.sourceCode .bash}
$ python3 -m pip install lswifi
```

macOS hides SSIDs, BSSIDs, and information elements unless Python has a Location Services grant. `lswifi` checks before a scan and, when the choice is not determined, asks and runs the run loop so the prompt can appear. If no prompt appears, add the Python interpreter lswifi runs under in System Settings > Privacy & Security > Location Services with the + button, turn it on, and run lswifi again. The warning prints that interpreter's path. RSSI and channel still show. The warning is on stderr, so `--json` is still one document. `--get-interfaces` prints `Location Services:` and the state. `--get-interfaces --json` includes `location_authorization` (`authorized`, `denied`, `restricted`, `not_determined`, `not_registered`, `disabled`, or `unavailable`).

lswifi needs a code-signed Python, such as the [python.org installer](https://www.python.org/downloads/macos/); uv, Homebrew, and pyenv builds can't be granted. Enable Python in System Settings > Privacy & Security > Location Services. Without a grant, one warning names the state:

- **denied**: Python is turned off in Location Services.
- **not determined**: no choice yet; lswifi asks. If no prompt appears, add the interpreter named in the warning with the + button and turn it on.
- **not code-signed**: this Python can't be granted.
- **turned off**: Location Services is off system-wide.
- **restricted**: blocked by parental controls or device management.
- **unavailable**: CoreLocation couldn't load; reinstall lswifi.

Known limitations on macOS:

- On macOS, CoreWLAN has no public Capability Information field, so capability bits decode as 0 and `lswifi` can't tell open from WEP when there is no RSN or WPA element; those networks show `NONE?`. Windows reads the Privacy bit and is unaffected.
- The PHY column comes from the information elements (`be`/`ax`/`ac`/`n`/`g`/`b`/`a`). Supported rate set, link quality, and TSF are not exposed, so those columns are blank or `--`, and AP uptime is unavailable. Bus info is unsupported.
- Channel width comes from the information elements when they are available. CoreWLAN's own width tops out at 160 MHz and is only used when the elements are hidden.
- CoreWLAN does not say whether the elements came from a beacon or a probe response.
- `beaconInterval` is reported in TU (100 for a typical AP), despite the API docs saying milliseconds.

`--watchevents` on macOS prints a timestamped line for each CoreWLAN event: power on/off, connect and disconnect, roams (current values plus `old_bssid`, `old_freq`, `old_rssi` and `old_channel` fields), reconnects (a `connected` line gets `old_bssid` when it lands on a different AP), SSID, channel, mode and country code changes, and notable signal quality changes. Scan cache updates (`scan_cache_updated`, several a minute) print only with `--debug`, in text and JSON. If your account is an admin, it also reads airportd's log (`log stream`, no `sudo`) to add roam requests (`roam_requested` with `trigger`, `roam_target_bssid`, and `roam_target_channel`/`roam_reason` when macOS logs them), deauth/disassoc reason codes, join timing, and `system_sleep`, `system_wake` (`wake: dark|full`) and `lid_opened`/`lid_closed` markers; otherwise those lines are skipped. macOS powers Wi-Fi off while asleep (including Power Nap dark wakes), so a `disconnected`/`connected` pair to the same BSSID next to a `system_wake` line is sleep, not the AP. Without Location Services, BSSIDs and SSIDs are left out but link and power events still print. Add `--json` for the same events as NDJSON on stdout (see Usage).

Linux (preview)
---------------

`lswifi` scans on Linux through nl80211 (generic netlink), the same kernel interface `iw` uses. It reads the raw information elements from the kernel and decodes them with the same parsers as Windows and macOS. No extra packages are needed; it works with drivers that use cfg80211/mac80211, which is nearly all of them.

``` {.sourceCode .bash}
$ python3 -m pip install lswifi
$ sudo lswifi
```

Triggering a scan needs root (`CAP_NET_ADMIN`). With `sudo`, `lswifi` starts a scan on each managed interface, waits for the kernel to finish (up to 30 seconds), and reads the results. Without it, `lswifi` warns and shows the kernel's cached results from the last scan anyone ran, which may be stale or incomplete. The kernel drops entries older than about 30 seconds, so if nothing has scanned recently the cache is empty and you get a warning saying so; `nmcli device wifi rescan` (no `sudo` needed on most desktops) fills it. The interface must be up (`sudo ip link set wlan0 up`); it does not need to be connected.

Known limitations on Linux:

- Only managed (station) and P2P client interfaces are scanned. Monitor, AP, and mesh interfaces are skipped.
- Whether 6 GHz networks show up depends on the adapter, its driver and firmware, and the regulatory domain (`iw reg get`). When the adapter lists a 6 GHz band, `lswifi` asks the kernel to also probe 6 GHz APs found in Reduced Neighbor Reports.
- The scan cache is shared with NetworkManager, iwd, and wpa_supplicant, so results include what they saw. A scan from `lswifi` does not use NetworkManager's scan MAC randomization setting. Scanning while connected can briefly pause traffic.
- Some drivers report signal only on a driver-specific 0-100 scale. Those networks show an unknown RSSI and are not filtered by `-t`.
- nl80211 has no PHY type or link quality field. The PHY column comes from the information elements (`be`/`ax`/`ac`/`n`/`g`/`b`/`a`).
- Bus info comes from sysfs, and Transmit Power is shown only when the driver reports it.
- `--supported` is not available on Linux.
- Some drivers keep reporting the last channel while an interface is down; `lswifi` ignores it when the interface is down.

`--watchevents` on Linux listens to the nl80211 `mlme` and `scan` multicast groups and prints a timestamped line for each connect, failed connect, roam, disconnect (with the reason code and whether it was locally generated), port authorized (the 4-way handshake is done), and channel switch. `auth_failed` prints when the AP rejects authentication (for example a wrong SAE password) or authentication times out, and `assoc_failed` when association times out; both carry the AP's `bssid`, and `status_code`/`status_text` or `timed_out`. An association the AP rejects is `connect_failed`. When the kernel runs the whole connection itself (a CONNECT request), `connect_failed` can follow `auth_failed` or `assoc_failed` for the same attempt. Scans print by default, including the station's own background scans: `scan_started` (with the frequency count when the kernel sent one), `scan_complete` (with the BSSID count), and `scan_aborted`. Those lines keep the current association (BSSID or AP MLD, frequency, and links) while the interface is associated, and leave those fields out when it is not. A roam stays the separate `disconnected` and `connected` lines. `connected` always adds `roam` (`yes` or `no`): `yes` when a locally generated disconnect from a different AP on the same SSID landed within about two seconds, or when the kernel sent a roam. A roam also adds `roam_type` (`ft`, `pmksa`, `sae`, or `full`, when the authentication frame and the reassociation request show which) and `roam_ms` from the disconnect, from the authentication start when there was no disconnect, or from the kernel roam when neither was recorded. `port_authorized` adds `since_connect_ms`, and `roam_total_ms` when that association was a roam: from the disconnect, or from the latest authentication or roam time when the kernel reported the roam itself. In `--json`, `roam` is a boolean on every `connected` event; `roam_type`, `roam_ms`, `since_connect_ms`, `roam_total_ms`, and `scan_frequency_count` are left out when they do not apply. The scan-finished event is `scan_complete` (the same name Windows uses; it used to be `scan_cache_updated`, and only with `--debug`). Joining these groups does not need root. Add `--json` for the same events as NDJSON on stdout (see Usage).

Usage
-----

Output nearby Wi-Fi networks:

``` {.sourceCode .bash}
> lswifi
```

Output nearby Wi-Fi networks that have a detected signal of `-60 dBm` or stronger:

``` {.sourceCode .bash}
> lswifi -t -60
```

Output only networks that match `ENCOM` (partial match support):

``` {.sourceCode .bash}
> lswifi -include ENCOM
```

Output verbose information (including Information Elements) for BSSID `00:00:00:00:00:00` (exact match):

``` {.sourceCode .bash}
> lswifi -ies 00:00:00:00:00:00
```

![alt](https://raw.githubusercontent.com/joshschmelzle/lswifi/main/docs/information_elements.gif "animation showing printing verbose information for a particular BSSID")

Print help information:

``` {.sourceCode .bash}
> lswifi -h
```

![alt](https://raw.githubusercontent.com/joshschmelzle/lswifi/main/docs/help_menu.gif "animation showing printing help for lswifi")

Print and add detected AP names column in output:

``` {.sourceCode .bash}
> lswifi --ap-names
```

Print and add detected AP names and QBSS column in output (try adding --mfp or --tpc too!):

``` {.sourceCode .bash}
> lswifi --ap-names --qbss
```

Print an alternative table for BSSes which may contain 6 GHz Reduced Neighbor Reports:

``` {.sourceCode .bash}
> lswifi -rnr
```

Watch event notifications (inc. roaming, connection, scanning, etc.):

``` {.sourceCode .bash}
> lswifi --watchevents
```

Add `--json` to get one JSON object per event on stdout (NDJSON) instead of log lines; logging stays on stderr, `--syslog` still gets the text line, and no file is written:

``` {.sourceCode .bash}
> lswifi --watchevents --json
{"timestamp": "2026-10-22T15:41:07.512-04:00", "interface_mac": "aa:bb:cc:dd:ee:ff", "event": "roamed", "bssid": "11:22:33:44:55:66", "freq_mhz": 5180, "ssid": "corp", "rssi": -52, "channel": 36, "width_mhz": 80, "band": "5 GHz", "tx_rate_mbps": 864, "old_bssid": "11:22:33:44:55:77", "old_freq_mhz": 5745, "old_rssi": -71, "old_channel": 149, "old_width_mhz": 80, "old_band": "5 GHz"}
```

Every object has `timestamp` (local time with UTC offset, like the scan export), `interface_mac` and `event`, then `bssid`, `freq_mhz`, `ssid` and `rssi` when known, then event-specific keys such as `channel`, `width_mhz`, `band`, `noise`, `tx_rate_mbps`, `scan_bssid_count`, `scan_frequency_count`, `old_*` values, `reason_code`/`reason_text`, `roam`, `roam_type` and `*_ms` join timing. Keys that are unknown or do not apply are left out rather than set to `null`. Numbers are numbers. If the SSID is not valid UTF-8, `ssid` uses replacement characters and `ssid_hex` has the raw octets.

Measure how strong the link you're connected to is and how much it varies. Keep the device and AP still, then run:

``` {.sourceCode .bash}
> lswifi --rssi-stats
```

lswifi measures the connected BSSID on the band it's connected on. After the first scan it prints the target, so you can stop with Ctrl-C if it's the wrong one, then collects 10 samples. A run may take several minutes, because a sample only counts when the OS really scanned. Instead of the scan table it prints one line per scan, starting with the local time. Each sample after the first shows the time since the previous sample, and a scan that misses the BSSID says so. A miss doesn't use up a sample, so `-n 10` gives 10 samples. Then it prints a summary:

```
waiting for the first scan to identify the AP...
target
  SSID       ExampleNet
  AP name    AP-12
  BSSID      00:00:5e:00:53:01
  band       6 GHz, channel 37, 80 MHz
  interface  en0 (00:00:5e:00:53:aa)
measuring 10 samples, Ctrl-C to stop
14:00:12 sample 1/10: -65 dBm
14:00:36 sample 2/10: -66 dBm (+24 s)
14:01:01 not heard in this scan (1 missed so far)
14:01:25 sample 3/10: -65 dBm (+49 s)
...
RSSI stats
  BSSID      00:00:5e:00:53:01
  band       6 GHz, channel 37, 80 MHz
  samples    10 of 12 scans, 2 missed
  time       14:00:12 to 14:04:24 (252 s)
  interval   about 28 s between samples
  mean       -65.2 dBm
  stdev      0.9 dB (sample, n-1)
  range      3 dB (min -67, max -64 dBm)
```

The summary repeats the BSSID and band so it still says what was measured when copied on its own; SSID, AP name and interface are in the target block above it and in `--json`. On macOS the first scan usually counts as sample 1. On other platforms the first scan only identifies the target and records when each BSSID was last heard, so sample 1 comes from the next scan.

`stdev` is the sample standard deviation of the dBm readings (divided by n-1). `range` is max minus min; `--json` keeps them as `min_dbm`, `max_dbm` and `spread_db`. Gaps and the `time` span are worked out from the whole-second clock times shown, so each gap matches the printed times and the gaps add up to the span. `interval` is the average gap between samples in this run (`interval_s` in `--json`), left out with fewer than 2 samples. The AP name comes from the beacon, from the cache with `--ap-names`, or from your ethers file with `-ethers`. Rows with no value are left out. Use `-n` or `--time` to change the run length and `-i` to change the gap between scan calls.

The OS can answer a scan request from its cache instead of scanning again; macOS does this for several seconds after each real scan. lswifi asks again every `-i` seconds (2 by default) and counts a reading only when the OS reports that it heard that BSSID again since the last counted reading. On macOS a scan call counts as a scan only when the OS actually scanned (the call blocked for at least a second); a call answered from the cache right after a scan is skipped, even if one BSSID in it was updated since. On other platforms a call counts as a scan when any network in it was heard again, and the first call only records what was last heard, so an old cached reading is never counted. A scan where the BSSID wasn't heard again is a miss. After 10 misses in a row, or 60 scan calls in a row with no new scan, lswifi stops and prints what it has. If the OS doesn't say when each BSSID was last heard, every scan counts as a reading, lswifi logs that, and `--json` adds `"every_scan_counted": true`. If no interface is connected, macOS hides BSSIDs before the first sample, or the BSSID is never measured, lswifi exits with code 2. If macOS hides BSSIDs later in the run, lswifi stops and prints the summary of what it collected.

To compare antennas, adapters or placements, run the same command once per setup, change one thing between runs, and compare the summaries. Add `--json` to keep each run:

``` {.sourceCode .bash}
> lswifi --rssi-stats -n 60 --json antenna-a.json
> lswifi --rssi-stats -n 60 --json antenna-b.json
```

`--json` writes the per-scan rows to `scan_data` as usual and adds an `rssi_stats` list with the summary values, including `ssid`, `ap_name`, `band`, `channel` and `channel_width` when known. `completed_scans` is the number of scans, `missed` how many of them missed the BSSID, `scan_calls` the number of scan requests (also logged with `--debug`), `duration_s` how long the run took, `started` and `ended` the local start and end time, and `readings` each sample with its `timestamp` and `rssi_dbm`. Timestamps are ISO 8601 with the UTC offset. The file is written once, at the end of the run. Keys with no value are left out, never set to `null`. If you stop the run with Ctrl-C, lswifi still prints the summary but doesn't add `rssi_stats` to the file. It isn't meant for a moving client or a roaming test. Movement or roaming doesn't stop the run, but it can mean fewer samples and a wider spread.

To measure a BSSID you aren't connected to, add `-bssid` with the full address:

``` {.sourceCode .bash}
> lswifi --rssi-stats -bssid 00:00:5e:00:53:01
```

With a static client, `-bssid` also takes a prefix of 1 to 6 octets, such as an OUI, and measures every BSSID that starts with it:

``` {.sourceCode .bash}
> lswifi --rssi-stats -bssid 00:00:5e
```

lswifi prints `waiting for the first scan to find the matching BSSIDs...`, then after the first scan one plan line (`matched 12 BSSIDs on 2 bands; measuring 10 samples, Ctrl-C to stop`), one line per sample (`14:02:31 sample 6/10  seen 11/12 (+24 s)`, with the time since the previous sample from the second line on), then one table with a row per BSSID and band, strongest first by mean, with units in the column headers (`mean dBm`, `stdev dB`, `range dB`) and `range dB` as max minus min followed by min and max (`3 (-67..-64)`). Only scans where the OS really scanned count as samples, as in single mode. Under the table, `samples`, `time`, `interval` and `interface` rows describe the run. A row is marked `*` (possibly stale) when it was heard in fewer than 2 samples, or gave the same reading in every sample while heard in fewer than half the samples; those rows sort last and get `"possibly_stale": true` in `--json`. A prefix always gives the table, even with one match. A malformed prefix is an error.

To measure every BSSID of a network, pick it by SSID with `-include`. It uses the same partial match as the normal display filter, so `-include Lab` also matches `Lab-IoT`. You get the same plan line, progress lines and table as with a prefix:

``` {.sourceCode .bash}
> lswifi --rssi-stats -include Lab
```

With `-bssid` as well, a BSSID has to match both. `-exclude` still drops SSIDs that contain its text. Each band still gets its own row.

`-bssid` matches link BSSIDs, not the AP MLD address. Readings are kept per interface, BSSID and band. If an AP uses the same BSSID on two bands, each band gets its own row, and lswifi logs a warning that names the BSSID and the bands. With `--json`, each of those entries also gets `bssid_bands`, the list of bands that BSSID was seen on. Every band is measured, so band and width filters (`-a`, `-g`, `-six` and `--channel-width`) are an error with `--rssi-stats`. If the connection uses links on more than one band, each link gets its own summary.

`--rssi-stats` bypasses the signal threshold automatically, so weak readings are kept and the spread is not skewed. Passing `-threshold` or `-t` with `--rssi-stats` is an error.

Export scan results to pcap:

``` {.sourceCode .bash}
> lswifi -export
```

Tab Completion
--------------

`lswifi completion <shell>` prints a completion script for `bash`, `fish`, `powershell`, or `zsh`.

To enable bash tab completion for the current session:

``` {.sourceCode .bash}
source <(lswifi completion bash)
```

To make it permanent, add the script to your bash completion directory or source it from `~/.bashrc`:

``` {.sourceCode .bash}
echo 'source <(lswifi completion bash)' >> ~/.bashrc
```

For zsh, either source the script from `~/.zshrc`:

``` {.sourceCode .bash}
source <(lswifi completion zsh)
```

Or install it as a completion file. zsh only loads files on `$fpath` whose names start with an underscore, so name it `_lswifi`:

``` {.sourceCode .bash}
mkdir -p ~/.zsh/completions
lswifi completion zsh > ~/.zsh/completions/_lswifi
```

In `~/.zshrc`, add that directory to `fpath` before `compinit` runs:

``` {.sourceCode .bash}
fpath=(~/.zsh/completions $fpath)
autoload -Uz compinit && compinit
```

Then start a new shell or run `exec zsh`.

For fish, write the script to the completions directory:

``` {.sourceCode .bash}
lswifi completion fish > ~/.config/fish/completions/lswifi.fish
```

To enable PowerShell tab completion for `lswifi`, run the following command in PowerShell:

``` {.sourceCode .powershell}
lswifi completion powershell | Out-String | Invoke-Expression
```

To make this permanent, add the above command to your PowerShell profile. To find and edit your profile:

``` {.sourceCode .powershell}
# View your profile location
$PROFILE

# Add the completion script to your profile
lswifi completion powershell | Out-String | Invoke-Expression >> $PROFILE

# Or edit manually
notepad $PROFILE
```

Then restart PowerShell or reload your profile:

``` {.sourceCode .powershell}
. $PROFILE
```

CLI options
-----------

```ascii
positional arguments:
  {completion}          commands
    completion          print a shell completion script

options:
  -h, --help            show this help message and exit
  -version, --version, -V
                        show program's version number and exit
  -n, --scans #         set how many scans to do before exiting
  --time #              run scans for this many seconds
  -i, --interval #      seconds between scans
  -ies [BSSID]          print decoded information elements for a specified BSSID
  -threshold, -t -82    hide networks weaker than this RSSI (-82 by default)
  -all                  show networks of any signal strength, ignoring the threshold
  -g                    show only 2.4 GHz networks
  -a                    show only 5 GHz networks
  -six                  show only 6 GHz networks
  -include, -inc SSID   show only networks whose SSID matches this text (partial match)
  -exclude, -exc SSID   hide networks whose SSID matches this text (partial match)
  -bssid, -bss BSSID    show only BSSIDs matching this text (partial match)
  --rssi-stats          measure signal strength mean, standard deviation, and range over 10 samples, or for -bssid/-include matches. keep the device still; a run can take several minutes
  --ap-names            add an AP name column; names are cached locally
  --qbss                add station and utilization columns from the AP's QBSS element
  --tpc                 add a TPC column from the AP's 802.11h element
  --period              add a beacon period column from the AP's beacon
  --uptime, -uptime     sort by AP uptime from the beacon timestamp
  -d, --country         add a country code column from the AP's country element
  -rnr, --rnr           show an alternate table built from Reduced Neighbor Reports
  --channel-width 20|40|80|160|320
                        show only networks of this channel width
  -ethers               add an AP name column using an ethers file
  --append-ethers BSSID,APNAME
                        add a BSSID and AP name to the ethers file
  --display-ethers      print the saved BSSID and AP name mappings
  --data-location       print where config files are stored
  -ap                   print the BSSID of the connected AP
  -channel              print the channel, band, and frequency of the connected AP
  -raw                  print only the raw value, for scripts (-ap and -channel only)
  --get-interfaces      print Wi-Fi interface status
  --list-interfaces     list available WLAN interfaces
  --json [JSON]         write output as JSON
  --indent 4            indent JSON output by this many spaces
  --csv [CSV]           write output as CSV
  -exportraw, -expraw [BSSID]
                        export raw BSS and IE byte files (all networks unless you give a BSSID)
  -export, -exp [BSSID]
                        export scan results to a pcapng file (all networks unless you give a BSSID)
  -path EXPORT_PATH     output path for -export, or directory for -exportraw (a .pcapng path uses its directory). defaults to the app data directory
  -decoderaw BYTE_FILE  decode a raw .BSS or .IES file
  -decode PCAP_FILE     read scan results from a pcap or pcapng file; shows all networks unless you add a filter
  --bytes BSSID         print debugging bytes for a BSSID from the scan results
  --watchevents         watch a wireless interface for connection, roaming, and other events
  --syslog <server IP>  send --watchevents events to a remote syslog server
  --no-update-check     skip the PyPI version check, which runs at most once a day. LSWIFI_NO_UPDATE_CHECK=1 also turns it off
  --debug               print debug messages
```

Upgrading
---------

lswifi checks PyPI for a newer release at most once a day and, when there is one, prints a note on stderr with the upgrade command. It never writes to stdout, so `--json`, `--csv` and `-raw` output are unchanged, and it stays quiet when PyPI can't be reached. To turn it off, pass `--no-update-check` or set the `LSWIFI_NO_UPDATE_CHECK=1` environment variable.

Here is how to upgrade `lswifi` using `pip3` when there is a new version available.

First check where and if the executable exists:

```bash
> where.exe pip3
C:\Users\jsz\AppData\Local\Programs\Python\Python311\Scripts\pip3.exe
C:\Users\jsz\AppData\Local\Programs\Python\Python310\Scripts\pip3.exe

# OR

> where.exe python
C:\Users\jsz\AppData\Local\Programs\Python\Python311\python.exe
C:\Users\jsz\AppData\Local\Programs\Python\Python310\python.exe
C:\Users\jsz\AppData\Local\Microsoft\WindowsApps\python.exe
C:\msys64\mingw64\bin\python.exe
```

Let's install and upgrade lswifi to the latest version available:

```bash
> pip3 install --upgrade lswifi

# OR

> python -m pip install -U lswifi
```

On macOS and Linux, use `python3` in place of `python`.

Check the version installed:

```bash
> lswifi -v
```

Looking to install a specific version of lswifi?

```bash
python -m pip install lswifi==0.1.47.post1
```

FAQs
----

1. What OSes and Python versions are required to run `lswifi`?
    - Windows 10+, macOS (preview), and Linux (preview). Python 3.11 is the current minimum version I'm willing to support (subject to change based on the [official Python release cycle](https://devguide.python.org/versions/)).
    - Windows 11 and a capable interface is required for 6 GHz support. Don't have 6 GHz capable interface? Try `lswifi -rnr` with multi-band 6 GHz APs nearby.
    - On macOS, lswifi needs a code-signed Python, such as the [python.org installer](https://www.python.org/downloads/macos/), to see SSIDs, BSSIDs, and information elements. See the macOS notes above.
    - On Linux, run `sudo lswifi` to trigger a fresh scan; without it, lswifi shows the kernel's cached results. See the Linux notes above.
2. Can you get additional information from radio tap headers?
    - Not from a live scan on any platform: Windows Native Wifi (wlanapi.h), macOS CoreWLAN, and Linux nl80211 managed-mode scans all return processed BSS entries, not raw 802.11 frames with radio tap headers.
    - `-decode` reads radio tap headers from capture files. Capture frames on a monitor-mode interface with an external tool (a standard trick on Linux), then `lswifi -decode capture.pcapng` parses the headers: signal and noise dBm, data rate, frequency and channel, and flags such as FCS presence. lswifi itself cannot put an interface into monitor mode.
    - `-export` goes the other way: it writes a pcapng with synthetic radio tap headers built from scan results. That is why those files say "Not a monitor mode packet capture" (see below).
3. Do I need to install `lswifi` in a virtual environment (venv)?
   - Only if you want to. Installing in a venv is optional and not necessary. On Windows and Linux, `lswifi` has zero dependencies outside of the included standard library with Python. On macOS, pip also installs the PyObjC CoreWLAN and CoreLocation bindings.
   - A venv is the practical choice in two cases: some Linux distributions refuse a system-wide `pip install` (PEP 668, "externally-managed-environment"), so use a venv or `pipx`; and on macOS, build the venv from a code-signed Python (e.g. the python.org installer), since uv, Homebrew, and pyenv interpreters can't be granted Location Services.
4. When I try to run `lswifi` from my Windows terminal I see an error that says `'lswifi' is not recognized as an internal or external command operable program or batch file.`?
   - Either `lswifi` is not installed, or the Python Scripts directory is not in the PATH environment variable. The same applies on macOS and Linux: pip puts `lswifi` in the interpreter's or the user site's `bin` directory (often `~/.local/bin`), which must be on the PATH.
   - To fix ensure the Scripts directory is included in the [PATH environment variable](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_environment_variables) and `lswifi.exe` exists in said folder.
   - Here is an example for how to find the Scripts directory (this directory needs to be on the PATH):

   ```bash
   > python
   Python 3.13.3 (tags/v3.13.3:6280bb5, Apr  8 2025, 15:28:43) [MSC v.1943 64 bit (ARM64)] on win32
   Type "help", "copyright", "credits" or "license" for more information.
   >>> import os,sys
   >>> os.path.join(sys.prefix, 'Scripts')
   'C:\\Users\\jsz\\AppData\\Local\\Programs\\Python\\Python313-arm64\\Scripts'
   ```

5. What does "Not a monitor mode packet capture" in `<file>.pcapng` capture file properties mean?
   - Wi-Fi frames captured via the OS Wi-Fi scan API (Windows Native Wifi wlanapi.dll, macOS CoreWLAN, Linux nl80211). Not a traditional direct over-the-air monitor mode capture; data is processed by the OS and driver stack which may combine or modify information from beacons and probe responses.


Contributing
------------

Want to contribute? Thanks! Please take a few moments to [read our contributing notes](https://github.com/joshschmelzle/lswifi/blob/main/CONTRIBUTING.md) and check out the [authors and credits here](https://github.com/joshschmelzle/lswifi/blob/main/AUTHORS.md).
