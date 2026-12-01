[![Version](https://img.shields.io/pypi/v/lswifi)](https://pypi.org/project/lswifi/) ![Distribution format](https://img.shields.io/pypi/format/lswifi) ![Python implementation support](https://img.shields.io/pypi/implementation/lswifi) ![Supported Python versions](https://img.shields.io/pypi/pyversions/lswifi) ![Test coverage](https://raw.githubusercontent.com/joshschmelzle/lswifi/main/coverage.svg) [![Contributor Covenant](https://img.shields.io/badge/Contributor%20Covenant-2.1-4baaaa.svg)](https://github.com/joshschmelzle/lswifi/blob/main/CODE_OF_CONDUCT.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/joshschmelzle/lswifi/main/docs/lswifi_pink_crop.png" width="400">
  <img alt="lswifi logo" src="https://raw.githubusercontent.com/joshschmelzle/lswifi/main/docs/lswifi_orange_crop.png" width="400">
</picture>

`lswifi` is a CLI-centric Wi-Fi scanning tool for Windows, macOS, and Linux. The scan table shows more about nearby networks than built-in tools (e.g. `netsh wlan show networks`): Received Signal Strength Indicator (RSSI), the security each network requires (WPA2, WPA3, OWE, enterprise), the 802.11 standards and amendments each AP advertises, channel and width, and more. With capable Wi-Fi adapters, lswifi shows networks in the 2.4 GHz, 5 GHz, and 6 GHz bands.

This is what `lswifi` prints (example names; your table will look the same):

```bash
> lswifi
-=-=~==~--~+=+-===-----  -~--=~~-~+===~+--==-  -+=-  -~-  --+-=~-  -==--  --  -+-~=-~-+=-===-+-  -~=====-  -~+--=~+~=-=++~+~-  ---===~+~-  -+--+-
                   SSID  BSSID                 RSSI  PHY  CHANNEL  FREQ.  SS  AMENDMENTS         SECURITY  AUTH                ENCRYPTION  PMF
         [Network Name]  (*): connected        dBm   .11  [#@MHz]  [GHz]  #   [802.11]           [gen]     [akm]               [pair/grp]  [.11w]
-=-=~==~--~+=+-===-----  -~--=~~-~+===~+--==-  -+=-  -~-  --+-=~-  -==--  --  -+-~=-~-+=-===-+-  -~=====-  -~+--=~+~=-=++~+~-  ---===~+~-  -+--+-
     CoffeeShop-Passpoint  00:00:5e:00:53:01     -31   ax   44@20    5.220  4   e/i/v/w            OWE       OWE                 CCMP-128    Req
               ENCOM-Mesh  00:00:5e:00:53:02     -31   ax   44@20    5.220  4   d/e/h/i/k/v/w      WPA3      SAE                 CCMP-128    Req
          ENCOM-Corporate  00:00:5e:00:53:03     -31   be   149@160  6.695  4   d/e/h/i/k/r/v/w    WPA3      SAE+FT              CCMP-128    Req
                ENCOM-Lab  00:00:5e:00:53:04     -36   be   85@160   6.375  2   d/e/h/i/u/v/w      WPA3      .1X-SHA256          CCMP-128    Req
            Neighbor-2.4G  00:00:5e:00:53:05     -42   ax   1@20     2.412  4   d/e/h/i/k/r/u/v    WPA2      PSK+FT              CCMP-128    Off
                  Lab-IoT  00:00:5e:00:53:06(*)  -44   be   161@20   5.805  4   d/e/h/i/k/u/v/w    WPA2/3    PSK,SAE             CCMP-128    Cap
```

Every column is measured or decoded per network: RSSI in dBm, PHY generation (`b`/`g`/`n`/`ac`/`ax`/`be`), channel and width (`44@20`), spatial streams, the 802.11 amendments the AP advertises, the security generation, the key-management methods (AKMs) offered, the pairwise/group ciphers, and whether management frame protection is required.

Requirements
------------

| Platform | Needs | Caveat |
| -------- | ----- | ------ |
| Windows 10+ | Python 3.11+ | Windows 11 and a capable interface for 6 GHz |
| macOS | Python 3.11+, code-signed (e.g. the [python.org installer](https://www.python.org/downloads/macos/)) | Needs a Location Services grant; uv, Homebrew, and pyenv interpreters can't be granted |
| Linux | Python 3.11+ | `sudo lswifi` triggers a fresh scan; without root you get the kernel's cached results |

Python 3.11 is the current minimum I'm willing to support (subject to change based on the [official Python release cycle](https://devguide.python.org/versions/)). No 6 GHz capable interface? Try `lswifi -rnr` with multi-band 6 GHz APs nearby.

Installation
------------

```bash
> python -m pip install lswifi
```

Note: the Python Scripts directory must be on the PATH environment variable (see FAQ 4 below).

On macOS, create your environment from a code-signed interpreter before installing, because macOS hides SSIDs, BSSIDs, and information elements otherwise (see the macOS notes below and FAQ 3).

![Installing lswifi with pip, shown in a terminal](https://raw.githubusercontent.com/joshschmelzle/lswifi/main/docs/pip_install.gif "animation showing install of lswifi")

`lswifi -version` prints the installed version; `lswifi` prints the scan table.

macOS
-----

`lswifi` scans through Apple's CoreWLAN framework; the CoreWLAN and CoreLocation bindings install alongside lswifi (`python3 -m pip install lswifi`). macOS hides SSIDs, BSSIDs, and information elements unless Python has a Location Services grant. Use a code-signed Python such as the [python.org installer](https://www.python.org/downloads/macos/); uv, Homebrew, and pyenv builds can't be granted. On first scan `lswifi` triggers the permission prompt; if none appears, add the interpreter lswifi names in the warning to System Settings > Privacy & Security > Location Services. Without a grant, one stderr warning names the state (`denied`, `not determined`, `not code-signed`, ...), and `--get-interfaces` prints the same state. RSSI and channel still show, and `--json` output is unaffected because the warning goes to stderr.

Known limitations: open and WEP networks can both show `NONE?` (CoreWLAN hides the capability bits), some columns (supported rates, link quality, TSF, AP uptime) are unavailable, and `beaconInterval` is in time units despite the docs. See [docs/MACOS.md](https://github.com/joshschmelzle/lswifi/blob/main/docs/MACOS.md) for the grant-state list, the full limitations, and the macOS `--watchevents` events.

Linux
-----

`lswifi` scans through nl80211, the same kernel interface `iw` uses, and decodes the raw information elements with the same parsers as the other platforms. No extra packages are needed.

```bash
$ sudo lswifi
```

Triggering a scan needs root (`CAP_NET_ADMIN`). Without it, `lswifi` shows the kernel's cached results, which may be stale or empty.

Known limitations: 6 GHz visibility depends on adapter, driver, firmware, and regulatory domain; some drivers report signal only on a 0-100 scale (unknown RSSI); `--supported` is not available. See [docs/LINUX.md](https://github.com/joshschmelzle/lswifi/blob/main/docs/LINUX.md) for the scan-privilege mechanics, the full limitations, and the Linux `--watchevents` events.

Usage
-----

In examples, `>` is a shell prompt: type the command after the `>`. macOS and Linux shells show `$` instead.

### Filtering

```bash
> lswifi                  # all nearby networks (stronger than -82 dBm)
> lswifi -t -60           # only networks at -60 dBm or stronger
> lswifi -all             # everything, ignoring the threshold
> lswifi -include ENCOM   # only networks whose SSID matches this text (partial match)
> lswifi -g               # only 2.4 GHz; also -a (5 GHz) and -six (6 GHz)
```

### One network in detail

```bash
> lswifi -ies 00:00:00:00:00:00   # decoded 802.11 information elements for a BSSID (exact match)
```

![Decoded information elements printed for one network](https://raw.githubusercontent.com/joshschmelzle/lswifi/main/docs/information_elements.gif "animation showing printing verbose information for a particular BSSID")

### Extra columns

```bash
> lswifi --ap-names             # add an AP name column (names are cached locally)
> lswifi --ap-names --qbss      # also add client count and utilization columns
> lswifi --rnr                  # alternate table built from 6 GHz Reduced Neighbor Reports
```

`--tpc`, `--period`, and `-d` add transmit power, beacon period, and country code columns; the full list is in CLI options below.

### Watch events

```bash
> lswifi --watchevents
```

Prints a timestamped line for each connection, roam, disconnect, scan, channel switch, and power event. The exact event set differs per platform ([macOS](https://github.com/joshschmelzle/lswifi/blob/main/docs/MACOS.md), [Linux](https://github.com/joshschmelzle/lswifi/blob/main/docs/LINUX.md)).

Add `--json` to get one JSON object per event on stdout (NDJSON) instead of log lines; logging stays on stderr, `--syslog` still gets the text line, and no file is written:

```bash
> lswifi --watchevents --json
{"timestamp": "2026-10-22T15:41:07.512-04:00", "interface_mac": "aa:bb:cc:dd:ee:ff", "event": "roamed", "bssid": "11:22:33:44:55:66", "freq_mhz": 5180, "ssid": "corp", "rssi": -52, "channel": 36, "width_mhz": 80, "band": "5 GHz", "tx_rate_mbps": 864, "old_bssid": "11:22:33:44:55:77", "old_freq_mhz": 5745, "old_rssi": -71, "old_channel": 149, "old_width_mhz": 80, "old_band": "5 GHz"}
```

Every object has `timestamp` (local time with UTC offset, like the scan export), `interface_mac` and `event`, then `bssid`, `freq_mhz`, `ssid` and `rssi` when known, then event-specific keys such as `channel`, `width_mhz`, `band`, `noise`, `tx_rate_mbps`, `scan_bssid_count`, `scan_frequency_count`, `old_*` values, `reason_code`/`reason_text`, `roam`, `roam_type` and `*_ms` join timing. Keys that are unknown or do not apply are left out rather than set to `null`. Numbers are numbers. If the SSID is not valid UTF-8, `ssid` uses replacement characters and `ssid_hex` has the raw octets.

### RSSI stats

Keep the device and AP still, then run:

```bash
> lswifi --rssi-stats
```

lswifi measures the connected BSSID and prints one line per real scan, then a summary:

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

To compare antennas, adapters or placements, run the same command once per setup, change one thing between runs, and compare the summaries. Add `--json` to keep each run:

```bash
> lswifi --rssi-stats -n 60 --json antenna-a.json
> lswifi --rssi-stats -n 60 --json antenna-b.json
```

You can also measure a BSSID you aren't connected to with `-bssid` (full address, or a prefix of 1 to 6 octets, such as an OUI, which measures every BSSID that starts with it), or every BSSID of a network by SSID with `-include`. A run can take several minutes because only real scans count as samples. Sample counting, the summary and JSON fields, and the multi-BSSID table are covered in [docs/RSSI_STATS.md](https://github.com/joshschmelzle/lswifi/blob/main/docs/RSSI_STATS.md).

### Export and decode

```bash
> lswifi --json              # print scan results as JSON
> lswifi --csv               # write a CSV file
> lswifi -export             # write a pcapng file from scan results
> lswifi -decode capture.pcapng   # read scan results back from a pcap/pcapng file
```

Why lswifi over the built-in tools?
-----------------------------------

Recent versions of Windows add OFDM rates, RSSI, AKMs and ciphers, QBSS, and limited RNR information to `netsh wlan` output. lswifi decodes the information elements themselves, prints the amendments and per-network security details shown in the table above, filters and exports for scripting, caches AP names you label once in an ethers file, and gives the same output on Windows, macOS, and Linux.

CLI options
-----------

![Help output printed in a terminal](https://raw.githubusercontent.com/joshschmelzle/lswifi/main/docs/help_menu.gif "animation showing printing help for lswifi")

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

`lswifi -h` lists only the flags your platform supports: `--uptime` is Windows-only and absent elsewhere, and `--supported` (Windows-only interface capabilities) is hidden from help.

Tab completion
--------------

`lswifi completion bash|zsh|fish|powershell` prints a completion script for your shell. Setup instructions per shell: [docs/TAB_COMPLETION.md](https://github.com/joshschmelzle/lswifi/blob/main/docs/TAB_COMPLETION.md).

Upgrading
---------

lswifi checks PyPI for a newer release at most once a day and, when there is one, prints a note on stderr with the upgrade command. It never writes to stdout, so `--json`, `--csv` and `-raw` output are unchanged, and it stays quiet when PyPI can't be reached. To turn it off, pass `--no-update-check` or set the `LSWIFI_NO_UPDATE_CHECK=1` environment variable.

To upgrade to the latest version:

```bash
> python -m pip install --upgrade lswifi
```

On macOS and Linux, use `python3` in place of `python` when that is your interpreter. Check the result:

```bash
> lswifi -version
```

To install a specific version, pin the version number; the [releases page](https://github.com/joshschmelzle/lswifi/releases) lists what exists:

```bash
> python -m pip install "lswifi==<version>"
```

FAQs
----

1. What OSes and Python versions are required to run `lswifi`?
    - Windows 10+, macOS, and Linux. See the Requirements table above. Python 3.11 is the current minimum version I'm willing to support (subject to change based on the [official Python release cycle](https://devguide.python.org/versions/)).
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
    Python 3.13.3 (tags/v3.13.3:6280bb5, Apr  8 2025, 15:28:43) [MSC v.1943 64 bit (AMD64)] on win32
    Type "help", "copyright", "credits" or "license" for more information.
    >>> import os,sys
    >>> os.path.join(sys.prefix, 'Scripts')
    'C:\\Users\\jsz\\AppData\\Local\\Programs\\Python\\Python313\\Scripts'
    ```

5. What does "Not a monitor mode packet capture" in `<file>.pcapng` capture file properties mean?
    - These files contain Wi-Fi frames captured via the OS Wi-Fi scan API (Windows Native Wifi wlanapi.dll, macOS CoreWLAN, Linux nl80211). Not a traditional direct over-the-air monitor mode capture; data is processed by the OS and driver stack which may combine or modify information from beacons and probe responses.

Contributing
------------

Want to contribute? Thanks! Please take a few moments to [read our contributing notes](https://github.com/joshschmelzle/lswifi/blob/main/CONTRIBUTING.md) and check out the [authors and credits here](https://github.com/joshschmelzle/lswifi/blob/main/AUTHORS.md). The other project docs live in [docs/](https://github.com/joshschmelzle/lswifi/tree/main/docs): [style guide](https://github.com/joshschmelzle/lswifi/blob/main/docs/STYLEGUIDE.md), [known issues](https://github.com/joshschmelzle/lswifi/blob/main/docs/KNOWN_ISSUES.md), [capability logic](https://github.com/joshschmelzle/lswifi/blob/main/docs/CAPABILITY_LOGIC.md), and the [changelog](https://github.com/joshschmelzle/lswifi/blob/main/HISTORY.md).

License
-------

Distributed under the terms of the BSD-3-Clause license; see [LICENSE](https://github.com/joshschmelzle/lswifi/blob/main/LICENSE).
