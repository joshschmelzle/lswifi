--rssi-stats Internals
======================

How `lswifi --rssi-stats` counts samples, computes summary fields, and formats `--json` and multi-BSSID output. For basic usage, see the [Usage section](../README.md#usage) in the README.

What counts as a sample
-----------------------

The OS can answer a scan request from its cache instead of scanning again; macOS does this for several seconds after each real scan. lswifi asks again every `-i` seconds (2 by default) and counts a reading only when the OS reports that it heard that BSSID again since the last counted reading. On macOS a scan call counts as a scan only when the OS actually scanned (the call blocked for at least a second); a call answered from the cache right after a scan is skipped, even if one BSSID in it was updated since. On other platforms a call counts as a scan when any network in it was heard again, and the first call only records what was last heard, so an old cached reading is never counted. A scan where the BSSID wasn't heard again is a miss. After 10 misses in a row, or 60 scan calls in a row with no new scan, lswifi stops and prints what it has. If the OS doesn't say when each BSSID was last heard, every scan counts as a reading, lswifi logs that, and `--json` adds `"every_scan_counted": true`. If no interface is connected, macOS hides BSSIDs before the first sample, or the BSSID is never measured, lswifi exits with code 2. If macOS hides BSSIDs later in the run, lswifi stops and prints the summary of what it collected.

Summary fields
--------------

The summary repeats the BSSID and band so it still says what was measured when copied on its own; SSID, AP name and interface are in the target block above it and in `--json`. On macOS the first scan usually counts as sample 1. On other platforms the first scan only identifies the target and records when each BSSID was last heard, so sample 1 comes from the next scan.

`stdev` is the sample standard deviation of the dBm readings (divided by n-1). `range` is max minus min; `--json` keeps them as `min_dbm`, `max_dbm` and `spread_db`. Gaps and the `time` span are worked out from the whole-second clock times shown, so each gap matches the printed times and the gaps add up to the span. `interval` is the average gap between samples in this run (`interval_s` in `--json`), left out with fewer than 2 samples. The AP name comes from the beacon, from the cache with `--ap-names`, or from your ethers file with `-ethers`. Rows with no value are left out. Use `-n` or `--time` to change the run length and `-i` to change the gap between scan calls.

JSON file layout
----------------

`--json` writes the per-scan rows to `scan_data` as usual and adds an `rssi_stats` list with the summary values, including `ssid`, `ap_name`, `band`, `channel` and `channel_width` when known. `completed_scans` is the number of scans, `missed` how many of them missed the BSSID, `scan_calls` the number of scan requests (also logged with `--debug`), `duration_s` how long the run took, `started` and `ended` the local start and end time, and `readings` each sample with its `timestamp` and `rssi_dbm`. Timestamps are ISO 8601 with the UTC offset. The file is written once, at the end of the run. Keys with no value are left out, never set to `null`. If you stop the run with Ctrl-C, lswifi still prints the summary but doesn't add `rssi_stats` to the file. It isn't meant for a moving client or a roaming test. Movement or roaming doesn't stop the run, but it can mean fewer samples and a wider spread.

Multi-BSSID mode
----------------

lswifi prints `waiting for the first scan to find the matching BSSIDs...`, then after the first scan one plan line (`matched 12 BSSIDs on 2 bands; measuring 10 samples, Ctrl-C to stop`), one line per sample (`14:02:31 sample 6/10  seen 11/12 (+24 s)`, with the time since the previous sample from the second line on), then one table with a row per BSSID and band, strongest first by mean, with units in the column headers (`mean dBm`, `stdev dB`, `range dB`) and `range dB` as max minus min followed by min and max (`3 (-67..-64)`). Only scans where the OS really scanned count as samples, as in single mode. Under the table, `samples`, `time`, `interval` and `interface` rows describe the run. A row is marked `*` (possibly stale) when it was heard in fewer than 2 samples, or gave the same reading in every sample while heard in fewer than half the samples; those rows sort last and get `"possibly_stale": true` in `--json`. A prefix always gives the table, even with one match. A malformed prefix is an error. With `-bssid` as well, a BSSID has to match both. `-exclude` still drops SSIDs that contain its text.

`-bssid` matches link BSSIDs, not the AP MLD address. Readings are kept per interface, BSSID and band. If an AP uses the same BSSID on two bands, each band gets its own row, and lswifi logs a warning that names the BSSID and the bands. With `--json`, each of those entries also gets `bssid_bands`, the list of bands that BSSID was seen on. Every band is measured, so band and width filters (`-a`, `-g`, `-six` and `--channel-width`) are an error with `--rssi-stats`. If the connection uses links on more than one band, each link gets its own summary.

`--rssi-stats` bypasses the signal threshold automatically, so weak readings are kept and the spread is not skewed. Passing `-threshold` or `-t` with `--rssi-stats` is an error.
