# Forensic Log Analyzer

A C++ command-line tool that scans server logs for failed logins, works out where they came from and which accounts they targeted, and flags likely brute-force attacks in a CSV incident report.

## Features

- **Log parsing:** reads each line's timestamp, event type, user and source IP. Lines it can't parse are counted and skipped instead of crashing the run.
- **Failed-login detection:** pulls out every `FAILED_LOGIN` event.
- **Brute-force detection:** uses a sliding time window to flag any IP with too many failures in a short burst (by default, 5 or more within 60 seconds).
- **Summaries:** counts failures by source IP and by targeted user.
- **Time filtering:** limits the analysis to a time range with `--from` and `--to`.
- **Incident report:** writes `incident_report.csv` with each failure and whether it was part of a flagged burst.

## Requirements

- A C++17 compiler (g++ or clang++)

## Build

```bash
git clone https://github.com/t-a-s-o/forensic-log-analyzer.git
cd forensic-log-analyzer
g++ -std=c++17 -O2 -o log_analyzer Forensic_Log_Analyzer.cpp
```

## Usage

```bash
./log_analyzer                     # analyzes server_log.txt
./log_analyzer path/to/auth.log    # analyzes another file
./log_analyzer --from "2026-04-23 11:00:00" --to "2026-04-23 12:00:00"
./log_analyzer --threshold 3 --window 300 --report suspicious.csv
```

| Option | Meaning | Default |
| --- | --- | --- |
| `--from` | Ignore entries before this time (`YYYY-MM-DD HH:MM:SS`) | none |
| `--to` | Ignore entries after this time | none |
| `--threshold` | Failures from one IP that count as a burst | 5 |
| `--window` | Burst window in seconds | 60 |
| `--report` | Path for the CSV report | `incident_report.csv` |

## Log format

Each line starts with a timestamp and an event type. The user and IP can be written as `user=` and `ip=` fields:

```text
2026-04-23 10:05:12 FAILED_LOGIN user=admin ip=203.0.113.45
```

The older `FAILED_LOGIN: Admin` style also works. In that case the IP is reported as `unknown`.

## Example output

Running it on the included `server_log.txt`:

```text
Failed login attempts in range: 11

Failures by source IP:
  192.168.1.34: 1
  198.51.100.7: 3
  203.0.113.45: 6
  unknown: 1

Possible brute-force attacks (5+ failures within 60s from one IP):
  [ALERT] 203.0.113.45: 6 failures between 2026-04-23 10:05:12 and 2026-04-23 10:05:29
```

The sample log uses IP addresses reserved for documentation, so none of them belong to real hosts.
