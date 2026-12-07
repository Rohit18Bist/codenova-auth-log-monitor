# 🛡️ LogMonitor: Authentication Log Failure & Brute-Force Monitor

![Tests](https://github.com/Rohit18Bist/codenova-auth-log-monitor/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

A defensive log-analysis tool that parses Linux `auth.log` and Apache/Nginx access logs, finds repeated failed logins grouped by **source IP** and **targeted username**, detects anomalies, and produces a structured **security incident report** with severity flags.

Developed for the **CodeNova Cybersecurity Internship — Batch 02, Task 4**.

**Author:** Rohit18Bist · **Language:** Python 3.9+ · **Dependencies:** standard library only · **Cost:** free

> ⚠️ **Synthetic / sanitized data only.** The repository ships with generated sample logs (private and RFC 5737 documentation IP addresses). The tool **refuses to run** on logs that contain public internet IPs.

## ✨ Features

### Required by the task
| Requirement | How LogMonitor does it |
|---|---|
| Parse `auth.log` and Apache/Nginx logs | Regex parsers for sshd syslog lines and the Combined Log Format |
| Failed logins grouped by IP and username | Per-IP table, per-username table and IP × username table |
| Off-hours access | Configurable window (default 22:00–06:00), handles midnight wrap-around |
| Rapid sequential attempts | Sliding-window burst detection (default 5+ attempts in 60 s) |
| Known attack signatures | SQL injection, path traversal, XSS, sensitive-file probes, scanner user-agents (sqlmap, nikto, …) |
| Structured report with tables and severity flags | Markdown report (also `txt` and `json`) with 🔴🟠🟡🟢 severity flags |
| Routine errors vs brute force | Every failing IP is classified **ROUTINE** or **BRUTE-FORCE** |

### Extra features
| Feature | Why it matters |
|---|---|
| 🔴 **Account compromise detection** | Flags a *successful* login that follows repeated failures from the same IP, the most dangerous pattern |
| **Password-spraying detection** | One IP trying many different usernames |
| **MITRE ATT&CK mapping** | Every finding is tagged (e.g. T1110.003 Password Spraying) |
| **Recommended actions** | Report ends with concrete remediation steps per finding type |
| **Safety guard** | Refuses logs with public IPs, so it can only be used on sanitized/synthetic data |
| **CI-friendly exit codes** | `0` clean, `1` HIGH/CRITICAL found, `2` error/refused |
| Reproducible sample-data generator | Deterministic synthetic logs with 8 realistic scenarios |
| 37 unit tests + GitHub Actions CI | Python 3.9 – 3.13 |

## 🚀 Installation

```bash
git clone https://github.com/Rohit18Bist/codenova-auth-log-monitor.git
cd codenova-auth-log-monitor
```
No `pip install` needed. On Windows use `py` instead of `python3`.

## 📖 Usage

**1. Generate the synthetic sample logs** (already included in `samples/`)
```bash
python3 generate_sample_logs.py
```

**2. Analyse them and write the incident report**
```bash
python3 logmonitor.py analyze --auth samples/auth.log --access samples/access.log --year 2026 --out reports/incident_report.md
```
`--year` is needed because syslog timestamps (`Dec  2 03:10:05`) do not contain a year.

**3. Other useful options**
```bash
python3 logmonitor.py analyze --auth samples/auth.log --year 2026 --threshold 3          # stricter detection
python3 logmonitor.py analyze --auth samples/auth.log --year 2026 --off-start 20 --off-end 7
python3 logmonitor.py analyze --auth samples/auth.log --access samples/access.log --year 2026 --format json --out reports/report.json
python3 logmonitor.py analyze --help
```

| Option | Default | Meaning |
|---|---|---|
| `--threshold` | 5 | failed logins from one IP that make it a brute-force suspect |
| `--high-threshold` | 20 | failures (or attempts inside the window) that raise severity to HIGH |
| `--window` / `--burst` | 60 s / 5 | rapid-attempt rule: `burst` attempts within `window` seconds |
| `--spray-users` | 5 | distinct usernames from one IP = password spraying |
| `--off-start` / `--off-end` | 22 / 6 | off-hours window (24-hour clock) |

## 📊 Sample results

Running on the included synthetic logs (355 events, 166 failed logins, 14 source IPs):

```text
 Findings        : CRITICAL=1  HIGH=9  MEDIUM=4  LOW=0
 Highest severity: CRITICAL

ID      Severity  Source IP      Category            Finding
IR-001  CRITICAL  203.0.113.99   Account compromise  Successful login as 'deploy' after 25 failures
IR-002  HIGH      203.0.113.45   Brute force         60 failed logins (threshold 5)
IR-003  HIGH      198.51.100.23  Brute force         40 failed logins (threshold 5)
IR-008  HIGH      198.51.100.77  Password spraying   12 different usernames tried
IR-007  HIGH      203.0.113.200  Attack signature    Web attack signatures: Attack tool user-agent, ...
...
Source IP      Failed  Class        Severity
203.0.113.45   60      BRUTE-FORCE  HIGH
192.0.2.88     4       ROUTINE      none        <- low-and-slow, below threshold
10.0.0.23      3       ROUTINE      none        <- an employee's typos
```
The complete generated report is in [`reports/incident_report.md`](reports/incident_report.md).

### The synthetic scenarios
| Source | Scenario | Expected result |
|---|---|---|
| 10.0.0.x | Employees mistype a password 1–3 times, then log in | ROUTINE |
| 192.0.2.88 | 4 failures spread over a day | ROUTINE (under threshold) |
| 203.0.113.45 | 60 SSH attempts in 2 minutes at 03:10 | HIGH: brute force + rapid + spraying |
| 198.51.100.77 | 12 usernames tried slowly | HIGH: password spraying |
| 203.0.113.99 | 25 failures on `deploy`, then success at night | 🔴 CRITICAL: compromise |
| 198.51.100.23 | 40 web-login POSTs in ~100 s | HIGH: brute force + rapid |
| 192.0.2.150 | HTTP basic-auth guessing on `/admin` | MEDIUM |
| 203.0.113.200 / .201 | sqlmap / Nikto: injection, traversal, XSS, file probes | HIGH: attack signatures |
| 10.0.0.15 | Legitimate login at 23:40 | MEDIUM: off-hours login |

## 🧪 Running the tests

```bash
python3 -m unittest discover -s tests -v
```
37 tests cover: log parsing (including malformed and non-login lines), signature detection, the burst algorithm, off-hours wrap-around, threshold edges, routine vs brute force, compromise detection, report generation, the public-IP safety guard, and CLI exit codes. GitHub Actions runs them on Python 3.9–3.13 for every push.

## 🧠 Concepts explained

**Brute-force attack.** An attacker repeatedly guesses passwords for an account. It shows up in logs as many `Failed password` lines from one IP in a short time.

**Password spraying.** The attacker tries a few common passwords against *many* usernames to avoid lockouts. It looks like one IP failing against many different usernames.

**Why "success after failures" is critical.** A failed attempt is noise, but a successful login right after a run of failures from the same IP suggests the guessing worked.

**Routine vs attack.** Humans mistype passwords, usually once or twice. The tool separates them with a threshold, a time window and the number of distinct usernames.

**Rapid sequential attempts.** Humans cannot try 30 passwords in a minute. A sliding-window count finds machine-speed attempts.

**Off-hours access.** Logins at 03:00 are unusual for most organisations and deserve a second look.

**Attack signatures.** Known malicious patterns in web requests: `UNION SELECT`, `../../etc/passwd`, `<script>`, probes for `/.env`, and scanner tools such as sqlmap or Nikto.

**Log formats.** `auth.log` uses syslog (`Dec  2 03:10:05 web01 sshd[99]: Failed password for root from 203.0.113.45 port 5000 ssh2`). Web servers use the Combined Log Format (`IP - user [time] "METHOD /path HTTP/1.1" status size "referer" "user-agent"`).

## 🗂️ Project structure

```text
codenova-auth-log-monitor/
├── logmonitor.py              # the analyzer
├── generate_sample_logs.py    # creates synthetic logs
├── samples/                   # auth.log and access.log (synthetic)
├── reports/
│   ├── incident_report.md     # generated incident report
│   └── incident_report.json
├── tests/test_logmonitor.py   # 37 unit tests
├── docs/CODE_WALKTHROUGH.md   # beginner-friendly code explanation
├── demo_output.txt            # execution log
├── screenshots/               # terminal and report screenshots
└── .github/workflows/tests.yml
```

## 📸 Screenshots

| | |
|---|---|
| ![Generate logs](screenshots/01-generate-logs.png) | ![Console summary](screenshots/02-console-summary.png) |
| ![Incident report](screenshots/03-incident-report.png) | ![Tests](screenshots/04-tests.png) |

## ⚠️ Limitations & ethical use

- **Synthetic or sanitized logs only.** The tool refuses logs containing public IPs. To analyse real logs, first replace the real addresses with private or documentation ranges.
- Detection is rule-based and heuristic. Shared NAT addresses can cause false positives; very slow "low-and-slow" attacks can slip under the thresholds.
- Web login success/failure is inferred from HTTP status codes (401/403 = failure, 302 after POST = success).
- Only `sshd` lines of `auth.log` are analysed. Timestamps are assumed to be in one timezone.
- The tool only **reads** local files. It never connects to any system and performs no scanning or attacks.

## 🔭 Future improvements
IP allow-lists, geolocation-free reputation scoring, `journalctl` and Windows event log support, a live-tail mode, HTML dashboards.

## 📄 License
MIT. See [LICENSE](LICENSE).
