# Code Walkthrough (for beginners)

This explains `logmonitor.py` from scratch. No security background needed.

## 1. What problem does this solve?
Servers write a **log line** every time someone logs in or sends a request. An attacker guessing passwords leaves *hundreds* of "Failed password" lines. LogMonitor reads those lines, counts them, and tells you who is attacking, how bad it is, and what to do.

## 2. What a log line looks like
```
Dec  2 03:10:05 web01 sshd[99]: Failed password for root from 203.0.113.45 port 5000 ssh2
 time              host  program  message: what happened, who, from which IP
```
A web access log line:
```
198.51.100.23 - - [02/Dec/2026:01:20:00 +0000] "POST /wp-login.php HTTP/1.1" 401 512 "-" "python-requests/2.31"
 IP              user  time                      request                    status size  referer  user-agent
```
Status `401` means "not authorized", so a failed login.

## 3. The program in 7 steps
1. **Read** every line of the log files (`parse_file`).
2. **Parse** each line with a regular expression into an `Event` (time, IP, username, kind).
3. **Safety check**: refuse if any IP is public (`public_ips`).
4. **Group** events by source IP.
5. **Run detection rules** on each IP (`analyze`).
6. **Classify** each IP as ROUTINE or BRUTE-FORCE and rank findings by severity.
7. **Write the report** (`render_markdown`, `render_text`, `render_json`).

## 4. Key pieces of code

### `@dataclass` classes
```python
@dataclass
class Event:
    ts: datetime; ip: str; user: str; kind: str
```
A dataclass is a tidy container. `Event` is one login-related log line: when, from where, which user, and whether it failed or succeeded.

### Regular expressions (regex)
A regex describes a text pattern. Example:
```python
r"^Failed (?:password|publickey) for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"
```
- `^Failed` the message must start with "Failed"
- `(?:password|publickey)` either word
- `(?P<user>\S+)` capture one or more non-space characters and call it `user`
- `(?P<invalid>invalid user )?` optional phrase (the `?` means "may be missing")
- `\d+` one or more digits

`match["user"]` then gives the captured username.

### Why "Invalid user" lines are ignored
When a username does not exist, sshd writes *two* lines for the same attempt: `Invalid user X` and `Failed password for invalid user X`. We count only the second one so every attempt is counted once. A test checks this.

### `is_off_hours`
Night hours cross midnight (22:00 to 06:00), so the check is "hour ≥ 22 **or** hour < 6". For a normal daytime range it is "start ≤ hour < end".

### `max_burst` (sliding window)
Question: what is the most attempts inside any 60-second span? We sort the times and keep two pointers, `left` and `right`. When the gap between them exceeds 60 s we move `left` forward. The widest `right - left + 1` we see is the burst size. This is fast because each pointer moves only forward.

### The detection rules inside `analyze`
| Rule | Condition | Severity |
|---|---|---|
| Brute force | failures from one IP ≥ 5 | MEDIUM, HIGH at ≥ 20 |
| Rapid attempts | ≥ 5 failures within 60 s | MEDIUM, HIGH at ≥ 20 |
| Password spraying | ≥ 5 distinct usernames | HIGH |
| Account compromise | success after ≥ 5 failures, same IP | CRITICAL |
| Off-hours login | successful login 22:00–06:00 | MEDIUM |
| Attack signature | SQLi, traversal, XSS, attack tool | HIGH; file probe MEDIUM |

### Routine vs brute force
An IP with failures is **BRUTE-FORCE** if any of the first four rules fired; otherwise **ROUTINE** (a typo or forgotten password).

### The safety guard
```python
ipaddress.ip_address(ip).is_global
```
`is_global` is `True` only for public internet addresses. Private (10.x) and documentation ranges (192.0.2.x, 198.51.100.x, 203.0.113.x) are *not* global. If any global IP appears, the tool exits with an error. This keeps the project on sanitized/synthetic data.

### Exit codes
`0` no HIGH/CRITICAL findings, `1` at least one HIGH/CRITICAL, `2` error or refused. This lets other scripts or CI react to the result.

## 5. `generate_sample_logs.py`
Builds fake logs with a fixed random seed (`random.Random(42)`), so the data is identical on every run. Each scenario (typos, brute force, spraying, compromise, scanner) is a few lines that write log entries at chosen times. Because the expected result for each IP is known, the tests can check exact numbers.

## 6. The tests
`tests/test_logmonitor.py` has three kinds of tests:
- **Unit tests**: one function with hand-made input (e.g. 4 failures → routine, 5 → brute force).
- **End-to-end tests**: generate the sample logs, run the analysis and check known results (203.0.113.45 has 60 failures; 203.0.113.99 is CRITICAL).
- **CLI tests**: exit codes, refusal of public IPs, missing files.

## 7. Interview-ready design decisions
1. Rules are transparent and tunable, not a black box.
2. Success-after-failure catches the real damage, not just noise.
3. Counting each attempt once (ignoring the duplicate "Invalid user" line).
4. Safe by design: read-only, synthetic data only, public IPs refused.
5. Findings mapped to MITRE ATT&CK with recommended actions.
6. Deterministic sample data so the results are reproducible and testable.
