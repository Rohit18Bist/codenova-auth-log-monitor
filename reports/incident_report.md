# 🛡️ Security Incident Report

_Generated 2026-12-07 01:03 by `logmonitor` v1.0.0. Analysis of **synthetic / sanitized** logs only._

## 1. Executive summary

**Overall risk: CRITICAL.** At least one account was logged into after a run of failures and may be compromised. Act immediately.

| Metric | Value |
|---|---|
| Log files analysed | auth.log, access.log |
| Period covered | 2026-12-01 07:20:50 → 2026-12-03 23:40:12 |
| Lines read / events extracted | 408 / 355 |
| Ignored (not login related) / malformed lines | 52 / 1 |
| Failed login events | 166 |
| Successful logins | 28 |
| Unique source IPs | 14 |
| Brute-force suspects / routine-failure IPs | 5 / 4 |
| Findings by severity | 🔴 CRITICAL: 1 · 🟠 HIGH: 9 · 🟡 MEDIUM: 4 · 🟢 LOW: 0 |

## 2. Severity model

| Severity | Meaning | Triggered by |
|---|---|---|
| 🔴 CRITICAL | Probable compromise - respond now | Successful login after repeated failures from the same IP |
| 🟠 HIGH | Active attack | ≥20 failures or ≥20 attempts in 60s, password spraying, injection / traversal / XSS / attack tools |
| 🟡 MEDIUM | Suspicious - investigate | 5-19 failures, rapid attempts, off-hours login, sensitive-file probing |
| 🟢 LOW | Routine | Fewer than 5 failures (typos, forgotten passwords) |

## 3. Incident findings

| ID | Severity | Source IP | Category | Finding | Details | Count | MITRE ATT&CK |
|---|---|---|---|---|---|---|---|
| IR-001 | 🔴 CRITICAL | 203.0.113.99 | Account compromise | Successful login as 'deploy' after 25 failures | Login at Dec 03 02:44:51 followed repeated failures from the same IP | 25 | T1078 Valid Accounts |
| IR-002 | 🟠 HIGH | 203.0.113.45 | Brute force | 60 failed logins (threshold 5) | 8 account(s) targeted, mostly 'root' (34x); Dec 02 03:10:00 to Dec 02 03:11:57; 60 attempt(s) during off-hours | 60 | T1110.001 Password Guessing |
| IR-003 | 🟠 HIGH | 198.51.100.23 | Brute force | 40 failed logins (threshold 5) | 1 account(s) targeted, mostly '(unknown)' (40x); Dec 02 01:20:00 to Dec 02 01:21:36; 40 attempt(s) during off-hours | 40 | T1110.001 Password Guessing |
| IR-004 | 🟠 HIGH | 203.0.113.45 | Rapid attempts | 32 failed attempts within 60s | Machine-speed login attempts - typical of automated tools | 32 | T1110 Brute Force |
| IR-005 | 🟠 HIGH | 198.51.100.23 | Rapid attempts | 26 failed attempts within 60s | Machine-speed login attempts - typical of automated tools | 26 | T1110 Brute Force |
| IR-006 | 🟠 HIGH | 203.0.113.99 | Brute force | 25 failed logins (threshold 5) | 1 account(s) targeted, mostly 'deploy' (25x); Dec 03 02:30:00 to Dec 03 02:44:02; 25 attempt(s) during off-hours | 25 | T1110.001 Password Guessing |
| IR-007 | 🟠 HIGH | 203.0.113.200 | Attack signature | Web attack signatures: Attack tool user-agent, Cross-site scripting, Path traversal, SQL injection, Sensitive file probe | Attack tool user-agent x6; SQL injection x3; Path traversal x2; Sensitive file probe x1; Cross-site scripting x1 | 13 | T1190 Exploit Public-Facing App / T1595 Active Scanning |
| IR-008 | 🟠 HIGH | 198.51.100.77 | Password spraying | 12 different usernames tried | Examples: admin, ftp, git, guest, jenkins, mysql | 12 | T1110.003 Password Spraying |
| IR-009 | 🟠 HIGH | 203.0.113.201 | Attack signature | Web attack signatures: Attack tool user-agent, Sensitive file probe | Sensitive file probe x5; Attack tool user-agent x5 | 10 | T1190 Exploit Public-Facing App / T1595 Active Scanning |
| IR-010 | 🟠 HIGH | 203.0.113.45 | Password spraying | 8 different usernames tried | Examples: admin, git, oracle, postgres, root, test | 8 | T1110.003 Password Spraying |
| IR-011 | 🟡 MEDIUM | 198.51.100.77 | Brute force | 18 failed logins (threshold 5) | 12 account(s) targeted, mostly 'admin' (2x); Dec 02 14:00:00 to Dec 02 14:24:56; 0 attempt(s) during off-hours | 18 | T1110.001 Password Guessing |
| IR-012 | 🟡 MEDIUM | 192.0.2.150 | Brute force | 12 failed logins (threshold 5) | 1 account(s) targeted, mostly 'admin' (12x); Dec 02 19:05:00 to Dec 02 19:08:40; 0 attempt(s) during off-hours | 12 | T1110.001 Password Guessing |
| IR-013 | 🟡 MEDIUM | 10.0.0.15 | Off-hours login | Login as 'alice' during off-hours (22:00-06:00) | At Dec 03 23:40 | 1 | T1078 Valid Accounts |
| IR-014 | 🟡 MEDIUM | 203.0.113.99 | Off-hours login | Login as 'deploy' during off-hours (22:00-06:00) | At Dec 03 02:44 | 1 | T1078 Valid Accounts |

## 4. Brute-force attacks vs routine login errors

An IP is classed **BRUTE-FORCE** when it reaches 5 failures or trips a rapid-attempt, spraying or compromise rule; otherwise failures are **ROUTINE**.

| Source IP | Failed logins | Distinct users | Peak burst / 60s | Off-hours failures | Classification | Highest severity |
|---|---|---|---|---|---|---|
| 203.0.113.45 | 60 | 8 | 32 | 60 | BRUTE-FORCE | 🟠 HIGH |
| 198.51.100.23 | 40 | 1 | 26 | 40 | BRUTE-FORCE | 🟠 HIGH |
| 203.0.113.99 | 25 | 1 | 2 | 25 | BRUTE-FORCE | 🔴 CRITICAL |
| 198.51.100.77 | 18 | 12 | 1 | 0 | BRUTE-FORCE | 🟠 HIGH |
| 192.0.2.150 | 12 | 1 | 4 | 0 | BRUTE-FORCE | 🟡 MEDIUM |
| 192.0.2.88 | 4 | 1 | 1 | 0 | ROUTINE | none |
| 10.0.0.23 | 3 | 1 | 2 | 0 | ROUTINE | none |
| 10.0.0.31 | 3 | 1 | 3 | 0 | ROUTINE | none |
| 10.0.0.15 | 1 | 1 | 1 | 0 | ROUTINE | 🟡 MEDIUM |

## 5. Most targeted usernames

| Username | Failed attempts | Distinct source IPs |
|---|---|---|
| (unknown) | 41 | 2 |
| root | 36 | 2 |
| deploy | 25 | 1 |
| admin | 21 | 4 |
| postgres | 7 | 2 |
| git | 7 | 2 |
| test | 6 | 2 |
| ubuntu | 5 | 2 |
| carol | 3 | 1 |
| oracle | 3 | 2 |

## 6. Failed attempts by source IP and username (top 15)

| Source IP | Username | Failed attempts |
|---|---|---|
| 198.51.100.23 | (unknown) | 40 |
| 203.0.113.45 | root | 34 |
| 203.0.113.99 | deploy | 25 |
| 192.0.2.150 | admin | 12 |
| 203.0.113.45 | git | 6 |
| 203.0.113.45 | postgres | 5 |
| 192.0.2.88 | admin | 4 |
| 203.0.113.45 | ubuntu | 4 |
| 203.0.113.45 | test | 4 |
| 10.0.0.31 | carol | 3 |
| 203.0.113.45 | admin | 3 |
| 203.0.113.45 | user | 3 |
| 10.0.0.23 | bob | 2 |
| 198.51.100.77 | admin | 2 |
| 198.51.100.77 | root | 2 |

## 7. Web attack signatures

| Source IP | Signature | Hits | Severity |
|---|---|---|---|
| 203.0.113.200 | Attack tool user-agent | 6 | 🟠 HIGH |
| 203.0.113.201 | Sensitive file probe | 5 | 🟡 MEDIUM |
| 203.0.113.201 | Attack tool user-agent | 5 | 🟠 HIGH |
| 203.0.113.200 | SQL injection | 3 | 🟠 HIGH |
| 203.0.113.200 | Path traversal | 2 | 🟠 HIGH |
| 203.0.113.200 | Sensitive file probe | 1 | 🟡 MEDIUM |
| 203.0.113.200 | Cross-site scripting | 1 | 🟠 HIGH |

## 8. Off-hours activity (22:00-06:00)

| Source IP | Failed logins off-hours | Successful logins off-hours |
|---|---|---|
| 203.0.113.45 | 60 | 0 |
| 198.51.100.23 | 40 | 0 |
| 203.0.113.99 | 25 | 1 |
| 10.0.0.15 | 0 | 1 |

## 9. Recommended actions

1. **Account compromise** (203.0.113.99): Treat the account as compromised: force a password reset, revoke keys/sessions, review everything done after the login and look for persistence.
2. **Brute force** (192.0.2.150, 198.51.100.23, 198.51.100.77, 203.0.113.45, 203.0.113.99): Block or rate-limit the listed source IPs (firewall, fail2ban/sshguard) and enforce account lockout or back-off.
3. **Rapid attempts** (198.51.100.23, 203.0.113.45): Limit login rate (SSH `MaxAuthTries`/`MaxStartups`, web rate limiting or CAPTCHA) so automated tools are slowed down.
4. **Attack signature** (203.0.113.200, 203.0.113.201): Enable a WAF, validate and parameterize all input, block access to sensitive files (.env, .git), block scanner user-agents and patch software.
5. **Password spraying** (198.51.100.77, 203.0.113.45): Disable SSH password logins (use keys), remove unused/default accounts, require MFA and alert on one IP trying many usernames.
6. **Off-hours login** (10.0.0.15, 203.0.113.99): Confirm the login with the account owner; consider alerts or conditional access for logins outside working hours.

## 10. Methodology & limitations

| Setting | Value |
|---|---|
| Brute-force threshold | 5 failures per IP |
| High-severity threshold | 20 |
| Rapid-attempt window / size | 5 attempts in 60s |
| Password-spraying threshold | 5 usernames |
| Off-hours | 22:00-06:00 |

- Only `sshd` lines of `auth.log` and web-login requests in access logs are analysed. `Invalid user` lines are not counted separately because sshd also writes a `Failed password` line for the same attempt.
- Web logins: HTTP 401/403 on a login path = failure; HTTP 302 after a POST = success. This is a heuristic.
- Timestamps are treated as one timezone; syslog has no year, so it is supplied with `--year`.
- Thresholds are tunable; false positives (shared NAT, forgetful users) and false negatives (low-and-slow attacks) are possible.
- The tool analyses sanitized/synthetic data only and never contacts or attacks any system.
