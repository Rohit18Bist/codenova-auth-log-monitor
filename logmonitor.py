#!/usr/bin/env python3
"""logmonitor - authentication log failure & brute-force monitor.

Reads Linux auth.log (sshd) and Apache/Nginx access logs, then:
  * counts failed logins per source IP and per targeted username
  * detects brute force, rapid-fire attempts, password spraying,
    successful login AFTER many failures, off-hours logins and web attack signatures
  * writes a structured incident report with severity flags

SAFETY: it only analyses SANITIZED / SYNTHETIC logs. If a log contains a public
internet IP address the tool refuses to run. It never connects to anything.
Standard library only.
"""
import argparse
import ipaddress
import json
import os
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import unquote_plus

__version__ = "1.0.0"

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
BADGE = {"CRITICAL": "🔴 CRITICAL", "HIGH": "🟠 HIGH", "MEDIUM": "🟡 MEDIUM", "LOW": "🟢 LOW"}
UNKNOWN_USER = "(unknown)"

MITRE = {
    "Brute force": "T1110.001 Password Guessing",
    "Rapid attempts": "T1110 Brute Force",
    "Password spraying": "T1110.003 Password Spraying",
    "Account compromise": "T1078 Valid Accounts",
    "Off-hours login": "T1078 Valid Accounts",
    "Attack signature": "T1190 Exploit Public-Facing App / T1595 Active Scanning",
}

ACTIONS = {
    "Brute force": "Block or rate-limit the listed source IPs (firewall, fail2ban/sshguard) and enforce account lockout or back-off.",
    "Rapid attempts": "Limit login rate (SSH `MaxAuthTries`/`MaxStartups`, web rate limiting or CAPTCHA) so automated tools are slowed down.",
    "Password spraying": "Disable SSH password logins (use keys), remove unused/default accounts, require MFA and alert on one IP trying many usernames.",
    "Account compromise": "Treat the account as compromised: force a password reset, revoke keys/sessions, review everything done after the login and look for persistence.",
    "Off-hours login": "Confirm the login with the account owner; consider alerts or conditional access for logins outside working hours.",
    "Attack signature": "Enable a WAF, validate and parameterize all input, block access to sensitive files (.env, .git), block scanner user-agents and patch software.",
}

# ------------------------------------------------------------------ attack signatures (web logs)
SIGNATURES = {
    "SQL injection": re.compile(r"(?i)(union\s+select|'\s*or\s*'?\d|\bor\s+1\s*=\s*1|information_schema|sleep\(\d+\)|drop\s+table)"),
    "Path traversal": re.compile(r"(\.\./|\.\.\\)"),
    "Cross-site scripting": re.compile(r"(?i)(<script|javascript:|onerror\s*=)"),
    "Sensitive file probe": re.compile(r"(?i)(/\.env|/\.git/|/etc/passwd|/phpmyadmin|/wp-config|/\.aws/|/server-status|/\.ssh/)"),
}
TOOL_UA = re.compile(r"(?i)(sqlmap|nikto|hydra|nmap|masscan|dirbuster|gobuster|wpscan|acunetix|nessus)")
SIG_SEVERITY = {"SQL injection": "HIGH", "Path traversal": "HIGH", "Cross-site scripting": "HIGH",
                "Attack tool user-agent": "HIGH", "Sensitive file probe": "MEDIUM"}

LOGIN_PATH = re.compile(r"(?i)^/(wp-login\.php|login|signin|sign-in|admin|administrator|auth|api/(auth|login)|user/login)(/|\?|$)")

# ------------------------------------------------------------------ log line patterns
AUTH_LINE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s:\[]+)(?:\[\d+\])?:\s+(?P<msg>.*)$")
FAILED = re.compile(r"^Failed (?:password|publickey|keyboard-interactive/pam) for (?P<invalid>invalid user )?"
                    r"(?P<user>\S+) from (?P<ip>\S+) port \d+")
ACCEPTED = re.compile(r"^Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+) port \d+")
ACCESS_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: HTTP/[\d.]+)?" '
    r'(?P<status>\d{3}) \S+(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')


@dataclass
class Event:
    ts: datetime
    source: str            # "auth" or "access"
    ip: str
    user: str
    kind: str              # "failed" | "success" | "request"
    detail: str = ""
    sigs: tuple = ()


@dataclass
class ParseResult:
    events: list = field(default_factory=list)
    lines: int = 0
    ignored: int = 0       # valid lines that are not login related
    malformed: int = 0     # lines we could not parse


@dataclass
class Config:
    threshold: int = 5         # failed logins from one IP that make it a brute-force suspect
    high_threshold: int = 20   # failures / burst size that raise severity to HIGH
    window: int = 60           # seconds used for "rapid attempts"
    burst: int = 5             # attempts inside the window that count as rapid
    spray_users: int = 5       # distinct usernames from one IP = password spraying
    off_start: int = 22        # off-hours begin (hour, 24h clock)
    off_end: int = 6           # off-hours end (exclusive)


@dataclass
class Finding:
    severity: str
    category: str
    ip: str
    title: str
    detail: str
    count: int
    mitre: str
    id: str = ""


@dataclass
class IPStat:
    ip: str
    failed: int = 0
    success: int = 0
    users: Counter = field(default_factory=Counter)
    burst: int = 0
    off_failed: int = 0
    off_success: int = 0
    sigs: Counter = field(default_factory=Counter)
    first: object = None
    last: object = None
    max_sev: str = ""
    classification: str = ""


@dataclass
class Analysis:
    cfg: Config
    stats: dict
    findings: list
    user_failed: Counter
    pair_failed: Counter
    events: int
    failed: int
    success: int
    first: object
    last: object
    meta: dict = field(default_factory=dict)

    def counts_by_severity(self):
        c = Counter(f.severity for f in self.findings)
        return {s: c.get(s, 0) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}

    def highest(self):
        return max((f.severity for f in self.findings), key=SEVERITY_RANK.get, default="NONE")


# ------------------------------------------------------------------ parsing
def _valid_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def parse_auth_line(line, year):
    """Return (Event|None, status) where status is event / ignored / malformed."""
    m = AUTH_LINE.match(line)
    if not m:
        return None, "malformed"
    try:
        ts = datetime.strptime(f"{year} {m['mon']} {int(m['day'])} {m['time']}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None, "malformed"
    if not m["proc"].startswith("sshd"):
        return None, "ignored"
    msg = m["msg"]
    f = FAILED.match(msg)
    if f:
        kind, g = "failed", f
    else:
        a = ACCEPTED.match(msg)
        if not a:
            return None, "ignored"          # e.g. "Invalid user ..." (the Failed line follows it)
        kind, g = "success", a
    if not _valid_ip(g["ip"]):
        return None, "malformed"
    return Event(ts, "auth", g["ip"], g["user"], kind, msg[:80]), "event"


def parse_access_line(line):
    m = ACCESS_LINE.match(line)
    if not m or not _valid_ip(m["ip"]):
        return None, "malformed"
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
    except ValueError:
        return None, "malformed"
    method, path, status = m["method"], m["path"], int(m["status"])
    decoded = unquote_plus(path)
    sigs = [name for name, rx in SIGNATURES.items() if rx.search(decoded) or rx.search(path)]
    if TOOL_UA.search(m["ua"] or ""):
        sigs.append("Attack tool user-agent")
    user = m["user"] if m["user"] != "-" else UNKNOWN_USER
    kind = "request"
    if LOGIN_PATH.match(path):
        if status in (401, 403):
            kind = "failed"
        elif method == "POST" and status == 302:
            kind = "success"
    return Event(ts, "access", m["ip"], user, kind, f"{method} {path[:60]} -> {status}", tuple(sigs)), "event"


def parse_file(path, source, year):
    res = ParseResult()
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if not line.strip():
                continue
            res.lines += 1
            if line.lstrip().startswith("#"):
                res.ignored += 1
                continue
            ev, status = parse_auth_line(line, year) if source == "auth" else parse_access_line(line)
            if status == "event":
                res.events.append(ev)
            elif status == "ignored":
                res.ignored += 1
            else:
                res.malformed += 1
    return res


def public_ips(events):
    """IPs that are on the public internet. Logs must be sanitized/synthetic, so these are refused."""
    return sorted({e.ip for e in events if ipaddress.ip_address(e.ip).is_global})


# ------------------------------------------------------------------ detection helpers
def is_off_hours(ts, start, end):
    h = ts.hour
    return (h >= start or h < end) if start > end else (start <= h < end)


def max_burst(times, window):
    """Largest number of events inside any `window`-second span (two-pointer sweep)."""
    times = sorted(times)
    best = left = 0
    for right, t in enumerate(times):
        while (t - times[left]).total_seconds() > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def analyze(events, cfg=None, meta=None):
    cfg = cfg or Config()
    by_ip = defaultdict(list)
    for e in events:
        by_ip[e.ip].append(e)
    stats, findings = {}, []
    user_failed, pair_failed = Counter(), Counter()

    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.ts)
        fails = [e for e in evs if e.kind == "failed"]
        succs = [e for e in evs if e.kind == "success"]
        st = IPStat(ip=ip, failed=len(fails), success=len(succs), first=evs[0].ts, last=evs[-1].ts)
        st.users = Counter(e.user for e in fails)
        st.burst = max_burst([e.ts for e in fails], cfg.window)
        st.off_failed = sum(is_off_hours(e.ts, cfg.off_start, cfg.off_end) for e in fails)
        st.off_success = sum(is_off_hours(e.ts, cfg.off_start, cfg.off_end) for e in succs)
        st.sigs = Counter(s for e in evs for s in e.sigs)
        for e in fails:
            user_failed[e.user] += 1
            pair_failed[(ip, e.user)] += 1
        stats[ip] = st
        mine = []

        def add(sev, cat, title, detail, count):
            mine.append(Finding(sev, cat, ip, title, detail, count, MITRE[cat]))

        if st.failed >= cfg.threshold:                                   # 1. brute force
            top_user, top_n = st.users.most_common(1)[0]
            add("HIGH" if st.failed >= cfg.high_threshold else "MEDIUM", "Brute force",
                f"{st.failed} failed logins (threshold {cfg.threshold})",
                f"{len(st.users)} account(s) targeted, mostly '{top_user}' ({top_n}x); "
                f"{fails[0].ts:%b %d %H:%M:%S} to {fails[-1].ts:%b %d %H:%M:%S}; "
                f"{st.off_failed} attempt(s) during off-hours", st.failed)
        if st.burst >= cfg.burst:                                        # 2. rapid attempts
            add("HIGH" if st.burst >= cfg.high_threshold else "MEDIUM", "Rapid attempts",
                f"{st.burst} failed attempts within {cfg.window}s",
                "Machine-speed login attempts - typical of automated tools", st.burst)
        names = [u for u in st.users if u != UNKNOWN_USER]
        if len(names) >= cfg.spray_users:                                # 3. spraying
            add("HIGH", "Password spraying", f"{len(names)} different usernames tried",
                "Examples: " + ", ".join(sorted(names)[:6]), len(names))
        seen_users = set()                                               # 4. success after failures
        for s in succs:
            before = sum(1 for f in fails if f.ts <= s.ts)
            if before >= cfg.threshold and s.user not in seen_users:
                seen_users.add(s.user)
                add("CRITICAL", "Account compromise", f"Successful login as '{s.user}' after {before} failures",
                    f"Login at {s.ts:%b %d %H:%M:%S} followed repeated failures from the same IP", before)
        off_by_user = defaultdict(list)                                  # 5. off-hours success
        for s in succs:
            if is_off_hours(s.ts, cfg.off_start, cfg.off_end):
                off_by_user[s.user].append(s.ts)
        for user, times in off_by_user.items():
            add("MEDIUM", "Off-hours login", f"Login as '{user}' during off-hours ({cfg.off_start:02d}:00-{cfg.off_end:02d}:00)",
                "At " + ", ".join(f"{t:%b %d %H:%M}" for t in times[:3]), len(times))
        if st.sigs:                                                      # 6. attack signatures
            sev = max((SIG_SEVERITY[s] for s in st.sigs), key=SEVERITY_RANK.get)
            add(sev, "Attack signature", "Web attack signatures: " + ", ".join(sorted(st.sigs)),
                "; ".join(f"{n} x{c}" for n, c in st.sigs.most_common()), sum(st.sigs.values()))

        if mine:
            st.max_sev = max((f.severity for f in mine), key=SEVERITY_RANK.get)
        cats = {f.category for f in mine}
        if st.failed and cats & {"Brute force", "Rapid attempts", "Password spraying", "Account compromise"}:
            st.classification = "BRUTE-FORCE"
        elif st.failed:
            st.classification = "ROUTINE"
        findings.extend(mine)

    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], -f.count, f.ip))
    for i, f in enumerate(findings, 1):
        f.id = f"IR-{i:03d}"
    times = [e.ts for e in events]
    return Analysis(cfg, stats, findings, user_failed, pair_failed, len(events),
                    sum(s.failed for s in stats.values()), sum(s.success for s in stats.values()),
                    min(times) if times else None, max(times) if times else None, meta or {})


# ------------------------------------------------------------------ rendering
def md_cell(v):
    return str(v).replace("|", "\\|").replace("\n", " ")


def md_table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(md_cell(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def text_table(headers, rows):
    rows = [[str(c) for c in r] for r in rows]
    widths = [max([len(h)] + [len(r[i]) for r in rows]) for i, h in enumerate(headers)]
    line = lambda cells: "  ".join(c.ljust(w) for c, w in zip(cells, widths))
    return "\n".join([line(headers), "  ".join("-" * w for w in widths)] + [line(r) for r in rows])


def failure_rows(a):
    rows = []
    for st in sorted((s for s in a.stats.values() if s.failed), key=lambda s: -s.failed):
        rows.append([st.ip, st.failed, len([u for u in st.users if u != UNKNOWN_USER]) or len(st.users), st.burst,
                     st.off_failed, st.classification, BADGE.get(st.max_sev, "none")])
    return rows


def render_text(a):
    c, sc = a.cfg, a.counts_by_severity()
    suspects = sum(1 for s in a.stats.values() if s.classification == "BRUTE-FORCE")
    routine = sum(1 for s in a.stats.values() if s.classification == "ROUTINE")
    out = ["=" * 72, f" SECURITY INCIDENT SUMMARY  (logmonitor {__version__})", "=" * 72,
           f" Events analysed : {a.events}   Failed logins: {a.failed}   Successful logins: {a.success}",
           f" Source IPs      : {len(a.stats)}   Brute-force suspects: {suspects}   Routine: {routine}",
           f" Findings        : " + "  ".join(f"{k}={v}" for k, v in sc.items()),
           f" Highest severity: {a.highest()}", ""]
    if a.findings:
        out += ["INCIDENTS", text_table(["ID", "Severity", "Source IP", "Category", "Finding"],
                [[f.id, f.severity, f.ip, f.category, f.title if len(f.title) <= 58 else f.title[:55] + '...'] for f in a.findings]), ""]
    rows = failure_rows(a)
    if rows:
        out += [f"FAILED LOGINS PER IP  (brute-force threshold = {c.threshold})",
                text_table(["Source IP", "Failed", "Users", f"Burst/{c.window}s", "Off-hrs", "Class", "Severity"],
                           [r[:6] + [r[6].split(" ")[-1] if r[6] != "none" else "none"] for r in rows])]
    return "\n".join(out)


def render_markdown(a, generated=None):
    c, sc = a.cfg, a.counts_by_severity()
    gen = generated or datetime.now().strftime("%Y-%m-%d %H:%M")
    suspects = [s for s in a.stats.values() if s.classification == "BRUTE-FORCE"]
    routine = [s for s in a.stats.values() if s.classification == "ROUTINE"]
    hi = a.highest()
    verdict = {"CRITICAL": "**Overall risk: CRITICAL.** At least one account was logged into after a run of failures and may be compromised. Act immediately.",
               "HIGH": "**Overall risk: HIGH.** Active brute-force or attack activity was detected.",
               "MEDIUM": "**Overall risk: MEDIUM.** Suspicious activity detected that needs review.",
               "LOW": "**Overall risk: LOW.**", "NONE": "**Overall risk: NONE.** No incidents detected."}[hi]
    L = ["# 🛡️ Security Incident Report", "",
         f"_Generated {gen} by `logmonitor` v{__version__}. Analysis of **synthetic / sanitized** logs only._", "",
         "## 1. Executive summary", "", verdict, "",
         md_table(["Metric", "Value"], [
             ["Log files analysed", ", ".join(a.meta.get("files", [])) or "-"],
             ["Period covered", f"{a.first:%Y-%m-%d %H:%M:%S} → {a.last:%Y-%m-%d %H:%M:%S}" if a.first else "-"],
             ["Lines read / events extracted", f"{a.meta.get('lines', 0)} / {a.events}"],
             ["Ignored (not login related) / malformed lines", f"{a.meta.get('ignored', 0)} / {a.meta.get('malformed', 0)}"],
             ["Failed login events", a.failed], ["Successful logins", a.success],
             ["Unique source IPs", len(a.stats)],
             ["Brute-force suspects / routine-failure IPs", f"{len(suspects)} / {len(routine)}"],
             ["Findings by severity", " · ".join(f"{BADGE[k]}: {v}" for k, v in sc.items())]]), "",
         "## 2. Severity model", "",
         md_table(["Severity", "Meaning", "Triggered by"], [
             [BADGE["CRITICAL"], "Probable compromise - respond now", "Successful login after repeated failures from the same IP"],
             [BADGE["HIGH"], "Active attack", f"≥{c.high_threshold} failures or ≥{c.high_threshold} attempts in {c.window}s, password spraying, injection / traversal / XSS / attack tools"],
             [BADGE["MEDIUM"], "Suspicious - investigate", f"{c.threshold}-{c.high_threshold - 1} failures, rapid attempts, off-hours login, sensitive-file probing"],
             [BADGE["LOW"], "Routine", f"Fewer than {c.threshold} failures (typos, forgotten passwords)"]]), "",
         "## 3. Incident findings", ""]
    L.append(md_table(["ID", "Severity", "Source IP", "Category", "Finding", "Details", "Count", "MITRE ATT&CK"],
                      [[f.id, BADGE[f.severity], f.ip, f.category, f.title, f.detail, f.count, f.mitre] for f in a.findings])
             if a.findings else "_No incidents detected._")
    L += ["", "## 4. Brute-force attacks vs routine login errors", "",
          f"An IP is classed **BRUTE-FORCE** when it reaches {c.threshold} failures or trips a rapid-attempt, spraying or compromise rule; otherwise failures are **ROUTINE**.", ""]
    rows = failure_rows(a)
    L.append(md_table(["Source IP", "Failed logins", "Distinct users", f"Peak burst / {c.window}s", "Off-hours failures", "Classification", "Highest severity"], rows)
             if rows else "_No failed logins._")
    L += ["", "## 5. Most targeted usernames", ""]
    ips_per_user = defaultdict(set)
    for (ip, user), _ in a.pair_failed.items():
        ips_per_user[user].add(ip)
    L.append(md_table(["Username", "Failed attempts", "Distinct source IPs"],
                      [[u, n, len(ips_per_user[u])] for u, n in a.user_failed.most_common(10)]) if a.user_failed else "_None._")
    L += ["", "## 6. Failed attempts by source IP and username (top 15)", "",
          md_table(["Source IP", "Username", "Failed attempts"], [[ip, u, n] for (ip, u), n in a.pair_failed.most_common(15)]) if a.pair_failed else "_None._",
          "", "## 7. Web attack signatures", ""]
    sig_rows = [[s.ip, n, cnt, BADGE[SIG_SEVERITY[n]]] for s in a.stats.values() for n, cnt in s.sigs.most_common()]
    L.append(md_table(["Source IP", "Signature", "Hits", "Severity"], sorted(sig_rows, key=lambda r: -r[2])) if sig_rows else "_None detected._")
    L += ["", f"## 8. Off-hours activity ({c.off_start:02d}:00-{c.off_end:02d}:00)", ""]
    off = [[s.ip, s.off_failed, s.off_success] for s in a.stats.values() if s.off_failed or s.off_success]
    L.append(md_table(["Source IP", "Failed logins off-hours", "Successful logins off-hours"], sorted(off, key=lambda r: -(r[1] + r[2]))) if off else "_None._")
    L += ["", "## 9. Recommended actions", ""]
    cats = []
    for f in a.findings:
        if f.category not in cats:
            cats.append(f.category)
    for i, cat in enumerate(cats, 1):
        ips = sorted({f.ip for f in a.findings if f.category == cat})
        L.append(f"{i}. **{cat}** ({', '.join(ips[:6])}{'…' if len(ips) > 6 else ''}): {ACTIONS[cat]}")
    if not cats:
        L.append("No action required.")
    L += ["", "## 10. Methodology & limitations", "",
          md_table(["Setting", "Value"], [["Brute-force threshold", f"{c.threshold} failures per IP"], ["High-severity threshold", c.high_threshold],
                                          ["Rapid-attempt window / size", f"{c.burst} attempts in {c.window}s"], ["Password-spraying threshold", f"{c.spray_users} usernames"],
                                          ["Off-hours", f"{c.off_start:02d}:00-{c.off_end:02d}:00"]]), "",
          "- Only `sshd` lines of `auth.log` and web-login requests in access logs are analysed. `Invalid user` lines are not counted separately because sshd also writes a `Failed password` line for the same attempt.",
          "- Web logins: HTTP 401/403 on a login path = failure; HTTP 302 after a POST = success. This is a heuristic.",
          "- Timestamps are treated as one timezone; syslog has no year, so it is supplied with `--year`.",
          "- Thresholds are tunable; false positives (shared NAT, forgetful users) and false negatives (low-and-slow attacks) are possible.",
          "- The tool analyses sanitized/synthetic data only and never contacts or attacks any system.", ""]
    return "\n".join(L)


def render_json(a):
    return json.dumps({
        "summary": {"events": a.events, "failed": a.failed, "success": a.success, "highest": a.highest(),
                    "by_severity": a.counts_by_severity(), **a.meta},
        "findings": [vars(f) for f in a.findings],
        "ips": [{"ip": s.ip, "failed": s.failed, "success": s.success, "distinct_users": len(s.users),
                 "burst": s.burst, "classification": s.classification, "max_severity": s.max_sev}
                for s in sorted(a.stats.values(), key=lambda s: -s.failed)]}, indent=2)


# ------------------------------------------------------------------ CLI
def cmd_analyze(args):
    if not (args.auth or args.access):
        print("error: give at least one --auth or --access log file", file=sys.stderr)
        return 2
    events, meta = [], {"files": [], "lines": 0, "ignored": 0, "malformed": 0}
    for source, paths in (("auth", args.auth), ("access", args.access)):
        for p in paths:
            res = parse_file(p, source, args.year)
            events += res.events
            meta["files"].append(os.path.basename(p))
            for k in ("lines", "ignored", "malformed"):
                meta[k] += getattr(res, k)
    bad = public_ips(events)
    if bad:
        print("REFUSED: these logs contain public internet IP addresses "
              f"({', '.join(bad[:5])}{'...' if len(bad) > 5 else ''}).\n"
              "This tool only analyses sanitized or synthetic logs. Replace real IPs with private / "
              "documentation addresses (10.x, 192.0.2.x, 198.51.100.x, 203.0.113.x) first.", file=sys.stderr)
        return 2
    cfg = Config(args.threshold, args.high_threshold, args.window, args.burst, args.spray_users, args.off_start, args.off_end)
    result = analyze(events, cfg, meta)
    if not args.quiet:
        print(render_text(result))
    if args.out:
        body = {"md": render_markdown, "txt": lambda r: render_text(r) + "\n", "json": render_json}[args.format](result)
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(body)
        print(f"\nReport written to {args.out}")
    return 1 if SEVERITY_RANK.get(result.highest(), 0) >= SEVERITY_RANK["HIGH"] else 0


def build_parser():
    p = argparse.ArgumentParser(
        prog="logmonitor",
        description="Detect brute-force and anomalous login activity in SANITIZED / SYNTHETIC auth and web logs.",
        epilog="Example:\n  logmonitor.py analyze --auth samples/auth.log --access samples/access.log "
               "--year 2026 --out reports/incident_report.md\n\nExit codes: 0 = no HIGH/CRITICAL findings, "
               "1 = HIGH/CRITICAL findings, 2 = error / refused.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"logmonitor {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="command")
    a = sub.add_parser("analyze", help="analyse log files and build an incident report")
    a.add_argument("--auth", nargs="*", default=[], metavar="FILE", help="Linux auth.log file(s)")
    a.add_argument("--access", nargs="*", default=[], metavar="FILE", help="Apache/Nginx access log file(s)")
    a.add_argument("--year", type=int, default=datetime.now().year, help="year for syslog timestamps (default: current)")
    a.add_argument("--out", help="write the report to this file")
    a.add_argument("--format", choices=["md", "txt", "json"], default="md", help="report format (default md)")
    a.add_argument("--quiet", action="store_true", help="no console summary")
    a.add_argument("--threshold", type=int, default=5, help="failures per IP for a brute-force suspect (default 5)")
    a.add_argument("--high-threshold", type=int, default=20, help="failures/burst for HIGH severity (default 20)")
    a.add_argument("--window", type=int, default=60, help="seconds for rapid-attempt detection (default 60)")
    a.add_argument("--burst", type=int, default=5, help="attempts inside the window = rapid (default 5)")
    a.add_argument("--spray-users", type=int, default=5, help="usernames from one IP = spraying (default 5)")
    a.add_argument("--off-start", type=int, default=22, help="off-hours start hour (default 22)")
    a.add_argument("--off-end", type=int, default=6, help="off-hours end hour (default 6)")
    a.set_defaults(func=cmd_analyze)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
