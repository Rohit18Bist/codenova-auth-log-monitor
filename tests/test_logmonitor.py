"""Unit tests. Run:  python3 -m unittest discover -s tests -v"""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
import logmonitor as lm  # noqa: E402
import generate_sample_logs as gen  # noqa: E402

T0 = datetime(2026, 12, 2, 10, 0, 0)


def fail(ip, user, offset=0, base=T0):
    return lm.Event(base + timedelta(seconds=offset), "auth", ip, user, "failed")


def ok(ip, user, offset=0, base=T0):
    return lm.Event(base + timedelta(seconds=offset), "auth", ip, user, "success")


class TestAuthParsing(unittest.TestCase):
    def test_failed_password_valid_user(self):
        ev, status = lm.parse_auth_line("Dec  2 03:10:05 web01 sshd[99]: Failed password for root from 203.0.113.45 port 5000 ssh2", 2026)
        self.assertEqual((status, ev.kind, ev.user, ev.ip), ("event", "failed", "root", "203.0.113.45"))
        self.assertEqual(ev.ts, datetime(2026, 12, 2, 3, 10, 5))

    def test_failed_password_invalid_user(self):
        ev, _ = lm.parse_auth_line("Dec 12 03:10:05 web01 sshd[99]: Failed password for invalid user oracle from 203.0.113.45 port 5000 ssh2", 2026)
        self.assertEqual((ev.kind, ev.user), ("failed", "oracle"))

    def test_accepted(self):
        ev, _ = lm.parse_auth_line("Dec  1 09:00:00 web01 sshd[1]: Accepted publickey for alice from 10.0.0.15 port 22 ssh2", 2026)
        self.assertEqual((ev.kind, ev.user), ("success", "alice"))

    def test_invalid_user_line_not_double_counted(self):
        ev, status = lm.parse_auth_line("Dec  2 03:10:05 web01 sshd[99]: Invalid user oracle from 203.0.113.45 port 5000", 2026)
        self.assertEqual((ev, status), (None, "ignored"))

    def test_non_sshd_ignored_and_garbage_malformed(self):
        self.assertEqual(lm.parse_auth_line("Dec  1 00:00:01 web01 CRON[1]: session opened", 2026)[1], "ignored")
        self.assertEqual(lm.parse_auth_line("### corrupted ###", 2026)[1], "malformed")


class TestAccessParsing(unittest.TestCase):
    def line(self, path="/", status=200, method="GET", user="-", ua="Mozilla/5.0"):
        return f'192.0.2.9 - {user} [02/Dec/2026:04:30:00 +0000] "{method} {path} HTTP/1.1" {status} 512 "-" "{ua}"'

    def test_failed_login_401(self):
        ev, _ = lm.parse_access_line(self.line("/wp-login.php", 401, "POST"))
        self.assertEqual(ev.kind, "failed")

    def test_successful_login_302(self):
        ev, _ = lm.parse_access_line(self.line("/login", 302, "POST"))
        self.assertEqual(ev.kind, "success")

    def test_basic_auth_username_captured(self):
        ev, _ = lm.parse_access_line(self.line("/admin", 401, user="admin"))
        self.assertEqual((ev.kind, ev.user), ("failed", "admin"))

    def test_plain_page_is_request(self):
        ev, _ = lm.parse_access_line(self.line("/about", 200))
        self.assertEqual((ev.kind, ev.sigs), ("request", ()))

    def test_signatures(self):
        cases = {"/p?id=1%27%20OR%20%271%27%3D%271": "SQL injection", "/q?x=1%20UNION%20SELECT%20a": "SQL injection",
                 "/f?file=../../etc/passwd": "Path traversal", "/s?q=%3Cscript%3E": "Cross-site scripting",
                 "/.env": "Sensitive file probe"}
        for path, name in cases.items():
            ev, _ = lm.parse_access_line(self.line(path))
            self.assertIn(name, ev.sigs, path)

    def test_attack_tool_user_agent(self):
        ev, _ = lm.parse_access_line(self.line("/", ua="sqlmap/1.7"))
        self.assertIn("Attack tool user-agent", ev.sigs)

    def test_malformed(self):
        self.assertEqual(lm.parse_access_line("not a log line")[1], "malformed")


class TestHelpers(unittest.TestCase):
    def test_off_hours_wraps_midnight(self):
        for hour, expected in ((23, True), (2, True), (5, True), (6, False), (12, False), (22, True), (21, False)):
            self.assertEqual(lm.is_off_hours(datetime(2026, 1, 1, hour), 22, 6), expected, hour)

    def test_max_burst(self):
        times = [T0 + timedelta(seconds=s) for s in (0, 10, 20, 30, 200, 205)]
        self.assertEqual(lm.max_burst(times, 60), 4)
        self.assertEqual(lm.max_burst([], 60), 0)
        self.assertEqual(lm.max_burst(times, 5), 2)

    def test_public_ip_detection(self):
        events = [fail("8.8.8.8", "x"), fail("10.0.0.1", "x"), fail("203.0.113.5", "x")]
        self.assertEqual(lm.public_ips(events), ["8.8.8.8"])


class TestDetection(unittest.TestCase):
    def cats(self, events, **cfg):
        a = lm.analyze(events, lm.Config(**cfg))
        return a, {f.category for f in a.findings}

    def test_below_threshold_is_routine(self):
        a, _ = self.cats([fail("10.0.0.5", "bob", i * 100) for i in range(4)])
        self.assertEqual(a.findings, [])
        self.assertEqual(a.stats["10.0.0.5"].classification, "ROUTINE")

    def test_threshold_is_brute_force_medium(self):
        a, _ = self.cats([fail("10.0.0.6", "bob", i * 100) for i in range(5)])
        self.assertEqual(a.stats["10.0.0.6"].classification, "BRUTE-FORCE")
        self.assertEqual([f.severity for f in a.findings if f.category == "Brute force"], ["MEDIUM"])

    def test_high_volume_is_high(self):
        a, _ = self.cats([fail("10.0.0.7", "root", i * 100) for i in range(20)])
        self.assertEqual(a.highest(), "HIGH")

    def test_failed_counts_per_ip_and_user(self):
        evs = [fail("10.0.0.8", "a", i) for i in range(3)] + [fail("10.0.0.8", "b", 10 + i) for i in range(2)] + [fail("10.0.0.9", "a", 50)]
        a = lm.analyze(evs)
        self.assertEqual(a.stats["10.0.0.8"].failed, 5)
        self.assertEqual(a.pair_failed[("10.0.0.8", "a")], 3)
        self.assertEqual(a.user_failed["a"], 4)

    def test_rapid_attempts(self):
        _, cats = self.cats([fail("10.0.0.10", "x", i) for i in range(6)])
        self.assertIn("Rapid attempts", cats)
        _, cats = self.cats([fail("10.0.0.10", "x", i * 120) for i in range(6)])
        self.assertNotIn("Rapid attempts", cats)

    def test_password_spraying(self):
        _, cats = self.cats([fail("10.0.0.11", f"user{i}", i * 300) for i in range(5)])
        self.assertIn("Password spraying", cats)

    def test_success_after_failures_is_critical(self):
        evs = [fail("10.0.0.12", "deploy", i * 40) for i in range(6)] + [ok("10.0.0.12", "deploy", 400)]
        a = lm.analyze(evs)
        self.assertEqual(a.highest(), "CRITICAL")
        self.assertEqual(a.findings[0].category, "Account compromise")

    def test_success_with_few_failures_not_critical(self):
        a = lm.analyze([fail("10.0.0.13", "bob", 0), ok("10.0.0.13", "bob", 30)])
        self.assertNotEqual(a.highest(), "CRITICAL")

    def test_off_hours_login_flagged_daytime_not(self):
        night = datetime(2026, 12, 2, 23, 30)
        a = lm.analyze([ok("10.0.0.14", "alice", 0, night), ok("10.0.0.14", "alice", 0, T0)])
        self.assertEqual([f.category for f in a.findings], ["Off-hours login"])
        self.assertEqual(a.findings[0].count, 1)

    def test_attack_signature_finding(self):
        ev = lm.Event(T0, "access", "192.0.2.50", "(unknown)", "request", sigs=("SQL injection",))
        a = lm.analyze([ev])
        self.assertEqual((a.findings[0].category, a.findings[0].severity), ("Attack signature", "HIGH"))

    def test_custom_threshold(self):
        a = lm.analyze([fail("10.0.0.15", "x", i * 100) for i in range(3)], lm.Config(threshold=3))
        self.assertEqual(a.stats["10.0.0.15"].classification, "BRUTE-FORCE")


class TestEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.paths = gen.generate(cls.dir.name)
        events, meta = [], {"files": [], "lines": 0, "ignored": 0, "malformed": 0}
        for src, name in (("auth", "auth.log"), ("access", "access.log")):
            r = lm.parse_file(cls.paths[name], src, 2026)
            events += r.events
            for k in ("lines", "ignored", "malformed"):
                meta[k] += getattr(r, k)
        cls.events, cls.meta = events, meta
        cls.a = lm.analyze(events, meta=meta)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def test_sample_data_is_synthetic_only(self):
        self.assertEqual(lm.public_ips(self.events), [])

    def test_expected_tallies(self):
        s = self.a.stats
        self.assertEqual(s["203.0.113.45"].failed, 60)
        self.assertEqual(s["198.51.100.23"].failed, 40)
        self.assertEqual(s["203.0.113.99"].failed, 25)
        self.assertEqual(s["192.0.2.88"].failed, 4)

    def test_routine_vs_bruteforce_classification(self):
        s = self.a.stats
        for ip in ("10.0.0.23", "10.0.0.31", "192.0.2.88"):
            self.assertEqual(s[ip].classification, "ROUTINE", ip)
        for ip in ("203.0.113.45", "198.51.100.23", "198.51.100.77", "203.0.113.99", "192.0.2.150"):
            self.assertEqual(s[ip].classification, "BRUTE-FORCE", ip)

    def test_compromise_found(self):
        crit = [f for f in self.a.findings if f.severity == "CRITICAL"]
        self.assertEqual([(f.ip, f.category) for f in crit], [("203.0.113.99", "Account compromise")])

    def test_signature_ips(self):
        ips = {f.ip for f in self.a.findings if f.category == "Attack signature"}
        self.assertEqual(ips, {"203.0.113.200", "203.0.113.201"})

    def test_noise_lines_handled(self):
        self.assertGreaterEqual(self.meta["malformed"], 1)
        self.assertGreater(self.meta["ignored"], 1)

    def test_reports_render(self):
        md = lm.render_markdown(self.a, generated="test")
        for heading in ("Executive summary", "Incident findings", "Brute-force attacks vs routine", "Recommended actions"):
            self.assertIn(heading, md)
        self.assertIn("203.0.113.45", md)
        data = json.loads(lm.render_json(self.a))
        self.assertEqual(data["summary"]["highest"], "CRITICAL")
        self.assertIn("SECURITY INCIDENT SUMMARY", lm.render_text(self.a))

    def test_cli_exit_codes_and_report_file(self):
        out = os.path.join(self.dir.name, "r", "report.md")
        code = lm.main(["analyze", "--auth", self.paths["auth.log"], "--access", self.paths["access.log"],
                        "--year", "2026", "--out", out, "--quiet"])
        self.assertEqual(code, 1)
        self.assertTrue(os.path.getsize(out) > 500)

    def test_cli_refuses_public_ips(self):
        path = os.path.join(self.dir.name, "real.log")
        with open(path, "w") as f:
            f.write("Dec  1 10:00:00 h sshd[1]: Failed password for root from 8.8.8.8 port 22 ssh2\n")
        self.assertEqual(lm.main(["analyze", "--auth", path, "--year", "2026", "--quiet"]), 2)

    def test_cli_errors(self):
        self.assertEqual(lm.main(["analyze", "--quiet"]), 2)
        self.assertEqual(lm.main(["analyze", "--auth", "/no/such/file", "--quiet"]), 2)

    def test_clean_logs_exit_zero(self):
        path = os.path.join(self.dir.name, "clean.log")
        with open(path, "w") as f:
            f.write("Dec  1 10:00:00 h sshd[1]: Accepted password for bob from 10.0.0.2 port 22 ssh2\n")
        self.assertEqual(lm.main(["analyze", "--auth", path, "--year", "2026", "--quiet"]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
