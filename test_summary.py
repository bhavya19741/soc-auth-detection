import json
import subprocess
import sys
import unittest


class SummaryTests(unittest.TestCase):
    def test_only_aggregates(self):
        for threshold, count in [(5, 1), (6, 0)]:
            result = subprocess.run([sys.executable, "detect.py", "sample.jsonl",
                                     "--threshold", str(threshold), "--summary"],
                                    capture_output=True, check=True)
            self.assertEqual(json.loads(result.stdout), {"rule": "login", "alerts": count})

    def test_missing_path_is_private(self):
        result = subprocess.run([sys.executable, "detect.py", "private-example", "--summary"],
                                capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"private-example", result.stderr)

class ScopedSourceTests(unittest.TestCase):
    def test_interface_labels_are_not_sources(self):
        from detect import ordered_events
        event = {"time": "2026-01-01T00:00:00Z", "user": "demo",
                 "status": "failure", "ip": "fe80::1%eth0"}
        with self.assertRaisesRegex(ValueError, "line 1"):
            ordered_events([json.dumps(event)])

class ArchiveTests(unittest.TestCase):
    def test_complete_and_truncated_archive(self):
        import gzip
        from pathlib import Path
        from tempfile import TemporaryDirectory
        data = gzip.compress(Path("sample.jsonl").read_bytes())
        with TemporaryDirectory() as folder:
            path = Path(folder) / "events.jsonl.gz"
            for payload, code in [(data, 0), (data[:-4], 2)]:
                path.write_bytes(payload)
                run = subprocess.run([sys.executable, "detect.py", str(path), "--summary"],
                                     capture_output=True)
                self.assertEqual(run.returncode, code)
                if code:
                    self.assertEqual(run.stdout, b"")
                else:
                    self.assertEqual(json.loads(run.stdout)["alerts"], 1)

class TimestampTests(unittest.TestCase):
    def test_reject_lossy_times(self):
        from detect import ordered_events
        for time in ("10:00:00+01:60", "10:00:00.1234567Z", "10:00:00+01:00:01"):
            event = {"time": "2026-01-01T" + time, "user": "demo",
                     "ip": "192.0.2.2", "status": "failure"}
            with self.assertRaisesRegex(ValueError, "line 1"):
                ordered_events([json.dumps(event)])

class BurstTests(unittest.TestCase):
    def test_crossing_and_success_reset(self):
        from detect import detect_burst
        def row(minute, status="failure"):
            return json.dumps({"time": f"2026-01-01T10:{minute:02d}:00Z",
                               "ip": "192.0.2.1", "user": "demo", "status": status})
        lines = [row(0), row(1), row(2), row(3, "success"), row(4), row(5), row(20), row(21)]
        alerts = list(detect_burst(lines, 2, 10))
        self.assertEqual([a["trigger_time"][14:16] for a in alerts], ["01", "05", "21"])

    def test_sample_burst(self):
        run = subprocess.run([sys.executable, "detect.py", "sample.jsonl", "--rule", "burst"],
                             capture_output=True, check=True)
        self.assertEqual(json.loads(run.stdout)["trigger_time"], "2026-01-01T10:05:00+00:00")
