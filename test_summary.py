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
