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
