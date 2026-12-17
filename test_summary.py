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
