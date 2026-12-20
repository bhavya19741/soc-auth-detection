import json
import subprocess
import sys
import unittest
from pathlib import Path


class PipeTests(unittest.TestCase):
    def test_pipe_and_invalid_tail(self):
        sample = Path("sample.jsonl").read_bytes().rstrip()
        command = [sys.executable, "detect.py", "-", "--summary"]
        good = subprocess.run(command, input=sample, capture_output=True, check=True)
        self.assertEqual(json.loads(good.stdout)["alerts"], 1)
        bad = subprocess.run(command, input=sample + b"\n{}", capture_output=True)
        self.assertEqual(bad.returncode, 2)
        self.assertEqual(bad.stdout, b"")

    def test_monitor_exit_status(self):
        for options, expected in [([], 0), (["--fail-on-alert"], 1),
                                  (["--fail-on-alert", "--summary"], 1),
                                  (["--fail-on-alert", "--threshold", "6"], 0)]:
            result = subprocess.run([sys.executable, "detect.py", "sample.jsonl", *options],
                                    capture_output=True)
            self.assertEqual(result.returncode, expected)

    def test_empty_stream_never_reports_zero_alerts(self):
        for rule in ("login", "multi-source", "multi-account"):
            command = [sys.executable, "detect.py", "-", "--summary", "--rule", rule]
            result = subprocess.run(command, input=b"", capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")
