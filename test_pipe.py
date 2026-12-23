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

    def test_locale_does_not_change_identity(self):
        import os
        event = {"time": "2026-01-01T10:00:00Z", "user": "René",
                 "ip": "192.0.2.1", "status": "failure"}
        data = json.dumps(event, ensure_ascii=False).encode()
        command = [sys.executable, "detect.py", "-", "--rule", "burst", "--threshold", "1"]
        env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
        result = subprocess.run(command, input=data, env=env, capture_output=True, check=True)
        self.assertEqual(json.loads(result.stdout)["user"], event["user"])
        bad = subprocess.run(command, input=data.replace(b"\xc3\xa9", b"\xff"),
                             env=env, capture_output=True)
        self.assertEqual((bad.returncode, bad.stdout), (2, b""))
