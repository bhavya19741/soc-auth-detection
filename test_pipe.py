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

    def test_uncompressed_budget(self):
        import gzip
        from io import BytesIO
        from detect import bounded_lines
        payload = b"a\n" + b"x" * 80
        for size in (len(payload), len(payload) - 1):
            with gzip.GzipFile(fileobj=BytesIO(gzip.compress(payload)), mode="rb") as source:
                if size == len(payload):
                    self.assertEqual(list(bounded_lines(source, size)), ["a\n", "x" * 80])
                else:
                    with self.assertRaisesRegex(ValueError, "size limit"):
                        list(bounded_lines(source, size))

    def test_redacted_timeline(self):
        for rule in ("login", "burst"):
            result = subprocess.run([sys.executable, "detect.py", "sample.jsonl",
                                     "--redact", "--rule", rule, "--fail-on-alert"],
                                    capture_output=True)
            self.assertEqual(result.returncode, 1)
            alert = json.loads(result.stdout)
            self.assertNotIn("user", alert)
            self.assertNotIn("ip", alert)
            self.assertEqual(alert["failures"], 5)
            self.assertTrue("success" in alert or "trigger_time" in alert)

    def test_strict_replay_coverage(self):
        event = json.loads(Path("sample.jsonl").read_text().splitlines()[0])
        command = [sys.executable, "detect.py", "-", "--rule", "burst", "--threshold", "2",
                   "--require-ids", "--summary"]
        row = json.dumps(event | {"event_id": "example-1"}) + "\n"
        replay = subprocess.run(command, text=True, input=row * 2, capture_output=True, check=True)
        self.assertEqual(json.loads(replay.stdout)["alerts"], 0)
        mixed = subprocess.run(command, text=True, input=row + json.dumps(event), capture_output=True)
        self.assertEqual((mixed.returncode, mixed.stdout), (2, ""))
        self.assertIn("line 2", mixed.stderr)
