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
