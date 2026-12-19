import json
from pathlib import Path
import unittest
from detect import detect_multi_source


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.rows = Path("multi_source.jsonl").read_text().splitlines()

    def test_distinct_and_inclusive(self):
        alerts = list(detect_multi_source(reversed(self.rows), 3, 2))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["distinct_sources"], 3)
        self.assertEqual(alerts[0]["user"], "demo")
        self.assertNotIn("ip", alerts[0])

    def test_expiry(self):
        self.assertEqual(list(detect_multi_source(self.rows, 3, 1)), [])

    def test_isolation(self):
        for change in [{"user": "other"}, {"status": "success"}, {"ip": "::ffff:192.0.2.1"}]:
            rows = self.rows[:-1] + [json.dumps(json.loads(self.rows[-1]) | change)]
            self.assertEqual(list(detect_multi_source(rows, 3)), [])
