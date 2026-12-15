import json
from pathlib import Path
import unittest

from detect import detect_multi_account


def row(minute, user, ip="192.0.2.10", status="failure"):
    return json.dumps({"time": f"2026-01-01T10:{minute:02d}:00Z",
                       "user": user, "ip": ip, "status": status})


class MultiAccountTests(unittest.TestCase):
    def test_sample_reversed_crosses_once(self):
        lines = Path(__file__).with_name("multi_account.jsonl").read_text().splitlines()
        self.assertEqual(list(detect_multi_account(reversed(lines), 3, 5)), [{
            "rule": "multi_account_failures", "ip": "192.0.2.10",
            "distinct_accounts": 3, "window_minutes": 5,
            "trigger_time": "2026-01-01T10:05:00+00:00",
        }])

    def test_account_and_source_isolation(self):
        lines = [row(0, "one"), row(1, "one"), row(2, "two", "192.0.2.11"),
                 row(3, "three", status="success")]
        self.assertEqual(list(detect_multi_account(lines, 2)), [])

    def test_recent_retry_refreshes_window_membership(self):
        lines = [row(0, "a"), row(2, "b"), row(4, "a"), row(9, "c")]
        self.assertEqual(len(list(detect_multi_account(lines, 2, 5))), 2)
        self.assertEqual(list(detect_multi_account(lines, 3, 5)), [])

    def test_rearms_after_expiry(self):
        lines = [row(0, "a"), row(1, "b"), row(2, "c"), row(20, "d"), row(21, "e")]
        alerts = list(detect_multi_account(lines, 2, 5))
        self.assertEqual([a["trigger_time"][11:16] for a in alerts], ["10:01", "10:21"])

    def test_conflicting_id_stops_report(self):
        lines = [json.dumps(dict(json.loads(row(0, user)), event_id="same"))
                 for user in ("a", "b")]
        with self.assertRaisesRegex(ValueError, "line 2"):
            list(detect_multi_account(lines, 2))

    def test_single_account_threshold_rejected(self):
        with self.assertRaises(ValueError):
            list(detect_multi_account([], 1))
