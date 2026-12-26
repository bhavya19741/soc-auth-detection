import json
import unittest
from pathlib import Path

from detect import detect


def event(minute, status="failure", user="demo", ip="192.0.2.7"):
    return json.dumps(dict(time=f"2026-01-01T10:{minute:02}:00Z", user=user,
                           ip=ip, status=status))


class DetectionTests(unittest.TestCase):
    def test_replayed_failure(self):
        failure = json.dumps(dict(json.loads(event(0)), event_id="a"))
        rows = [failure, failure, event(2, "success")]
        self.assertEqual(list(detect(rows, 2)), [])

    def test_distinct_ids_same_timestamp(self):
        rows = [json.dumps(dict(json.loads(event(0)), event_id=k)) for k in "ab"]
        self.assertEqual(len(list(detect(rows + [event(2, "success")], 2))), 1)

    def test_conflict_reports_line_only(self):
        rows = [json.dumps(dict(json.loads(event(i)), event_id="private")) for i in range(2)]
        with self.assertRaisesRegex(ValueError, "^invalid event on line 2$"):
            list(detect(rows))

    def test_sample_out_of_order_and_reset(self):
        rows = Path(__file__).with_name("sample.jsonl").read_text().splitlines()
        alerts = list(detect(reversed(rows)))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failures"], 5)
        self.assertEqual(alerts[0]["success"], "2026-01-01T10:06:00+00:00")

    def test_inclusive_window(self):
        for minute, expected in [(10, 1), (11, 0)]:
            rows = [event(0), event(minute, "success")]
            self.assertEqual(len(list(detect(rows, 1))), expected)

    def test_account_and_ip_isolation(self):
        rows = [event(0), event(1, user="dev"), event(2, ip="192.0.2.9"),
                event(3, "success")]
        self.assertEqual(list(detect(rows, 2)), [])

    def test_success_even_below_threshold_clears_history(self):
        rows = [event(0), event(1, "success"), event(2), event(3, "success")]
        self.assertEqual(list(detect(rows, 2)), [])

    def test_bad_input_stops_before_output(self):
        for bad in ["{", "{}", event(0, ip="invalid"), event(0, "unknown"),
                    event(0).replace("Z", "")]:
            with self.assertRaisesRegex(ValueError, "line 3"):
                next(detect([event(0), event(1, "success"), bad], 1))

    def test_invalid_settings(self):
        with self.assertRaises(ValueError):
            list(detect([], threshold=0))

class IdentityTests(unittest.TestCase):
    def test_ambiguous_fields(self):
        for field in ("user", "event_id"):
            for value in (" demo", "demo ", "de\u200bmo", "de\nmo"):
                row = json.loads(event(0))
                row[field] = value
                with self.assertRaisesRegex(ValueError, "line 1"):
                    list(detect([json.dumps(row)]))

    def test_internal_space_is_preserved(self):
        rows = [event(0, user="Demo User"), event(1, "success", user="Demo User")]
        self.assertEqual(list(detect(rows, 1))[0]["user"], "Demo User")

class DistributedLoginTests(unittest.TestCase):
    def test_distinct_sources_expiry_and_reset(self):
        from detect import detect_distributed_login
        rows = [event(0), event(1), event(2, ip="192.0.2.8"),
                event(3, "success", ip="192.0.2.9"), event(4, "success")]
        alerts = list(detect_distributed_login(rows, 2, 2))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["distinct_sources"], 2)
        self.assertFalse(alerts[0]["success_from_failure_source"])
        self.assertEqual(list(detect_distributed_login(rows, 2, 1)), [])

class TenantBoundaryTests(unittest.TestCase):
    def test_tenant_mismatch_never_links_login(self):
        first = json.loads(event(0))
        last = json.loads(event(1, "success"))
        first["tenant_id"] = "lab-a"
        for extra in ({}, {"tenant_id": "lab-b"}, {"tenant_id": None}):
            with self.assertRaisesRegex(ValueError, "line 2"):
                list(detect([json.dumps(first), json.dumps(last | extra)], 1))
        last["tenant_id"] = "lab-a"
        self.assertEqual(len(list(detect([json.dumps(first), json.dumps(last)], 1))), 1)

class SuccessSourceTests(unittest.TestCase):
    def test_distinct_successes_and_window(self):
        from detect import detect_success_sources
        rows = [event(0, "success"), event(1, "success"), event(2, ip="192.0.2.9"),
                event(3, "success", ip="192.0.2.8"), event(4, "success", ip="192.0.2.9")]
        alerts = list(detect_success_sources(rows, 2, 2))
        self.assertEqual([row["trigger_time"][14:16] for row in alerts], ["03", "04"])
        self.assertEqual(len(list(detect_success_sources(rows, 2, 3))), 1)
        self.assertEqual(alerts[0]["rule"], "multi_source_successes")
        self.assertEqual(alerts[0]["distinct_sources"], 2)
