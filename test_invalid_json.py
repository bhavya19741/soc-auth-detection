import unittest
from detect import ordered_events


class InvalidRecords(unittest.TestCase):
    def test_invalid_extra_field(self):
        for value in ("NaN", "Infinity", "-Infinity", "[" * 3000 + "]" * 3000):
            line = ('{"time":"2026-01-01T10:00Z","user":"private","ip":"192.0.2.1",'
                    '"status":"failure","extra":' + value + '}')
            with self.assertRaisesRegex(ValueError, "^invalid event on line 1$"):
                ordered_events([line])
