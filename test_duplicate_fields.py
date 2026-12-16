import unittest
from detect import ordered_events


class DuplicateFields(unittest.TestCase):
    def test_conflicting_status(self):
        line = ('{"time":"2026-01-01T10:00Z","user":"demo","ip":"192.0.2.1",'
                '"status":"failure","status":"success"}')
        with self.assertRaisesRegex(ValueError, "^invalid event on line 1$"):
            ordered_events([line])
