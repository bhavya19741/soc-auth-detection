import json
import unittest
from detect import detect, detect_multi_account


def row(ip, user="demo", status="failure"):
    return json.dumps(dict(time="2026-01-01T10:00Z", ip=ip, user=user, status=status))


class AddressIdentity(unittest.TestCase):
    def test_mixed_login(self):
        rows = [row("::ffff:c000:201"), row("192.0.2.1", status="success")]
        self.assertEqual(list(detect(rows, 1))[0]["ip"], "192.0.2.1")

    def test_distinct_accounts(self):
        rows = [row("192.0.2.1"), row("::ffff:192.0.2.1", "other")]
        self.assertEqual(len(list(detect_multi_account(rows, 2))), 1)

    def test_native_ipv6_stays_separate(self):
        rows = [row("192.0.2.1"), row("2001:db8::1", "other")]
        self.assertEqual(list(detect_multi_account(rows, 2)), [])
