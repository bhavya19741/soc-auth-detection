"""Offline authentication event correlation for small JSONL exports."""

import argparse
import re
import gzip
import zlib
import sys
from contextlib import nullcontext
import json
from collections import OrderedDict, defaultdict, deque
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address


def valid_identity(value):
    return (isinstance(value, str) and bool(value) and value.isprintable()
            and value == value.strip())


def parse(event):
    user, source, status = (event[k] for k in ("user", "ip", "status"))
    if not valid_identity(user) or not isinstance(source, str):
        raise ValueError("missing account or source")
    if status not in ("failure", "success"):
        raise ValueError("unknown status")
    stamp = event["time"]
    if not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}"
        r"(?::[0-9]{2}(?:[.][0-9]{1,6})?)?(?:Z|[+-][0-9]{2}:?[0-5][0-9])", stamp
    ):
        raise ValueError("Invalid timestamp")
    when = datetime.fromisoformat(stamp)
    if when.tzinfo is None:
        raise ValueError("UTC offset required")
    if "%" in source:
        raise ValueError("Scoped addresses require interface context")
    address = ip_address(source)
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return when.astimezone(timezone.utc), (user, str(address)), status


def check_depth(value, depth=0):
    if isinstance(value, (list, dict)):
        if depth >= 64:
            raise ValueError("Excessive nesting")
        for child in value.values() if isinstance(value, dict) else value:
            check_depth(child, depth + 1)


def reject_constant(value):
    raise ValueError("Nonstandard JSON number")


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate field")
    return fields


def ordered_events(lines):
    events = []
    seen = {}
    tenant = None
    for number, line in enumerate(lines, 1):
        try:
            event = json.loads(line, object_pairs_hook=unique_fields, parse_constant=reject_constant)
            check_depth(event)
            row = parse(event)
            if "tenant_id" in event and not valid_identity(event["tenant_id"]):
                raise ValueError("invalid tenant")
            if number == 1:
                tenant = event.get("tenant_id")
            elif event.get("tenant_id") != tenant:
                raise ValueError("mixed tenants")
            if "event_id" in event:
                key = event["event_id"]
                if not valid_identity(key):
                    raise ValueError("invalid ID")
                if key in seen:
                    if seen[key] != row:
                        raise ValueError("conflicting ID")
                    continue
                seen[key] = row
            events.append(row)
        except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
            raise ValueError(f"invalid event on line {number}") from None

    if not events:
        raise ValueError("empty event export")
    return sorted(events, key=lambda row: row[0])


def detect_multi_account(lines, threshold=5, minutes=10):
    return distinct_events(lines, threshold, minutes, False)


def detect_multi_source(lines, threshold=5, minutes=10):
    return distinct_events(lines, threshold, minutes, True)


def distinct_failures(lines, threshold, minutes, by_user):
    return distinct_events(lines, threshold, minutes, by_user)


def detect_success_sources(lines, threshold=5, minutes=10):
    return distinct_events(lines, threshold, minutes, True, "success")


def distinct_events(lines, threshold, minutes, by_user, outcome="failure"):
    if threshold < 2 or minutes < 1:
        raise ValueError("distinct events need at least 2 identities and 1 minute")
    window = timedelta(minutes=minutes)
    sources = defaultdict(OrderedDict)
    for when, (account, ip), status in ordered_events(lines):
        if status != outcome:
            continue
        group, identity = (account, ip) if by_user else (ip, account)
        recent = sources[group]
        while recent and when - next(iter(recent.values())) > window:
            recent.popitem(last=False)
        previous = len(recent)
        recent[identity] = when
        recent.move_to_end(identity)
        if previous < threshold <= len(recent):
            yield {
                "rule": ("multi_source_successes" if outcome == "success" else
                         "multi_source_failures" if by_user else "multi_account_failures"),
                ("user" if by_user else "ip"): group,
                ("distinct_sources" if by_user else "distinct_accounts"): len(recent),
                "window_minutes": minutes,
                "trigger_time": when.isoformat(),
            }


def detect_distributed_login(lines, threshold=5, minutes=10):
    if threshold < 2 or minutes < 1:
        raise ValueError("Require at least two sources and one minute")
    window = timedelta(minutes=minutes)
    failures = defaultdict(OrderedDict)
    for when, (user, ip), status in ordered_events(lines):
        recent = failures[user]
        while recent and when - next(iter(recent.values())) > window:
            recent.popitem(last=False)
        if status == "failure":
            recent[ip] = when
            recent.move_to_end(ip)
            continue
        if len(recent) >= threshold:
            yield {"rule": "success_after_distributed_failures", "user": user,
                   "distinct_sources": len(recent), "success": when.isoformat(),
                   "success_from_failure_source": ip in recent}
        del failures[user]


def detect_burst(lines, threshold=5, minutes=10):
    return detect(lines, threshold, minutes, burst=True)


def detect(lines, threshold=5, minutes=10, *, burst=False):
    if threshold < 1 or minutes < 1:
        raise ValueError("threshold and minutes must be positive")
    window = timedelta(minutes=minutes)
    failures = defaultdict(deque)
    for when, key, status in ordered_events(lines):
        history = failures[key]
        while history and when - history[0] > window:
            history.popleft()
        if status == "failure":
            history.append(when)
            if burst and len(history) == threshold:
                yield {
                    "rule": "failure_burst", "user": key[0], "ip": key[1],
                    "failures": len(history), "first_failure": history[0].isoformat(),
                    "trigger_time": when.isoformat(),
                }
            continue
        if not burst and len(history) >= threshold:
            yield {
                "rule": "success_after_failures",
                "user": key[0],
                "ip": key[1],
                "failures": len(history),
                "first_failure": history[0].isoformat(),
                "success": when.isoformat(),
            }
        del failures[key]


def bounded_lines(source, limit=32 * 1024 * 1024):
    remaining = limit
    while True:
        row = source.readline(remaining + 1)
        if not row:
            return
        remaining -= len(row)
        if remaining < 0:
            raise ValueError("Uncompressed input exceeds size limit")
        yield row.decode("utf-8")


def require_ids(lines):
    for number, line in enumerate(lines, 1):
        try:
            event = json.loads(line, object_pairs_hook=unique_fields, parse_constant=reject_constant)
            if not isinstance(event, dict) or not valid_identity(event.get("event_id")):
                raise ValueError("missing ID")
        except (ValueError, RecursionError):
            raise ValueError(f"invalid event or missing ID on line {number}") from None
        yield line


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path")
    parser.add_argument("--rule", choices=("success-sources", "distributed-login", "login", "burst", "multi-account", "multi-source"), default="login")
    parser.add_argument("--threshold", type=int, default=5,
                        help="failure count or distinct account/source count")
    parser.add_argument("--minutes", type=int, default=10)
    parser.add_argument("--summary", action="store_true", help="Emit only the rule and alert count")
    parser.add_argument("--fail-on-alert", action="store_true", help="Exit 1 when alerts are present")
    parser.add_argument("--redact", action="store_true", help="Omit account and IP from alert rows")
    parser.add_argument("--require-ids", action="store_true", help="Require event_id on every row")
    args = parser.parse_args()
    rule = {"success-sources": detect_success_sources, "distributed-login": detect_distributed_login, "login": detect, "burst": detect_burst, "multi-account": detect_multi_account, "multi-source": detect_multi_source}[args.rule]
    try:
        opener = gzip.open if args.path.lower().endswith(".gz") else open
        stream = (nullcontext(sys.stdin.buffer) if args.path == "-" else
                  opener(args.path, "rb"))
        with stream as source:
            lines = bounded_lines(source)
            if args.require_ids:
                lines = require_ids(lines)
            alerts = rule(lines, args.threshold, args.minutes)
            count = 0
            for alert in alerts:
                count += 1
                if not args.summary:
                    if args.redact:
                        alert = {key: value for key, value in alert.items() if key not in ("ip", "user")}
                    print(json.dumps(alert))
            if args.summary:
                print(json.dumps({"rule": args.rule, "alerts": count}))
            return int(args.fail_on_alert and count > 0)
    except (EOFError, zlib.error):
        parser.error("Cannot read archive")
    except (ValueError, OSError, OverflowError) as error:
        parser.error("Cannot read input" if isinstance(error, (OSError, UnicodeError)) else str(error))


if __name__ == "__main__":
    sys.exit(main())
