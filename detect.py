"""Offline authentication event correlation for small JSONL exports."""

import argparse
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address


def parse(event):
    user, source, status = (event[k] for k in ("user", "ip", "status"))
    if not isinstance(user, str) or not user.strip() or not isinstance(source, str):
        raise ValueError("missing account or source")
    if status not in ("failure", "success"):
        raise ValueError("unknown status")
    when = datetime.fromisoformat(event["time"])
    if when.tzinfo is None:
        raise ValueError("UTC offset required")
    return when.astimezone(timezone.utc), (user, str(ip_address(source))), status


def detect(lines, threshold=5, minutes=10):
    if threshold < 1 or minutes < 1:
        raise ValueError("threshold and minutes must be positive")
    window = timedelta(minutes=minutes)
    events = []
    seen = {}
    for number, line in enumerate(lines, 1):
        try:
            event = json.loads(line)
            row = parse(event)
            if "event_id" in event:
                key = event["event_id"]
                if not isinstance(key, str) or not key.strip():
                    raise ValueError("invalid ID")
                if key in seen:
                    if seen[key] != row:
                        raise ValueError("conflicting ID")
                    continue
                seen[key] = row
            events.append(row)
        except (ValueError, KeyError, TypeError, OverflowError):
            raise ValueError(f"invalid event on line {number}") from None

    failures = defaultdict(deque)
    for when, key, status in sorted(events, key=lambda row: row[0]):
        history = failures[key]
        while history and when - history[0] > window:
            history.popleft()
        if status == "failure":
            history.append(when)
            continue
        if len(history) >= threshold:
            yield {
                "rule": "success_after_failures",
                "user": key[0],
                "ip": key[1],
                "failures": len(history),
                "first_failure": history[0].isoformat(),
                "success": when.isoformat(),
            }
        del failures[key]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path")
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--minutes", type=int, default=10)
    args = parser.parse_args()
    try:
        with open(args.path, encoding="utf-8") as source:
            for alert in detect(source, args.threshold, args.minutes):
                print(json.dumps(alert))
    except (ValueError, OSError, OverflowError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
