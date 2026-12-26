# Authentication triage from JSONL

Which accounts logged in after repeated failures from the same address? The default rule emits one JSON alert per qualifying login. A second rule highlights a source failing across several accounts, even without a successful login. It uses the standard library and synthetic data.

## Reproduce the investigation

Run from the repository root with Python 3.12 or newer.

```sh
python detect.py sample.jsonl
python detect.py sample.jsonl --threshold 6 --minutes 10
python -m unittest discover -v
```

The first run flags one login for `demo` from `192.0.2.7` at 10:06 UTC. Five failures count. One belongs to a different account and is excluded. The next login has no intervening failures. Raising the threshold to six produces no output.

## Investigate failures across accounts

```sh
python detect.py multi_account.jsonl --rule multi-account --threshold 3 --minutes 5
```

At 10:05 UTC, `192.0.2.10` reaches three distinct accounts with failed logins. Alice's retry refreshes her timestamp and the guest success is ignored. The fourth account at 10:06 produces no additional alert.

This rule counts distinct case-sensitive account names per source in an inclusive rolling window. It emits an alert only when the count rises from below the threshold. Successes do not reset this rule. Defaults are five accounts in ten minutes. The minimum threshold is two.

A shared office gateway or a misconfigured identity client can produce this pattern. Compare source ownership, applications and authentication error codes before escalating. No password values are collected, so this rule cannot establish that one password was reused.

## Login rule and shared input

Each line needs an ISO timestamp with offset, an account, an IP address and a status of `failure` or `success`.

```json
{"time":"2026-01-01T10:00:00Z","user":"demo","ip":"192.0.2.7","status":"failure"}
```

Events are sorted by UTC time, preserving input order for ties. The rolling window includes failures exactly ten minutes before the login. Each success resets its account and IP pair. Malformed records stop the run with a line number and exit code 2. By default a valid run exits 0. Add `--fail-on-alert` to return 1 when at least one alert is emitted, including in summary mode. Input errors still return 2.

## Analyst review

Check device identity, MFA outcome and subsequent account changes. Compare with prior sign-ins and confirm unexpected activity through a trusted channel before escalating. A stale saved password or a shared proxy can explain the sequence.

Use one authentication realm per export. Duplicate records without IDs can inflate counts, and the login rule only correlates within one IP. The batch sort keeps the entire export in memory. Keep real logs and alert output outside the repository because both contain account identifiers.

## Replayed events

If the source supplies a stable unique identifier, include it as a nonempty string in `event_id`. Repeated IDs with identical normalized time, user, IP and status count once. A conflicting ID stops processing before any alerts are printed. Keep IDs unique across the export. Without an ID, identical timestamps can represent separate attempts and both count.

All rules group IPv4-mapped IPv6 addresses such as `::ffff:192.0.2.1` with `192.0.2.1`. Native IPv6 addresses remain separate. Duplicate JSON keys invalidate the event.

## Share counts without identifiers

Run `python detect.py sample.jsonl --summary` to get `{"rule": "login", "alerts": 1}`. All rules support this option. It omits timestamps, account names and IP addresses. Counts represent alerts, so one source can contribute more than once.

## Read from standard input

In a POSIX shell, run `python detect.py - --summary < sample.jsonl`. The detector validates the full batch before emitting alerts and still sorts in memory. Use a bounded export. An invalid final record cancels the entire batch.

## One account, several sources

Run `python detect.py multi_source.jsonl --rule multi-source --threshold 3 --minutes 2`. The sample produces one alert at 10:03 UTC. The second failure from the first IP refreshes its timestamp. At the inclusive two-minute boundary, three distinct IPs remain.

Only failures count. A success does not clear this window. Check roaming devices and proxy changes before escalating. Use `--summary` to omit account names.

An empty export exits 2 without emitting a summary. Check the upstream log collector before interpreting a missing result as zero alerts.

Records allow up to 64 nested containers including the root object. Nonstandard NaN and Infinity literals invalidate the batch, including in optional fields.

Scoped IPv6 sources such as `fe80::1%eth0` are rejected. Interface labels are local to each host. Correlate those events with host context before exporting them.

Run `python detect.py events.jsonl.gz --summary` for a small trusted gzip export. Events are sorted in memory, so size the input by its uncompressed contents. Truncated archives exit 2 without a partial summary.

Use `YYYY-MM-DDTHH:MM:SS` with `Z` or a numeric offset such as `+05:30`. Fractional seconds support up to six digits. Convert higher precision explicitly to avoid silently changing event order.

Run `python detect.py sample.jsonl --rule burst` to flag five failures for the same account and source at 10:05 UTC, before the login. A success resets the pair. Further failures alert only after the rolling count drops below the threshold and crosses it again.

Piped events use the same UTF-8 encoding as files. This keeps non-ASCII account names consistent across machines. Invalid UTF-8 stops the run before alerts are emitted.

Accounts and event IDs must be printable and free of surrounding whitespace. Internal spaces and case are preserved. Resolve ambiguous identifiers at export time to avoid splitting one account into multiple groups.

The CLI accepts up to 32 MiB of uncompressed UTF-8 JSONL, including line endings, from files, gzip or stdin. Larger inputs exit 2 before any alerts. Sorting still needs additional memory. Splitting an export can miss activity across the boundary.

Use `--rule distributed-login --threshold 2` to flag a login after failures for that account from at least two different IPs within the window. Each success resets the account. The alert indicates whether the successful source also failed. Shared accounts can produce benign matches.

Run `python detect.py sample.jsonl --redact` for a timeline without `user` and `ip` fields. Timestamps and counts remain visible and can still identify incidents. Use `--summary` for counts only.

Analyze one tenant per export. If `tenant_id` is supplied it must be the same nonempty printable string on every row. Mixed or partly labeled exports stop before correlation. Without this field the detector assumes one identity namespace.

Use `--rule success-sources --threshold 2 --minutes 10` to flag one account signing in successfully from two distinct IPs within ten minutes. Repeated logins refresh the same source. VPNs and mobile networks can also cause this pattern. Check session context before escalating.

Use `--require-ids` for exports that guarantee stable event IDs. An unlabeled row then stops the run with exit 2. Exact replays still count once. Do not generate new IDs for duplicate deliveries.
