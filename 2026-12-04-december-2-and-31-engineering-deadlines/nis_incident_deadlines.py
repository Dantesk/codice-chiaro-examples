#!/usr/bin/env python3
"""
nis_incident_deadlines.py - Compute NIS incident notification deadlines.

Timeline (NIS2 Directive art. 23, as transposed in Italy):
  - early warning (pre-notification): within 24 hours of becoming aware
    of a significant incident
  - incident notification: within 72 hours of becoming aware
  - final report: no later than one month after the incident notification

The 24h and 72h deadlines are computed in UTC (elapsed time), so they stay
correct when the interval crosses a daylight saving time change.

This tool is a planning aid for runbooks and tabletop exercises. Always check
the current guidance published by your national authority (in Italy: ACN /
CSIRT Italia) for the authoritative procedure.

Requirements:
  - Python 3.9 or later (zoneinfo). The __future__ import below keeps
    the 'datetime | None' annotation working on Python 3.9.
  - Linux and macOS: no extra dependencies (system time zone data is used).
  - Windows: there is no system IANA time zone database, so install it with
    'pip install tzdata', otherwise ZoneInfo('Europe/Rome') raises
    ZoneInfoNotFoundError.
  - Timestamps with a trailing 'Z' (e.g. 2027-01-15T09:30Z) are accepted
    only on Python 3.11+; on older versions use '+00:00' instead.

Usage:
  python3 nis_incident_deadlines.py --aware 2027-01-15T09:30 --tz Europe/Rome
  python3 nis_incident_deadlines.py --aware 2027-01-15T09:30 \
      --notified 2027-01-17T16:00 --tz Europe/Rome --json
"""

from __future__ import annotations

import argparse
import calendar
import json
import sys
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def add_one_month(dt: datetime) -> datetime:
    """Add one calendar month, clamping the day to the end of the target month."""
    year = dt.year + (dt.month // 12)
    month = dt.month % 12 + 1
    day = min(dt.day, calendar.monthrange(year, month)[1])
    return dt.replace(year=year, month=month, day=day)


def add_hours(dt: datetime, hours: int, tz: ZoneInfo) -> datetime:
    """Add elapsed hours in UTC, then convert back to the local time zone."""
    dt_utc = dt.astimezone(timezone.utc)
    return (dt_utc + timedelta(hours=hours)).astimezone(tz)


def parse_local(value: str, tz: ZoneInfo) -> datetime:
    dt = datetime.fromisoformat(value)
    return dt.replace(tzinfo=tz) if dt.tzinfo is None else dt.astimezone(tz)


def compute_deadlines(aware: datetime, notified: datetime | None, tz: ZoneInfo) -> dict:
    early_warning = add_hours(aware, 24, tz)
    notification = add_hours(aware, 72, tz)
    # The final report is due one month after the notification is actually sent.
    # If not sent yet, this is the latest possible due date: notifying earlier
    # moves the final report deadline earlier too (recompute with --notified).
    final_basis = notified if notified else notification
    final_report = add_one_month(final_basis)
    return {
        "aware_at": aware,
        "early_warning_due": early_warning,
        "notification_due": notification,
        "final_report_due": final_report,
        "final_report_basis": (
            "actual notification" if notified
            else "72h deadline (latest possible date; recompute with --notified)"
        ),
    }


def format_remaining(due: datetime, now: datetime) -> str:
    # Compare in UTC so that DST offsets are taken into account.
    delta = due.astimezone(timezone.utc) - now.astimezone(timezone.utc)
    if delta.total_seconds() < 0:
        return "OVERDUE"
    hours, remainder = divmod(int(delta.total_seconds()), 3600)
    return f"{hours}h {remainder // 60}m left"


def main() -> int:
    parser = argparse.ArgumentParser(description="NIS incident notification deadline calculator")
    parser.add_argument("--aware", required=True,
                        help="When the team became aware of the significant incident (ISO 8601)")
    parser.add_argument("--notified",
                        help="When the incident notification was actually sent (ISO 8601, optional)")
    parser.add_argument("--tz", default="Europe/Rome", help="IANA time zone (default: Europe/Rome)")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    args = parser.parse_args()

    try:
        tz = ZoneInfo(args.tz)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        # ZoneInfoNotFoundError: unknown key or no time zone data available
        # (typical on Windows without the 'tzdata' package); ValueError:
        # malformed key (e.g. absolute paths or '..'); OSError: key pointing
        # to a directory such as 'Europe' on some platforms.
        print(f"Unknown or invalid time zone: {args.tz}", file=sys.stderr)
        if sys.platform.startswith("win"):
            print("On Windows, install time zone data with: pip install tzdata",
                  file=sys.stderr)
        return 2

    try:
        aware = parse_local(args.aware, tz)
        notified = parse_local(args.notified, tz) if args.notified else None
    except ValueError as exc:
        print(f"Invalid date: {exc}", file=sys.stderr)
        return 2

    if notified and notified.astimezone(timezone.utc) < aware.astimezone(timezone.utc):
        print("The notification time cannot be earlier than the awareness time.", file=sys.stderr)
        return 2

    deadlines = compute_deadlines(aware, notified, tz)

    if args.json:
        print(json.dumps(
            {k: v.isoformat() if isinstance(v, datetime) else v for k, v in deadlines.items()},
            indent=2,
        ))
        return 0

    now = datetime.now(timezone.utc)
    fmt = "%Y-%m-%d %H:%M %Z"
    print(f"Became aware:        {deadlines['aware_at'].strftime(fmt)}")
    for key, label in (("early_warning_due", "Early warning (24h)"),
                       ("notification_due", "Notification (72h) "),
                       ("final_report_due", "Final report (1 mo.)")):
        due = deadlines[key]
        print(f"{label}: {due.strftime(fmt)}  [{format_remaining(due, now)}]")
    print(f"Final report computed from: {deadlines['final_report_basis']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
