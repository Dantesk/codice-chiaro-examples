#!/usr/bin/env python3
"""
nis_incident_deadlines.py - Compute NIS incident notification deadlines.

Timeline (NIS2 Directive art. 23, as transposed in Italy):
  - early warning (pre-notification): within 24 hours of becoming aware
    of a significant incident
  - incident notification: within 72 hours of becoming aware
  - final report: no later than one month after the incident notification

This tool is a planning aid for runbooks and tabletop exercises. Always check
the current guidance published by your national authority (in Italy: ACN /
CSIRT Italia) for the authoritative procedure.

Usage:
  python3 nis_incident_deadlines.py --aware 2027-01-15T09:30 --tz Europe/Rome
  python3 nis_incident_deadlines.py --aware 2027-01-15T09:30 \
      --notified 2027-01-17T16:00 --tz Europe/Rome --json
"""

import argparse
import calendar
import json
import sys
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def add_one_month(dt: datetime) -> datetime:
    """Add one calendar month, clamping the day to the end of the target month."""
    year = dt.year + (dt.month // 12)
    month = dt.month % 12 + 1
    day = min(dt.day, calendar.monthrange(year, month)[1])
    return dt.replace(year=year, month=month, day=day)


def parse_local(value: str, tz: ZoneInfo) -> datetime:
    dt = datetime.fromisoformat(value)
    return dt.replace(tzinfo=tz) if dt.tzinfo is None else dt.astimezone(tz)


def compute_deadlines(aware: datetime, notified: datetime | None) -> dict:
    early_warning = aware + timedelta(hours=24)
    notification = aware + timedelta(hours=72)
    # The final report is due one month after the notification is actually sent.
    # If it has not been sent yet, use the 72h deadline as the worst case.
    final_basis = notified if notified else notification
    final_report = add_one_month(final_basis)
    return {
        "aware_at": aware,
        "early_warning_due": early_warning,
        "notification_due": notification,
        "final_report_due": final_report,
        "final_report_basis": "actual notification" if notified else "72h deadline (worst case)",
    }


def format_remaining(due: datetime, now: datetime) -> str:
    delta = due - now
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
    except ZoneInfoNotFoundError:
        print(f"Unknown time zone: {args.tz}", file=sys.stderr)
        return 2

    try:
        aware = parse_local(args.aware, tz)
        notified = parse_local(args.notified, tz) if args.notified else None
    except ValueError as exc:
        print(f"Invalid date: {exc}", file=sys.stderr)
        return 2

    if notified and notified < aware:
        print("The notification time cannot be earlier than the awareness time.", file=sys.stderr)
        return 2

    deadlines = compute_deadlines(aware, notified)

    if args.json:
        print(json.dumps(
            {k: v.isoformat() if isinstance(v, datetime) else v for k, v in deadlines.items()},
            indent=2,
        ))
        return 0

    now = datetime.now(tz)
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
