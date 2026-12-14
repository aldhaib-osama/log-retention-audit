"""Offline review of CloudWatch log group settings.

Reads a JSON export of log groups (the shape `aws logs describe-log-groups`
returns) and reports the settings that usually cost money or hide data:
groups that never expire, groups with no KMS key, groups with no tags, and
groups that have not received an event in a long time.

It never calls AWS; it reads a file you give it. This is an educational
review aid, not a compliance check.
"""
import argparse
import datetime
import json
import sys

HIGH = "high"
MEDIUM = "medium"
LOW = "low"

STALE_DAYS = 90


def load_log_groups(path):
    """Load log groups from a bare list or the API-shaped document."""
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    groups = document.get("logGroups") if isinstance(document, dict) else document
    if not isinstance(groups, list):
        raise ValueError("%s: no log groups found" % path)
    return groups


def parse_timestamp(value):
    """Parse a millisecond epoch or ISO timestamp, returning None on failure."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return datetime.datetime.fromtimestamp(value / 1000.0, datetime.timezone.utc)
    text = str(value)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed


def audit(groups, now=None, stale_days=STALE_DAYS):
    """Return findings for a list of log group descriptions."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    findings = []
    for group in groups:
        name = group.get("logGroupName") or "unnamed"
        if not group.get("retentionInDays"):
            findings.append({
                "type": "no-retention",
                "severity": HIGH,
                "log_group": name,
                "detail": "no retention set, so events never expire",
            })
        if not group.get("kmsKeyId"):
            findings.append({
                "type": "no-kms-key",
                "severity": MEDIUM,
                "log_group": name,
                "detail": "not encrypted with a customer managed key",
            })
        if not group.get("tags"):
            findings.append({
                "type": "untagged",
                "severity": LOW,
                "log_group": name,
                "detail": "no tags, so ownership and cost are unattributed",
            })
        last_event = parse_timestamp(group.get("lastEventTimestamp"))
        if last_event is None:
            findings.append({
                "type": "no-events",
                "severity": LOW,
                "log_group": name,
                "detail": "no recorded event timestamp",
            })
        elif (now - last_event).days >= stale_days:
            findings.append({
                "type": "stale",
                "severity": MEDIUM,
                "log_group": name,
                "detail": "no events for %d days" % (now - last_event).days,
            })
    return {
        "log_groups_reviewed": len(groups),
        "findings": findings,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="log groups JSON export")
    parser.add_argument("--stale-days", type=int, default=STALE_DAYS,
                        help="days without events before a group counts as stale")
    args = parser.parse_args(argv)
    try:
        groups = load_log_groups(args.path)
    except (OSError, ValueError) as error:
        sys.stderr.write("error: %s\n" % error)
        return 2
    report = audit(groups, stale_days=args.stale_days)
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 1 if any(f["severity"] == HIGH for f in report["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
