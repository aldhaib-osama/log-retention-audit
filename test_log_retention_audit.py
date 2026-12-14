import datetime
import json
import os
import tempfile
import unittest

from log_retention_audit import audit, load_log_groups, parse_timestamp

NOW = datetime.datetime(2026, 12, 14, tzinfo=datetime.timezone.utc)


def group(name, retention=30, kms="arn:aws:kms:eu-west-1:1:key/abc",
          tags=None, last=None):
    item = {"logGroupName": name}
    if retention is not None:
        item["retentionInDays"] = retention
    if kms is not None:
        item["kmsKeyId"] = kms
    if tags is not None:
        item["tags"] = tags
    if last is not None:
        item["lastEventTimestamp"] = last
    return item


def types(report, name=None):
    return [f["type"] for f in report["findings"]
            if name is None or f["log_group"] == name]


class ParsingTests(unittest.TestCase):
    def test_api_shape(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "g.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"logGroups": [group("a")]}, handle)
            self.assertEqual(len(load_log_groups(path)), 1)

    def test_bare_list(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "g.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump([group("a")], handle)
            self.assertEqual(len(load_log_groups(path)), 1)

    def test_missing_groups_raises(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "g.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"other": []}, handle)
            with self.assertRaises(ValueError):
                load_log_groups(path)

    def test_millisecond_timestamp(self):
        parsed = parse_timestamp(1765000000000)
        self.assertEqual(parsed.year, 2025)

    def test_iso_timestamp(self):
        parsed = parse_timestamp("2026-01-01T00:00:00Z")
        self.assertEqual(parsed.month, 1)

    def test_bad_timestamp(self):
        self.assertIsNone(parse_timestamp("not a date"))


class AuditTests(unittest.TestCase):
    def test_missing_retention_is_high(self):
        report = audit([group("a", retention=None)], now=NOW)
        self.assertIn("no-retention", types(report))
        high = [f for f in report["findings"] if f["type"] == "no-retention"]
        self.assertEqual(high[0]["severity"], "high")

    def test_retention_set_is_clean(self):
        report = audit([group("a", tags={"owner": "me"},
                              last=int(NOW.timestamp() * 1000))], now=NOW)
        self.assertEqual(report["findings"], [])

    def test_missing_kms_key_is_medium(self):
        report = audit([group("a", kms=None, tags={"owner": "me"},
                              last=int(NOW.timestamp() * 1000))], now=NOW)
        found = [f for f in report["findings"] if f["type"] == "no-kms-key"]
        self.assertEqual(found[0]["severity"], "medium")

    def test_untagged_is_low(self):
        report = audit([group("a", last=int(NOW.timestamp() * 1000))], now=NOW)
        found = [f for f in report["findings"] if f["type"] == "untagged"]
        self.assertEqual(found[0]["severity"], "low")

    def test_stale_group_flagged(self):
        old = int((NOW - datetime.timedelta(days=200)).timestamp() * 1000)
        report = audit([group("a", tags={"owner": "me"}, last=old)], now=NOW)
        self.assertIn("stale", types(report))

    def test_recent_group_not_stale(self):
        recent = int((NOW - datetime.timedelta(days=2)).timestamp() * 1000)
        report = audit([group("a", tags={"owner": "me"}, last=recent)], now=NOW)
        self.assertNotIn("stale", types(report))

    def test_missing_last_event_reported(self):
        report = audit([group("a", tags={"owner": "me"})], now=NOW)
        self.assertIn("no-events", types(report))

    def test_custom_stale_threshold(self):
        old = int((NOW - datetime.timedelta(days=20)).timestamp() * 1000)
        report = audit([group("a", tags={"owner": "me"}, last=old)],
                       now=NOW, stale_days=10)
        self.assertIn("stale", types(report))

    def test_counts_reviewed_groups(self):
        report = audit([group("a"), group("b")], now=NOW)
        self.assertEqual(report["log_groups_reviewed"], 2)

    def test_unnamed_group_still_reported(self):
        report = audit([{"retentionInDays": 7, "kmsKeyId": "k",
                         "tags": {"a": "b"},
                         "lastEventTimestamp": int(NOW.timestamp() * 1000)}],
                       now=NOW)
        self.assertEqual(report["findings"], [])


if __name__ == "__main__":
    unittest.main()
