# log-retention-audit

Offline review of CloudWatch log group settings.

You give it the JSON that `aws logs describe-log-groups` returns (a bare list, or the `logGroups` key). It reports the settings that usually cost money or hide data: groups with no retention, groups without a customer managed KMS key, untagged groups, and groups that have not received an event in a long time.

## What it is

- An offline educational reviewer. It reads one JSON file and prints findings.
- A quick way to see which log groups are growing without a limit, before the bill explains it for you.

## What it is NOT

- Not a compliance check. Retention requirements depend on your data, your regulators and your incident-response needs.
- Not a cost calculator. It flags the pattern, it does not price it.
- It never calls AWS; it reads a file you give it.

## Usage

```
python log_retention_audit.py log-groups-sample.json
python log_retention_audit.py log-groups-sample.json --stale-days 30
```

`log-groups-sample.json` is fictional and deliberately mixed: one healthy group, one with no retention and no key, one stale for years. Exit code is 1 when any high-severity finding exists, 0 otherwise.

## Why retention matters

A log group with no retention keeps every event forever. That is a growing bill, and it is also data you are holding without a reason, which is a liability long before it is an incident. The other direction has its own risk: 30 days looks tidy until the question you need to answer is six weeks old.

The useful question is not "what is the longest retention we can afford", it is "what do we need to be able to answer, and for how long".

## Tests

```
python -m unittest -v
```

[VERIFY: run the tests yourself before citing the count in an interview.]

## Provenance

Initial code was AI-assisted. [TO FILL: Dahab's own review notes.]
