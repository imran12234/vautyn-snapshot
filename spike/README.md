# Vautyn integration spike

This spike tests one assumption before any product work: an STS
`SourceIdentity` set at `AssumeRole` survives into the CloudTrail event for a
later IAM call, including when that call is denied.

It does not implement correlation, storage, or UI. It only emits a denied
`AttachRolePolicy` under a known session ID, then looks the event up in
CloudTrail.

## Result (2026-08-25)

The assumption was confirmed across three runs: `sourceIdentity` was present
and matched the spike session ID, `errorCode` was `AccessDenied`, and
`eventTime` was usable in all three.

| Run | Polling | Latency (T3 − T2) |
| --- | --- | --- |
| 1 | coarse | ≤ 4m 09s (upper bound only) |
| 2 | 30s | 2m 02s – 2m 32s |
| 3 | 15s | 2m 04s – 2m 20s |

Clock offset (T2 − T1) was sub-second in all runs, below CloudTrail's 1s
`eventTime` granularity.

Derived constants: `CLOCK_SKEW_TOLERANCE = 5s`, `CORRELATION_WINDOW = 15m`,
SQS visibility timeout 60s, retry span >= 15m.

These timings are from `cloudtrail:LookupEvents`, not EventBridge. EventBridge
is a different path and is the one the pipeline depends on; it will be
measured separately in Sprint 3.

## What it proves

1. `sts.assume_role(..., SourceIdentity=session_id)` is accepted.
2. A follow-on IAM API call made with the temporary credentials is logged in
   CloudTrail (IAM is global; events appear in `us-east-1`).
3. `userIdentity.sessionContext.sourceIdentity` on that event equals the
   session ID we passed, even when the call returns `AccessDenied`.

## Exit criteria

The assumption holds when `fetch_event.py` finds an `AttachRolePolicy` event
where:

- `sourceIdentity` is present and equals the spike `session_id`
- `errorCode` is `AccessDenied` (the probe must not succeed)
- `eventTime` (T2) is a usable timestamp

If `attach_role_policy` succeeds, the agent role is over-permissioned and the
spike is invalid even if `sourceIdentity` appears.

## Timestamps

| Label | Meaning |
| --- | --- |
| T1 | UTC time immediately before `AttachRolePolicy` (recorded by `spike.py`) |
| T2 | CloudTrail `eventTime` for the matching `AttachRolePolicy` event |
| T3 | Local UTC time when `fetch_event.py` retrieved the event |

- **T2 − T1** is clock offset between this host and CloudTrail event time
  (plus any delay before the API call itself).
- **T3 − T2** *bounds* CloudTrail delivery latency rather than measuring it:
  a single lookup only proves the event arrived before you asked, not when
  it arrived. Polling at a fixed interval is required for a real value.

## Run

Requires `boto3` and credentials that can assume `ROLE_ARN` and call
`cloudtrail:LookupEvents` in `us-east-1`. Do not put account IDs, ARNs, or
keys in source.

```bash
pip install boto3
export ROLE_ARN=arn:aws:iam::ACCOUNT_ID:role/YOUR_AGENT_ROLE
export TARGET_ROLE=your-throwaway-target-role   # optional; default vautyn-spike-target
# export SESSION_ID=...   # optional; generated if omitted (2-64, [A-Za-z0-9=,.\@-])

python spike/spike.py
python spike/fetch_event.py   # re-run until the event appears
```

`TARGET_ROLE` should be a throwaway role the assumed session is **not**
allowed to attach policies to. The probe uses the AWS-managed
`ReadOnlyAccess` policy ARN (`arn:aws:iam::aws:policy/...`), not a customer
account ARN.

Results land in `spike/results/` (gitignored). Raw CloudTrail events contain
account IDs and principal IDs and must never be committed.
