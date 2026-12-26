# Scanner and service-specific configuration: AWS Cloud collector

This page covers service-specific read behavior, caps, and opt-ins for
the finding services (`guardduty`, `securityhub`, `inspector2`),
delegated-administrator collection, Inspector v2 vulnerability posture
cycles, `ssm_host_inventory`, and bounded CloudTrail activity lookup.

See [Configuration reference](configuration.md) for the full live-mode
field table, time and size budgets, retry and throttling policy,
credentials, redaction, and environment variables, and
[config.example.yaml](../../config.example.yaml) for the full annotated
configuration shape.

## Delegated administrator accounts

A claim reads one account. By default, for GuardDuty, Security Hub, and
Inspector v2 that means the scope account's own findings, even when the
account is the delegated administrator and AWS would happily return
member-account findings through the same API. The opt-in at the end of
this section is the one exception.

The collector asks AWS for the claim account only (a Security Hub
`AwsAccountId` filter, a GuardDuty `accountId` criterion, an Inspector v2
`awsAccountId` filter). It also drops any finding whose account differs
from the claim account, and logs the counts (see
[operate](../guides/operate.md)). Caps and page budgets therefore count
the scope account's own findings only. A finding with no account of its
own falls back to the claim account. `scope_id` stays the claim scope.

What this means in practice:

- Inspector v2 vulnerability posture rows whose resource account differs
  from the claim account are dropped and counted, never re-attributed to
  the claim account. The count is `skipped_foreign_account_postures` on the
  per-service-region `skipped foreign-account findings` log record, next to
  `skipped_foreign_account`, the findings count.
- An Inspector v2 finding with no `awsAccountId` is judged by the account in
  its finding ARN, the same account it would be stamped with. The emission
  streams apply the same check, and a foreign finding seen by both the
  posture read and an emission stream counts once. A foreign finding with no
  finding ARN is dropped without being counted.
- The GuardDuty archived-findings count on the detector resource covers the
  claim account only, like the findings. It sends an `accountId` criterion to
  `GetFindingsStatistics`, which AWS documents only for `ListFindings`. If
  AWS rejects it with `BadRequestException`, the count is left out and a
  `loader_failed` warning with effect `guardduty-archived-statistics-rejected`
  is emitted. The collector never falls back to an unscoped count, and the
  findings are not affected.
- A member account's findings come only from that member's own
  activation. A member with no activation is not covered.
- `affected_resources` is unchanged: a finding in the claim account can
  still point at a resource that lives in another account.

### Opting in: `delegated_admin.enabled`

Setting `delegated_admin.enabled: true` on a claim whose account is
the delegated administrator for GuardDuty, Security Hub, or Inspector
v2 lets those three finding loaders — and only those — also emit
member-account `cloud_security_finding` rows. It is off by default,
and off means bit-for-bit the claim-account behavior above. AWS's own
delegated-administrator registration is the authorization: the
collector adds no IAM actions and no organization reads, and each
member finding keeps its own canonical 12-digit `account_id` (never
re-stamped with the claim account, never carrying a delegated-admin
marker). `scope_id` stays the claim scope, so core attributes the
finding to the member account and the contribution to this scope.
That needs an Eshu core reducer that admits delegated-admin findings
and explicitly lists this delegated-admin account ID in
`ESHU_AWS_DELEGATED_ADMIN_ACCOUNTS`. Enabling `delegated_admin.enabled`
in the collector alone has no end-to-end effect until the core reducer
sets `ESHU_AWS_DELEGATED_ADMIN_ACCOUNTS` to include the delegated-admin
account ID; otherwise core quarantines member findings visibly as
`input_invalid` on `account_id` (never silently dropped).

What changes when it is on:

- GuardDuty and Security Hub ask AWS for the claim account plus the
  allowlisted members server side (no account filter, so admission is
  client side, when the allowlist is empty — or, on Security Hub, when
  the server-side list would exceed twenty accounts in total: the
  twenty includes the claim account, so up to nineteen non-claim
  allowlisted accounts use the server filter and twenty or more omit
  it). Inspector v2 emission
  streams never send a multi-value account criterion — AWS does not
  document how values in one criterion field combine — so a
  multi-account delegated read omits it and admits client side.
- Caps become per-account with no shared pool: the claim account
  keeps its exact `max_findings` semantics and every admitted member
  spends only its own cap, so member volume cannot crowd out the
  admin account's findings. Accounts past `max_member_accounts` and
  findings past a member's cap are dropped and counted
  (`cap_dropped_member_findings`, `excess_account_dropped` on the
  per-service-region `delegated-admin member findings admitted` log
  record, which also reports `admitted_member_findings` and
  `admitted_member_accounts` — counts only, never member IDs).
- Completeness fails loud: any per-member cap hit or excess account
  surfaces a `loader_failed` `aws_warning` with effect
  `delegated-admin-findings-truncated`, so a generation that dropped
  part of a member's findings never presents to core as a clean
  complete snapshot of that member. An API access denial instead
  emits the service's own `*-findings-unavailable` permission-denied
  warning, as it does with delegated collection off.
- Inspector v2 vulnerability posture, Trusted Advisor, control-plane
  resources, warnings, and service attempts stay claim-account
  scoped. Member findings are skipped before they fold into posture
  (admitted members without counting as skipped foreign findings);
  only member posture rows that arrive as posture observations (for
  example from `ListCoverage`) are dropped and counted as
  `skipped_foreign_account_postures`. The GuardDuty archived-findings
  count stays on the claim account (member findings carry no
  `archived_count`).

Blast radius: one activation can now emit up to its own cap plus
`max_member_accounts` member caps of finding facts per service, so
size `limits.maxRecordsPerClaim` for the organization you enable, and
prefer an explicit `member_account_ids` allowlist over admitting
every account AWS returns.

## Inspector v2 reads

A region's Inspector v2 collection is two reads.

The first runs in the `inspector2` turn of the service pass: the account
scan status, the `ListFindingAggregations` account totals, and the raw
findings. If it fails, or the claim deadline lands in it, the region gets a
`loader_failed` warning with effect `loader-failed` and no Inspector v2
facts, so core keeps the previous ones. A denied call degrades instead, as
[how it works](../concepts/contracts.md) lists.

Raw `cloud_security_finding` facts come only from dedicated `ListFindings`
streams: one per severity label at or above `min_severity` (`CRITICAL`,
`HIGH`, `MEDIUM`, `LOW`; at `INFORMATIONAL`, one stream with no severity
criterion), and, when `resource_types` is set, one per listed type and
label. Each stream is requested as `findingStatus` = `ACTIVE`,
`awsAccountId` = the account, at most one `resourceType`, and at most one
`severity`, always as a single `EQUALS` value, sorted by `INSPECTOR_SCORE`
descending. A list of several values is never sent because AWS does not
document how values within one field combine. Streams run one after
another: the default `min_severity: HIGH` costs two, or two per listed type,
and the most is 16 (four types at `LOW`). At the default `max_findings: 500`
and 100 findings per page a stream is about six pages (AWS may return fewer
per page, and the collector follows the token either way). Each stream stops
after the page that brings it one match past the remaining `max_findings`
budget, at an empty token, at `max_finding_pages`, or on a repeated token.
Results merge by Inspector score descending (findings without a score
last), then finding ARN ascending, and a finding on two streams is emitted
once. Every returned finding is still checked locally, so `fix_available`,
`exploit_available`, and `lookback_days` keep applying. Because the streams
are server filtered, a finding of a selected type or severity is reached
even when it ranks past `max_finding_pages` of the unfiltered findings. A
truncated, token-cycling, or denied stream raises the usual
`pagination-cap-truncated`, `pagination-token-cycle`, or
`inspector2-findings-unavailable` warning with `stream=emission`,
`resource_type`, and `severity` attributes (`ANY` where the stream sends no
such criterion) and never marks posture truncated. A throttled stream fails
the read, so the end-of-pass retry repeats it.

The second read is the vulnerability posture: `ListCoverage`, then every
active finding folded into per-resource
`cloud_resource_vulnerability_posture` rows. Only the page limits bound it,
so it runs after every service in every region and after the end-of-pass
throttle retries, and spends only the claim time nothing else needs. It runs
only for a region whose first read was recorded as read. Its `ListFindings`
request is the unfiltered active findings of the account, and it never emits
raw findings.

On the largest accounts one claim cannot hold the whole posture, so the
read runs as a posture cycle
([#108](https://github.com/eshu-hq/eshu-collector-aws-cloud/issues/108),
fixed): shards of region (alphabetical) by coverage resource type
(`AWS_EC2_INSTANCE`, `AWS_ECR_CONTAINER_IMAGE`, `AWS_LAMBDA_FUNCTION`,
`MACHINE_IMAGE`) read in order, each request filtered to the account and
that one type, taking covered resources in sorted resource-key order after
a persistent watermark up to the row room `limits.maxRecordsPerClaim`
leaves. The watermark is a resource key, never an AWS page token or an
offset, so coverage churn between claims skips nothing. A small account
that completes every shard in one claim emits the same clean rows as the
one-pass read. Any other claim is a cycle slice: its rows are marked
truncated and every posture region raises the `posture-truncated` warning
with `stop_reason: "posture_cycle"` and `error_code:
"POSTURE_CYCLE_PARTIAL"`, so core carries the rows the claim did not
refresh until their slice arrives. The cycle cursor
(`posture-cycle-<hash>.cursor`) lives beside the claim-rotation cursor in
the snapshot directory and carries the writing work item's identity, so a
retry of the same work item re-emits the same slice instead of advancing.
Deterministic progress therefore requires `snapshot.dir` to persist across
consecutive claims of a scope (shared when more than one replica serves
it); without a surviving cursor the start shard is hashed from the claim
seed. With no `snapshot.dir` state at all (`StateDir == ""`) the seed only
rotates which shard a claim starts from: nothing persists, so the
watermark inside a single oversized shard cannot advance claim to claim,
and a persistent `StateDir` is required for that — seed rotation alone
does not probabilistically cover the tail slices of one big shard. The
row room a claim slices to holds back one warning fact per posture
region plus the partial-result warning (`len(regions) + 1`) beside the
rows themselves. A denied `ListCoverage` keeps the one-pass findings fold
for that region (on its own per-region page allowance, its rows counting
against the same row room) and the cycle then steps past that region's
shards for this cycle, so healthy regions still advance; the denied
region retries `ListCoverage` on the next cycle.

When the claim deadline, or any other read error, ends the posture read
early, the claim keeps what it folded and marks those rows `truncated: true`
and `scan_status: "TRUNCATED"`. A cut in `ListCoverage` means the findings
were never read, so those rows carry zero finding counts. A canceled claim
is not truncation: it fails.

The posture read also does not fail a claim on `limits.maxRecordsPerClaim`
or, while a compact regional warning fits, on `limits.maxPayloadBytes`. Its
rows are cut to the room the other facts leave after the posture read's own
warnings are reserved; rows over `maxPayloadBytes` drop under one bounded
warning per region naming a sample of them; kept rows in such a region are
marked truncated too. The warnings the posture read raises
(`posture-truncated`; the page-limit, token-cycle, and denied `ListFindings`
warnings below; and `inspector2-coverage-unavailable` for a denied
`ListCoverage`), plus the partial-result warning when nothing else
caused one, may go above the budget when the other facts already fill it,
rather than failing the claim. A claim whose other facts alone pass the budget
still fails.

Each region cut this way raises at most one `aws_warning` per region with `warning_kind: "loader_failed"` and `service_kind: "inspector2"`, and these attributes:

| Attribute | Value |
|---|---|
| `effect` | `posture-truncated` |
| `error_code` | the reason below, also in the rows' `scan_status_reason` |
| `stream` | `coverage` or `findings` (`findings` for the record and payload budgets) |
| `stop_reason` | `claim_deadline`, `read_error`, `record_budget`, `payload_budget`, or `posture_cycle` |
| `pages_read`, `page_limit` | pages read from that stream, and its configured page limit |
| `operation`, `resource` | `ListCoverage` or `ListFindings`, and `region:<region>` (the capped row when one row dropped for the payload limit) |
| `reason`, `dropped_count`, `dropped_resources`, `max_payload_bytes`, `max_observed_payload_bytes` | for `payload_budget` only: `payload_budget`, the count, first 5 `<type>:<id>` capped at 128 chars, and sizes; a single drop also sets `resource_type`, `resource_id`, `payload_bytes`, and `resource_arn` (when known, capped at 128 chars) |
| `aws_error_code` | for `read_error` only, the error code of the failed call |
| `claim_regions` | JSON array of lowercased, trimmed, sorted, deduplicated AWS regions the claim iterated (present on every `loader_failed` warning) |

| Reason | `error_class` | When |
|---|---|---|
| `COVERAGE_CLAIM_BUDGET_TRUNCATED` | `network_timeout` | the claim deadline landed during `ListCoverage` |
| `FINDINGS_CLAIM_BUDGET_TRUNCATED` | `network_timeout` | the claim deadline landed during the findings fold |
| `COVERAGE_READ_ERROR_TRUNCATED` | the error's own class | `ListCoverage` failed |
| `FINDINGS_READ_ERROR_TRUNCATED` | the error's own class | the findings fold failed |
| `RECORD_BUDGET_TRUNCATED` | `loader_error` | the rows did not fit in `maxRecordsPerClaim` |
| `POSTURE_CYCLE_PARTIAL` | `loader_error` | this claim read one slice of a multi-claim posture cycle; the rest follows on later claims |
| `PAYLOAD_BUDGET_TRUNCATED` | `loader_error` | a row's payload passed `maxPayloadBytes`; that row was dropped |

A row can carry more than one reason, comma separated. A page limit, a repeated
token, or a denied posture `ListFindings` also marks rows truncated, with the
existing `pagination-cap-truncated`, `pagination-token-cycle`, or
`inspector2-findings-unavailable` warning. On the one-pass tail none of those
raises `posture-truncated`; in posture-cycle mode the same shard also makes
the claim a partial cycle slice, so `posture-truncated` with
`stop_reason: "posture_cycle"` rises beside it — even on an account that
would otherwise fit in one claim — and the cycle steps past a permanently
denied or capped shard so later regions still advance (the shard retries
on the next cycle).

Eshu core treats `posture-truncated` as "keep this region's earlier posture
for the resources this claim did not reach"
([eshu-hq/eshu#12540](https://github.com/eshu-hq/eshu/issues/12540)). With a
core that does not, a truncated read retracts the posture of the resources
it did not reach. Core expires carried rows after
`ESHU_AWS_CARRY_FORWARD_MAX_AGE`. The record-budget safety-net cut is
deterministic: rows drop from the end, by region name in alphabetical order
(the order the posture tail reads regions) and then by resource type and ID
within a region. The posture cycle above is what keeps that from starving
the same tail resources on every claim: each slice advances the watermark,
so every covered resource is refreshed within a bounded number of claims
(the `posture cycle` log line's `claims_in_cycle` and
`oldest_row_age_seconds` say how long a full pass is taking; keep the
oldest age well under `ESHU_AWS_CARRY_FORWARD_MAX_AGE`)
([#108](https://github.com/eshu-hq/eshu-collector-aws-cloud/issues/108)).

## SSM host inventory

`ssm_host_inventory` is its own service name. Selecting `ssm` alone reads
Parameter Store metadata and nothing about managed nodes. Add
`ssm_host_inventory` to `allowed_services` to collect, for the EC2 instances
you name, the installed-application inventory (`aws_ssm_host_application`)
and the platform observation (`aws_ssm_host_platform`).

There is no fleet discovery. The accepted design record
([eshu-hq/eshu#9302](https://github.com/eshu-hq/eshu/issues/9302)) binds
collection to an explicit target list that fails closed, so the collector
polls exactly the instance IDs you configure and nothing else. Selecting the
service without the block, or with any field missing, fails the claim before
it reads anything.

```yaml
allowed_services:
  - ssm_host_inventory
ssm_host_inventory:
  targets:
    us-east-1:
      - i-0123456789abcdef0
  max_hosts_per_poll: 25
  max_pages_per_host_per_type_per_poll: 100
  max_entries_per_host_per_capture: 5000
  max_entry_bytes: 1024
  max_page_bytes: 51200
  capture_interval: 30m
  max_capture_age: 24h
  max_cross_type_skew: 1h
  max_platform_observation_age: 72h
  retention_days: 30
  allowed_source_types:
    - AWS:Application
```

The block may sit at the top level, under `source`, or inside the
`target_scopes` object next to `account_id`. The scope object wins when
more than one is present, because instance IDs belong to one account.

| Field | What it means |
|---|---|
| `targets` | Object mapping a region to its EC2 instance IDs (`i-` plus 8 or 17 hex digits). Each region must be in `allowed_regions`. A region with no entry is not polled and makes no SSM call. Duplicates collapse |
| `max_hosts_per_poll` | Hosts polled per region per claim, `1..100`. The upper bound is the AWS limit on the `InstanceIds` filter of `DescribeInstanceInformation`. A region listing more targets than this fails the config: the claim path keeps no cursor between claims, so a tail past the cap would never be polled |
| `max_pages_per_host_per_type_per_poll` | `ListInventoryEntries` pages read per host, at most `100` |
| `max_entries_per_host_per_capture` | Application rows admitted per host, at most `5000` |
| `max_entry_bytes` | Planning bytes for one row, at most `1024` |
| `max_page_bytes` | Planning bytes for one page, at most `51200` |
| `capture_interval` | Your SSM inventory collection cadence, as a duration string |
| `max_capture_age` | A capture older than this at read time is stale and emits nothing. At least `capture_interval` |
| `max_cross_type_skew` | Bound on the capture-time gap between platform and application evidence. At most `max_capture_age`. Enforced where the two are paired, in core |
| `max_platform_observation_age` | Bound on the age of a platform observation. Enforced at read time, in core |
| `retention_days` | Retention bound for admitted observations. Enforced by the store |
| `allowed_source_types` | Must be exactly `[AWS:Application]`. Required so the allowlist is never implied |

The ceilings are the measured bounds from the design record. A host whose
capture breaches one is reported, never truncated: it emits no facts for
that claim. Keep the three freshness values in step with core's
`ESHU_SSM_HOST_MAX_CAPTURE_AGE`, `ESHU_SSM_HOST_MAX_CROSS_TYPE_SKEW`, and
`ESHU_SSM_HOST_MAX_PLATFORM_OBSERVATION_AGE`.

What you need outside this config:

- An SSM State Manager association of `AWS-GatherSoftwareInventory` that
  collects applications on each target. Without a dated `AWS:Application`
  capture a host emits no facts, including no platform fact. The collector
  never creates or changes an association.
- `ssm:DescribeInstanceInformation` and `ssm:ListInventoryEntries` on the
  collector role ([IAM policy](iam-readonly-policy.md)).
- Producer grants in core for `aws_ssm_host_application` and
  `aws_ssm_host_platform` ([seed guide](../guides/seed.md)).
- Room in `limits.maxRecordsPerClaim`. Every application row is one fact, and
  a populated Linux host is on the order of a thousand rows. The default of
  `5000` covers very few hosts. A claim that outgrows the limit ends with
  `record-budget-exceeded` for every service in it, as it does for any other
  fact family.

What gets emitted and what does not:

- A platform fact carries `source_type: describe_instance_information` and an
  `observation_time`. It never carries `capture_time`: that field is reserved
  for inventory-sourced evidence.
- Only six row fields leave the response: name, version, release, epoch,
  package ID, and architecture. Hostnames, IP addresses, URLs, summaries, and
  publishers are dropped.
- A host that is denied, offline, not SSM-managed, not an EC2 node, without a
  dated capture, stale, or incomplete emits nothing. The targets in each of
  those states are counted into one `aws_warning` per reason, the claim
  becomes partial, and the other hosts keep their facts. See
  [contracts](../concepts/contracts.md#when-aws-says-no).

Each poll logs one `ssm host inventory poll` line with `account_id`,
`region`, and counts only: `targets`, `managed`, `captured`, `excluded`,
`successful_hosts`, `suppressed_hosts`, `denied_hosts`, `partial_hosts`,
`stale_hosts`, `entries`, `pages`, `response_bytes`, and `outcome`. It never logs an
instance ID or a row.

## Bounded CloudTrail activity lookup (opt-in)

Finding-anchored CloudTrail activity lookup is **default OFF** and requires both opt-in gates to be enabled:

1. Process environment variable `ESHU_AWS_CLOUDTRAIL_LOOKUP_ENABLED=true` (unset or blank defaults to `false`; any non-boolean value fails closed naming the variable).
2. Per-scope config block:

```yaml
cloudtrail_lookup:
  enabled: true
```

When either flag is `false`, the collector makes zero `cloudtrail:LookupEvents` calls and emits no `aws_cloudtrail_activity_summary` facts. When both are `true`, the collector enriches non-sample GuardDuty findings using a shared `1.0 req/s` (burst 1) per-`(account_id, region)` limiter and hard caps (max 20 unique anchors per account-region, `[first_seen-1h, last_seen+1h]` capped at 24h, max 5 pages and 50 events per anchor, max 10 ARN-only `resource_arns`, max 256-rune `user_agent`). Raw `CloudTrailEvent`, `requestParameters`, `responseElements`, `additionalEventData`, and `errorMessage` are never emitted. `AccessDenied`, throttling, transient errors, and claim deadline expiry degrade to `aws_warning` facts without failing the claim, while context cancellation fails the claim.
