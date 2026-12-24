# Configuration reference: AWS Cloud collector

Settings arrive in the host request config. The annotated shape
lives in [config.example.yaml](../../config.example.yaml), and the
live-mode fields below are parsed in `internal/live/config.go`.

The shape of the thing: one account, a list of regions you're
allowed to touch, a list of services you're allowed to touch. All
three allowlists are required. Leave one out and the run fails
before it reads anything, which is what you'd hope for.

## Live-mode fields

| Field | Required | What it means |
|---|---|---|
| `target_scopes.account_id` | Yes | One 12-digit AWS account per claim |
| `allowed_regions` | Yes | Non-empty region allowlist |
| `allowed_services` | Yes | Non-empty list, drawn from the 30 supported names |
| `target_scopes.assume_role` | No | Cross-account mode: `mode: central_assume_role`, `role_arn`, `external_id` |
| `source.sourceURI` | No | Label for emitted facts. Defaults to `aws://<account>`. Must carry no credentials |
| `source.redactionKeyEnv` | With `ecs` | Must be exactly `ESHU_AWS_REDACTION_KEY`. It names the env var, never the key value |
| `freshness.previousDigest` | No | Prior digest hint. Currently ignored on the live path |
| `limits.maxRecordsPerClaim` | No | Fact cap per claim. Default `5000` |
| `limits.maxPayloadBytes` | No | Bytes per fact payload. Default `65536` |
| `limits.claimTimeoutSeconds` | No | Wall-time cap per claim. Default `300` |
| `limits.maxPageBytes` | No | Bytes per result page. Default `4128768` |
| `retry.max_attempts` | No | Total attempts per AWS API call (`1..20`). Precedence: this field, then `AWS_MAX_ATTEMPTS` (or shared-config `max_attempts`), then the default `10`. `AWS_MAX_ATTEMPTS=0` means unset, as in the SDK, so it falls through to shared-config `max_attempts`, then the default. Only the source that wins is checked: an out-of-range value there fails the claim and names the source, and an environment or shared-config value is ignored while this field is set. `retry: null`, `max_attempts: null`, and unknown keys inside `retry` are rejected |
| `retry.max_backoff_seconds` | No | Cap on one jittered exponential backoff delay (`1..60`). Default `20`. There is no environment override. `null` is rejected |
| `guardduty.*`, `securityhub.*`, `inspector2.*` finding keys | No | Each key below is read from `<service>.findings.<key>`, `<service>.<key>`, `source.<service>_<key>`, or the flat `<service>_<key>`; the first two also accept camelCase (`maxFindings`), except `products`. Set each key under one spelling only: two together fail the config, even with equal values, and the error names them. An explicit `null` fails it too, on any spelling and on the `<service>`, `<service>.findings`, or `source` block. Omit a key to get its default. This rule does not cover `trustedadvisor.*` |
| `guardduty.findings.max_findings` | No | Active GuardDuty findings cap per claim across detectors and regions (`>= 0`, `0` disables finding collection and records `aws_service_attempt.outcome="degraded"`). Also accepted as `guardduty_max_findings` or `source.guardduty_max_findings`. Default `200` |
| `guardduty.findings.min_severity` | No | Optional GuardDuty minimum numeric severity filter on GuardDuty's native `0..10` scale (emitted `cloud_security_finding.severity_score` is normalized to `[0, 100]`) |
| `guardduty.findings.lookback_days` | No | Optional GuardDuty `updatedAt` lookback window in days (`1..3650`) |
| `guardduty.findings.include_sample_findings` | No | Boolean, default `false`. GuardDuty `CreateSampleFindings` output is excluded server-side with a `service.additionalInfo.sample` `NotEquals ["true"]` criterion so it never spends `max_findings`, and any sample finding still returned is dropped client-side before it counts toward the per-detector cap (an info log counts them). If GuardDuty rejects the criterion with `BadRequestException`, the collector logs a warning, retries without it, and relies on the client-side drop; a detector that only holds samples stops after 50 sample batches with a `guardduty-sample-skip-truncated` warning. Set `true` to keep them: they are emitted with `cloud_security_finding.is_sample=true`. `is_sample` stays unset on findings GuardDuty does not mark, and a non-boolean value fails the config. Also accepted as `includeSampleFindings` |
| `securityhub.findings.max_findings` | No | Active Security Hub findings cap per claim across products and regions (`>= 0`, `0` disables finding collection and records `aws_service_attempt.outcome="degraded"`). Also accepted as `securityhub_max_findings` or `source.securityhub_max_findings`. Default `200` |
| `securityhub.findings.max_findings_per_product` | No | Per-product finding cap in Security Hub (`>= 1`) enforcing fairness so high-volume products cannot starve others. Default `50` |
| `securityhub.findings.min_severity` | No | Optional Security Hub minimum severity label filter (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`) |
| `securityhub.findings.lookback_days` | No | Optional Security Hub `UpdatedAt` lookback window in days (`1..3650`) |
| `securityhub.findings.products` | No | Ordered Security Hub `ProductName` allowlist queried per region. Each entry must exactly match (after trimming) one of `GuardDuty`, `Security Hub`, `Health`, `Inspector`, `Config`; an unknown name, an empty list, a blank or non-string entry, or a non-list value fails the claim config closed. Duplicates collapse (first position wins) and the list is used verbatim. Defaults to all five. When native `guardduty` and `inspector2` are enabled on the same claim, `["Security Hub", "Health", "Config"]` avoids querying their findings twice |
| `inspector2.findings.max_findings` | No | Active Inspector v2 raw `cloud_security_finding` cap per claim across regions (`>= 0`, `0` suppresses raw finding facts and records `aws_service_attempt.outcome="degraded"` while keeping `aws_inspector2_account`, `ListFindingAggregations` fleet totals, and per-resource `cloud_resource_vulnerability_posture` rollups). Also accepted as `inspector2_max_findings` or `source.inspector2_max_findings`. Default `500` |
| `inspector2.findings.min_severity` | No | Minimum Inspector v2 severity label filter for raw `cloud_security_finding` emission (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`). Default `HIGH` (`HIGH` + `CRITICAL`). AWS applies it, one `severity` criterion per emission stream (see [Inspector v2 reads](#inspector-v2-reads)); at `INFORMATIONAL` no severity criterion is sent |
| `inspector2.findings.lookback_days` | No | Optional Inspector v2 `updatedAt` lookback window in days (`1..3650`) for raw `cloud_security_finding` emission |
| `inspector2.findings.fix_available` | No | Optional boolean filter (`true` -> `YES`, `false` -> `NO`) restricting raw `cloud_security_finding` emission by fix availability |
| `inspector2.findings.resource_types` | No | Optional list restricting raw `cloud_security_finding` emission to findings with at least one resource of a listed type: `AWS_EC2_INSTANCE`, `AWS_ECR_CONTAINER_IMAGE`, `AWS_ECR_REPOSITORY`, `AWS_LAMBDA_FUNCTION` (exact names; duplicates collapse). Unknown names, an explicit `null`, empty lists, blank or non-string entries, and non-list values fail closed, and a finding with no resource type is excluded. Also accepted as `inspector2_resource_types` or `source.inspector2_resource_types`. When set, each emission stream also sends one `resourceType` criterion, one stream per listed type and severity label (see [Inspector v2 reads](#inspector-v2-reads)). It never narrows the vulnerability posture or the `aws_inspector2_account` totals: both are identical with and without this filter |
| `inspector2.findings.exploit_available` | No | Optional boolean filter (`true` -> `YES`, `false` -> `NO`) on the finding `exploitAvailable` attribute for raw `cloud_security_finding` emission. A non-boolean value fails closed, and a finding without the attribute is excluded when the filter is set. Also accepted as `inspector2_exploit_available` or `source.inspector2_exploit_available`. Always applied locally, never sent in `ListFindings` `FilterCriteria`: it filters each emission stream's results, and `max_finding_pages` bounds each stream, so a matching finding on a page past that bound is never seen and the stream raises its truncation warning. Posture rollups and account totals are unaffected. An explicit `null` fails closed |
| `inspector2.findings.max_finding_pages` | No | Safety cap on `ListFindings` pages streamed per region (`>= 1`). Default `1000` (100,000 findings at 100 per page). It bounds the vulnerability posture read and, separately, each emission stream. In posture-cycle mode the cap is one claim-wide page budget shared by every shard, not a fresh allowance per region or shard; a denied `ListCoverage` region's fallback fold is the one exception and keeps its own per-region allowance. A posture read that hits it marks the region's posture facts `scan_status: "TRUNCATED"` and `truncated: true`; an emission stream that hits it raises a warning and never marks posture truncated |
| `inspector2.findings.max_coverage_pages` | No | Safety cap on `ListCoverage` pages streamed per region (`>= 1`). Default `1000`; hitting the limit marks affected posture facts `scan_status: "TRUNCATED"` and `truncated: true` |
| `delegated_admin.enabled` | No | Boolean, default `false`. The opt-in below, shared by the three finding services; off keeps finding collection bit-for-bit claim-account only. Each `delegated_admin` key reads from `delegated_admin.findings.<key>`, `delegated_admin.<key>`, `source.delegated_admin_<key>`, or the flat `delegated_admin_<key>` (camelCase spellings such as `delegatedAdminEnabled` also work). One spelling per key, no explicit `null`, and any unknown `delegated_admin*` key fails the config closed |
| `delegated_admin.member_account_ids` | No | Member-account allowlist of 12-digit AWS account IDs (deduplicated; an invalid entry fails closed). Empty or unset with the opt-in on admits any AWS-returned member account up to `max_member_accounts`; a non-empty list admits only those accounts |
| `delegated_admin.max_member_accounts` | No | Distinct member accounts admitted per service per claim (`1..250`). Default `25`. Findings from accounts past the bound are dropped, counted, and warned (see [Delegated administrator accounts](#delegated-administrator-accounts)) |
| `delegated_admin.max_findings_per_member_account` | No | Per-member finding cap (`>= 0`). Unset gives every member the service's own `max_findings` (GuardDuty 200 / Security Hub 200 with the per-product cap inside each account / Inspector v2 500). An explicit `0` admits no member findings; it never means unlimited |
| `trustedadvisor.max_checks` | No | Maximum Trusted Advisor recommendations collected per claim (`>= 1`). Default `500` |
| `trustedadvisor.max_resources` | No | Maximum `cloud_trusted_advisor_resource` facts collected across all recommendations per claim (`>= 0`, `0` skips `ListRecommendationResources` while preserving `cloud_trusted_advisor_check`). Default `2000` |
| `trustedadvisor.max_resources_per_check` | No | Per-recommendation resource cap (`>= 0`, `0` disables resource listing while preserving checks). Default `200` |
| `trustedadvisor.include_ok_resources` | No | Whether `OK` recommendation resources are emitted alongside `ERROR` and `WARNING` resources. Default `true` |
| `trustedadvisor.pillars` | No | Optional Trusted Advisor pillar allowlist (`security`, `fault_tolerance`, `operational_excellence`, `performance`, `service_limits`, `cost_optimizing`). Defaults to all pillars |
| `trustedadvisor.control_plane_region` | No | Optional control-plane region override for global Trusted Advisor reads. Defaults to `us-east-1` on commercial AWS |
| `ssm_host_inventory.*` | With `ssm_host_inventory` | Explicit targets and limits for SSM host inventory. Every field is required and none has a default. See [SSM host inventory](#ssm-host-inventory) |

The supported service names are listed in
[how it works](../concepts/contracts.md). Anything else in
`allowed_services` is rejected, so a typo fails loudly instead of
silently collecting less than you asked for.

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

## Time and size budgets

One claim must finish within `claimTimeoutSeconds`, 300 seconds by
default. A run that outruns it stops reading shortly before the limit
and returns a partial result: the services it finished keep their
facts, and the rest carry `loader_failed` warnings. It fails only when
nothing was read. See [Retry and throttling](#retry-and-throttling) for
the reserve and the warnings. Defaults live in `DefaultResourceUse`
(`resource_use.go`).

A claim whose facts pass `maxRecordsPerClaim` fails and commits nothing.
The Inspector v2 vulnerability posture read does not cause that: its rows are
cut to the room the other facts and the posture read's own warnings leave, and
those warnings go above the budget when the other facts already fill it (see
[Inspector v2 reads](#inspector-v2-reads)). A single posture row over
`maxPayloadBytes` is likewise dropped with a warning, never terminal.

`maxPageBytes` needs a word of care. Its default, `4128768`, is the
host's 4 MiB stdout cap minus 64 KiB of framing. Raise it only
together with the host cap. Raise it alone and you'll meet the host
admission error instead.

The local `--input` mode exposes the same limits as flags
(`--max-records`, `--max-payload-bytes`, `--claim-timeout-seconds`,
`--max-page-bytes`), where `0` means "use the default." Negative
values are refused.

## Retry and throttling

AWS calls retry through the SDK's adaptive retry mode: client-side
rate limiting that slows down when AWS throttles, plus jittered
exponential backoff capped at `retry.max_backoff_seconds`. The default
ceiling is 10 attempts per call, up from the SDK's 3, so a transient
burst across many accounts no longer drops a whole service for a
polling cycle.

Each setting resolves on its own: the `retry.*` config field wins,
then the environment the SDK reads (`AWS_MAX_ATTEMPTS`,
`AWS_RETRY_MODE`), then the default. `AWS_RETRY_MODE=standard` turns
adaptive pacing off. There is no config field for the mode. The same
retry policy applies to the STS clients too: the IRSA web-identity
exchange, a shared-config `source_profile` assume-role, and the
`assume_role` block all retry under it. To get that, the collector loads
the AWS config twice per region. The first load only reads what the SDK
resolved from the environment; the second installs the effective policy
before credentials resolve. Only the second pass resolves credentials
through the instance metadata service (IMDS), and only through the SDK's
instance-profile credential provider when the default chain reaches it.
Under `AWS_DEFAULTS_MODE=auto` both passes may also probe IMDS for the
defaults mode, because the SDK runs that probe on each config load; that
is the extra call a region may make.
`AWS_EC2_METADATA_DISABLED=true` skips that probe, but it also disables
instance-profile credentials, so set it only where credentials come from
somewhere else (IRSA, container credentials, or the environment). An STS
exchange that still fails after the effective attempts fails the claim.

A service that still fails with a throttling error after those
attempts is read once more at the end of its region's pass, in the
order it first failed. That second read only happens when the claim
has at least twice `retry.max_backoff_seconds` of collection budget
left. If it succeeds, you get the facts and no warning. If it fails,
you get exactly one `loader_failed` warning that carries the last
failure's class. Each retry logs `throttled service retry attempted`
and then either `recovered` or `exhausted` (or `skipped` when the
budget was too small).

Collection stops reading AWS before the claim timeout: the deadline
is the earlier of `limits.claimTimeoutSeconds` and the host claim
deadline, minus a reserve of 10 seconds or 10% of the timeout,
whichever is larger. The reserve is for building and emitting facts.
When the deadline passes, the claim returns a partial result. The
service that was mid-read gets a `loader_failed` warning with
`error_class: "network_timeout"` and `error_code: "DeadlineExceeded"`.
Services never started get the same warning with
`error_code: "ClaimBudgetExhausted"`. Both warnings carry
`attributes.effect: "loader-failed"`, the effect core's carry-forward
looks for, so a service that went unread this cycle keeps its previous
facts. That carry-forward needs an Eshu core that includes
[eshu-hq/eshu#12471](https://github.com/eshu-hq/eshu/issues/12471). With an
older core, the partial generation retracts the previous facts for the
services it could not read. If nothing was read, the claim still fails.

So the same late services do not lose that budget on every claim, the
service-region read order rotates, resuming where the last claim's
budget ran out; see [rotation](../guides/operate.md#claim-budget-rotation).

Inspector v2 vulnerability posture is read after everything above, so a slow posture read costs only itself. A deadline that lands in it leaves the rest of the claim complete and warns `posture-truncated`, not `loader-failed`. See [Inspector v2 reads](#inspector-v2-reads).

Keep `limits.claimTimeoutSeconds` well above the reserve. A timeout of
10 seconds or less leaves no collection budget at all, so the claim
reads nothing and fails. A timeout of 20 seconds leaves 10 seconds. The
end-of-pass retry needs twice `retry.max_backoff_seconds` (40 seconds by
default) of budget left, so a timeout under roughly 50 seconds never
gets a retry.

Context deadlines, transport timeouts, AWS server faults (5xx), and
connection failures are all classed `network_timeout`, with the real
AWS code kept in `attributes.error_code`. A connection failure is a
transport error that outlasted the attempts and has one of these causes:
connection reset, connection refused, a dial error, a temporary DNS
error, a truncated response (unexpected EOF), or a peer that dropped the
connection (EOF, broken pipe, or `server closed idle connection`),
including when net/http reports one of those as the cause of a
`transport connection broken` error. It carries
`error_code: "ConnectionError"` when AWS sent no code, and
`attributes.effect: "loader-failed"` like the other network-timeout
warnings, so core keeps the service's previous facts. Other transport
errors are not connection failures. An untrusted TLS certificate, an
unsupported URL scheme, an HTTP answer to an HTTPS request, a reply
that is not HTTP at all (`malformed HTTP response`, such as a TLS
alert sent to a plaintext client), and a nonexistent host name
(NXDOMAIN) are `loader_error` with `error_code: "unknown"`, because
they are configuration faults and not an outage of the path to AWS.
Throttling stays `throttled`: any code in the
SDK's `retry.DefaultThrottleErrorCodes` (which includes
`LimitExceededException`), the extra code `Throttled`, and any HTTP 429
(its code is kept, or `HTTP429` when AWS sent none). Access denial is
checked first, so it is never reclassed as throttling or as a
connection failure, and a throttle outranks a connection failure. The
claim deadline outranks everything.

Every service read logs one `service read` line (`account_id`, `service`,
`region`, `pass`, `duration_ms`, `outcome`, `error_code`, and `sdk_retries`),
and each Inspector v2 posture read adds one `posture read` line with the same
`sdk_retries` counter plus its page/row counts and outcome. Claims with any
retried SDK attempts also emit `aws sdk retries` records on exit. See
[operate](../guides/operate.md#reading-a-run) for the exact log fields,
bounded `error_class` values, and credential-endpoint attribution. When the
deadline lands mid-read, `claim budget exhausted during service read` names
that service as `service_in_flight`, and each later `service not read` line
repeats it. When posture rows are cut for the record or payload budget,
`posture rows cut to the record budget` and `posture rows dropped for the
payload budget` report `dropped_rows`. The posture-cycle read (below) adds
`cycle_type` (the last shard type read), `cycle_slice_rows`,
`cycle_shard_rows`, `cycle_claims`, `cycle_age_seconds`, and `cycle_complete`
to the `posture read` line, and one claim-level `posture cycle` line with
`account_id`, `claims_in_cycle`, `cycle_age_seconds`,
`oldest_row_age_seconds`, `shards_done`, `shards_total`, `next_region`,
`next_type`, and `outcome` (`advanced`, `stalled`, `complete`, or `reset`).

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

## Credentials, exactly as the code allows

Short version: the ambient AWS chain only. An instance or task role,
IRSA web identity, or environment credentials. Static credential
values in config are never accepted, and there's no flag to change
that. If you're about to paste an access key into a config file,
don't. The collector won't take it, and you shouldn't want it to.

With an `assume_role` block, the collector exchanges the ambient
credentials through STS AssumeRole for a role in the same account as
the scope, and keeps those session credentials in memory for the
claim. A role in a different account is rejected at parse time. The
`external_id` goes along for the exchange, as you'd expect.

Before reading anything, the collector checks with STS that the
credentials it ended up with really belong to the target account.
Wrong account, no reads.

See the [IAM read-only policy](iam-readonly-policy.md) for the complete
list of least-privilege read actions across all 30 supported services,
including the attack-surface additions (`autoscaling`, `cloudtrail`,
`guardduty`, `inspector2`, `opensearch`, `securityhub`, `trustedadvisor`, `vpc`, `wafv2`, EC2 launch templates, ELBv2 access
logs and target health, and Route 53 private zone VPC associations). Denials
surface as failures or structured `aws_warning` facts (the
[how it works](../concepts/contracts.md) doc explains which). Grant only what
your chosen services need, and no write actions. The collector has
no use for them and will never call them.

## Secrets and redaction

Two things to keep straight:

- `source.redactionKeyEnv` names an environment variable. It never
  holds the key itself, and it must be exactly
  `ESHU_AWS_REDACTION_KEY` when `ecs` is in your service list. The
  key material lives in the process environment, supplied by
  whoever runs the collector.
- Environment values from ECS and Lambda, plus some account contact
  fields, get redacted before any fact is built. And a
  `source.sourceURI` with credentials embedded in it is refused, so
  a careless URI can't smuggle a secret into emitted facts.

## Bounded CloudTrail activity lookup (opt-in)

Finding-anchored CloudTrail activity lookup is **default OFF** and requires both opt-in gates to be enabled:

1. Process environment variable `ESHU_AWS_CLOUDTRAIL_LOOKUP_ENABLED=true` (unset or blank defaults to `false`; any non-boolean value fails closed naming the variable).
2. Per-scope config block:

```yaml
cloudtrail_lookup:
  enabled: true
```

When either flag is `false`, the collector makes zero `cloudtrail:LookupEvents` calls and emits no `aws_cloudtrail_activity_summary` facts. When both are `true`, the collector enriches non-sample GuardDuty findings using a shared `1.0 req/s` (burst 1) per-`(account_id, region)` limiter and hard caps (max 20 unique anchors per account-region, `[first_seen-1h, last_seen+1h]` capped at 24h, max 5 pages and 50 events per anchor, max 10 ARN-only `resource_arns`, max 256-rune `user_agent`). Raw `CloudTrailEvent`, `requestParameters`, `responseElements`, `additionalEventData`, and `errorMessage` are never emitted. `AccessDenied`, throttling, transient errors, and claim deadline expiry degrade to `aws_warning` facts without failing the claim, while context cancellation fails the claim.

## Environment variables

Every environment variable read directly by the collector binary or
honored from the AWS SDK v2 configuration:

| Variable | Required | Default | Where read | Purpose |
|---|---|---|---|---|
| `ESHU_AWS_REDACTION_KEY` | When `ecs` is in `allowed_services` | none | `cmd/collector/live.go` | Redaction key material for ECS container environment values (`source.redactionKeyEnv` must be set to `ESHU_AWS_REDACTION_KEY`; fails closed if unset or blank). |
| `ESHU_AWS_CLOUDTRAIL_LOOKUP_ENABLED` | No | `false` | `internal/live/cloudtrail_lookup_config.go` | Global opt-in for bounded finding-anchored `cloudtrail:LookupEvents` enrichment. Must be paired with `cloudtrail_lookup.enabled: true` in claim config (non-boolean values fail closed). |
| `COLLECTOR_IMAGE_REF` | No | none | `cmd/collector/seed_run.go` | Fallback digest-pinned image reference (`name@sha256:<64 lowercase hex>`) for `collector seed --dest DIR` when `--image-ref` is omitted. |
| `AWS_MAX_ATTEMPTS` | No | `10` | `internal/live/awsconfig.go`, `internal/live/retry.go` | Total attempts per AWS API call (`1..20`; `0` counts as unset). Overridden by `retry.max_attempts`; out-of-range values fail closed. |
| `AWS_RETRY_MODE` | No | `adaptive` | `internal/live/awsconfig.go`, `internal/live/retry.go` | AWS SDK retry mode (`adaptive` or `standard`). Set `standard` to disable adaptive pacing. |
| `AWS_EC2_METADATA_DISABLED` | No | `false` | AWS SDK v2 default config loader | Standard AWS SDK flag; set `true` to skip EC2 IMDS probes when credentials come from IRSA, container credentials, or environment variables. |

Standard AWS SDK v2 ambient credential variables (`AWS_REGION`,
`AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_PROFILE`,
`AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`) are resolved through
the default AWS credential chain.

## A minimal live config

Skipping the host envelope, the config block for one account, one
region, three services:

```yaml
target_scopes:
  account_id: "111122223333"
allowed_regions:
  - us-east-1
allowed_services:
  - iam
  - ec2
  - s3
```

Add the `assume_role` block under `target_scopes` if you're reading
across accounts, and add `source.redactionKeyEnv` the moment `ecs`
joins the list. The full annotated version, including file mode, is
in [config.example.yaml](../../config.example.yaml).
