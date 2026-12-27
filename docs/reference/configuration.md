# Configuration reference: AWS Cloud collector

Settings arrive in the host request config. The annotated shape
lives in [config.example.yaml](../../config.example.yaml), and the
live-mode fields below are parsed in `internal/live/config.go`. For
service-specific scanner behavior and opt-ins (delegated-administrator
findings, Inspector v2 reads and posture cycles, SSM host inventory,
and bounded CloudTrail activity lookup), see
[Scanner configuration](configuration-scanners.md).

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
| `freshness.previousDigest` | No | Prior digest hint. Ignored whenever a valid `host_scope_cursor` is injected; see [Host scope cursor](#host-scope-cursor) |
| `host_scope_cursor` | No | Injected by the host, never set by hand. Stripped before any other key is parsed; a malformed value is logged and ignored. See [Host scope cursor](#host-scope-cursor) |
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
| `inspector2.findings.min_severity` | No | Minimum Inspector v2 severity label filter for raw `cloud_security_finding` emission (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`). Default `HIGH` (`HIGH` + `CRITICAL`). AWS applies it, one `severity` criterion per emission stream (see [Inspector v2 reads](configuration-scanners.md#inspector-v2-reads)); at `INFORMATIONAL` no severity criterion is sent |
| `inspector2.findings.lookback_days` | No | Optional Inspector v2 `updatedAt` lookback window in days (`1..3650`) for raw `cloud_security_finding` emission |
| `inspector2.findings.fix_available` | No | Optional boolean filter (`true` -> `YES`, `false` -> `NO`) restricting raw `cloud_security_finding` emission by fix availability |
| `inspector2.findings.resource_types` | No | Optional list restricting raw `cloud_security_finding` emission to findings with at least one resource of a listed type: `AWS_EC2_INSTANCE`, `AWS_ECR_CONTAINER_IMAGE`, `AWS_ECR_REPOSITORY`, `AWS_LAMBDA_FUNCTION` (exact names; duplicates collapse). Unknown names, an explicit `null`, empty lists, blank or non-string entries, and non-list values fail closed, and a finding with no resource type is excluded. Also accepted as `inspector2_resource_types` or `source.inspector2_resource_types`. When set, each emission stream also sends one `resourceType` criterion, one stream per listed type and severity label (see [Inspector v2 reads](configuration-scanners.md#inspector-v2-reads)). It never narrows the vulnerability posture or the `aws_inspector2_account` totals: both are identical with and without this filter |
| `inspector2.findings.exploit_available` | No | Optional boolean filter (`true` -> `YES`, `false` -> `NO`) on the finding `exploitAvailable` attribute for raw `cloud_security_finding` emission. A non-boolean value fails closed, and a finding without the attribute is excluded when the filter is set. Also accepted as `inspector2_exploit_available` or `source.inspector2_exploit_available`. Always applied locally, never sent in `ListFindings` `FilterCriteria`: it filters each emission stream's results, and `max_finding_pages` bounds each stream, so a matching finding on a page past that bound is never seen and the stream raises its truncation warning. Posture rollups and account totals are unaffected. An explicit `null` fails closed |
| `inspector2.findings.max_finding_pages` | No | Safety cap on `ListFindings` pages streamed per region (`>= 1`). Default `1000` (100,000 findings at 100 per page). It bounds the vulnerability posture read and, separately, each emission stream. In posture-cycle mode the cap is one claim-wide page budget shared by every shard, not a fresh allowance per region or shard; a denied `ListCoverage` region's fallback fold is the one exception and keeps its own per-region allowance. A posture read that hits it marks the region's posture facts `scan_status: "TRUNCATED"` and `truncated: true`; an emission stream that hits it raises a warning and never marks posture truncated |
| `inspector2.findings.max_coverage_pages` | No | Safety cap on `ListCoverage` pages streamed per region (`>= 1`). Default `1000`; hitting the limit marks affected posture facts `scan_status: "TRUNCATED"` and `truncated: true` |
| `delegated_admin.enabled` | No | Boolean, default `false`. The opt-in below, shared by the three finding services; off keeps finding collection bit-for-bit claim-account only. Each `delegated_admin` key reads from `delegated_admin.findings.<key>`, `delegated_admin.<key>`, `source.delegated_admin_<key>`, or the flat `delegated_admin_<key>` (camelCase spellings such as `delegatedAdminEnabled` also work). One spelling per key, no explicit `null`, and any unknown `delegated_admin*` key fails the config closed |
| `delegated_admin.member_account_ids` | No | Member-account allowlist of 12-digit AWS account IDs (deduplicated; an invalid entry fails closed). Empty or unset with the opt-in on admits any AWS-returned member account up to `max_member_accounts`; a non-empty list admits only those accounts |
| `delegated_admin.max_member_accounts` | No | Distinct member accounts admitted per service per claim (`1..250`). Default `25`. Findings from accounts past the bound are dropped, counted, and warned (see [Delegated administrator accounts](configuration-scanners.md#delegated-administrator-accounts)) |
| `delegated_admin.max_findings_per_member_account` | No | Per-member finding cap (`>= 0`). Unset gives every member the service's own `max_findings` (GuardDuty 200 / Security Hub 200 with the per-product cap inside each account / Inspector v2 500). An explicit `0` admits no member findings; it never means unlimited |
| `trustedadvisor.max_checks` | No | Maximum Trusted Advisor recommendations collected per claim (`>= 1`). Default `500` |
| `trustedadvisor.max_resources` | No | Maximum `cloud_trusted_advisor_resource` facts collected across all recommendations per claim (`>= 0`, `0` skips `ListRecommendationResources` while preserving `cloud_trusted_advisor_check`). Default `2000` |
| `trustedadvisor.max_resources_per_check` | No | Per-recommendation resource cap (`>= 0`, `0` disables resource listing while preserving checks). Default `200` |
| `trustedadvisor.include_ok_resources` | No | Whether `OK` recommendation resources are emitted alongside `ERROR` and `WARNING` resources. Default `true` |
| `trustedadvisor.pillars` | No | Optional Trusted Advisor pillar allowlist (`security`, `fault_tolerance`, `operational_excellence`, `performance`, `service_limits`, `cost_optimizing`). Defaults to all pillars |
| `trustedadvisor.control_plane_region` | No | Optional control-plane region override for global Trusted Advisor reads. Defaults to `us-east-1` on commercial AWS |
| `ssm_host_inventory.*` | With `ssm_host_inventory` | Explicit targets and limits for SSM host inventory. Every field is required and none has a default. See [SSM host inventory](configuration-scanners.md#ssm-host-inventory) |
| `cloudtrail_lookup.enabled` | No | Boolean, default `false`. Per-scope opt-in for bounded finding-anchored `cloudtrail:LookupEvents` enrichment; must be paired with `ESHU_AWS_CLOUDTRAIL_LOOKUP_ENABLED=true`. See [Bounded CloudTrail activity lookup](configuration-scanners.md#bounded-cloudtrail-activity-lookup-opt-in) |

The supported service names are listed in
[how it works](../concepts/contracts.md). Anything else in
`allowed_services` is rejected, so a typo fails loudly instead of
silently collecting less than you asked for.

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
[Inspector v2 reads](configuration-scanners.md#inspector-v2-reads)). A single posture row over
`maxPayloadBytes` is likewise dropped with a warning, never terminal.

`maxPageBytes` needs a word of care. Its default, `4128768`, is the
host's 4 MiB stdout cap minus 64 KiB of framing. Raise it only
together with the host cap. Raise it alone and you'll meet the host
admission error instead.

The local `--input` mode exposes the same limits as flags
(`--max-records`, `--max-payload-bytes`, `--claim-timeout-seconds`,
`--max-page-bytes`), where `0` means "use the default." Negative
values are refused.

## Host scope cursor

Every claim still runs the full collection. The cursor only lets a claim
that found nothing new report `unchanged` with no facts instead of sending
the same snapshot again (eshu-hq/eshu#13386). Core `v0.1.0` rejects the
`cursor` field on results, so the manifest floor is `0.1.1`, on the
assumption that the next core release is the first to carry #13386.

- The cursor value is a SHA-256 over every fact the claim emits, ignoring
  only `observed_at` and the generation ID. A tag, attribute, or posture
  change on the same resource moves it.
- `unchanged` needs all of these: a clean complete result (no warning, no
  partial status, every `aws_service_attempt` `succeeded`), the same
  digest as the stored cursor, the same `config_fingerprint` (a hash of the
  account, regions, services, filters, limits, and source URI, never
  credentials), the same `digest_version` (`aws-cloud-cursor-v1`), and a
  `full_at` under 24 hours old. Anything else emits in full.
- A result that commits but is not clean (partial, warnings, failed or
  degraded services) emits in full and stores the sentinel
  `aws-cloud-unconfirmed`, so the next claim always emits in full too.
  The host's carried-forward rows make that generation impossible to
  digest from here.
- On `v1alpha3` the cursor rides only on the final page. Page zero stores
  it in the walk snapshot; the resumed final page emits exactly that value.
  Retryable and terminal results never carry one.
- Each collecting invocation (page zero / non-resume claim) writes a
  `scope_cursor` line to stderr with a `cursor_decision` (`miss`, `advanced`,
  `unchanged`, `backstop_forced`, `ignored_invalid`); `reason: unconfirmed_degraded`
  marks the sentinel. Resumed `v1alpha3` pages re-emit the persisted final-page
  cursor with no new decision log line.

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

Inspector v2 vulnerability posture is read after everything above, so a slow posture read costs only itself. A deadline that lands in it leaves the rest of the claim complete and warns `posture-truncated`, not `loader-failed`. See [Inspector v2 reads](configuration-scanners.md#inspector-v2-reads).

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
payload budget` report `dropped_rows`. The posture-cycle read (see
[Inspector v2 reads](configuration-scanners.md#inspector-v2-reads)) adds
`cycle_type` (the last shard type read), `cycle_slice_rows`,
`cycle_shard_rows`, `cycle_claims`, `cycle_age_seconds`, and `cycle_complete`
to the `posture read` line, and one claim-level `posture cycle` line with
`account_id`, `claims_in_cycle`, `cycle_age_seconds`,
`oldest_row_age_seconds`, `shards_done`, `shards_total`, `next_region`,
`next_type`, and `outcome` (`advanced`, `stalled`, `complete`, or `reset`).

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
