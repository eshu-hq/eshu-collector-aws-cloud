# Operate the AWS Cloud collector

There's no service to run here. Operating this collector
means building the image, seeding it (see [seed](seed.md)),
making sure core has granted it permission to emit, and
reading the signals each run leaves behind.

## The image

```bash
docker build -t eshu-collector-aws-cloud .
```

The Dockerfile pins the build to `linux/amd64`. The image
holds `/usr/local/bin/collector`, the manifest at
`/etc/collector/manifest.yaml`, and the sample input at
`/var/lib/collector/complete.json`. It runs as user `65532`
with entry point `collector --sdk-stdio`. No port, no
long-running mode. The host launches it per claim and that's
the whole lifecycle.

## Reading a run

Each run leaves you three things:

- A health line on stderr: `collector health: {...}` with
  `alive`, `last_success_at`, `last_digest`,
  `consecutive_failures`, `last_error`, retry depth, and the
  effective limits actually in force.
- An exit code: non-zero on failure, with
  `collector: <error>` on stderr. Errors never echo URIs,
  payloads, or credentials.
- Result statuses inside the committed result, which is what
  the host shows as collector status. A partial result with
  `aws_warning` facts means "read what we could, these calls
  were denied." Treat partial as information, not failure.

Every GuardDuty, Security Hub, and Inspector v2 read of a service and
region also writes one JSON log line to stderr, whether or not it found
anything and whatever way it exited (success, denied call, or error). A
read that throttles and is retried at the end of the region's pass writes
the line once, with the counts of the read whose result the claim kept.
The line carries `account_id`, `region`, `service`,
`skipped_foreign_account` (findings from other accounts that were
dropped), and `skipped_foreign_account_postures` (Inspector v2 posture
rows whose resource belongs to another account; always `0` for the other
two services). Inspector v2 writes this line after its posture read, which
comes after every other read of the claim. See
[delegated administrators](../reference/configuration-scanners.md#delegated-administrator-accounts).
A non-zero count on a scope you did not expect to be a delegated
administrator is worth a look. A `fan-out rejected foreign-account
observations` warning is different: every loader filters first, so that
warning means a loader let an observation through and the fan-out guard
caught it. Treat it as a bug to report.

When `delegated_admin.enabled` is on, each of those reads also writes one
`delegated-admin member findings admitted` line with `account_id` (the
claim account), `region`, `service`, and counts only —
`admitted_member_findings`, `admitted_member_accounts`,
`cap_dropped_member_findings`, `excess_account_dropped`, and
`skipped_foreign_account` — never a member account ID. Any read that
dropped member findings to a cap also emits a `loader_failed`
`aws_warning` with effect `delegated-admin-findings-truncated`, so member
coverage that stopped early never looks like a clean zero. End-to-end
admission also requires the core reducer to list this delegated-admin
account ID in `ESHU_AWS_DELEGATED_ADMIN_ACCOUNTS`; if omitted, core
quarantines member findings visibly as `input_invalid` on `account_id`
rather than silently dropping them.

Every service read writes one `service read` line with `account_id`, `service`,
`region`, `pass` (`initial` or `end_of_pass_retry`), `duration_ms`, `outcome`
(`ok`, `optional_denial`, or the error class), `error_code`, and `sdk_retries`
(the count of AWS SDK retry attempts during that read, `0` when every call
succeeded or failed on its first attempt). Each region's Inspector v2
vulnerability posture read adds one `posture read` line with `duration_ms`,
`coverage_pages`, `finding_pages`, `rows`, `outcome` (`ok`, `optional_denial`,
`truncated`, or `canceled`), `stop_reason`, `error_code`, and `sdk_retries`,
plus the posture-cycle fields (`cycle_type`, `cycle_slice_rows`,
`cycle_shard_rows`, `cycle_claims`, `cycle_age_seconds`, `cycle_complete`). A
`truncated` outcome names why it stopped; see
[Inspector v2 reads](../reference/configuration-scanners.md#inspector-v2-reads). One
claim-level `posture cycle` line per claim reports `claims_in_cycle`,
`cycle_age_seconds`, `oldest_row_age_seconds`, `shards_done` of
`shards_total`, where the next claim resumes (`next_region`, `next_type`),
and the `outcome` (`advanced`, `stalled`, `complete`, or `reset`). A
`stalled` outcome, or an `oldest_row_age_seconds` creeping toward core's
`ESHU_AWS_CARRY_FORWARD_MAX_AGE`, means the largest accounts are not
getting a complete posture in time: check that `snapshot.dir` persists
across claims (below), then the claim timeout and record budget. The
posture cycle cursor (`posture-cycle-<hash>.cursor`) sits beside the
claim-rotation cursor; a malformed or unwritable one logs `posture cycle
cursor` malformed, unreadable, or not persisted and the claim still
succeeds from the canonical or seed start.

Whenever any AWS SDK call in a claim retries — whether it recovers on a later
attempt or exhausts its attempts, and including STS credential exchanges and
non-service credential endpoints — the claim logs one `aws sdk retries` line
per non-zero `(service, region, error_class)` bucket with `account_id` and
`retried_attempts`. Zero-retry claims emit no `aws sdk retries` lines.
`error_class` is a closed vocabulary: `closed_connection` (`net.ErrClosed` /
`use of closed network connection`), `throttled`, `timeout`, `transient_5xx`,
`clock_skew`, `network_error`, or `other`. Retries against non-service
credential endpoints (ECS/EKS container credentials and EC2 IMDS) are labeled
`service: "credential_endpoint"` in `aws sdk retries` and are not attributed
to the calling service's `service read` `sdk_retries` count. See
[Retry and throttling](../reference/configuration.md#retry-and-throttling) for
retry policy tuning.

An `ssm_host_inventory` read of a region with configured targets writes
one `ssm host inventory poll` line: `account_id`, `service`, `region`,
host counts by verdict, and entry, page, and byte totals. It carries no
instance ID and no inventory row. A region with no targets writes
`ssm host inventory skipped: no targets configured for region` and makes
no SSM call. See
[SSM host inventory](../reference/configuration-scanners.md#ssm-host-inventory).

The manifest declares a metrics prefix
(`eshu_dp_aws_cloud_collector_`), but let's be clear: this
one-shot binary serves no metrics endpoint. Don't go looking
for a port to scrape. Metrics travel in-process and ride the
result document as `Result.Telemetry` deltas for the host to
replay, and spans export over OTLP only when an endpoint is
configured. See [Telemetry](../reference/telemetry.md) for the
exact series, spans, log schema, and environment variables.

Diagrams live in [diagrams](../diagrams/README.md).

## Claim-budget rotation

So the same late services do not lose the claim budget on every
claim, the service-region read order rotates. Each claim records
the first pair it never read for budget (a pair cut off mid-read
counts) in a resume cursor in the snapshot directory, keyed by
claim scope, instance, account, and allowlists, and the next
claim for that scope starts there. The cursor also carries the
writing work item's identity and start pair, so a retry of the
same work item reuses that start instead of advancing past pairs
whose result never committed. One exception: a claim that reads
nothing after the deadline cuts a region open or a read writes
no work identity, so its retry starts at the next pair instead
of failing on the same first pair on every attempt — or, when
the cut was the open of the region the claim started in, at
the first pair of another region, because no pair in the hung
region could be read. When no cursor survives (the first claim,
or ephemeral state), the start is hashed from the claim's
generation, source run, work item, and attempt instead
(`claim_seed`). There is no config field for this; an
activation cannot pin or disable it. A
claim that starts late logs one `claim service order rotated`
line with `account_id`, `rotation_offset`, `rotation_pairs`,
`rotation_source` (`resume_cursor` or `claim_seed`),
`start_service`, and `start_region`.

That guarantee is only as strong as the cursor. Deterministic
no-consecutive-skip requires `snapshot.dir` to persist across
consecutive claims for a scope — and to be shared when more than
one replica serves the scope. The Inspector v2 posture cycle
cursor in the same directory has the same requirement, only
stronger: without a persisting `snapshot.dir`, the claim seed
only rotates which shard a claim starts from, and the watermark
inside a single oversized shard cannot advance at all — its tail
slices are not covered, probabilistically or otherwise — so a
persistent state directory is required for a complete posture
on the largest accounts. The `claim_seed` fallback gives
only probabilistic anti-starvation: it varies the start, but it
can still skip the same pair on back-to-back claims. The cursor
is fairness state, not evidence: if it cannot be read or written
the claim still succeeds on the seed start, and the failure logs
as `claim rotation cursor` unreadable, malformed, or not
persisted. A failed write also removes the previous cursor so a
stale start cannot pin the scope; a read-only directory defeats
that removal too and keeps the stale cursor until the directory
is fixed.

## Release

The `manifest.yaml` version and the git tag must match (`v0.1.0` for `0.1.0`).
A `v*` tag at the `main` head runs `release.yml`, which builds, signs, and
publishes the image with SBOM and provenance attestations. Pushes to `main`
publish `:main`, `:latest`, and `:sha-<long-sha>`. Keep manifest artifact
references digest-pinned (`scripts/pin-digest.sh`). When changing
`manifest.yaml`, update [facts](../reference/facts.md) in the same change.
Run `make ci` before tagging (see [CONTRIBUTING.md](../../CONTRIBUTING.md)).
