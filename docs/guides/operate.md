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
[delegated administrators](../reference/configuration.md#delegated-administrator-accounts).
A non-zero count on a scope you did not expect to be a delegated
administrator is worth a look. A `fan-out rejected foreign-account
observations` warning is different: every loader filters first, so that
warning means a loader let an observation through and the fan-out guard
caught it. Treat it as a bug to report.

Each region's Inspector v2 vulnerability posture read also writes a `posture
read` line with its duration, pages read, rows, and outcome. A `truncated`
outcome names why it stopped; see
[Inspector v2 reads](../reference/configuration.md#inspector-v2-reads).

An `ssm_host_inventory` read of a region with configured targets writes
one `ssm host inventory poll` line: `account_id`, `service`, `region`,
host counts by verdict, and entry, page, and byte totals. It carries no
instance ID and no inventory row. A region with no targets writes
`ssm host inventory skipped: no targets configured for region` and makes
no SSM call. See
[SSM host inventory](../reference/configuration.md#ssm-host-inventory).

The manifest declares a metrics prefix
(`eshu_dp_aws_cloud_collector_`), but let's be clear: this
one-shot binary serves no metrics endpoint. Don't go looking
for a port to scrape.

Diagrams live in [diagrams](../diagrams/README.md).
