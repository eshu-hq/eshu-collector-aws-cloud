# eshu-collector-aws-cloud

`eshu-collector-aws-cloud` is the standalone Eshu collector that reads
control-plane metadata from one AWS account at a time across 30
supported services and emits versioned fact families for Eshu core. In
Eshu's context graph, it supplies the cloud runtime and security-posture
evidence—AWS resources, relationships, ECR image references, IAM
permissions, security findings, and optional SSM host inventory—that
Eshu core correlates with code, CI/CD, and artifact supply-chain facts.
It reads metadata only, makes no writes to AWS, and never inspects data
contents (objects, messages, secret values, or parameter values).
Keeping AWS reads in a standalone component lets Eshu core stay
source-neutral and lets this collector ship and be pinned on its own.

```mermaid
flowchart LR
  H[Eshu host] -->|one claim request on stdin| C[AWS Cloud collector<br/>this repo]
  C -->|read-only calls| A[AWS APIs<br/>one account]
  A --> C
  C -->|one result on stdout| H
  H --> E[Eshu core<br/>stores the facts]
```

The host sends one claim request on stdin, the collector verifies
account identity with STS, reads AWS, writes one JSON result (or one
`v1alpha3` page) to stdout, and exits. The host commits the facts. The
collector holds no Eshu database, graph, or queue handles and never
schedules itself.

## Quickstart (local fixture mode)

Run the collector locally against the bundled fixture without an AWS
account or Eshu host:

```bash
go run ./cmd/collector --input testdata/complete.json
```

This prints a `collector health: {...}` JSON line to stderr and a
complete `collector-sdk/v1alpha1` result document to stdout, then exits
`0`. See [docs/getting-started/README.md](docs/getting-started/README.md)
for `--sdk-stdio` host invocation and live-mode setup.

## When to use it

Use it when Eshu should learn from live AWS APIs for one account at a
time under host-issued claims. Access is bounded by three required
allowlists: one 12-digit AWS account, named regions, and named services.

Do not use it for data-plane contents (S3 objects, SQS/SNS payloads,
secret or parameter values), AWS writes or mutations (it makes none), or
querying answers back (Eshu core handles queries).

## Required permissions (least-privilege IAM)

The collector authenticates only through the ambient AWS credential
chain (IRSA, ECS/EKS task role, EC2 instance profile, or environment
credentials); static credentials in config are rejected.

- **Identity check (always required):** `sts:GetCallerIdentity` to
  confirm the active credentials match `target_scopes.account_id`.
- **Cross-account assumption (optional):** `sts:AssumeRole` on the
  destination role ARN in `target_scopes.assume_role`.
- **Service reads (scoped to `allowed_services`):** read-only
  control-plane actions only, with no write/mutation actions and no
  data-plane reads (no S3 object bodies, SQS/SNS payloads, or secret or
  parameter values).

See the complete least-privilege read-only IAM policy document and
service-by-service action matrix in
[docs/reference/iam-readonly-policy.md](docs/reference/iam-readonly-policy.md).

```mermaid
flowchart LR
    Cred["Ambient AWS chain"] --> STS["sts:GetCallerIdentity / AssumeRole"]
    STS -->|"Account match?"| Check{"Verified"}
    Check -->|"no"| Deny["Fail closed"]
    Check -->|"yes"| Read["Read allowed_services"]
    Read -->|"AccessDenied"| Warn["aws_warning (partial)"]
    Read -->|"ok"| Out["Emit facts"]
```

### Live services vs. `internal/service/`

`allowed_services` exposes the **30 live-collected AWS services** listed
in `internal/live/config.go` (`SupportedServices`). The 128 subdirectories
under `internal/service/` hold modular per-service models, parsers, and
helpers shared across those live scanners, specialty fact builders, and
offline extraction.

## Environment variables

Every environment variable read directly by the collector binary or
honored from the AWS SDK v2 configuration:

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `ESHU_AWS_REDACTION_KEY` | When `ecs` is in `allowed_services` | none | Redaction key material for ECS container environment values (`source.redactionKeyEnv` must be set to `ESHU_AWS_REDACTION_KEY`; fails closed if unset or blank). |
| `ESHU_AWS_CLOUDTRAIL_LOOKUP_ENABLED` | No | `false` | Global opt-in for bounded finding-anchored `cloudtrail:LookupEvents` enrichment; requires `cloudtrail_lookup.enabled: true` in claim config (non-boolean values fail closed). |
| `COLLECTOR_IMAGE_REF` | No | none | Fallback digest-pinned image ref (`name@sha256:<64 hex>`) for `collector seed --dest DIR` when `--image-ref` is omitted. |
| `AWS_MAX_ATTEMPTS` | No | `10` | Total attempts per AWS API call (`1..20`; `0` counts as unset). Overridden by `retry.max_attempts`; out-of-range values fail closed. |
| `AWS_RETRY_MODE` | No | `adaptive` | AWS SDK retry mode (`adaptive` or `standard`). Set `standard` to disable adaptive pacing. |
| `AWS_EC2_METADATA_DISABLED` | No | `false` | Standard AWS SDK flag; set `true` to skip EC2 IMDS probes when credentials come from IRSA, container credentials, or environment variables. |

Telemetry variables (`TRACEPARENT`, `TRACESTATE`, and
`OTEL_EXPORTER_OTLP_*`) are documented in
[docs/reference/telemetry.md](docs/reference/telemetry.md#environment-variables).

Standard AWS SDK v2 ambient credential variables (`AWS_REGION`,
`AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_PROFILE`,
`AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, etc.) are resolved
through the default AWS credential chain. See
[docs/reference/configuration.md](docs/reference/configuration.md#environment-variables)
for full details.

## How Eshu runs it

The host starts the container entry point,
`/usr/local/bin/collector --sdk-stdio`, once per claim and writes one
JSON request (`collector-sdk/v1alpha1` or `v1alpha3`) to stdin with the
claim and config. The collector reads AWS and writes one JSON result (or
one bounded page on `v1alpha3`) to stdout. The host commits the facts
and re-invokes with the continuation cursor if more pages remain.

## Documentation

| Doc | What's in it |
|---|---|
| [docs/README.md](docs/README.md) | Documentation map |
| [docs/getting-started/README.md](docs/getting-started/README.md) | Local fixture mode and host `--sdk-stdio` execution |
| [docs/reference/iam-readonly-policy.md](docs/reference/iam-readonly-policy.md) | Least-privilege IAM read-only policy for all 30 services |
| [docs/reference/configuration.md](docs/reference/configuration.md) | Config fields, env vars, credentials, retries, allowlists, and limits |
| [docs/reference/configuration-scanners.md](docs/reference/configuration-scanners.md) | Delegated-admin findings, Inspector v2 posture cycles, SSM host inventory, and CloudTrail lookup |
| [docs/reference/facts.md](docs/reference/facts.md) | Every emitted fact kind, mirroring `manifest.yaml` |
| [docs/reference/telemetry.md](docs/reference/telemetry.md) | Metrics, spans, canonical logs, and redaction guarantees |
| [docs/concepts/contracts.md](docs/concepts/contracts.md) | The claim contract and denial handling |
| [docs/concepts/boundaries.md](docs/concepts/boundaries.md) | Security boundaries (metadata-only, read-only, no storage) |
| [docs/guides/operate.md](docs/guides/operate.md) | Container build, health lines, structured logs, rotation, and releasing |
| [docs/guides/troubleshoot.md](docs/guides/troubleshoot.md) | Common claim, STS, timeout, and partial-result failures |
| [docs/guides/seed.md](docs/guides/seed.md) | Seeding the binary/manifest and producer grants |
| [docs/architecture/README.md](docs/architecture/README.md) | Where this collector sits in Eshu |
| [docs/diagrams/README.md](docs/diagrams/README.md) | Architecture and claim-lifecycle diagrams with text versions |
| [docs/decisions/ADR-0001-collect-once-paged-emission.md](docs/decisions/ADR-0001-collect-once-paged-emission.md) | ADR-0001: collect-once paged emission for large walks |
| [config.example.yaml](config.example.yaml) | Annotated configuration example |
| [manifest.yaml](manifest.yaml) | Declared fact kinds and runtime contract |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Local gates and CI lanes |

## Related repos and canonical docs

- [Central Eshu documentation](https://github.com/eshu-hq/eshu/blob/main/docs/public/index.md)
  and [Start Here](https://github.com/eshu-hq/eshu/blob/main/docs/public/start-here.md):
  main Eshu docs site covering architecture, setup, query playbooks,
  and supply-chain traceability.
- [eshu](https://github.com/eshu-hq/eshu): Eshu core (claims, storage,
  reducer, query surface). Manifest declares compatibility with core
  `>=0.1.1 <0.2.0`. Core `v0.1.0` rejects the host scope cursor
  on results; the `0.1.1` floor assumes the next core
  release is the first to carry it. No such tag exists yet.
- [Collector Authoring Guide](https://github.com/eshu-hq/eshu/blob/main/docs/public/guides/collector-authoring.md)
  and [Community Extension Authoring](https://github.com/eshu-hq/eshu/blob/main/docs/public/extend/community-extension-authoring.md):
  canonical Eshu collector protocol and extension authoring docs.
- [eshu-sdk](https://github.com/eshu-hq/eshu-sdk): the collector
  contract this binary speaks (`eshu-sdk/collector v0.6.1`,
  `eshu-sdk/factschema v0.4.0`, `eshu-sdk/otel v0.1.0`, and
  `eshu-sdk/runtimecontract v0.6.1` pinned in `go.mod`).
- [eshu-extension-host](https://github.com/eshu-hq/eshu-extension-host):
  standalone host for running component collectors.
- [eshu-deploy](https://github.com/eshu-hq/eshu-deploy): Helm charts and
  Compose examples for deploying Eshu and its collectors.
- [Collector and Reducer Readiness](https://github.com/eshu-hq/eshu/blob/main/docs/public/reference/collector-reducer-readiness.md)
  and the [Repository Map](https://github.com/eshu-hq/eshu/blob/main/REPOSITORIES.md).

## Development

Go `1.26.12` (pinned in `go.mod`). Run `make ci` for vet, lint, format,
tidy, the 500-line `.go` cap, build, test, and race. Run
`go test ./... -run 'TestProducerFixtureConformance|TestSpecialtySeamConformance' -count=1`
to verify the offline producer fixture and schema conformance suite.
Tests run on local fixtures and HTTP stubs only and never call live AWS.

## Contributing, security, and license

See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. The
license is MIT; see [LICENSE](LICENSE). Source files also carry
`SPDX-License-Identifier: MIT`.

Report security problems privately through [GitHub Private Vulnerability
Reporting](https://github.com/eshu-hq/eshu-collector-aws-cloud/security/advisories/new); see the
[organization security policy](https://github.com/eshu-hq/.github/blob/main/SECURITY.md).
Do not open a public issue for a vulnerability.
