# Documentation

Documentation map for `eshu-collector-aws-cloud`, the standalone Eshu
collector that reads control-plane metadata from one AWS account across
30 supported services and emits versioned fact families for Eshu core.
It reads metadata only, makes no writes to AWS, and never inspects data
contents.

Start with getting started (fixture mode needs no AWS account), then
review the IAM policy and configuration reference.

| Document | What's in it |
|---|---|
| [Getting started](getting-started/README.md) | Run fixture mode locally, then see how the host runs it |
| [IAM Read-Only Policy](reference/iam-readonly-policy.md) | Least-privilege IAM read actions across all 30 supported services |
| [Configuration](reference/configuration.md) | Config fields, env vars, credentials, retries, and limits |
| [Scanner configuration](reference/configuration-scanners.md) | Delegated-admin findings, Inspector v2 posture cycles, SSM host inventory, and CloudTrail lookup |
| [Facts](reference/facts.md) | Every emitted fact kind, mirroring `manifest.yaml` |
| [Reference index](reference/README.md) | Configuration, facts, and IAM policy reference index |
| [Concepts](concepts/README.md) | The claim contract, denial handling, and security boundaries |
| [Operate](guides/operate.md) | Building the image and reading health lines, logs, and statuses |
| [Troubleshoot](guides/troubleshoot.md) | Diagnosing config, STS, partial-result, and timeout issues |
| [Seed](guides/seed.md) | Seeding the collector binary/manifest and producer grants |
| [Release](guides/release.md) | Cutting a version tag and re-pinning digests |
| [Architecture](architecture/README.md) | Where this collector sits in Eshu |
| [Diagrams](diagrams/README.md) | Every diagram, with captions and text versions |
| [ADR-0001](decisions/ADR-0001-collect-once-paged-emission.md) | Collect-once paged emission for large walks |
| [Contributing](../CONTRIBUTING.md) | Local gates and CI lanes before opening a pull request |

For protocol-level collector and extension authoring guidance across
Eshu, see the canonical docs in `eshu-hq/eshu`:

- [Collector Authoring Guide](https://github.com/eshu-hq/eshu/blob/main/docs/public/guides/collector-authoring.md)
- [Community Extension Authoring](https://github.com/eshu-hq/eshu/blob/main/docs/public/extend/community-extension-authoring.md)

The [top-level README](../README.md) has the quickstart, permissions
summary, and environment variable reference.
