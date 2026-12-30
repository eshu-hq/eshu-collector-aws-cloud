# Security Policy

## Supported Versions

Security fixes target the latest tagged release and `main`.

| Version | Supported |
| --- | --- |
| Latest | Yes |
| Older | No |

## Reporting a Vulnerability

Do not open a public GitHub issue for a security vulnerability.

Report security vulnerabilities privately through GitHub Private Vulnerability Reporting:

- [Report a vulnerability in `eshu-collector-aws-cloud`](https://github.com/eshu-hq/eshu-collector-aws-cloud/security/advisories/new)
- [Eshu organization security policy](https://github.com/eshu-hq/.github/blob/main/SECURITY.md)

Include the affected release tag or commit, clear reproduction steps or proof of concept, and an assessment of potential impact so maintainers can triage and respond quickly.

## Security Expectations for `eshu-collector-aws-cloud`

- **Credentials and session tokens:** AWS credentials and session tokens are accepted only through the standard AWS SDK v2 credential chain (IRSA web identity, ECS/EKS task role, EC2 instance profile, or environment/shared-config credentials) and, for cross-account assumption (`target_scopes.assume_role`), role metadata supplied via stdin `Request.Config`. Static credential keys in configuration files are rejected. Credentials and session tokens are never passed on command-line arguments (`argv`), never logged to stderr, and never placed in telemetry labels or emitted facts.
- **Least-privilege read-only IAM:** Configure the collector with read-only IAM policies scoped to the enabled `allowed_services` (see [docs/reference/iam-readonly-policy.md](docs/reference/iam-readonly-policy.md)). The collector reads control-plane metadata only, performs no AWS mutations, and never reads data-plane contents (such as S3 object bodies, SQS/SNS message payloads, Secrets Manager secret values, or SSM parameter values).
- **Secrets and repository hygiene:** Never commit AWS credentials, session tokens, private keys, or account-specific secrets to this repository. Sensitive fields such as ECS and Lambda environment values are redacted before fact emission, and source URIs containing embedded credentials are rejected.
