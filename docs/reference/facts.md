# Fact kinds

This page mirrors `spec.emittedFacts` in
[manifest.yaml](../../manifest.yaml): 26 kinds, all at
schema `1.0.0`. Confidence is `reported`.
Update this page whenever you change `manifest.yaml`. They
have to move together.

| Kind | What one fact says |
|---|---|
| `aws_resource` | One AWS thing exists (a bucket, a function, a VPC, ...) |
| `aws_relationship` | One link between two AWS things |
| `aws_image_reference` | One container image tag or digest seen in ECR |
| `aws_warning` | Something couldn't be read, and what's missing |
| `aws_service_attempt` | One service was attempted in one region, and whether it succeeded, degraded, or failed (a clean empty read still counts as succeeded; finding collection disabled with `max_findings: 0` records `degraded`) |
| `s3_bucket_posture` | One bucket's safety settings, summarised |
| `aws_dns_record` | One Route 53 DNS record |
| `aws_security_group_rule` | One firewall rule on a security group |
| `aws_iam_permission` | One IAM permission statement |
| `aws_iam_principal` | One IAM role identity (ARN, name, path), so trust statements can be tied to the role they belong to |
| `aws_iam_trust_policy` | One statement from an IAM role's trust policy: effect, actions, who may assume the role, and condition names. A Kubernetes service-account subject appears only as a fingerprint, never as plain text, and a glob subject is flagged as broad instead of fingerprinted |
| `aws_resource_policy_permission` | One permission statement from a resource policy |
| `ec2_instance_posture` | One EC2 instance's safety settings |
| `rds_instance_posture` | One RDS database instance's safety settings |
| `s3_external_principal_grant` | One bucket-policy grant to an outside account |
| `cloud_security_finding` | One sanitized security finding summary (for example GuardDuty, Security Hub, or Inspector v2 active finding) |
| `cloud_resource_vulnerability_posture` | One per-resource vulnerability scan coverage and severity/remediation rollup (for example Inspector v2 EC2, ECR image, Lambda, and AMI posture) |
| `cloud_trusted_advisor_check` | One AWS Trusted Advisor v2 recommendation/check summary with status and resource counts |
| `cloud_trusted_advisor_resource` | One evaluated AWS resource under a Trusted Advisor check with normalized target identity and allowlisted metadata |
| `aws_cloudtrail_activity_summary` | One allowlist-redacted bounded CloudTrail activity tuple anchored to a non-sample GuardDuty finding (emitted only when dual opt-in `ESHU_AWS_CLOUDTRAIL_LOOKUP_ENABLED=true` and `cloudtrail_lookup.enabled: true` are both set) |
| `aws_ssm_host_application` | One allowlisted `AWS:Application` inventory row (name, version, release, epoch, package ID, architecture) for one EC2 managed node in one dated SSM inventory capture. An observation, not a vulnerability finding |
| `aws_ssm_host_platform` | One EC2 managed node's platform type, name, and version from `DescribeInstanceInformation`, with the time it was observed and no inventory capture time |
| `cloud.resource` | Canonical multi-cloud resource observation emitted alongside `aws_resource` with `provider: "aws"` |
| `cloud.relationship` | Canonical multi-cloud relationship observation emitted alongside `aws_relationship` with `provider: "aws"` |
| `cloud.dns_record` | Canonical multi-cloud DNS record observation emitted alongside `aws_dns_record` with `provider: "aws"` |
| `cloud.warning` | Canonical multi-cloud collection warning emitted alongside `aws_warning` with `provider: "aws"` |

Live AWS claims emit only the registered canonical and typed fact kinds
declared in `manifest.yaml`. `aws_tag_observation` is not declared because
it has no checked-in SDK schema.

The two `aws_ssm_host_*` kinds are emitted only by the opt-in
`ssm_host_inventory` service; see
[scanner configuration](configuration-scanners.md#ssm-host-inventory).

Which services feed these kinds, and how denials degrade, is
in [contracts](../concepts/contracts.md). Grants for the
core kinds are in the [seed guide](../guides/seed.md).
