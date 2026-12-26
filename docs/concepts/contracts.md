# The claim contract

A collector is a program Eshu runs for one job at a time.
This one looks at one AWS account, in the regions and
services the config names, and reports what exists. Eshu
core stores and connects those reports later. The
collector's whole job is to look carefully and report
honestly, including about the things it couldn't see.

See [diagrams](../diagrams/README.md) for the placement
diagram and the one-claim sequence, with captions and text
versions.

## One claim, start to finish

Data in is one claim (ids, scope, attempt, deadline) plus
config. The collector parses the config, confirms the
credentials belong to the target account through STS, then
reads each allowed service in each allowed region. Data out
is one result holding facts and statuses, with a state of
complete, partial (some reads were denied), or terminal
(failed for good).

Large results split into pages on `v1alpha3`. The host
re-invokes with a continuation cursor until the final page,
and a resumed call re-collects and checks the data still
matches what earlier pages were built from. If it drifted,
the run fails so the host retries from the start, rather
than committing torn evidence. `v1alpha1` keeps the older
single-result shape.

Two modes: live mode (config has no `source.input`) lists
live AWS resources; file mode (`source.input` names a JSON
report like `testdata/complete.json`) exists for fixtures
and local runs. A present-but-empty value counts as absent.

## What it can read

The collector can read 30 services, per `SupportedServices`
in `internal/live/config.go`: `apigateway`, `autoscaling`, `cloudfront`,
`cloudtrail`, `cloudwatchlogs`, `dynamodb`, `ec2`, `ecr`, `ecs`, `eks`,
`elbv2`, `eventbridge`, `guardduty`, `iam`, `inspector2`, `kms`, `lambda`, `opensearch`,
`rds`, `route53`, `s3`, `secretsmanager`, `securityhub`, `sns`, `sqs`, `ssm`,
`ssm_host_inventory`, `trustedadvisor`, `vpc`, and `wafv2`.
Other names are rejected. Reader depth varies by service,
so read that list as "what the code can read," not "every
setting gets reported."

Fact kinds are in [facts](../reference/facts.md), which
mirrors `manifest.yaml`.

## When AWS says no

Permission denials get handled two ways. A denial on a core
listing call fails that service's read (emitting a structured `aws_warning`
with `warning_kind: "loader_failed"` and `error_class: "access_denied"` when
other services keep the claim alive). Throttled reads retry first (see
[retry and throttling](../reference/configuration.md#retry-and-throttling)). A denial on a reviewed optional or
per-subresource call degrades instead: the result becomes partial, an
`aws_warning` (`warning_kind: "permission_denied"`, `error_class: "access_denied"`
or `"permission_denied"`) names the denied operation and resource, and the unread
setting stays unknown rather than being reported as "off." Today that
optional set covers EC2 `DescribeSecurityGroupRules`, `DescribeImages`,
`DescribeLaunchTemplates`, and `DescribeLaunchTemplateVersions`; ELBv2
`DescribeLoadBalancerAttributes` and `DescribeTargetHealth`; Route 53
`GetHostedZone` (for private zones); EKS `iam:ListOpenIDConnectProviders`;
Lambda `ListEventSourceMappings`; S3 bucket posture/policy getters; KMS detail
reads; IAM inline/attached policy reads; WAFv2 `GetWebACL`,
`GetLoggingConfiguration`, `ListResourcesForWebACL`, and `CLOUDFRONT` scope;
OpenSearch `DescribeDomains`; per-subresource VPC `Describe*` calls;
CloudTrail `GetTrailStatus`; GuardDuty detector/destination reads
plus bounded active finding collection (`ListFindings` and batched
`GetFindings`, degrading to a `permission_denied` `aws_warning` on
`AccessDenied` while preserving detector emission); and Security Hub hub
reads (unsubscribed accounts returning `InvalidAccessException` degrade to a
`service_skipped` `aws_warning`, and `AccessDenied` on `GetEnabledStandards`,
`ListEnabledProductsForImport`, or `GetFindings` degrades to a
`permission_denied` `aws_warning` while preserving `aws_securityhub_hub`); and
Inspector v2 reads (`DISABLED`/`DISABLING` accounts emit `aws_inspector2_account`
with `state: "DISABLED"` and skip `ListCoverage`/`ListFindings`; unsubscribed
errors degrade to a `service_skipped` `aws_warning`; `AccessDenied` on
`BatchGetAccountStatus`, `ListCoverage`, `ListFindingAggregations`, or
`ListFindings` degrades to a `permission_denied` `aws_warning` while preserving
any emitted `aws_inspector2_account` and marking incomplete posture facts
`TRUNCATED`; the vulnerability posture is read last, and a read the claim
deadline, another read error, or the record budget cuts keeps its rows marked
`TRUNCATED` with a `posture-truncated` warning, see
[Inspector v2 reads](../reference/configuration-scanners.md#inspector-v2-reads)); and
Trusted Advisor v2 reads (global once-per-account scan in the
control-plane region using `ListRecommendations` and
`ListRecommendationResources`; accounts without Business/Enterprise Support
returning `SubscriptionRequiredException` or `OptInRequired` degrade cleanly to
a `service_skipped` `aws_warning`, and `AccessDeniedException` on
`ListRecommendations` or `ListRecommendationResources` degrades to a
`permission_denied` `aws_warning` while preserving any emitted
`cloud_trusted_advisor_check` facts).

SSM host inventory (`ssm_host_inventory`) degrades per host. Each
configured target that is not admitted contributes no fact, and the
targets are counted into one `aws_warning` per reason: a denied
`DescribeInstanceInformation` or `ListInventoryEntries` is
`permission_denied`; a target that is not an online SSM-managed EC2
node, or has no current dated capture, is `service_skipped`; a read
that broke off, came back incoherent, or breached a ceiling is
`loader_failed`. Hosts that were admitted keep their facts. Only a
non-denial failure of the discovery call itself (a throttle, say) fails
the service's read like any other loader. These warnings never name an
instance.

Hold onto this rule: a warning proves a thing was unread. It
never proves the thing is absent.
