# IAM Read-Only Policy Reference

The AWS Cloud collector uses read-only AWS APIs across the 30 supported services
listed in `internal/live/config.go` (`SupportedServices`), plus STS caller
verification (`sts:GetCallerIdentity`) and optional cross-account `sts:AssumeRole`.
It never calls write, mutation, or data-plane secret retrieval APIs.

## Newly Added Attack-Surface Read Actions

If you are upgrading an existing cross-account read-only role to cover the
attack-surface collectors, add these actions:

- **EC2 Launch Templates**: `ec2:DescribeLaunchTemplates`, `ec2:DescribeLaunchTemplateVersions`
- **ELBv2 Access Logs & Target Health**: `elasticloadbalancing:DescribeLoadBalancerAttributes`, `elasticloadbalancing:DescribeTargetHealth`
- **Route 53 Private Zone VPC Associations**: `route53:GetHostedZone`
- **Auto Scaling (`autoscaling`)**: `autoscaling:DescribeAutoScalingGroups`
- **WAFv2 (`wafv2`)**: `wafv2:ListWebACLs`, `wafv2:GetWebACL`, `wafv2:ListResourcesForWebACL`, `wafv2:GetLoggingConfiguration`
- **OpenSearch (`opensearch`)**: `es:ListDomainNames`, `es:DescribeDomains`
- **VPC Topology & Flow Logs (`vpc`)**: `ec2:DescribeVpcEndpoints`, `ec2:DescribeVpcPeeringConnections`, `ec2:DescribeTransitGateways`, `ec2:DescribeTransitGatewayAttachments`, `ec2:DescribeRouteTables`, `ec2:DescribeFlowLogs`
- **CloudTrail (`cloudtrail`)**: `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`
- **ECS Container Instance Placement (`ecs`)**: `ecs:ListContainerInstances`, `ecs:DescribeContainerInstances` (resolves `aws_ecs_task -> aws_ec2_instance` placement on EC2-backed clusters; degrades cleanly to a `permission_denied` `aws_warning` on denial)
- **GuardDuty (`guardduty`)**: `guardduty:ListDetectors`, `guardduty:GetDetector`, `guardduty:ListPublishingDestinations`, `guardduty:DescribePublishingDestination`, `guardduty:ListFindings`, `guardduty:GetFindings`, `guardduty:GetFindingsStatistics` (if findings or statistics permissions are denied, detector resources still emit alongside a `permission_denied` `aws_warning`)
- **Security Hub (`securityhub`)**: `securityhub:DescribeHub`, `securityhub:GetEnabledStandards`, `securityhub:ListEnabledProductsForImport`, `securityhub:GetFindings` (if Security Hub is not subscribed in a region, `InvalidAccessException` degrades cleanly to a `service_skipped` `aws_warning`; if standards, products, or findings permissions are denied, `aws_securityhub_hub` still emits alongside a `permission_denied` `aws_warning`)
- **Inspector v2 (`inspector2`)**: `inspector2:BatchGetAccountStatus`, `inspector2:ListCoverage`, `inspector2:ListFindingAggregations`, `inspector2:ListFindings` (disabled accounts emit `aws_inspector2_account` with `state: "DISABLED"` and skip `ListCoverage`/`ListFindings`; unsubscribed errors degrade cleanly to `service_skipped` `aws_warning`; `AccessDenied` on status, coverage, aggregations, or findings degrades cleanly to `permission_denied` `aws_warning` while preserving any emitted `aws_inspector2_account` and marking truncated posture facts `TRUNCATED`)
- **SSM host inventory (`ssm_host_inventory`)**: `ssm:DescribeInstanceInformation`, `ssm:ListInventoryEntries` (read only for the explicit `ssm_host_inventory.targets` instance IDs: `DescribeInstanceInformation` filtered to those IDs, then `ListInventoryEntries` for the `AWS:Application` type on each online EC2 managed node; `AccessDeniedException` on either call degrades to a `permission_denied` `aws_warning` and emits no inventory for the affected hosts; the collector never creates, updates, or deletes an inventory association and never calls `GetInventory`, `SendCommand`, or any session API)
- **Trusted Advisor (`trustedadvisor`)**: `trustedadvisor:ListRecommendations`, `trustedadvisor:ListRecommendationResources` (account-global read in the control-plane region `us-east-1`; accounts without Business/Enterprise Support returning `SubscriptionRequiredException` or `OptInRequired` degrade cleanly to `service_skipped` `aws_warning`; `AccessDeniedException` degrades cleanly to `permission_denied` `aws_warning` while preserving any emitted `cloud_trusted_advisor_check` facts)

## Least-Privilege Read-Only JSON Policy (All 30 Services)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EshuCollectorIdentity",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EshuCollectorComputeAndLoadBalancing",
      "Effect": "Allow",
      "Action": [
        "autoscaling:DescribeAutoScalingGroups",
        "ec2:DescribeImages",
        "ec2:DescribeInstances",
        "ec2:DescribeLaunchTemplates",
        "ec2:DescribeLaunchTemplateVersions",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeSecurityGroupRules",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSubnets",
        "ec2:DescribeVolumes",
        "ec2:DescribeVpcs",
        "ecr:DescribeImages",
        "ecr:DescribeRepositories",
        "ecr:GetLifecyclePolicy",
        "ecr:ListTagsForResource",
        "ecs:DescribeClusters",
        "ecs:DescribeContainerInstances",
        "ecs:DescribeServices",
        "ecs:DescribeTaskDefinition",
        "ecs:DescribeTasks",
        "ecs:ListClusters",
        "ecs:ListContainerInstances",
        "ecs:ListServices",
        "ecs:ListTasks",
        "eks:DescribeAddon",
        "eks:DescribeCluster",
        "eks:DescribeNodegroup",
        "eks:ListAddons",
        "eks:ListClusters",
        "eks:ListNodegroups",
        "elasticloadbalancing:DescribeListeners",
        "elasticloadbalancing:DescribeLoadBalancerAttributes",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeRules",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth",
        "lambda:GetFunction",
        "lambda:ListAliases",
        "lambda:ListEventSourceMappings",
        "lambda:ListFunctions"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EshuCollectorNetworkingAndEdge",
      "Effect": "Allow",
      "Action": [
        "apigateway:GET",
        "cloudfront:ListDistributions",
        "ec2:DescribeFlowLogs",
        "ec2:DescribeRouteTables",
        "ec2:DescribeTransitGatewayAttachments",
        "ec2:DescribeTransitGateways",
        "ec2:DescribeVpcEndpoints",
        "ec2:DescribeVpcPeeringConnections",
        "route53:GetHostedZone",
        "route53:ListHostedZones",
        "route53:ListResourceRecordSets",
        "wafv2:GetLoggingConfiguration",
        "wafv2:GetWebACL",
        "wafv2:ListResourcesForWebACL",
        "wafv2:ListWebACLs"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EshuCollectorStorageDataAndMessaging",
      "Effect": "Allow",
      "Action": [
        "dynamodb:DescribeTable",
        "dynamodb:ListTables",
        "es:DescribeDomains",
        "es:ListDomainNames",
        "events:ListEventBuses",
        "events:ListRules",
        "rds:DescribeDBClusters",
        "rds:DescribeDBInstances",
        "rds:DescribeDBSubnetGroups",
        "s3:GetBucketLogging",
        "s3:GetBucketOwnershipControls",
        "s3:GetBucketPolicy",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketTagging",
        "s3:GetBucketVersioning",
        "s3:GetBucketWebsite",
        "s3:GetEncryptionConfiguration",
        "s3:GetReplicationConfiguration",
        "s3:ListAllMyBuckets",
        "s3:ListBucket",
        "secretsmanager:ListSecrets",
        "sns:GetTopicAttributes",
        "sns:ListSubscriptionsByTopic",
        "sns:ListTopics",
        "sqs:ListQueues"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EshuCollectorSecurityGovernanceAndOperations",
      "Effect": "Allow",
      "Action": [
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "guardduty:DescribePublishingDestination",
        "guardduty:GetDetector",
        "guardduty:GetFindings",
        "guardduty:GetFindingsStatistics",
        "guardduty:ListDetectors",
        "guardduty:ListFindings",
        "guardduty:ListPublishingDestinations",
        "iam:GetOpenIDConnectProvider",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "iam:GetRole",
        "iam:GetRolePolicy",
        "iam:GetUser",
        "iam:GetUserPolicy",
        "iam:ListAccountAliases",
        "iam:ListAttachedRolePolicies",
        "iam:ListAttachedUserPolicies",
        "iam:ListInstanceProfiles",
        "iam:ListOpenIDConnectProviders",
        "iam:ListPolicies",
        "iam:ListRolePolicies",
        "iam:ListRoles",
        "iam:ListUserPolicies",
        "iam:ListUsers",
        "inspector2:BatchGetAccountStatus",
        "inspector2:ListCoverage",
        "inspector2:ListFindingAggregations",
        "inspector2:ListFindings",
        "kms:DescribeKey",
        "kms:GetKeyRotationStatus",
        "kms:ListAliases",
        "kms:ListGrants",
        "kms:ListKeyPolicies",
        "kms:ListKeys",
        "kms:ListResourceTags",
        "logs:DescribeLogGroups",
        "securityhub:DescribeHub",
        "securityhub:GetEnabledStandards",
        "securityhub:GetFindings",
        "securityhub:ListEnabledProductsForImport",
        "ssm:DescribeInstanceInformation",
        "ssm:DescribeParameters",
        "ssm:ListInventoryEntries",
        "tag:GetResources",
        "trustedadvisor:ListRecommendationResources",
        "trustedadvisor:ListRecommendations"
      ],
      "Resource": "*"
    }
  ]
}
```

## Service-by-Service Breakdown

| Service (`allowed_services`) | AWS IAM Actions | Notes |
|---|---|---|
| `apigateway` | `apigateway:GET` | Covers REST API v1 and HTTP/WebSocket API v2 GET endpoints (`GetRestApis`, `GetDomainNames`, `GetApis`, `GetDomainNames`). |
| `autoscaling` | `autoscaling:DescribeAutoScalingGroups` | **New.** Group capacity, subnets, launch template ref, target groups, and instance membership. |
| `cloudfront` | `cloudfront:ListDistributions` | Global service (read once per claim). |
| `cloudtrail` | `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, plus optional `cloudtrail:LookupEvents` | **Updated.** `GetTrailStatus` degrades via `aws_warning` on denial. Audit event logs are never read unless dual opt-in bounded finding-anchored enrichment is enabled (`ESHU_AWS_CLOUDTRAIL_LOOKUP_ENABLED=true` and `cloudtrail_lookup.enabled: true`), which calls `cloudtrail:LookupEvents` under hard caps (max 20 anchors per account-region, 24h window, 5 pages / 50 events per anchor, 1 req/s limiter) and emits allowlist-redacted `aws_cloudtrail_activity_summary` tuples only (degrading via `permission_denied` `aws_warning` if denied). |
| `cloudwatchlogs` | `logs:DescribeLogGroups` | Metadata only; log streams and events stay unread. |
| `dynamodb` | `dynamodb:ListTables`, `dynamodb:DescribeTable` | Metadata and encryption config only; item data stays unread. |
| `ec2` | `ec2:DescribeVpcs`, `ec2:DescribeSubnets`, `ec2:DescribeSecurityGroups`, `ec2:DescribeSecurityGroupRules`, `ec2:DescribeNetworkInterfaces`, `ec2:DescribeInstances`, `ec2:DescribeImages`, `ec2:DescribeVolumes`, `ec2:DescribeLaunchTemplates`, `ec2:DescribeLaunchTemplateVersions` | **Updated.** `DescribeSecurityGroupRules`, `DescribeImages`, `DescribeLaunchTemplates`, and `DescribeLaunchTemplateVersions` degrade gracefully on denial. `UserData` is never emitted. |
| `ecr` | `ecr:DescribeRepositories`, `ecr:ListTagsForResource`, `ecr:DescribeImages`, `ecr:GetLifecyclePolicy` | Repository, image digest/tag, and policy metadata. |
| `ecs` | `ecs:ListClusters`, `ecs:DescribeClusters`, `ecs:ListServices`, `ecs:DescribeServices`, `ecs:ListTasks`, `ecs:DescribeTasks`, `ecs:DescribeTaskDefinition`, `ecs:ListContainerInstances`, `ecs:DescribeContainerInstances` | **Updated.** `ListContainerInstances` and `DescribeContainerInstances` resolve EC2 host placement for EC2-backed tasks and degrade cleanly on denial. Requires `source.redactionKeyEnv: ESHU_AWS_REDACTION_KEY` for container env redaction. |
| `eks` | `eks:ListClusters`, `eks:DescribeCluster`, `eks:ListNodegroups`, `eks:DescribeNodegroup`, `eks:ListAddons`, `eks:DescribeAddon`, plus `iam:ListOpenIDConnectProviders`, `iam:GetOpenIDConnectProvider` | Optional OIDC calls degrade cleanly on denial. |
| `elbv2` | `elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeLoadBalancerAttributes`, `elasticloadbalancing:DescribeListeners`, `elasticloadbalancing:DescribeRules`, `elasticloadbalancing:DescribeTargetGroups`, `elasticloadbalancing:DescribeTargetHealth` | **Updated.** `DescribeLoadBalancerAttributes` and `DescribeTargetHealth` degrade cleanly on denial. |
| `eventbridge` | `events:ListEventBuses`, `events:ListRules` | Bus and rule metadata only. |
| `guardduty` | `guardduty:ListDetectors`, `guardduty:GetDetector`, `guardduty:ListPublishingDestinations`, `guardduty:DescribePublishingDestination`, `guardduty:ListFindings`, `guardduty:GetFindings`, `guardduty:GetFindingsStatistics` | **Updated.** Collects detector configuration, publishing destinations, bounded active findings (including multi-resource `AttackSequence` findings) as sanitized `cloud_security_finding` summaries, and archived finding counts via `GetFindingsStatistics` (never raw finding descriptions, request parameters, credentials, filter criteria, threat intel sets, or IP sets). If `ListFindings`, `GetFindings`, or `GetFindingsStatistics` returns `AccessDenied`, `aws_guardduty_detector` is still emitted with a `permission_denied` `aws_warning`. |
| `iam` | `iam:ListAccountAliases`, `iam:ListRoles`, `iam:GetRole`, `iam:ListAttachedRolePolicies`, `iam:ListRolePolicies`, `iam:GetRolePolicy`, `iam:ListUsers`, `iam:GetUser`, `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, `iam:GetUserPolicy`, `iam:ListPolicies`, `iam:ListInstanceProfiles`, `iam:ListOpenIDConnectProviders`, `iam:GetOpenIDConnectProvider`, `iam:GetPolicy`, `iam:GetPolicyVersion` | Global service (read once per claim). Reads normalized statements only; `ListAccountAliases` emits an `aws_account` display-name resource and degrades cleanly on denial. |
| `inspector2` | `inspector2:BatchGetAccountStatus`, `inspector2:ListCoverage`, `inspector2:ListFindingAggregations`, `inspector2:ListFindings` | **Updated.** Collects account scan feature status, fleet finding severity counts via `ListFindingAggregations` (`ACCOUNT`), full paginated `ListCoverage` + `ListFindings` per-resource `cloud_resource_vulnerability_posture` rollups (EC2, ECR image, Lambda, AMI) with explicit `TRUNCATED` status if the read stops early, and bounded enriched `cloud_security_finding` summaries (with Security Hub `dedup_key` parity; never persists raw `Description`, vulnerable package `FilePath`, exploit prose, or code snippets). Disabled accounts skip `ListCoverage`/`ListFindings`; unsubscribed accounts emit `service_skipped`; `AccessDenied` degrades via `permission_denied` `aws_warning`. |
| `kms` | `kms:ListKeys`, `kms:DescribeKey`, `kms:ListAliases`, `kms:ListGrants`, `kms:ListResourceTags`, `kms:ListKeyPolicies`, `kms:GetKeyRotationStatus` | Key metadata, rotation status, grants, tags, and policy names; never calls `GetKeyPolicy`, `Decrypt`, or `GenerateDataKey`. |
| `lambda` | `lambda:ListFunctions`, `lambda:GetFunction`, `lambda:ListAliases`, `lambda:ListEventSourceMappings` | Configuration only; deployment packages stay unread. |
| `opensearch` | `es:ListDomainNames`, `es:DescribeDomains` | **New.** AWS uses the `es:` IAM namespace for OpenSearch Service domains. Access policies and master user options are never emitted. |
| `rds` | `rds:DescribeDBInstances`, `rds:DescribeDBClusters`, `rds:DescribeDBSubnetGroups` | Instance, cluster, and subnet group posture metadata. |
| `route53` | `route53:ListHostedZones`, `route53:GetHostedZone`, `route53:ListResourceRecordSets` | **Updated.** Global service; `GetHostedZone` is called for private zones and degrades cleanly on denial. |
| `s3` | `s3:ListAllMyBuckets`, `s3:ListBucket`, `s3:GetBucketPolicy`, `s3:GetBucketPolicyStatus`, `s3:GetBucketOwnershipControls`, `s3:GetBucketPublicAccessBlock`, `s3:GetEncryptionConfiguration`, `s3:GetBucketVersioning`, `s3:GetBucketLogging`, `s3:GetReplicationConfiguration`, `s3:GetBucketWebsite`, `s3:GetBucketTagging` | Bucket posture metadata only; `s3:ListBucket` is required by `HeadBucket` (`s3:GetObject` and `s3:ListObjects*` are never called). |
| `secretsmanager` | `secretsmanager:ListSecrets` | Secret metadata only; never calls `secretsmanager:GetSecretValue`. |
| `securityhub` | `securityhub:DescribeHub`, `securityhub:GetEnabledStandards`, `securityhub:ListEnabledProductsForImport`, `securityhub:GetFindings` | **New.** Collects hub configuration, enabled standard ARNs, product subscription ARNs, and bounded active findings as sanitized `cloud_security_finding` summaries (with canonical GuardDuty `dedup_key` parity; never persists raw `Description`, `Remediation`, `Note`, `UserDefinedFields`, `ProductFields` dumps, or network/process payloads). Unsubscribed accounts (`InvalidAccessException`) emit a `service_skipped` `aws_warning`; `AccessDenied` on standards/products/findings degrades via `permission_denied` `aws_warning` while preserving `aws_securityhub_hub`. |
| `sns` | `sns:ListTopics`, `sns:GetTopicAttributes`, `sns:ListSubscriptionsByTopic` | Topic attributes and subscription targets. |
| `sqs` | `sqs:ListQueues` | Queue URLs and metadata. |
| `ssm` | `ssm:DescribeParameters`, `tag:GetResources` | Parameter metadata and tags only; never calls `ssm:GetParameter*` for values. Does not read managed-node inventory. |
| `ssm_host_inventory` | `ssm:DescribeInstanceInformation`, `ssm:ListInventoryEntries` | **New.** Opt-in service, separate from `ssm`. Reads only the instance IDs listed in `ssm_host_inventory.targets`: a paginated `DescribeInstanceInformation` read per region, filtered to those IDs, then paginated `ListInventoryEntries` (`AWS:Application` only) per online EC2 managed node. Emits `aws_ssm_host_application` (six allowlisted row fields: name, version, release, epoch, package ID, architecture) and `aws_ssm_host_platform` (platform type, name, version). Hostnames, IP addresses, URLs, summaries, and every other inventory type are never emitted. `AccessDeniedException` degrades via `permission_denied` `aws_warning`. The AWS Service Authorization Reference lists no resource types for either action, so both take `Resource: "*"`. |
| `trustedadvisor` | `trustedadvisor:ListRecommendations`, `trustedadvisor:ListRecommendationResources` | **New.** Global service (read once per claim in control-plane region `us-east-1`). Emits `cloud_trusted_advisor_check` and `cloud_trusted_advisor_resource` v1 facts with normalized resource ARNs/anchors, canonical Security Hub `dedup_key` parity, and explicit metadata key allowlisting (never persists PII keys such as `email`, `phone`, `owner_name`, or calls mutating `Update*`/`BatchUpdate*` APIs). Accounts lacking Business/Enterprise Support (`SubscriptionRequiredException`, `OptInRequired`) emit `service_skipped`; `AccessDeniedException` degrades via `permission_denied` `aws_warning`. |
| `vpc` | `ec2:DescribeVpcEndpoints`, `ec2:DescribeVpcPeeringConnections`, `ec2:DescribeTransitGateways`, `ec2:DescribeTransitGatewayAttachments`, `ec2:DescribeRouteTables`, `ec2:DescribeFlowLogs` | **New.** Each `Describe*` call degrades individually on denial via `aws_warning`. Flow log payloads are never read. |
| `wafv2` | `wafv2:ListWebACLs`, `wafv2:GetWebACL`, `wafv2:ListResourcesForWebACL`, `wafv2:GetLoggingConfiguration` | **New.** Scans `REGIONAL` per region and `CLOUDFRONT` in `us-east-1`. Rule summaries only; raw expressions/IP sets stay excluded. |

`ssm:DescribeInstanceInformation` and `ssm:ListInventoryEntries` are needed
only when `ssm_host_inventory` is in `allowed_services`. Leave them out of the
role if you select `ssm` alone.

For cross-account collection (`target_scopes.assume_role`), the collector's
execution role additionally needs `sts:AssumeRole` targeting the cross-account
role ARN in the destination account.

## Delegated administrator findings (`delegated_admin.enabled`)

The delegated-admin findings opt-in needs no additional IAM actions. The
same `guardduty:ListFindings`/`GetFindings`, `securityhub:GetFindings`, and
`inspector2:ListFindings` calls above return member-account findings only
when the claim account is registered in AWS Organizations as the delegated
administrator for that service; that registration is an AWS-side grant the
organization management account controls, not something this policy can
give or withhold. Without it, enabling the opt-in changes nothing AWS
returns. With it, the read-only role can read member findings (metadata
summaries only, the same redaction as claim-account findings), so scope the
opt-in with `delegated_admin.member_account_ids` and the per-member caps
described in the [scanner configuration reference](configuration-scanners.md#delegated-administrator-accounts).
Inspector v2 posture, Trusted Advisor, and every other service keep
reading the claim account only.
