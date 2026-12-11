// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-sdk/collector/marker"
)

// withoutIdentity adapts readers whose API does not need the verified caller
// identity. EC2 consumes it to construct resource ARNs.
func withoutIdentity(load func(context.Context, aws.Config) ([]collector.Record, error)) Loader {
	return func(ctx context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
		return load(ctx, cfg)
	}
}

// loaders is the production service registry: every allowed_services name
// resolves to the live reader that mirrors the in-tree scanner's read
// surface for that service. Test fakes replace Collector.Loaders instead of
// this table.
var loaders = map[string]Loader{
	"apigateway":     withoutIdentity(listAPIGateway),
	"autoscaling":    withoutIdentity(listAutoScaling),
	"cloudfront":     withoutIdentity(listCloudFront),
	"cloudtrail":     listCloudTrail,
	"cloudwatchlogs": withoutIdentity(listCloudWatchLogs),
	"dynamodb":       withoutIdentity(listDynamoDB),
	"ec2":            listEC2,
	"ecr":            withoutIdentity(listECR),
	// ecs runs unkeyed here and fails closed: CollectReport replaces this
	// entry with the keyed listECS reader before source acquisition.
	"ecs": func(ctx context.Context, cfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
		return listECSWithIdentity(ctx, cfg, identity, marker.Key{})
	},
	"eks":            listEKS,
	"elbv2":          withoutIdentity(listELBV2),
	"eventbridge":    withoutIdentity(listEventBridge),
	"guardduty":      listGuardDuty,
	"iam":            listIAM,
	"inspector2":     listInspector2,
	"kms":            listKMS,
	"lambda":         withoutIdentity(listLambda),
	"opensearch":     listOpenSearch,
	"rds":            withoutIdentity(listRDS),
	"route53":        withoutIdentity(listRoute53),
	"s3":             listS3,
	"secretsmanager": withoutIdentity(listSecretsManager),
	"securityhub":    listSecurityHub,
	"sns":            withoutIdentity(listSNS),
	"sqs":            withoutIdentity(listSQS),
	"ssm":            withoutIdentity(listSSM),
	// ssm_host_inventory runs unconfigured here and fails closed:
	// CollectReport replaces this entry with the reader bound to the
	// activation's explicit targets and limits.
	"ssm_host_inventory": listSSMHostInventory,
	"trustedadvisor":     listTrustedAdvisor,
	"vpc":                listVPC,
	"wafv2":              withoutIdentity(listWAFv2),
}

// globalServices are account-global APIs: listing them once (in the first
// configured region) covers the account, and repeating them per region would
// only duplicate records the Collect dedup would collapse anyway.
var globalServices = map[string]bool{
	"cloudfront":     true,
	"iam":            true,
	"route53":        true,
	"trustedadvisor": true,
}

func partitionForRegion(region string) string {
	switch {
	case strings.HasPrefix(region, "us-gov-"):
		return "aws-us-gov"
	case strings.HasPrefix(region, "cn-"):
		return "aws-cn"
	case strings.HasPrefix(region, "us-iso-"):
		return "aws-iso"
	case strings.HasPrefix(region, "us-isob-"):
		return "aws-iso-b"
	case strings.HasPrefix(region, "us-isoe-"), strings.HasPrefix(region, "eu-isoe-"):
		return "aws-iso-e"
	case strings.HasPrefix(region, "us-isof-"):
		return "aws-iso-f"
	default:
		return "aws"
	}
}
