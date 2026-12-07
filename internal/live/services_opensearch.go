// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsopensearch "github.com/aws/aws-sdk-go-v2/service/opensearch"
	opensearchtypes "github.com/aws/aws-sdk-go-v2/service/opensearch/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

const maxOpenSearchDescribeBatch = 5

func listOpenSearch(ctx context.Context, cfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
	client := awsopensearch.NewFromConfig(cfg)
	region := cfg.Region

	listed, err := client.ListDomainNames(ctx, &awsopensearch.ListDomainNamesInput{})
	if err != nil {
		return nil, fmt.Errorf("opensearch list domain names: %w", err)
	}
	names := make([]string, 0, len(listed.DomainNames))
	for _, info := range listed.DomainNames {
		if name := strings.TrimSpace(aws.ToString(info.DomainName)); name != "" {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}

	var records []collector.Record
	var denials []optionalDenial
	describeDenied := false
	for start := 0; start < len(names); start += maxOpenSearchDescribeBatch {
		end := start + maxOpenSearchDescribeBatch
		if end > len(names) {
			end = len(names)
		}
		batch := names[start:end]
		described, err := client.DescribeDomains(ctx, &awsopensearch.DescribeDomainsInput{
			DomainNames: batch,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				if !describeDenied {
					denials = append(denials, newPermissionDenial("DescribeDomains", "region:"+region, "opensearch-domain-details-unavailable", code))
					describeDenied = true
				}
				for _, name := range batch {
					records = append(records, bareOpenSearchDomainRecord(name, region, identity))
				}
				continue
			}
			return nil, fmt.Errorf("opensearch describe domains: %w", err)
		}
		for _, dom := range described.DomainStatusList {
			records = append(records, openSearchDomainRecord(dom, region))
		}
	}
	return records, optionalReadDeniedFromSlice(denials)
}

func openSearchDomainARN(identity VerifiedIdentity, region, name string) string {
	accountID := strings.TrimSpace(identity.AccountID)
	region = strings.TrimSpace(region)
	name = strings.TrimSpace(name)
	if accountID == "" || region == "" || name == "" {
		return ""
	}
	partition := firstNonBlankString(identity.Partition, partitionForRegion(region))
	return "arn:" + partition + ":es:" + region + ":" + accountID + ":domain/" + name
}

func bareOpenSearchDomainRecord(name, region string, identity VerifiedIdentity) collector.Record {
	arn := openSearchDomainARN(identity, region, name)
	resourceID := firstNonBlankString(arn, name)
	row := record(resourceID, "opensearch", region, name, "domain")
	row.Resource = &collector.LiveResource{
		Region:             region,
		ServiceKind:        "opensearch",
		ResourceType:       awsv1.ResourceTypeOpenSearchDomain,
		ResourceID:         resourceID,
		Name:               name,
		ARN:                arn,
		Attributes:         map[string]any{},
		CorrelationAnchors: compactNonEmptyStrings(resourceID, arn, name),
		SourceRecordID:     resourceID,
	}
	row.TypedOnly = true
	return row
}

func openSearchDomainRecord(dom opensearchtypes.DomainStatus, region string) collector.Record {
	arn := strings.TrimSpace(aws.ToString(dom.ARN))
	name := strings.TrimSpace(aws.ToString(dom.DomainName))
	domainID := strings.TrimSpace(aws.ToString(dom.DomainId))
	resourceID := firstNonBlankString(arn, name, domainID)

	attrs := map[string]any{
		"engine_version":             strings.TrimSpace(aws.ToString(dom.EngineVersion)),
		"advanced_security_enabled":  dom.AdvancedSecurityOptions != nil && aws.ToBool(dom.AdvancedSecurityOptions.Enabled),
		"enforce_https":              dom.DomainEndpointOptions != nil && aws.ToBool(dom.DomainEndpointOptions.EnforceHTTPS),
		"node_to_node_encryption_on": dom.NodeToNodeEncryptionOptions != nil && aws.ToBool(dom.NodeToNodeEncryptionOptions.Enabled),
		"encryption_at_rest_enabled": dom.EncryptionAtRestOptions != nil && aws.ToBool(dom.EncryptionAtRestOptions.Enabled),
	}

	if dom.VPCOptions != nil && (strings.TrimSpace(aws.ToString(dom.VPCOptions.VPCId)) != "" || len(dom.VPCOptions.SubnetIds) > 0) {
		attrs["endpoint_type"] = "vpc"
		attrs["public_access_possible"] = false
		if vpcID := strings.TrimSpace(aws.ToString(dom.VPCOptions.VPCId)); vpcID != "" {
			attrs["vpc_id"] = vpcID
		}
		if subnetIDs := compactNonEmptyStrings(dom.VPCOptions.SubnetIds...); len(subnetIDs) > 0 {
			attrs["subnet_ids"] = subnetIDs
		}
		if sgIDs := compactNonEmptyStrings(dom.VPCOptions.SecurityGroupIds...); len(sgIDs) > 0 {
			attrs["security_group_ids"] = sgIDs
		}
	} else {
		attrs["endpoint_type"] = "public"
		attrs["public_access_possible"] = true
	}

	state := "active"
	if aws.ToBool(dom.Deleted) {
		state = "deleted"
	} else if aws.ToBool(dom.Processing) {
		state = "processing"
	}

	row := record(resourceID, "opensearch", region, firstNonBlankString(name, resourceID), "domain")
	row.Resource = &collector.LiveResource{
		Region:             region,
		ServiceKind:        "opensearch",
		ResourceType:       awsv1.ResourceTypeOpenSearchDomain,
		ResourceID:         resourceID,
		Name:               firstNonBlankString(name, resourceID),
		ARN:                arn,
		State:              state,
		Attributes:         attrs,
		CorrelationAnchors: compactNonEmptyStrings(resourceID, arn, name, domainID),
		SourceRecordID:     resourceID,
	}
	row.TypedOnly = true
	return row
}
