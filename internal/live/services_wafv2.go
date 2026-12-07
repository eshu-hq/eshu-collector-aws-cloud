// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awswafv2 "github.com/aws/aws-sdk-go-v2/service/wafv2"
	wafv2types "github.com/aws/aws-sdk-go-v2/service/wafv2/types"
	"github.com/aws/smithy-go"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

var wafv2RegionalResourceTypes = []wafv2types.ResourceType{
	wafv2types.ResourceTypeApplicationLoadBalancer,
	wafv2types.ResourceTypeApiGateway,
	wafv2types.ResourceTypeAppsync,
	wafv2types.ResourceTypeCognitioUserPool,
	wafv2types.ResourceTypeAppRunnerService,
	wafv2types.ResourceTypeVerifiedAccessInstance,
	wafv2types.ResourceTypeAmplify,
}

func listWAFv2(ctx context.Context, cfg aws.Config) ([]collector.Record, error) {
	client := awswafv2.NewFromConfig(cfg)
	region := cfg.Region
	scopes := []wafv2types.Scope{wafv2types.ScopeRegional}
	if region == "us-east-1" {
		scopes = append(scopes, wafv2types.ScopeCloudfront)
	}

	var records []collector.Record
	var denials []optionalDenial
	for _, scope := range scopes {
		summaries, scopeDenials, err := listWAFv2WebACLsForScope(ctx, client, region, scope)
		if err != nil {
			return nil, err
		}
		denials = append(denials, scopeDenials...)
		for _, summary := range summaries {
			row, itemDenials, err := buildWAFv2WebACLRecord(ctx, client, region, scope, summary)
			if err != nil {
				return nil, err
			}
			denials = append(denials, itemDenials...)
			records = append(records, row)
		}
	}
	return records, optionalReadDeniedFromSlice(denials)
}

func listWAFv2WebACLsForScope(ctx context.Context, client *awswafv2.Client, region string, scope wafv2types.Scope) ([]wafv2types.WebACLSummary, []optionalDenial, error) {
	var summaries []wafv2types.WebACLSummary
	var denials []optionalDenial
	var nextMarker *string
	seenMarkers := make(map[string]struct{})
	for pages := 0; ; pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("ListWebACLs", "region:"+region+":scope:"+string(scope), maxLivePaginationPages))
			break
		}
		out, err := client.ListWebACLs(ctx, &awswafv2.ListWebACLsInput{
			Scope:      scope,
			Limit:      aws.Int32(100),
			NextMarker: nextMarker,
		})
		if err != nil {
			if scope == wafv2types.ScopeCloudfront {
				if code, denied := apiAccessDeniedCode(err); denied {
					denials = append(denials, newPermissionDenial("ListWebACLs", "scope:CLOUDFRONT", "wafv2-cloudfront-web-acls-unavailable", code))
					return nil, denials, nil
				}
			}
			return nil, nil, fmt.Errorf("wafv2 list web acls (%s): %w", scope, err)
		}
		summaries = append(summaries, out.WebACLs...)
		marker := strings.TrimSpace(aws.ToString(out.NextMarker))
		if marker == "" {
			break
		}
		if _, dup := seenMarkers[marker]; dup {
			denials = append(denials, newPaginationTokenCycleDenial("ListWebACLs", "region:"+region+":scope:"+string(scope)))
			break
		}
		seenMarkers[marker] = struct{}{}
		nextMarker = aws.String(marker)
	}
	return summaries, denials, nil
}

func buildWAFv2WebACLRecord(ctx context.Context, client *awswafv2.Client, region string, scope wafv2types.Scope, summary wafv2types.WebACLSummary) (collector.Record, []optionalDenial, error) {
	arn := strings.TrimSpace(aws.ToString(summary.ARN))
	name := strings.TrimSpace(aws.ToString(summary.Name))
	id := strings.TrimSpace(aws.ToString(summary.Id))
	resourceID := firstNonBlankString(arn, id, name)
	var denials []optionalDenial

	attrs := map[string]any{
		"scope": string(scope),
	}

	gotACL, err := client.GetWebACL(ctx, &awswafv2.GetWebACLInput{
		Scope: scope,
		Name:  summary.Name,
		Id:    summary.Id,
	})
	if err != nil {
		if code, denied := apiAccessDeniedCode(err); denied {
			denials = append(denials, newPermissionDenial("GetWebACL", resourceID, "wafv2-rules-unavailable", code))
		} else {
			return collector.Record{}, nil, fmt.Errorf("wafv2 get web acl %s: %w", resourceID, err)
		}
	} else if gotACL.WebACL != nil {
		applyWAFv2ACLAttributes(attrs, gotACL.WebACL)
	}

	if arn != "" {
		logOut, err := client.GetLoggingConfiguration(ctx, &awswafv2.GetLoggingConfigurationInput{
			ResourceArn: aws.String(arn),
		})
		if err != nil {
			switch {
			case isWAFv2NonexistentItemError(err):
				attrs["logging_enabled"] = false
			case hasPermissionDenial(err):
				code, _ := apiAccessDeniedCode(err)
				denials = append(denials, newPermissionDenial("GetLoggingConfiguration", resourceID, "wafv2-logging-config-unavailable", code))
			default:
				return collector.Record{}, nil, fmt.Errorf("wafv2 get logging configuration %s: %w", resourceID, err)
			}
		} else if logOut.LoggingConfiguration != nil {
			attrs["logging_enabled"] = true
			if dests := compactNonEmptyStrings(logOut.LoggingConfiguration.LogDestinationConfigs...); len(dests) > 0 {
				attrs["log_destination_arns"] = dests
			}
		}
	}

	var relationships []collector.LiveRelationship
	if scope == wafv2types.ScopeRegional && arn != "" {
		rels, protDenial, err := listWAFv2ProtectedResources(ctx, client, region, arn)
		if err != nil {
			return collector.Record{}, nil, err
		}
		if protDenial != nil {
			denials = append(denials, *protDenial)
		}
		relationships = rels
	}

	row := record(resourceID, catalog.ServiceWAFv2, region, firstNonBlankString(name, resourceID), "web-acl")
	row.Resource = &collector.LiveResource{
		Region:             region,
		ServiceKind:        catalog.ServiceWAFv2,
		ResourceType:       awsv1.ResourceTypeWAFv2WebACL,
		ResourceID:         resourceID,
		Name:               firstNonBlankString(name, resourceID),
		ARN:                arn,
		Attributes:         attrs,
		CorrelationAnchors: compactNonEmptyStrings(resourceID, arn, id, name),
		SourceRecordID:     resourceID,
	}
	row.TypedOnly = true
	row.Relationships = relationships
	return row, denials, nil
}

func applyWAFv2ACLAttributes(attrs map[string]any, acl *wafv2types.WebACL) {
	if acl.DefaultAction != nil {
		if acl.DefaultAction.Allow != nil {
			attrs["default_action"] = "allow"
		} else if acl.DefaultAction.Block != nil {
			attrs["default_action"] = "block"
		}
	}
	attrs["rule_count"] = int64(len(acl.Rules))

	var managedGroups []string
	var hasL7Managed, hasRateLimit bool
	var customCount, ipSetCount int64
	for _, rule := range acl.Rules {
		meta := inspectWAFRuleStatement(rule.Statement)
		managedGroups = append(managedGroups, meta.managedGroups...)
		if meta.hasL7Managed {
			hasL7Managed = true
		}
		if meta.hasRateLimit {
			hasRateLimit = true
		}
		if len(meta.managedGroups) == 0 && !meta.hasRuleGroupRef {
			if meta.hasIPSet {
				ipSetCount++
			} else {
				customCount++
			}
		} else if meta.hasIPSet {
			ipSetCount++
		}
	}
	if groups := compactNonEmptyStrings(managedGroups...); len(groups) > 0 {
		attrs["managed_rule_groups"] = groups
	}
	attrs["has_l7_managed_rules"] = hasL7Managed
	attrs["has_rate_limit_rule"] = hasRateLimit
	attrs["custom_rule_count"] = customCount
	attrs["ip_set_rule_count"] = ipSetCount
}

type wafRuleMeta struct {
	managedGroups   []string
	hasL7Managed    bool
	hasRateLimit    bool
	hasIPSet        bool
	hasRuleGroupRef bool
}

func inspectWAFRuleStatement(stmt *wafv2types.Statement) wafRuleMeta {
	if stmt == nil {
		return wafRuleMeta{}
	}
	var out wafRuleMeta
	merge := func(child wafRuleMeta) {
		out.managedGroups = append(out.managedGroups, child.managedGroups...)
		out.hasL7Managed = out.hasL7Managed || child.hasL7Managed
		out.hasRateLimit = out.hasRateLimit || child.hasRateLimit
		out.hasIPSet = out.hasIPSet || child.hasIPSet
		out.hasRuleGroupRef = out.hasRuleGroupRef || child.hasRuleGroupRef
	}
	if stmt.ManagedRuleGroupStatement != nil {
		vendor := strings.TrimSpace(aws.ToString(stmt.ManagedRuleGroupStatement.VendorName))
		name := strings.TrimSpace(aws.ToString(stmt.ManagedRuleGroupStatement.Name))
		label := name
		if vendor != "" && name != "" {
			label = vendor + ":" + name
		}
		if label != "" {
			out.managedGroups = append(out.managedGroups, label)
		}
		if isWAFv2L7ManagedRuleGroup(name) {
			out.hasL7Managed = true
		}
		merge(inspectWAFRuleStatement(stmt.ManagedRuleGroupStatement.ScopeDownStatement))
	}
	if stmt.RuleGroupReferenceStatement != nil {
		out.hasRuleGroupRef = true
	}
	if stmt.RateBasedStatement != nil {
		out.hasRateLimit = true
		merge(inspectWAFRuleStatement(stmt.RateBasedStatement.ScopeDownStatement))
	}
	if stmt.IPSetReferenceStatement != nil {
		out.hasIPSet = true
	}
	if stmt.NotStatement != nil {
		merge(inspectWAFRuleStatement(stmt.NotStatement.Statement))
	}
	if stmt.AndStatement != nil {
		for i := range stmt.AndStatement.Statements {
			merge(inspectWAFRuleStatement(&stmt.AndStatement.Statements[i]))
		}
	}
	if stmt.OrStatement != nil {
		for i := range stmt.OrStatement.Statements {
			merge(inspectWAFRuleStatement(&stmt.OrStatement.Statements[i]))
		}
	}
	return out
}

func isWAFv2L7ManagedRuleGroup(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	return !strings.Contains(lower, "ipreputation") && !strings.Contains(lower, "anonymousip")
}

func listWAFv2ProtectedResources(ctx context.Context, client *awswafv2.Client, region, webACLARN string) ([]collector.LiveRelationship, *optionalDenial, error) {
	var relationships []collector.LiveRelationship
	seenTargets := make(map[string]struct{})
	for _, rt := range wafv2RegionalResourceTypes {
		out, err := client.ListResourcesForWebACL(ctx, &awswafv2.ListResourcesForWebACLInput{
			WebACLArn:    aws.String(webACLARN),
			ResourceType: rt,
		})
		if err != nil {
			switch {
			case isWAFv2InvalidResourceTypeError(err):
				continue
			case hasPermissionDenial(err):
				code, _ := apiAccessDeniedCode(err)
				denial := newPermissionDenial("ListResourcesForWebACL", webACLARN, "wafv2-protected-resources-unavailable", code)
				return relationships, &denial, nil
			default:
				return nil, nil, fmt.Errorf("wafv2 list resources for %s (%s): %w", webACLARN, rt, err)
			}
		}
		for _, rawARN := range out.ResourceArns {
			resARN := strings.TrimSpace(rawARN)
			if resARN == "" {
				continue
			}
			if _, ok := seenTargets[resARN]; ok {
				continue
			}
			seenTargets[resARN] = struct{}{}
			relationships = append(relationships, collector.LiveRelationship{
				Region:           region,
				ServiceKind:      catalog.ServiceWAFv2,
				RelationshipType: catalog.RelationshipWAFv2WebACLProtectsResource,
				SourceResourceID: webACLARN,
				SourceARN:        webACLARN,
				TargetResourceID: resARN,
				TargetARN:        resARN,
				TargetType:       inferWAFv2ProtectedTargetType(rt, resARN),
				SourceRecordID:   webACLARN + "#protects#" + resARN,
			})
		}
	}
	return relationships, nil, nil
}

func inferWAFv2ProtectedTargetType(rt wafv2types.ResourceType, resARN string) string {
	switch rt {
	case wafv2types.ResourceTypeApplicationLoadBalancer:
		return catalog.ResourceTypeELBv2LoadBalancer
	case wafv2types.ResourceTypeApiGateway:
		if strings.Contains(resARN, ":/apis/") || strings.Contains(resARN, ":apis/") {
			return catalog.ResourceTypeAPIGatewayV2API
		}
		return catalog.ResourceTypeAPIGatewayRESTAPI
	case wafv2types.ResourceTypeAppsync:
		return catalog.ResourceTypeAppSyncGraphQLAPI
	case wafv2types.ResourceTypeCognitioUserPool:
		return catalog.ResourceTypeCognitoUserPool
	case wafv2types.ResourceTypeAppRunnerService:
		return catalog.ResourceTypeAppRunnerService
	case wafv2types.ResourceTypeVerifiedAccessInstance:
		return catalog.ResourceTypeVerifiedAccessInstance
	case wafv2types.ResourceTypeAmplify:
		return catalog.ResourceTypeAmplifyApp
	default:
		return "unknown"
	}
}

func hasPermissionDenial(err error) bool {
	_, denied := apiAccessDeniedCode(err)
	return denied
}

func isWAFv2NonexistentItemError(err error) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == "WAFNonexistentItemException"
}

func isWAFv2InvalidResourceTypeError(err error) bool {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.ErrorCode() {
	case "WAFInvalidParameterException", "WAFNonexistentItemException":
		return true
	default:
		return false
	}
}
