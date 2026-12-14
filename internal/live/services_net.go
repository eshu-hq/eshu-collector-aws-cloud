// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsapigateway "github.com/aws/aws-sdk-go-v2/service/apigateway"
	awsapigatewayv2 "github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	awscloudfront "github.com/aws/aws-sdk-go-v2/service/cloudfront"
	awscloudwatchlogs "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	awseventbridge "github.com/aws/aws-sdk-go-v2/service/eventbridge"
	awsiam "github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	awsroute53 "github.com/aws/aws-sdk-go-v2/service/route53"
	route53types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	awssns "github.com/aws/aws-sdk-go-v2/service/sns"
	awssqs "github.com/aws/aws-sdk-go-v2/service/sqs"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// listAPIGateway mirrors the in-tree apigateway snapshot: REST APIs, HTTP
// and WebSocket APIs, and custom domain names as metadata-only records.
func listAPIGateway(ctx context.Context, cfg aws.Config) ([]collector.Record, error) {
	v1 := awsapigateway.NewFromConfig(cfg)
	v2 := awsapigatewayv2.NewFromConfig(cfg)
	region := cfg.Region
	records := []collector.Record{}
	rest := awsapigateway.NewGetRestApisPaginator(v1, &awsapigateway.GetRestApisInput{})
	for rest.HasMorePages() {
		page, err := rest.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("apigateway get rest APIs: %w", err)
		}
		for _, api := range page.Items {
			records = append(records, apigatewayRestAPIRecord(api, region))
		}
	}
	domains := awsapigateway.NewGetDomainNamesPaginator(v1, &awsapigateway.GetDomainNamesInput{})
	for domains.HasMorePages() {
		page, err := domains.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("apigateway get domain names: %w", err)
		}
		for _, domain := range page.Items {
			records = append(records, apigatewayRestDomainNameRecord(domain, region))
		}
	}
	var nextToken *string
	for {
		page, err := v2.GetApis(ctx, &awsapigatewayv2.GetApisInput{NextToken: nextToken})
		if err != nil {
			return nil, fmt.Errorf("apigatewayv2 get APIs: %w", err)
		}
		for _, api := range page.Items {
			records = append(records, apigatewayV2APIRecord(api, region))
		}
		if page.NextToken == nil || aws.ToString(page.NextToken) == "" {
			break
		}
		nextToken = page.NextToken
	}
	nextToken = nil
	for {
		page, err := v2.GetDomainNames(ctx, &awsapigatewayv2.GetDomainNamesInput{NextToken: nextToken})
		if err != nil {
			return nil, fmt.Errorf("apigatewayv2 get domain names: %w", err)
		}
		for _, domain := range page.Items {
			records = append(records, apigatewayV2DomainNameRecord(domain, region))
		}
		if page.NextToken == nil || aws.ToString(page.NextToken) == "" {
			break
		}
		nextToken = page.NextToken
	}
	return records, nil
}

// listCloudFront mirrors the in-tree cloudfront scanner: distributions as
// typed homes. Tags stay nil because the listing makes no
// ListTagsForResource call.
func listCloudFront(ctx context.Context, cfg aws.Config) ([]collector.Record, error) {
	client := awscloudfront.NewFromConfig(cfg)
	region := cfg.Region
	records := []collector.Record{}
	distributions := awscloudfront.NewListDistributionsPaginator(client, &awscloudfront.ListDistributionsInput{})
	for distributions.HasMorePages() {
		page, err := distributions.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("cloudfront list distributions: %w", err)
		}
		if page.DistributionList == nil {
			continue
		}
		for _, distribution := range page.DistributionList.Items {
			records = append(records, cloudFrontDistributionRecord(distribution, region))
		}
	}
	return records, nil
}

// listCloudWatchLogs mirrors the in-tree cloudwatchlogs scanner: log group
// metadata only. Log events, streams, and query results stay unread.
func listCloudWatchLogs(ctx context.Context, cfg aws.Config) ([]collector.Record, error) {
	client := awscloudwatchlogs.NewFromConfig(cfg)
	region := cfg.Region
	records := []collector.Record{}
	groups := awscloudwatchlogs.NewDescribeLogGroupsPaginator(client, &awscloudwatchlogs.DescribeLogGroupsInput{})
	for groups.HasMorePages() {
		page, err := groups.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("cloudwatchlogs describe log groups: %w", err)
		}
		for _, group := range page.LogGroups {
			records = append(records, cloudWatchLogsLogGroupRecord(group, region))
		}
	}
	return records, nil
}

// listEventBridge mirrors the in-tree eventbridge scanner: buses and their
// rules as metadata-only records. Event payloads stay unread.
func listEventBridge(ctx context.Context, cfg aws.Config) ([]collector.Record, error) {
	client := awseventbridge.NewFromConfig(cfg)
	region := cfg.Region
	records := []collector.Record{}
	var nextToken *string
	for {
		page, err := client.ListEventBuses(ctx, &awseventbridge.ListEventBusesInput{NextToken: nextToken})
		if err != nil {
			return nil, fmt.Errorf("eventbridge list event buses: %w", err)
		}
		for _, bus := range page.EventBuses {
			records = append(records, eventBridgeEventBusRecord(bus, region))
			var ruleToken *string
			for {
				rules, err := client.ListRules(ctx, &awseventbridge.ListRulesInput{EventBusName: bus.Name, NextToken: ruleToken})
				if err != nil {
					return nil, fmt.Errorf("eventbridge list rules: %w", err)
				}
				for _, rule := range rules.Rules {
					records = append(records, eventBridgeRuleRecord(aws.ToString(bus.Arn), aws.ToString(bus.Name), rule, region))
				}
				if rules.NextToken == nil || aws.ToString(rules.NextToken) == "" {
					break
				}
				ruleToken = rules.NextToken
			}
		}
		if page.NextToken == nil || aws.ToString(page.NextToken) == "" {
			break
		}
		nextToken = page.NextToken
	}
	return records, nil
}

// listIAM mirrors the in-tree iam scanner's read surface (roles, users,
// customer-managed policies, instance profiles, OIDC providers) as
// metadata-only records. Policy documents are read only to project their
// normalized statements; raw JSON never reaches the records.
func listIAM(ctx context.Context, cfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
	client := awsiam.NewFromConfig(cfg)
	region := cfg.Region
	records, err := listIAMRoleRecords(ctx, client, region, identity)
	var roleDenial *optionalReadDenied
	if err != nil {
		var denied *optionalReadDenied
		if !errors.As(err, &denied) || len(denied.denials) == 0 {
			return nil, err
		}
		roleDenial = denied
	}
	userRecords, err := listIAMUserRecords(ctx, client, region, identity)
	var userDenial *optionalReadDenied
	if err != nil {
		var denied *optionalReadDenied
		if !errors.As(err, &denied) || len(denied.denials) == 0 {
			return nil, err
		}
		userDenial = denied
	}
	records = append(records, userRecords...)
	denialErr := combineOptionalDenials(roleDenial, userDenial)
	if denialErr != nil {
		return records, denialErr
	}
	policies := awsiam.NewListPoliciesPaginator(client, &awsiam.ListPoliciesInput{Scope: iamtypes.PolicyScopeTypeLocal})
	for policies.HasMorePages() {
		page, err := policies.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("iam list policies: %w", err)
		}
		for _, policy := range page.Policies {
			records = append(records, iamPolicyRecord(policy, region))
		}
	}
	profiles := awsiam.NewListInstanceProfilesPaginator(client, &awsiam.ListInstanceProfilesInput{})
	for profiles.HasMorePages() {
		page, err := profiles.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("iam list instance profiles: %w", err)
		}
		for _, profile := range page.InstanceProfiles {
			records = append(records, iamInstanceProfileRecord(profile, region))
		}
	}
	oidcRecords, oidcDenial, err := listIAMOIDCProviderRecords(ctx, client, region)
	if err != nil {
		return nil, err
	}
	records = append(records, oidcRecords...)
	aliasRecords, aliasDenial, err := listIAMAccountAliasRecord(ctx, client, region, identity)
	if err != nil {
		return nil, err
	}
	records = append(records, aliasRecords...)
	return records, combineOptionalDenials(roleDenial, userDenial, oidcDenial, aliasDenial)
}

// listIAMOIDCProviderRecords enriches every listed provider with one
// GetOpenIDConnectProvider read for its URL and client/thumbprint lists. A
// denied Get keeps the bare typed row behind an optional denial so one
// missing permission never drops the whole IAM slice; other failures stay
// fatal. Callers merge the returned denial with their own.
func listIAMOIDCProviderRecords(ctx context.Context, client *awsiam.Client, region string) ([]collector.Record, *optionalReadDenied, error) {
	providers, err := client.ListOpenIDConnectProviders(ctx, &awsiam.ListOpenIDConnectProvidersInput{})
	if err != nil {
		return nil, nil, fmt.Errorf("iam list OIDC providers: %w", err)
	}
	records := []collector.Record{}
	var denials []optionalDenial
	for _, provider := range providers.OpenIDConnectProviderList {
		arn := aws.ToString(provider.Arn)
		url, clientIDs, thumbprints := "", []string(nil), []string(nil)
		detail, err := client.GetOpenIDConnectProvider(ctx, &awsiam.GetOpenIDConnectProviderInput{OpenIDConnectProviderArn: provider.Arn})
		if err != nil {
			if !isIAMPolicyDenial(err) {
				return nil, nil, fmt.Errorf("iam get OIDC provider: %w", err)
			}
			denials = append(denials, optionalDenial{
				operation: "GetOpenIDConnectProvider",
				resource:  arn,
				effect:    "oidc-provider-enrichment-unavailable",
			})
		} else if detail != nil {
			url = strings.TrimSpace(aws.ToString(detail.Url))
			clientIDs = append([]string(nil), detail.ClientIDList...)
			thumbprints = append([]string(nil), detail.ThumbprintList...)
		}
		records = append(records, iamOIDCProviderRecord(arn, url, clientIDs, thumbprints, region))
	}
	if len(denials) == 0 {
		return records, nil, nil
	}
	return records, &optionalReadDenied{denials: denials}, nil
}

type route53RecordSetCursor struct {
	name       string
	recordType route53types.RRType
	identifier string
}

// listRoute53 mirrors the in-tree route53 scanner: hosted zones and their
// resource record sets. Record values are names and types only.
func listRoute53(ctx context.Context, cfg aws.Config) ([]collector.Record, error) {
	client := awsroute53.NewFromConfig(cfg)
	region := cfg.Region
	records := []collector.Record{}
	var denials []optionalDenial
	zones := awsroute53.NewListHostedZonesPaginator(client, &awsroute53.ListHostedZonesInput{})
	for zonePages := 0; zones.HasMorePages(); zonePages++ {
		if zonePages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("ListHostedZones", "region:"+region, maxLivePaginationPages))
			break
		}
		page, err := zones.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("route53 list hosted zones: %w", err)
		}
		for _, zone := range page.HostedZones {
			zoneID := aws.ToString(zone.Id)
			zoneResourceRef := firstNonBlankString(zoneID, "region:"+region)
			zoneRow := record(zoneID, "route53", region, strings.TrimSuffix(aws.ToString(zone.Name), "."), "hosted-zone")
			zoneResource := hostedZoneObservation(zone, region)
			zoneRow.Resource = &zoneResource
			zoneRow.TypedOnly = true
			if zone.Config != nil && zone.Config.PrivateZone {
				if denial, err := populateRoute53PrivateZoneAssociations(ctx, client, &zoneRow, zoneID); err != nil {
					return nil, err
				} else if denial != nil {
					denials = append(denials, *denial)
				}
			}
			records = append(records, zoneRow)
			var startName, startID *string
			var startType route53types.RRType
			seenCursors := make(map[route53RecordSetCursor]struct{})
			for rrPages := 0; ; rrPages++ {
				if rrPages >= maxLivePaginationPages {
					denials = append(denials, newPaginationTruncatedDenial("ListResourceRecordSets", zoneResourceRef, maxLivePaginationPages))
					break
				}
				sets, err := client.ListResourceRecordSets(ctx, &awsroute53.ListResourceRecordSetsInput{
					HostedZoneId:          zone.Id,
					StartRecordName:       startName,
					StartRecordType:       startType,
					StartRecordIdentifier: startID,
				})
				if err != nil {
					return nil, fmt.Errorf("route53 list resource record sets: %w", err)
				}
				for _, set := range sets.ResourceRecordSets {
					row := record(zoneID+"/"+aws.ToString(set.Name)+"/"+string(set.Type), "route53", region, strings.TrimSuffix(aws.ToString(set.Name), "."), "record-set")
					if supportedDNSRecordSet(set) {
						observation, err := dnsRecordObservation(set, zone, region)
						if err != nil {
							return nil, fmt.Errorf("route53 map resource record set: %w", err)
						}
						row.DNSRecord = observation
					}
					records = append(records, row)
				}
				if !sets.IsTruncated {
					break
				}
				cursor := route53RecordSetCursor{
					name:       aws.ToString(sets.NextRecordName),
					recordType: route53types.RRType(sets.NextRecordType),
					identifier: aws.ToString(sets.NextRecordIdentifier),
				}
				if cursor == (route53RecordSetCursor{}) {
					denials = append(denials, newPaginationTokenCycleDenial("ListResourceRecordSets", zoneResourceRef))
					break
				}
				if _, dup := seenCursors[cursor]; dup {
					denials = append(denials, newPaginationTokenCycleDenial("ListResourceRecordSets", zoneResourceRef))
					break
				}
				seenCursors[cursor] = struct{}{}
				startName, startID = sets.NextRecordName, sets.NextRecordIdentifier
				if sets.NextRecordType != "" {
					startType = route53types.RRType(sets.NextRecordType)
				}
			}
		}
	}
	return records, optionalReadDeniedFromSlice(denials)
}

// listSNS mirrors the in-tree sns scanner: topics as typed homes and their
// subscriptions as delivers-to edges. Each topic carries one
// GetTopicAttributes read for its display name and delivery attributes; a
// denied attributes read keeps the bare typed topic behind an optional
// denial, while other failures stay fatal. Non-ARN endpoints (emails,
// phone numbers, URLs) produce no edge, matching the in-tree skip.
func listSNS(ctx context.Context, cfg aws.Config) ([]collector.Record, error) {
	client := awssns.NewFromConfig(cfg)
	region := cfg.Region
	records := []collector.Record{}
	var denials []optionalDenial
	topics := awssns.NewListTopicsPaginator(client, &awssns.ListTopicsInput{})
	for topics.HasMorePages() {
		page, err := topics.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("sns list topics: %w", err)
		}
		for _, topic := range page.Topics {
			arn := strings.TrimSpace(aws.ToString(topic.TopicArn))
			attrs := map[string]string{}
			detail, err := client.GetTopicAttributes(ctx, &awssns.GetTopicAttributesInput{TopicArn: topic.TopicArn})
			if err != nil {
				if !isSNSDenied(err) {
					return nil, fmt.Errorf("sns get topic attributes: %w", err)
				}
				denials = append(denials, optionalDenial{
					operation: "GetTopicAttributes",
					resource:  arn,
					effect:    "sns-topic-enrichment-unavailable",
				})
			} else if detail != nil {
				attrs = detail.Attributes
			}
			row := snsTopicRecord(arn, attrs, region)
			subscriptions := awssns.NewListSubscriptionsByTopicPaginator(client, &awssns.ListSubscriptionsByTopicInput{TopicArn: topic.TopicArn})
			for subscriptions.HasMorePages() {
				subscriptionPage, err := subscriptions.NextPage(ctx)
				if err != nil {
					return nil, fmt.Errorf("sns list subscriptions: %w", err)
				}
				for _, subscription := range subscriptionPage.Subscriptions {
					if edge, ok := snsSubscriptionRelationship(arn, subscription, region); ok {
						row.Relationships = append(row.Relationships, edge)
					}
				}
			}
			records = append(records, row)
		}
	}
	if len(denials) == 0 {
		return records, nil
	}
	return records, &optionalReadDenied{denials: denials}
}

// listSQS mirrors the in-tree sqs scanner: queue inventory. Message bodies,
// queue policy JSON, and attribute payloads stay unread.
func listSQS(ctx context.Context, cfg aws.Config) ([]collector.Record, error) {
	client := awssqs.NewFromConfig(cfg)
	region := cfg.Region
	records := []collector.Record{}
	queues := awssqs.NewListQueuesPaginator(client, &awssqs.ListQueuesInput{})
	for queues.HasMorePages() {
		page, err := queues.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("sqs list queues: %w", err)
		}
		for _, url := range page.QueueUrls {
			records = append(records, sqsQueueRecord(url, region))
		}
	}
	return records, nil
}
