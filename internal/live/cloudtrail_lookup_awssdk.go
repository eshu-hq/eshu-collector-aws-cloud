// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awscloudtrail "github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/smithy-go"

	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

const maxLookupPagesPerAnchor = 5

// lookupEventsAPIClient exposes only LookupEvents: no Lake or mutation APIs.
type lookupEventsAPIClient interface {
	LookupEvents(context.Context, *awscloudtrail.LookupEventsInput, ...func(*awscloudtrail.Options)) (*awscloudtrail.LookupEventsOutput, error)
}

// LookupClient adapts SDK LookupEvents into redacted tuples. Raw
// CloudTrailEvent JSON is parsed in memory and dropped.
type LookupClient struct {
	client  lookupEventsAPIClient
	region  string
	limiter LookupRateLimiter
}

// NewLookupClient builds a LookupEvents-only adapter for one boundary.
func NewLookupClient(config aws.Config, region string, limiter LookupRateLimiter) *LookupClient {
	return &LookupClient{client: awscloudtrail.NewFromConfig(config), region: region, limiter: limiter}
}

func newLookupClientWithAPI(client lookupEventsAPIClient, region string, limiter LookupRateLimiter) *LookupClient {
	return &LookupClient{client: client, region: region, limiter: limiter}
}

// LookupActivity executes one bounded, paced, redacted LookupEvents query.
func (c *LookupClient) LookupActivity(ctx context.Context, req ActivityLookupRequest) (ActivityLookupResult, error) {
	if c == nil || c.client == nil {
		return ActivityLookupResult{}, fmt.Errorf("cloudtrail lookup client is required")
	}
	attr, err := lookupAttributeForRequest(req)
	if err != nil {
		return ActivityLookupResult{}, err
	}
	if req.WindowStart.IsZero() || req.WindowEnd.IsZero() || req.WindowEnd.Before(req.WindowStart) {
		return ActivityLookupResult{}, fmt.Errorf("invalid cloudtrail lookup window")
	}
	if req.WindowEnd.Sub(req.WindowStart) > awsv1.CloudTrailActivityMaxWindow {
		return ActivityLookupResult{}, fmt.Errorf("cloudtrail lookup window exceeds maximum %s", awsv1.CloudTrailActivityMaxWindow)
	}
	maxEvents := req.MaxEvents
	if maxEvents <= 0 || maxEvents > awsv1.CloudTrailActivityMaxEvents {
		maxEvents = awsv1.CloudTrailActivityMaxEvents
	}
	startUTC, endUTC := req.WindowStart.UTC(), req.WindowEnd.UTC()
	events := make([]awsv1.CloudTrailActivityEvent, 0, maxEvents)
	var nextToken *string
	truncated := false
	for pageNum := 0; pageNum < maxLookupPagesPerAnchor; pageNum++ {
		if c.limiter != nil {
			if err := c.limiter.Wait(ctx); err != nil {
				return ActivityLookupResult{}, fmt.Errorf("wait cloudtrail lookup rate limiter: %w", err)
			}
		}
		remaining := int32(awsv1.CloudTrailActivityMaxEvents)
		if req.AnchorKind == awsv1.CloudTrailAnchorKindAccessKeyID {
			if rem := maxEvents - len(events); rem > 0 && rem < int(remaining) {
				remaining = int32(rem) //nolint:gosec // rem bounded by maxEvents (<=50)
			}
		}
		page, err := c.client.LookupEvents(ctx, &awscloudtrail.LookupEventsInput{
			LookupAttributes: []cttypes.LookupAttribute{attr},
			StartTime:        aws.Time(startUTC),
			EndTime:          aws.Time(endUTC),
			MaxResults:       aws.Int32(remaining),
			NextToken:        nextToken,
		})
		if err != nil {
			return ActivityLookupResult{}, classifyLookupError(err)
		}
		if page == nil {
			break
		}
		for i, rawEv := range page.Events {
			ev, matched, ok := redactCloudTrailEvent(rawEv, c.region, req)
			if !ok || !matched {
				continue
			}
			if len(events) >= maxEvents {
				truncated = true
				break
			}
			events = append(events, ev)
			if len(events) >= maxEvents && (i+1 < len(page.Events) || strings.TrimSpace(aws.ToString(page.NextToken)) != "") {
				truncated = true
				break
			}
		}
		if truncated || len(events) >= maxEvents {
			if strings.TrimSpace(aws.ToString(page.NextToken)) != "" {
				truncated = true
			}
			break
		}
		nextToken = page.NextToken
		if strings.TrimSpace(aws.ToString(nextToken)) == "" {
			break
		}
		if pageNum+1 == maxLookupPagesPerAnchor {
			truncated = true
		}
	}
	return ActivityLookupResult{Events: events, Truncated: truncated}, nil
}

func lookupAttributeForRequest(req ActivityLookupRequest) (cttypes.LookupAttribute, error) {
	val := strings.TrimSpace(req.AnchorValue)
	if val == "" {
		return cttypes.LookupAttribute{}, fmt.Errorf("cloudtrail lookup anchor_value is required")
	}
	switch req.AnchorKind {
	case awsv1.CloudTrailAnchorKindAccessKeyID:
		return cttypes.LookupAttribute{AttributeKey: cttypes.LookupAttributeKeyAccessKeyId, AttributeValue: aws.String(val)}, nil
	case awsv1.CloudTrailAnchorKindPrincipalARN:
		username := extractLookupUsername(val)
		if username == "" {
			return cttypes.LookupAttribute{}, fmt.Errorf("cloudtrail lookup principal_arn %q yields empty username", val)
		}
		return cttypes.LookupAttribute{AttributeKey: cttypes.LookupAttributeKeyUsername, AttributeValue: aws.String(username)}, nil
	default:
		return cttypes.LookupAttribute{}, fmt.Errorf("unsupported cloudtrail lookup anchor_kind %q", req.AnchorKind)
	}
}

// extractLookupUsername maps an IAM/STS principal ARN to the Username key.
func extractLookupUsername(principalARN string) string {
	trimmed := strings.TrimSpace(principalARN)
	if !strings.HasPrefix(trimmed, "arn:") {
		return trimmed
	}
	parts := strings.SplitN(trimmed, ":", 6)
	if len(parts) < 6 {
		return trimmed
	}
	resource := strings.TrimSpace(parts[5])
	if resource == "root" {
		return "root"
	}
	if idx := strings.LastIndex(resource, "/"); idx >= 0 && idx+1 < len(resource) {
		return strings.TrimSpace(resource[idx+1:])
	}
	return resource
}

func classifyLookupError(err error) error {
	if err == nil {
		return nil
	}
	if isLookupPermissionDeniedError(err) {
		return fmt.Errorf("cloudtrail LookupEvents: %w: %w", ErrLookupPermissionDenied, err)
	}
	if isLookupThrottleError(err) {
		return fmt.Errorf("cloudtrail LookupEvents: %w: %w", ErrLookupThrottled, err)
	}
	return fmt.Errorf("cloudtrail LookupEvents: %w", err)
}

func isLookupPermissionDeniedError(err error) bool {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	code := strings.ToLower(strings.TrimSpace(apiErr.ErrorCode()))
	return code == "accessdenied" || code == "accessdeniedexception" || code == "unauthorizedoperation" || code == "unauthorizedexception"
}

func isLookupThrottleError(err error) bool {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	code := apiErr.ErrorCode()
	return strings.Contains(strings.ToLower(code), "throttl") || code == "RequestLimitExceeded" || code == "TooManyRequestsException" || strings.EqualFold(strings.TrimSpace(code), "SlowDown")
}

var (
	_ ActivityLookupClient  = (*LookupClient)(nil)
	_ lookupEventsAPIClient = (*awscloudtrail.Client)(nil)
)
