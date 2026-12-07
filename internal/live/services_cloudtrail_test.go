// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/relguard"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestCloudTrailTrailsStatusAndDestinations(t *testing.T) {
	t.Parallel()

	var describeReq map[string]any
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch target := r.Header.Get("X-Amz-Target"); {
		case strings.HasSuffix(target, "DescribeTrails"):
			if err := json.NewDecoder(r.Body).Decode(&describeReq); err != nil {
				t.Error(err)
				return
			}
			serveJSON(t, `{"trailList":[{
				"Name":"org-audit",
				"TrailARN":"arn:aws:cloudtrail:us-east-1:123456789012:trail/org-audit",
				"HomeRegion":"us-east-1",
				"IsMultiRegionTrail":true,
				"IsOrganizationTrail":true,
				"S3BucketName":"audit-logs-bucket",
				"S3KeyPrefix":"org-prefix",
				"CloudWatchLogsLogGroupArn":"arn:aws:logs:us-east-1:123456789012:log-group:/aws/cloudtrail/org:*"
			}]}`)(w, r)
		case strings.HasSuffix(target, "GetTrailStatus"):
			serveJSON(t, `{"IsLogging":true}`)(w, r)
		default:
			t.Errorf("unexpected cloudtrail target %q", target)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "cloudtrail", "us-east-1", cfg, listCloudTrail)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if v, ok := describeReq["includeShadowTrails"].(bool); !ok || v {
		t.Fatalf("includeShadowTrails = %v, want explicit false", describeReq["includeShadowTrails"])
	}

	facts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeCloudTrailTrail)
	if len(facts) != 1 {
		t.Fatalf("got %d aws_cloudtrail_trail facts, want 1", len(facts))
	}
	decoded, err := awsv1.DecodeResourceCloudTrailTrailAttributes(decodeFactResource(t, facts[0]))
	if err != nil {
		t.Fatalf("DecodeResourceCloudTrailTrailAttributes = %v", err)
	}
	if !aws.ToBool(decoded.IsMultiRegionTrail) || !aws.ToBool(decoded.IsOrganizationTrail) || !aws.ToBool(decoded.IsLogging) {
		t.Fatalf("trail flags = %+v", decoded)
	}
	if decoded.HomeRegion != "us-east-1" || decoded.S3BucketName != "audit-logs-bucket" || decoded.S3KeyPrefix != "org-prefix" {
		t.Fatalf("trail destination = %+v", decoded)
	}
	if decoded.CloudWatchLogsLogGroupARN == "" {
		t.Fatalf("expected CloudWatchLogsLogGroupARN")
	}

	s3Edges := findRelationshipFactsByType(res.Facts, catalog.RelationshipCloudTrailTrailLogsToS3Bucket)
	cwEdges := findRelationshipFactsByType(res.Facts, catalog.RelationshipCloudTrailTrailLogsToCloudWatchLogs)
	if len(s3Edges) != 1 || len(cwEdges) != 1 {
		t.Fatalf("edges s3=%d cw=%d, want 1/1", len(s3Edges), len(cwEdges))
	}
	s3Rel := decodeFactRelationship(t, s3Edges[0])
	if s3Rel.TargetResourceID != "arn:aws:s3:::audit-logs-bucket" {
		t.Fatalf("s3 edge TargetResourceID = %q, want arn:aws:s3:::audit-logs-bucket", s3Rel.TargetResourceID)
	}
	if s3Rel.TargetARN == nil || *s3Rel.TargetARN != "arn:aws:s3:::audit-logs-bucket" {
		t.Fatalf("s3 edge TargetARN = %v, want arn:aws:s3:::audit-logs-bucket", s3Rel.TargetARN)
	}
	cwRel := decodeFactRelationship(t, cwEdges[0])
	if strings.HasSuffix(cwRel.TargetResourceID, ":*") {
		t.Fatalf("expected normalized CW log group target without :*, got %q", cwRel.TargetResourceID)
	}

	// Verify emitted relationships satisfy the runtime graph-join contract (relguard).
	var relObs []collector.RelationshipObservation
	for _, rel := range []awsv1.Relationship{s3Rel, cwRel} {
		relObs = append(relObs, collector.RelationshipObservation{
			RelationshipType: rel.RelationshipType,
			TargetType:       aws.ToString(rel.TargetType),
			TargetResourceID: rel.TargetResourceID,
			TargetARN:        aws.ToString(rel.TargetARN),
		})
	}
	relguard.AssertObservations(t, relObs...)
}

func TestCloudTrailGetTrailStatusDenialDegradesCleanly(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch target := r.Header.Get("X-Amz-Target"); {
		case strings.HasSuffix(target, "DescribeTrails"):
			serveJSON(t, `{"trailList":[{"Name":"t1","TrailARN":"arn:aws:cloudtrail:us-east-1:123456789012:trail/t1","HomeRegion":"us-east-1","S3BucketName":"b1"}]}`)(w, r)
		case strings.HasSuffix(target, "GetTrailStatus"):
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		default:
			t.Errorf("unexpected cloudtrail target %q", target)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "cloudtrail", "us-east-1", cfg, listCloudTrail)
	facts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeCloudTrailTrail)
	if len(facts) != 1 {
		t.Fatalf("got %d trails, want 1", len(facts))
	}
	decoded, err := awsv1.DecodeResourceCloudTrailTrailAttributes(decodeFactResource(t, facts[0]))
	if err != nil {
		t.Fatal(err)
	}
	if decoded.IsLogging != nil {
		t.Fatalf("IsLogging = %v, want nil when GetTrailStatus denied", *decoded.IsLogging)
	}
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 1 || warnings[0].Payload["warning_kind"] != awsv1.WarningKindPermissionDenied {
		t.Fatalf("warnings = %+v", warnings)
	}
}

func TestCloudTrailFatalErrorPropagation(t *testing.T) {
	t.Parallel()

	fatalDescribe := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSONError(t, w, http.StatusInternalServerError, "InternalError")
	}))
	if _, err := listCloudTrail(context.Background(), fatalDescribe, VerifiedIdentity{Partition: "aws"}); err == nil {
		t.Fatal("expected fatal DescribeTrails error")
	}

	fatalStatus := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.Header.Get("X-Amz-Target"), "DescribeTrails") {
			serveJSON(t, `{"trailList":[{"Name":"t1","TrailARN":"arn:aws:cloudtrail:us-east-1:123456789012:trail/t1"}]}`)(w, r)
			return
		}
		serveJSONError(t, w, http.StatusInternalServerError, "InternalError")
	}))
	if _, err := listCloudTrail(context.Background(), fatalStatus, VerifiedIdentity{Partition: "aws"}); err == nil {
		t.Fatal("expected fatal GetTrailStatus error")
	}
}
