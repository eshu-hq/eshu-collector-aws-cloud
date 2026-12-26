// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package athena

import (
	"testing"

	awscloud "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// TestOutputBucketARNDerivesPartition proves the workgroup result-bucket
// ARN inherits the caller-supplied partition (GovCloud/China safe) and
// that missing, malformed, or non-S3 locations yield no ARN so the
// result-object prefix never leaks into the relationship payload.
func TestOutputBucketARNDerivesPartition(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		partition string
		location  string
		want      string
	}{
		{"commercial deep prefix", "aws", "s3://results/queries/2024/", "arn:aws:s3:::results"},
		{"govcloud", "aws-us-gov", "s3://results/output", "arn:aws-us-gov:s3:::results"},
		{"china", "aws-cn", "s3://results", "arn:aws-cn:s3:::results"},
		{"uppercase scheme", "aws", "S3://results/output", "arn:aws:s3:::results"},
		{"blank location", "aws", "", ""},
		{"whitespace location", "aws", "   ", ""},
		{"non-S3 URI", "aws", "https://results/output", ""},
		{"empty bucket", "aws", "s3://", ""},
		{"slash-only bucket", "aws", "s3:///", ""},
	}
	for _, tc := range cases {
		if got := outputBucketARN(tc.partition, tc.location); got != tc.want {
			t.Errorf("%s: outputBucketARN = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestWorkGroupResultBucketRelationshipSkipsUnusable proves the edge
// builder emits nothing when the location yields no bucket ARN or when
// the workgroup has no name to anchor the edge.
func TestWorkGroupResultBucketRelationshipSkipsUnusable(t *testing.T) {
	t.Parallel()

	boundary := awscloud.Boundary{Region: "us-east-1"}
	if obs := workGroupResultBucketRelationship(boundary, WorkGroup{Name: "primary", OutputLocation: "https://results"}); obs != nil {
		t.Fatalf("non-S3 location emitted %+v", obs)
	}
	if obs := workGroupResultBucketRelationship(boundary, WorkGroup{Name: "  ", OutputLocation: "s3://results"}); obs != nil {
		t.Fatalf("nameless workgroup emitted %+v", obs)
	}
	obs := workGroupResultBucketRelationship(boundary, WorkGroup{Name: "primary", OutputLocation: "s3://results/output/"})
	if obs == nil {
		t.Fatal("valid workgroup emitted nothing")
	}
	if obs.TargetResourceID != "arn:aws:s3:::results" {
		t.Fatalf("target = %q", obs.TargetResourceID)
	}
	if _, leaked := obs.Attributes["output_location"]; leaked {
		t.Fatalf("relationship leaks the raw output location: %v", obs.Attributes)
	}
}
