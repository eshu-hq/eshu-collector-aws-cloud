// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package glue

import (
	"testing"

	awscloud "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// TestParseS3LocationRejectsNonS3Inputs proves the location parser only
// admits well-formed s3:// URIs with a bucket segment: anything else
// yields ok=false so the caller skips emission instead of an edge to a
// phantom bucket.
func TestParseS3LocationRejectsNonS3Inputs(t *testing.T) {
	t.Parallel()

	for _, input := range []string{"", "  ", "https://lakehouse/orders", "s3://", "s3://   ", "s3:///prefix-only", "arn:aws:s3:::lakehouse"} {
		if _, _, ok := parseS3Location(input); ok {
			t.Errorf("parseS3Location(%q) ok = true, want false", input)
		}
	}
	bucket, prefix, ok := parseS3Location("s3://lakehouse")
	if !ok || bucket != "lakehouse" || prefix != "" {
		t.Fatalf("parseS3Location(bucket-only) = (%q, %q, %v)", bucket, prefix, ok)
	}
	bucket, prefix, ok = parseS3Location("  s3://lakehouse/orders/2024  ")
	if !ok || bucket != "lakehouse" || prefix != "orders/2024" {
		t.Fatalf("parseS3Location(padded) = (%q, %q, %v)", bucket, prefix, ok)
	}
	bucket, prefix, ok = parseS3Location("s3://lakehouse/")
	if !ok || bucket != "lakehouse" || prefix != "" {
		t.Fatalf("parseS3Location(trailing slash) = (%q, %q, %v)", bucket, prefix, ok)
	}
}

// TestTableResourceIDFallsBackToName proves the table identity prefers
// database/name, degrades to the bare table name, and stays empty when
// the table carries no name at all.
func TestTableResourceIDFallsBackToName(t *testing.T) {
	t.Parallel()

	if got := tableResourceID(Table{DatabaseName: "analytics", Name: "orders"}); got != "analytics/orders" {
		t.Fatalf("tableResourceID(db+name) = %q", got)
	}
	if got := tableResourceID(Table{Name: "  orders  "}); got != "orders" {
		t.Fatalf("tableResourceID(name only) = %q, want trimmed name", got)
	}
	if got := tableResourceID(Table{DatabaseName: "analytics"}); got != "" {
		t.Fatalf("tableResourceID(nameless) = %q, want empty", got)
	}
}

// TestTableS3LocationRelationshipSkipsUnusableTables proves the edge
// builder emits nothing when the location is not S3 or when the table
// has no identity to anchor the edge.
func TestTableS3LocationRelationshipSkipsUnusableTables(t *testing.T) {
	t.Parallel()

	boundary := awscloud.Boundary{Region: "us-east-1"}
	if obs := tableS3LocationRelationship(boundary, Table{Name: "orders", StorageLocation: "https://lakehouse"}); obs != nil {
		t.Fatalf("non-S3 location emitted %+v", obs)
	}
	if obs := tableS3LocationRelationship(boundary, Table{StorageLocation: "s3://lakehouse/orders"}); obs != nil {
		t.Fatalf("nameless table emitted %+v", obs)
	}
}
