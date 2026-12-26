// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package sagemaker

import (
	"testing"
)

// TestParseS3URLRejectsNonS3Inputs proves the artifact URL parser only
// admits well-formed s3:// URLs with a bucket segment so the edge never
// points at a phantom bucket.
func TestParseS3URLRejectsNonS3Inputs(t *testing.T) {
	t.Parallel()

	for _, input := range []string{"", "https://bucket/key", "s3://", "s3://   "} {
		if _, _, ok := parseS3URL(input); ok {
			t.Errorf("parseS3URL(%q) ok = true, want false", input)
		}
	}
	bucket, key, ok := parseS3URL("s3://models")
	if !ok || bucket != "models" || key != "" {
		t.Fatalf("parseS3URL(bucket-only) = (%q, %q, %v)", bucket, key, ok)
	}
	bucket, key, ok = parseS3URL("  s3://models/output/model.tar.gz  ")
	if !ok || bucket != "models" || key != "output/model.tar.gz" {
		t.Fatalf("parseS3URL(padded) = (%q, %q, %v)", bucket, key, ok)
	}
}

// TestModelArtifactRelationshipSkipsUnusableArtifacts proves the edge
// builder emits nothing for blank, non-S3, or already-seen artifact URLs
// instead of duplicate or dangling edges.
func TestModelArtifactRelationshipSkipsUnusableArtifacts(t *testing.T) {
	t.Parallel()

	arn := "arn:aws:sagemaker:us-east-1:123456789012:model/model-name"
	if _, ok := modelArtifactRelationship("m", arn, "  ", map[string]struct{}{}); ok {
		t.Error("blank artifact URL emitted an edge")
	}
	if _, ok := modelArtifactRelationship("m", arn, "https://models/model.tar.gz", map[string]struct{}{}); ok {
		t.Error("non-S3 artifact URL emitted an edge")
	}
	seen := map[string]struct{}{}
	first, ok := modelArtifactRelationship("m", arn, "s3://models/model.tar.gz", seen)
	if !ok {
		t.Fatal("valid artifact URL emitted nothing")
	}
	if _, ok := modelArtifactRelationship("m", arn, "s3://models/model.tar.gz", seen); ok {
		t.Error("duplicate artifact URL emitted a second edge")
	}
	if first.TargetResourceID != "arn:aws:s3:::models" {
		t.Fatalf("target = %q, want bucket ARN", first.TargetResourceID)
	}
	if first.Attributes["object_key"] != "model.tar.gz" {
		t.Fatalf("attributes = %v, want object_key", first.Attributes)
	}
}
