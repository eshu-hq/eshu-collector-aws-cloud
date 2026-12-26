// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package codebuild

import (
	"testing"

	awscloud "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// TestS3BucketARNFromLocationRejectsUnusable proves bare bucket/path
// locations inherit the boundary partition while S3 object ARNs reduce
// to their own (possibly non-commercial) bucket ARN; blank and
// bucket-less locations yield nothing.
func TestS3BucketARNFromLocationRejectsUnusable(t *testing.T) {
	t.Parallel()

	boundary := awscloud.Boundary{Region: "us-gov-west-1"}
	if got := s3BucketARNFromLocation(boundary, "artifacts/project/build/"); got != "arn:aws-us-gov:s3:::artifacts" {
		t.Fatalf("bare location = %q", got)
	}
	if got := s3BucketARNFromLocation(boundary, "artifacts"); got != "arn:aws-us-gov:s3:::artifacts" {
		t.Fatalf("bare bucket = %q", got)
	}
	for _, input := range []string{"", "   ", " /key"} {
		if got := s3BucketARNFromLocation(boundary, input); got != "" {
			t.Errorf("s3BucketARNFromLocation(%q) = %q, want empty", input, got)
		}
	}
	// An S3 ARN with no bucket segment is unreducible, so it passes
	// through instead of synthesizing an empty-bucket ARN.
	if got := s3BucketARNFromLocation(boundary, "arn:aws:s3:::"); got != "arn:aws:s3:::" {
		t.Errorf("s3BucketARNFromLocation(empty bucket ARN) = %q", got)
	}
	// An object ARN reduces to the bucket ARN, preserving a non-commercial
	// partition instead of passing the object through.
	govObject := "arn:aws-us-gov:s3:::artifacts/project/build/output.zip"
	if got := s3BucketARNFromLocation(boundary, govObject); got != "arn:aws-us-gov:s3:::artifacts" {
		t.Fatalf("object ARN = %q, want bucket ARN", got)
	}
}

// TestBucketARNFromObjectARNPreservesPartition proves the reduction keeps
// the source partition for GovCloud/China objects and passes through
// values that are not S3 object ARNs instead of mangling them.
func TestBucketARNFromObjectARNPreservesPartition(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"commercial object", "arn:aws:s3:::bucket/key.zip", "arn:aws:s3:::bucket"},
		{"china object", "arn:aws-cn:s3:::bucket/prefix/key.zip", "arn:aws-cn:s3:::bucket"},
		{"bucket ARN unchanged", "arn:aws:s3:::bucket", "arn:aws:s3:::bucket"},
		{"non-S3 ARN passes through", "arn:aws:iam::123456789012:role/x", "arn:aws:iam::123456789012:role/x"},
		{"bare value passes through", "bucket/key", "bucket/key"},
	}
	for _, tc := range cases {
		if got := bucketARNFromObjectARN(tc.input); got != tc.want {
			t.Errorf("%s: bucketARNFromObjectARN = %q, want %q", tc.name, got, tc.want)
		}
	}
}
