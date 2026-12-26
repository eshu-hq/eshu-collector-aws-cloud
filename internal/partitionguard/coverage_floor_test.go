// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package partitionguard_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/partitionguard"
)

// TestViolationStringNamesFileLineAndLiteral proves the guard failure
// message carries the location and the offending literal so an operator
// can find the synthesis site without re-running the scan.
func TestViolationStringNamesFileLineAndLiteral(t *testing.T) {
	t.Parallel()

	v := partitionguard.Violation{File: "svc/relationships.go", Line: 42, Literal: "arn:aws:ec2:", Context: "concatenation"}
	rendered := v.String()
	for _, want := range []string{"svc/relationships.go", "42", "arn:aws:ec2:", "concatenation"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("Violation.String() = %q, want it to contain %q", rendered, want)
		}
	}
}

// TestScanRejectsMissingRoot proves a missing services root fails closed
// instead of reporting a clean (matching) scan.
func TestScanRejectsMissingRoot(t *testing.T) {
	t.Parallel()

	if _, err := partitionguard.ScanForHardcodedPartitions(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("ScanForHardcodedPartitions(missing) = nil, want error")
	}
}

// TestScanRejectsUnparseableFile proves a broken Go file fails the scan
// instead of being silently skipped as clean.
func TestScanRejectsUnparseableFile(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	svcDir := filepath.Join(root, "svc")
	if err := os.MkdirAll(svcDir, 0o755); err != nil {
		t.Fatalf("os.MkdirAll() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(svcDir, "relationships.go"), []byte("package svc\nfunc broken( {\n"), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}
	if _, err := partitionguard.ScanForHardcodedPartitions(root); err == nil {
		t.Fatal("ScanForHardcodedPartitions(broken file) = nil, want parse error")
	}
}

// TestScanFindsConstantBackedSynthesis proves the scan follows a
// hardcoded ARN prefix stored in a package-level constant: hoisting the
// literal out of the concatenation must not hide the violation.
func TestScanFindsConstantBackedSynthesis(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	svcDir := filepath.Join(root, "svc")
	if err := os.MkdirAll(svcDir, 0o755); err != nil {
		t.Fatalf("os.MkdirAll() error = %v", err)
	}
	const fixture = `package svc

const commercialPrefix = "arn:aws:ec2:"

func bucketARN(region string) string {
	return commercialPrefix + region
}
`
	if err := os.WriteFile(filepath.Join(svcDir, "relationships.go"), []byte(fixture), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}
	violations, err := partitionguard.ScanForHardcodedPartitions(root)
	if err != nil {
		t.Fatalf("ScanForHardcodedPartitions() error = %v", err)
	}
	if len(violations) != 1 {
		t.Fatalf("violations = %v, want exactly the constant-backed synthesis", violations)
	}
	if violations[0].Literal == "" {
		t.Fatal("violation literal is empty, want the flagged constant reference")
	}
}

// TestScanIgnoresCleanTree proves a directory with only derived
// partitions and non-Go files scans clean with no error.
func TestScanIgnoresCleanTree(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	svcDir := filepath.Join(root, "svc")
	if err := os.MkdirAll(svcDir, 0o755); err != nil {
		t.Fatalf("os.MkdirAll() error = %v", err)
	}
	const fixture = `package svc

import awscloud "github.com/eshu-hq/eshu-collector-aws-cloud"

func bucketARN(boundary awscloud.Boundary, bucket string) string {
	return "arn:" + awscloud.PartitionForBoundary(boundary) + ":s3:::" + bucket
}
`
	if err := os.WriteFile(filepath.Join(svcDir, "relationships.go"), []byte(fixture), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(svcDir, "notes.txt"), []byte("arn:aws:ec2: not code"), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}
	violations, err := partitionguard.ScanForHardcodedPartitions(root)
	if err != nil {
		t.Fatalf("ScanForHardcodedPartitions() error = %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("violations = %v, want none", violations)
	}
}
