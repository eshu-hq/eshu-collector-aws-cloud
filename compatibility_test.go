// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
)

// supportedCoreRange is the manifest compatibleCore asserted by this fixture test.
// The floor must be the first core release that decodes the additive
// top-level "cursor" result field (eshu-hq/eshu#13386): v0.1.0 decodes
// results with DisallowUnknownFields and rejects every cursor-bearing claim.
// 0.1.1 assumes the next core release carries it.
const supportedCoreRange = ">=0.1.1 <0.2.0"

// preCursorCore is the last core release without the scope cursor decode.
const preCursorCore = "0.1.0"

// TestCompatibilityMatrixSupportedPair checks the manifest range and protocol
// with fixture conformance using the pinned standalone collector SDK. The
// manifest declares collector-sdk/v1alpha3 (paged-result output); the pinned
// SDK predates pagination, so the conformance harness runs against a
// v1alpha1 view of the same manifest while the v1alpha3 envelope stays
// pinned field-for-field against the host intake in paging_test.go.
func TestCompatibilityMatrixSupportedPair(t *testing.T) {
	t.Parallel()

	manifest := loadManifestForMatrix(t)
	if manifest.Spec.CompatibleCore != supportedCoreRange {
		t.Fatalf("CompatibleCore = %q, want %q", manifest.Spec.CompatibleCore, supportedCoreRange)
	}
	if manifest.Spec.Runtime.SDKProtocol != ProtocolVersionV1Alpha3 {
		t.Fatalf("SDKProtocol = %q, want %q", manifest.Spec.Runtime.SDKProtocol, ProtocolVersionV1Alpha3)
	}
	if hostRejectsCoreRange(manifest.Spec.CompatibleCore, "0.1.1") {
		t.Fatalf("pinned range %q must cover supported core 0.1.1", manifest.Spec.CompatibleCore)
	}
	if !hostRejectsCoreRange(manifest.Spec.CompatibleCore, preCursorCore) {
		t.Fatalf("pinned range %q must reject pre-cursor core %s", manifest.Spec.CompatibleCore, preCursorCore)
	}
	harnessManifest := harnessView(manifest)
	result := mustCollectTypedOnly(t, testClaim(), testObservedAt())
	var err error
	result, err = AppendLiveResources(result, []ResourceObservation{{
		Boundary:     Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "s3"},
		ARN:          "arn:aws:s3:::compat-bucket",
		ResourceID:   "arn:aws:s3:::compat-bucket",
		ResourceType: "aws_s3_bucket",
		Name:         "compat-bucket",
	}}, "aws://123456789012/us-east-1", DefaultResourceUse())
	if err != nil {
		t.Fatalf("AppendLiveResources() error = %v", err)
	}
	report := conformance.Run(coreFixtureRequest(t, harnessManifest, []sdk.Result{result}))
	if !report.OK() {
		t.Fatalf("supported pair findings = %#v, want passed", report.Findings)
	}
}

// TestCompatibilityMatrixRejectsUnsupportedVersions proves the harness fails
// closed on an unknown wire protocol, an unversioned fact kind, and a
// manifest whose core range no longer covers the running core.
func TestCompatibilityMatrixRejectsUnsupportedVersions(t *testing.T) {
	t.Parallel()

	manifest := loadManifestForMatrix(t)
	complete := mustCollectTypedOnly(t, testClaim(), testObservedAt())

	unsupportedProtocol := complete
	unsupportedProtocol.ProtocolVersion = "collector-sdk/v9alpha9"
	harness := harnessView(manifest)
	if report := conformance.Run(coreFixtureRequest(t, harness, []sdk.Result{unsupportedProtocol})); report.OK() {
		t.Fatal("unsupported protocol: report OK = true, want failed")
	}

	unversioned := harnessView(loadManifestForMatrix(t))
	unversioned.Spec.EmittedFacts[0].SchemaVersions = nil
	if report := conformance.Run(coreFixtureRequest(t, unversioned, []sdk.Result{complete})); report.OK() {
		t.Fatal("unversioned fact kind: report OK = true, want failed")
	} else if !hasFinding(report, conformance.FindingManifestInvalid) {
		t.Fatalf("unversioned findings = %#v, want manifest_invalid", report.Findings)
	}

	futureCore := loadManifestForMatrix(t)
	futureCore.Spec.CompatibleCore = ">=9.0.0 <10.0.0"
	if !hostRejectsCoreRange(futureCore.Spec.CompatibleCore, "0.1.1") {
		t.Fatal("future core range must not cover running core 0.1.1")
	}
}

// hostRejectsCoreRange is the template-side mirror of the host's
// spec.compatibleCore enforcement: a manifest whose declared range does not
// cover the running core never activates. It evaluates the space-separated
// comparators the template actually pins (>= lower bound, < upper bound) with
// numeric segment comparison, so the matrix proves the pinned range admits a
// supported core and a future range does not. Full range parsing stays with
// the core host; this locks the template's pin, not the host's parser.
func hostRejectsCoreRange(manifestRange, runningCore string) bool {
	return !coreRangeCovers(manifestRange, runningCore)
}

func coreRangeCovers(manifestRange, runningCore string) bool {
	running := parseCoreVersion(runningCore)
	if running == nil {
		return false
	}
	for _, comparator := range strings.Fields(manifestRange) {
		op := ""
		rest := comparator
		for _, candidate := range []string{">=", "<=", ">", "<", "="} {
			if strings.HasPrefix(rest, candidate) {
				op = candidate
				rest = strings.TrimPrefix(rest, candidate)
				break
			}
		}
		bound := parseCoreVersion(rest)
		if bound == nil {
			return false
		}
		cmp := compareCoreVersions(running, bound)
		switch op {
		case ">=":
			if cmp < 0 {
				return false
			}
		case "<":
			if cmp >= 0 {
				return false
			}
		case ">":
			if cmp <= 0 {
				return false
			}
		case "<=":
			if cmp > 0 {
				return false
			}
		case "=":
			if cmp != 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func parseCoreVersion(version string) []int {
	version = strings.TrimSpace(version)
	if version == "" {
		return nil
	}
	if i := strings.IndexAny(version, "-+"); i >= 0 {
		version = version[:i]
	}
	segments := strings.Split(version, ".")
	if len(segments) < 1 || len(segments) > 3 {
		return nil
	}
	numbers := make([]int, 0, len(segments))
	for _, segment := range segments {
		number := 0
		for _, digit := range []byte(segment) {
			if digit < '0' || digit > '9' {
				return nil
			}
			number = number*10 + int(digit-'0')
		}
		numbers = append(numbers, number)
	}
	return numbers
}

func compareCoreVersions(left, right []int) int {
	width := len(left)
	if len(right) > width {
		width = len(right)
	}
	for i := 0; i < width; i++ {
		l, r := 0, 0
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		if l != r {
			if l < r {
				return -1
			}
			return 1
		}
	}
	return 0
}

func loadManifestForMatrix(t *testing.T) conformance.Manifest {
	t.Helper()
	return loadManifest(t)
}
