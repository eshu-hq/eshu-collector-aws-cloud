// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"reflect"
	"strings"
	"testing"

	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

// inspector2StarvationFindings is a six-finding account sorted by Inspector
// score descending: four higher-scored ECR image findings, then two
// lower-scored EC2 findings. With one finding per page the unfiltered stream
// needs six pages, and EC2 only appears on pages five and six.
func inspector2StarvationFindings() string {
	return stubFindingsDoc(
		stubFindingJSON("f-ecr-1", "HIGH", 9.9, "AWS_ECR_CONTAINER_IMAGE"),
		stubFindingJSON("f-ecr-2", "HIGH", 9.8, "AWS_ECR_CONTAINER_IMAGE"),
		stubFindingJSON("f-ecr-3", "HIGH", 9.7, "AWS_ECR_CONTAINER_IMAGE"),
		stubFindingJSON("f-ecr-4", "HIGH", 9.6, "AWS_ECR_CONTAINER_IMAGE"),
		stubFindingJSON("f-ec2-1", "HIGH", 5.0, "AWS_EC2_INSTANCE"),
		stubFindingJSON("f-ec2-2", "HIGH", 4.0, "AWS_EC2_INSTANCE"),
	)
}

// TestInspector2ResourceTypesLetLiveFindingsSurviveTheCap proves the operator
// outcome resource_types exists for, including past the posture stream's
// page bound. The unfiltered stream spends a cap of 2 on higher-scored ECR
// findings and never emits EC2. resource_types=[EC2] reads dedicated
// ListFindings streams, so it emits both EC2 findings even when
// max_finding_pages stops the shared posture stream at page 3 of 6: posture is
// truncated and says so, emission is unaffected, and posture and account
// attributes stay identical to the unfiltered run at the same bound.
func TestInspector2ResourceTypesLetLiveFindingsSurviveTheCap(t *testing.T) {
	t.Parallel()

	ec2 := []string{"AWS_EC2_INSTANCE"}
	run := func(cfg Inspector2FindingsConfig) (inspector2FilterRun, *inspector2CriteriaStub) {
		stub := newInspector2CriteriaStub(t, inspector2StarvationFindings(), 1)
		return runInspector2WithFindingsHandler(t, cfg, stub.handle), stub
	}

	unfiltered6, _ := run(Inspector2FindingsConfig{MaxFindings: 2, MaxFindingPages: 6})
	if want := []string{"f-ecr-1", "f-ecr-2"}; !reflect.DeepEqual(unfiltered6.emitted, want) {
		t.Fatalf("unfiltered cap=2 emitted = %v, want only ECR %v", unfiltered6.emitted, want)
	}
	for _, id := range unfiltered6.emitted {
		if strings.Contains(id, "ec2") {
			t.Fatalf("unfiltered cap=2 emitted EC2 finding %q; ECR must starve it", id)
		}
	}

	filtered6, _ := run(Inspector2FindingsConfig{MaxFindings: 2, MaxFindingPages: 6, ResourceTypes: ec2})
	if want := []string{"f-ec2-1", "f-ec2-2"}; !reflect.DeepEqual(filtered6.emitted, want) {
		t.Fatalf("resource_types=[EC2] pages=6 emitted = %v, want %v", filtered6.emitted, want)
	}
	if len(filtered6.effects) != 0 {
		t.Fatalf("pages=6 effects = %v, want no warnings (every stream fully read)", filtered6.effects)
	}
	assertInspector2PostureUnchanged(t, "pages=6", filtered6, unfiltered6)

	// The inversion of the pre-ruling behavior: at pages=3 the shared posture
	// stream stops before EC2 (page 5), yet the dedicated EC2 streams still
	// emit both findings.
	unfiltered3, _ := run(Inspector2FindingsConfig{MaxFindings: 2, MaxFindingPages: 3})
	filtered3, _ := run(Inspector2FindingsConfig{MaxFindings: 2, MaxFindingPages: 3, ResourceTypes: ec2})
	if want := []string{"f-ec2-1", "f-ec2-2"}; !reflect.DeepEqual(filtered3.emitted, want) {
		t.Fatalf("resource_types=[EC2] pages=3 emitted = %v, want %v (dedicated stream reads past the posture bound)", filtered3.emitted, want)
	}
	if !reflect.DeepEqual(filtered3.effects, []string{"pagination-cap-truncated"}) {
		t.Fatalf("pages=3 effects = %v, want only the posture pagination-cap-truncated warning", filtered3.effects)
	}
	if _, tagged := filtered3.denials[0].attributes["stream"]; tagged {
		t.Fatalf("posture truncation warning carries stream attribute %v; only emission warnings are tagged", filtered3.denials[0].attributes)
	}
	assertInspector2PostureUnchanged(t, "pages=3", filtered3, unfiltered3)
	if !anyInspector2PostureTruncated(filtered3) {
		t.Fatalf("pages=3 posture rows are not truncated: %+v", filtered3.postures)
	}
}

// assertInspector2PostureUnchanged fails unless the filtered run's posture
// rows, account attributes, and first (posture) ListFindings request are
// identical to the unfiltered run's, and that request carries no resourceType
// or severity criterion.
func assertInspector2PostureUnchanged(t *testing.T, label string, filtered, unfiltered inspector2FilterRun) {
	t.Helper()
	if !reflect.DeepEqual(filtered.posture, unfiltered.posture) {
		t.Fatalf("%s: posture changed under resource_types:\n got=%+v\nwant=%+v", label, filtered.posture, unfiltered.posture)
	}
	if !reflect.DeepEqual(filtered.accountAttrs, unfiltered.accountAttrs) {
		t.Fatalf("%s: account attributes changed under resource_types:\n got=%+v\nwant=%+v", label, filtered.accountAttrs, unfiltered.accountAttrs)
	}
	if filtered.requestBody != unfiltered.requestBody {
		t.Fatalf("%s: posture ListFindings request changed under filter:\n got=%s\nwant=%s", label, filtered.requestBody, unfiltered.requestBody)
	}
	for _, banned := range []string{"resourceType", "severity", "exploitAvailable"} {
		if strings.Contains(filtered.requestBody, banned) {
			t.Fatalf("%s: posture request carries %q criteria: %s", label, banned, filtered.requestBody)
		}
	}
}

func anyInspector2PostureTruncated(run inspector2FilterRun) bool {
	for _, p := range run.postures {
		if p.Truncated != nil && *p.Truncated && p.ScanStatus == securityfindingv1.ScanStatusTruncated {
			return true
		}
	}
	return false
}
