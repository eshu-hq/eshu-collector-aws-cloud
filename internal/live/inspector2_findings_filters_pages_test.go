// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// inspector2PagedFindingsHandler serves a four-page ListFindings stream sorted
// by Inspector score descending: pages 1-3 hold only higher-scored ECR image
// findings and page 4 holds the lower-scored EC2 findings, the shape that
// starves EC2 under a tight cap.
func inspector2PagedFindingsHandler(t *testing.T) func(http.ResponseWriter, *http.Request, map[string]any) {
	t.Helper()
	finding := func(id, resourceType, resourceID string, score float64) string {
		return fmt.Sprintf(`{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/%s","type":"PACKAGE_VULNERABILITY","title":"t","severity":"HIGH","status":"ACTIVE","inspectorScore":%.1f,"firstObservedAt":1765375200,"lastObservedAt":1765378800,"resources":[{"type":%q,"id":%q,"region":"us-east-1"}]}`,
			id, score, resourceType, resourceID)
	}
	pages := map[string]string{
		"": `{"findings":[` + finding("f-ecr-1", "AWS_ECR_CONTAINER_IMAGE", "sha256:img1", 9.9) + `,` +
			finding("f-ecr-2", "AWS_ECR_CONTAINER_IMAGE", "sha256:img2", 9.8) + `],"nextToken":"p2"}`,
		"p2": `{"findings":[` + finding("f-ecr-3", "AWS_ECR_CONTAINER_IMAGE", "sha256:img3", 9.7) + `],"nextToken":"p3"}`,
		"p3": `{"findings":[` + finding("f-ecr-4", "AWS_ECR_CONTAINER_IMAGE", "sha256:img4", 9.6) + `],"nextToken":"p4"}`,
		"p4": `{"findings":[` + finding("f-ec2-1", "AWS_EC2_INSTANCE", "i-0live1", 5.0) + `,` +
			finding("f-ec2-2", "AWS_EC2_INSTANCE", "i-0live2", 4.0) + `]}`,
	}
	return func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		token := fmt.Sprint(body["nextToken"])
		if body["nextToken"] == nil {
			token = ""
		}
		page, ok := pages[token]
		if !ok {
			t.Errorf("unexpected nextToken %q", token)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		serveJSON(t, page)(w, r)
	}
}

// TestInspector2ResourceTypesLetLiveFindingsSurviveTheCap proves the operator
// outcome resource_types exists for. The unfiltered stream spends a cap of 2
// on higher-scored ECR findings and never emits EC2. resource_types=[EC2]
// emits both EC2 findings when max_finding_pages reaches page 4, and emits
// none, with the pagination-cap-truncated warning, when it stops at page 3:
// the filter is local, so it cannot read past the page bound. Posture stays
// identical between the filtered and unfiltered run at the same page bound.
func TestInspector2ResourceTypesLetLiveFindingsSurviveTheCap(t *testing.T) {
	t.Parallel()

	ec2 := []string{"AWS_EC2_INSTANCE"}
	handler := inspector2PagedFindingsHandler(t)
	run := func(cfg Inspector2FindingsConfig) inspector2FilterRun {
		return runInspector2WithFindingsHandler(t, cfg, handler)
	}

	unfiltered4 := run(Inspector2FindingsConfig{MaxFindings: 2, MaxFindingPages: 4})
	if want := []string{"f-ecr-1", "f-ecr-2"}; !reflect.DeepEqual(unfiltered4.emitted, want) {
		t.Fatalf("unfiltered cap=2 emitted = %v, want only ECR %v", unfiltered4.emitted, want)
	}
	for _, id := range unfiltered4.emitted {
		if strings.Contains(id, "ec2") {
			t.Fatalf("unfiltered cap=2 emitted EC2 finding %q; ECR must starve it", id)
		}
	}

	filtered4 := run(Inspector2FindingsConfig{MaxFindings: 2, MaxFindingPages: 4, ResourceTypes: ec2})
	if want := []string{"f-ec2-1", "f-ec2-2"}; !reflect.DeepEqual(filtered4.emitted, want) {
		t.Fatalf("resource_types=[EC2] pages=4 emitted = %v, want %v", filtered4.emitted, want)
	}
	if len(filtered4.effects) != 0 {
		t.Fatalf("pages=4 effects = %v, want no warnings (stream fully read)", filtered4.effects)
	}
	if !reflect.DeepEqual(filtered4.posture, unfiltered4.posture) {
		t.Fatalf("posture changed under resource_types at pages=4:\n got=%+v\nwant=%+v", filtered4.posture, unfiltered4.posture)
	}
	if filtered4.requestBody != unfiltered4.requestBody {
		t.Fatalf("ListFindings request changed under filter:\n got=%s\nwant=%s", filtered4.requestBody, unfiltered4.requestBody)
	}

	unfiltered3 := run(Inspector2FindingsConfig{MaxFindings: 2, MaxFindingPages: 3})
	filtered3 := run(Inspector2FindingsConfig{MaxFindings: 2, MaxFindingPages: 3, ResourceTypes: ec2})
	if len(filtered3.emitted) != 0 {
		t.Fatalf("resource_types=[EC2] pages=3 emitted = %v, want none (EC2 is on page 4)", filtered3.emitted)
	}
	if !reflect.DeepEqual(filtered3.effects, []string{"pagination-cap-truncated"}) {
		t.Fatalf("pages=3 effects = %v, want [pagination-cap-truncated]", filtered3.effects)
	}
	if !reflect.DeepEqual(filtered3.posture, unfiltered3.posture) {
		t.Fatalf("posture changed under resource_types at pages=3:\n got=%+v\nwant=%+v", filtered3.posture, unfiltered3.posture)
	}
	if !reflect.DeepEqual(filtered3.accountAttrs, unfiltered3.accountAttrs) {
		t.Fatalf("account attributes changed under resource_types at pages=3:\n got=%+v\nwant=%+v", filtered3.accountAttrs, unfiltered3.accountAttrs)
	}
}
