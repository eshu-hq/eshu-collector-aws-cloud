// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"net/http"
	"reflect"
	"testing"
)

func runInspector2Stub(t *testing.T, cfg Inspector2FindingsConfig, findingsJSON string, pageSize int) (inspector2FilterRun, *inspector2CriteriaStub) {
	t.Helper()
	stub := newInspector2CriteriaStub(t, findingsJSON, pageSize)
	return runInspector2WithFindingsHandler(t, cfg, stub.handle), stub
}

// TestInspector2PostureRequestIsUnfilteredAndByteIdentical pins the posture
// stream request: active findings for the account, score-descending, 100 per
// page, and nothing else, with or without resource_types.
func TestInspector2PostureRequestIsUnfilteredAndByteIdentical(t *testing.T) {
	t.Parallel()

	const want = `{"filterCriteria":{"awsAccountId":[{"comparison":"EQUALS","value":"111122223333"}],"findingStatus":[{"comparison":"EQUALS","value":"ACTIVE"}]},"maxResults":100,"sortCriteria":{"field":"INSPECTOR_SCORE","sortOrder":"DESC"}}`
	for name, cfg := range map[string]Inspector2FindingsConfig{
		"unfiltered":     {MaxFindings: 50},
		"resource types": {MaxFindings: 50, ResourceTypes: []string{"AWS_EC2_INSTANCE", "AWS_LAMBDA_FUNCTION"}},
		"findings off":   {FindingsDisabled: true, ResourceTypes: []string{"AWS_EC2_INSTANCE"}},
	} {
		run := runInspector2WithFixture(t, cfg)
		if run.requestBody != want {
			t.Errorf("%s: posture ListFindings request =\n%s\nwant\n%s", name, run.requestBody, want)
		}
	}
}

// TestInspector2PostureAndAccountUnchangedAtEveryBound proves AC3: posture
// rows, account attributes, and the posture request sequence are deep-equal
// between filtered and unfiltered runs at a bound that truncates the posture
// stream and at one that does not, with a page size smaller than the 100 the
// client asks for.
func TestInspector2PostureAndAccountUnchangedAtEveryBound(t *testing.T) {
	t.Parallel()

	yes := true
	for _, pages := range []int{2, 100} {
		pages := pages
		base, baseStub := runInspector2Stub(t, Inspector2FindingsConfig{MaxFindings: 50, MaxFindingPages: pages}, inspector2PostureFixtureFindingsJSON(), 2)
		if truncated := anyInspector2PostureTruncated(base); truncated != (pages == 2) {
			t.Fatalf("pages=%d: baseline posture truncated = %t", pages, truncated)
		}
		for name, types := range map[string][]string{
			"ec2":         {"AWS_EC2_INSTANCE"},
			"ec2+lambda":  {"AWS_EC2_INSTANCE", "AWS_LAMBDA_FUNCTION"},
			"ecr+machine": {"AWS_ECR_CONTAINER_IMAGE", "AWS_ECR_REPOSITORY"},
		} {
			cfg := Inspector2FindingsConfig{MaxFindings: 50, MaxFindingPages: pages, ResourceTypes: types, ExploitAvailable: &yes}
			got, gotStub := runInspector2Stub(t, cfg, inspector2PostureFixtureFindingsJSON(), 2)
			assertInspector2PostureUnchanged(t, fmt.Sprintf("pages=%d %s", pages, name), got, base)
			if !reflect.DeepEqual(gotStub.postureCalls(), baseStub.postureCalls()) {
				t.Errorf("pages=%d %s: posture request sequence changed:\n got=%+v\nwant=%+v", pages, name, gotStub.postureCalls(), baseStub.postureCalls())
			}
		}
	}
}

// TestInspector2EmissionRequestsCarryOneValuePerField proves every emission
// request names exactly one resourceType and at most one severity, and that
// the request count is resource types times severity labels at or above
// min_severity. The stub itself fails any multi-value criterion field.
func TestInspector2EmissionRequestsCarryOneValuePerField(t *testing.T) {
	t.Parallel()

	types := []string{"AWS_EC2_INSTANCE", "AWS_LAMBDA_FUNCTION", "AWS_ECR_CONTAINER_IMAGE"}
	cases := map[string]struct {
		minSeverity string
		labels      []string
	}{
		"critical":      {"CRITICAL", []string{"CRITICAL"}},
		"default high":  {"", []string{"CRITICAL", "HIGH"}},
		"medium":        {"MEDIUM", []string{"CRITICAL", "HIGH", "MEDIUM"}},
		"low":           {"LOW", []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}},
		"informational": {"INFORMATIONAL", []string{""}},
	}
	for name, tc := range cases {
		tc := tc
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := Inspector2FindingsConfig{MaxFindings: 50, MinSeverity: tc.minSeverity, ResourceTypes: types}
			_, stub := runInspector2Stub(t, cfg, inspector2PostureFixtureFindingsJSON(), 100)
			var want [][2]string
			for _, resourceType := range types {
				for _, label := range tc.labels {
					want = append(want, [2]string{resourceType, label})
				}
			}
			if got := stub.emissionPairs(); !reflect.DeepEqual(got, want) {
				t.Fatalf("emission streams = %v, want types x labels = %v", got, want)
			}
			if got := len(stub.emissionCalls()); got != len(types)*len(tc.labels) {
				t.Fatalf("emission requests = %d, want %d (one page per stream)", got, len(types)*len(tc.labels))
			}
			for _, call := range stub.snapshot() {
				if !call.sortOK {
					t.Fatalf("request %+v lost INSPECTOR_SCORE DESC sorting", call)
				}
			}
		})
	}
}

// TestInspector2ExploitAndFixFiltersStayLocal proves exploit_available and
// fix_available without resource_types change nothing about the request shape:
// one stream per severity label with no resourceType criterion, plus the
// posture stream; neither filter is sent.
func TestInspector2ExploitAndFixFiltersStayLocal(t *testing.T) {
	t.Parallel()

	yes := true
	run, stub := runInspector2Stub(t, Inspector2FindingsConfig{MaxFindings: 50, ExploitAvailable: &yes, FixAvailable: &yes}, inspector2PostureFixtureFindingsJSON(), 100)
	if want := [][2]string{{"", "CRITICAL"}, {"", "HIGH"}}; !reflect.DeepEqual(stub.emissionPairs(), want) {
		t.Fatalf("emission streams = %v, want %v", stub.emissionPairs(), want)
	}
	if got := len(stub.snapshot()); got != 3 {
		t.Fatalf("ListFindings calls = %d, want two emission streams and the posture stream", got)
	}
	if want := []string{"f-ec2-crit", "f-ecr-crit"}; !reflect.DeepEqual(run.emitted, want) {
		t.Fatalf("emitted = %v, want %v", run.emitted, want)
	}
}

// TestInspector2StreamStopsAtRemainingPlusOneMatches proves a stream reads no
// further than the page that yields remaining+1 local matches, however deep
// the stream goes.
func TestInspector2StreamStopsAtRemainingPlusOneMatches(t *testing.T) {
	t.Parallel()

	var docs []string
	for i := 1; i <= 8; i++ {
		docs = append(docs, stubFindingJSON(fmt.Sprintf("f-ec2-%d", i), "HIGH", 9.0-float64(i)/10, "AWS_EC2_INSTANCE"))
	}
	cfg := Inspector2FindingsConfig{MaxFindings: 2, ResourceTypes: []string{"AWS_EC2_INSTANCE"}}
	run, stub := runInspector2Stub(t, cfg, stubFindingsDoc(docs...), 1)
	if want := []string{"f-ec2-1", "f-ec2-2"}; !reflect.DeepEqual(run.emitted, want) {
		t.Fatalf("emitted = %v, want %v", run.emitted, want)
	}
	highPages := 0
	for _, call := range stub.emissionCalls() {
		if call.severity == "HIGH" {
			highPages++
		}
	}
	if highPages != 3 {
		t.Fatalf("EC2/HIGH pages read = %d, want 3 (remaining+1 matches)", highPages)
	}
	if !reflect.DeepEqual(run.effects, []string{"inspector2-findings-cap-truncated"}) {
		t.Fatalf("effects = %v, want the cap warning for the observed third match", run.effects)
	}
}

func inspector2NoScoreFinding(id, severity string, resourceType string) string {
	return fmt.Sprintf(`{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/%s","type":"PACKAGE_VULNERABILITY","title":"t","severity":%q,"status":"ACTIVE","resources":[{"type":%q,"id":"res-%s","region":"us-east-1"}]}`,
		id, severity, resourceType, id)
}

// TestInspector2CapParityAcrossTypes proves the merged emission keeps the
// highest-scored findings across resource types under a tight cap: score
// descending with a missing score last, ties broken by finding ARN ascending,
// and a finding carried by two types emitted once.
func TestInspector2CapParityAcrossTypes(t *testing.T) {
	t.Parallel()

	const ec2, lambda = "AWS_EC2_INSTANCE", "AWS_LAMBDA_FUNCTION"
	doc := stubFindingsDoc(
		stubFindingJSON("z-ec2", "HIGH", 7.0, ec2),
		stubFindingJSON("a-ec2", "HIGH", 8.0, ec2),
		stubFindingJSON("y-lam", "HIGH", 7.0, lambda),
		stubFindingJSON("b-lam", "HIGH", 8.0, lambda),
		stubFindingJSON("c-both", "HIGH", 9.0, ec2, lambda),
	)
	types := []string{ec2, lambda}
	cases := map[string]struct {
		cap         int
		want        []string
		wantWarning bool
	}{
		"cap 3 keeps the tied 8.0 pair by ARN under the shared 9.0": {3, []string{"a-ec2", "b-lam", "c-both"}, true},
		"cap 4 breaks the 7.0 tie by ARN":                           {4, []string{"a-ec2", "b-lam", "c-both", "y-lam"}, true},
		"cap equal to matches warns nothing":                        {5, []string{"a-ec2", "b-lam", "c-both", "y-lam", "z-ec2"}, false},
		"cap above matches warns nothing":                           {9, []string{"a-ec2", "b-lam", "c-both", "y-lam", "z-ec2"}, false},
	}
	for name, tc := range cases {
		tc := tc
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			run, _ := runInspector2Stub(t, Inspector2FindingsConfig{MaxFindings: tc.cap, ResourceTypes: types}, doc, 1)
			if !reflect.DeepEqual(run.emitted, tc.want) {
				t.Fatalf("emitted = %v, want %v", run.emitted, tc.want)
			}
			wantEffects := []string(nil)
			if tc.wantWarning {
				wantEffects = []string{"inspector2-findings-cap-truncated"}
			}
			if !reflect.DeepEqual(run.effects, wantEffects) {
				t.Fatalf("effects = %v, want %v", run.effects, wantEffects)
			}
			if tc.wantWarning {
				attrs := run.denials[0].attributes
				if attrs["finding_limit"] != tc.cap || attrs["claim_finding_limit"] != tc.cap {
					t.Fatalf("cap warning attributes = %v, want finding_limit and claim_finding_limit %d", attrs, tc.cap)
				}
			}
		})
	}

	t.Run("missing score sorts last across streams", func(t *testing.T) {
		t.Parallel()
		doc := stubFindingsDoc(
			inspector2NoScoreFinding("aaa-nil", "HIGH", ec2),
			stubFindingJSON("zzz-lam", "HIGH", 1.0, lambda),
		)
		run, _ := runInspector2Stub(t, Inspector2FindingsConfig{MaxFindings: 1, ResourceTypes: types}, doc, 1)
		if want := []string{"zzz-lam"}; !reflect.DeepEqual(run.emitted, want) {
			t.Fatalf("emitted = %v, want %v (a scored finding beats a missing score)", run.emitted, want)
		}
	})
}

// TestInspector2CapWarningWhenClaimBudgetAlreadySpent proves remaining=0 still
// warns when a stream observes a match beyond the cap, emits nothing, and
// stays silent when nothing matches.
func TestInspector2CapWarningWhenClaimBudgetAlreadySpent(t *testing.T) {
	t.Parallel()

	doc := stubFindingsDoc(stubFindingJSON("f-ec2-1", "HIGH", 8.0, "AWS_EC2_INSTANCE"))
	spent := func(cfg Inspector2FindingsConfig) *findingBudget {
		budget := newInspector2FindingBudget(cfg)
		budget.consume(cfg.MaxFindings)
		return budget
	}
	cfg := Inspector2FindingsConfig{MaxFindings: 2, ResourceTypes: []string{"AWS_EC2_INSTANCE"}}
	stub := newInspector2CriteriaStub(t, doc, 1)
	run := runInspector2WithBudget(t, cfg, spent(cfg), stub.handle)
	if len(run.emitted) != 0 {
		t.Fatalf("emitted = %v, want none with the claim budget spent", run.emitted)
	}
	if !reflect.DeepEqual(run.effects, []string{"inspector2-findings-cap-truncated"}) {
		t.Fatalf("effects = %v, want the cap warning for the observed match", run.effects)
	}
	if attrs := run.denials[0].attributes; attrs["finding_limit"] != 2 || attrs["claim_finding_limit"] != 2 {
		t.Fatalf("cap warning attributes = %v, want the claim limit 2", attrs)
	}

	noMatch := Inspector2FindingsConfig{MaxFindings: 2, ResourceTypes: []string{"AWS_ECR_REPOSITORY"}}
	stub = newInspector2CriteriaStub(t, doc, 1)
	run = runInspector2WithBudget(t, noMatch, spent(noMatch), stub.handle)
	if len(run.effects) != 0 {
		t.Fatalf("effects = %v, want none when no finding matches", run.effects)
	}
}

// TestInspector2MaxFindingsZeroMakesNoEmissionCalls proves max_findings: 0
// disables emission before any emission request is sent while the posture
// stream and its rollups still run.
func TestInspector2MaxFindingsZeroMakesNoEmissionCalls(t *testing.T) {
	t.Parallel()

	cfg := Inspector2FindingsConfig{FindingsDisabled: true, ResourceTypes: []string{"AWS_EC2_INSTANCE", "AWS_LAMBDA_FUNCTION"}}
	run, stub := runInspector2Stub(t, cfg, inspector2PostureFixtureFindingsJSON(), 100)
	if got := len(stub.emissionCalls()); got != 0 {
		t.Fatalf("emission calls with max_findings=0 = %d, want 0", got)
	}
	if got := len(stub.postureCalls()); got != 1 {
		t.Fatalf("posture calls = %d, want the single posture stream", got)
	}
	if len(run.emitted) != 0 || len(run.postures) == 0 {
		t.Fatalf("emitted=%v postures=%d, want no findings and the posture rollups", run.emitted, len(run.postures))
	}
}

// TestInspector2StreamReturnedFindingFailingLocalCheckIsNotEmitted proves the
// local filter still runs on every emitted item: a server that ignores the
// resourceType criterion cannot widen emission.
func TestInspector2StreamReturnedFindingFailingLocalCheckIsNotEmitted(t *testing.T) {
	t.Parallel()

	stub := newInspector2CriteriaStub(t, inspector2PostureFixtureFindingsJSON(), 100)
	stub.ignoreResourceType = true
	run := runInspector2WithFindingsHandler(t, Inspector2FindingsConfig{MaxFindings: 50, ResourceTypes: []string{"AWS_EC2_INSTANCE"}}, stub.handle)
	if want := []string{"f-ec2-crit", "f-ec2-high"}; !reflect.DeepEqual(run.emitted, want) {
		t.Fatalf("emitted = %v, want only EC2 findings %v", run.emitted, want)
	}
}

func inspector2EmissionAttrs(t *testing.T, denial optionalDenial, resourceType, severity string) {
	t.Helper()
	want := map[string]any{"stream": "emission", "resource_type": resourceType, "severity": severity}
	for key, value := range want {
		if denial.attributes[key] != value {
			t.Fatalf("denial %s attributes = %v, want %s=%v", denial.effect, denial.attributes, key, value)
		}
	}
}

func inspector2PostureRowsUntruncated(t *testing.T, run inspector2FilterRun) {
	t.Helper()
	if len(run.postures) == 0 {
		t.Fatal("no posture rows to check")
	}
	if anyInspector2PostureTruncated(run) {
		t.Fatalf("posture rows truncated by an emission-stream failure: %+v", run.postures)
	}
	for _, p := range run.postures {
		if p.Truncated != nil && *p.Truncated {
			t.Fatalf("posture %s/%s Truncated = true, want false", p.ResourceType, p.ResourceID)
		}
	}
}

// TestInspector2EmissionStreamFailuresWarnWithoutTruncatingPosture proves page
// cap, token cycle, and AccessDenied on an emission stream raise the existing
// warnings tagged stream=emission with the resource type and severity, keep
// what was read, and leave the posture rows untruncated.
func TestInspector2EmissionStreamFailuresWarnWithoutTruncatingPosture(t *testing.T) {
	t.Parallel()

	const ec2 = "AWS_EC2_INSTANCE"
	doc := stubFindingsDoc(
		stubFindingJSON("f-ec2-1", "HIGH", 9.0, ec2),
		stubFindingJSON("f-ec2-2", "HIGH", 8.0, ec2),
		stubFindingJSON("f-ec2-3", "HIGH", 7.0, ec2),
	)
	base := Inspector2FindingsConfig{MaxFindings: 10, MaxFindingPages: 2, ResourceTypes: []string{ec2}}

	t.Run("page cap", func(t *testing.T) {
		t.Parallel()
		stub := newInspector2CriteriaStub(t, doc, 100)
		stub.emissionSize = 1
		run := runInspector2WithFindingsHandler(t, base, stub.handle)
		if want := []string{"f-ec2-1", "f-ec2-2"}; !reflect.DeepEqual(run.emitted, want) {
			t.Fatalf("emitted = %v, want the two pages read %v", run.emitted, want)
		}
		if !reflect.DeepEqual(run.effects, []string{"pagination-cap-truncated"}) {
			t.Fatalf("effects = %v, want [pagination-cap-truncated]", run.effects)
		}
		inspector2EmissionAttrs(t, run.denials[0], ec2, "HIGH")
		if run.denials[0].attributes["page_limit"] != 2 {
			t.Fatalf("attributes = %v, want page_limit 2", run.denials[0].attributes)
		}
		inspector2PostureRowsUntruncated(t, run)
	})

	t.Run("token cycle", func(t *testing.T) {
		t.Parallel()
		stub := newInspector2CriteriaStub(t, doc, 100)
		stub.pageOverride = func(call inspector2StubCall) (string, bool) {
			if call.resourceType == "" || call.severity != "HIGH" {
				return "", false
			}
			return `{"findings":[` + stubFindingJSON("f-ec2-1", "HIGH", 9.0, ec2) + `],"nextToken":"loop"}`, true
		}
		cfg := base
		cfg.MaxFindingPages = 50
		run := runInspector2WithFindingsHandler(t, cfg, stub.handle)
		if want := []string{"f-ec2-1"}; !reflect.DeepEqual(run.emitted, want) {
			t.Fatalf("emitted = %v, want %v", run.emitted, want)
		}
		if !reflect.DeepEqual(run.effects, []string{"pagination-token-cycle"}) {
			t.Fatalf("effects = %v, want [pagination-token-cycle]", run.effects)
		}
		inspector2EmissionAttrs(t, run.denials[0], ec2, "HIGH")
		inspector2PostureRowsUntruncated(t, run)
	})

	t.Run("access denied", func(t *testing.T) {
		t.Parallel()
		stub := newInspector2CriteriaStub(t, doc, 100)
		stub.fail = func(call inspector2StubCall, _ int) (int, string, bool) {
			return http.StatusForbidden, "AccessDeniedException", call.resourceType != ""
		}
		run := runInspector2WithFindingsHandler(t, base, stub.handle)
		if len(run.emitted) != 0 {
			t.Fatalf("emitted = %v, want none", run.emitted)
		}
		if !reflect.DeepEqual(run.effects, []string{"inspector2-findings-unavailable"}) {
			t.Fatalf("effects = %v, want one inspector2-findings-unavailable warning", run.effects)
		}
		inspector2EmissionAttrs(t, run.denials[0], ec2, "CRITICAL")
		if got := len(stub.emissionCalls()); got != 1 {
			t.Fatalf("emission calls after AccessDenied = %d, want 1 (the denial is operation-wide)", got)
		}
		inspector2PostureRowsUntruncated(t, run)
	})
}
