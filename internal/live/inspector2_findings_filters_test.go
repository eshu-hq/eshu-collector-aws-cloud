// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

func inspector2FindingWithResources(exploit inspectortypes.ExploitAvailable, types ...inspectortypes.ResourceType) inspectortypes.Finding {
	resources := make([]inspectortypes.Resource, 0, len(types))
	for _, resourceType := range types {
		resources = append(resources, inspectortypes.Resource{Type: resourceType, Id: aws.String("res-1")})
	}
	return inspectortypes.Finding{
		FindingArn:       aws.String("arn:aws:inspector2:us-east-1:123456789012:finding/f-1"),
		Severity:         inspectortypes.SeverityHigh,
		Status:           inspectortypes.FindingStatusActive,
		ExploitAvailable: exploit,
		Resources:        resources,
	}
}

func TestInspector2FindingMeetsFiltersResourceTypes(t *testing.T) {
	t.Parallel()

	now := cfgTimeFixed()
	ec2AndLambda := Inspector2FindingsConfig{ResourceTypes: []string{"AWS_EC2_INSTANCE", "AWS_LAMBDA_FUNCTION"}}
	cases := map[string]struct {
		finding inspectortypes.Finding
		cfg     Inspector2FindingsConfig
		want    bool
	}{
		"no filter keeps every type": {
			finding: inspector2FindingWithResources("", inspectortypes.ResourceTypeAwsEcrContainerImage),
			cfg:     Inspector2FindingsConfig{},
			want:    true,
		},
		"no filter keeps finding without resources": {
			finding: inspector2FindingWithResources(""),
			cfg:     Inspector2FindingsConfig{},
			want:    true,
		},
		"matching ec2": {
			finding: inspector2FindingWithResources("", inspectortypes.ResourceTypeAwsEc2Instance),
			cfg:     ec2AndLambda,
			want:    true,
		},
		"matching lambda": {
			finding: inspector2FindingWithResources("", inspectortypes.ResourceTypeAwsLambdaFunction),
			cfg:     ec2AndLambda,
			want:    true,
		},
		"non-matching ecr image": {
			finding: inspector2FindingWithResources("", inspectortypes.ResourceTypeAwsEcrContainerImage),
			cfg:     ec2AndLambda,
			want:    false,
		},
		"any matching resource wins": {
			finding: inspector2FindingWithResources("", inspectortypes.ResourceTypeAwsEcrContainerImage, inspectortypes.ResourceTypeAwsEc2Instance),
			cfg:     ec2AndLambda,
			want:    true,
		},
		"missing resources fails closed": {
			finding: inspector2FindingWithResources(""),
			cfg:     ec2AndLambda,
			want:    false,
		},
		"blank resource type fails closed": {
			finding: inspector2FindingWithResources("", inspectortypes.ResourceType("")),
			cfg:     ec2AndLambda,
			want:    false,
		},
	}
	for name, tc := range cases {
		if got := inspector2FindingMeetsFilters(tc.finding, tc.cfg, now); got != tc.want {
			t.Errorf("%s: inspector2FindingMeetsFilters() = %t, want %t", name, got, tc.want)
		}
	}
}

func TestInspector2FindingMeetsFiltersExploitAvailable(t *testing.T) {
	t.Parallel()

	now := cfgTimeFixed()
	yes, no := true, false
	cases := map[string]struct {
		exploit inspectortypes.ExploitAvailable
		filter  *bool
		want    bool
	}{
		"unset keeps YES":                   {inspectortypes.ExploitAvailableYes, nil, true},
		"unset keeps NO":                    {inspectortypes.ExploitAvailableNo, nil, true},
		"unset keeps missing":               {"", nil, true},
		"true keeps YES":                    {inspectortypes.ExploitAvailableYes, &yes, true},
		"true drops NO":                     {inspectortypes.ExploitAvailableNo, &yes, false},
		"true drops missing (fail closed)":  {"", &yes, false},
		"false keeps NO":                    {inspectortypes.ExploitAvailableNo, &no, true},
		"false drops YES":                   {inspectortypes.ExploitAvailableYes, &no, false},
		"false drops missing (fail closed)": {"", &no, false},
		"true drops unknown value":          {inspectortypes.ExploitAvailable("MAYBE"), &yes, false},
	}
	for name, tc := range cases {
		finding := inspector2FindingWithResources(tc.exploit, inspectortypes.ResourceTypeAwsEc2Instance)
		cfg := Inspector2FindingsConfig{ExploitAvailable: tc.filter}
		if got := inspector2FindingMeetsFilters(finding, cfg, now); got != tc.want {
			t.Errorf("%s: inspector2FindingMeetsFilters() = %t, want %t", name, got, tc.want)
		}
	}
}

// inspector2FilterRun records one inspector2 region read against
// the shared posture fixture so filtered and unfiltered runs can be compared.
type inspector2FilterRun struct {
	emitted      []string
	posture      any
	accountAttrs map[string]any
	// requestBody is the posture stream's first ListFindings request; requests
	// holds every ListFindings request in arrival order.
	requestBody string
	requests    []map[string]any
	effects     []string
	denials     []optionalDenial
	findings    []collector.SecurityFindingObservation
	postures    []collector.VulnerabilityPostureObservation
}

func runInspector2WithFixture(t *testing.T, findingsCfg Inspector2FindingsConfig) inspector2FilterRun {
	t.Helper()
	stub := newInspector2CriteriaStub(t, inspector2PostureFixtureFindingsJSON(), 100)
	return runInspector2WithFindingsHandler(t, findingsCfg, stub.handle)
}

// runInspector2WithFindingsHandler runs the region read against the
// shared status, aggregation, and coverage stubs with findings served by
// findingsHandler, so tests can drive multi-page ListFindings streams. The
// request body is decoded once by the stub and passed to the handler.
func runInspector2WithFindingsHandler(t *testing.T, findingsCfg Inspector2FindingsConfig, findingsHandler func(http.ResponseWriter, *http.Request, map[string]any)) inspector2FilterRun {
	t.Helper()
	return runInspector2WithBudget(t, findingsCfg, newInspector2FindingBudget(findingsCfg), findingsHandler)
}

// runInspector2WithBudget is runInspector2WithFindingsHandler with an explicit
// claim budget, so tests can start from a partly or fully spent claim.
func runInspector2WithBudget(t *testing.T, findingsCfg Inspector2FindingsConfig, budget *findingBudget, findingsHandler func(http.ResponseWriter, *http.Request, map[string]any)) inspector2FilterRun {
	t.Helper()

	var (
		mu       sync.Mutex
		requests []map[string]any
	)
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"111122223333","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"},"lambda":{"status":"ENABLED"}}}]}`)(w, r)
		case "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[{"accountAggregation":{"accountId":"111122223333","severityCounts":{"all":900000,"critical":420,"high":1850,"medium":41000},"fixAvailableCount":120000,"exploitAvailableCount":19}}]}`)(w, r)
		case "/coverage/list":
			serveJSON(t, inspector2PostureFixtureCoverageJSON())(w, r)
		case "/findings/list":
			body := map[string]any{}
			mustDecodeJSON(t, r, &body)
			mu.Lock()
			requests = append(requests, body)
			mu.Unlock()
			findingsHandler(w, r, body)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	rows, err := listInspector2WithPostureBudget(context.Background(), cfg, VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, findingsCfg, budget, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	var denied *optionalReadDenied
	if err != nil && !errors.As(err, &denied) {
		t.Fatalf("listInspector2WithPostureBudget() error = %v", err)
	}
	var effects []string
	var denials []optionalDenial
	if denied != nil {
		denials = denied.denials
		for _, denial := range denied.denials {
			effects = append(effects, denial.effect)
		}
	}
	if len(rows) != 1 || rows[0].Resource == nil {
		t.Fatalf("rows = %+v, want exactly one aws_inspector2_account row", rows)
	}
	mu.Lock()
	defer mu.Unlock()
	return inspector2FilterRun{
		emitted:      findingIDSuffixes(rows[0].SecurityFindings),
		posture:      rows[0].VulnerabilityPostures,
		accountAttrs: rows[0].Resource.Attributes,
		requestBody:  firstPostureRequest(t, requests),
		requests:     requests,
		effects:      effects,
		denials:      denials,
		findings:     rows[0].SecurityFindings,
		postures:     rows[0].VulnerabilityPostures,
	}
}

// firstPostureRequest returns the posture stream's first ListFindings request:
// the first one with neither a resourceType nor a severity criterion.
func firstPostureRequest(t *testing.T, requests []map[string]any) string {
	t.Helper()
	for _, request := range requests {
		criteria := stubMap(request["filterCriteria"])
		if criteria["resourceType"] != nil || criteria["severity"] != nil {
			continue
		}
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	return ""
}

func findingIDSuffixes(findings []collector.SecurityFindingObservation) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.FindingID[strings.LastIndex(f.FindingID, "/")+1:])
	}
	sort.Strings(out)
	return out
}

// TestInspector2ResourceTypeAndExploitFiltersNarrowEmissionOnly proves the
// emission filters leave aws_inspector2_account totals and the per-resource
// cloud_resource_vulnerability_posture rollups identical to an unfiltered run,
// and that the posture stream's first ListFindings request still carries only
// the unfiltered active-account criteria because that stream is the
// posture fold's only input. Emission streams are covered in
// inspector2_findings_streams_test.go.
func TestInspector2ResourceTypeAndExploitFiltersNarrowEmissionOnly(t *testing.T) {
	t.Parallel()

	yes, no := true, false
	base := runInspector2WithFixture(t, Inspector2FindingsConfig{MaxFindings: 50})
	wantBase := []string{"f-ami-high", "f-ec2-crit", "f-ec2-high", "f-ecr-crit", "f-lambda-high"}
	if !reflect.DeepEqual(base.emitted, wantBase) {
		t.Fatalf("baseline emitted = %v, want %v", base.emitted, wantBase)
	}

	cases := map[string]struct {
		cfg  Inspector2FindingsConfig
		want []string
	}{
		"resource_types ec2+lambda": {
			cfg:  Inspector2FindingsConfig{MaxFindings: 50, ResourceTypes: []string{"AWS_EC2_INSTANCE", "AWS_LAMBDA_FUNCTION"}},
			want: []string{"f-ec2-crit", "f-ec2-high", "f-lambda-high"},
		},
		"resource_types ecr only": {
			cfg:  Inspector2FindingsConfig{MaxFindings: 50, ResourceTypes: []string{"AWS_ECR_CONTAINER_IMAGE"}},
			want: []string{"f-ecr-crit"},
		},
		"resource_types without any matching finding": {
			cfg:  Inspector2FindingsConfig{MaxFindings: 50, ResourceTypes: []string{"AWS_ECR_REPOSITORY"}},
			want: []string{},
		},
		"exploit_available true": {
			cfg:  Inspector2FindingsConfig{MaxFindings: 50, ExploitAvailable: &yes},
			want: []string{"f-ec2-crit", "f-ecr-crit"},
		},
		"exploit_available false drops findings missing the attribute": {
			cfg:  Inspector2FindingsConfig{MaxFindings: 50, ExploitAvailable: &no},
			want: []string{"f-ec2-high"},
		},
		"resource_types and exploit_available combine": {
			cfg:  Inspector2FindingsConfig{MaxFindings: 50, ResourceTypes: []string{"AWS_EC2_INSTANCE"}, ExploitAvailable: &yes},
			want: []string{"f-ec2-crit"},
		},
	}
	for name, tc := range cases {
		tc := tc
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := runInspector2WithFixture(t, tc.cfg)
			if !reflect.DeepEqual(got.emitted, tc.want) {
				t.Fatalf("emitted = %v, want %v", got.emitted, tc.want)
			}
			if !reflect.DeepEqual(got.posture, base.posture) {
				t.Fatalf("cloud_resource_vulnerability_posture changed under filter:\n got=%+v\nwant=%+v", got.posture, base.posture)
			}
			if !reflect.DeepEqual(got.accountAttrs, base.accountAttrs) {
				t.Fatalf("aws_inspector2_account attributes changed under filter:\n got=%+v\nwant=%+v", got.accountAttrs, base.accountAttrs)
			}
			if got.requestBody != base.requestBody {
				t.Fatalf("ListFindings request changed under filter (posture input must stay unfiltered):\n got=%s\nwant=%s", got.requestBody, base.requestBody)
			}
			for _, banned := range []string{"resourceType", "exploitAvailable"} {
				if strings.Contains(got.requestBody, banned) {
					t.Fatalf("ListFindings request carries %q criteria, which would narrow the posture fold: %s", banned, got.requestBody)
				}
			}
		})
	}
}

// TestInspector2ResourceTypesSelectTheTypeUnderTheCap shows resource_types
// picks the named type when the cap is tight: with cap=1 the unfiltered run
// keeps the top-scored finding (EC2) and a Lambda filter keeps the Lambda
// finding instead. It does not show starvation relief; the multi-page test in
// inspector2_findings_filters_pages_test.go covers that.
func TestInspector2ResourceTypesSelectTheTypeUnderTheCap(t *testing.T) {
	t.Parallel()

	unfiltered := runInspector2WithFixture(t, Inspector2FindingsConfig{MaxFindings: 1})
	if !reflect.DeepEqual(unfiltered.emitted, []string{"f-ec2-crit"}) {
		t.Fatalf("unfiltered cap=1 emitted = %v, want [f-ec2-crit]", unfiltered.emitted)
	}
	filtered := runInspector2WithFixture(t, Inspector2FindingsConfig{MaxFindings: 1, ResourceTypes: []string{"AWS_LAMBDA_FUNCTION"}})
	if !reflect.DeepEqual(filtered.emitted, []string{"f-lambda-high"}) {
		t.Fatalf("lambda-filtered cap=1 emitted = %v, want [f-lambda-high]", filtered.emitted)
	}
	if !reflect.DeepEqual(filtered.posture, unfiltered.posture) {
		t.Fatalf("posture changed under resource_types:\n got=%+v\nwant=%+v", filtered.posture, unfiltered.posture)
	}
}
