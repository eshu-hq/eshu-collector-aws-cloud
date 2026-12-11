// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

// foreignARNFindingJSON is an EC2 finding with no awsAccountId whose finding
// ARN names another account: the mapper would stamp it with that account.
const foreignARNFindingJSON = `{"findingArn":"arn:aws:inspector2:us-east-1:444455556666:finding/f-foreign","type":"PACKAGE_VULNERABILITY","title":"t","severity":"HIGH","status":"ACTIVE","inspectorScore":9.5,"firstObservedAt":1765375200,"lastObservedAt":1765378800,"resources":[{"type":"AWS_EC2_INSTANCE","id":"res-f-foreign-0","region":"us-east-1"}]}`

// runInspector2EmissionWithTally drives listInspector2WithBudget with a
// foreign-account tally on the context and returns the emitted finding ids.
func runInspector2EmissionWithTally(t *testing.T, stub *inspector2CriteriaStub, findingsCfg Inspector2FindingsConfig) ([]string, *foreignAccountTally) {
	t.Helper()
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"111122223333","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"},"lambda":{"status":"ENABLED"}}}]}`)(w, r)
		case "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
		case "/coverage/list":
			serveJSON(t, `{"coveredResources":[]}`)(w, r)
		case "/findings/list":
			body := map[string]any{}
			mustDecodeJSON(t, r, &body)
			stub.handle(w, r, body)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	tally := &foreignAccountTally{}
	ctx := contextWithForeignAccountTally(context.Background(), tally)
	rows, err := listInspector2WithBudget(ctx, cfg, VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, findingsCfg, newInspector2FindingBudget(findingsCfg), time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	var denied *optionalReadDenied
	if err != nil && !errors.As(err, &denied) {
		t.Fatalf("listInspector2WithBudget() error = %v", err)
	}
	var emitted []string
	for _, row := range rows {
		for _, finding := range row.SecurityFindings {
			emitted = append(emitted, finding.FindingID[strings.LastIndex(finding.FindingID, "/")+1:])
		}
	}
	return emitted, tally
}

// emissionPageWithForeign serves the foreign-ARN finding ahead of the
// account's own EC2 finding on every emission stream, as a server that does
// not apply the account filter to a blank awsAccountId would.
func emissionPageWithForeign(call inspector2StubCall) (string, bool) {
	if call.resourceType == "" {
		return "", false
	}
	return stubFindingsDoc(foreignARNFindingJSON, stubFindingJSON("f-ec2-own", "HIGH", 8.0, "AWS_EC2_INSTANCE")), true
}

// TestInspector2EmissionStreamSkipsForeignAccountFinding proves the dedicated
// emission streams drop a finding whose resolved account (its finding ARN,
// when awsAccountId is blank) is another account, and count it once in the
// foreign-account tally when the posture stream never saw it.
func TestInspector2EmissionStreamSkipsForeignAccountFinding(t *testing.T) {
	t.Parallel()
	stub := newInspector2CriteriaStub(t, stubFindingsDoc(stubFindingJSON("f-ec2-own", "HIGH", 8.0, "AWS_EC2_INSTANCE")), 100)
	stub.pageOverride = emissionPageWithForeign
	emitted, tally := runInspector2EmissionWithTally(t, stub, Inspector2FindingsConfig{MaxFindings: 10, ResourceTypes: []string{"AWS_EC2_INSTANCE"}, MinSeverity: "HIGH"})
	if want := []string{"f-ec2-own"}; !reflect.DeepEqual(emitted, want) {
		t.Fatalf("emitted = %v, want %v", emitted, want)
	}
	if tally.count() != 1 {
		t.Fatalf("foreign-account skips = %d, want 1", tally.count())
	}
}

// TestInspector2ForeignFindingCountsOnceAcrossPostureAndEmission proves a
// foreign finding the posture stream already skipped is not counted again
// when an emission stream returns it too.
func TestInspector2ForeignFindingCountsOnceAcrossPostureAndEmission(t *testing.T) {
	t.Parallel()
	stub := newInspector2CriteriaStub(t, stubFindingsDoc(stubFindingJSON("f-ec2-own", "HIGH", 8.0, "AWS_EC2_INSTANCE")), 100)
	stub.pageOverride = func(call inspector2StubCall) (string, bool) {
		if call.resourceType == "" {
			return stubFindingsDoc(foreignARNFindingJSON, stubFindingJSON("f-ec2-own", "HIGH", 8.0, "AWS_EC2_INSTANCE")), true
		}
		return emissionPageWithForeign(call)
	}
	emitted, tally := runInspector2EmissionWithTally(t, stub, Inspector2FindingsConfig{MaxFindings: 10, ResourceTypes: []string{"AWS_EC2_INSTANCE"}, MinSeverity: "HIGH"})
	if want := []string{"f-ec2-own"}; !reflect.DeepEqual(emitted, want) {
		t.Fatalf("emitted = %v, want %v", emitted, want)
	}
	if tally.count() != 1 {
		t.Fatalf("foreign-account skips = %d, want 1 across posture and emission", tally.count())
	}
}

// TestInspector2BlankARNForeignFindingIsNotCounted proves a foreign finding
// with no finding ARN, which no stream can emit or deduplicate, is dropped
// without counting toward the foreign-account tally on any stream.
func TestInspector2BlankARNForeignFindingIsNotCounted(t *testing.T) {
	t.Parallel()
	blank := `{"awsAccountId":"444455556666","type":"PACKAGE_VULNERABILITY","title":"t","severity":"HIGH","status":"ACTIVE","inspectorScore":9.9,"firstObservedAt":1765375200,"lastObservedAt":1765378800,"resources":[{"type":"AWS_EC2_INSTANCE","id":"res-blank-0","region":"us-east-1"}]}`
	own := stubFindingJSON("f-ec2-own", "HIGH", 8.0, "AWS_EC2_INSTANCE")
	stub := newInspector2CriteriaStub(t, stubFindingsDoc(own), 100)
	stub.pageOverride = func(inspector2StubCall) (string, bool) { return stubFindingsDoc(blank, own), true }
	emitted, tally := runInspector2EmissionWithTally(t, stub, Inspector2FindingsConfig{MaxFindings: 10, ResourceTypes: []string{"AWS_EC2_INSTANCE"}, MinSeverity: "HIGH"})
	if want := []string{"f-ec2-own"}; !reflect.DeepEqual(emitted, want) {
		t.Fatalf("emitted = %v, want %v", emitted, want)
	}
	if tally.count() != 0 {
		t.Fatalf("foreign-account skips = %d, want 0 for a finding with no ARN", tally.count())
	}
}
