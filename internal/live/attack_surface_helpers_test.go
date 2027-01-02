// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func writeTestXML(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	w.Header().Set("Content-Type", "text/xml")
	if _, err := w.Write([]byte(body)); err != nil {
		t.Errorf("write XML body: %v", err)
	}
}

func mustDecodeJSON(t *testing.T, r *http.Request, target any) {
	t.Helper()
	if err := json.NewDecoder(r.Body).Decode(target); err != nil {
		t.Errorf("decode JSON body: %v", err)
	}
}

func mustMarshalJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal JSON: %v", err)
	}
	return raw
}

func payloadString(payload map[string]any, key string) string {
	val, ok := payload[key].(string)
	if !ok {
		return ""
	}
	return val
}

func queryResultEnvelope(action, result string) string {
	return `<` + action + `Response><` + action + `Result>` + result + `</` + action + `Result><ResponseMetadata><RequestId>req-1</RequestId></ResponseMetadata></` + action + `Response>`
}

func serveEC2QueryError(t *testing.T, w http.ResponseWriter, status int, code string) {
	t.Helper()
	w.Header().Set("Content-Type", "text/xml")
	w.WriteHeader(status)
	body := fmt.Sprintf(`<Response><Errors><Error><Code>%s</Code><Message>denied</Message></Error></Errors><RequestID>req-err</RequestID></Response>`, code)
	if _, err := w.Write([]byte(body)); err != nil {
		t.Errorf("write EC2 error body: %v", err)
	}
}

func serveQueryError(t *testing.T, w http.ResponseWriter, status int, code string) {
	t.Helper()
	w.Header().Set("Content-Type", "text/xml")
	w.WriteHeader(status)
	body := fmt.Sprintf(`<ErrorResponse><Error><Type>Sender</Type><Code>%s</Code><Message>denied</Message></Error><RequestId>req-err</RequestId></ErrorResponse>`, code)
	if _, err := w.Write([]byte(body)); err != nil {
		t.Errorf("write query error body: %v", err)
	}
}

func serveJSONError(t *testing.T, w http.ResponseWriter, status int, code string) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Amzn-ErrorType", code)
	w.WriteHeader(status)
	body := fmt.Sprintf(`{"__type":%q,"message":"denied"}`, code)
	if _, err := w.Write([]byte(body)); err != nil {
		t.Errorf("write JSON error body: %v", err)
	}
}

func testLiveClaim(accountID string) sdk.Claim {
	observedAt := time.Now().UTC()
	return sdk.Claim{
		ComponentID:   collector.ComponentID,
		InstanceID:    "aws-cloud-primary",
		CollectorKind: collector.CollectorKind,
		SourceSystem:  collector.SourceSystem,
		Scope:         sdk.Scope{ID: "component:aws-cloud-primary", Kind: "component"},
		SourceRunID:   "run-attack-surface",
		GenerationID:  "gen-attack-surface",
		WorkItemID:    "work-attack-surface",
		FencingToken:  "fence-attack-surface",
		Attempt:       1,
		Deadline:      observedAt.Add(time.Hour),
		ConfigHandle:  "component-config:aws-cloud",
	}
}

func collectSingleServiceOutcome(t *testing.T, service, region string, cfg aws.Config, loader Loader) (Outcome, sdk.Result) {
	t.Helper()
	const accountID = "123456789012"
	identity := VerifiedIdentity{AccountID: accountID, Partition: partitionForRegion(region)}
	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) {
			return cfg, nil
		},
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return identity, nil
		},
		Loaders: map[string]Loader{service: loader},
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID: accountID,
		Regions:   []string{region},
		Services:  []string{service},
		Limits:    collector.DefaultResourceUse(),
	})
	if err != nil {
		t.Fatalf("CollectReport(%s) error = %v", service, err)
	}
	return outcome, appendOutcomeToSDKResult(t, accountID, outcome)
}

func appendOutcomeToSDKResult(t *testing.T, accountID string, outcome Outcome) sdk.Result {
	t.Helper()
	sourceURI := "aws://" + accountID
	limits := collector.DefaultResourceUse()
	opts := collector.CollectOptions{
		ObservedAt: time.Now().UTC(),
		SourceURI:  sourceURI,
		TypedOnly:  true,
		Limits:     limits,
	}
	var (
		res sdk.Result
		err error
	)
	if len(outcome.Warnings) == 0 {
		res, err = collector.Collect(testLiveClaim(accountID), outcome.Report, opts)
	} else {
		res, err = collector.CollectPartial(testLiveClaim(accountID), outcome.Report, opts, strings.Join(outcome.Warnings, "; "))
	}
	if err != nil {
		t.Fatalf("Collect/CollectPartial error = %v", err)
	}
	res, _, err = AppendOutcomeFacts(res, outcome, sourceURI, limits)
	if err != nil {
		t.Fatalf("AppendOutcomeFacts error = %v", err)
	}
	return res
}

func roundTripFact(t *testing.T, fact sdk.Fact) map[string]any {
	t.Helper()
	raw, err := json.Marshal(fact.Payload)
	if err != nil {
		t.Fatalf("marshal fact %s: %v", fact.Kind, err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal fact %s: %v", fact.Kind, err)
	}
	return decoded
}

func decodeFactResource(t *testing.T, fact sdk.Fact) awsv1.Resource {
	t.Helper()
	raw, err := json.Marshal(fact.Payload)
	if err != nil {
		t.Fatalf("marshal resource fact: %v", err)
	}
	var res awsv1.Resource
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("unmarshal awsv1.Resource: %v", err)
	}
	return res
}

func decodeFactRelationship(t *testing.T, fact sdk.Fact) awsv1.Relationship {
	t.Helper()
	raw, err := json.Marshal(fact.Payload)
	if err != nil {
		t.Fatalf("marshal relationship fact: %v", err)
	}
	var rel awsv1.Relationship
	if err := json.Unmarshal(raw, &rel); err != nil {
		t.Fatalf("unmarshal awsv1.Relationship: %v", err)
	}
	return rel
}

func nestedAttributesFromFact(t *testing.T, fact sdk.Fact) map[string]any {
	t.Helper()
	top := roundTripFact(t, fact)
	if inner, ok := top["attributes"].(map[string]any); ok {
		return inner
	}
	return top
}

func findResourceFactsByType(facts []sdk.Fact, resourceType string) []sdk.Fact {
	var out []sdk.Fact
	for _, fact := range facts {
		if fact.Kind != collector.AWSKindResource {
			continue
		}
		if payloadString(fact.Payload, "resource_type") == resourceType {
			out = append(out, fact)
		}
	}
	return out
}

func findRelationshipFactsByType(facts []sdk.Fact, relType string) []sdk.Fact {
	var out []sdk.Fact
	for _, fact := range facts {
		if fact.Kind != collector.AWSKindRelationship {
			continue
		}
		if payloadString(fact.Payload, "relationship_type") == relType {
			out = append(out, fact)
		}
	}
	return out
}

func findWarningFacts(facts []sdk.Fact) []sdk.Fact {
	var out []sdk.Fact
	for _, fact := range facts {
		if fact.Kind == collector.AWSKindWarning {
			out = append(out, fact)
		}
	}
	return out
}

// mustPageDigest renders the cursor page digest for facts, failing the test
// on the marshal failure the digest reports.
func mustPageDigest(t *testing.T, facts []sdk.Fact) string {
	t.Helper()
	digest, err := collector.PageDigest(facts)
	if err != nil {
		t.Fatalf("PageDigest error = %v", err)
	}
	return digest
}
