// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
)

// ssmHostCassette is the synthetic recording in
// testdata/ssm-host-inventory-cassette.json: the managed nodes discovery
// answers with, and each host's scripted inventory stream.
type ssmHostCassette struct {
	AccountID         string                           `json:"account_id"`
	Region            string                           `json:"region"`
	PollTime          time.Time                        `json:"poll_time"`
	DiscoveryPageSize int                              `json:"discovery_page_size"`
	Targets           []string                         `json:"targets"`
	Instances         []map[string]any                 `json:"instances"`
	Inventory         map[string]ssmHostCassetteStream `json:"inventory"`
}

type ssmHostCassetteStream struct {
	CaptureTime   string                `json:"capture_time"`
	SchemaVersion string                `json:"schema_version"`
	Pages         [][]map[string]string `json:"pages"`
	Error         string                `json:"error"`
}

func loadSSMHostCassette(t *testing.T) ssmHostCassette {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/ssm-host-inventory-cassette.json")
	if err != nil {
		t.Fatal(err)
	}
	var cassette ssmHostCassette
	if err := json.Unmarshal(raw, &cassette); err != nil {
		t.Fatal(err)
	}
	return cassette
}

// ssmHostCassetteCalls records what the production client asked for, so the
// test pins the request contract: the filtered discovery, the page size, and
// the single allowlisted inventory type.
type ssmHostCassetteCalls struct {
	mu              sync.Mutex
	discoveryTokens []string
	discoveryFilter [][]string
	listTokens      map[string][]string
	other           []string
}

// ssmHostCassetteOption reshapes the replay for one degradation gate.
type ssmHostCassetteOption func(*ssmHostCassetteReplay)

type ssmHostCassetteReplay struct {
	discoveryError string
}

// withSSMHostCassetteDiscoveryError fails every DescribeInstanceInformation
// call with the given JSON-protocol error type.
func withSSMHostCassetteDiscoveryError(errorType string) ssmHostCassetteOption {
	return func(replay *ssmHostCassetteReplay) { replay.discoveryError = errorType }
}

// ssmHostCassetteConfig serves the cassette as SSM JSON-protocol responses to
// the real SDK client. Discovery honors the InstanceIds filter and pages by
// discovery_page_size; inventory pages follow each host's scripted stream. Any
// other SSM operation is a contract violation.
func ssmHostCassetteConfig(t *testing.T, cassette ssmHostCassette, opts ...ssmHostCassetteOption) (aws.Config, *ssmHostCassetteCalls) {
	t.Helper()
	replay := &ssmHostCassetteReplay{}
	for _, opt := range opts {
		opt(replay)
	}
	calls := &ssmHostCassetteCalls{listTokens: map[string][]string{}}
	write := func(w http.ResponseWriter, status int, value any) {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Errorf("marshal cassette response: %v", err)
			return
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.WriteHeader(status)
		if _, err := w.Write(raw); err != nil {
			t.Errorf("write cassette response: %v", err)
		}
	}
	fail := func(w http.ResponseWriter, errorType string) {
		w.Header().Set("X-Amzn-ErrorType", errorType)
		write(w, http.StatusBadRequest, map[string]any{"__type": errorType, "message": "cassette " + errorType})
	}
	return stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read cassette request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.Header.Get("X-Amz-Target") {
		case "AmazonSSM.DescribeInstanceInformation":
			var input struct {
				Filters []struct {
					Key    string
					Values []string
				}
				MaxResults *int32
				NextToken  *string
			}
			if err := json.Unmarshal(body, &input); err != nil {
				t.Errorf("decode discovery request: %v", err)
			}
			if len(input.Filters) != 1 || input.Filters[0].Key != "InstanceIds" {
				t.Errorf("discovery filters = %+v, want exactly the InstanceIds target filter", input.Filters)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if input.MaxResults == nil || *input.MaxResults != SSMHostInventoryPageSize {
				t.Errorf("discovery MaxResults = %v, want %d", input.MaxResults, SSMHostInventoryPageSize)
			}
			calls.mu.Lock()
			calls.discoveryTokens = append(calls.discoveryTokens, aws.ToString(input.NextToken))
			calls.discoveryFilter = append(calls.discoveryFilter, input.Filters[0].Values)
			calls.mu.Unlock()
			if replay.discoveryError != "" {
				fail(w, replay.discoveryError)
				return
			}
			wanted := map[string]bool{}
			for _, id := range input.Filters[0].Values {
				wanted[id] = true
			}
			matched := []map[string]any{}
			for _, instance := range cassette.Instances {
				if id, ok := instance["InstanceId"].(string); ok && wanted[id] {
					matched = append(matched, instance)
				}
			}
			start := 0
			if token := aws.ToString(input.NextToken); token != "" {
				if _, err := fmt.Sscanf(token, "discovery-%d", &start); err != nil || start <= 0 || start >= len(matched) {
					t.Errorf("unexpected discovery NextToken %q", token)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}
			end := min(start+cassette.DiscoveryPageSize, len(matched))
			response := map[string]any{"InstanceInformationList": matched[start:end]}
			if end < len(matched) {
				response["NextToken"] = fmt.Sprintf("discovery-%d", end)
			}
			write(w, http.StatusOK, response)
		case "AmazonSSM.ListInventoryEntries":
			var input struct {
				InstanceId *string
				TypeName   *string
				MaxResults *int32
				NextToken  *string
			}
			if err := json.Unmarshal(body, &input); err != nil {
				t.Errorf("decode inventory request: %v", err)
			}
			id := aws.ToString(input.InstanceId)
			if aws.ToString(input.TypeName) != "AWS:Application" {
				t.Errorf("inventory TypeName = %q, want only AWS:Application", aws.ToString(input.TypeName))
			}
			if input.MaxResults == nil || *input.MaxResults != SSMHostInventoryPageSize {
				t.Errorf("inventory MaxResults = %v, want %d", input.MaxResults, SSMHostInventoryPageSize)
			}
			calls.mu.Lock()
			calls.listTokens[id] = append(calls.listTokens[id], aws.ToString(input.NextToken))
			calls.mu.Unlock()
			stream, ok := cassette.Inventory[id]
			if !ok {
				t.Errorf("inventory read for unscripted host %q", id)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if stream.Error != "" {
				fail(w, stream.Error)
				return
			}
			response := map[string]any{"InstanceId": id, "TypeName": "AWS:Application", "Entries": []map[string]string{}}
			if stream.CaptureTime != "" {
				response["CaptureTime"] = stream.CaptureTime
				response["SchemaVersion"] = stream.SchemaVersion
			}
			index := 0
			if token := aws.ToString(input.NextToken); token != "" {
				if _, err := fmt.Sscanf(token, "inventory-%d", &index); err != nil || index <= 0 || index >= len(stream.Pages) {
					t.Errorf("unexpected inventory NextToken %q for %s", token, id)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}
			if index < len(stream.Pages) {
				response["Entries"] = stream.Pages[index]
			}
			if index+1 < len(stream.Pages) {
				response["NextToken"] = fmt.Sprintf("inventory-%d", index+1)
			}
			write(w, http.StatusOK, response)
		default:
			calls.mu.Lock()
			calls.other = append(calls.other, r.Header.Get("X-Amz-Target"))
			calls.mu.Unlock()
			t.Errorf("host inventory must call only DescribeInstanceInformation and ListInventoryEntries, got %q", r.Header.Get("X-Amz-Target"))
			w.WriteHeader(http.StatusBadRequest)
		}
	})), calls
}

// ssmHostCassetteActivation is the host activation config for the cassette:
// the dedicated service, explicit per-region targets, and every limit.
func ssmHostCassetteActivation(cassette ssmHostCassette) map[string]any {
	targets := make([]any, 0, len(cassette.Targets))
	for _, target := range cassette.Targets {
		targets = append(targets, target)
	}
	block := ssmHostInventoryBlock()
	block["targets"] = map[string]any{cassette.Region: targets}
	return map[string]any{
		"target_scopes":      map[string]any{"account_id": cassette.AccountID},
		"allowed_regions":    []any{cassette.Region},
		"allowed_services":   []any{"ssm_host_inventory"},
		"ssm_host_inventory": block,
	}
}

// ssmHostCassetteResult runs the production pipeline over the cassette:
// ParseConfig, the production loader registry (Collector.Loaders is nil),
// the real SSM client, Collect or CollectPartial, and AppendOutcomeFacts.
func ssmHostCassetteResult(t *testing.T, cassette ssmHostCassette, opts ...ssmHostCassetteOption) (Outcome, sdk.Result, *ssmHostCassetteCalls) {
	t.Helper()
	config, err := ParseConfig(ssmHostCassetteActivation(cassette))
	if err != nil {
		t.Fatalf("ParseConfig() error = %v", err)
	}
	cfg, calls := ssmHostCassetteConfig(t, cassette, opts...)
	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return cfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: cassette.AccountID, Partition: "aws"}, nil
		},
		Now: func() time.Time { return cassette.PollTime },
	}
	outcome, err := reader.CollectReport(context.Background(), config)
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	claim := sdk.Claim{
		ComponentID: collector.ComponentID, InstanceID: "aws-cloud-cassette",
		CollectorKind: collector.CollectorKind, SourceSystem: collector.SourceSystem,
		Scope:       sdk.Scope{ID: "aws:" + cassette.AccountID, Kind: "component"},
		SourceRunID: "run-ssm-host-cassette", GenerationID: "generation-ssm-host-cassette",
		WorkItemID: "work-ssm-host-cassette", FencingToken: "fence-ssm-host-cassette",
		Attempt: 1, Deadline: cassette.PollTime.Add(time.Hour), ConfigHandle: "component-config:aws-cloud",
	}
	collectOpts := collector.CollectOptions{ObservedAt: cassette.PollTime, SourceURI: config.SourceURI, TypedOnly: true, Limits: config.Limits}
	var result sdk.Result
	if len(outcome.Warnings) == 0 {
		result, err = collector.Collect(claim, outcome.Report, collectOpts)
	} else {
		result, err = collector.CollectPartial(claim, outcome.Report, collectOpts, strings.Join(outcome.Warnings, "; "))
	}
	if err != nil {
		t.Fatalf("Collect error = %v", err)
	}
	result, _, err = AppendOutcomeFacts(result, outcome, config.SourceURI, config.Limits)
	if err != nil {
		t.Fatalf("AppendOutcomeFacts() error = %v", err)
	}
	return outcome, result, calls
}

// ssmHostGolden is the frozen typed evidence the cassette must produce.
type ssmHostGolden struct {
	Facts    []ssmHostGoldenFact    `json:"facts"`
	Warnings []ssmHostGoldenWarning `json:"warnings"`
}

type ssmHostGoldenFact struct {
	Kind          string         `json:"kind"`
	SchemaVersion string         `json:"schema_version"`
	StableKey     string         `json:"stable_key"`
	Payload       map[string]any `json:"payload"`
}

type ssmHostGoldenWarning struct {
	ServiceKind string         `json:"service_kind"`
	WarningKind string         `json:"warning_kind"`
	ErrorClass  string         `json:"error_class"`
	Message     string         `json:"message"`
	Attributes  map[string]any `json:"attributes"`
}

// ssmHostGoldenFrom projects a result onto the golden shape: the two SSM host
// kinds in stable-key order, and the typed warnings in effect order.
func ssmHostGoldenFrom(t *testing.T, result sdk.Result) ssmHostGolden {
	t.Helper()
	golden := ssmHostGolden{Facts: []ssmHostGoldenFact{}, Warnings: []ssmHostGoldenWarning{}}
	for _, fact := range result.Facts {
		switch fact.Kind {
		case collector.AWSKindSSMHostApplication, collector.AWSKindSSMHostPlatform:
			golden.Facts = append(golden.Facts, ssmHostGoldenFact{
				Kind: fact.Kind, SchemaVersion: fact.SchemaVersion, StableKey: fact.StableKey, Payload: fact.Payload,
			})
		case collector.AWSKindWarning:
			attributes, ok := fact.Payload["attributes"].(map[string]any)
			if !ok {
				t.Fatalf("aws_warning payload carries no attributes object: %+v", fact.Payload)
			}
			golden.Warnings = append(golden.Warnings, ssmHostGoldenWarning{
				ServiceKind: fmt.Sprint(fact.Payload["service_kind"]),
				WarningKind: fmt.Sprint(fact.Payload["warning_kind"]),
				ErrorClass:  fmt.Sprint(fact.Payload["error_class"]),
				Message:     fmt.Sprint(fact.Payload["message"]),
				Attributes:  attributes,
			})
		}
	}
	sort.Slice(golden.Facts, func(i, j int) bool {
		if golden.Facts[i].Kind != golden.Facts[j].Kind {
			return golden.Facts[i].Kind < golden.Facts[j].Kind
		}
		return golden.Facts[i].StableKey < golden.Facts[j].StableKey
	})
	sort.Slice(golden.Warnings, func(i, j int) bool {
		return fmt.Sprint(golden.Warnings[i].Attributes["effect"]) < fmt.Sprint(golden.Warnings[j].Attributes["effect"])
	})
	// Round-trip through JSON so the comparison sees the same value types a
	// golden file decodes into.
	raw, err := json.Marshal(golden)
	if err != nil {
		t.Fatal(err)
	}
	var normalized ssmHostGolden
	if err := json.Unmarshal(raw, &normalized); err != nil {
		t.Fatal(err)
	}
	return normalized
}

// TestSSMHostInventoryCassetteGolden is the end-to-end gate for
// eshu-hq/eshu-collector-aws-cloud#107: the production pipeline replays the
// cassette through the real SSM client and must emit exactly the frozen
// aws_ssm_host_application and aws_ssm_host_platform facts plus the frozen
// degradation warnings. It covers paginated discovery and inventory, a
// per-host AccessDeniedException, an offline node, an undated capture, an
// unmanaged target, cross-page row dedupe, and the row allowlist.
func TestSSMHostInventoryCassetteGolden(t *testing.T) {
	t.Parallel()

	cassette := loadSSMHostCassette(t)
	outcome, result, calls := ssmHostCassetteResult(t, cassette)

	if result.State != sdk.ResultPartial {
		t.Fatalf("result state = %q, want partial: four targets were not admitted", result.State)
	}
	if len(outcome.SSMHostPlatforms) != 2 || len(outcome.SSMHostApplications) != 4 {
		t.Fatalf("observations = %d platforms, %d applications; want 2 and 4", len(outcome.SSMHostPlatforms), len(outcome.SSMHostApplications))
	}

	// Request contract: three discovery pages over the full target filter,
	// two inventory pages for the populated host, one for every other
	// admitted or attempted host, and none for excluded hosts.
	if !reflect.DeepEqual(calls.discoveryTokens, []string{"", "discovery-2", "discovery-4"}) {
		t.Fatalf("discovery pagination = %v, want three chained pages", calls.discoveryTokens)
	}
	for _, values := range calls.discoveryFilter {
		if !reflect.DeepEqual(values, cassette.Targets) {
			t.Fatalf("discovery filter = %v, want the configured targets %v", values, cassette.Targets)
		}
	}
	wantList := map[string][]string{
		"i-0123456789abcdef0": {"", "inventory-1"},
		"i-0123456789abcdef1": {""},
		"i-0123456789abcdef3": {""},
		"i-0123456789abcdef4": {""},
	}
	if !reflect.DeepEqual(calls.listTokens, wantList) {
		t.Fatalf("inventory reads = %v, want %v", calls.listTokens, wantList)
	}
	if len(calls.other) != 0 {
		t.Fatalf("unexpected SSM operations: %v", calls.other)
	}

	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(result); err != nil {
		t.Fatalf("SDK rejected the cassette result: %v", err)
	}
	report := conformance.Run(wave1LiveConformanceRequest(t, []sdk.Result{result}))
	if !report.OK() {
		t.Fatalf("conformance findings = %#v, want passed", report.Findings)
	}

	// Nothing outside the six-field row allowlist and the platform fields
	// may reach a fact: no hostname, address, URL, summary, or publisher.
	encoded, err := json.Marshal(result.Facts)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"example.invalid", "192.0.2.", "summary text", "Example Publisher", "InstalledTime", "ApplicationType", "AgentVersion", "3.3.0.0"} {
		if strings.Contains(string(encoded), leaked) {
			t.Fatalf("emitted facts leak %q", leaked)
		}
	}

	got := ssmHostGoldenFrom(t, result)
	raw, err := os.ReadFile("../../testdata/ssm-host-inventory-golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var want ssmHostGolden
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		actual, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		t.Fatalf("cassette evidence drifted from testdata/ssm-host-inventory-golden.json; got:\n%s", actual)
	}
}

// TestSSMHostInventoryCassetteDeniedDiscovery proves the real SDK-decoded
// AccessDeniedException on DescribeInstanceInformation degrades to one
// permission-denied warning and a partial claim, with no inventory read and
// no host fact.
func TestSSMHostInventoryCassetteDeniedDiscovery(t *testing.T) {
	t.Parallel()

	cassette := loadSSMHostCassette(t)
	outcome, result, calls := ssmHostCassetteResult(t, cassette, withSSMHostCassetteDiscoveryError("AccessDeniedException"))
	if len(calls.discoveryTokens) != 1 || len(calls.listTokens) != 0 {
		t.Fatalf("calls = %d discovery, %v inventory; want one denied discovery and no inventory read", len(calls.discoveryTokens), calls.listTokens)
	}
	if len(outcome.SSMHostApplications) != 0 || len(outcome.SSMHostPlatforms) != 0 {
		t.Fatal("a denied discovery must emit no host observation")
	}
	if result.State != sdk.ResultPartial {
		t.Fatalf("result state = %q, want partial", result.State)
	}
	golden := ssmHostGoldenFrom(t, result)
	if len(golden.Facts) != 0 || len(golden.Warnings) != 1 {
		t.Fatalf("evidence = %+v, want only one warning", golden)
	}
	warning := golden.Warnings[0]
	if warning.ServiceKind != "ssm_host_inventory" || warning.WarningKind != "permission_denied" || warning.ErrorClass != "access_denied" {
		t.Fatalf("warning = %+v", warning)
	}
	if warning.Attributes["operation"] != "DescribeInstanceInformation" || warning.Attributes["effect"] != "ssm-host-inventory-denied" {
		t.Fatalf("warning attributes = %+v", warning.Attributes)
	}
	if warning.Attributes["host_count"] != float64(len(cassette.Targets)) {
		t.Fatalf("warning host_count = %v, want %d", warning.Attributes["host_count"], len(cassette.Targets))
	}
}
