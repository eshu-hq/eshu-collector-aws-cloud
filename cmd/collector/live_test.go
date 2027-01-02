// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/live"
)

// hostActivationConfig returns the ops-qa host's activation shape: target
// scope, region and service allowlists, and limits -- with no source.input
// file. The live claim path must accept this without demanding a file.
func hostActivationConfig() map[string]any {
	return map[string]any{
		"target_scopes":   map[string]any{"account_id": "111122223333"},
		"allowed_regions": []any{"us-east-1"},
		"allowed_services": []any{
			"iam", "ecr", "ec2", "eks", "elbv2", "route53", "sqs",
			"sns", "eventbridge", "s3", "rds", "dynamodb",
			"cloudwatchlogs", "cloudfront", "apigateway",
			"secretsmanager", "ssm", "ecs", "lambda",
		},
		"limits": map[string]any{
			"maxRecordsPerClaim":  5000.0,
			"maxPayloadBytes":     65536.0,
			"claimTimeoutSeconds": 300.0,
		},
	}
}

func hostActivationRequest(config map[string]any) bytes.Buffer {
	var stdin bytes.Buffer
	request := sdkRequest{
		ProtocolVersion: "collector-sdk/v1alpha1",
		Config:          config,
	}
	if err := json.NewEncoder(&stdin).Encode(request); err != nil {
		panic(err)
	}
	return stdin
}

// TestParseSDKStdioAcceptsLiveConfigWithoutInput proves the reported outage:
// a host activation request that carries target scopes, region/service
// allowlists, and limits -- but no source.input file -- must parse into the
// live-source plan instead of failing with `config "source.input" missing`.
func TestParseSDKStdioAcceptsLiveConfigWithoutInput(t *testing.T) {
	t.Parallel()

	stdin := hostActivationRequest(hostActivationConfig())
	plan, err := parseSDKStdio(&stdin)
	if err != nil {
		t.Fatalf("parseSDKStdio(live config) error = %v, want live-source plan", err)
	}
	if !plan.liveMode {
		t.Fatal("parseSDKStdio(live config) liveMode = false, want true")
	}
	if plan.live.AccountID != "111122223333" {
		t.Fatalf("live.AccountID = %q, want 111122223333", plan.live.AccountID)
	}
	if len(plan.live.Regions) != 1 || plan.live.Regions[0] != "us-east-1" {
		t.Fatalf("live.Regions = %v, want [us-east-1]", plan.live.Regions)
	}
	if len(plan.live.Services) != 19 {
		t.Fatalf("len(live.Services) = %d, want 19", len(plan.live.Services))
	}
	if plan.limits.MaxRecordsPerClaim != 5000 || plan.limits.ClaimTimeoutSeconds != 300 {
		t.Fatalf("limits = %+v, want host limits", plan.limits)
	}
}

// TestParseSDKStdioRejectsUnknownLiveService proves an unknown service name
// fails closed at parse time instead of silently scanning nothing.
func TestParseSDKStdioRejectsUnknownLiveService(t *testing.T) {
	t.Parallel()

	config := hostActivationConfig()
	config["allowed_services"] = []any{"iam", "not-a-service"}
	stdin := hostActivationRequest(config)
	if _, err := parseSDKStdio(&stdin); err == nil {
		t.Fatal("parseSDKStdio(unknown service) error = nil, want failure")
	}
}

// TestParseSDKStdioRejectsLiveConfigWithoutAccount proves a live config with
// no target account fails closed instead of scanning an unbounded scope.
func TestParseSDKStdioRejectsLiveConfigWithoutAccount(t *testing.T) {
	t.Parallel()

	config := hostActivationConfig()
	delete(config, "target_scopes")
	stdin := hostActivationRequest(config)
	_, err := parseSDKStdio(&stdin)
	if err == nil || !strings.Contains(err.Error(), "target_scopes") {
		t.Fatalf("parseSDKStdio(no account) error = %v, want target_scopes failure", err)
	}
}

// TestParseSDKStdioWiresClaimRotationFromClaim proves a live claim carries
// its claim-budget rotation inputs: scope and instance keying, a per-claim
// seed from the generation identity, and the snapshot directory as the
// resume-cursor state. Two different generations seed differently.
func TestParseSDKStdioWiresClaimRotationFromClaim(t *testing.T) {
	t.Parallel()

	parse := func(generation string) live.ClaimRotationConfig {
		config := hostActivationConfig()
		config["snapshot"] = map[string]any{"dir": t.TempDir()}
		var stdin bytes.Buffer
		request := sdkRequest{ProtocolVersion: "collector-sdk/v1alpha1", Config: config}
		request.Claim.Scope.ID = "component:aws-cloud-primary"
		request.Claim.InstanceID = "aws-cloud-primary"
		request.Claim.GenerationID = generation
		request.Claim.SourceRunID = "run-1"
		request.Claim.Attempt = 1
		if err := json.NewEncoder(&stdin).Encode(request); err != nil {
			t.Fatalf("encode request: %v", err)
		}
		plan, err := parseSDKStdio(&stdin)
		if err != nil {
			t.Fatalf("parseSDKStdio error = %v", err)
		}
		return plan.live.ClaimRotation
	}
	first := parse("generation-1")
	if first.Scope == "" || first.Seed == "" || first.StateDir == "" {
		t.Fatalf("rotation = %+v, want scope, seed, and state dir wired", first)
	}
	if second := parse("generation-2"); second.Seed == first.Seed {
		t.Fatalf("rotation seeds %q and %q match, want per-generation seeds", first.Seed, second.Seed)
	}
	if again := parse("generation-1"); again.Seed != first.Seed || again.Scope != first.Scope {
		t.Fatalf("same claim parsed twice = %+v, want the same rotation as %+v", again, first)
	}
}

// TestParseSDKStdioSameWorkItemAttemptsShareWorkKey pins the production
// wiring two attempts of one work item rely on: the WorkKey is the same
// across attempts (so a same-work retry is told apart from the next work
// item), while the Seed differs per attempt.
func TestParseSDKStdioSameWorkItemAttemptsShareWorkKey(t *testing.T) {
	t.Parallel()

	parse := func(attempt int) live.ClaimRotationConfig {
		config := hostActivationConfig()
		config["snapshot"] = map[string]any{"dir": t.TempDir()}
		var stdin bytes.Buffer
		request := sdkRequest{ProtocolVersion: "collector-sdk/v1alpha1", Config: config}
		request.Claim.Scope.ID = "component:aws-cloud-primary"
		request.Claim.InstanceID = "aws-cloud-primary"
		request.Claim.GenerationID = "generation-1"
		request.Claim.SourceRunID = "run-1"
		request.Claim.WorkItemID = "work-1"
		request.Claim.Attempt = attempt
		if err := json.NewEncoder(&stdin).Encode(request); err != nil {
			t.Fatalf("encode request: %v", err)
		}
		plan, err := parseSDKStdio(&stdin)
		if err != nil {
			t.Fatalf("parseSDKStdio error = %v", err)
		}
		return plan.live.ClaimRotation
	}
	first, second := parse(1), parse(2)
	if first.WorkKey == "" || first.WorkKey != second.WorkKey {
		t.Fatalf("attempt work keys %q and %q, want the same non-empty work key", first.WorkKey, second.WorkKey)
	}
	if first.Seed == "" || first.Seed == second.Seed {
		t.Fatalf("attempt seeds %q and %q, want different per-attempt seeds", first.Seed, second.Seed)
	}
}

// TestParseSDKStdioOmittedClaimSeedsNoRotation proves a request that omits
// the claim identity wires no rotation scope (so the source URI fallback
// applies in the live package) and no seed: the placeholder generation the
// file path defaults to must not pin the start offset.
func TestParseSDKStdioOmittedClaimSeedsNoRotation(t *testing.T) {
	t.Parallel()

	config := hostActivationConfig()
	config["snapshot"] = map[string]any{"dir": t.TempDir()}
	stdin := hostActivationRequest(config)
	plan, err := parseSDKStdio(&stdin)
	if err != nil {
		t.Fatalf("parseSDKStdio error = %v", err)
	}
	rotation := plan.live.ClaimRotation
	if rotation.Scope != "" || rotation.Seed != "" || rotation.WorkKey != "" {
		t.Fatalf("rotation = %+v, want empty scope, seed, and work key for an omitted claim", rotation)
	}
	if rotation.StateDir == "" {
		t.Fatalf("rotation = %+v, want the snapshot state dir still wired", rotation)
	}
	// The plan claim itself still carries the placeholder generation the
	// rest of the boundary relies on.
	if plan.claim.GenerationID != "generation-1" {
		t.Fatalf("claim generation = %q, want the placeholder on the plan only", plan.claim.GenerationID)
	}
}

func TestResolveLiveRedactionKeySkipsServicesWithoutSecrets(t *testing.T) {
	t.Parallel()

	config := live.Config{Services: []string{"ec2"}}
	if key, err := resolveLiveRedactionKey(config, nil); err != nil || !key.IsZero() {
		t.Fatalf("resolveLiveRedactionKey(ec2) = %v, %v, want zero key without lookup", key, err)
	}
}

func TestResolveLiveRedactionKeyRequiresFixedReference(t *testing.T) {
	t.Parallel()

	config := live.Config{Services: []string{"ecs"}}
	lookup := func(string) (string, bool) { return "material", true }
	if _, err := resolveLiveRedactionKey(config, lookup); err == nil {
		t.Fatal("resolveLiveRedactionKey(ecs without reference) error = nil, want failure")
	}
	config.RedactionKeyEnv = "ESHU_AWS_REDACTION_KEY"
	if _, err := resolveLiveRedactionKey(config, func(string) (string, bool) { return "", false }); err == nil {
		t.Fatal("resolveLiveRedactionKey(ecs without material) error = nil, want failure")
	}
	if _, err := resolveLiveRedactionKey(config, func(string) (string, bool) { return "   ", true }); err == nil {
		t.Fatal("resolveLiveRedactionKey(ecs blank material) error = nil, want failure")
	}
	key, err := resolveLiveRedactionKey(config, lookup)
	if err != nil || key.IsZero() {
		t.Fatalf("resolveLiveRedactionKey(ecs) = %v, %v, want keyed material", key, err)
	}
}

func TestLiveOptionsIgnoreLegacyPlaceholderDigest(t *testing.T) {
	plan := stdioPlan{}
	plan.live.PreviousDigest = "snapshot:legacy-placeholder-digest"
	opts := liveCollectOptions(plan)
	if opts.PreviousDigest != "" {
		t.Fatalf("live previous digest = %q, want disabled until typed digest covers resources and failures", opts.PreviousDigest)
	}
	if !opts.TypedOnly {
		t.Fatal("liveCollectOptions().TypedOnly = false, want true so scaffold kinds are suppressed on live claims")
	}
}
