// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

// TestAppendOutcomeFactsReturnsTypedEvidenceDigest pins the decoupling
// contract: the shared fan-out reports a digest over exactly the typed
// evidence it appended, so freshness keying no longer reads the
// transitional snapshot fact. Deterministic for identical evidence and
// sensitive to added facts; empty typed evidence yields the empty digest.
func TestAppendOutcomeFactsReturnsTypedEvidenceDigest(t *testing.T) {
	t.Parallel()

	observedAt := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	claim := sdk.Claim{
		ComponentID: collector.ComponentID, InstanceID: "aws-parity-digest",
		CollectorKind: collector.CollectorKind, SourceSystem: collector.SourceSystem,
		Scope:       sdk.Scope{ID: "aws:123456789012:us-east-1", Kind: "component"},
		SourceRunID: "digest-run", GenerationID: "aws:123456789012:us-east-1:digest:1",
		WorkItemID: "digest-work", FencingToken: "digest-token",
		Attempt: 1, Deadline: observedAt.Add(time.Hour), ConfigHandle: "component-config:aws-cloud",
	}
	newResult := func() sdk.Result {
		return sdk.Result{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			State:           sdk.ResultComplete,
			Claim:           claim,
			Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: observedAt},
		}
	}
	dnsOutcome := Outcome{
		DNSRecords: []collector.DNSRecordObservation{{
			Boundary:     collector.Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "route53"},
			HostedZoneID: "/hostedzone/Z123", RecordName: "example.com.", RecordType: "A",
		}},
	}

	first, firstDigest, err := AppendOutcomeFacts(newResult(), dnsOutcome, "aws:route53:us-east-1:digest", collector.DefaultResourceUse())
	if err != nil {
		t.Fatal(err)
	}
	if firstDigest == "" {
		t.Fatal("typed evidence digest is empty for one DNS fact")
	}
	secondDigest := ""
	if _, secondDigest, err = AppendOutcomeFacts(newResult(), dnsOutcome, "aws:route53:us-east-1:digest", collector.DefaultResourceUse()); err != nil {
		t.Fatal(err)
	}
	if secondDigest != firstDigest {
		t.Fatalf("digest not deterministic: %q vs %q", firstDigest, secondDigest)
	}
	// The digest must bind every emitted typed fact: recompute it from
	// the result's own facts, not from the helper under test, so a
	// production change that drops or alters a covered fact fails here.
	var covered []string
	for _, fact := range first.Facts {
		switch fact.Kind {
		case collector.FactKindSnapshot, collector.FactKindRecord, collector.FactKindWarning:
			continue
		}
		if fact.StableKey == "" {
			continue
		}
		covered = append(covered, fact.Kind+"\x00"+fact.StableKey)
	}
	if len(covered) == 0 {
		t.Fatal("expected at least one typed fact in the pipeline result")
	}
	sort.Strings(covered)
	sum := sha256.Sum256([]byte(strings.Join(covered, "\x01")))
	if want := hex.EncodeToString(sum[:]); firstDigest != want {
		t.Fatalf("digest %q does not cover the %d emitted typed facts", firstDigest, len(covered))
	}

	twoRecords := dnsOutcome
	twoRecords.DNSRecords = append(append([]collector.DNSRecordObservation{}, dnsOutcome.DNSRecords...), collector.DNSRecordObservation{
		Boundary:     collector.Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "route53"},
		HostedZoneID: "/hostedzone/Z123", RecordName: "www.example.com.", RecordType: "A",
	})
	if _, grownDigest, err := AppendOutcomeFacts(newResult(), twoRecords, "aws:route53:us-east-1:digest", collector.DefaultResourceUse()); err != nil {
		t.Fatal(err)
	} else if grownDigest == firstDigest {
		t.Fatal("digest unchanged after adding a DNS fact")
	}

	withFinding := dnsOutcome
	withFinding.SecurityFindings = []collector.SecurityFindingObservation{{
		Boundary:      collector.Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "guardduty"},
		Provider:      "aws",
		SourceService: "guardduty",
		FindingID:     "gd-digest-1",
		DedupKey:      "arn:aws:guardduty:us-east-1:123456789012:detector/det-1/finding/gd-digest-1",
		FindingType:   "Recon:EC2/PortProbeUnprotectedPort",
		SeverityLabel: "MEDIUM",
		RecordState:   "ACTIVE",
	}}
	if _, findingDigest, err := AppendOutcomeFacts(newResult(), withFinding, "aws:guardduty:us-east-1:digest", collector.DefaultResourceUse()); err != nil {
		t.Fatal(err)
	} else if findingDigest == firstDigest {
		t.Fatal("digest unchanged after adding a cloud_security_finding fact")
	}

	withPosture := dnsOutcome
	withPosture.VulnerabilityPostures = []collector.VulnerabilityPostureObservation{{
		Boundary:      collector.Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "inspector2"},
		Provider:      "aws",
		SourceService: "inspector2",
		ResourceType:  "aws_ec2_instance",
		ResourceID:    "i-0digestposture",
		ScanStatus:    securityfindingv1.ScanStatusActive,
	}}
	if _, postureDigest, err := AppendOutcomeFacts(newResult(), withPosture, "aws:inspector2:us-east-1:digest", collector.DefaultResourceUse()); err != nil {
		t.Fatal(err)
	} else if postureDigest == firstDigest {
		t.Fatal("digest unchanged after adding a cloud_resource_vulnerability_posture fact")
	}

	withTA := dnsOutcome
	withTA.TrustedAdvisorChecks = []collector.TrustedAdvisorCheckObservation{{
		Boundary: collector.Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "trustedadvisor"},
		Provider: "aws", CheckID: "ta-digest-1", DedupKey: "aws:123456789012:ta_check:ta-digest-1",
		Name: "Digest Check", Status: securityfindingv1.TrustedAdvisorStatusWarning, Source: securityfindingv1.TrustedAdvisorSourceTACheck,
	}}
	withTA.TrustedAdvisorResources = []collector.TrustedAdvisorResourceObservation{{
		Boundary: collector.Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "trustedadvisor"},
		Provider: "aws", CheckID: "ta-digest-1", ResourceID: "res-digest-1",
		DedupKey: "aws:123456789012:ta-digest-1:res-digest-1", Status: securityfindingv1.TrustedAdvisorStatusWarning,
	}}
	if _, taDigest, err := AppendOutcomeFacts(newResult(), withTA, "aws:trustedadvisor:us-east-1:digest", collector.DefaultResourceUse()); err != nil {
		t.Fatal(err)
	} else if taDigest == firstDigest {
		t.Fatal("digest unchanged after adding Trusted Advisor facts")
	}

	withAttempt := dnsOutcome
	withAttempt.ServiceAttempts = []collector.ServiceAttemptObservation{{
		Boundary: collector.Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "guardduty"},
		Outcome:  "succeeded",
	}}
	if attemptResult, attemptDigest, err := AppendOutcomeFacts(newResult(), withAttempt, "aws:guardduty:us-east-1:digest", collector.DefaultResourceUse()); err != nil {
		t.Fatal(err)
	} else if attemptDigest == firstDigest {
		t.Fatal("digest unchanged after adding an aws_service_attempt fact")
	} else {
		var found bool
		for _, fact := range attemptResult.Facts {
			if fact.Kind == collector.AWSKindServiceAttempt {
				found = true
			}
		}
		if !found {
			t.Fatal("AppendOutcomeFacts did not append the aws_service_attempt fact")
		}
	}

	emptyOutcome := Outcome{}
	if _, emptyDigest, err := AppendOutcomeFacts(newResult(), emptyOutcome, "aws:route53:us-east-1:digest", collector.DefaultResourceUse()); err != nil {
		t.Fatal(err)
	} else if emptyDigest != "" {
		t.Fatalf("empty typed evidence digest = %q, want empty", emptyDigest)
	}

	_ = first
}

// TestTypedOnlyOptInPreservesTypedEvidence proves the PR-D opt-in is
// behavior-neutral on typed truth: the same outcome appended after a
// dual-mode Collect and after a TypedOnly Collect yields identical typed
// fact keys and an identical digest, differing only in transitional facts.
func TestTypedOnlyOptInPreservesTypedEvidence(t *testing.T) {
	t.Parallel()

	observedAt := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	claim := sdk.Claim{
		ComponentID: collector.ComponentID, InstanceID: "aws-parity-typedd-only",
		CollectorKind: collector.CollectorKind, SourceSystem: collector.SourceSystem,
		Scope:       sdk.Scope{ID: "aws:123456789012:us-east-1", Kind: "component"},
		SourceRunID: "typed-only-run", GenerationID: "aws:123456789012:us-east-1:typed-only:1",
		WorkItemID: "typed-only-work", FencingToken: "typed-only-token",
		Attempt: 1, Deadline: observedAt.Add(time.Hour), ConfigHandle: "component-config:aws-cloud",
	}
	report := collector.Report{
		GeneratedAt: observedAt, Source: "aws",
		Records: []collector.Record{{
			ID: "aws:route53:us-east-1:typed-only", Name: "example.com.",
			Detail: "service=route53 region=us-east-1 kind=record-set",
		}},
	}
	opts := func(typedOnly bool) collector.CollectOptions {
		return collector.CollectOptions{ObservedAt: observedAt, SourceURI: "aws:route53:us-east-1:typed-only", TypedOnly: typedOnly, Limits: collector.DefaultResourceUse()}
	}
	outcome := Outcome{
		DNSRecords: []collector.DNSRecordObservation{{
			Boundary:     collector.Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "route53"},
			HostedZoneID: "/hostedzone/Z123", RecordName: "example.com.", RecordType: "A",
		}},
	}
	dual, err := collector.Collect(claim, report, opts(false))
	if err != nil {
		t.Fatal(err)
	}
	dual, dualDigest, err := AppendOutcomeFacts(dual, outcome, "aws:route53:us-east-1:typed-only", collector.DefaultResourceUse())
	if err != nil {
		t.Fatal(err)
	}
	typed, err := collector.Collect(claim, report, opts(true))
	if err != nil {
		t.Fatal(err)
	}
	if len(typed.Facts) != 0 {
		t.Fatalf("typed-only facts = %d, want 0 transitional", len(typed.Facts))
	}
	typed, typedDigest, err := AppendOutcomeFacts(typed, outcome, "aws:route53:us-east-1:typed-only", collector.DefaultResourceUse())
	if err != nil {
		t.Fatal(err)
	}
	if dualDigest == "" || typedDigest == "" {
		t.Fatal("empty digest on a non-empty typed outcome")
	}
	if dualDigest != typedDigest {
		t.Fatalf("digest moved under opt-in: %q vs %q", dualDigest, typedDigest)
	}
	typedKeys := func(result sdk.Result) []string {
		var keys []string
		for _, fact := range result.Facts {
			switch fact.Kind {
			case collector.FactKindSnapshot, collector.FactKindRecord, collector.FactKindWarning:
				continue
			}
			keys = append(keys, fact.Kind+"\x00"+fact.StableKey)
		}
		sort.Strings(keys)
		return keys
	}
	if !reflect.DeepEqual(typedKeys(dual), typedKeys(typed)) {
		t.Fatalf("typed keys moved under opt-in:\ndual=%v\ntyped=%v", typedKeys(dual), typedKeys(typed))
	}
}

func TestSecurityFindingMultiPageWalkAndReorderedAppendDigestStability(t *testing.T) {
	t.Parallel()

	observedAt := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	claim := sdk.Claim{
		ComponentID: collector.ComponentID, InstanceID: "aws-finding-paging",
		CollectorKind: collector.CollectorKind, SourceSystem: collector.SourceSystem,
		Scope:       sdk.Scope{ID: "aws:123456789012:multi", Kind: "component"},
		SourceRunID: "finding-paging-run", GenerationID: "aws:123456789012:multi:1",
		WorkItemID: "finding-paging-work", FencingToken: "finding-paging-token",
		Attempt: 1, Deadline: observedAt.Add(time.Hour), ConfigHandle: "component-config:aws-cloud",
	}
	newBaseResult := func() sdk.Result {
		return sdk.Result{
			ProtocolVersion: collector.ProtocolVersionV1Alpha3,
			State:           sdk.ResultComplete,
			Claim:           claim,
			Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: observedAt},
		}
	}

	findings := make([]collector.SecurityFindingObservation, 0, 6)
	for i := 1; i <= 6; i++ {
		region := "us-east-1"
		if i%2 == 0 {
			region = "us-west-2"
		}
		score := float64(40 + i*8)
		count := int64(i)
		port := int64(443 + i)
		blocked := i%2 == 0
		arn := fmt.Sprintf("arn:aws:guardduty:%s:123456789012:detector/det-%d/finding/gd-%03d", region, i%2+1, i)
		svc := "ec2"
		op := "RunInstances"
		ip := fmt.Sprintf("198.51.100.%d", 10+i)
		resType := "aws_ec2_instance"
		resID := fmt.Sprintf("i-0123456789abcdef%d", i)
		resARN := fmt.Sprintf("arn:aws:ec2:%s:123456789012:instance/%s", region, resID)
		findings = append(findings, collector.SecurityFindingObservation{
			Boundary:      collector.Boundary{AccountID: "123456789012", Region: region, ServiceKind: "guardduty"},
			Provider:      "aws",
			SourceService: "guardduty",
			ProductName:   "GuardDuty",
			FindingID:     fmt.Sprintf("gd-%03d", i),
			FindingARN:    arn,
			DetectorID:    fmt.Sprintf("det-%d", i%2+1),
			DedupKey:      arn,
			Category:      securityfindingv1.CategoryThreat,
			FindingType:   "Recon:EC2/PortProbeUnprotectedPort",
			Title:         fmt.Sprintf("Unprotected port probe #%d", i),
			SeverityScore: &score,
			SeverityLabel: securityfindingv1.SeverityLabelMedium,
			RecordState:   securityfindingv1.RecordStateActive,
			FirstSeenAt:   "2026-12-08T17:00:00Z",
			LastSeenAt:    "2026-12-08T17:10:00Z",
			EventCount:    &count,
			ActionType:    "NETWORK_CONNECTION",
			ActionSummary: &securityfindingv1.ActionSummary{
				ServiceName: &svc,
				Operation:   &op,
				RemotePort:  &port,
				Blocked:     &blocked,
			},
			ActorSummary: &securityfindingv1.ActorSummary{
				RemoteIP: &ip,
			},
			AffectedResources: []securityfindingv1.AffectedResource{{
				ResourceType:       &resType,
				ResourceID:         &resID,
				ResourceARN:        &resARN,
				CorrelationAnchors: []string{resID, resARN},
			}},
			ConsoleURL: fmt.Sprintf("https://%s.console.aws.amazon.com/guardduty/home?region=%s#/findings?search=id%%3Dgd-%03d", region, region, i),
		})
	}
	reversed := make([]collector.SecurityFindingObservation, len(findings))
	for i := range findings {
		reversed[i] = findings[len(findings)-1-i]
	}

	resForward, forwardDigest, err := AppendOutcomeFacts(newBaseResult(), Outcome{SecurityFindings: findings}, "aws://123456789012", collector.DefaultResourceUse())
	if err != nil {
		t.Fatalf("AppendOutcomeFacts(forward) = %v", err)
	}
	resReversed, reversedDigest, err := AppendOutcomeFacts(newBaseResult(), Outcome{SecurityFindings: reversed}, "aws://123456789012", collector.DefaultResourceUse())
	if err != nil {
		t.Fatalf("AppendOutcomeFacts(reversed) = %v", err)
	}
	if forwardDigest == "" || forwardDigest != reversedDigest {
		t.Fatalf("typed digests differ: %q vs %q", forwardDigest, reversedDigest)
	}
	if gotF, gotR := collector.PageDigest(resForward.Facts), collector.PageDigest(resReversed.Facts); gotF != gotR {
		t.Fatalf("PageDigest mismatch: %q vs %q", gotF, gotR)
	}
	if gotF, gotR := collector.SnapshotContentDigest(resForward.Facts), collector.SnapshotContentDigest(resReversed.Facts); gotF != gotR {
		t.Fatalf("SnapshotContentDigest mismatch: %q vs %q", gotF, gotR)
	}

	var maxSingle int
	for _, f := range resForward.Facts {
		sz, err := collector.FactWireBytes(f)
		if err != nil {
			t.Fatalf("FactWireBytes = %v", err)
		}
		if sz > maxSingle {
			maxSingle = sz
		}
	}
	pageBound := int64(maxSingle*2 + 64)

	walkPaginate := func(firstRes, resumeRes sdk.Result) ([][]sdk.Fact, []string) {
		t.Helper()
		var pages [][]sdk.Fact
		var digests []string
		page0, meta, err := collector.PaginateResult(firstRes, collector.ProtocolVersionV1Alpha3, nil, pageBound)
		if err != nil {
			t.Fatalf("PaginateResult(0) = %v", err)
		}
		if meta == nil || !meta.More || meta.TotalFacts != len(findings) {
			t.Fatalf("unexpected page 0 meta: %+v", meta)
		}
		pages = append(pages, page0.Facts)
		digests = append(digests, collector.PageDigest(page0.Facts))
		cursor := meta.Cursor
		for step := 1; step < 10; step++ {
			out, nextMeta, err := collector.PaginateResult(resumeRes, collector.ProtocolVersionV1Alpha3, &collector.PageContinuation{Cursor: cursor}, pageBound)
			if err != nil {
				t.Fatalf("PaginateResult(%d) = %v", step, err)
			}
			if nextMeta == nil || nextMeta.PageIndex != step || nextMeta.TotalFacts != len(findings) {
				t.Fatalf("unexpected page %d meta: %+v", step, nextMeta)
			}
			pages = append(pages, out.Facts)
			digests = append(digests, collector.PageDigest(out.Facts))
			if !nextMeta.More {
				return pages, digests
			}
			cursor = nextMeta.Cursor
		}
		t.Fatal("PaginateResult walk did not finish")
		return nil, nil
	}

	pagF, digF := walkPaginate(resForward, resForward)
	pagR, digR := walkPaginate(resReversed, resReversed)
	pagCross, digCross := walkPaginate(resForward, resReversed)
	if len(pagF) < 3 {
		t.Fatalf("expected >= 3 pages, got %d", len(pagF))
	}
	if !reflect.DeepEqual(digF, digR) || !reflect.DeepEqual(digF, digCross) {
		t.Fatalf("per-page PageDigest mismatch:\nforward=%v\nreversed=%v\ncross=%v", digF, digR, digCross)
	}
	assertPagesEqual := func(label string, a, b [][]sdk.Fact) {
		t.Helper()
		if len(a) != len(b) {
			t.Fatalf("%s page count %d != %d", label, len(a), len(b))
		}
		for i := range a {
			if len(a[i]) != len(b[i]) {
				t.Fatalf("%s page %d len %d != %d", label, i, len(a[i]), len(b[i]))
			}
			for j := range a[i] {
				ja, err := json.Marshal(a[i][j])
				if err != nil {
					t.Fatal(err)
				}
				jb, err := json.Marshal(b[i][j])
				if err != nil {
					t.Fatal(err)
				}
				if string(ja) != string(jb) {
					t.Fatalf("%s page %d fact %d drifted:\n%s\nvs\n%s", label, i, j, ja, jb)
				}
			}
		}
	}
	assertPagesEqual("PaginateResult forward vs reversed", pagF, pagR)
	assertPagesEqual("PaginateResult forward vs cross", pagF, pagCross)

	walkSnapshot := func(res sdk.Result) ([][]sdk.Fact, []string, string) {
		t.Helper()
		dir := t.TempDir()
		store, err := collector.NewSnapshotStore(collector.SnapshotConfig{Dir: dir})
		if err != nil {
			t.Fatalf("NewSnapshotStore = %v", err)
		}
		page0, meta, err := store.CommitWalk(res, pageBound)
		if err != nil {
			t.Fatalf("CommitWalk = %v", err)
		}
		if meta == nil || !meta.More || meta.TotalFacts != len(findings) {
			t.Fatalf("unexpected CommitWalk meta: %+v", meta)
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 {
			t.Fatalf("snapshot dir entries = %v, err=%v", entries, err)
		}
		pages := [][]sdk.Fact{page0.Facts}
		digests := []string{collector.PageDigest(page0.Facts)}
		cursor := meta.Cursor
		for step := 1; step < 10; step++ {
			out, nextMeta, err := store.ResumeWalk(&collector.PageContinuation{Cursor: cursor}, pageBound)
			if err != nil {
				t.Fatalf("ResumeWalk(%d) = %v", step, err)
			}
			pages = append(pages, out.Facts)
			digests = append(digests, collector.PageDigest(out.Facts))
			if !nextMeta.More {
				return pages, digests, entries[0].Name()
			}
			cursor = nextMeta.Cursor
		}
		t.Fatal("SnapshotStore walk did not finish")
		return nil, nil, ""
	}

	snapPagesF, snapDigF, snapFileF := walkSnapshot(resForward)
	snapPagesR, snapDigR, snapFileR := walkSnapshot(resReversed)
	if snapFileF != snapFileR {
		t.Fatalf("SnapshotStore filename (digest) drifted: %q vs %q", snapFileF, snapFileR)
	}
	if !reflect.DeepEqual(snapDigF, digF) || !reflect.DeepEqual(snapDigR, digF) {
		t.Fatalf("SnapshotStore PageDigest mismatch vs PaginateResult: %v / %v / %v", snapDigF, snapDigR, digF)
	}
	assertPagesEqual("SnapshotStore forward vs reversed", snapPagesF, snapPagesR)
	assertPagesEqual("SnapshotStore vs PaginateResult", snapPagesF, pagF)

	var reassembled []sdk.Fact
	for _, p := range snapPagesF {
		reassembled = append(reassembled, p...)
	}
	if len(reassembled) != len(findings) {
		t.Fatalf("reassembled %d facts, want %d", len(reassembled), len(findings))
	}
	if got := collector.SnapshotContentDigest(reassembled); got != collector.SnapshotContentDigest(resForward.Facts) {
		t.Fatalf("reassembled SnapshotContentDigest = %q, want %q", got, collector.SnapshotContentDigest(resForward.Facts))
	}
}
