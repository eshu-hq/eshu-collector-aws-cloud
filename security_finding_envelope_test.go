// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema"
	"github.com/eshu-hq/eshu-sdk/factschema/fixturepack"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func sampleSecurityFindingObservation(t *testing.T) SecurityFindingObservation {
	t.Helper()
	score := 85.0
	count := int64(3)
	port := int64(443)
	blocked := false
	return SecurityFindingObservation{
		Boundary: Boundary{
			AccountID:           "123456789012",
			Region:              "us-east-1",
			ServiceKind:         "guardduty",
			ScopeID:             "component:aws-cloud-primary",
			GenerationID:        "generation-1",
			CollectorInstanceID: "aws-cloud-primary",
			ClaimToken:          "fence-1",
			ObservedAt:          testObservedAt(),
		},
		Provider:       "aws",
		SourceService:  "guardduty",
		ProductName:    "GuardDuty",
		FindingID:      "gd-finding-1001",
		FindingARN:     "arn:aws:guardduty:us-east-1:123456789012:detector/det-1/finding/gd-finding-1001",
		DetectorID:     "det-1",
		DedupKey:       "arn:aws:guardduty:us-east-1:123456789012:detector/det-1/finding/gd-finding-1001",
		Category:       securityfindingv1.CategoryThreat,
		FindingType:    "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
		Title:          "Instance credentials used from an external IP address",
		SeverityScore:  &score,
		SeverityLabel:  securityfindingv1.SeverityLabelHigh,
		RecordState:    securityfindingv1.RecordStateActive,
		WorkflowStatus: securityfindingv1.WorkflowStatusNew,
		FirstSeenAt:    "2026-12-08T17:00:00Z",
		LastSeenAt:     "2026-12-08T17:30:00Z",
		EventCount:     &count,
		ActionType:     "AWS_API_CALL",
		ActionSummary: &securityfindingv1.ActionSummary{
			ServiceName: strPtr("s3"),
			Operation:   strPtr("ListBuckets"),
			Direction:   strPtr("OUTBOUND"),
			Protocol:    strPtr("TCP"),
			RemotePort:  &port,
			Domain:      strPtr("s3.us-east-1.amazonaws.com"),
			Blocked:     &blocked,
		},
		ActorSummary: &securityfindingv1.ActorSummary{
			PrincipalARN:  strPtr("arn:aws:iam::123456789012:role/example-app-role"),
			PrincipalType: strPtr("AssumedRole"),
			AccessKeyID:   strPtr("ASIAEXAMPLEKEYID1234"),
			RemoteIP:      strPtr("198.51.100.42"),
			RemoteASN:     strPtr("64512"),
			RemoteCountry: strPtr("US"),
			UserAgent:     strPtr("aws-cli/2.15.0"),
		},
		AffectedResources: []securityfindingv1.AffectedResource{{
			ResourceType:       strPtr("aws_ec2_instance"),
			ResourceID:         strPtr("i-0123456789abcdef0"),
			ResourceARN:        strPtr("arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0"),
			CorrelationAnchors: []string{"i-0123456789abcdef0", "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0"},
		}},
		ConsoleURL:     "https://us-east-1.console.aws.amazon.com/guardduty/home?region=us-east-1#/findings?search=id%3Dgd-finding-1001",
		SourceURI:      "aws://123456789012",
		SourceRecordID: "gd-finding-1001",
	}
}

func TestNewSecurityFindingFactEncodeDecodeAndConformance(t *testing.T) {
	t.Parallel()

	obs := sampleSecurityFindingObservation(t)
	fact, err := NewSecurityFindingFact(obs)
	if err != nil {
		t.Fatalf("NewSecurityFindingFact() error = %v", err)
	}
	if fact.Kind != CloudKindSecurityFinding || CloudKindSecurityFinding != factschema.FactKindCloudSecurityFinding {
		t.Fatalf("Kind = %q, want %q", fact.Kind, factschema.FactKindCloudSecurityFinding)
	}
	if fact.SchemaVersion != "1.0.0" || fact.SourceConfidence != sdk.SourceConfidenceReported {
		t.Fatalf("version/confidence = %q/%q, want 1.0.0/reported", fact.SchemaVersion, fact.SourceConfidence)
	}
	if strings.TrimSpace(fact.StableKey) == "" {
		t.Fatal("StableKey is empty")
	}

	decoded, err := factschema.DecodeCloudSecurityFinding(factschema.Envelope{
		FactKind:      fact.Kind,
		SchemaVersion: fact.SchemaVersion,
		Payload:       fact.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeCloudSecurityFinding() error = %v", err)
	}
	if decoded.Provider != "aws" || decoded.SourceService != "guardduty" || decoded.DedupKey != obs.DedupKey {
		t.Fatalf("decoded identity = %+v", decoded)
	}
	if decoded.SeverityScore == nil || *decoded.SeverityScore != 85.0 {
		t.Fatalf("SeverityScore = %v, want 85.0", decoded.SeverityScore)
	}
	if decoded.ActionSummary == nil || decoded.ActionSummary.Blocked == nil || *decoded.ActionSummary.Blocked {
		t.Fatalf("ActionSummary = %+v, want blocked=false", decoded.ActionSummary)
	}

	schema, ok := fixturepack.SchemaFor(CloudKindSecurityFinding)
	if !ok {
		t.Fatalf("fixturepack has no schema for %q", CloudKindSecurityFinding)
	}
	if err := conformance.CompileSchema(schema); err != nil {
		t.Fatalf("conformance.CompileSchema(%q) error = %v", CloudKindSecurityFinding, err)
	}
	result := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultComplete,
		Claim:           testClaim(),
		Generation:      sdk.Generation{ID: testClaim().GenerationID, ObservedAt: testObservedAt()},
		Facts:           []sdk.Fact{fact},
	}
	if _, err := sdk.NewValidator(Contract()).ValidateResult(result); err != nil {
		t.Fatalf("SDK rejected security finding result: %v", err)
	}
	report := conformance.Run(coreFixtureRequest(t, harnessView(loadManifest(t)), []sdk.Result{result}))
	if !report.OK() {
		t.Fatalf("conformance findings = %#v, want passed", report.Findings)
	}
}

func TestSecurityFindingStableKeyDeterministicAndClaimIndependent(t *testing.T) {
	t.Parallel()

	first := sampleSecurityFindingObservation(t)
	firstFact, err := NewSecurityFindingFact(first)
	if err != nil {
		t.Fatal(err)
	}

	rescoped := sampleSecurityFindingObservation(t)
	rescoped.Boundary.ScopeID = "other-scope"
	rescoped.Boundary.GenerationID = "other-generation"
	rescoped.Boundary.CollectorInstanceID = "other-instance"
	rescoped.Boundary.ObservedAt = testObservedAt().Add(time.Hour)
	rescoped.SourceURI = "aws://123456789012/alt"
	rescoped.SourceRecordID = "other-record-id"
	rescopedFact, err := NewSecurityFindingFact(rescoped)
	if err != nil {
		t.Fatal(err)
	}
	if firstFact.StableKey != rescopedFact.StableKey {
		t.Fatalf("StableKey drifted across claim/source metadata: %q vs %q", firstFact.StableKey, rescopedFact.StableKey)
	}

	differentDedup := sampleSecurityFindingObservation(t)
	differentDedup.DedupKey = "arn:aws:guardduty:us-east-1:123456789012:detector/det-1/finding/gd-finding-1002"
	diffFact, err := NewSecurityFindingFact(differentDedup)
	if err != nil {
		t.Fatal(err)
	}
	if diffFact.StableKey == firstFact.StableKey {
		t.Fatal("StableKey collided across distinct DedupKey values")
	}

	differentBoundary := sampleSecurityFindingObservation(t)
	differentBoundary.Boundary.Region = "us-west-2"
	regionFact, err := NewSecurityFindingFact(differentBoundary)
	if err != nil {
		t.Fatal(err)
	}
	if regionFact.StableKey == firstFact.StableKey {
		t.Fatal("StableKey collided across distinct Region boundaries")
	}

	securityHubSameDedup := sampleSecurityFindingObservation(t)
	securityHubSameDedup.Boundary.ServiceKind = "securityhub"
	securityHubSameDedup.SourceService = "securityhub"
	shFact, err := NewSecurityFindingFact(securityHubSameDedup)
	if err != nil {
		t.Fatal(err)
	}
	if shFact.StableKey == firstFact.StableKey {
		t.Fatal("StableKey collided across guardduty and securityhub for the same DedupKey")
	}

	inspector2SameDedup := sampleSecurityFindingObservation(t)
	inspector2SameDedup.Boundary.ServiceKind = "inspector2"
	inspector2SameDedup.SourceService = "inspector2"
	inspector2SameDedup.ProductName = "Inspector"
	inspFact, err := NewSecurityFindingFact(inspector2SameDedup)
	if err != nil {
		t.Fatal(err)
	}
	if inspFact.StableKey == shFact.StableKey {
		t.Fatal("StableKey collided across inspector2 and securityhub for the same DedupKey")
	}
	if inspFact.StableKey == firstFact.StableKey {
		t.Fatal("StableKey collided across inspector2 and guardduty for the same DedupKey")
	}
}

func TestSecurityFindingFactRejectsHostileInput(t *testing.T) {
	t.Parallel()

	cases := map[string]func(*SecurityFindingObservation){
		"blank provider":       func(o *SecurityFindingObservation) { o.Provider = "  " },
		"blank source service": func(o *SecurityFindingObservation) { o.SourceService = "\t" },
		"blank finding id":     func(o *SecurityFindingObservation) { o.FindingID = "" },
		"blank dedup key":      func(o *SecurityFindingObservation) { o.DedupKey = "   " },
		"blank finding type":   func(o *SecurityFindingObservation) { o.FindingType = "" },
		"invalid severity":     func(o *SecurityFindingObservation) { o.SeverityLabel = "URGENT" },
		"invalid record state": func(o *SecurityFindingObservation) { o.RecordState = "DELETED" },
		"invalid category":     func(o *SecurityFindingObservation) { o.Category = "malware" },
		"invalid workflow":     func(o *SecurityFindingObservation) { o.WorkflowStatus = "CLOSED" },
		"negative score":       func(o *SecurityFindingObservation) { v := -0.1; o.SeverityScore = &v },
		"over-100 score":       func(o *SecurityFindingObservation) { v := 100.1; o.SeverityScore = &v },
		"nan score":            func(o *SecurityFindingObservation) { v := math.NaN(); o.SeverityScore = &v },
		"negative event count": func(o *SecurityFindingObservation) { v := int64(-1); o.EventCount = &v },
		"bad first_seen_at":    func(o *SecurityFindingObservation) { o.FirstSeenAt = "not-rfc3339" },
		"bad last_seen_at":     func(o *SecurityFindingObservation) { o.LastSeenAt = "2026/12/08" },
		"negative epss":        func(o *SecurityFindingObservation) { v := -0.01; o.EPSSScore = &v },
		"over-1 epss":          func(o *SecurityFindingObservation) { v := 1.01; o.EPSSScore = &v },
		"nan epss":             func(o *SecurityFindingObservation) { v := math.NaN(); o.EPSSScore = &v },
		"blank account":        func(o *SecurityFindingObservation) { o.Boundary.AccountID = "" },
		"blank region":         func(o *SecurityFindingObservation) { o.Boundary.Region = " " },
		"unfenced boundary": func(o *SecurityFindingObservation) {
			o.Boundary.FencingToken = 0
			o.Boundary.ClaimToken = ""
		},
		"credential source URI": func(o *SecurityFindingObservation) {
			o.SourceURI = "https://user:secret@example.invalid/gd"
		},
		"newline in finding id": func(o *SecurityFindingObservation) { o.FindingID = "gd-1\ninjected" },
		"nul in dedup key":      func(o *SecurityFindingObservation) { o.DedupKey = "arn:x\x00y" },
	}

	for name, mutate := range cases {
		mutate := mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			obs := sampleSecurityFindingObservation(t)
			mutate(&obs)
			if _, err := NewSecurityFindingFact(obs); err == nil {
				t.Fatalf("NewSecurityFindingFact(%s) succeeded, want error", name)
			}
		})
	}

	rawJSON, err := json.Marshal(sampleSecurityFindingObservation(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(rawJSON) == 0 {
		t.Fatal("empty observation JSON")
	}
}

func TestNewSecurityFindingFactArchivedCountAndAffectedResourceFields(t *testing.T) {
	t.Parallel()

	archived := int64(14)
	obs := sampleSecurityFindingObservation(t)
	obs.ArchivedCount = &archived
	obs.AffectedResources = []securityfindingv1.AffectedResource{{
		ResourceType:       strPtr("aws_ec2_instance"),
		ResourceID:         strPtr("i-0123456789abcdef0"),
		ResourceARN:        strPtr("arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0"),
		CorrelationAnchors: []string{"i-0123456789abcdef0"},
		Platform:           strPtr(" LINUX_AMD64 "),
		ImageDigest:        strPtr(" sha256:abcdef0123456789 "),
		ImageTags:          []string{" latest ", "", "v1.2.3"},
		RepositoryName:     strPtr(" app/backend "),
	}}

	fact, err := NewSecurityFindingFact(obs)
	if err != nil {
		t.Fatalf("NewSecurityFindingFact() error = %v", err)
	}
	decoded, err := factschema.DecodeCloudSecurityFinding(factschema.Envelope{
		FactKind:      fact.Kind,
		SchemaVersion: fact.SchemaVersion,
		Payload:       fact.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeCloudSecurityFinding() error = %v", err)
	}
	if decoded.ArchivedCount == nil || *decoded.ArchivedCount != 14 {
		t.Fatalf("ArchivedCount = %v, want 14", decoded.ArchivedCount)
	}
	if len(decoded.AffectedResources) != 1 {
		t.Fatalf("AffectedResources len = %d, want 1", len(decoded.AffectedResources))
	}
	res := decoded.AffectedResources[0]
	if res.Platform == nil || *res.Platform != "LINUX_AMD64" ||
		res.ImageDigest == nil || *res.ImageDigest != "sha256:abcdef0123456789" ||
		res.RepositoryName == nil || *res.RepositoryName != "app/backend" ||
		len(res.ImageTags) != 2 || res.ImageTags[0] != "latest" || res.ImageTags[1] != "v1.2.3" {
		t.Fatalf("AffectedResources[0] = %+v, want trimmed rc.22 fields preserved", res)
	}

	neg := int64(-1)
	obs.ArchivedCount = &neg
	if _, err := NewSecurityFindingFact(obs); err == nil {
		t.Fatal("negative ArchivedCount accepted, want validation error")
	}
}

func TestSecurityFindingEnrichmentFieldsRoundTrip(t *testing.T) {
	t.Parallel()

	obs := sampleSecurityFindingObservation(t)
	fix := true
	exploit := true
	epss := 0.875
	obs.FixAvailable = &fix
	obs.ExploitAvailable = &exploit
	obs.EPSSScore = &epss
	obs.CVEID = "CVE-2026-12345"
	obs.PackageName = "openssl"
	obs.InstalledVersion = "1.1.1k-1.amzn2"
	obs.FixedVersion = "1.1.1k-2.amzn2"
	obs.RemediationAction = "yum update openssl"
	obs.AffectedResources = []securityfindingv1.AffectedResource{{
		ResourceType:       strPtr("aws_ecr_repository"),
		ResourceID:         strPtr("arn:aws:ecr:us-east-1:111122223333:repository/app/web"),
		ResourceARN:        strPtr("arn:aws:ecr:us-east-1:111122223333:repository/app/web"),
		CorrelationAnchors: []string{"sha256:abcdef0123456789", "app/web"},
		Platform:           strPtr("LINUX_AMD64"),
		ImageDigest:        strPtr("sha256:abcdef0123456789"),
		ImageTags:          []string{"v1.0.0", "latest"},
		RepositoryName:     strPtr("app/web"),
	}}

	fact, err := NewSecurityFindingFact(obs)
	if err != nil {
		t.Fatalf("NewSecurityFindingFact() error = %v", err)
	}
	decoded, err := factschema.DecodeCloudSecurityFinding(factschema.Envelope{
		FactKind:      fact.Kind,
		SchemaVersion: fact.SchemaVersion,
		Payload:       fact.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeCloudSecurityFinding() error = %v", err)
	}
	if decoded.FixAvailable == nil || !*decoded.FixAvailable ||
		decoded.ExploitAvailable == nil || !*decoded.ExploitAvailable ||
		decoded.EPSSScore == nil || *decoded.EPSSScore != 0.875 {
		t.Fatalf("enrichment flags/epss = fix:%v exploit:%v epss:%v", decoded.FixAvailable, decoded.ExploitAvailable, decoded.EPSSScore)
	}
	if decoded.CVEID == nil || *decoded.CVEID != "CVE-2026-12345" ||
		decoded.PackageName == nil || *decoded.PackageName != "openssl" ||
		decoded.InstalledVersion == nil || *decoded.InstalledVersion != "1.1.1k-1.amzn2" ||
		decoded.FixedVersion == nil || *decoded.FixedVersion != "1.1.1k-2.amzn2" ||
		decoded.RemediationAction == nil || *decoded.RemediationAction != "yum update openssl" {
		t.Fatalf("enrichment strings = %+v", decoded)
	}
	if len(decoded.AffectedResources) != 1 {
		t.Fatalf("AffectedResources = %d, want 1", len(decoded.AffectedResources))
	}
	res := decoded.AffectedResources[0]
	if res.Platform == nil || *res.Platform != "LINUX_AMD64" ||
		res.ImageDigest == nil || *res.ImageDigest != "sha256:abcdef0123456789" ||
		res.RepositoryName == nil || *res.RepositoryName != "app/web" ||
		len(res.ImageTags) != 2 {
		t.Fatalf("enriched AffectedResource = %+v", res)
	}
}

func strPtr(s string) *string { return &s }
