// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func TestInspector2PostureFixturesEC2ECRLambdaAMIAndEnrichedFindings(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"111122223333","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"},"lambda":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[{"accountAggregation":{"accountId":"111122223333","severityCounts":{"all":8,"critical":2,"high":3,"medium":1,"low":1,"informational":1}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSON(t, inspector2PostureFixtureCoverageJSON())(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			serveJSON(t, inspector2PostureFixtureFindingsJSON())(w, r)
		default:
			t.Errorf("unexpected inspector2 request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return cfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, nil
		},
		Now: func() time.Time { return now },
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID:          "111122223333",
		Regions:            []string{"us-east-1"},
		Services:           []string{"inspector2"},
		Limits:             collector.DefaultResourceUse(),
		Inspector2Findings: Inspector2FindingsConfig{MaxFindings: 50, MinSeverity: securityfindingv1.SeverityLabelHigh},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	res := appendOutcomeToSDKResult(t, "111122223333", outcome)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	report := conformance.Run(wave1ConformanceRequest(t, []sdk.Result{res}))
	if !report.OK() {
		t.Fatalf("conformance failed: %#v", report.Findings)
	}

	postures := decodePostureFactsByKey(t, res.Facts)
	if len(postures) != 7 {
		t.Fatalf("got %d posture facts, want 7 (%v)", len(postures), postureKeys(postures))
	}

	// EC2 Ubuntu with 4 findings across all fix buckets and severities.
	ec2Ubuntu := mustPosture(t, postures, "aws_ec2_instance", "i-0ec2ubuntu")
	if ec2Ubuntu.Platform == nil || *ec2Ubuntu.Platform != "UBUNTU_16_04" {
		t.Fatalf("ec2Ubuntu.Platform = %v, want UBUNTU_16_04", ec2Ubuntu.Platform)
	}
	if ec2Ubuntu.ScanStatus != securityfindingv1.ScanStatusActive ||
		ec2Ubuntu.Truncated == nil || *ec2Ubuntu.Truncated {
		t.Fatalf("ec2Ubuntu status/truncated = %q/%v, want ACTIVE/false", ec2Ubuntu.ScanStatus, ec2Ubuntu.Truncated)
	}
	if ec2Ubuntu.CriticalCount != 1 || ec2Ubuntu.HighCount != 1 || ec2Ubuntu.MediumCount != 1 ||
		ec2Ubuntu.LowCount != 1 || ec2Ubuntu.InformationalCount != 0 || ec2Ubuntu.TotalFindingsCount != 4 ||
		ec2Ubuntu.PublicExploitCount != 1 || ec2Ubuntu.CriticalWithExploitAndFixCount != 1 ||
		ec2Ubuntu.FixKernelReboot != 1 || ec2Ubuntu.FixOSUpdate != 1 || ec2Ubuntu.FixAppDep != 0 || ec2Ubuntu.NoFixYet != 2 {
		t.Fatalf("ec2Ubuntu counts = %+v", ec2Ubuntu)
	}

	// EC2 AL2 covered with 0 findings.
	ec2AL2 := mustPosture(t, postures, "aws_ec2_instance", "i-0ec2al2")
	if ec2AL2.ScanStatus != securityfindingv1.ScanStatusActive || ec2AL2.TotalFindingsCount != 0 {
		t.Fatalf("ec2AL2 = %+v", ec2AL2)
	}

	// EC2 unsupported OS -> UNSUPPORTED; stopped -> SUSPENDED.
	ec2Unsup := mustPosture(t, postures, "aws_ec2_instance", "i-0ec2unsup")
	if ec2Unsup.ScanStatus != securityfindingv1.ScanStatusUnsupported ||
		ec2Unsup.ScanStatusReason == nil || *ec2Unsup.ScanStatusReason != "UNSUPPORTED_OS" {
		t.Fatalf("ec2Unsup = %+v", ec2Unsup)
	}
	ec2Stop := mustPosture(t, postures, "aws_ec2_instance", "i-0ec2stop")
	if ec2Stop.ScanStatus != securityfindingv1.ScanStatusSuspended ||
		ec2Stop.ScanStatusReason == nil || *ec2Stop.ScanStatusReason != "EC2_INSTANCE_STOPPED" {
		t.Fatalf("ec2Stop = %+v", ec2Stop)
	}

	// ECR container image with sha256 digest, tags, repo, and 2 findings.
	ecrImg := mustPosture(t, postures, "aws_ecr_image", "app/backend@sha256:abcdef0123456789")
	if ecrImg.ImageDigest == nil || *ecrImg.ImageDigest != "sha256:abcdef0123456789" ||
		ecrImg.RepositoryName == nil || *ecrImg.RepositoryName != "app/backend" ||
		ecrImg.Platform == nil || *ecrImg.Platform != "LINUX_AMD64" || len(ecrImg.ImageTags) != 2 {
		t.Fatalf("ecrImg metadata = %+v", ecrImg)
	}
	if ecrImg.CriticalCount != 1 || ecrImg.InformationalCount != 1 || ecrImg.TotalFindingsCount != 2 ||
		ecrImg.PublicExploitCount != 1 || ecrImg.CriticalWithExploitAndFixCount != 1 ||
		ecrImg.FixAppDep != 1 || ecrImg.NoFixYet != 1 {
		t.Fatalf("ecrImg counts = %+v", ecrImg)
	}

	// Lambda function merged across PACKAGE (ACTIVE) + CODE (INACTIVE) coverage rows.
	lambdaID := "arn:aws:lambda:us-east-1:111122223333:function:billing-worker"
	lambdaPosture := mustPosture(t, postures, "aws_lambda_function", lambdaID)
	if lambdaPosture.ScanStatus != securityfindingv1.ScanStatusActive ||
		lambdaPosture.Platform == nil || *lambdaPosture.Platform != "PYTHON_3_11" ||
		lambdaPosture.HighCount != 1 || lambdaPosture.FixAppDep != 1 || lambdaPosture.TotalFindingsCount != 1 {
		t.Fatalf("lambdaPosture = %+v", lambdaPosture)
	}

	// AMI resource.
	amiPosture := mustPosture(t, postures, "aws_ec2_ami", "ami-0abc123456789def0")
	if amiPosture.ScanStatus != securityfindingv1.ScanStatusActive ||
		amiPosture.Platform == nil || *amiPosture.Platform != "AMAZON_LINUX_2" ||
		amiPosture.HighCount != 1 || amiPosture.FixOSUpdate != 1 || amiPosture.TotalFindingsCount != 1 {
		t.Fatalf("amiPosture = %+v", amiPosture)
	}

	// Enriched cloud_security_finding facts (5 HIGH+CRITICAL findings emitted).
	findingsByID := decodeFindingFactsByID(t, res.Facts)
	if len(findingsByID) != 5 {
		t.Fatalf("got %d HIGH+CRITICAL cloud_security_finding facts, want 5", len(findingsByID))
	}
	critEC2 := findingsByID["arn:aws:inspector2:us-east-1:111122223333:finding/f-ec2-crit"]
	if critEC2.FixAvailable == nil || !*critEC2.FixAvailable ||
		critEC2.ExploitAvailable == nil || !*critEC2.ExploitAvailable ||
		critEC2.EPSSScore == nil || *critEC2.EPSSScore != 0.94 ||
		critEC2.CVEID == nil || *critEC2.CVEID != "CVE-2026-1001" ||
		critEC2.PackageName == nil || *critEC2.PackageName != "linux-image-4.4.0-1128-aws" ||
		critEC2.InstalledVersion == nil || *critEC2.InstalledVersion != "4.4.0-1128.142" ||
		critEC2.FixedVersion == nil || *critEC2.FixedVersion != "4.4.0-1129.143" ||
		critEC2.RemediationAction == nil || *critEC2.RemediationAction != "apt-get update && apt-get install linux-image-4.4.0-1129-aws" {
		t.Fatalf("critEC2 enrichment = %+v", critEC2)
	}
	if len(critEC2.AffectedResources) != 1 || critEC2.AffectedResources[0].Platform == nil || *critEC2.AffectedResources[0].Platform != "UBUNTU_16_04" {
		t.Fatalf("critEC2 AffectedResources = %+v", critEC2.AffectedResources)
	}
	critECR := findingsByID["arn:aws:inspector2:us-east-1:111122223333:finding/f-ecr-crit"]
	if len(critECR.AffectedResources) != 1 {
		t.Fatalf("critECR AffectedResources = %+v", critECR.AffectedResources)
	}
	ecrRes := critECR.AffectedResources[0]
	if ecrRes.ImageDigest == nil || *ecrRes.ImageDigest != "sha256:abcdef0123456789" ||
		ecrRes.RepositoryName == nil || *ecrRes.RepositoryName != "app/backend" ||
		ecrRes.Platform == nil || *ecrRes.Platform != "LINUX_AMD64" || len(ecrRes.ImageTags) != 2 {
		t.Fatalf("critECR AffectedResource = %+v", ecrRes)
	}
}

func TestInspector2FixBucketClassificationMatrix(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		f    inspectortypes.Finding
		want inspector2FixBucket
	}{
		{
			name: "os package manager APT non-kernel",
			f: inspectortypes.Finding{
				FixAvailable: inspectortypes.FixAvailableYes,
				PackageVulnerabilityDetails: &inspectortypes.PackageVulnerabilityDetails{
					VulnerablePackages: []inspectortypes.VulnerablePackage{{
						Name: aws.String("openssl"), PackageManager: inspectortypes.PackageManager("APT"), FixedInVersion: aws.String("1.1.1w"),
					}},
				},
			},
			want: fixBucketOSUpdate,
		},
		{
			name: "os package manager OS non-kernel",
			f: inspectortypes.Finding{
				FixAvailable: inspectortypes.FixAvailableYes,
				PackageVulnerabilityDetails: &inspectortypes.PackageVulnerabilityDetails{
					VulnerablePackages: []inspectortypes.VulnerablePackage{{
						Name: aws.String("glibc"), PackageManager: inspectortypes.PackageManagerOs, FixedInVersion: aws.String("2.34"),
					}},
				},
			},
			want: fixBucketOSUpdate,
		},
		{
			name: "kernel linux-image",
			f: inspectortypes.Finding{
				FixAvailable: inspectortypes.FixAvailableYes,
				PackageVulnerabilityDetails: &inspectortypes.PackageVulnerabilityDetails{
					VulnerablePackages: []inspectortypes.VulnerablePackage{{
						Name: aws.String("linux-image-5.15.0-1051-aws"), PackageManager: inspectortypes.PackageManagerOs, FixedInVersion: aws.String("5.15.0-1052"),
					}},
				},
			},
			want: fixBucketKernelReboot,
		},
		{
			name: "kernel linux-headers",
			f: inspectortypes.Finding{
				FixAvailable: inspectortypes.FixAvailableYes,
				PackageVulnerabilityDetails: &inspectortypes.PackageVulnerabilityDetails{
					VulnerablePackages: []inspectortypes.VulnerablePackage{{
						Name: aws.String("linux-headers-generic"), PackageManager: inspectortypes.PackageManager("DPKG"), FixedInVersion: aws.String("5.15.1"),
					}},
				},
			},
			want: fixBucketKernelReboot,
		},
		{
			name: "kernel rpm",
			f: inspectortypes.Finding{
				FixAvailable: inspectortypes.FixAvailableYes,
				PackageVulnerabilityDetails: &inspectortypes.PackageVulnerabilityDetails{
					VulnerablePackages: []inspectortypes.VulnerablePackage{{
						Name: aws.String("kernel-core"), PackageManager: inspectortypes.PackageManager("RPM"), FixedInVersion: aws.String("5.10.205"),
					}},
				},
			},
			want: fixBucketKernelReboot,
		},
		{
			name: "app dep NPM",
			f: inspectortypes.Finding{
				FixAvailable: inspectortypes.FixAvailableYes,
				PackageVulnerabilityDetails: &inspectortypes.PackageVulnerabilityDetails{
					VulnerablePackages: []inspectortypes.VulnerablePackage{{
						Name: aws.String("kernel-utils"), PackageManager: inspectortypes.PackageManagerNpm, FixedInVersion: aws.String("2.0.0"),
					}},
				},
			},
			want: fixBucketAppDep,
		},
		{
			name: "app dep GOMOD",
			f: inspectortypes.Finding{
				FixAvailable: inspectortypes.FixAvailableYes,
				PackageVulnerabilityDetails: &inspectortypes.PackageVulnerabilityDetails{
					VulnerablePackages: []inspectortypes.VulnerablePackage{{
						Name: aws.String("golang.org/x/net"), PackageManager: inspectortypes.PackageManagerGomod, FixedInVersion: aws.String("0.23.0"),
					}},
				},
			},
			want: fixBucketAppDep,
		},
		{
			name: "no fix when NO",
			f:    inspectortypes.Finding{FixAvailable: inspectortypes.FixAvailableNo},
			want: fixBucketNoFixYet,
		},
		{
			name: "no fix when absent",
			f:    inspectortypes.Finding{},
			want: fixBucketNoFixYet,
		},
		{
			name: "no fix when PARTIAL without fixed version",
			f: inspectortypes.Finding{
				FixAvailable: inspectortypes.FixAvailablePartial,
				PackageVulnerabilityDetails: &inspectortypes.PackageVulnerabilityDetails{
					VulnerablePackages: []inspectortypes.VulnerablePackage{{
						Name: aws.String("openssl"), PackageManager: inspectortypes.PackageManagerOs, FixedInVersion: aws.String("NotAvailable"),
					}},
				},
			},
			want: fixBucketNoFixYet,
		},
		{
			name: "fixable when PARTIAL with fixed version",
			f: inspectortypes.Finding{
				FixAvailable: inspectortypes.FixAvailablePartial,
				PackageVulnerabilityDetails: &inspectortypes.PackageVulnerabilityDetails{
					VulnerablePackages: []inspectortypes.VulnerablePackage{{
						Name: aws.String("requests"), PackageManager: inspectortypes.PackageManagerPip, FixedInVersion: aws.String("2.32.3"),
					}},
				},
			},
			want: fixBucketAppDep,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := classifyInspector2FixBucket(tc.f); got != tc.want {
				t.Fatalf("classifyInspector2FixBucket() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestInspector2CoveragePackagePrecedenceOverNetworkAndCode(t *testing.T) {
	t.Parallel()

	identity := VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}
	tNet := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	tPkg := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)

	netActive := inspectortypes.CoveredResource{
		AccountId:     aws.String("111122223333"),
		ResourceId:    aws.String("i-0unmanaged"),
		ResourceType:  inspectortypes.CoverageResourceTypeAwsEc2Instance,
		ScanType:      inspectortypes.ScanTypeNetwork,
		LastScannedAt: &tNet,
		ScanStatus:    &inspectortypes.ScanStatus{StatusCode: inspectortypes.ScanStatusCodeActive, Reason: inspectortypes.ScanStatusReasonSuccessful},
	}
	pkgInactive := inspectortypes.CoveredResource{
		AccountId:    aws.String("111122223333"),
		ResourceId:   aws.String("i-0unmanaged"),
		ResourceType: inspectortypes.CoverageResourceTypeAwsEc2Instance,
		ScanType:     inspectortypes.ScanTypePackage,
		ScanStatus:   &inspectortypes.ScanStatus{StatusCode: inspectortypes.ScanStatusCodeInactive, Reason: inspectortypes.ScanStatusReasonUnmanagedEc2Instance},
	}

	for _, tc := range []struct {
		name string
		rows []inspectortypes.CoveredResource
	}{
		{name: "NETWORK active then PACKAGE inactive", rows: []inspectortypes.CoveredResource{netActive, pkgInactive}},
		{name: "PACKAGE inactive then NETWORK active", rows: []inspectortypes.CoveredResource{pkgInactive, netActive}},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			acc := newInspector2PostureAccumulator("us-east-1", identity)
			for _, r := range tc.rows {
				acc.observeCoverage(r)
			}
			obs := acc.observations(now)
			if len(obs) != 1 {
				t.Fatalf("got %d postures, want 1", len(obs))
			}
			got := obs[0]
			if got.ScanStatus != securityfindingv1.ScanStatusInactive ||
				got.ScanStatusReason != string(inspectortypes.ScanStatusReasonUnmanagedEc2Instance) ||
				got.LastScannedAt != "" {
				t.Fatalf("got status=%q reason=%q lastScanned=%q, want INACTIVE/UNMANAGED_EC2_INSTANCE/empty",
					got.ScanStatus, got.ScanStatusReason, got.LastScannedAt)
			}
		})
	}

	// PACKAGE timestamp takes precedence over a newer NETWORK timestamp; NETWORK-only still falls back.
	acc := newInspector2PostureAccumulator("us-east-1", identity)
	acc.observeCoverage(inspectortypes.CoveredResource{
		AccountId:     aws.String("111122223333"),
		ResourceId:    aws.String("i-0both"),
		ResourceType:  inspectortypes.CoverageResourceTypeAwsEc2Instance,
		ScanType:      inspectortypes.ScanTypeNetwork,
		LastScannedAt: &tNet,
		ScanStatus:    &inspectortypes.ScanStatus{StatusCode: inspectortypes.ScanStatusCodeActive, Reason: inspectortypes.ScanStatusReasonSuccessful},
	})
	acc.observeCoverage(inspectortypes.CoveredResource{
		AccountId:     aws.String("111122223333"),
		ResourceId:    aws.String("i-0both"),
		ResourceType:  inspectortypes.CoverageResourceTypeAwsEc2Instance,
		ScanType:      inspectortypes.ScanTypePackage,
		LastScannedAt: &tPkg,
		ScanStatus:    &inspectortypes.ScanStatus{StatusCode: inspectortypes.ScanStatusCodeActive, Reason: inspectortypes.ScanStatusReasonSuccessful},
	})
	acc.observeCoverage(inspectortypes.CoveredResource{
		AccountId:     aws.String("111122223333"),
		ResourceId:    aws.String("i-0netonly"),
		ResourceType:  inspectortypes.CoverageResourceTypeAwsEc2Instance,
		ScanType:      inspectortypes.ScanTypeNetwork,
		LastScannedAt: &tNet,
		ScanStatus:    &inspectortypes.ScanStatus{StatusCode: inspectortypes.ScanStatusCodeActive, Reason: inspectortypes.ScanStatusReasonSuccessful},
	})
	byID := make(map[string]collector.VulnerabilityPostureObservation)
	for _, o := range acc.observations(now) {
		byID[o.ResourceID] = o
	}
	if byID["i-0both"].LastScannedAt != tPkg.Format(time.RFC3339Nano) {
		t.Fatalf("i-0both.LastScannedAt = %q, want PACKAGE time %q", byID["i-0both"].LastScannedAt, tPkg.Format(time.RFC3339Nano))
	}
	if byID["i-0netonly"].ScanStatus != securityfindingv1.ScanStatusActive || byID["i-0netonly"].LastScannedAt != tNet.Format(time.RFC3339Nano) {
		t.Fatalf("i-0netonly fallback = %+v", byID["i-0netonly"])
	}
}

func decodePostureFactsByKey(t *testing.T, facts []sdk.Fact) map[string]securityfindingv1.CloudResourceVulnerabilityPosture {
	t.Helper()
	out := make(map[string]securityfindingv1.CloudResourceVulnerabilityPosture)
	for _, f := range facts {
		if f.Kind != collector.CloudKindResourceVulnerabilityPosture {
			continue
		}
		decoded, err := factschema.DecodeCloudResourceVulnerabilityPosture(factschema.Envelope{
			FactKind: f.Kind, SchemaVersion: f.SchemaVersion, Payload: f.Payload,
		})
		if err != nil {
			t.Fatalf("DecodeCloudResourceVulnerabilityPosture() error = %v", err)
		}
		if decoded.CriticalCount+decoded.HighCount+decoded.MediumCount+decoded.LowCount+decoded.InformationalCount != decoded.TotalFindingsCount {
			t.Fatalf("severity sum != total for %s/%s: %+v", decoded.ResourceType, decoded.ResourceID, decoded)
		}
		if decoded.FixOSUpdate+decoded.FixKernelReboot+decoded.FixAppDep+decoded.NoFixYet != decoded.TotalFindingsCount {
			t.Fatalf("fix bucket sum != total for %s/%s: %+v", decoded.ResourceType, decoded.ResourceID, decoded)
		}
		out[decoded.ResourceType+"|"+decoded.ResourceID] = decoded
	}
	return out
}

func decodeFindingFactsByID(t *testing.T, facts []sdk.Fact) map[string]securityfindingv1.CloudSecurityFinding {
	t.Helper()
	out := make(map[string]securityfindingv1.CloudSecurityFinding)
	for _, f := range facts {
		if f.Kind != collector.CloudKindSecurityFinding {
			continue
		}
		decoded, err := factschema.DecodeCloudSecurityFinding(factschema.Envelope{
			FactKind: f.Kind, SchemaVersion: f.SchemaVersion, Payload: f.Payload,
		})
		if err != nil {
			t.Fatalf("DecodeCloudSecurityFinding() error = %v", err)
		}
		out[decoded.FindingID] = decoded
	}
	return out
}

func mustPosture(t *testing.T, m map[string]securityfindingv1.CloudResourceVulnerabilityPosture, resType, resID string) securityfindingv1.CloudResourceVulnerabilityPosture {
	t.Helper()
	p, ok := m[resType+"|"+resID]
	if !ok {
		t.Fatalf("missing posture for %s|%s (have %v)", resType, resID, postureKeys(m))
	}
	return p
}

func postureKeys(m map[string]securityfindingv1.CloudResourceVulnerabilityPosture) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func inspector2PostureFixtureCoverageJSON() string {
	return `{"coveredResources":[
		{"accountId":"111122223333","resourceId":"i-0ec2ubuntu","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","lastScannedAt":1765378800,"scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"},"resourceMetadata":{"ec2":{"platform":"LINUX"}}},
		{"accountId":"111122223333","resourceId":"i-0ec2al2","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","lastScannedAt":1765378800,"scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"},"resourceMetadata":{"ec2":{"platform":"LINUX"}}},
		{"accountId":"111122223333","resourceId":"i-0ec2unsup","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","scanStatus":{"statusCode":"INACTIVE","reason":"UNSUPPORTED_OS"}},
		{"accountId":"111122223333","resourceId":"i-0ec2stop","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","scanStatus":{"statusCode":"INACTIVE","reason":"EC2_INSTANCE_STOPPED"}},
		{"accountId":"111122223333","resourceId":"sha256:abcdef0123456789","resourceType":"AWS_ECR_CONTAINER_IMAGE","scanType":"PACKAGE","lastScannedAt":1765378800,"scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"},"resourceMetadata":{"ecrRepository":{"name":"app/backend"},"ecrImage":{"tags":["v1.2.3","prod"]}}},
		{"accountId":"111122223333","resourceId":"arn:aws:lambda:us-east-1:111122223333:function:billing-worker","resourceType":"AWS_LAMBDA_FUNCTION","scanType":"CODE","scanStatus":{"statusCode":"INACTIVE","reason":"UNSUPPORTED_RUNTIME"},"resourceMetadata":{"lambdaFunction":{"functionName":"billing-worker","runtime":"PYTHON_3_11"}}},
		{"accountId":"111122223333","resourceId":"arn:aws:lambda:us-east-1:111122223333:function:billing-worker","resourceType":"AWS_LAMBDA_FUNCTION","scanType":"PACKAGE","lastScannedAt":1765378800,"scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"},"resourceMetadata":{"lambdaFunction":{"functionName":"billing-worker","runtime":"PYTHON_3_11"}}},
		{"accountId":"111122223333","resourceId":"ami-0abc123456789def0","resourceType":"MACHINE_IMAGE","scanType":"PACKAGE","lastScannedAt":1765378800,"scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"},"resourceMetadata":{"machineImage":{"platform":"LINUX"}}}
	]}`
}

func inspector2PostureFixtureFindingsJSON() string {
	return `{"findings":[
		{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/f-ec2-crit","type":"PACKAGE_VULNERABILITY","title":"CVE-2026-1001 - linux-image","description":"MUST_NOT_LEAK","severity":"CRITICAL","status":"ACTIVE","inspectorScore":9.8,"fixAvailable":"YES","exploitAvailable":"YES","epss":{"score":0.94},"firstObservedAt":1765375200,"lastObservedAt":1765378800,"packageVulnerabilityDetails":{"source":"NVD","vulnerabilityId":"CVE-2026-1001","vulnerablePackages":[{"name":"linux-image-4.4.0-1128-aws","version":"4.4.0","release":"1128.142","fixedInVersion":"4.4.0-1129.143","packageManager":"OS","remediation":"apt-get update && apt-get install linux-image-4.4.0-1129-aws"}]},"resources":[{"type":"AWS_EC2_INSTANCE","id":"i-0ec2ubuntu","region":"us-east-1","details":{"awsEc2Instance":{"platform":"UBUNTU_16_04"}}}]},
		{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/f-ec2-high","type":"PACKAGE_VULNERABILITY","title":"CVE-2026-1002 - openssl","description":"MUST_NOT_LEAK","severity":"HIGH","status":"ACTIVE","inspectorScore":8.1,"fixAvailable":"YES","exploitAvailable":"NO","firstObservedAt":1765375200,"lastObservedAt":1765378800,"packageVulnerabilityDetails":{"source":"NVD","vulnerabilityId":"CVE-2026-1002","vulnerablePackages":[{"name":"openssl","version":"1.0.2g","fixedInVersion":"1.0.2g-1ubuntu4.20","packageManager":"OS"}]},"resources":[{"type":"AWS_EC2_INSTANCE","id":"i-0ec2ubuntu","region":"us-east-1","details":{"awsEc2Instance":{"platform":"UBUNTU_16_04"}}}]},
		{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/f-ec2-med","type":"PACKAGE_VULNERABILITY","title":"CVE-2026-1003 - zlib","description":"MUST_NOT_LEAK","severity":"MEDIUM","status":"ACTIVE","inspectorScore":5.3,"fixAvailable":"NO","firstObservedAt":1765375200,"lastObservedAt":1765378800,"packageVulnerabilityDetails":{"source":"NVD","vulnerabilityId":"CVE-2026-1003","vulnerablePackages":[{"name":"zlib1g","version":"1.2.8","packageManager":"OS"}]},"resources":[{"type":"AWS_EC2_INSTANCE","id":"i-0ec2ubuntu","region":"us-east-1"}]},
		{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/f-ec2-low","type":"PACKAGE_VULNERABILITY","title":"CVE-2026-1004 - bash","description":"MUST_NOT_LEAK","severity":"LOW","status":"ACTIVE","inspectorScore":2.1,"fixAvailable":"PARTIAL","firstObservedAt":1765375200,"lastObservedAt":1765378800,"packageVulnerabilityDetails":{"source":"NVD","vulnerabilityId":"CVE-2026-1004","vulnerablePackages":[{"name":"bash","version":"4.3","fixedInVersion":"NotAvailable","packageManager":"OS"}]},"resources":[{"type":"AWS_EC2_INSTANCE","id":"i-0ec2ubuntu","region":"us-east-1"}]},
		{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/f-ecr-crit","type":"PACKAGE_VULNERABILITY","title":"CVE-2026-2001 - lodash","description":"MUST_NOT_LEAK","severity":"CRITICAL","status":"ACTIVE","inspectorScore":9.5,"fixAvailable":"YES","exploitAvailable":"YES","epss":{"score":0.82},"firstObservedAt":1765375200,"lastObservedAt":1765378800,"packageVulnerabilityDetails":{"source":"NVD","vulnerabilityId":"CVE-2026-2001","vulnerablePackages":[{"name":"lodash","version":"4.17.15","fixedInVersion":"4.17.21","packageManager":"NPM"}]},"resources":[{"type":"AWS_ECR_CONTAINER_IMAGE","id":"arn:aws:ecr:us-east-1:111122223333:repository/app/backend/sha256:abcdef0123456789","region":"us-east-1","details":{"awsEcrContainerImage":{"registry":"111122223333","repositoryName":"app/backend","imageHash":"sha256:abcdef0123456789","imageTags":["v1.2.3","prod"],"platform":"LINUX_AMD64"}}}]},
		{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/f-ecr-info","type":"PACKAGE_VULNERABILITY","title":"Untriaged advisory","description":"MUST_NOT_LEAK","severity":"UNTRIAGED","status":"ACTIVE","firstObservedAt":1765375200,"lastObservedAt":1765378800,"resources":[{"type":"AWS_ECR_CONTAINER_IMAGE","id":"arn:aws:ecr:us-east-1:111122223333:repository/app/backend/sha256:abcdef0123456789","region":"us-east-1","details":{"awsEcrContainerImage":{"registry":"111122223333","repositoryName":"app/backend","imageHash":"sha256:abcdef0123456789"}}}]},
		{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/f-lambda-high","type":"PACKAGE_VULNERABILITY","title":"CVE-2026-3001 - requests","description":"MUST_NOT_LEAK","severity":"HIGH","status":"ACTIVE","inspectorScore":7.6,"fixAvailable":"YES","firstObservedAt":1765375200,"lastObservedAt":1765378800,"packageVulnerabilityDetails":{"source":"NVD","vulnerabilityId":"CVE-2026-3001","vulnerablePackages":[{"name":"requests","version":"2.31.0","fixedInVersion":"2.32.3","packageManager":"PIP"}]},"resources":[{"type":"AWS_LAMBDA_FUNCTION","id":"arn:aws:lambda:us-east-1:111122223333:function:billing-worker:$LATEST","region":"us-east-1","details":{"awsLambdaFunction":{"functionName":"billing-worker","runtime":"PYTHON_3_11"}}}]},
		{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/f-ami-high","type":"PACKAGE_VULNERABILITY","title":"CVE-2026-4001 - curl","description":"MUST_NOT_LEAK","severity":"HIGH","status":"ACTIVE","inspectorScore":7.9,"fixAvailable":"YES","firstObservedAt":1765375200,"lastObservedAt":1765378800,"packageVulnerabilityDetails":{"source":"NVD","vulnerabilityId":"CVE-2026-4001","vulnerablePackages":[{"name":"curl","version":"7.88.1","fixedInVersion":"7.88.2","packageManager":"OS"}]},"resources":[{"type":"MACHINE_IMAGE","id":"ami-0abc123456789def0","region":"us-east-1","details":{"machineImage":{"machineImageId":"ami-0abc123456789def0","platform":"AMAZON_LINUX_2"}}}]}
	]}`
}
