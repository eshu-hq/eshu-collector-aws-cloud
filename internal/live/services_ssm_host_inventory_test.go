// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/smithy-go"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

const (
	ssmHostA = "i-0123456789abcdef0"
	ssmHostB = "i-0123456789abcdef1"
	ssmHostC = "i-0123456789abcdef2"
	ssmHostD = "i-0123456789abcdef3"
)

func ssmHostLoaderIdentity() VerifiedIdentity {
	return VerifiedIdentity{AccountID: "111111111111", Partition: "aws"}
}

// ssmHostLoaderConfig returns a parsed-equivalent host inventory config for
// the named us-east-1 targets.
func ssmHostLoaderConfig(targets ...string) SSMHostInventoryConfig {
	limits := ssmTestLimits()
	limits.Targets = nil
	return SSMHostInventoryConfig{
		Configured: true,
		Limits:     limits,
		Targets:    map[string][]string{"us-east-1": targets},
	}
}

// ssmHostDenials unwraps the optional-denial carrier a degraded poll returns
// beside its surviving records.
func ssmHostDenials(t *testing.T, err error) []optionalDenial {
	t.Helper()
	var denied *optionalReadDenied
	if !errors.As(err, &denied) {
		t.Fatalf("error = %v, want an optional-denial carrier", err)
	}
	return denied.denials
}

func ssmHostDenialByEffect(denials []optionalDenial, effect string) (optionalDenial, bool) {
	for _, denial := range denials {
		if denial.effect == effect {
			return denial, true
		}
	}
	return optionalDenial{}, false
}

// TestHomeSSMHostInventoryManagedNode proves the managed-node row's typed
// home: one typed-only record per admitted host carrying its complete
// application capture and its DescribeInstanceInformation platform evidence.
func TestHomeSSMHostInventoryManagedNode(t *testing.T) {
	t.Parallel()

	now := ssmPollNow()
	capture := now.Add(-2 * time.Minute).Format(time.RFC3339)
	api := &fakeSSMInventoryAPI{
		instances: map[string]ssmtypes.InstanceInformation{
			ssmHostA: ssmFakeInstance(ssmHostA),
			ssmHostB: ssmFakeInstance(ssmHostB),
		},
		streams: map[string]*fakeInventoryStream{
			ssmHostA: {capture: capture, schema: "1.0", pages: ssmFakePages("a", 120, capture)},
			ssmHostB: {capture: capture, schema: "1.0", pages: ssmFakePages("b", 7, capture)},
		},
	}
	records, err := listSSMHostInventoryWithAPI(context.Background(), api, ssmHostLoaderIdentity(), "us-east-1", ssmHostLoaderConfig(ssmHostA, ssmHostB), now)
	if err != nil {
		t.Fatalf("listSSMHostInventoryWithAPI() error = %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("records = %d, want one per admitted host", len(records))
	}
	wantRows := map[string]int{ssmHostA: 120, ssmHostB: 7}
	for _, row := range records {
		if !row.TypedOnly {
			t.Fatalf("record %q must be typed-only", row.ID)
		}
		if row.Detail != "service=ssm_host_inventory region=us-east-1 kind=managed-node" {
			t.Fatalf("record detail = %q", row.Detail)
		}
		if len(row.SSMHostPlatforms) != 1 {
			t.Fatalf("record %q platforms = %d, want 1", row.ID, len(row.SSMHostPlatforms))
		}
		platform := row.SSMHostPlatforms[0]
		if len(row.SSMHostApplications) != wantRows[platform.InstanceID] {
			t.Fatalf("host %s rows = %d, want %d", platform.InstanceID, len(row.SSMHostApplications), wantRows[platform.InstanceID])
		}
		// DescribeInstanceInformation evidence carries the poll observation
		// time and never an inventory capture time (#9302, #9556).
		if platform.SourceType != collector.SSMHostPlatformSourceDescribeInstanceInformation {
			t.Fatalf("platform source type = %q", platform.SourceType)
		}
		if platform.CaptureTime != nil {
			t.Fatalf("platform capture time = %q, want none for DescribeInstanceInformation evidence", *platform.CaptureTime)
		}
		if platform.ObservationTime != now.Format(time.RFC3339) {
			t.Fatalf("platform observation time = %q, want the poll time %q", platform.ObservationTime, now.Format(time.RFC3339))
		}
		if platform.AccountID != "111111111111" || platform.Partition != "aws" || platform.Region != "us-east-1" {
			t.Fatalf("platform host tuple = %+v", platform)
		}
		for _, app := range row.SSMHostApplications {
			if app.InstanceID != platform.InstanceID || app.CaptureTime != capture || app.SourceType != collector.SSMHostInventoryTypeApplication {
				t.Fatalf("application observation = %+v", app)
			}
		}
	}
	// Discovery is one filtered read; 120 rows page as 50+50+20 and 7 rows
	// as one page.
	if api.describeCalls != 1 || api.listCalls != 4 {
		t.Fatalf("API calls = %d describe, %d list; want 1 and 4", api.describeCalls, api.listCalls)
	}
}

// TestListSSMHostInventoryDegradesDeniedHost proves a per-host
// ListInventoryEntries denial keeps the healthy host's facts and surfaces
// one aggregate permission-denied warning, never an error and never an
// empty host.
func TestListSSMHostInventoryDegradesDeniedHost(t *testing.T) {
	t.Parallel()

	now := ssmPollNow()
	capture := now.Add(-2 * time.Minute).Format(time.RFC3339)
	api := &fakeSSMInventoryAPI{
		instances: map[string]ssmtypes.InstanceInformation{
			ssmHostA: ssmFakeInstance(ssmHostA),
			ssmHostB: ssmFakeInstance(ssmHostB),
		},
		streams: map[string]*fakeInventoryStream{
			ssmHostA: {capture: capture, schema: "1.0", pages: ssmFakePages("a", 3, capture)},
			ssmHostB: {capture: capture, schema: "1.0", pages: ssmFakePages("b", 3, capture)},
		},
		denyList: map[string]bool{ssmHostB: true},
	}
	records, err := listSSMHostInventoryWithAPI(context.Background(), api, ssmHostLoaderIdentity(), "us-east-1", ssmHostLoaderConfig(ssmHostA, ssmHostB), now)
	if len(records) != 1 || records[0].SSMHostPlatforms[0].InstanceID != ssmHostA {
		t.Fatalf("records = %+v, want only the healthy host", records)
	}
	denials := ssmHostDenials(t, err)
	if len(denials) != 1 {
		t.Fatalf("denials = %+v, want one aggregate warning", denials)
	}
	denial := denials[0]
	if denial.warningKind != awsv1.WarningKindPermissionDenied || denial.errorClass != awsv1.ErrorClassAccessDenied {
		t.Fatalf("denial taxonomy = %q/%q", denial.warningKind, denial.errorClass)
	}
	if denial.operation != "ListInventoryEntries" || denial.effect != "ssm-host-inventory-denied" || denial.resource != "region:us-east-1" {
		t.Fatalf("denial identity = %+v", denial)
	}
	if denial.attributes["host_count"] != 1 || denial.attributes["outcome"] != "denied" {
		t.Fatalf("denial attributes = %+v", denial.attributes)
	}
	if strings.Contains(optionalDenialMessage(denial), ssmHostB) {
		t.Fatalf("warning message names an instance: %q", optionalDenialMessage(denial))
	}
}

// TestListSSMHostInventoryDegradesDeniedDiscovery proves an
// AccessDeniedException on DescribeInstanceInformation is a warning for the
// polled hosts, not a claim failure: nothing supersedes and no inventory
// page is read.
func TestListSSMHostInventoryDegradesDeniedDiscovery(t *testing.T) {
	t.Parallel()

	api := &fakeSSMInventoryAPI{denyDII: true}
	records, err := listSSMHostInventoryWithAPI(context.Background(), api, ssmHostLoaderIdentity(), "us-east-1", ssmHostLoaderConfig(ssmHostA, ssmHostB), ssmPollNow())
	if len(records) != 0 {
		t.Fatalf("records = %+v, want none", records)
	}
	denials := ssmHostDenials(t, err)
	if len(denials) != 1 {
		t.Fatalf("denials = %+v, want one aggregate warning", denials)
	}
	denial := denials[0]
	if denial.operation != "DescribeInstanceInformation" || denial.effect != "ssm-host-inventory-denied" {
		t.Fatalf("denial identity = %+v", denial)
	}
	if denial.warningKind != awsv1.WarningKindPermissionDenied || denial.attributes["host_count"] != 2 {
		t.Fatalf("denial = %+v", denial)
	}
	if api.listCalls != 0 {
		t.Fatalf("inventory reads after a denied discovery = %d, want 0", api.listCalls)
	}
}

// TestListSSMHostInventoryFailsOnThrottledDiscovery proves a non-denial
// discovery failure stays an ordinary loader failure with its class intact,
// so the end-of-pass throttle retry re-reads the service.
func TestListSSMHostInventoryFailsOnThrottledDiscovery(t *testing.T) {
	t.Parallel()

	throttle := &smithy.GenericAPIError{Code: "ThrottlingException", Message: "rate exceeded", Fault: smithy.FaultServer}
	api := &fakeSSMInventoryAPI{discoveryErr: throttle}
	records, err := listSSMHostInventoryWithAPI(context.Background(), api, ssmHostLoaderIdentity(), "us-east-1", ssmHostLoaderConfig(ssmHostA), ssmPollNow())
	if err == nil || len(records) != 0 {
		t.Fatalf("records = %+v, err = %v; want an ordinary failure", records, err)
	}
	var denied *optionalReadDenied
	if errors.As(err, &denied) {
		t.Fatalf("throttled discovery must not degrade to an optional denial: %v", err)
	}
	if !errors.Is(err, throttle) || !isThrottledFailure(err) {
		t.Fatalf("error = %v, want the wrapped throttle", err)
	}
}

// TestListSSMHostInventoryWarnsPerVerdictClass proves each non-admitted
// verdict class gets its own aggregate warning with the reviewed taxonomy:
// excluded hosts and missing or stale captures are service_skipped, and an
// interrupted read is loader_failed, none of them carrying the
// carry-forward "loader-failed" effect.
func TestListSSMHostInventoryWarnsPerVerdictClass(t *testing.T) {
	t.Parallel()

	now := ssmPollNow()
	fresh := now.Add(-2 * time.Minute).Format(time.RFC3339)
	stale := now.Add(-72 * time.Hour).Format(time.RFC3339)
	offline := ssmFakeInstance(ssmHostB)
	offline.PingStatus = ssmtypes.PingStatusConnectionLost
	api := &fakeSSMInventoryAPI{
		instances: map[string]ssmtypes.InstanceInformation{
			ssmHostA: ssmFakeInstance(ssmHostA),
			ssmHostB: offline,
			ssmHostC: ssmFakeInstance(ssmHostC),
			ssmHostD: ssmFakeInstance(ssmHostD),
		},
		streams: map[string]*fakeInventoryStream{
			ssmHostA: {capture: stale, schema: "1.0", pages: ssmFakePages("a", 3, stale)},
			ssmHostD: {capture: fresh, schema: "1.0", pages: ssmFakePages("d", 3, fresh)},
		},
		listErr: map[string]error{ssmHostD: errors.New("connection reset by peer")},
	}
	// ssmHostC is managed and online but has no dated capture (no inventory
	// association); "i-0123456789abcdef9" is not SSM-managed at all.
	unmanaged := "i-0123456789abcdef9"
	records, err := listSSMHostInventoryWithAPI(context.Background(), api, ssmHostLoaderIdentity(), "us-east-1",
		ssmHostLoaderConfig(ssmHostA, ssmHostB, ssmHostC, ssmHostD, unmanaged), now)
	if len(records) != 0 {
		t.Fatalf("records = %+v, want none admitted", records)
	}
	denials := ssmHostDenials(t, err)
	want := map[string]struct {
		kind, class, operation, outcome string
	}{
		"ssm-host-inventory-stale":           {awsv1.WarningKindServiceSkipped, awsv1.ErrorClassNotFound, "ListInventoryEntries", "stale"},
		"ssm-host-inventory-offline":         {awsv1.WarningKindServiceSkipped, awsv1.ErrorClassNotFound, "DescribeInstanceInformation", "excluded"},
		"ssm-host-inventory-capture-missing": {awsv1.WarningKindServiceSkipped, awsv1.ErrorClassNotFound, "ListInventoryEntries", "partial"},
		"ssm-host-inventory-no-pages":        {awsv1.WarningKindLoaderFailed, awsv1.ErrorClassLoaderError, "ListInventoryEntries", "partial"},
		"ssm-host-inventory-unmanaged":       {awsv1.WarningKindServiceSkipped, awsv1.ErrorClassNotFound, "DescribeInstanceInformation", "excluded"},
	}
	if len(denials) != len(want) {
		t.Fatalf("denials = %+v, want %d verdict classes", denials, len(want))
	}
	for effect, expect := range want {
		denial, ok := ssmHostDenialByEffect(denials, effect)
		if !ok {
			t.Fatalf("no warning with effect %q in %+v", effect, denials)
		}
		if denial.warningKind != expect.kind || denial.errorClass != expect.class || denial.operation != expect.operation {
			t.Fatalf("%s taxonomy = %q/%q via %q, want %+v", effect, denial.warningKind, denial.errorClass, denial.operation, expect)
		}
		if denial.attributes["outcome"] != expect.outcome || denial.attributes["host_count"] != 1 {
			t.Fatalf("%s attributes = %+v", effect, denial.attributes)
		}
		if denial.effect == "loader-failed" {
			t.Fatalf("%s must not carry the carry-forward effect", effect)
		}
		message := optionalDenialMessage(denial)
		for _, id := range []string{ssmHostA, ssmHostB, ssmHostC, ssmHostD, unmanaged} {
			if strings.Contains(message, id) {
				t.Fatalf("warning message names an instance: %q", message)
			}
		}
	}
}

// TestSSMHostReasonWarningsCoverEveryVerdictReason keeps the reason table
// closed: every non-success assessment reason maps to a distinct effect.
func TestSSMHostReasonWarningsCoverEveryVerdictReason(t *testing.T) {
	t.Parallel()

	reasons := []string{
		ssmCaptureReasonTruncated, ssmCaptureReasonTokenRepeat, ssmCaptureReasonTokenChain,
		ssmCaptureReasonIncoherent, ssmCaptureReasonMissing, ssmCaptureReasonNoPages,
		ssmCaptureReasonEntries, ssmCaptureReasonPages, ssmCaptureReasonEntryBytes,
		ssmCaptureReasonPageBytes, ssmCaptureReasonStale, ssmCaptureReasonDenied,
		ssmCaptureReasonSourceNotAllowlisted, ssmCaptureReasonUnmanaged,
		ssmCaptureReasonNonEC2, ssmCaptureReasonOffline, ssmCaptureReasonDeferred,
	}
	effects := map[string]string{}
	for _, reason := range reasons {
		warning, ok := ssmHostReasonWarnings[reason]
		if !ok || warning.effect == "" || warning.kind == "" || warning.class == "" {
			t.Fatalf("reason %q has no reviewed warning: %+v", reason, warning)
		}
		if prev, dup := effects[warning.effect]; dup {
			t.Fatalf("reasons %q and %q share effect %q", prev, reason, warning.effect)
		}
		effects[warning.effect] = reason
	}
	if len(ssmHostReasonWarnings) != len(reasons) {
		t.Fatalf("reason table has %d entries, want %d", len(ssmHostReasonWarnings), len(reasons))
	}
}

// TestListSSMHostInventorySkipsRegionWithoutTargets proves a region with no
// configured targets makes no AWS call: there is no unlimited default.
func TestListSSMHostInventorySkipsRegionWithoutTargets(t *testing.T) {
	t.Parallel()

	api := &fakeSSMInventoryAPI{instances: map[string]ssmtypes.InstanceInformation{ssmHostA: ssmFakeInstance(ssmHostA)}}
	records, err := listSSMHostInventoryWithAPI(context.Background(), api, ssmHostLoaderIdentity(), "us-west-2", ssmHostLoaderConfig(ssmHostA), ssmPollNow())
	if err != nil || len(records) != 0 {
		t.Fatalf("records = %+v, err = %v; want nothing for a region without targets", records, err)
	}
	if api.describeCalls != 0 || api.listCalls != 0 {
		t.Fatalf("API calls = %d describe, %d list; want none", api.describeCalls, api.listCalls)
	}
}

// TestListSSMHostInventoryFailsClosedUnconfigured proves the registry entry
// refuses to run without the explicit activation block.
func TestListSSMHostInventoryFailsClosedUnconfigured(t *testing.T) {
	t.Parallel()

	if _, err := listSSMHostInventory(context.Background(), aws.Config{Region: "us-east-1"}, ssmHostLoaderIdentity()); err == nil {
		t.Fatal("unconfigured ssm_host_inventory loader error = nil, want fail closed")
	}
	if _, err := listSSMHostInventoryWithAPI(context.Background(), &fakeSSMInventoryAPI{}, ssmHostLoaderIdentity(), "us-east-1", SSMHostInventoryConfig{}, ssmPollNow()); err == nil {
		t.Fatal("unconfigured host inventory config error = nil, want fail closed")
	}
}

// TestListSSMHostInventoryLogsAggregatesOnly proves the operator signal: one
// structured poll record with counts and the outcome, and no instance
// identifier or inventory row content.
func TestListSSMHostInventoryLogsAggregatesOnly(t *testing.T) {
	t.Parallel()

	now := ssmPollNow()
	capture := now.Add(-2 * time.Minute).Format(time.RFC3339)
	api := &fakeSSMInventoryAPI{
		instances: map[string]ssmtypes.InstanceInformation{ssmHostA: ssmFakeInstance(ssmHostA)},
		streams: map[string]*fakeInventoryStream{
			ssmHostA: {capture: capture, schema: "1.0", pages: ssmFakePages("a", 3, capture)},
		},
	}
	var logged bytes.Buffer
	ctx := contextWithLogger(context.Background(), slog.New(slog.NewJSONHandler(&logged, nil)))
	if _, err := listSSMHostInventoryWithAPI(ctx, api, ssmHostLoaderIdentity(), "us-east-1", ssmHostLoaderConfig(ssmHostA, ssmHostB), now); err == nil {
		t.Fatal("want the unmanaged target's warning carrier")
	}
	text := logged.String()
	for _, want := range []string{`"msg":"ssm host inventory poll"`, `"account_id":"111111111111"`, `"region":"us-east-1"`, `"targets":2`, `"successful_hosts":1`, `"excluded":1`, `"entries":3`, `"outcome":"successful"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("poll log %s missing %s", text, want)
		}
	}
	for _, leaked := range []string{ssmHostA, ssmHostB, "example-agent", "ExampleLinux"} {
		if strings.Contains(text, leaked) {
			t.Fatalf("poll log leaks %q: %s", leaked, text)
		}
	}
}

// TestCollectReportKeepsOtherServicesWhenSSMHostInventoryDegrades proves the
// isolation the pipeline promises: a denied host inventory read leaves the
// ssm parameter evidence intact and the claim partial with a typed warning.
func TestCollectReportKeepsOtherServicesWhenSSMHostInventoryDegrades(t *testing.T) {
	t.Parallel()

	const accountID = "111111111111"
	hostCfg := ssmHostLoaderConfig(ssmHostA)
	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return aws.Config{Region: "us-east-1"}, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: accountID, Partition: "aws"}, nil
		},
		Now: ssmPollNow,
		Loaders: map[string]Loader{
			"ssm": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				row := record("arn:aws:ssm:us-east-1:111111111111:parameter/app/key", "ssm", "us-east-1", "/app/key", "parameter")
				row.Resource = &collector.LiveResource{
					Region: "us-east-1", ServiceKind: "ssm", ResourceType: awsv1.ResourceTypeSSMParameter,
					ResourceID: row.ID, ARN: row.ID, Name: "/app/key",
				}
				return []collector.Record{row}, nil
			},
			"ssm_host_inventory": func(ctx context.Context, _ aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
				return listSSMHostInventoryWithAPI(ctx, &fakeSSMInventoryAPI{denyDII: true}, identity, "us-east-1", hostCfg, ssmPollNow())
			},
		},
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID: accountID, Regions: []string{"us-east-1"},
		Services: []string{"ssm", "ssm_host_inventory"}, Limits: collector.DefaultResourceUse(),
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	if len(outcome.Resources) != 1 || outcome.Resources[0].ResourceType != awsv1.ResourceTypeSSMParameter {
		t.Fatalf("resources = %+v, want the ssm parameter kept", outcome.Resources)
	}
	if len(outcome.SSMHostApplications) != 0 || len(outcome.SSMHostPlatforms) != 0 {
		t.Fatalf("a denied poll must emit no host observations: %d apps, %d platforms", len(outcome.SSMHostApplications), len(outcome.SSMHostPlatforms))
	}
	if len(outcome.WarningObservations) != 1 {
		t.Fatalf("warnings = %+v, want one", outcome.WarningObservations)
	}
	warning := outcome.WarningObservations[0]
	if warning.Boundary.ServiceKind != "ssm_host_inventory" || warning.WarningKind != awsv1.WarningKindPermissionDenied {
		t.Fatalf("warning = %+v", warning)
	}
	result := appendOutcomeToSDKResult(t, accountID, outcome)
	kinds := map[string]int{}
	for _, fact := range result.Facts {
		kinds[fact.Kind]++
	}
	if kinds[collector.AWSKindResource] != 1 || kinds[collector.AWSKindWarning] != 1 {
		t.Fatalf("fact kinds = %v, want the parameter resource and one aws_warning", kinds)
	}
	if kinds[collector.AWSKindSSMHostApplication] != 0 || kinds[collector.AWSKindSSMHostPlatform] != 0 {
		t.Fatalf("fact kinds = %v, want no host inventory facts", kinds)
	}
}

// TestCollectReportSSMHostInventoryOnlyCountsAsRead proves a claim that
// selects only ssm_host_inventory and admits a host is a real read, not an
// empty claim.
func TestCollectReportSSMHostInventoryOnlyCountsAsRead(t *testing.T) {
	t.Parallel()

	now := ssmPollNow()
	capture := now.Add(-2 * time.Minute).Format(time.RFC3339)
	api := &fakeSSMInventoryAPI{
		instances: map[string]ssmtypes.InstanceInformation{ssmHostA: ssmFakeInstance(ssmHostA)},
		streams: map[string]*fakeInventoryStream{
			ssmHostA: {capture: capture, schema: "1.0", pages: ssmFakePages("a", 3, capture)},
		},
	}
	outcome, result := collectSingleServiceOutcome(t, "ssm_host_inventory", "us-east-1", aws.Config{Region: "us-east-1"},
		func(ctx context.Context, _ aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
			return listSSMHostInventoryWithAPI(ctx, api, identity, "us-east-1", ssmHostLoaderConfig(ssmHostA), now)
		})
	if outcome.readNothing() {
		t.Fatal("an admitted host must count as read evidence")
	}
	if len(outcome.SSMHostApplications) != 3 || len(outcome.SSMHostPlatforms) != 1 {
		t.Fatalf("observations = %d apps, %d platforms; want 3 and 1", len(outcome.SSMHostApplications), len(outcome.SSMHostPlatforms))
	}
	if len(outcome.Report.Records) != 0 {
		t.Fatalf("typed-only rows leaked into the transitional report: %+v", outcome.Report.Records)
	}
	kinds := map[string]int{}
	for _, fact := range result.Facts {
		kinds[fact.Kind]++
	}
	if kinds[collector.AWSKindSSMHostApplication] != 3 || kinds[collector.AWSKindSSMHostPlatform] != 1 {
		t.Fatalf("fact kinds = %v, want 3 applications and 1 platform", kinds)
	}
}
