// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// Operator-visible outcome labels for the per-class host inventory warnings.
const (
	ssmHostWarningOutcomeDenied   = "denied"
	ssmHostWarningOutcomePartial  = "partial"
	ssmHostWarningOutcomeStale    = "stale"
	ssmHostWarningOutcomeExcluded = "excluded"
)

// ssmHostReasonWarning is the reviewed aws_warning taxonomy for one closed
// verdict reason.
type ssmHostReasonWarning struct {
	// effect names the verdict class in the warning's stable identity. None
	// is "loader-failed": core's carry-forward keys on that effect, and a
	// host verdict is a real answer, never a transient loader failure.
	effect string
	// kind and class are the factschema warning kind and error class.
	kind, class string
	// operation is the API read the verdict comes from.
	operation string
}

const (
	ssmHostOperationDiscovery = "DescribeInstanceInformation"
	ssmHostOperationInventory = "ListInventoryEntries"
)

// ssmHostReasonWarnings maps every non-success verdict reason to its warning.
// The table is closed: TestSSMHostReasonWarningsCoverEveryVerdictReason fails
// when a reason is added without a reviewed entry.
//
// A denial is permission_denied. A host that is not an online SSM-managed EC2
// node, or that has no current dated capture, is service_skipped with
// not_found: AWS answered and there is no inventory to admit. A read that
// broke off or breached a ceiling is loader_failed with loader_error.
var ssmHostReasonWarnings = map[string]ssmHostReasonWarning{
	ssmCaptureReasonDenied:               {"ssm-host-inventory-denied", awsv1.WarningKindPermissionDenied, awsv1.ErrorClassAccessDenied, ssmHostOperationInventory},
	ssmCaptureReasonUnmanaged:            {"ssm-host-inventory-unmanaged", awsv1.WarningKindServiceSkipped, awsv1.ErrorClassNotFound, ssmHostOperationDiscovery},
	ssmCaptureReasonNonEC2:               {"ssm-host-inventory-non-ec2", awsv1.WarningKindServiceSkipped, awsv1.ErrorClassNotFound, ssmHostOperationDiscovery},
	ssmCaptureReasonOffline:              {"ssm-host-inventory-offline", awsv1.WarningKindServiceSkipped, awsv1.ErrorClassNotFound, ssmHostOperationDiscovery},
	ssmCaptureReasonMissing:              {"ssm-host-inventory-capture-missing", awsv1.WarningKindServiceSkipped, awsv1.ErrorClassNotFound, ssmHostOperationInventory},
	ssmCaptureReasonStale:                {"ssm-host-inventory-stale", awsv1.WarningKindServiceSkipped, awsv1.ErrorClassNotFound, ssmHostOperationInventory},
	ssmCaptureReasonNoPages:              {"ssm-host-inventory-no-pages", awsv1.WarningKindLoaderFailed, awsv1.ErrorClassLoaderError, ssmHostOperationInventory},
	ssmCaptureReasonTruncated:            {"ssm-host-inventory-truncated", awsv1.WarningKindLoaderFailed, awsv1.ErrorClassLoaderError, ssmHostOperationInventory},
	ssmCaptureReasonTokenRepeat:          {"ssm-host-inventory-token-repeat", awsv1.WarningKindLoaderFailed, awsv1.ErrorClassLoaderError, ssmHostOperationInventory},
	ssmCaptureReasonTokenChain:           {"ssm-host-inventory-token-chain", awsv1.WarningKindLoaderFailed, awsv1.ErrorClassLoaderError, ssmHostOperationInventory},
	ssmCaptureReasonIncoherent:           {"ssm-host-inventory-incoherent", awsv1.WarningKindLoaderFailed, awsv1.ErrorClassLoaderError, ssmHostOperationInventory},
	ssmCaptureReasonEntries:              {"ssm-host-inventory-entry-ceiling", awsv1.WarningKindLoaderFailed, awsv1.ErrorClassLoaderError, ssmHostOperationInventory},
	ssmCaptureReasonPages:                {"ssm-host-inventory-page-ceiling", awsv1.WarningKindLoaderFailed, awsv1.ErrorClassLoaderError, ssmHostOperationInventory},
	ssmCaptureReasonEntryBytes:           {"ssm-host-inventory-entry-bytes", awsv1.WarningKindLoaderFailed, awsv1.ErrorClassLoaderError, ssmHostOperationInventory},
	ssmCaptureReasonPageBytes:            {"ssm-host-inventory-page-bytes", awsv1.WarningKindLoaderFailed, awsv1.ErrorClassLoaderError, ssmHostOperationInventory},
	ssmCaptureReasonSourceNotAllowlisted: {"ssm-host-inventory-source-not-allowlisted", awsv1.WarningKindLoaderFailed, awsv1.ErrorClassLoaderError, ssmHostOperationInventory},
	ssmCaptureReasonDeferred:             {"ssm-host-inventory-deferred", awsv1.WarningKindLoaderFailed, awsv1.ErrorClassLoaderError, ssmHostOperationInventory},
}

// ssmHostUnclassifiedWarning covers a reason outside the closed table, which
// only a future verdict added without review could produce.
var ssmHostUnclassifiedWarning = ssmHostReasonWarning{
	"ssm-host-inventory-unclassified", awsv1.WarningKindLoaderFailed, awsv1.ErrorClassLoaderError, ssmHostOperationInventory,
}

// configureSSMHostInventoryLoader binds the ssm_host_inventory reader to the
// activation's explicit targets and limits when the service is selected.
func configureSSMHostInventoryLoader(registry map[string]Loader, cfg Config, now func() time.Time) map[string]Loader {
	hostCfg := cfg.SSMHostInventory
	return configureFindingLoader(registry, cfg.Services, ssmHostInventoryService, func(ctx context.Context, awsCfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
		return listSSMHostInventoryWithAPI(ctx, NewSSMInventoryClient(awsCfg), identity, awsCfg.Region, hostCfg, now())
	})
}

// listSSMHostInventory is the unconfigured registry entry. Host inventory
// has no default target set and no default limits, so without the activation
// block it fails closed instead of reading anything.
func listSSMHostInventory(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
	return nil, fmt.Errorf("live %s requires the %s config block (explicit targets and limits)", ssmHostInventoryService, ssmHostInventoryConfigKey)
}

// listSSMHostInventoryWithAPI runs one bounded host inventory poll for one
// region and maps it onto loader rows: one typed-only record per admitted
// host carrying its complete application capture and its platform
// observation, plus one aggregate warning per non-admitted verdict class.
//
// It makes read calls only (DescribeInstanceInformation filtered to the
// explicit targets, then ListInventoryEntries for AWS:Application per
// admitted node). A region with no configured targets makes no call.
//
// Degradation follows the accepted record: a denied discovery or a denied,
// partial, stale, or excluded host emits no observation for that host and
// surfaces as a warning beside whatever other hosts were admitted. It is
// never reported as an empty host; what the missing generation means for
// prior inventory is the reducer's supersession rule, not this reader's.
// Only a non-denial discovery failure (a throttle, for example) is an
// ordinary loader failure, which keeps its error class for the end-of-pass
// retry.
//
// The poll runs without a capture tracker. Each claim is a new generation
// whose readback is the active generation's facts, so a host with an
// unchanged capture must be re-emitted, not suppressed.
func listSSMHostInventoryWithAPI(ctx context.Context, api SSMInventoryAPI, identity VerifiedIdentity, region string, hostCfg SSMHostInventoryConfig, now time.Time) ([]collector.Record, error) {
	if !hostCfg.Configured {
		return nil, fmt.Errorf("live %s requires the %s config block (explicit targets and limits)", ssmHostInventoryService, ssmHostInventoryConfigKey)
	}
	logger := loggerFromContext(ctx).With("account_id", identity.AccountID, "service", ssmHostInventoryService, "region", region)
	limits, ok := hostCfg.limitsFor(region)
	if !ok {
		logger.Info("ssm host inventory skipped: no targets configured for region")
		return nil, nil
	}
	report, err := PollSSMHostInventory(ctx, api, identity, region, limits, nil, now)
	if err != nil {
		return nil, err
	}
	aggregates := report.Aggregates.LogFields()
	fields := make([]any, 0, 2*len(aggregates))
	for _, key := range sortedLogFieldKeys(aggregates) {
		fields = append(fields, key, aggregates[key])
	}
	logger.Info("ssm host inventory poll", fields...)

	applications := make(map[string][]collector.SSMHostApplicationObservation, len(report.Platforms))
	for _, application := range report.Applications {
		applications[application.InstanceID] = append(applications[application.InstanceID], application)
	}
	records := make([]collector.Record, 0, len(report.Platforms))
	for _, platform := range report.Platforms {
		row := record("", ssmHostInventoryService, region, platform.InstanceID, "managed-node")
		row.TypedOnly = true
		row.SSMHostPlatforms = []collector.SSMHostPlatformObservation{platform}
		row.SSMHostApplications = applications[platform.InstanceID]
		records = append(records, row)
	}
	return records, optionalReadDeniedFromSlice(ssmHostVerdictDenials(region, report))
}

// ssmHostVerdictDenials folds the per-host verdicts into one warning per
// verdict reason. Warnings carry counts and the closed static reason only:
// instance identifiers, capture times, and inventory rows never enter an
// operator-visible message through this path.
func ssmHostVerdictDenials(region string, report SSMHostPollReport) []optionalDenial {
	type group struct {
		outcome string
		hosts   int
	}
	groups := map[string]*group{}
	for _, host := range report.Hosts {
		outcome := ""
		switch host.Outcome {
		case SSMHostInventorySuccessful:
			continue
		case SSMHostInventoryDenied:
			outcome = ssmHostWarningOutcomeDenied
		case SSMHostInventoryStale:
			outcome = ssmHostWarningOutcomeStale
		case SSMHostInventoryPartial:
			outcome = ssmHostWarningOutcomePartial
		default:
			// Excluded hosts carry no outcome: not managed, not EC2, or
			// not online.
			outcome = ssmHostWarningOutcomeExcluded
		}
		entry, ok := groups[host.Reason]
		if !ok {
			entry = &group{outcome: outcome}
			groups[host.Reason] = entry
		}
		entry.hosts++
	}
	reasons := make([]string, 0, len(groups))
	for reason := range groups {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	denials := make([]optionalDenial, 0, len(reasons))
	for _, reason := range reasons {
		entry := groups[reason]
		warning, known := ssmHostReasonWarnings[reason]
		if !known {
			warning = ssmHostUnclassifiedWarning
		}
		operation := warning.operation
		if reason == ssmCaptureReasonDenied && report.DiscoveryDenied {
			operation = ssmHostOperationDiscovery
		}
		denials = append(denials, optionalDenial{
			operation: operation,
			resource:  "region:" + region,
			effect:    warning.effect,
			message: fmt.Sprintf("SSM host inventory not admitted for %d configured host(s) in %s: %s; no inventory emitted for them",
				entry.hosts, region, reason),
			attributes: map[string]any{
				"outcome":    entry.outcome,
				"reason":     reason,
				"host_count": entry.hosts,
			},
			warningKind: warning.kind,
			errorClass:  warning.class,
		})
	}
	return denials
}

func sortedLogFieldKeys(fields map[string]any) []string {
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// appendRecordSSMHostObservations fans one loader row's host inventory
// observations into the Outcome under the claim account. An observation
// whose own account differs from the claim account is skipped and counted,
// never re-attributed; the reader stamps the STS-verified account, so a
// non-zero count means a loader let a foreign host through.
func (o *Outcome) appendRecordSSMHostObservations(item collector.Record, accountID string) (skipped int) {
	for _, application := range item.SSMHostApplications {
		if application.AccountID != accountID {
			skipped++
			continue
		}
		application.Boundary.AccountID = accountID
		o.SSMHostApplications = append(o.SSMHostApplications, application)
	}
	for _, platform := range item.SSMHostPlatforms {
		if platform.AccountID != accountID {
			skipped++
			continue
		}
		platform.Boundary.AccountID = accountID
		o.SSMHostPlatforms = append(o.SSMHostPlatforms, platform)
	}
	return skipped
}
