// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// Loader lists one service's resources in one region as report records. It
// receives the region-scoped AWS config and verified caller identity; fakes replace
// the registry entry in tests so collection proves out without a network.
type Loader func(ctx context.Context, cfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error)

// VerifiedIdentity is the account and AWS partition returned by STS for the
// credentials used to read a claim. The partition comes from the caller ARN.
type VerifiedIdentity struct {
	AccountID string
	Partition string
}

// Collector runs one live claim. The zero value is usable: it loads ambient
// AWS config per region and calls the production service loaders, so tests
// drive fakes through LoadConfig and Loaders without touching a network.
type Collector struct {
	// LoadConfig resolves region-scoped AWS config; nil selects the ambient
	// production chain (IRSA, ECS/EKS role, instance profile, environment).
	LoadConfig func(ctx context.Context, region string) (aws.Config, error)
	// VerifyIdentity resolves the active credentials account and partition; nil calls STS.
	VerifyIdentity func(ctx context.Context, cfg aws.Config) (VerifiedIdentity, error)
	// Loaders overrides the production service registry; nil selects it.
	Loaders map[string]Loader
	// AssumeRole exchanges ambient credentials for the scope role when
	// Config carries one; nil fails closed on such scopes. Production wires
	// AssumeScopeRole (STS AssumeRole with the scope external ID).
	AssumeRole func(ctx context.Context, base aws.Config, roleARN, externalID string) (aws.Config, error)
	// Now supplies the report and finding-window timestamps; nil selects
	// time.Now. The claim budget always uses the real clock.
	Now func() time.Time
	// Backoff overrides the SDK's jittered exponential backoff between
	// attempts; nil selects it, capped at Config.Retry's max backoff. Tests
	// inject a zero-delay backoff so retries run without real sleeps.
	Backoff retry.BackoffDelayer
	// LookupGetenv reads ESHU_AWS_CLOUDTRAIL_LOOKUP_ENABLED; nil uses os.Getenv.
	LookupGetenv func(string) string
	// CloudTrailLookupFactory builds the LookupEvents client for one
	// (account, region); nil builds the real SDK adapter paced by the
	// process-shared limiter registry.
	CloudTrailLookupFactory func(ctx context.Context, cfg aws.Config, accountID, region string) ActivityLookupClient
	// Logger receives the end-of-pass retry and claim-budget signals and one
	// record per service-region for the foreign-account findings skipped; nil
	// discards records so no plain-text default output can leak.
	Logger *slog.Logger
}

// Outcome is one live collection pass: the report built from every service
// that answered, plus one warning per service-region pair that failed. A
// non-nil error means nothing was readable and the claim must fail instead
// of emitting an empty report that would retire stale evidence.
type Outcome struct {
	Report              collector.Report
	Warnings            []string
	WarningObservations []collector.WarningObservation
	// ServiceAttempts carries one attempt outcome per attempted
	// service-region pair (service_attempt.go), including clean empty
	// reads that produced no other facts.
	ServiceAttempts []collector.ServiceAttemptObservation
	// Resources are typed observations retained from successful AWS reads.
	Resources       []collector.ResourceObservation
	Relationships   []collector.RelationshipObservation
	ImageReferences []collector.ImageReferenceObservation
	S3Postures      []collector.S3BucketPostureObservation
	// S3Grants carries one bounded external-principal grant per bucket-policy
	// Allow statement; ResourcePolicyPermissions carries one normalized
	// statement per bucket-policy statement.
	S3Grants                  []collector.S3ExternalPrincipalGrantObservation
	ResourcePolicyPermissions []collector.ResourcePolicyPermissionObservation
	// iamOutcome carries the IAM permission and posture observations
	// (IAMPermissions, IAMPrincipals, IAMTrustPolicies; see iam_posture.go).
	iamOutcome
	// SGPostures carries one aws_security_group_rule posture per
	// DescribeSecurityGroupRules row; EC2Postures carries one
	// ec2_instance_posture per DescribeInstances row; RDSPostures carries
	// one rds_instance_posture per DescribeDBInstances or
	// DescribeDBClusters row.
	SGPostures  []collector.SecurityGroupRuleObservation
	EC2Postures []collector.EC2InstancePostureObservation
	RDSPostures []collector.RDSPostureObservation
	// DNSRecords carries one aws_dns_record observation per supported
	// ListResourceRecordSets row; the live Route 53 reader filters the
	// rows the in-tree scanner skips (NS, SOA, MX, TXT, SRV).
	DNSRecords []collector.DNSRecordObservation
	// SecurityFindings carries sanitized, bounded cloud_security_finding
	// observations from live security finding readers (such as GuardDuty).
	SecurityFindings []collector.SecurityFindingObservation
	// VulnerabilityPostures carries per-resource vulnerability scan coverage
	// and severity/remediation rollups (such as Inspector v2).
	VulnerabilityPostures   []collector.VulnerabilityPostureObservation
	TrustedAdvisorChecks    []collector.TrustedAdvisorCheckObservation
	TrustedAdvisorResources []collector.TrustedAdvisorResourceObservation
	// SSMHostApplications carries the allowlisted AWS:Application rows of
	// every complete dated capture the ssm_host_inventory reader admitted;
	// SSMHostPlatforms carries the DescribeInstanceInformation platform
	// observation for each of those hosts. A denied, partial, stale, or
	// excluded host contributes nothing here and one aggregate warning.
	// CloudTrailActivitySummaries carries bounded finding-anchored summaries.
	CloudTrailActivitySummaries []collector.CloudTrailActivitySummaryObservation
	SSMHostApplications         []collector.SSMHostApplicationObservation
	SSMHostPlatforms            []collector.SSMHostPlatformObservation
	// SkippedForeignAccount counts security findings, vulnerability
	// postures, and SSM host observations the fan-out rejected because their
	// account differs from the claim account. Every loader filters foreign
	// accounts first (findings by their resolved account, Inspector v2
	// postures by their resource account, SSM host observations by the
	// STS-verified account), so a non-zero count means a loader let one
	// through.
	SkippedForeignAccount int
	// SkippedForeignFindings and SkippedForeignPostures count what the
	// GuardDuty, Security Hub, and Inspector v2 loaders dropped because the
	// finding or its resource belongs to another account, as a delegated
	// administrator reads member accounts. They sum the read whose result was
	// recorded for each service-region: a throttled read that the end-of-pass
	// retry re-reads is counted once, from the retry.
	SkippedForeignFindings int
	SkippedForeignPostures int
	// Delegated-admin counters (zero when the opt-in is off), summed
	// per recorded service-region like the skip counts above.
	AdmittedMemberFindings       int
	AdmittedMemberAccounts       int
	DroppedMemberFindingsCap     int
	DroppedExcessAccountFindings int
	// sdkRetries records the retried AWS SDK attempts observed during the claim,
	// grouped by normalized service, region, and bounded error class.
	sdkRetries []SDKRetryCount
	// postureTails queues the posture reads left for the end of the claim, and
	// postureRegions locates their rows in VulnerabilityPostures.
	// postureWarnings counts what those reads added to WarningObservations (their
	// denials and truncations), and postureWarningLines what they added to
	// Warnings.
	postureTails        []postureTail
	postureRegions      []postureRegion
	postureWarnings     int
	postureWarningLines int
	// postureCycle is the posture cycle run of this claim, set by the
	// cycle tail driver and consumed after bounding (finishPostureCycle).
	postureCycle *postureCycleRun
	// disabledPostureRegions holds regions whose bounded Inspector v2
	// read proved the service cleanly disabled, so the posture cycle
	// steps past their shards as done instead of wedging.
	disabledPostureRegions map[string]struct{}
	// claimRegions is the canonical (sorted, deduplicated) region list of
	// the claim that produced this outcome, stamped as claim_regions on
	// every loader_failed warning (claim_regions.go).
	claimRegions []string
	// delegatedAdmin is the claim's delegated-admin opt-in, consulted
	// by the fan-out guard; zero (off) outside CollectReport.
	delegatedAdmin DelegatedAdminFindingsConfig
}

func (c Collector) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

// loadRegionConfig resolves one region's config with the effective retry
// policy installed. The injected LoadConfig seam returns a finished config
// and the policy is applied on top; the ambient path loads twice so the
// credential-resolution STS clients retry under the same policy.
func (c Collector) loadRegionConfig(ctx context.Context, config Config, region string) (aws.Config, retrySettings, error) {
	if c.LoadConfig == nil {
		return loadAmbientRetryConfig(ctx, region, config.Retry, c.Backoff)
	}
	cfg, err := c.LoadConfig(ctx, region)
	if err != nil {
		return aws.Config{}, retrySettings{}, err
	}
	cfg, settings, err := applyRetryWithContext(ctx, cfg, region, config.Retry, c.Backoff)
	if err != nil {
		return aws.Config{}, retrySettings{}, fmt.Errorf("retry settings: %w", err)
	}
	return cfg, settings, nil
}

func (c Collector) loaders() map[string]Loader {
	if c.Loaders != nil {
		return c.Loaders
	}
	return loaders
}

// CollectReport lists every configured service in every configured region.
// Services fail independently: a failed pair contributes a warning and the
// pass keeps going, so one denied API never wipes the evidence the other
// services returned. When every pair fails the report would be an empty
// success that retires good evidence, so CollectReport errors instead.
//
// ctx carries the collection deadline. Pairs are attempted in the claim's
// rotated start order (collect_rotation.go) so a spent budget does not
// skip the same late pairs on consecutive claims. Throttled pairs get one
// more read at the end of their region's pass while the budget allows
// (collect_retry.go), and once ctx expires the remaining pairs degrade to
// warnings instead of failing the claim. Vulnerability posture is read
// after all of that, so it
// spends only the time nothing else needs (inspector2_posture_tail.go); a
// canceled ctx during that read fails the claim.
func (c Collector) CollectReport(ctx context.Context, config Config) (Outcome, error) {
	getenv := c.LookupGetenv
	if getenv == nil {
		getenv = os.Getenv
	}
	lookupEnvEnabled, err := ParseLookupEnvEnabled(getenv)
	if err != nil {
		return Outcome{}, err
	}
	retryTally := &sdkRetryTally{}
	ctx = contextWithSDKRetryTally(contextWithLogger(ctx, c.Logger), retryTally)
	defer c.logSDKRetries(ctx, config.AccountID, retryTally)
	registry := c.loaders()
	if c.Loaders == nil {
		if slices.Contains(config.Services, "ecs") {
			if config.RedactionKey.IsZero() {
				return Outcome{}, fmt.Errorf("live ecs requires ESHU_AWS_REDACTION_KEY before source acquisition")
			}
			selected := make(map[string]Loader, len(registry)+1)
			for name, load := range registry {
				selected[name] = load
			}
			key := config.RedactionKey
			selected["ecs"] = func(ctx context.Context, cfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
				return listECSWithIdentity(ctx, cfg, identity, key)
			}
			registry = selected
		}
		registry = configureGuardDutyLoader(registry, config, c.now)
		registry = configureSecurityHubLoader(registry, config, c.now)
		registry = configureInspector2Loader(registry, config, c.now)
		registry = configureTrustedAdvisorLoader(registry, config)
		registry = configureSSMHostInventoryLoader(registry, config, c.now)
	}
	outcome := newEmptyOutcome()
	outcome.delegatedAdmin = config.DelegatedAdminFindings
	outcome.claimRegions = canonicalClaimRegions(config.Regions)
	// The read order rotates for claim-budget fairness (collect_rotation.go):
	// the pairs one claim never read go first on the next claim for the
	// scope, instead of losing to the same early services every time.
	plan := c.planRotation(config)
	c.logRotation(config, plan)
	readers, ordinaryFailure, firstSkipped, skipped, cutInFlight, cutRegionOpen, err := c.collectRotatedPairs(ctx, &outcome, config, registry, plan)
	if err != nil {
		return Outcome{}, err
	}
	// The cursor is saved before the posture tail, so a posture failure
	// cannot lose where the next claim should resume. It is saved before
	// the host commits this claim's result; the work identity it carries
	// makes a retry of this same work item reuse this claim's start
	// instead of advancing past pairs no committed claim read. The one
	// exception is a claim about to fail as read-nothing because the
	// deadline cut a region open or a read in flight (no posture tail
	// can still rescue it): pinning its start would make every retry
	// re-attempt the same first pair that spent the whole budget, so
	// its cursor carries no work identity and the retry advances
	// instead. A read-nothing claim with no cut (every pair failed
	// fast, or the context was already expired) keeps the pin, so its
	// retry reuses the start.
	advancePastStart := cutInFlight && len(outcome.postureTails) == 0 && outcome.readNothingFailure(ordinaryFailure)
	c.saveRotationCursor(config, plan, firstSkipped, skipped, advancePastStart, cutRegionOpen)
	if err := c.readPostureTails(ctx, &outcome, config, readers); err != nil {
		return Outcome{}, err
	}
	if outcome.readNothingFailure(ordinaryFailure) {
		return Outcome{}, fmt.Errorf("live collection read nothing: %s", strings.Join(outcome.Warnings, "; "))
	}
	if err := c.enrichCloudTrailActivity(ctx, &outcome, config, lookupEnvEnabled); err != nil {
		return Outcome{}, err
	}
	// The posture cycle advances past payload-dropped rows, so capture
	// which rows each payload pass drops (record-budget drops do not
	// advance).
	beforePayload := postureRowKeySet(outcome.VulnerabilityPostures)
	droppedPayload := outcome.boundPosturePayloadRows(config.Limits.MaxPayloadBytes, "")
	payloadDropped := postureDroppedKeys(beforePayload, outcome.VulnerabilityPostures)
	if droppedPayload > 0 {
		maxPayloadBytes := config.Limits.MaxPayloadBytes
		if maxPayloadBytes <= 0 {
			maxPayloadBytes = collector.DefaultResourceUse().MaxPayloadBytes
		}
		c.logger().Warn("posture rows dropped for the payload budget", "account_id", config.AccountID,
			"dropped_rows", droppedPayload, "max_payload_bytes", maxPayloadBytes)
	}
	if dropped := outcome.boundPostureRows(config.AccountID, config.Limits.MaxRecordsPerClaim); dropped > 0 {
		c.logger().Warn("posture rows cut to the record budget", "account_id", config.AccountID,
			"dropped_rows", dropped, "max_records_per_claim", config.Limits.MaxRecordsPerClaim)
		// RECORD_BUDGET_TRUNCATED marking can grow a kept row past the
		// payload limit; bound again so the append pass sees clean rows.
		beforeAgain := postureRowKeySet(outcome.VulnerabilityPostures)
		again := outcome.boundPosturePayloadRows(config.Limits.MaxPayloadBytes, "")
		for key := range postureDroppedKeys(beforeAgain, outcome.VulnerabilityPostures) {
			payloadDropped[key] = struct{}{}
		}
		if again > 0 {
			maxPayloadBytes := config.Limits.MaxPayloadBytes
			if maxPayloadBytes <= 0 {
				maxPayloadBytes = collector.DefaultResourceUse().MaxPayloadBytes
			}
			c.logger().Warn("posture rows dropped for the payload budget", "account_id", config.AccountID,
				"dropped_rows", again, "max_payload_bytes", maxPayloadBytes)
		}
	}
	outcome.stampLoaderFailedClaimRegions()
	outcome.sdkRetries = retryTally.snapshot()
	c.finishPostureCycle(config, &outcome, payloadDropped)
	outcome.Report.GeneratedAt = c.now()
	outcome.Report.Source = "aws-live:" + config.AccountID + "/" + strings.Join(config.Regions, ",")
	return outcome, nil
}

// optionalDenial identifies one reviewed API read whose denial leaves the
// enclosing service's other observations usable. Message overrides the
// default denial wording for non-denial degradations (cap truncation,
// unresolved images, undescribed ECS clusters); attributes carries extra
// warning attributes such as counts, never identities. WarningKind and
// errorClass override the historical permission-denied taxonomy for
// degradations that are not authorization denials; empty keeps the default
// the reviewed optional enrichments rely on.
type optionalDenial struct {
	operation, resource, effect string
	message                     string
	attributes                  map[string]any
	warningKind, errorClass     string
}

// optionalDenialWarningKind reports the warning taxonomy for one denial:
// the entry override when set, else the historical permission-denied
// default the reviewed optional enrichments rely on.
func optionalDenialWarningKind(entry optionalDenial) string {
	if kind := strings.TrimSpace(entry.warningKind); kind != "" {
		return kind
	}
	return awsv1.WarningKindPermissionDenied
}

// optionalDenialErrorClass mirrors optionalDenialWarningKind for the error
// class the typed warning fact carries.
func optionalDenialErrorClass(entry optionalDenial) string {
	if class := strings.TrimSpace(entry.errorClass); class != "" {
		return class
	}
	return awsv1.ErrorClassPermissionDenied
}

// optionalDenialMessage renders the warning message, keeping the exact
// historical denial wording unless the entry overrides it.
func optionalDenialMessage(entry optionalDenial) string {
	if strings.TrimSpace(entry.message) != "" {
		return entry.message
	}
	return entry.operation + " denied for " + entry.resource + "; " + entry.effect
}

// optionalDenialAttributes merges the entry's extra attributes over the
// operation, resource, and effect identity the warning fact requires.
func optionalDenialAttributes(entry optionalDenial) map[string]any {
	attrs := map[string]any{"operation": entry.operation, "resource": entry.resource, "effect": entry.effect}
	for key, value := range entry.attributes {
		attrs[key] = value
	}
	return attrs
}

// combineOptionalDenials merges per-operation optional denials into one
// carrier so a scan keeps every surviving record behind a single warning set.
func combineOptionalDenials(denials ...*optionalReadDenied) error {
	var merged []optionalDenial
	for _, denial := range denials {
		if denial == nil {
			continue
		}
		merged = append(merged, denial.denials...)
	}
	if len(merged) == 0 {
		return nil
	}
	return &optionalReadDenied{denials: merged}
}

// optionalReadDenied carries one or more optional denials beside surviving records.
type optionalReadDenied struct{ denials []optionalDenial }

func (e *optionalReadDenied) Error() string {
	return fmt.Sprintf("%d optional API read(s) denied", len(e.denials))
}

// resourceObservation maps one live resource row into the typed observation
// the envelope seam facts out. CollectReport and chain tests share it so the
// tested mapping is the shipped mapping.
func resourceObservation(accountID string, res *collector.LiveResource) collector.ResourceObservation {
	return collector.ResourceObservation{
		Boundary: collector.Boundary{
			AccountID: accountID, Region: res.Region,
			ServiceKind: res.ServiceKind,
		},
		ARN: res.ARN, ResourceID: res.ResourceID,
		ResourceType: res.ResourceType, Name: res.Name,
		State: res.State, Tags: res.Tags,
		Attributes:         res.Attributes,
		CorrelationAnchors: append([]string(nil), res.CorrelationAnchors...),
		SourceRecordID:     res.SourceRecordID,
	}
}

func relationshipObservation(accountID string, edge collector.LiveRelationship) collector.RelationshipObservation {
	return collector.RelationshipObservation{
		Boundary:         collector.Boundary{AccountID: accountID, Region: edge.Region, ServiceKind: edge.ServiceKind},
		RelationshipType: edge.RelationshipType, SourceResourceID: edge.SourceResourceID, SourceARN: edge.SourceARN,
		TargetResourceID: edge.TargetResourceID, TargetARN: edge.TargetARN, TargetType: edge.TargetType,
		SourceRecordID: edge.SourceRecordID, Attributes: edge.Attributes,
	}
}

var ec2ResourceTypes = map[string]string{
	"vpc":                 awsv1.ResourceTypeEC2VPC,
	"subnet":              awsv1.ResourceTypeEC2Subnet,
	"security-group":      awsv1.ResourceTypeEC2SecurityGroup,
	"security-group-rule": awsv1.ResourceTypeEC2SecurityGroupRule,
	"network-interface":   awsv1.ResourceTypeEC2NetworkInterface,
	"instance":            awsv1.ResourceTypeEC2Instance,
	"ami":                 awsv1.ResourceTypeEC2AMI,
	"volume":              awsv1.ResourceTypeEC2Volume,
}

// record builds one metadata-only report record. The ID is the resource ARN
// when the API returns one, else the stable service/region/name triple; the
// detail carries kind and region only, never values, documents, or payloads.
func record(arn, service, region, name, kind string) collector.Record {
	id := strings.TrimSpace(arn)
	if id == "" {
		id = service + "/" + region + "/" + name
	}
	result := collector.Record{
		ID:     id,
		Name:   name,
		Detail: "service=" + service + " region=" + region + " kind=" + kind,
	}
	if service == "ec2" && strings.TrimSpace(arn) != "" {
		if resourceType, ok := ec2ResourceTypes[kind]; ok {
			typedName := id
			if kind == "security-group" {
				typedName = name
			}
			result.Resource = &collector.LiveResource{
				Name:   typedName,
				Region: region, ServiceKind: service,
				ResourceType: resourceType, ResourceID: id,
			}
		}
	}
	return result
}

func firstLine(message string) string {
	if i := strings.IndexByte(message, '\n'); i >= 0 {
		return message[:i]
	}
	return message
}

// callerIdentity verifies the account and partition of the credentials used by service clients.
func callerIdentity(ctx context.Context, cfg aws.Config) (VerifiedIdentity, error) {
	output, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return VerifiedIdentity{}, err
	}
	if output == nil {
		return VerifiedIdentity{}, fmt.Errorf("STS returned no caller identity")
	}
	return identityFromCaller(aws.ToString(output.Account), aws.ToString(output.Arn))
}

func identityFromCaller(accountID, callerARN string) (VerifiedIdentity, error) {
	accountID = strings.TrimSpace(accountID)
	parts := strings.SplitN(strings.TrimSpace(callerARN), ":", 6)
	if !accountPattern.MatchString(accountID) || len(parts) != 6 || parts[0] != "arn" || parts[4] != accountID || parts[1] == "" {
		return VerifiedIdentity{}, fmt.Errorf("STS returned an invalid caller identity")
	}
	return VerifiedIdentity{AccountID: accountID, Partition: parts[1]}, nil
}
