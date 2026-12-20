// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package live implements the config-driven live AWS read path for the
// standalone collector. The SDK stdio entry point serves two modes: a local
// file mode (config source.input, kept for fixtures and offline proof) and
// the live mode built here, where the host activation config names a target
// account, region and service allowlists, and limits, and this package lists
// live AWS resources into a collector.Report the existing collector.Collect
// turns into SDK facts.
//
// Authentication is the ambient AWS chain only (IRSA web identity, ECS/EKS
// role, instance profile, environment): this package never accepts static
// credentials, credential keys, or secret values, and every emitted record
// carries control-plane metadata only, mirroring the in-tree scanner
// contracts. Secret values, policy documents, message bodies, and parameter
// values are never read. A scope may opt in to cross-account reads with an
// assume_role block (STS AssumeRole of a role pinned to the scope account);
// the session credentials live only in memory for the claim.
//
// AWS calls retry through the SDK adaptive retryer (retry.go): 10 attempts and
// a 20s backoff cap by default, tunable with retry.max_attempts and
// retry.max_backoff_seconds, with AWS_MAX_ATTEMPTS and AWS_RETRY_MODE honored
// when config omits them. The ambient loader loads the AWS config twice
// (awsconfig.go) so the IRSA and shared-config STS clients retry under the
// same policy and carry the per-attempt retry observer middleware
// (retry_signal.go) installed through aws.Config.APIOptions without replacing
// the SDK's *awshttp.BuildableClient. Every retried SDK attempt (recovered or
// exhausted) is counted by normalized service (with non-service container
// credential and IMDS endpoint stacks labeled credential_endpoint), region, and
// bounded error_class (closed_connection, throttled, timeout, transient_5xx,
// clock_skew, network_error, other), surfaced via Outcome.SDKRetries(), logged
// as one "aws sdk retries" record per non-zero bucket at claim exit, and
// tallied as sdk_retries on every "service read" and "posture read" line (0
// when no service retries occurred). A service that still throttles is re-read once at the
// end of its region's pass when the claim budget allows, and a spent budget
// degrades the claim to a partial result instead of failing it.
//
// The service-region read order rotates for claim-budget fairness
// (collect_rotation.go): a claim records the first pair it never read for
// budget in a resume cursor in the satellite-local state directory the
// command boundary passes (the snapshot directory), keyed by claim scope,
// instance, account, and allowlists, and the next claim for that scope
// starts at that pair. The cursor also carries the writing work item's
// identity and start pair, so a retry of the same work item reuses that
// start instead of advancing past pairs whose result never committed.
// Without a surviving cursor the start is hashed from the per-claim seed
// the command boundary copies out of the SDK claim; that claim_seed start
// is only probabilistic anti-starvation and can repeat a skip back to
// back, so deterministic no-consecutive-skip needs the snapshot directory
// to persist across consecutive claims of a scope (and to be shared when
// more than one replica serves it). A claim that reads nothing after
// the deadline cuts a region open or a read writes no work identity,
// so its retry advances past the first pair that spent the whole
// budget instead of reusing that start — or, when the cut was the
// open of the region the claim started in, at the first pair of
// another region, because none of its pairs could be read.
// Rotation changes only the order pairs are attempted; the pair
// set, warning identities, and the throttle retry at the end of
// each region's pass are the same, posture reads stay in
// region-name order, and the zero rotation config keeps the
// canonical order.
//
// Inspector v2 reads a region in two parts. The first, in its normal turn, is
// the account status, the ListFindingAggregations account totals, and the raw
// cloud_security_finding rows. Those rows come only from dedicated,
// server-filtered ListFindings streams, one per severity label at or above
// min_severity (and per resource type when resource_types is set), each
// filtered to at most one resourceType and one severity (single EQUALS values,
// never a multi-value list) and read sequentially until the claim's remaining
// finding budget plus one local matches, an empty token, max_finding_pages, or
// a token cycle. Their results merge by score then finding ARN under the claim
// budget, and a truncated, cycling, or denied stream warns with stream=emission
// without marking posture truncated. The emission filters (min_severity,
// lookback_days, fix_available, exploit_available, resource_types) narrow only
// these rows; fix_available, exploit_available, and lookback_days are applied
// locally.
//
// GuardDuty, Security Hub, and Inspector v2 finding keys fail closed on
// ambiguity (finding_aliases.go): each logical key is read from
// <service>.findings, <service>, source.<service>_<key>, or the flat
// <service>_<key>, and two spellings of one key, an explicit null on any
// spelling, or a null <service>, findings, or source block rejects the config.
// Trusted Advisor keys keep first-spelling-wins and read null as unset.
//
// Every attempted service-region pair also records one
// aws_service_attempt (service_attempt.go): succeeded for a clean read
// (a clean empty return included), degraded when optional reads were
// denied or truncated beside surviving records (the Inspector v2
// posture truncations below included) or when finding collection is
// disabled via max_findings=0, and failed for an ordinary loader
// failure or a pair never read for a spent claim budget.
// Account-global services record one attempt in the first configured
// region only. The facts append on complete and partial results alike,
// with room above the record budget like the posture signals below, so
// core can tell "collected and found nothing" from "did not collect".
//
// Every loader_failed aws_warning this package emits — an ordinary
// service-read failure, a pair skipped for a spent claim budget, a
// loader_failed optional denial, and the posture-truncated warnings
// below — carries attributes.claim_regions (claim_regions.go): the
// sorted, deduplicated regions the claim iterated, as a JSON array of
// strings in a slice no sibling fact aliases. Account-global services
// run once in the first configured region, so their warning.region is
// that pair region while claim_regions stays the full claim list.
//
// The second part is the vulnerability posture: ListCoverage, then a fold of
// the unfiltered active findings of the account into
// cloud_resource_vulnerability_posture rows. It never emits findings. It runs
// after every service of every region (inspector2_posture_tail.go), so the
// claim deadline, or any other read error, truncates only the posture: the
// rows read are kept and marked TRUNCATED, and the region raises one
// loader_failed warning with effect posture-truncated. The rows are also cut
// to the room maxRecordsPerClaim leaves, and the warnings the posture read
// raises go above that budget when the other facts fill it
// (inspector2_record_budget.go), so the posture read never ends a claim whose
// other facts fit with record-budget-exceeded.
//
// When the claim carries rotation state, as the command boundary always
// wires, the posture reads as a cycle instead (inspector2_posture_cycle.go,
// inspector2_posture_cycle_read.go): shards of sorted region by coverage
// resource type (AWS_EC2_INSTANCE, AWS_ECR_CONTAINER_IMAGE,
// AWS_LAMBDA_FUNCTION, MACHINE_IMAGE), each request filtered to the account
// and that one type, taking covered resources in sorted key order after a
// persistent resource watermark (never an AWS page marker or offset) up to
// the same row room, under one claim-wide findings page budget. The cursor
// (posture-cycle-<hash>.cursor in the snapshot directory) carries the
// writing work item and its start like the rotation cursor, so a same-work
// retry re-emits its slice; it is saved after payload and record bounding,
// advancing only over surviving rows and payload-dropped oversized rows,
// and never over a shard cut mid-stream. An account completing every shard
// in one claim emits the one-pass rows cleanly and resets the cursor; any
// other claim marks its slice rows TRUNCATED and warns every posture region
// posture-truncated with stop_reason posture_cycle and error_code
// POSTURE_CYCLE_PARTIAL (or the real cut reason), so core carries the rest.
// A denied ListCoverage keeps the one-pass fold for that region (its own
// page allowance, its rows against the same row room, which holds back
// one warning per posture region plus the partial warning) and the cycle
// steps past its shards for this cycle, as it does for a shard stuck on a
// permanent findings denial or a page cap hit with a fresh budget, so
// healthy regions still advance. Without a surviving cursor the start
// shard is hashed from the claim seed (zero seed: canonical); with no
// state directory at all the seed only rotates the starting shard and
// the watermark inside one oversized shard cannot advance, so
// deterministic completion needs snapshot.dir to persist across
// consecutive claims of a scope. The posture
// read log line gains cycle_type, cycle_slice_rows, cycle_shard_rows,
// cycle_claims, cycle_age_seconds, and cycle_complete, and one claim-level
// "posture cycle" line reports claims_in_cycle, cycle and oldest-row ages,
// shards done of total, the next shard, and the outcome (advanced, stalled,
// complete, or reset). The zero rotation config keeps the one-pass tail.
//
// Rows whose own payload passes
// maxPayloadBytes drop the same way under one bounded warning per region
// (inspector2_payload_budget.go: effect posture-truncated, reason and
// stop_reason payload_budget, dropped_count, a capped dropped_resources
// sample, max_payload_bytes, max_observed_payload_bytes). That warning is
// size-guarded and stripped to a compact form to fit; when maxPayloadBytes
// is below even that form, no typed warning is emitted, so the drop itself
// still does not end the claim with payload-budget-exceeded.
//
// The GuardDuty, Security Hub, and Inspector v2 finding loaders read the claim
// account only. Each asks AWS for that account server side, drops any finding
// whose non-blank account differs, and counts the skips in a tally the
// collector attaches to each read. Outcome.recordServiceResult folds the tally
// of the read whose result it keeps into Outcome.SkippedForeignFindings and
// SkippedForeignPostures and logs one record per service-region, so a
// throttled read that the end-of-pass retry re-reads is counted once, from the
// retry. An Inspector v2 tally stays open until the region's posture read has
// added to it. The fan-out into Outcome never rewrites a boundary account: a
// mismatch that still reaches it is skipped and counted in
// Outcome.SkippedForeignAccount.
//
// The one exception is the default-off delegated_admin opt-in
// (delegated_admin_config.go, delegated_admin.go): a claim account that is
// the AWS delegated administrator may also emit member-account findings
// through those same three loaders, each member under its own cap so member
// volume never spends the claim account's finding budget, and each finding
// keeping its own boundary account through the fan-out. Inspector v2 posture
// and every other fact family stay claim-account scoped, Inspector v2
// emission streams never send a multi-value account criterion (admission is
// client side there), and any member finding dropped to a cap warns
// loader_failed with effect delegated-admin-findings-truncated so a partial
// member read never reads as a complete snapshot. Admission counts fold
// into the Outcome's AdmittedMember*/Dropped* counters and one counts-only
// "delegated-admin member findings admitted" record per service-region.
//
// GuardDuty actor and sample contract. guardDutyActionAndActor copies the raw
// AccessKeyDetails.PrincipalId and UserName onto the actor (sanitized and
// bounded) and, for AssumedRole, FederatedUser, and SAMLUser sessions, derives
// RoleSessionName from the principal id suffix after the first colon, then from
// the role/session segment of an assumed-role path. PrincipalARN stays owned by
// iamPrincipalARNFromParts so resource correlation does not move. GuardDuty
// marks CreateSampleFindings output with a sample flag inside
// service.additionalInfo.value; guardDutySampleFlag reads it and leaves
// IsSample nil when the flag is absent, so an unreported finding is never
// asserted real. include_sample_findings (default false) sends a
// service.additionalInfo.sample NotEquals "true" ListFindings criterion so
// samples never spend max_findings, drops any sample that still arrives, and
// logs the count; set true to emit them with is_sample=true.
//
// SSM host inventory is the separate ssm_host_inventory service
// (services_ssm_host_inventory.go), never part of ssm. It runs only with an
// explicit activation block (ssm_host_config.go): per-region EC2 instance
// targets and every limit, with no default and no fleet discovery, as the
// accepted record eshu-hq/eshu#9302 requires. One poll reads
// DescribeInstanceInformation filtered to the targets and then pages
// ListInventoryEntries for AWS:Application per online EC2 managed node. A
// host's complete, coherent, fresh capture becomes one typed-only record
// carrying its aws_ssm_host_application rows and its aws_ssm_host_platform
// observation; the platform observation carries the poll's observation time
// and never an inventory capture time. Every other verdict (denied, excluded,
// undated, stale, incomplete) emits nothing for that host and is counted into
// one aggregate aws_warning per reason, so the claim turns partial and the
// other hosts and services keep their facts. Only a non-denial failure of the
// discovery call is an ordinary loader failure. The poll runs without a
// capture tracker because each claim is a new generation that must restate
// the hosts it admits. Warnings and the "ssm host inventory poll" log line
// carry counts and closed reasons only, never an instance identifier or row.
package live
