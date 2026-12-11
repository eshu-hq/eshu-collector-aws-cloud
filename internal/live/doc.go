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
// same policy. A service that still throttles is re-read once at the
// end of its region's pass when the claim budget allows, and a spent budget
// degrades the claim to a partial result instead of failing it.
//
// Inspector v2 emission filters (min_severity, lookback_days, fix_available,
// exploit_available, resource_types) narrow only the raw cloud_security_finding
// rows. The shared ListFindings stream feeds the per-resource
// cloud_resource_vulnerability_posture fold, so its request stays the
// unfiltered active-account query; ListFindingAggregations account totals use
// a separate call. Without resource_types that stream also emits, bounded by
// max_finding_pages. With resource_types it emits nothing and emission comes
// from dedicated streams, one per resource type and severity label at or above
// min_severity, each filtered server side to one resourceType and at most one
// severity (single EQUALS values, never a multi-value list) and read
// sequentially until the claim's remaining finding budget plus one local
// matches, an empty token, max_finding_pages, or a token cycle. Their results
// merge by score then finding ARN under the claim budget, and a truncated,
// cycling, or denied emission stream warns with stream=emission without
// marking posture
// truncated. fix_available, exploit_available, and lookback_days are always
// applied locally. An explicit null for resource_types or exploit_available
// fails closed rather than meaning unset.
//
// The GuardDuty, Security Hub, and Inspector v2 finding loaders read the claim
// account only. Each asks AWS for that account server side, drops any finding
// whose non-blank account differs, and counts the skips in a tally the
// collector attaches to each read. Outcome.recordServiceResult folds the tally
// of the read whose result it keeps into Outcome.SkippedForeignFindings and
// SkippedForeignPostures and logs one record per service-region, so a
// throttled read that the end-of-pass retry re-reads is counted once, from the
// retry. The fan-out into Outcome never rewrites a boundary account: a
// mismatch that still reaches it is skipped and counted in
// Outcome.SkippedForeignAccount.
package live
