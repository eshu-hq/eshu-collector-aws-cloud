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
// rows. resource_types and exploit_available are applied locally and are not
// sent in the ListFindings FilterCriteria, because that single paginated
// stream also feeds the per-resource cloud_resource_vulnerability_posture
// fold; ListFindingAggregations account totals use a separate call. API page
// volume is therefore unchanged and max_finding_pages still bounds how far the
// stream is read: a matching finding beyond that page bound is not seen and
// the pagination-cap-truncated warning is raised. Filtering the request would
// silently shrink posture rollups, so correctness wins over saving response
// volume. An explicit null for either key fails closed rather than meaning
// unset.
package live
