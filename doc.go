// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package collector implements the standalone Eshu AWS Cloud collector
// (github.com/eshu-hq/eshu-collector-aws-cloud), a process-adapter component
// that reads control-plane metadata from one AWS account at a time across 30
// supported services and emits versioned fact families for Eshu core.
//
// This package owns AWS service-kind constants, shared claim boundaries,
// reported-confidence fact envelope builders, scalar redaction helpers,
// bounded scan-status accounting, and paged result emission. It does not
// schedule workflow claims, choose credentials, write Eshu storage, or answer
// queries. Live AWS API calls live in internal/live and read metadata only
// through the ambient AWS credential chain (or optional same-account STS
// AssumeRole); the collector makes no writes or mutation API calls.
//
// Redaction and metadata-only invariants:
//   - No data-plane reads, secret values, parameter values, raw policy
//     documents, payload captures, query result rows, named-query or
//     prepared-statement SQL bodies, query history strings, or raw finding
//     descriptions and request parameters.
//   - ECS and Lambda environment values plus Organizations account email/name
//     values are redacted before envelopes are built.
//   - Glue scans stay within Data Catalog metadata and ARN-addressable
//     relationships (excluding scripts, default-argument values, connection
//     credentials/properties, column stats, and workflow graphs).
//   - GuardDuty, Security Hub, and Inspector v2 emit sanitized
//     cloud_security_finding summaries (plus Inspector v2
//     cloud_resource_vulnerability_posture rollups), excluding raw
//     descriptions, request parameters, credentials, filter criteria,
//     threat intel/IP set lists, remediation prose, notes, user-defined or
//     product-field dumps, vulnerable package paths, and code snippets.
//   - Trusted Advisor v2 emits sanitized cloud_trusted_advisor_check and
//     cloud_trusted_advisor_resource summaries via ListRecommendations and
//     ListRecommendationResources only, filtering resource metadata through an
//     explicit structural key allowlist so PII and free-form columns are never
//     persisted.
//   - SSM host inventory emits aws_ssm_host_application and
//     aws_ssm_host_platform observations for explicitly configured EC2 managed
//     nodes via DescribeInstanceInformation and ListInventoryEntries
//     (AWS:Application) only, carrying six allowlisted application fields and
//     three platform fields while excluding hostnames, IPs, URLs, summaries,
//     other inventory types, and all association or command APIs.
//
// Import boundary: this module imports only the published SDK modules
// (eshu-sdk/collector, eshu-sdk/factschema), the AWS SDK v2 read clients used
// by internal/live, YAML, and the Go standard library. It never imports Eshu
// core internals, another collector implementation, or any Postgres/graph/queue
// handle. This invariant is enforced by boundary_test.go.
package collector
