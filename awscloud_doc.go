// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package awscloud defines AWS cloud scanner fact identity and runtime-neutral
// observation contracts.
//
// The package owns AWS service-kind constants, shared claim boundaries,
// reported-confidence fact envelope builders, scalar redaction helpers, and
// bounded scan-status accounting types. It does not call AWS APIs, schedule
// workflow claims, choose credentials, write graph truth, or answer queries.
//
// Service-specific scanners convert AWS API data into these contracts before
// the shared collector and reducer paths persist and materialize them. Those
// scanners must keep metadata-only services out of data-plane reads, secret
// values, policy persistence, payload capture, query result rows, named-query
// SQL bodies, prepared-statement query bodies, query history strings, raw
// finding descriptions and request parameters, and mutation APIs. ECS and Lambda environment
// values plus Organizations account email/name values must be redacted through
// this package before callers build envelopes. Glue scans are limited to Data
// Catalog database, table, crawler, job, trigger, workflow, and connection
// metadata plus ARN-addressable IAM-role and S3-location relationships; job
// script bodies, default-argument values, connection passwords, JDBC credential
// URLs, connection property values, table column statistics with sample values,
// classifier custom patterns, and workflow graph payloads stay outside the
// contract. GuardDuty may emit sanitized cloud_security_finding summaries,
// while raw finding descriptions, request parameters, credentials or session
// tokens, filter criteria, threat intel set list contents, and IP set list
// contents stay outside the contract. Security Hub may emit sanitized
// cloud_security_finding summaries, while raw descriptions, remediation text,
// notes, user-defined fields, product-field dumps, and network/process
// payloads stay outside the contract. Inspector v2 may emit sanitized
// cloud_security_finding summaries (including structured CVE, package/version,
// EPSS, exploit/fix flags, and concise sanitized remediation action) and
// per-resource cloud_resource_vulnerability_posture rollups, while raw
// descriptions, vulnerable package paths, exploit prose, and code snippets stay
// outside the contract. Trusted Advisor v2 may emit sanitized
// cloud_trusted_advisor_check and cloud_trusted_advisor_resource summaries via
// ListRecommendations and ListRecommendationResources only; mutating
// lifecycle/exclusion APIs stay excluded and resource metadata is filtered
// through an explicit structural key allowlist so PII (email, phone,
// owner_name) and free-form columns are never persisted. SSM host inventory
// may emit aws_ssm_host_application and aws_ssm_host_platform observations for
// explicitly configured EC2 managed nodes via DescribeInstanceInformation and
// ListInventoryEntries (AWS:Application) only; just the six allowlisted row
// fields and three platform fields travel, while hostnames, IP addresses,
// URLs, summaries, other inventory types, and every association or command
// API stay outside the contract.
package collector
