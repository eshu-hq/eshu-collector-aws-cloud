// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package shared centralizes the generic attribute helpers cloned across
// the internal/service/* scanners: trimmed map and slice clones,
// first-non-empty selection, ARN prefix detection, zero-time omission, and
// partition-aware S3 bucket ARNs.
//
// Service packages call these directly instead of carrying local copies.
// Functions with genuinely different semantics stay local in their own
// packages: the de-duplicating slice clones in amp, apigateway, and
// datazone, the slices.Clone-based slice clones in eks, elb, and elbv2,
// and appsync's maps.Clone-based map clone (no trimming) alongside its
// RFC3339-formatting time helper. (appsync's slice clone matches the
// shared semantics, so it consolidates like the rest.)
package shared
