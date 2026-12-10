// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package trustedadvisor defines the read-only AWS Trusted Advisor v2 API
// surface consumed by the AWS Cloud collector.
//
// The package intentionally exposes only ListRecommendations and
// ListRecommendationResources; mutating operations (such as
// UpdateRecommendationLifecycle, UpdateOrganizationRecommendationLifecycle,
// and BatchUpdateRecommendationResourceExclusion) are excluded from the
// Client interface by type. Free-form resource metadata is filtered through an
// explicit structural-key allowlist before any fact is emitted.
package trustedadvisor
