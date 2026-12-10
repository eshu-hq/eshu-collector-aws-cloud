// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package trustedadvisor

import (
	"context"

	awsta "github.com/aws/aws-sdk-go-v2/service/trustedadvisor"
)

// Client is the narrow read-only AWS Trusted Advisor v2 client surface used
// by the live collector. Only ListRecommendations and
// ListRecommendationResources are exposed; mutating lifecycle and exclusion
// update methods are intentionally omitted.
type Client interface {
	ListRecommendations(ctx context.Context, params *awsta.ListRecommendationsInput, optFns ...func(*awsta.Options)) (*awsta.ListRecommendationsOutput, error)
	ListRecommendationResources(ctx context.Context, params *awsta.ListRecommendationResourcesInput, optFns ...func(*awsta.Options)) (*awsta.ListRecommendationResourcesOutput, error)
}

var _ Client = (*awsta.Client)(nil)
