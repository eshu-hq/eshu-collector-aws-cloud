// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsecs "github.com/aws/aws-sdk-go-v2/service/ecs"
)

const ecsContainerInstancesBatchSize = 100

// resolveECSClusterContainerInstances queries ListContainerInstances and
// batched DescribeContainerInstances (chunks of 100) for one ECS cluster to
// map containerInstanceArn -> ec2InstanceId. AccessDenied errors degrade
// cleanly to optional permission-denied warnings so tasks still emit.
func resolveECSClusterContainerInstances(
	ctx context.Context,
	client *awsecs.Client,
	clusterARN, region string,
	referencedARNs []string,
) (map[string]string, []optionalDenial, error) {
	var denials []optionalDenial
	seenARNs := make(map[string]struct{}, len(referencedARNs))
	addARN := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed != "" {
			seenARNs[trimmed] = struct{}{}
		}
	}
	for _, ref := range referencedARNs {
		addARN(ref)
	}

	var nextToken *string
	seenTokens := make(map[string]struct{})
	for pages := 0; ; pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("ListContainerInstances", "region:"+region, maxLivePaginationPages))
			break
		}
		out, err := client.ListContainerInstances(ctx, &awsecs.ListContainerInstancesInput{
			Cluster:    aws.String(clusterARN),
			MaxResults: aws.Int32(ecsContainerInstancesBatchSize),
			NextToken:  nextToken,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denials = append(denials, newPermissionDenial("ListContainerInstances", "region:"+region, "ecs-container-instances-unavailable", code))
				return nil, denials, nil
			}
			return nil, nil, fmt.Errorf("ecs list container instances: %w", err)
		}
		for _, ciARN := range out.ContainerInstanceArns {
			addARN(ciARN)
		}
		token := strings.TrimSpace(aws.ToString(out.NextToken))
		if token == "" {
			break
		}
		if _, dup := seenTokens[token]; dup {
			denials = append(denials, newPaginationTokenCycleDenial("ListContainerInstances", "region:"+region))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}

	if len(seenARNs) == 0 {
		return nil, denials, nil
	}
	allARNs := make([]string, 0, len(seenARNs))
	for arn := range seenARNs {
		allARNs = append(allARNs, arn)
	}
	sort.Strings(allARNs)

	ec2ByCI := make(map[string]string, len(allARNs))
	for _, batch := range chunks(allARNs, ecsContainerInstancesBatchSize) {
		described, err := client.DescribeContainerInstances(ctx, &awsecs.DescribeContainerInstancesInput{
			Cluster:            aws.String(clusterARN),
			ContainerInstances: batch,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denials = append(denials, newPermissionDenial("DescribeContainerInstances", "region:"+region, "ecs-container-instances-unavailable", code))
				return ec2ByCI, denials, nil
			}
			return nil, nil, fmt.Errorf("ecs describe container instances: %w", err)
		}
		for _, ci := range described.ContainerInstances {
			ciARN := strings.TrimSpace(aws.ToString(ci.ContainerInstanceArn))
			ec2ID := strings.TrimSpace(aws.ToString(ci.Ec2InstanceId))
			if ciARN != "" && ec2ID != "" {
				ec2ByCI[ciARN] = ec2ID
			}
		}
	}
	return ec2ByCI, denials, nil
}
