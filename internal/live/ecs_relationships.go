// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
)

// ecsServiceTaskDefinitionRelationship carries the service's reported revision.
func ecsServiceTaskDefinitionRelationship(serviceARN, definitionARN, region string) (collector.LiveRelationship, bool) {
	serviceARN = strings.TrimSpace(serviceARN)
	definitionARN = strings.TrimSpace(definitionARN)
	if serviceARN == "" || definitionARN == "" {
		return collector.LiveRelationship{}, false
	}
	return collector.LiveRelationship{
		Region: region, ServiceKind: "ecs",
		RelationshipType: catalog.RelationshipECSServiceUsesTaskDefinition,
		SourceResourceID: serviceARN, SourceARN: serviceARN,
		TargetResourceID: definitionARN, TargetARN: definitionARN,
		TargetType:     catalog.ResourceTypeECSTaskDefinition,
		SourceRecordID: serviceARN + "#task-definition#" + definitionARN,
	}, true
}

// ecsServiceLoadBalancerRelationships carries each target reported by
// DescribeServices. A target-group ARN takes precedence over a classic
// load-balancer name, matching the legacy scanner. A binding that reports
// neither fails closed: silently dropping it would hide a service exposure.
func ecsServiceLoadBalancerRelationships(serviceARN, region string, balancers []awsecstypes.LoadBalancer) ([]collector.LiveRelationship, error) {
	serviceARN = strings.TrimSpace(serviceARN)
	if serviceARN == "" {
		return nil, nil
	}
	var edges []collector.LiveRelationship
	for _, balancer := range balancers {
		targetARN := strings.TrimSpace(aws.ToString(balancer.TargetGroupArn))
		targetID := targetARN
		targetType := catalog.ResourceTypeELBv2TargetGroup
		if targetID == "" {
			targetID = strings.TrimSpace(aws.ToString(balancer.LoadBalancerName))
			targetType = catalog.ResourceTypeELBLoadBalancer
		}
		if targetID == "" {
			return nil, fmt.Errorf("ecs described service has load balancer without target group ARN or load balancer name")
		}
		edges = append(edges, collector.LiveRelationship{
			Region: region, ServiceKind: "ecs",
			RelationshipType: catalog.RelationshipECSServiceTargetsLoadBalancer,
			SourceResourceID: serviceARN, SourceARN: serviceARN,
			TargetResourceID: targetID, TargetARN: targetARN, TargetType: targetType,
			Attributes: map[string]any{
				"container_name": strings.TrimSpace(aws.ToString(balancer.ContainerName)),
				"container_port": aws.ToInt32(balancer.ContainerPort),
			},
			SourceRecordID: serviceARN + "#load-balancer#" + targetID,
		})
	}
	return edges, nil
}

// ecsTaskDefinitionImageRelationships aggregates container evidence by image
// so relationship identity does not collapse same-image containers. It
// mirrors the legacy scanner: every non-blank reported image gets one edge,
// whatever registry hosts it.
func ecsTaskDefinitionImageRelationships(taskDefinitionARN, region string, containers []awsecstypes.ContainerDefinition) []collector.LiveRelationship {
	taskDefinitionARN = strings.TrimSpace(taskDefinitionARN)
	if taskDefinitionARN == "" {
		return nil
	}
	type imageEvidence struct {
		image          string
		containerNames []string
	}
	byImage := make(map[string]*imageEvidence)
	var orderedImages []string
	for _, container := range containers {
		image := strings.TrimSpace(aws.ToString(container.Image))
		if image == "" {
			continue
		}
		evidence, ok := byImage[image]
		if !ok {
			evidence = &imageEvidence{image: image}
			byImage[image] = evidence
			orderedImages = append(orderedImages, image)
		}
		if name := strings.TrimSpace(aws.ToString(container.Name)); name != "" {
			evidence.containerNames = append(evidence.containerNames, name)
		}
	}
	edges := make([]collector.LiveRelationship, 0, len(orderedImages))
	for _, image := range orderedImages {
		evidence := byImage[image]
		edges = append(edges, collector.LiveRelationship{
			Region: region, ServiceKind: "ecs",
			RelationshipType: catalog.RelationshipECSTaskDefinitionUsesImage,
			SourceResourceID: taskDefinitionARN, SourceARN: taskDefinitionARN,
			TargetResourceID: evidence.image, TargetType: "container_image",
			Attributes: map[string]any{
				"container_names": append([]string(nil), evidence.containerNames...),
			},
			SourceRecordID: taskDefinitionARN + "#container-image#" + evidence.image,
		})
	}
	return edges
}

// ecsTaskNetworkInterfaceRelationships carries ENI IDs reported on task attachments.
func ecsTaskNetworkInterfaceRelationships(taskARN, region string, interfaces []map[string]any, ids []string) []collector.LiveRelationship {
	if taskARN == "" {
		return nil
	}
	var edges []collector.LiveRelationship
	for i, id := range ids {
		edges = append(edges, collector.LiveRelationship{
			Region: region, ServiceKind: "ecs",
			RelationshipType: catalog.RelationshipECSTaskUsesNetworkInterface,
			SourceResourceID: taskARN, SourceARN: taskARN,
			TargetResourceID: id, TargetType: catalog.ResourceTypeEC2NetworkInterface,
			Attributes:     interfaces[i],
			SourceRecordID: taskARN + "#network-interface#" + id,
		})
	}
	return edges
}

// ecsTaskEC2InstanceRelationship carries the EC2 container instance hosting an
// ECS task when ContainerInstanceArn resolved to an EC2 instance ID.
func ecsTaskEC2InstanceRelationship(taskARN, containerInstanceARN, ec2InstanceID, region string, identity VerifiedIdentity) (collector.LiveRelationship, bool) {
	taskARN = strings.TrimSpace(taskARN)
	ec2InstanceID = strings.TrimSpace(ec2InstanceID)
	containerInstanceARN = strings.TrimSpace(containerInstanceARN)
	if taskARN == "" || ec2InstanceID == "" {
		return collector.LiveRelationship{}, false
	}
	targetARN := ec2InstanceARNForECS(ec2InstanceID, region, identity, taskARN)
	var attrs map[string]any
	if containerInstanceARN != "" {
		attrs = map[string]any{"container_instance_arn": containerInstanceARN}
	}
	return collector.LiveRelationship{
		Region:           region,
		ServiceKind:      "ecs",
		RelationshipType: catalog.RelationshipECSTaskRunsOnEC2Instance,
		SourceResourceID: taskARN,
		SourceARN:        taskARN,
		TargetResourceID: ec2InstanceID,
		TargetARN:        targetARN,
		TargetType:       catalog.ResourceTypeEC2Instance,
		Attributes:       attrs,
		SourceRecordID:   taskARN + "#ec2-instance#" + ec2InstanceID,
	}, true
}

func ec2InstanceARNForECS(ec2InstanceID, region string, identity VerifiedIdentity, taskARN string) string {
	partition := strings.TrimSpace(identity.Partition)
	accountID := strings.TrimSpace(identity.AccountID)
	if partition == "" || accountID == "" {
		parts := strings.SplitN(strings.TrimSpace(taskARN), ":", 6)
		if len(parts) == 6 && parts[0] == "arn" {
			if partition == "" {
				partition = strings.TrimSpace(parts[1])
			}
			if accountID == "" {
				accountID = strings.TrimSpace(parts[4])
			}
		}
	}
	if partition == "" || accountID == "" || strings.TrimSpace(region) == "" {
		return ""
	}
	return "arn:" + partition + ":ec2:" + strings.TrimSpace(region) + ":" + accountID + ":instance/" + ec2InstanceID
}
