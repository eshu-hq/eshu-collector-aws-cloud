// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	awselbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

func listELBV2(ctx context.Context, cfg aws.Config) ([]collector.Record, error) {
	client := awselbv2.NewFromConfig(cfg)
	region := cfg.Region
	records := []collector.Record{}
	var denials []optionalDenial
	balancers := awselbv2.NewDescribeLoadBalancersPaginator(client, &awselbv2.DescribeLoadBalancersInput{})
	for balancers.HasMorePages() {
		page, err := balancers.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("elbv2 describe load balancers: %w", err)
		}
		for _, balancer := range page.LoadBalancers {
			lbRow := elbv2LoadBalancerRecord(balancer, region)
			if denial, err := populateELBv2LoadBalancerAccessLogs(ctx, client, &lbRow, aws.ToString(balancer.LoadBalancerArn)); err != nil {
				return nil, err
			} else if denial != nil {
				denials = append(denials, *denial)
			}
			records = append(records, lbRow)
			listeners := awselbv2.NewDescribeListenersPaginator(client, &awselbv2.DescribeListenersInput{
				LoadBalancerArn: balancer.LoadBalancerArn,
			})
			for listeners.HasMorePages() {
				listenerPage, err := listeners.NextPage(ctx)
				if err != nil {
					return nil, fmt.Errorf("elbv2 describe listeners: %w", err)
				}
				for _, listener := range listenerPage.Listeners {
					records = append(records, elbv2ListenerRecord(listener, region))
					rules := awselbv2.NewDescribeRulesPaginator(client, &awselbv2.DescribeRulesInput{
						ListenerArn: listener.ListenerArn,
					})
					for rules.HasMorePages() {
						rulePage, err := rules.NextPage(ctx)
						if err != nil {
							return nil, fmt.Errorf("elbv2 describe rules: %w", err)
						}
						for _, rule := range rulePage.Rules {
							records = append(records, elbv2RuleRecord(aws.ToString(listener.ListenerArn), rule, region))
						}
					}
				}
			}
		}
	}
	targets := awselbv2.NewDescribeTargetGroupsPaginator(client, &awselbv2.DescribeTargetGroupsInput{})
	for targets.HasMorePages() {
		page, err := targets.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("elbv2 describe target groups: %w", err)
		}
		for _, group := range page.TargetGroups {
			tgRow := elbv2TargetGroupRecord(group, region)
			if denial, err := appendELBv2TargetGroupHealthRelationships(ctx, client, &tgRow, group, region); err != nil {
				return nil, err
			} else if denial != nil {
				denials = append(denials, *denial)
			}
			records = append(records, tgRow)
		}
	}
	return records, optionalReadDeniedFromSlice(denials)
}
