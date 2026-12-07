// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestAutoScalingGroupsAndRelationships(t *testing.T) {
	t.Parallel()

	calls := 0
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		if r.Form.Get("Action") != "DescribeAutoScalingGroups" {
			t.Errorf("unexpected AutoScaling action %q", r.Form.Get("Action"))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		calls++
		if r.Form.Get("NextToken") == "" {
			writeTestXML(t, w, queryResultEnvelope("DescribeAutoScalingGroups", `<NextToken>p2</NextToken><AutoScalingGroups><member>
<AutoScalingGroupName>web-asg</AutoScalingGroupName>
<AutoScalingGroupARN>arn:aws:autoscaling:us-east-1:123456789012:autoScalingGroup:1:autoScalingGroupName/web-asg</AutoScalingGroupARN>
<MinSize>2</MinSize><MaxSize>6</MaxSize><DesiredCapacity>4</DesiredCapacity>
<VPCZoneIdentifier>subnet-a,subnet-b</VPCZoneIdentifier>
<TargetGroupARNs><member>arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/web/111</member></TargetGroupARNs>
<LaunchTemplate><LaunchTemplateId>lt-001</LaunchTemplateId><Version>$Default</Version></LaunchTemplate>
<Instances><member><InstanceId>i-111</InstanceId></member><member><InstanceId>i-222</InstanceId></member></Instances>
<Tags><member><Key>env</Key><Value>prod</Value></member></Tags>
</member></AutoScalingGroups>`))
			return
		}
		writeTestXML(t, w, queryResultEnvelope("DescribeAutoScalingGroups", `<AutoScalingGroups><member>
<AutoScalingGroupName>mixed-asg</AutoScalingGroupName>
<AutoScalingGroupARN>arn:aws:autoscaling:us-east-1:123456789012:autoScalingGroup:2:autoScalingGroupName/mixed-asg</AutoScalingGroupARN>
<MinSize>1</MinSize><MaxSize>3</MaxSize><DesiredCapacity>1</DesiredCapacity>
<MixedInstancesPolicy><LaunchTemplate><LaunchTemplateSpecification><LaunchTemplateId>lt-002</LaunchTemplateId><Version>3</Version></LaunchTemplateSpecification></LaunchTemplate></MixedInstancesPolicy>
</member></AutoScalingGroups>`))
	}))

	_, res := collectSingleServiceOutcome(t, "autoscaling", "us-east-1", cfg, withoutIdentity(listAutoScaling))
	if calls != 2 {
		t.Fatalf("DescribeAutoScalingGroups calls = %d, want 2", calls)
	}
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}

	asgFacts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeAutoScalingGroup)
	if len(asgFacts) != 2 {
		t.Fatalf("got %d aws_autoscaling_group facts, want 2", len(asgFacts))
	}

	decoded1, err := awsv1.DecodeResourceAutoScalingGroupAttributes(decodeFactResource(t, asgFacts[0]))
	if err != nil {
		t.Fatalf("DecodeResourceAutoScalingGroupAttributes(0) = %v", err)
	}
	if len(decoded1.SubnetIDs) != 2 || decoded1.SubnetIDs[0] != "subnet-a" {
		t.Fatalf("subnet_ids = %v", decoded1.SubnetIDs)
	}
	if len(decoded1.TargetGroupARNs) != 1 || decoded1.LaunchTemplateID != "lt-001" || decoded1.LaunchTemplateVersion != "$Default" {
		t.Fatalf("lt/tg attrs = %+v", decoded1)
	}
	if aws.ToInt64(decoded1.DesiredCapacity) != 4 || aws.ToInt64(decoded1.MinSize) != 2 || aws.ToInt64(decoded1.MaxSize) != 6 {
		t.Fatalf("capacity = %+v", decoded1)
	}
	if len(decoded1.InstanceIDs) != 2 || decoded1.InstanceIDs[0] != "i-111" {
		t.Fatalf("instance_ids = %v", decoded1.InstanceIDs)
	}

	decoded2, err := awsv1.DecodeResourceAutoScalingGroupAttributes(decodeFactResource(t, asgFacts[1]))
	if err != nil {
		t.Fatalf("DecodeResourceAutoScalingGroupAttributes(1) = %v", err)
	}
	if decoded2.LaunchTemplateID != "lt-002" || decoded2.LaunchTemplateVersion != "3" {
		t.Fatalf("mixed instances policy launch template = %+v", decoded2)
	}

	tgEdges := findRelationshipFactsByType(res.Facts, catalog.RelationshipAutoScalingGroupAttachedToTargetGroup)
	ltEdges := findRelationshipFactsByType(res.Facts, catalog.RelationshipAutoScalingGroupUsesLaunchTemplate)
	instEdges := findRelationshipFactsByType(res.Facts, catalog.RelationshipAutoScalingGroupContainsInstance)
	if len(tgEdges) != 1 || len(ltEdges) != 2 || len(instEdges) != 2 {
		t.Fatalf("edge counts tg=%d lt=%d inst=%d, want 1/2/2", len(tgEdges), len(ltEdges), len(instEdges))
	}
}

func TestAutoScalingPaginationCapDegradesCleanly(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeTestXML(t, w, queryResultEnvelope("DescribeAutoScalingGroups", `<NextToken>loop</NextToken><AutoScalingGroups><member><AutoScalingGroupName>loop-asg</AutoScalingGroupName><MinSize>0</MinSize><MaxSize>1</MaxSize><DesiredCapacity>0</DesiredCapacity></member></AutoScalingGroups>`))
	}))
	_, res := collectSingleServiceOutcome(t, "autoscaling", "us-east-1", cfg, withoutIdentity(listAutoScaling))
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 1 || warnings[0].Payload["warning_kind"] != awsv1.WarningKindLoaderFailed {
		t.Fatalf("warnings = %+v, want 1 truncation warning", warnings)
	}
}
