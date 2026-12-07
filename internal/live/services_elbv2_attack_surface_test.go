// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestELBv2LoadBalancerAccessLogsAndTargetHealth(t *testing.T) {
	t.Parallel()

	const lbARN = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/api/1111"
	const tgARN = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/api-tg/2222"

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		serve := func(action, result string) {
			writeTestXML(t, w, queryResultEnvelope(action, result))
		}
		switch r.Form.Get("Action") {
		case "DescribeLoadBalancers":
			serve("DescribeLoadBalancers", `<LoadBalancers><member>
<LoadBalancerArn>`+lbARN+`</LoadBalancerArn>
<LoadBalancerName>api</LoadBalancerName>
<DNSName>api-1111.us-east-1.elb.amazonaws.com</DNSName>
<Scheme>internet-facing</Scheme>
<Type>application</Type>
<VpcId>vpc-abc</VpcId>
<SecurityGroups><member>sg-123</member></SecurityGroups>
<State><Code>active</Code></State>
</member></LoadBalancers>`)
		case "DescribeLoadBalancerAttributes":
			serve("DescribeLoadBalancerAttributes", `<Attributes>
<member><Key>access_logs.s3.enabled</Key><Value>true</Value></member>
<member><Key>access_logs.s3.bucket</Key><Value>elb-logs-bucket</Value></member>
<member><Key>access_logs.s3.prefix</Key><Value>prod/api</Value></member>
</Attributes>`)
		case "DescribeListeners":
			serve("DescribeListeners", `<Listeners></Listeners>`)
		case "DescribeTargetGroups":
			serve("DescribeTargetGroups", `<TargetGroups><member><TargetGroupArn>`+tgARN+`</TargetGroupArn><TargetGroupName>api-tg</TargetGroupName></member></TargetGroups>`)
		case "DescribeTargetHealth":
			serve("DescribeTargetHealth", `<TargetHealthDescriptions>
<member><Target><Id>i-0123456789abcdef0</Id><Port>8080</Port></Target><TargetHealth><State>healthy</State></TargetHealth></member>
<member><Target><Id>10.0.1.25</Id><Port>8080</Port></Target><TargetHealth><State>unhealthy</State><Reason>Target.Timeout</Reason></TargetHealth></member>
<member><Target><Id>i-fedcba9876543210</Id><Port>8443</Port></Target><TargetHealth><State>unhealthy</State><Reason>Target.ResponseCodeMismatch</Reason></TargetHealth></member>
</TargetHealthDescriptions>`)
		default:
			t.Errorf("unexpected ELBv2 action %q", r.Form.Get("Action"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "elbv2", "us-east-1", cfg, withoutIdentity(listELBV2))
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}

	lbFacts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeELBv2LoadBalancer)
	if len(lbFacts) != 1 {
		t.Fatalf("got %d load balancer facts, want 1", len(lbFacts))
	}
	decodedLB, err := awsv1.DecodeResourceELBv2LoadBalancerAttributes(decodeFactResource(t, lbFacts[0]))
	if err != nil {
		t.Fatalf("DecodeResourceELBv2LoadBalancerAttributes = %v", err)
	}
	if decodedLB.LoadBalancerType != "application" || decodedLB.Scheme != "internet-facing" || decodedLB.VPCID != "vpc-abc" {
		t.Fatalf("decodedLB core fields = %+v", decodedLB)
	}
	if len(decodedLB.SecurityGroupIDs) != 1 || decodedLB.SecurityGroupIDs[0] != "sg-123" {
		t.Fatalf("decodedLB security_groups = %v", decodedLB.SecurityGroupIDs)
	}
	if !aws.ToBool(decodedLB.AccessLogsS3Enabled) || decodedLB.AccessLogsS3Bucket != "elb-logs-bucket" || decodedLB.AccessLogsS3Prefix != "prod/api" {
		t.Fatalf("decodedLB access logs = %+v", decodedLB)
	}

	targetEdges := findRelationshipFactsByType(res.Facts, catalog.RelationshipELBv2TargetGroupTargetsInstance)
	if len(targetEdges) != 2 {
		t.Fatalf("got %d target-health edges (non-instance IP target should be skipped), want 2", len(targetEdges))
	}
	rel0 := decodeFactRelationship(t, targetEdges[0])
	if rel0.TargetResourceID != "i-0123456789abcdef0" {
		t.Fatalf("rel0 TargetResourceID = %q", rel0.TargetResourceID)
	}
	decodedEdge0, err := awsv1.DecodeRelationshipELBv2TargetGroupTargetsInstanceAttributes(rel0)
	if err != nil {
		t.Fatalf("DecodeRelationshipELBv2TargetGroupTargetsInstanceAttributes(0) = %v", err)
	}
	if aws.ToInt64(decodedEdge0.TargetPort) != 8080 || decodedEdge0.HealthState != "healthy" {
		t.Fatalf("decodedEdge0 = %+v", decodedEdge0)
	}

	decodedEdge1, err := awsv1.DecodeRelationshipELBv2TargetGroupTargetsInstanceAttributes(decodeFactRelationship(t, targetEdges[1]))
	if err != nil {
		t.Fatalf("DecodeRelationshipELBv2TargetGroupTargetsInstanceAttributes(1) = %v", err)
	}
	if aws.ToInt64(decodedEdge1.TargetPort) != 8443 || decodedEdge1.HealthState != "unhealthy" || decodedEdge1.HealthReason != "Target.ResponseCodeMismatch" {
		t.Fatalf("decodedEdge1 = %+v", decodedEdge1)
	}
}

func TestELBv2OptionalDenialsDegradeCleanly(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		serve := func(action, result string) {
			writeTestXML(t, w, queryResultEnvelope(action, result))
		}
		switch r.Form.Get("Action") {
		case "DescribeLoadBalancers":
			serve("DescribeLoadBalancers", `<LoadBalancers><member><LoadBalancerArn>arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/api/1111</LoadBalancerArn><LoadBalancerName>api</LoadBalancerName><Type>application</Type></member></LoadBalancers>`)
		case "DescribeListeners":
			serve("DescribeListeners", `<Listeners></Listeners>`)
		case "DescribeTargetGroups":
			serve("DescribeTargetGroups", `<TargetGroups><member><TargetGroupArn>arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/api-tg/2222</TargetGroupArn><TargetGroupName>api-tg</TargetGroupName></member></TargetGroups>`)
		case "DescribeLoadBalancerAttributes", "DescribeTargetHealth":
			serveQueryError(t, w, http.StatusForbidden, "AccessDenied")
		default:
			t.Errorf("unexpected ELBv2 action %q", r.Form.Get("Action"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "elbv2", "us-east-1", cfg, withoutIdentity(listELBV2))
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if len(findResourceFactsByType(res.Facts, awsv1.ResourceTypeELBv2LoadBalancer)) != 1 {
		t.Fatal("load balancer fact dropped on optional denial")
	}
	if len(findResourceFactsByType(res.Facts, awsv1.ResourceTypeELBv2TargetGroup)) != 1 {
		t.Fatal("target group fact dropped on optional denial")
	}
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 2 {
		t.Fatalf("got %d warnings, want 2", len(warnings))
	}
	for _, wFact := range warnings {
		if wFact.Payload["service_kind"] != "elbv2" || wFact.Payload["warning_kind"] != awsv1.WarningKindPermissionDenied {
			t.Fatalf("warning = %+v", wFact.Payload)
		}
	}
}

func TestHomeELBv2TargetHealthNonInstanceTargetSkipped(t *testing.T) {
	t.Parallel()
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		switch r.Form.Get("Action") {
		case "DescribeLoadBalancers":
			writeTestXML(t, w, queryResultEnvelope("DescribeLoadBalancers", `<LoadBalancers></LoadBalancers>`))
		case "DescribeTargetGroups":
			writeTestXML(t, w, queryResultEnvelope("DescribeTargetGroups", `<TargetGroups><member><TargetGroupArn>arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/ip-tg/3333</TargetGroupArn><TargetGroupName>ip-tg</TargetGroupName></member></TargetGroups>`))
		case "DescribeTargetHealth":
			writeTestXML(t, w, queryResultEnvelope("DescribeTargetHealth", `<TargetHealthDescriptions>
<member><Target><Id>10.1.2.3</Id><Port>80</Port></Target><TargetHealth><State>healthy</State></TargetHealth></member>
<member><Target><Id>arn:aws:lambda:us-east-1:123456789012:function:orders</Id></Target><TargetHealth><State>healthy</State></TargetHealth></member>
</TargetHealthDescriptions>`))
		default:
			t.Errorf("unexpected ELBv2 action %q", r.Form.Get("Action"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "elbv2", "us-east-1", cfg, withoutIdentity(listELBV2))
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if got := len(findResourceFactsByType(res.Facts, awsv1.ResourceTypeELBv2TargetGroup)); got != 1 {
		t.Fatalf("got %d target group facts, want 1", got)
	}
	if edges := findRelationshipFactsByType(res.Facts, catalog.RelationshipELBv2TargetGroupTargetsInstance); len(edges) != 0 {
		t.Fatalf("got %d elbv2_target_group_targets_instance edges for IP/Lambda targets, want 0 (%+v)", len(edges), edges)
	}
	if warnings := findWarningFacts(res.Facts); len(warnings) != 0 {
		t.Fatalf("got %d warnings, want 0", len(warnings))
	}
}

func TestELBv2TargetHealthCapTruncatesDeterministically(t *testing.T) {
	t.Parallel()

	var members strings.Builder
	for i := range maxELBv2TargetHealthPerGroup + 5 {
		fmt.Fprintf(&members, `<member><Target><Id>i-%08d</Id><Port>80</Port></Target><TargetHealth><State>healthy</State></TargetHealth></member>`, i)
	}
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		switch r.Form.Get("Action") {
		case "DescribeLoadBalancers":
			writeTestXML(t, w, queryResultEnvelope("DescribeLoadBalancers", `<LoadBalancers></LoadBalancers>`))
		case "DescribeTargetGroups":
			writeTestXML(t, w, queryResultEnvelope("DescribeTargetGroups", `<TargetGroups><member><TargetGroupArn>arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/big/4444</TargetGroupArn><TargetGroupName>big</TargetGroupName></member></TargetGroups>`))
		case "DescribeTargetHealth":
			writeTestXML(t, w, queryResultEnvelope("DescribeTargetHealth", `<TargetHealthDescriptions>`+members.String()+`</TargetHealthDescriptions>`))
		}
	}))

	_, res := collectSingleServiceOutcome(t, "elbv2", "us-east-1", cfg, withoutIdentity(listELBV2))
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	edges := findRelationshipFactsByType(res.Facts, catalog.RelationshipELBv2TargetGroupTargetsInstance)
	if len(edges) != maxELBv2TargetHealthPerGroup {
		t.Fatalf("got %d target health edges, want cap %d", len(edges), maxELBv2TargetHealthPerGroup)
	}
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 1 || nestedAttributesFromFact(t, warnings[0])["effect"] != "target-health-cap-truncated" {
		t.Fatalf("warnings = %+v", warnings)
	}
}

func TestELBv2FatalErrorsOnAttributesAndTargetHealth(t *testing.T) {
	t.Parallel()

	const lbARN = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/api/1111"
	const tgARN = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/api-tg/2222"

	attrFatalCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		switch r.Form.Get("Action") {
		case "DescribeLoadBalancers":
			writeTestXML(t, w, queryResultEnvelope("DescribeLoadBalancers", `<LoadBalancers><member><LoadBalancerArn>`+lbARN+`</LoadBalancerArn><LoadBalancerName>api</LoadBalancerName><Type>application</Type></member></LoadBalancers>`))
		case "DescribeLoadBalancerAttributes":
			serveQueryError(t, w, http.StatusInternalServerError, "InternalFailure")
		default:
			t.Errorf("unexpected ELBv2 action %q", r.Form.Get("Action"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	_, err := listELBV2(context.Background(), attrFatalCfg)
	if err == nil {
		t.Fatal("expected fatal DescribeLoadBalancerAttributes 5xx error")
	}
	var denied *optionalReadDenied
	if errors.As(err, &denied) {
		t.Fatalf("DescribeLoadBalancerAttributes 5xx must not downgrade to optionalReadDenied: %v", err)
	}

	healthFatalCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		switch r.Form.Get("Action") {
		case "DescribeLoadBalancers":
			writeTestXML(t, w, queryResultEnvelope("DescribeLoadBalancers", `<LoadBalancers></LoadBalancers>`))
		case "DescribeTargetGroups":
			writeTestXML(t, w, queryResultEnvelope("DescribeTargetGroups", `<TargetGroups><member><TargetGroupArn>`+tgARN+`</TargetGroupArn><TargetGroupName>api-tg</TargetGroupName></member></TargetGroups>`))
		case "DescribeTargetHealth":
			serveQueryError(t, w, http.StatusInternalServerError, "InternalFailure")
		default:
			t.Errorf("unexpected ELBv2 action %q", r.Form.Get("Action"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	_, err = listELBV2(context.Background(), healthFatalCfg)
	if err == nil {
		t.Fatal("expected fatal DescribeTargetHealth 5xx error")
	}
	if errors.As(err, &denied) {
		t.Fatalf("DescribeTargetHealth 5xx must not downgrade to optionalReadDenied: %v", err)
	}
}

func TestELBv2PaginationCapsEmitWarningsAcrossAllFourPaginators(t *testing.T) {
	t.Parallel()

	const lbARN = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/api/1111"
	const listenerARN = "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/api/1111/aaaa"

	counts := map[string]int{}
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		action := r.Form.Get("Action")
		counts[action]++
		if counts[action] > maxLivePaginationPages+2 {
			t.Errorf("unbounded ELBv2 pagination on %s (%d calls)", action, counts[action])
			serveQueryError(t, w, http.StatusInternalServerError, "InternalFailure")
			return
		}
		next := fmt.Sprintf("<NextMarker>m-%d</NextMarker>", counts[action])
		switch action {
		case "DescribeLoadBalancers":
			if counts[action] == 1 {
				writeTestXML(t, w, queryResultEnvelope(action, `<LoadBalancers><member><LoadBalancerArn>`+lbARN+`</LoadBalancerArn><LoadBalancerName>api</LoadBalancerName><Type>application</Type></member></LoadBalancers>`+next))
				return
			}
			writeTestXML(t, w, queryResultEnvelope(action, `<LoadBalancers></LoadBalancers>`+next))
		case "DescribeLoadBalancerAttributes":
			writeTestXML(t, w, queryResultEnvelope(action, `<Attributes></Attributes>`))
		case "DescribeListeners":
			if counts[action] == 1 {
				writeTestXML(t, w, queryResultEnvelope(action, `<Listeners><member><ListenerArn>`+listenerARN+`</ListenerArn><LoadBalancerArn>`+lbARN+`</LoadBalancerArn><Port>443</Port><Protocol>HTTPS</Protocol></member></Listeners>`+next))
				return
			}
			writeTestXML(t, w, queryResultEnvelope(action, `<Listeners></Listeners>`+next))
		case "DescribeRules":
			writeTestXML(t, w, queryResultEnvelope(action, `<Rules></Rules>`+next))
		case "DescribeTargetGroups":
			writeTestXML(t, w, queryResultEnvelope(action, `<TargetGroups></TargetGroups>`+next))
		default:
			t.Errorf("unexpected ELBv2 action %q", action)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "elbv2", "us-east-1", cfg, withoutIdentity(listELBV2))
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if res.State != sdk.ResultPartial {
		t.Fatalf("res.State = %q, want %q", res.State, sdk.ResultPartial)
	}
	warnings := findWarningFacts(res.Facts)
	gotOps := make(map[string]string, len(warnings))
	for _, wf := range warnings {
		if wf.Payload["warning_kind"] != awsv1.WarningKindLoaderFailed || wf.Payload["error_class"] != awsv1.ErrorClassLoaderError {
			t.Fatalf("unexpected warning taxonomy: %+v", wf.Payload)
		}
		attrs := nestedAttributesFromFact(t, wf)
		gotOps[fmt.Sprint(attrs["operation"])] = fmt.Sprint(attrs["effect"])
	}
	for _, op := range []string{"DescribeLoadBalancers", "DescribeListeners", "DescribeRules", "DescribeTargetGroups"} {
		if gotOps[op] != "pagination-cap-truncated" {
			t.Errorf("operation %s effect = %q, want pagination-cap-truncated (all=%v)", op, gotOps[op], gotOps)
		}
	}
}
