// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/collector/marker"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestListECSEmitsTaskRunsOnEC2InstanceAndSkipsFargate(t *testing.T) {
	t.Parallel()

	const prefix = "arn:aws:ecs:us-east-1:123456789012:"
	clusterARN := prefix + "cluster/prod"
	ciARN := prefix + "container-instance/prod/ci-001"
	ec2TaskARN := prefix + "task/prod/task-ec2"
	fargateTaskARN := prefix + "task/prod/task-fargate"
	defARN := prefix + "task-definition/web:1"

	var describeBatches []int
	transport := ecsRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		target := request.Header.Get("X-Amz-Target")
		operation := target[strings.LastIndex(target, ".")+1:]
		var payload any
		switch operation {
		case "ListClusters":
			payload = map[string]any{"clusterArns": []string{clusterARN}}
		case "DescribeClusters":
			payload = map[string]any{"clusters": []map[string]any{{
				"clusterArn":                        clusterARN,
				"clusterName":                       "prod",
				"registeredContainerInstancesCount": 1,
			}}}
		case "ListServices":
			payload = map[string]any{"serviceArns": []string{}}
		case "ListTasks":
			payload = map[string]any{"taskArns": []string{ec2TaskARN, fargateTaskARN}}
		case "DescribeTasks":
			payload = map[string]any{"tasks": []map[string]any{
				{
					"taskArn":              ec2TaskARN,
					"clusterArn":           clusterARN,
					"taskDefinitionArn":    defARN,
					"launchType":           "EC2",
					"lastStatus":           "RUNNING",
					"containerInstanceArn": ciARN,
				},
				{
					"taskArn":           fargateTaskARN,
					"clusterArn":        clusterARN,
					"taskDefinitionArn": defARN,
					"launchType":        "FARGATE",
					"lastStatus":        "RUNNING",
				},
			}}
		case "DescribeTaskDefinition":
			payload = map[string]any{"taskDefinition": map[string]any{
				"taskDefinitionArn": defARN,
				"family":            "web",
				"revision":          1,
				"status":            "ACTIVE",
			}}
		case "ListContainerInstances":
			payload = map[string]any{"containerInstanceArns": []string{ciARN}}
		case "DescribeContainerInstances":
			var input struct {
				Cluster            string   `json:"cluster"`
				ContainerInstances []string `json:"containerInstances"`
			}
			if err := json.NewDecoder(request.Body).Decode(&input); err != nil {
				return nil, err
			}
			describeBatches = append(describeBatches, len(input.ContainerInstances))
			payload = map[string]any{"containerInstances": []map[string]any{{
				"containerInstanceArn": ciARN,
				"ec2InstanceId":        "i-0abc1234def567890",
				"status":               "ACTIVE",
			}}}
		default:
			return nil, fmt.Errorf("unexpected ECS operation %q", target)
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/x-amz-json-1.1"}},
			Body:       io.NopCloser(strings.NewReader(string(body))),
			Request:    request,
		}, nil
	})

	cfg := aws.Config{Region: "us-east-1", Credentials: aws.AnonymousCredentials{}, HTTPClient: &http.Client{Transport: transport}, RetryMaxAttempts: 1}
	key, err := marker.NewKey([]byte("ecs-container-instance-test-key"))
	if err != nil {
		t.Fatal(err)
	}
	records, err := listECSWithIdentity(context.Background(), cfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, key)
	if err != nil {
		t.Fatalf("listECSWithIdentity() error = %v", err)
	}
	if len(describeBatches) != 1 || describeBatches[0] != 1 {
		t.Fatalf("DescribeContainerInstances batches = %v, want [1]", describeBatches)
	}

	var ec2TaskRow, fargateTaskRow *collector.Record
	for i := range records {
		row := &records[i]
		if row.Resource == nil || row.Resource.ResourceType != catalog.ResourceTypeECSTask {
			continue
		}
		switch row.Resource.ResourceID {
		case ec2TaskARN:
			ec2TaskRow = row
		case fargateTaskARN:
			fargateTaskRow = row
		}
	}
	if ec2TaskRow == nil || fargateTaskRow == nil {
		t.Fatalf("missing task rows: ec2=%v fargate=%v", ec2TaskRow != nil, fargateTaskRow != nil)
	}

	if ec2TaskRow.Resource.Attributes["ec2_instance_id"] != "i-0abc1234def567890" {
		t.Fatalf("ec2 task ec2_instance_id = %#v, want i-0abc1234def567890", ec2TaskRow.Resource.Attributes["ec2_instance_id"])
	}
	if ec2TaskRow.Resource.Attributes["container_instance_arn"] != ciARN {
		t.Fatalf("ec2 task container_instance_arn = %#v, want %q", ec2TaskRow.Resource.Attributes["container_instance_arn"], ciARN)
	}
	var foundPlacement bool
	for _, edge := range ec2TaskRow.Relationships {
		if edge.RelationshipType == catalog.RelationshipECSTaskRunsOnEC2Instance {
			foundPlacement = true
			if edge.SourceResourceID != ec2TaskARN || edge.SourceARN != ec2TaskARN ||
				edge.TargetResourceID != "i-0abc1234def567890" ||
				edge.TargetARN != "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc1234def567890" ||
				edge.TargetType != catalog.ResourceTypeEC2Instance ||
				edge.SourceRecordID != ec2TaskARN+"#ec2-instance#i-0abc1234def567890" {
				t.Fatalf("unexpected placement relationship: %+v", edge)
			}
		}
	}
	if !foundPlacement {
		t.Fatalf("missing %s relationship on EC2 task: %+v", catalog.RelationshipECSTaskRunsOnEC2Instance, ec2TaskRow.Relationships)
	}

	// Fargate task has no ContainerInstanceArn -> cleanly skipped.
	if _, ok := fargateTaskRow.Resource.Attributes["ec2_instance_id"]; ok {
		t.Fatalf("fargate task unexpectedly emitted ec2_instance_id: %#v", fargateTaskRow.Resource.Attributes)
	}
	for _, edge := range fargateTaskRow.Relationships {
		if edge.RelationshipType == catalog.RelationshipECSTaskRunsOnEC2Instance {
			t.Fatalf("fargate task unexpectedly emitted placement edge: %+v", edge)
		}
	}

	// Exercise full CollectReport -> AppendOutcomeFacts -> ValidateResult -> conformance.Run on happy path.
	_, res := collectSingleServiceOutcome(t, "ecs", "us-east-1", cfg, func(ctx context.Context, c aws.Config, id VerifiedIdentity) ([]collector.Record, error) {
		return listECSWithIdentity(ctx, c, id, key)
	})
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult(ECS placement) = %v", err)
	}
	report := conformance.Run(wave1ConformanceRequest(t, []sdk.Result{res}))
	if !report.OK() {
		t.Fatalf("conformance(ECS placement) findings = %#v, want passed", report.Findings)
	}
	placementFacts := findRelationshipFactsByType(res.Facts, catalog.RelationshipECSTaskRunsOnEC2Instance)
	if len(placementFacts) != 1 {
		t.Fatalf("placement relationship facts = %d, want 1", len(placementFacts))
	}
}

func TestListECSContainerInstancesBatchingChunksOf100AndAccessDeniedDegrades(t *testing.T) {
	t.Parallel()

	const prefix = "arn:aws-us-gov:ecs:us-gov-west-1:123456789012:"
	clusterARN := prefix + "cluster/gov-prod"
	defARN := prefix + "task-definition/worker:1"
	taskARN := prefix + "task/gov-prod/task-105"

	ciARNs := make([]string, 105)
	for i := range ciARNs {
		ciARNs[i] = fmt.Sprintf("%scontainer-instance/gov-prod/ci-%03d", prefix, i)
	}

	var batches []int
	transport := ecsRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		target := request.Header.Get("X-Amz-Target")
		operation := target[strings.LastIndex(target, ".")+1:]
		var payload any
		switch operation {
		case "ListClusters":
			payload = map[string]any{"clusterArns": []string{clusterARN}}
		case "DescribeClusters":
			payload = map[string]any{"clusters": []map[string]any{{
				"clusterArn":                        clusterARN,
				"clusterName":                       "gov-prod",
				"registeredContainerInstancesCount": 105,
			}}}
		case "ListServices":
			payload = map[string]any{"serviceArns": []string{}}
		case "ListTasks":
			payload = map[string]any{"taskArns": []string{taskARN}}
		case "DescribeTasks":
			payload = map[string]any{"tasks": []map[string]any{{
				"taskArn":              taskARN,
				"clusterArn":           clusterARN,
				"taskDefinitionArn":    defARN,
				"launchType":           "EC2",
				"lastStatus":           "RUNNING",
				"containerInstanceArn": ciARNs[104],
			}}}
		case "DescribeTaskDefinition":
			payload = map[string]any{"taskDefinition": map[string]any{
				"taskDefinitionArn": defARN, "family": "worker", "revision": 1, "status": "ACTIVE",
			}}
		case "ListContainerInstances":
			var input struct {
				NextToken string `json:"nextToken"`
			}
			if err := json.NewDecoder(request.Body).Decode(&input); err != nil {
				return nil, err
			}
			if input.NextToken == "" {
				payload = map[string]any{"containerInstanceArns": ciARNs[:100], "nextToken": "p2"}
			} else {
				payload = map[string]any{"containerInstanceArns": ciARNs[100:]}
			}
		case "DescribeContainerInstances":
			var input struct {
				ContainerInstances []string `json:"containerInstances"`
			}
			if err := json.NewDecoder(request.Body).Decode(&input); err != nil {
				return nil, err
			}
			batches = append(batches, len(input.ContainerInstances))
			out := make([]map[string]any, 0, len(input.ContainerInstances))
			for _, arn := range input.ContainerInstances {
				suffix := arn[strings.LastIndex(arn, "/")+1:]
				out = append(out, map[string]any{
					"containerInstanceArn": arn,
					"ec2InstanceId":        "i-" + suffix,
				})
			}
			payload = map[string]any{"containerInstances": out}
		default:
			return nil, fmt.Errorf("unexpected ECS operation %q", target)
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/x-amz-json-1.1"}},
			Body:       io.NopCloser(strings.NewReader(string(body))),
			Request:    request,
		}, nil
	})

	cfg := aws.Config{Region: "us-gov-west-1", Credentials: aws.AnonymousCredentials{}, HTTPClient: &http.Client{Transport: transport}, RetryMaxAttempts: 1}
	key, err := marker.NewKey([]byte("ecs-container-instance-batch-key"))
	if err != nil {
		t.Fatal(err)
	}
	records, err := listECSWithIdentity(context.Background(), cfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws-us-gov"}, key)
	if err != nil {
		t.Fatalf("listECSWithIdentity(govcloud) error = %v", err)
	}
	if len(batches) != 2 || batches[0] != 100 || batches[1] != 5 {
		t.Fatalf("DescribeContainerInstances chunks = %v, want [100 5]", batches)
	}
	var foundGovEdge bool
	for _, row := range records {
		for _, edge := range row.Relationships {
			if edge.RelationshipType == catalog.RelationshipECSTaskRunsOnEC2Instance {
				foundGovEdge = true
				wantARN := "arn:aws-us-gov:ec2:us-gov-west-1:123456789012:instance/i-ci-104"
				if edge.TargetARN != wantARN {
					t.Fatalf("GovCloud TargetARN = %q, want %q", edge.TargetARN, wantARN)
				}
			}
		}
	}
	if !foundGovEdge {
		t.Fatal("missing GovCloud task -> EC2 placement relationship")
	}

	// Verify graceful degradation when ListContainerInstances returns AccessDeniedException.
	deniedTransport := ecsRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		target := request.Header.Get("X-Amz-Target")
		operation := target[strings.LastIndex(target, ".")+1:]
		if operation == "ListContainerInstances" {
			return &http.Response{
				StatusCode: http.StatusBadRequest,
				Header:     http.Header{"Content-Type": []string{"application/x-amz-json-1.1"}},
				Body:       io.NopCloser(strings.NewReader(`{"__type":"AccessDeniedException","message":"not authorized"}`)),
				Request:    request,
			}, nil
		}
		return transport.RoundTrip(request)
	})
	deniedCfg := aws.Config{Region: "us-gov-west-1", Credentials: aws.AnonymousCredentials{}, HTTPClient: &http.Client{Transport: deniedTransport}, RetryMaxAttempts: 1}
	deniedRecords, deniedErr := listECSWithIdentity(context.Background(), deniedCfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws-us-gov"}, key)
	var optDenied *optionalReadDenied
	if !errors.As(deniedErr, &optDenied) || len(optDenied.denials) != 1 {
		t.Fatalf("expected single optionalReadDenied on ListContainerInstances AccessDenied, got %v", deniedErr)
	}
	if optDenied.denials[0].operation != "ListContainerInstances" ||
		optDenied.denials[0].resource != clusterARN ||
		optDenied.denials[0].warningKind != awsv1.WarningKindPermissionDenied {
		t.Fatalf("unexpected denial: %+v", optDenied.denials[0])
	}
	var keptTask bool
	for _, row := range deniedRecords {
		if row.Resource != nil && row.Resource.ResourceID == taskARN {
			keptTask = true
		}
	}
	if !keptTask {
		t.Fatal("ECS task record lost on ListContainerInstances AccessDenied")
	}

	// Also verify DescribeContainerInstances AccessDenied degrades cleanly through CollectReport.
	descDeniedTransport := ecsRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		target := request.Header.Get("X-Amz-Target")
		operation := target[strings.LastIndex(target, ".")+1:]
		if operation == "DescribeContainerInstances" {
			return &http.Response{
				StatusCode: http.StatusBadRequest,
				Header:     http.Header{"Content-Type": []string{"application/x-amz-json-1.1"}},
				Body:       io.NopCloser(strings.NewReader(`{"__type":"AccessDeniedException","message":"not authorized"}`)),
				Request:    request,
			}, nil
		}
		return transport.RoundTrip(request)
	})
	descDeniedCfg := aws.Config{Region: "us-gov-west-1", Credentials: aws.AnonymousCredentials{}, HTTPClient: &http.Client{Transport: descDeniedTransport}, RetryMaxAttempts: 1}
	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return descDeniedCfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws-us-gov"}, nil
		},
		Loaders: map[string]Loader{"ecs": func(ctx context.Context, cfg aws.Config, id VerifiedIdentity) ([]collector.Record, error) {
			return listECSWithIdentity(ctx, cfg, id, key)
		}},
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID: "123456789012",
		Regions:   []string{"us-gov-west-1"},
		Services:  []string{"ecs"},
	})
	if err != nil {
		t.Fatalf("CollectReport(DescribeContainerInstances denied) error = %v", err)
	}
	res := appendOutcomeToSDKResult(t, "123456789012", outcome)
	if res.State != sdk.ResultPartial {
		t.Fatalf("res.State = %q, want partial", res.State)
	}
	if len(findResourceFactsByType(res.Facts, catalog.ResourceTypeECSTask)) != 1 {
		t.Fatal("expected ECS task fact despite DescribeContainerInstances denial")
	}
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 1 ||
		nestedAttributesFromFact(t, warnings[0])["operation"] != "DescribeContainerInstances" ||
		nestedAttributesFromFact(t, warnings[0])["resource"] != clusterARN {
		t.Fatalf("unexpected DescribeContainerInstances denial warnings: %+v", warnings)
	}
}

func TestListECSSkipsContainerInstanceLookupWhenClusterHasNoTasks(t *testing.T) {
	t.Parallel()

	const clusterARN = "arn:aws:ecs:us-east-1:123456789012:cluster/idle"
	var ciCalls int
	transport := ecsRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		target := request.Header.Get("X-Amz-Target")
		operation := target[strings.LastIndex(target, ".")+1:]
		var payload any
		switch operation {
		case "ListClusters":
			payload = map[string]any{"clusterArns": []string{clusterARN}}
		case "DescribeClusters":
			payload = map[string]any{"clusters": []map[string]any{{
				"clusterArn":                        clusterARN,
				"clusterName":                       "idle",
				"registeredContainerInstancesCount": 3,
			}}}
		case "ListServices":
			payload = map[string]any{"serviceArns": []string{}}
		case "ListTasks":
			payload = map[string]any{"taskArns": []string{}}
		case "ListContainerInstances", "DescribeContainerInstances":
			ciCalls++
			payload = map[string]any{}
		default:
			return nil, fmt.Errorf("unexpected ECS operation %q", target)
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/x-amz-json-1.1"}},
			Body:       io.NopCloser(strings.NewReader(string(body))),
			Request:    request,
		}, nil
	})

	cfg := aws.Config{Region: "us-east-1", Credentials: aws.AnonymousCredentials{}, HTTPClient: &http.Client{Transport: transport}, RetryMaxAttempts: 1}
	key, err := marker.NewKey([]byte("ecs-idle-cluster-test-key"))
	if err != nil {
		t.Fatal(err)
	}
	records, err := listECSWithIdentity(context.Background(), cfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, key)
	if err != nil {
		t.Fatalf("listECSWithIdentity(idle) error = %v", err)
	}
	if ciCalls != 0 {
		t.Fatalf("container-instance API calls on idle cluster = %d, want 0", ciCalls)
	}
	if len(records) != 1 {
		t.Fatalf("idle cluster records = %d, want 1", len(records))
	}
}

func TestECSDescribeContainerInstancesFailuresEmitGapWarning(t *testing.T) {
	t.Parallel()

	const (
		clusterARN = "arn:aws:ecs:us-east-1:123456789012:cluster/prod"
		ciARN      = "arn:aws:ecs:us-east-1:123456789012:container-instance/prod/ci-missing"
		taskARN    = "arn:aws:ecs:us-east-1:123456789012:task/prod/task-1"
	)
	transport := ecsRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		target := request.Header.Get("X-Amz-Target")
		operation := target[strings.LastIndex(target, ".")+1:]
		var payload any
		switch operation {
		case "ListClusters":
			payload = map[string]any{"clusterArns": []string{clusterARN}}
		case "DescribeClusters":
			payload = map[string]any{"clusters": []map[string]any{{"clusterArn": clusterARN, "clusterName": "prod", "registeredContainerInstancesCount": 1}}}
		case "ListServices":
			payload = map[string]any{"serviceArns": []string{}}
		case "ListTasks":
			payload = map[string]any{"taskArns": []string{taskARN}}
		case "DescribeTasks":
			payload = map[string]any{"tasks": []map[string]any{{"taskArn": taskARN, "clusterArn": clusterARN, "containerInstanceArn": ciARN, "launchType": "EC2"}}}
		case "ListContainerInstances":
			payload = map[string]any{"containerInstanceArns": []string{ciARN}}
		case "DescribeContainerInstances":
			payload = map[string]any{"containerInstances": []any{}, "failures": []map[string]any{{"arn": ciARN, "reason": "MISSING"}}}
		default:
			return nil, fmt.Errorf("unexpected ECS operation %q", target)
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/x-amz-json-1.1"}}, Body: io.NopCloser(strings.NewReader(string(body))), Request: request}, nil
	})
	cfg := aws.Config{Region: "us-east-1", Credentials: aws.AnonymousCredentials{}, HTTPClient: &http.Client{Transport: transport}, RetryMaxAttempts: 1}
	key, err := marker.NewKey([]byte("ecs-ci-gap-test-key"))
	if err != nil {
		t.Fatal(err)
	}
	records, err := listECSWithIdentity(context.Background(), cfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, key)
	if len(records) != 2 {
		t.Fatalf("records = %d, want 2 (cluster + task)", len(records))
	}
	var denied *optionalReadDenied
	if !errors.As(err, &denied) || len(denied.denials) != 1 || denied.denials[0].effect != "container-instances-undescribed" || denied.denials[0].attributes["reasons"] != "MISSINGx1" {
		t.Fatalf("listECSWithIdentity(CI failure) err = %v, want container-instances-undescribed with MISSINGx1", err)
	}
}
