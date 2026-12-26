// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package codedeploy

import (
	"strings"
	"testing"

	awscloud "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// govBoundary returns a GovCloud boundary so the ARN builders must
// inherit the non-commercial partition in every test below.
func govBoundary() awscloud.Boundary {
	return awscloud.Boundary{AccountID: "123456789012", Region: "us-gov-west-1"}
}

// TestApplicationARNBuildersRejectBlankNames proves every ARN builder
// returns empty for a blank name instead of synthesizing an ARN with an
// empty resource segment.
func TestApplicationARNBuildersRejectBlankNames(t *testing.T) {
	t.Parallel()

	boundary := govBoundary()
	if got := applicationARN(boundary, "  "); got != "" {
		t.Errorf("applicationARN(blank) = %q, want empty", got)
	}
	if got := deploymentGroupARN(boundary, "app", ""); got != "" {
		t.Errorf("deploymentGroupARN(blank group) = %q, want empty", got)
	}
	if got := deploymentGroupARN(boundary, "", "group"); got != "" {
		t.Errorf("deploymentGroupARN(blank app) = %q, want empty", got)
	}
	if got := deploymentConfigARN(boundary, ""); got != "" {
		t.Errorf("deploymentConfigARN(blank) = %q, want empty", got)
	}
	if got := ecsServiceARN(boundary, "cluster", ""); got != "" {
		t.Errorf("ecsServiceARN(blank service) = %q, want empty", got)
	}
	if got := ecsServiceARN(boundary, "", "service"); got != "" {
		t.Errorf("ecsServiceARN(blank cluster) = %q, want empty", got)
	}
	if got := lambdaFunctionARN(boundary, "  "); got != "" {
		t.Errorf("lambdaFunctionARN(blank) = %q, want empty", got)
	}
	if got := deploymentARN(boundary, ""); got != "" {
		t.Errorf("deploymentARN(blank) = %q, want empty", got)
	}
}

// TestARNBuildersDeriveGovPartition proves every builder carries the
// boundary partition and the documented AWS ARN shape so the edges join
// the scanner nodes in GovCloud exactly as in commercial.
func TestARNBuildersDeriveGovPartition(t *testing.T) {
	t.Parallel()

	boundary := govBoundary()
	cases := []struct {
		name string
		got  string
		want string
	}{
		{"application", applicationARN(boundary, "app"), "arn:aws-us-gov:codedeploy:us-gov-west-1:123456789012:application:app"},
		{"deployment group", deploymentGroupARN(boundary, "app", "group"), "arn:aws-us-gov:codedeploy:us-gov-west-1:123456789012:deploymentgroup:app/group"},
		{"deployment config", deploymentConfigARN(boundary, "cfg"), "arn:aws-us-gov:codedeploy:us-gov-west-1:123456789012:deploymentconfig:cfg"},
		{"ecs service", ecsServiceARN(boundary, "cluster", "service"), "arn:aws-us-gov:ecs:us-gov-west-1:123456789012:service/cluster/service"},
		{"lambda function", lambdaFunctionARN(boundary, "fn"), "arn:aws-us-gov:lambda:us-gov-west-1:123456789012:function:fn"},
		{"deployment", deploymentARN(boundary, "d-1"), "arn:aws-us-gov:codedeploy:us-gov-west-1:123456789012:deployment:d-1"},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
		if !strings.HasPrefix(tc.got, "arn:aws-us-gov:") {
			t.Errorf("%s = %q, missing the GovCloud partition", tc.name, tc.got)
		}
	}
}
