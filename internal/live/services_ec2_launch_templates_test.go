// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsec2 "github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestEC2LaunchTemplatesMetadataIMDSSecurityGroupsAndUserDataExcluded(t *testing.T) {
	t.Parallel()

	ltCalls := 0
	verCalls := 0
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		action := r.Form.Get("Action")
		switch action {
		case "DescribeLaunchTemplates":
			ltCalls++
			if r.Form.Get("NextToken") == "" {
				writeTestXML(t, w, `<DescribeLaunchTemplatesResponse><requestId>r1</requestId><nextToken>p2</nextToken><launchTemplates><item><launchTemplateId>lt-001</launchTemplateId><launchTemplateName>web-lt</launchTemplateName><defaultVersionNumber>2</defaultVersionNumber><latestVersionNumber>3</latestVersionNumber><tagSet><item><key>env</key><value>prod</value></item></tagSet></item></launchTemplates></DescribeLaunchTemplatesResponse>`)
				return
			}
			writeTestXML(t, w, `<DescribeLaunchTemplatesResponse><requestId>r2</requestId><launchTemplates><item><launchTemplateId>lt-002</launchTemplateId><launchTemplateName>worker-lt</launchTemplateName><defaultVersionNumber>1</defaultVersionNumber><latestVersionNumber>2</latestVersionNumber></item></launchTemplates></DescribeLaunchTemplatesResponse>`)
		case "DescribeLaunchTemplateVersions":
			verCalls++
			writeTestXML(t, w, `<DescribeLaunchTemplateVersionsResponse><requestId>r3</requestId><launchTemplateVersionSet>
<item><launchTemplateId>lt-001</launchTemplateId><versionNumber>2</versionNumber><defaultVersion>true</defaultVersion><launchTemplateData>
<metadataOptions><httpTokens>required</httpTokens><httpEndpoint>enabled</httpEndpoint><httpPutResponseHopLimit>2</httpPutResponseHopLimit></metadataOptions>
<iamInstanceProfile><arn>arn:aws:iam::123456789012:instance-profile/web-profile</arn></iamInstanceProfile>
<securityGroupIdSet><item>sg-111</item><item>sg-222</item></securityGroupIdSet>
<networkInterfaceSet><item><groupSet><groupId>sg-222</groupId><groupId>sg-333</groupId></groupSet></item></networkInterfaceSet>
<userData>c2VjcmV0LXBhc3N3b3JkLWRvLW5vdC1lbWl0</userData>
</launchTemplateData></item>
<item><launchTemplateId>lt-001</launchTemplateId><versionNumber>3</versionNumber><defaultVersion>false</defaultVersion><launchTemplateData>
<metadataOptions><httpTokens>optional</httpTokens><httpEndpoint>enabled</httpEndpoint></metadataOptions>
</launchTemplateData></item>
<item><launchTemplateId>lt-002</launchTemplateId><versionNumber>2</versionNumber><defaultVersion>false</defaultVersion><launchTemplateData>
<metadataOptions><httpTokens>optional</httpTokens><httpEndpoint>disabled</httpEndpoint><httpPutResponseHopLimit>1</httpPutResponseHopLimit></metadataOptions>
<securityGroupIdSet><item>sg-999</item></securityGroupIdSet>
</launchTemplateData></item>
</launchTemplateVersionSet></DescribeLaunchTemplateVersionsResponse>`)
		default:
			writeTestXML(t, w, `<`+action+`Response><requestId>ok</requestId></`+action+`Response>`)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "ec2", "us-east-1", cfg, listEC2)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if ltCalls != 2 || verCalls != 1 {
		t.Fatalf("DescribeLaunchTemplates calls=%d DescribeLaunchTemplateVersions calls=%d, want 2/1", ltCalls, verCalls)
	}
	facts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeEC2LaunchTemplate)
	if len(facts) != 2 {
		t.Fatalf("got %d aws_ec2_launch_template facts, want 2", len(facts))
	}
	raw, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "c2VjcmV0LXBhc3N3b3Jk") || strings.Contains(strings.ToLower(string(raw)), "userdata") {
		t.Fatalf("UserData leaked into serialized launch template facts: %s", string(raw))
	}

	decoded1, err := awsv1.DecodeResourceEC2LaunchTemplateAttributes(decodeFactResource(t, facts[0]))
	if err != nil {
		t.Fatalf("DecodeResourceEC2LaunchTemplateAttributes(lt-001) = %v", err)
	}
	if aws.ToInt64(decoded1.DefaultVersionNumber) != 2 || aws.ToInt64(decoded1.LatestVersionNumber) != 3 {
		t.Fatalf("lt-001 versions = %+v", decoded1)
	}
	if decoded1.IMDSHTTPTokens != "required" || decoded1.IMDSHTTPEndpoint != "enabled" || aws.ToInt64(decoded1.IMDSHTTPPutHopLimit) != 2 {
		t.Fatalf("lt-001 IMDS = %+v", decoded1)
	}
	if decoded1.InstanceProfileARN != "arn:aws:iam::123456789012:instance-profile/web-profile" {
		t.Fatalf("lt-001 profile = %q", decoded1.InstanceProfileARN)
	}
	if len(decoded1.SecurityGroupIDs) != 3 {
		t.Fatalf("lt-001 sg_ids = %v, want 3 deduplicated IDs", decoded1.SecurityGroupIDs)
	}

	decoded2, err := awsv1.DecodeResourceEC2LaunchTemplateAttributes(decodeFactResource(t, facts[1]))
	if err != nil {
		t.Fatalf("DecodeResourceEC2LaunchTemplateAttributes(lt-002) = %v", err)
	}
	if decoded2.IMDSHTTPEndpoint != "disabled" || decoded2.IMDSHTTPTokens != "optional" || aws.ToInt64(decoded2.IMDSHTTPPutHopLimit) != 1 {
		t.Fatalf("lt-002 fallback latest version = %+v", decoded2)
	}
}

func TestEC2LaunchTemplatesOptionalDenialDegradesCleanly(t *testing.T) {
	t.Parallel()

	t.Run("describe templates denied keeps EC2 instances", func(t *testing.T) {
		t.Parallel()
		cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Error(err)
				return
			}
			w.Header().Set("Content-Type", "text/xml")
			action := r.Form.Get("Action")
			switch action {
			case "DescribeInstances":
				writeTestXML(t, w, amiInstancesXML(`<item><instanceId>i-abc</instanceId><instanceState><name>running</name></instanceState></item>`))
			case "DescribeLaunchTemplates":
				serveEC2QueryError(t, w, http.StatusForbidden, "UnauthorizedOperation")
			default:
				writeTestXML(t, w, `<`+action+`Response><requestId>ok</requestId></`+action+`Response>`)
			}
		}))
		outcome, res := collectSingleServiceOutcome(t, "ec2", "us-east-1", cfg, listEC2)
		if len(outcome.Resources) == 0 {
			t.Fatal("expected EC2 instance resources despite launch-template denial")
		}
		warnings := findWarningFacts(res.Facts)
		if len(warnings) != 1 {
			t.Fatalf("warnings = %d, want 1", len(warnings))
		}
		if warnings[0].Payload["service_kind"] != "ec2" ||
			warnings[0].Payload["warning_kind"] != awsv1.WarningKindPermissionDenied ||
			warnings[0].Payload["error_class"] != awsv1.ErrorClassAccessDenied {
			t.Fatalf("warning = %+v", warnings[0].Payload)
		}
		nested := nestedAttributesFromFact(t, warnings[0])
		if nested["operation"] != "DescribeLaunchTemplates" || nested["error_code"] != "UnauthorizedOperation" {
			t.Fatalf("nested warning = %+v", nested)
		}
	})

	t.Run("describe versions denied keeps launch template shells", func(t *testing.T) {
		t.Parallel()
		cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Error(err)
				return
			}
			w.Header().Set("Content-Type", "text/xml")
			action := r.Form.Get("Action")
			switch action {
			case "DescribeLaunchTemplates":
				writeTestXML(t, w, `<DescribeLaunchTemplatesResponse><requestId>r1</requestId><launchTemplates><item><launchTemplateId>lt-999</launchTemplateId><launchTemplateName>bare-lt</launchTemplateName><defaultVersionNumber>1</defaultVersionNumber><latestVersionNumber>1</latestVersionNumber></item></launchTemplates></DescribeLaunchTemplatesResponse>`)
			case "DescribeLaunchTemplateVersions":
				serveEC2QueryError(t, w, http.StatusForbidden, "AccessDenied")
			default:
				writeTestXML(t, w, `<`+action+`Response><requestId>ok</requestId></`+action+`Response>`)
			}
		}))
		_, res := collectSingleServiceOutcome(t, "ec2", "us-east-1", cfg, listEC2)
		facts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeEC2LaunchTemplate)
		if len(facts) != 1 {
			t.Fatalf("got %d launch templates, want 1", len(facts))
		}
		warnings := findWarningFacts(res.Facts)
		if len(warnings) != 1 {
			t.Fatalf("got %d warnings, want 1", len(warnings))
		}
		nested := nestedAttributesFromFact(t, warnings[0])
		if nested["operation"] != "DescribeLaunchTemplateVersions" || nested["error_code"] != "AccessDenied" {
			t.Fatalf("nested warning = %+v", nested)
		}
	})
}

func TestEC2LaunchTemplatesPaginationCapDegradesCleanly(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		action := r.Form.Get("Action")
		if action == "DescribeLaunchTemplates" {
			writeTestXML(t, w, `<DescribeLaunchTemplatesResponse><requestId>loop</requestId><nextToken>loop-token</nextToken><launchTemplates><item><launchTemplateId>lt-loop</launchTemplateId><launchTemplateName>lt-loop</launchTemplateName><defaultVersionNumber>1</defaultVersionNumber><latestVersionNumber>1</latestVersionNumber></item></launchTemplates></DescribeLaunchTemplatesResponse>`)
			return
		}
		writeTestXML(t, w, `<`+action+`Response><requestId>ok</requestId></`+action+`Response>`)
	}))
	_, res := collectSingleServiceOutcome(t, "ec2", "us-east-1", cfg, listEC2)
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 1 {
		t.Fatalf("warnings = %d, want 1 truncation warning", len(warnings))
	}
	if warnings[0].Payload["warning_kind"] != awsv1.WarningKindLoaderFailed {
		t.Fatalf("warning = %+v", warnings[0].Payload)
	}
}

func TestHomeEC2LaunchTemplate(t *testing.T) {
	t.Parallel()
	row := launchTemplateRecord(
		ec2types.LaunchTemplate{
			LaunchTemplateId:     aws.String("lt-home"),
			LaunchTemplateName:   aws.String("home"),
			DefaultVersionNumber: aws.Int64(1),
			LatestVersionNumber:  aws.Int64(1),
		},
		nil,
		"us-east-1",
		VerifiedIdentity{AccountID: "123456789012", Partition: "aws"},
	)
	if row.Resource == nil || row.Resource.ResourceType != awsv1.ResourceTypeEC2LaunchTemplate || !row.TypedOnly {
		t.Fatalf("launchTemplateRecord = %+v", row)
	}
}

func TestEC2LaunchTemplatesFatalErrors(t *testing.T) {
	t.Parallel()

	id := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	fatalCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveEC2QueryError(t, w, http.StatusInternalServerError, "InternalError")
	}))
	if recs, den, err := listEC2LaunchTemplates(context.Background(), awsec2.NewFromConfig(fatalCfg), "us-east-1", id); err == nil || len(recs) != 0 || den != nil {
		t.Fatalf("expected fatal DescribeLaunchTemplates error, got recs=%v den=%v err=%v", recs, den, err)
	}

	fatalVerCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		if r.Form.Get("Action") == "DescribeLaunchTemplates" {
			writeTestXML(t, w, `<DescribeLaunchTemplatesResponse><requestId>r1</requestId><launchTemplates><item><launchTemplateId>lt-1</launchTemplateId></item></launchTemplates></DescribeLaunchTemplatesResponse>`)
			return
		}
		serveEC2QueryError(t, w, http.StatusInternalServerError, "InternalError")
	}))
	if recs, den, err := listEC2LaunchTemplates(context.Background(), awsec2.NewFromConfig(fatalVerCfg), "us-east-1", id); err == nil || len(recs) != 0 || den != nil {
		t.Fatalf("expected fatal DescribeLaunchTemplateVersions error, got recs=%v den=%v err=%v", recs, den, err)
	}
}
