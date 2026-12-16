// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestEC2InstanceEnrichmentNonSSMMetadataAndSanitizedDisplayName(t *testing.T) {
	t.Parallel()

	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	instance := ec2types.Instance{
		InstanceId:      aws.String("i-0abc1234def567890"),
		ImageId:         aws.String("ami-0123456789abcdef0"),
		Platform:        ec2types.PlatformValuesWindows,
		PlatformDetails: aws.String("Windows with SQL Server Enterprise"),
		Architecture:    ec2types.ArchitectureValuesX8664,
		State:           &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
		Tags: []ec2types.Tag{
			{Key: aws.String("env"), Value: aws.String("prod")},
			{Key: aws.String("Name"), Value: aws.String("  billing-api\t\nworker\x00-01  ")},
		},
	}

	row := instanceRecord(instance, "us-east-1", identity)
	if row.Resource == nil {
		t.Fatal("instance typed resource missing")
	}
	res := row.Resource
	if res.Name != "i-0abc1234def567890" {
		t.Fatalf("resource.Name = %q, want bare instance ID preserved", res.Name)
	}
	if res.Attributes["ami_id"] != "ami-0123456789abcdef0" {
		t.Fatalf("ami_id = %#v", res.Attributes["ami_id"])
	}
	if res.Attributes["platform"] != "Windows" {
		t.Fatalf("platform = %#v, want Windows", res.Attributes["platform"])
	}
	if res.Attributes["platform_details"] != "Windows with SQL Server Enterprise" {
		t.Fatalf("platform_details = %#v, want Windows with SQL Server Enterprise", res.Attributes["platform_details"])
	}
	if res.Attributes["architecture"] != "x86_64" {
		t.Fatalf("architecture = %#v, want x86_64", res.Attributes["architecture"])
	}
	if res.Attributes["display_name"] != "billing-api worker-01" {
		t.Fatalf("display_name = %#v, want %q", res.Attributes["display_name"], "billing-api worker-01")
	}
}

func TestEC2InstanceDisplayNameSanitizationDropsSecretsAndBoundsLength(t *testing.T) {
	t.Parallel()

	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	secretNames := []string{
		"prod-db password=hunter2",
		"app-api_key: supersecret",
		"svc-token-holder",
		"https://admin:pass123@db.example.invalid/app",
		"admin:pass123@db.example.invalid/app",
		"node-AKIAIOSFODNN7EXAMPLE",
		"node_AKIAIOSFODNN7EXAMPLE",
		"bearer-auth-node",
	}
	for _, bad := range secretNames {
		row := instanceRecord(ec2types.Instance{
			InstanceId: aws.String("i-secret"),
			ImageId:    aws.String("ami-111"),
			Tags:       []ec2types.Tag{{Key: aws.String("Name"), Value: aws.String(bad)}},
		}, "us-east-1", identity)
		if _, present := row.Resource.Attributes["display_name"]; present {
			t.Errorf("secret-shaped Name %q was emitted as display_name: %#v", bad, row.Resource.Attributes["display_name"])
		}
		raw, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), bad) {
			t.Errorf("secret-shaped Name %q leaked into serialized record: %s", bad, raw)
		}
	}

	// Absent or blank Name tag omits display_name without breaking identity.
	bare := instanceRecord(ec2types.Instance{
		InstanceId: aws.String("i-bare"),
		ImageId:    aws.String("ami-111"),
		Tags:       []ec2types.Tag{{Key: aws.String("Name"), Value: aws.String("   \t\r\n  ")}},
	}, "us-east-1", identity)
	if _, present := bare.Resource.Attributes["display_name"]; present {
		t.Fatalf("blank Name emitted display_name: %#v", bare.Resource.Attributes)
	}
	if bare.Resource.Name != "i-bare" || bare.Name != "i-bare" {
		t.Fatalf("bare instance fell back incorrectly: resource.Name=%q record.Name=%q", bare.Resource.Name, bare.Name)
	}

	// Overlong Name tag is bounded cleanly.
	longName := strings.Repeat("a", 300)
	bounded := instanceRecord(ec2types.Instance{
		InstanceId: aws.String("i-long"),
		ImageId:    aws.String("ami-111"),
		Tags:       []ec2types.Tag{{Key: aws.String("Name"), Value: aws.String(longName)}},
	}, "us-east-1", identity)
	got, ok := bounded.Resource.Attributes["display_name"].(string)
	if !ok || got == "" || len([]rune(got)) > 128 {
		t.Fatalf("bounded display_name len=%d, want 1..128", len([]rune(got)))
	}
}

func TestEC2InstanceLaunchTemplateAndAutoScalingGroupTagsAndEdge(t *testing.T) {
	t.Parallel()

	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	instance := ec2types.Instance{
		InstanceId: aws.String("i-0abc1234def567890"),
		ImageId:    aws.String("ami-0123456789abcdef0"),
		State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
		Tags: []ec2types.Tag{
			{Key: aws.String("Name"), Value: aws.String("asg-web")},
			{Key: aws.String("aws:ec2launchtemplate:id"), Value: aws.String(" lt-0123456789abcdef0 ")},
			{Key: aws.String("aws:autoscaling:groupName"), Value: aws.String("  asg-web-prod\x00  ")},
		},
	}

	row := instanceRecord(instance, "us-east-1", identity)
	if row.Resource == nil {
		t.Fatal("instance typed resource missing")
	}
	if row.Resource.Attributes["launch_template_id"] != "lt-0123456789abcdef0" {
		t.Fatalf("launch_template_id = %#v, want lt-0123456789abcdef0", row.Resource.Attributes["launch_template_id"])
	}
	if row.Resource.Attributes["autoscaling_group_name"] != "asg-web-prod" {
		t.Fatalf("autoscaling_group_name = %#v, want asg-web-prod", row.Resource.Attributes["autoscaling_group_name"])
	}
	if row.Relationship == nil || row.Relationship.RelationshipType != catalog.RelationshipEC2InstanceUsesAMI {
		t.Fatalf("existing AMI relationship disturbed = %#v", row.Relationship)
	}
	if len(row.Relationships) != 1 {
		t.Fatalf("len(Relationships) = %d, want 1 (%#v)", len(row.Relationships), row.Relationships)
	}
	edge := row.Relationships[0]
	wantSourceARN := "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc1234def567890"
	if edge.RelationshipType != catalog.RelationshipEC2InstanceUsesLaunchTemplate ||
		edge.SourceResourceID != "i-0abc1234def567890" ||
		edge.SourceARN != wantSourceARN ||
		edge.TargetResourceID != "lt-0123456789abcdef0" ||
		edge.TargetARN != "" ||
		edge.TargetType != awsv1.ResourceTypeEC2LaunchTemplate ||
		edge.SourceRecordID != "i-0abc1234def567890#launch-template#lt-0123456789abcdef0" {
		t.Fatalf("launch template relationship = %#v", edge)
	}

	// Partition-aware source ARN (aws-us-gov and aws-cn) with ID-keyed launch template target (empty TargetARN).
	for _, tc := range []struct{ region, partition, wantSourceARN string }{
		{"us-gov-west-1", "aws-us-gov", "arn:aws-us-gov:ec2:us-gov-west-1:123456789012:instance/i-0abc1234def567890"},
		{"cn-north-1", "aws-cn", "arn:aws-cn:ec2:cn-north-1:123456789012:instance/i-0abc1234def567890"},
	} {
		got := instanceRecord(instance, tc.region, VerifiedIdentity{AccountID: "123456789012", Partition: tc.partition})
		if len(got.Relationships) != 1 || got.Relationships[0].SourceARN != tc.wantSourceARN || got.Relationships[0].TargetARN != "" {
			t.Errorf("%s launch template relationship = %#v, want sourceARN=%q targetARN=\"\"", tc.region, got.Relationships, tc.wantSourceARN)
		}
	}

	// Malformed launch template IDs and secret-shaped ASG names are rejected fail-closed.
	for _, badLT := range []string{"", "  ", "lt-short", "lt-NOTHEX123456789", "lt-0123456789abcdef01", "AKIAIOSFODNN7EXAMPLE"} {
		bad := instanceRecord(ec2types.Instance{
			InstanceId: aws.String("i-badlt"),
			ImageId:    aws.String("ami-111"),
			Tags: []ec2types.Tag{
				{Key: aws.String("aws:ec2launchtemplate:id"), Value: aws.String(badLT)},
				{Key: aws.String("aws:autoscaling:groupName"), Value: aws.String("asg-password=hunter2")},
			},
		}, "us-east-1", identity)
		if _, ok := bad.Resource.Attributes["launch_template_id"]; ok {
			t.Errorf("malformed launch_template_id %q was accepted: %#v", badLT, bad.Resource.Attributes)
		}
		if _, ok := bad.Resource.Attributes["autoscaling_group_name"]; ok {
			t.Errorf("secret-shaped autoscaling_group_name was accepted: %#v", bad.Resource.Attributes)
		}
		if len(bad.Relationships) != 0 {
			t.Errorf("malformed launch_template_id %q emitted relationship: %#v", badLT, bad.Relationships)
		}
	}

	// Overlong ASG name is bounded cleanly to 255 runes.
	longASG := strings.Repeat("g", 400)
	boundedASG := instanceRecord(ec2types.Instance{
		InstanceId: aws.String("i-longasg"),
		ImageId:    aws.String("ami-111"),
		Tags:       []ec2types.Tag{{Key: aws.String("aws:autoscaling:groupName"), Value: aws.String(longASG)}},
	}, "us-east-1", identity)
	gotASG, ok := boundedASG.Resource.Attributes["autoscaling_group_name"].(string)
	if !ok || len([]rune(gotASG)) != 255 {
		t.Fatalf("bounded autoscaling_group_name len=%d, want 255", len([]rune(gotASG)))
	}
}

func TestEC2DescribeImagesBatchesInstanceAndLaunchTemplateAMIs(t *testing.T) {
	t.Parallel()

	instances := amiInstancesXML(
		`<item><instanceId>i-1</instanceId><imageId>ami-0123456789abcdef0</imageId>` +
			`<platformDetails>Linux/UNIX</platformDetails><architecture>arm64</architecture>` +
			`<tagSet><item><key>Name</key><value>web-01</value></item></tagSet></item>`)
	templatesXML := `<DescribeLaunchTemplatesResponse><requestId>r1</requestId><launchTemplates>` +
		`<item><launchTemplateId>lt-001</launchTemplateId><launchTemplateName>lt-ami</launchTemplateName><defaultVersionNumber>1</defaultVersionNumber><latestVersionNumber>1</latestVersionNumber></item>` +
		`<item><launchTemplateId>lt-002</launchTemplateId><launchTemplateName>lt-ssm</launchTemplateName><defaultVersionNumber>1</defaultVersionNumber><latestVersionNumber>1</latestVersionNumber></item>` +
		`</launchTemplates></DescribeLaunchTemplatesResponse>`
	versionsXML := `<DescribeLaunchTemplateVersionsResponse><requestId>r2</requestId><launchTemplateVersionSet>` +
		`<item><launchTemplateId>lt-001</launchTemplateId><versionNumber>1</versionNumber><defaultVersion>true</defaultVersion><launchTemplateData><imageId>ami-0123456789abcdef1</imageId></launchTemplateData></item>` +
		`<item><launchTemplateId>lt-002</launchTemplateId><versionNumber>1</versionNumber><defaultVersion>true</defaultVersion><launchTemplateData><imageId>resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64</imageId></launchTemplateData></item>` +
		`</launchTemplateVersionSet></DescribeLaunchTemplateVersionsResponse>`

	images := map[string]string{
		"ami-0123456789abcdef0": amiImageItem("ami-0123456789abcdef0",
			`<name>al2023-ami-arm64</name><platformDetails>Linux/UNIX</platformDetails><architecture>arm64</architecture><creationDate>2025-01-10T00:00:00.000Z</creationDate><deprecationTime>2027-01-10T00:00:00.000Z</deprecationTime>`),
		"ami-0123456789abcdef1": amiImageItem("ami-0123456789abcdef1",
			`<name>ubuntu-24.04-lts-amd64</name><platformDetails>Linux/UNIX</platformDetails><architecture>x86_64</architecture><creationDate>2025-03-01T12:00:00.000Z</creationDate>`),
	}

	describeCalls := 0
	var requestedIDs []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		action := r.Form.Get("Action")
		w.Header().Set("Content-Type", "text/xml")
		switch action {
		case "DescribeInstances":
			writeTestXML(t, w, instances)
		case "DescribeLaunchTemplates":
			writeTestXML(t, w, templatesXML)
		case "DescribeLaunchTemplateVersions":
			writeTestXML(t, w, versionsXML)
		case "DescribeImages":
			describeCalls++
			requested := map[string]bool{}
			for key, values := range r.Form {
				if strings.HasPrefix(key, "ImageId.") {
					for _, value := range values {
						requested[value] = true
						requestedIDs = append(requestedIDs, value)
					}
				}
			}
			var set strings.Builder
			for id, item := range images {
				if requested[id] {
					set.WriteString(item)
				}
			}
			writeTestXML(t, w, `<DescribeImagesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>x</requestId><imagesSet>`+set.String()+`</imagesSet></DescribeImagesResponse>`)
		default:
			writeTestXML(t, w, `<`+action+`Response><requestId>x</requestId></`+action+`Response>`)
		}
	}))
	t.Cleanup(server.Close)

	records, err := listEC2(context.Background(), amiTestConfig(server), VerifiedIdentity{AccountID: "123456789012", Partition: "aws"})
	if err != nil {
		t.Fatalf("listEC2() error = %v", err)
	}
	if describeCalls != 1 {
		t.Fatalf("DescribeImages calls = %d, want 1 combined batched call", describeCalls)
	}
	for _, id := range requestedIDs {
		if strings.HasPrefix(id, "resolve:ssm:") {
			t.Fatalf("DescribeImages sent non-AMI SSM ref %q", id)
		}
	}

	ltAMI := findAMIRecord(records, "ami-0123456789abcdef1")
	if ltAMI == nil {
		t.Fatal("launch-template AMI record ami-0123456789abcdef1 missing")
	}
	if ltAMI.Resource.Attributes["name"] != "ubuntu-24.04-lts-amd64" ||
		ltAMI.Resource.Attributes["platform_details"] != "Linux/UNIX" ||
		ltAMI.Resource.Attributes["architecture"] != "x86_64" ||
		ltAMI.Resource.Attributes["creation_date"] != "2025-03-01T12:00:00.000Z" {
		t.Fatalf("ami-0123456789abcdef1 attributes = %#v", ltAMI.Resource.Attributes)
	}

	var foundLT bool
	for _, row := range records {
		if row.Resource != nil && row.Resource.ResourceType == awsv1.ResourceTypeEC2LaunchTemplate && row.Resource.ResourceID == "lt-001" {
			foundLT = true
			if row.Resource.Attributes["ami_id"] != "ami-0123456789abcdef1" {
				t.Fatalf("lt-001 ami_id = %#v, want ami-0123456789abcdef1", row.Resource.Attributes["ami_id"])
			}
		}
	}
	if !foundLT {
		t.Fatal("lt-001 record missing")
	}

	_, res := collectSingleServiceOutcome(t, "ec2", "us-east-1", amiTestConfig(server), listEC2)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult(enriched EC2) = %v", err)
	}
	report := conformance.Run(wave1ConformanceRequest(t, []sdk.Result{res}))
	if !report.OK() {
		t.Fatalf("conformance(enriched EC2) findings = %#v, want passed", report.Findings)
	}
}

func TestEC2MalformedLaunchTemplateAndDescribeImagesAMIIDNeverAbortsScan(t *testing.T) {
	t.Parallel()

	t.Run("launch template malformed AMI ID skipped before DescribeImages", func(t *testing.T) {
		t.Parallel()
		templatesXML := `<DescribeLaunchTemplatesResponse><requestId>r1</requestId><launchTemplates>` +
			`<item><launchTemplateId>lt-good</launchTemplateId><launchTemplateName>lt-good</launchTemplateName><defaultVersionNumber>1</defaultVersionNumber><latestVersionNumber>1</latestVersionNumber></item>` +
			`<item><launchTemplateId>lt-bad</launchTemplateId><launchTemplateName>lt-bad</launchTemplateName><defaultVersionNumber>1</defaultVersionNumber><latestVersionNumber>1</latestVersionNumber></item>` +
			`<item><launchTemplateId>lt-short</launchTemplateId><launchTemplateName>lt-short</launchTemplateName><defaultVersionNumber>1</defaultVersionNumber><latestVersionNumber>1</latestVersionNumber></item>` +
			`</launchTemplates></DescribeLaunchTemplatesResponse>`
		versionsXML := `<DescribeLaunchTemplateVersionsResponse><requestId>r2</requestId><launchTemplateVersionSet>` +
			`<item><launchTemplateId>lt-good</launchTemplateId><versionNumber>1</versionNumber><defaultVersion>true</defaultVersion><launchTemplateData><imageId>ami-1234abcd</imageId></launchTemplateData></item>` +
			`<item><launchTemplateId>lt-bad</launchTemplateId><versionNumber>1</versionNumber><defaultVersion>true</defaultVersion><launchTemplateData><imageId>ami-placeholder</imageId></launchTemplateData></item>` +
			`<item><launchTemplateId>lt-short</launchTemplateId><versionNumber>1</versionNumber><defaultVersion>true</defaultVersion><launchTemplateData><imageId>ami-1234</imageId></launchTemplateData></item>` +
			`</launchTemplateVersionSet></DescribeLaunchTemplateVersionsResponse>`

		var requestedIDs []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Error(err)
				return
			}
			action := r.Form.Get("Action")
			w.Header().Set("Content-Type", "text/xml")
			switch action {
			case "DescribeLaunchTemplates":
				writeTestXML(t, w, templatesXML)
			case "DescribeLaunchTemplateVersions":
				writeTestXML(t, w, versionsXML)
			case "DescribeImages":
				for key, values := range r.Form {
					if strings.HasPrefix(key, "ImageId.") {
						requestedIDs = append(requestedIDs, values...)
					}
				}
				for _, id := range requestedIDs {
					if id != "ami-1234abcd" {
						serveEC2QueryError(t, w, http.StatusBadRequest, "InvalidAMIID.Malformed")
						return
					}
				}
				writeTestXML(t, w, `<DescribeImagesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>x</requestId><imagesSet>`+
					amiImageItem("ami-1234abcd", `<architecture>x86_64</architecture>`)+
					`</imagesSet></DescribeImagesResponse>`)
			default:
				writeTestXML(t, w, `<`+action+`Response><requestId>x</requestId></`+action+`Response>`)
			}
		}))
		t.Cleanup(server.Close)

		records, err := listEC2(context.Background(), amiTestConfig(server), VerifiedIdentity{AccountID: "123456789012", Partition: "aws"})
		if err != nil {
			t.Fatalf("listEC2() error = %v", err)
		}
		if len(requestedIDs) != 1 || requestedIDs[0] != "ami-1234abcd" {
			t.Fatalf("DescribeImages ImageIds = %v, want [ami-1234abcd]", requestedIDs)
		}
		if findAMIRecord(records, "ami-placeholder") != nil || findAMIRecord(records, "ami-1234") != nil {
			t.Fatal("malformed launch-template AMI ID emitted bare AMI record")
		}
		good := findAMIRecord(records, "ami-1234abcd")
		if good == nil || good.Resource.Attributes["architecture"] != "x86_64" {
			t.Fatalf("valid 8-hex AMI ami-1234abcd not enriched: %+v", good)
		}
	})

	t.Run("InvalidAMIID.Malformed isolates cleanly into ami-image-unresolved", func(t *testing.T) {
		t.Parallel()
		instances := amiInstancesXML(
			`<item><instanceId>i-good</instanceId><imageId>ami-0123456789abcdef0</imageId></item>` +
				`<item><instanceId>i-bad</instanceId><imageId>ami-bad-placeholder</imageId></item>`)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Error(err)
				return
			}
			action := r.Form.Get("Action")
			w.Header().Set("Content-Type", "text/xml")
			switch action {
			case "DescribeInstances":
				writeTestXML(t, w, instances)
			case "DescribeImages":
				var batch []string
				for key, values := range r.Form {
					if strings.HasPrefix(key, "ImageId.") {
						batch = append(batch, values...)
					}
				}
				for _, id := range batch {
					if id == "ami-bad-placeholder" {
						serveEC2QueryError(t, w, http.StatusBadRequest, "InvalidAMIID.Malformed")
						return
					}
				}
				writeTestXML(t, w, `<DescribeImagesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>x</requestId><imagesSet>`+
					amiImageItem("ami-0123456789abcdef0", `<architecture>arm64</architecture>`)+
					`</imagesSet></DescribeImagesResponse>`)
			default:
				writeTestXML(t, w, `<`+action+`Response><requestId>x</requestId></`+action+`Response>`)
			}
		}))
		t.Cleanup(server.Close)

		records, err := listEC2(context.Background(), amiTestConfig(server), VerifiedIdentity{AccountID: "123456789012", Partition: "aws"})
		if !findDenialEffect(err, "ami-image-unresolved") {
			t.Fatalf("listEC2() err = %v, want optional denial with ami-image-unresolved", err)
		}
		good := findAMIRecord(records, "ami-0123456789abcdef0")
		if good == nil || good.Resource.Attributes["architecture"] != "arm64" {
			t.Fatalf("surviving valid AMI lost or unstamped: %+v", good)
		}
	})
}
