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
		"node-AKIAIOSFODNN7EXAMPLE",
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

func TestEC2DescribeImagesBatchesInstanceAndLaunchTemplateAMIs(t *testing.T) {
	t.Parallel()

	instances := amiInstancesXML(
		`<item><instanceId>i-1</instanceId><imageId>ami-shared</imageId>` +
			`<platformDetails>Linux/UNIX</platformDetails><architecture>arm64</architecture>` +
			`<tagSet><item><key>Name</key><value>web-01</value></item></tagSet></item>`)
	templatesXML := `<DescribeLaunchTemplatesResponse><requestId>r1</requestId><launchTemplates>` +
		`<item><launchTemplateId>lt-001</launchTemplateId><launchTemplateName>lt-ami</launchTemplateName><defaultVersionNumber>1</defaultVersionNumber><latestVersionNumber>1</latestVersionNumber></item>` +
		`<item><launchTemplateId>lt-002</launchTemplateId><launchTemplateName>lt-ssm</launchTemplateName><defaultVersionNumber>1</defaultVersionNumber><latestVersionNumber>1</latestVersionNumber></item>` +
		`</launchTemplates></DescribeLaunchTemplatesResponse>`
	versionsXML := `<DescribeLaunchTemplateVersionsResponse><requestId>r2</requestId><launchTemplateVersionSet>` +
		`<item><launchTemplateId>lt-001</launchTemplateId><versionNumber>1</versionNumber><defaultVersion>true</defaultVersion><launchTemplateData><imageId>ami-lt-only</imageId></launchTemplateData></item>` +
		`<item><launchTemplateId>lt-002</launchTemplateId><versionNumber>1</versionNumber><defaultVersion>true</defaultVersion><launchTemplateData><imageId>resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64</imageId></launchTemplateData></item>` +
		`</launchTemplateVersionSet></DescribeLaunchTemplateVersionsResponse>`

	images := map[string]string{
		"ami-shared": amiImageItem("ami-shared",
			`<name>al2023-ami-arm64</name><platformDetails>Linux/UNIX</platformDetails><architecture>arm64</architecture><creationDate>2025-01-10T00:00:00.000Z</creationDate><deprecationTime>2027-01-10T00:00:00.000Z</deprecationTime>`),
		"ami-lt-only": amiImageItem("ami-lt-only",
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

	ltAMI := findAMIRecord(records, "ami-lt-only")
	if ltAMI == nil {
		t.Fatal("launch-template AMI record ami-lt-only missing")
	}
	if ltAMI.Resource.Attributes["name"] != "ubuntu-24.04-lts-amd64" ||
		ltAMI.Resource.Attributes["platform_details"] != "Linux/UNIX" ||
		ltAMI.Resource.Attributes["architecture"] != "x86_64" ||
		ltAMI.Resource.Attributes["creation_date"] != "2025-03-01T12:00:00.000Z" {
		t.Fatalf("ami-lt-only attributes = %#v", ltAMI.Resource.Attributes)
	}

	var foundLT bool
	for _, row := range records {
		if row.Resource != nil && row.Resource.ResourceType == awsv1.ResourceTypeEC2LaunchTemplate && row.Resource.ResourceID == "lt-001" {
			foundLT = true
			if row.Resource.Attributes["ami_id"] != "ami-lt-only" {
				t.Fatalf("lt-001 ami_id = %#v, want ami-lt-only", row.Resource.Attributes["ami_id"])
			}
		}
	}
	if !foundLT {
		t.Fatal("lt-001 record missing")
	}
}
