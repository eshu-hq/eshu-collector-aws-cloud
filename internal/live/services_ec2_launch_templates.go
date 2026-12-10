// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsec2 "github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func listEC2LaunchTemplates(ctx context.Context, client *awsec2.Client, region string, identity VerifiedIdentity) ([]collector.Record, *optionalReadDenied, error) {
	return listEC2LaunchTemplatesWithAMIs(ctx, client, region, identity, nil)
}

func listEC2LaunchTemplatesWithAMIs(ctx context.Context, client *awsec2.Client, region string, identity VerifiedIdentity, seenAMIIDs map[string]struct{}) ([]collector.Record, *optionalReadDenied, error) {
	var denials []optionalDenial
	var templates []ec2types.LaunchTemplate

	paginator := awsec2.NewDescribeLaunchTemplatesPaginator(client, &awsec2.DescribeLaunchTemplatesInput{
		MaxResults: aws.Int32(200),
	})
	for pages := 0; paginator.HasMorePages(); pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("DescribeLaunchTemplates", "region:"+region, maxLivePaginationPages))
			break
		}
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denials = append(denials, newPermissionDenial("DescribeLaunchTemplates", "region:"+region, "launch-templates-unavailable", code))
				return nil, &optionalReadDenied{denials: denials}, nil
			}
			return nil, nil, fmt.Errorf("ec2 describe launch templates: %w", err)
		}
		templates = append(templates, page.LaunchTemplates...)
	}
	if len(templates) == 0 {
		if len(denials) > 0 {
			return nil, &optionalReadDenied{denials: denials}, nil
		}
		return nil, nil, nil
	}

	versionsByTemplate, versionDenials, err := listEC2LaunchTemplateVersions(ctx, client, region)
	if err != nil {
		return nil, nil, err
	}
	denials = append(denials, versionDenials...)

	records := make([]collector.Record, 0, len(templates))
	for _, tmpl := range templates {
		tmplID := strings.TrimSpace(aws.ToString(tmpl.LaunchTemplateId))
		selected := selectLaunchTemplateVersion(tmpl, versionsByTemplate[tmplID])
		records = append(records, launchTemplateRecord(tmpl, selected, region, identity))
		if selected != nil && selected.LaunchTemplateData != nil {
			if imageID := strings.TrimSpace(aws.ToString(selected.LaunchTemplateData.ImageId)); strings.HasPrefix(imageID, "ami-") {
				records, err = appendAMIIdentityRecord(records, imageID, region, seenAMIIDs)
				if err != nil {
					return nil, nil, err
				}
			}
		}
	}
	if len(denials) > 0 {
		return records, &optionalReadDenied{denials: denials}, nil
	}
	return records, nil, nil
}

func listEC2LaunchTemplateVersions(ctx context.Context, client *awsec2.Client, region string) (map[string][]ec2types.LaunchTemplateVersion, []optionalDenial, error) {
	byTemplate := make(map[string][]ec2types.LaunchTemplateVersion)
	var denials []optionalDenial
	paginator := awsec2.NewDescribeLaunchTemplateVersionsPaginator(client, &awsec2.DescribeLaunchTemplateVersionsInput{
		Versions:   []string{"$Default", "$Latest"},
		MaxResults: aws.Int32(200),
	})
	for pages := 0; paginator.HasMorePages(); pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("DescribeLaunchTemplateVersions", "region:"+region, maxLivePaginationPages))
			break
		}
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denials = append(denials, newPermissionDenial("DescribeLaunchTemplateVersions", "region:"+region, "launch-template-versions-unavailable", code))
				return byTemplate, denials, nil
			}
			return nil, nil, fmt.Errorf("ec2 describe launch template versions: %w", err)
		}
		for _, ver := range page.LaunchTemplateVersions {
			id := strings.TrimSpace(aws.ToString(ver.LaunchTemplateId))
			if id == "" {
				continue
			}
			byTemplate[id] = append(byTemplate[id], ver)
		}
	}
	return byTemplate, denials, nil
}

func selectLaunchTemplateVersion(tmpl ec2types.LaunchTemplate, versions []ec2types.LaunchTemplateVersion) *ec2types.LaunchTemplateVersion {
	if len(versions) == 0 {
		return nil
	}
	var latest *ec2types.LaunchTemplateVersion
	for i := range versions {
		v := &versions[i]
		if aws.ToBool(v.DefaultVersion) || (tmpl.DefaultVersionNumber != nil && v.VersionNumber != nil && *v.VersionNumber == *tmpl.DefaultVersionNumber) {
			return v
		}
		if latest == nil || aws.ToInt64(v.VersionNumber) > aws.ToInt64(latest.VersionNumber) {
			latest = v
		}
	}
	return latest
}

func launchTemplateRecord(tmpl ec2types.LaunchTemplate, ver *ec2types.LaunchTemplateVersion, region string, identity VerifiedIdentity) collector.Record {
	id := strings.TrimSpace(aws.ToString(tmpl.LaunchTemplateId))
	name := strings.TrimSpace(aws.ToString(tmpl.LaunchTemplateName))
	if name == "" {
		name = id
	}
	arn := "arn:" + identity.Partition + ":ec2:" + region + ":" + identity.AccountID + ":launch-template/" + id
	attrs := make(map[string]any)
	if tmpl.DefaultVersionNumber != nil {
		attrs["default_version_number"] = aws.ToInt64(tmpl.DefaultVersionNumber)
	}
	if tmpl.LatestVersionNumber != nil {
		attrs["latest_version_number"] = aws.ToInt64(tmpl.LatestVersionNumber)
	}
	if ver != nil && ver.LaunchTemplateData != nil {
		data := ver.LaunchTemplateData
		if data.MetadataOptions != nil {
			if tokens := strings.ToLower(strings.TrimSpace(string(data.MetadataOptions.HttpTokens))); tokens != "" {
				attrs["imds_http_tokens"] = tokens
			}
			if endpoint := strings.TrimSpace(string(data.MetadataOptions.HttpEndpoint)); endpoint != "" {
				attrs["imds_http_endpoint"] = endpoint
			}
			if data.MetadataOptions.HttpPutResponseHopLimit != nil {
				attrs["imds_http_put_hop_limit"] = int64(*data.MetadataOptions.HttpPutResponseHopLimit)
			}
		}
		if data.IamInstanceProfile != nil {
			if profileARN := strings.TrimSpace(aws.ToString(data.IamInstanceProfile.Arn)); profileARN != "" {
				attrs["instance_profile_arn"] = profileARN
			}
		}
		if sgIDs := ec2LaunchTemplateSecurityGroupIDs(data); len(sgIDs) > 0 {
			attrs["security_group_ids"] = sgIDs
		}
		if imageID := strings.TrimSpace(aws.ToString(data.ImageId)); imageID != "" {
			attrs["ami_id"] = imageID
		}
	}
	row := record(id, "ec2", region, name, "launch-template")
	row.Resource = &collector.LiveResource{
		Region:             region,
		ServiceKind:        "ec2",
		ResourceType:       awsv1.ResourceTypeEC2LaunchTemplate,
		ResourceID:         id,
		Name:               name,
		ARN:                arn,
		Tags:               ec2Tags(tmpl.Tags),
		Attributes:         attrs,
		CorrelationAnchors: compactNonEmptyStrings(id, arn, name),
		SourceRecordID:     id,
	}
	row.TypedOnly = true
	return row
}

func ec2LaunchTemplateSecurityGroupIDs(data *ec2types.ResponseLaunchTemplateData) []string {
	if data == nil {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	for _, id := range data.SecurityGroupIds {
		add(id)
	}
	for _, iface := range data.NetworkInterfaces {
		for _, id := range iface.Groups {
			add(id)
		}
	}
	return out
}

func compactNonEmptyStrings(values ...string) []string {
	var out []string
	seen := make(map[string]struct{}, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}
