// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

const (
	ec2MaxDisplayNameRunes          = 128
	ec2MaxAutoScalingGroupNameRunes = 255
)

var (
	ec2AccessKeyPattern        = regexp.MustCompile(`(?:^|[^A-Za-z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?:$|[^A-Za-z0-9])`)
	ec2URLCredPattern          = regexp.MustCompile(`://[^\s/@]+:[^\s/@]+@`)
	ec2SchemeLessCredPattern   = regexp.MustCompile(`(?:^|\s)[^\s/@:]+:[^\s/@]+@[^\s/]+`)
	ec2LaunchTemplateIDPattern = regexp.MustCompile(`^lt-[0-9a-f]{8,17}$`)
)

// instanceRecord retains the identity observation reported by the legacy EC2
// scanner from DescribeInstances, enriched with zero-extra-call metadata
// (platform, platform_details, architecture, sanitized display_name,
// launch_template_id, and autoscaling_group_name) plus AMI and launch-template
// relationships. Instance posture is a separate fact kind.
func instanceRecord(instance ec2types.Instance, region string, identity VerifiedIdentity) collector.Record {
	id := strings.TrimSpace(aws.ToString(instance.InstanceId))
	displayName := sanitizeEC2DisplayName(instance.Tags)
	launchTemplateID := extractEC2LaunchTemplateID(instance.Tags)
	asgName := sanitizeEC2AutoScalingGroupName(instance.Tags)
	recordName := id
	if displayName != "" {
		recordName = displayName
	}
	result := record(id, "ec2", region, recordName, "instance")
	if result.Resource == nil {
		return result
	}
	resource := result.Resource
	resource.ARN = "arn:" + identity.Partition + ":ec2:" + region + ":" + identity.AccountID + ":instance/" + id
	if instance.State != nil {
		resource.State = strings.TrimSpace(string(instance.State.Name))
	}
	// Anchor order mirrors the in-tree instance identity observation
	// (resource id first, ARN second): the seam would otherwise fall back to
	// (arn, resource_id) and emit a byte-different twin of the same fact.
	resource.CorrelationAnchors = []string{id, resource.ARN}
	attrs := map[string]any{"ami_id": strings.TrimSpace(aws.ToString(instance.ImageId))}
	if platform := strings.TrimSpace(string(instance.Platform)); platform != "" {
		attrs["platform"] = platform
	}
	if details := strings.TrimSpace(aws.ToString(instance.PlatformDetails)); details != "" {
		attrs["platform_details"] = details
	}
	if arch := strings.TrimSpace(string(instance.Architecture)); arch != "" {
		attrs["architecture"] = arch
	}
	if displayName != "" {
		attrs["display_name"] = displayName
	}
	if launchTemplateID != "" {
		attrs["launch_template_id"] = launchTemplateID
	}
	if asgName != "" {
		attrs["autoscaling_group_name"] = asgName
	}
	resource.Attributes = attrs
	if amiID := strings.TrimSpace(aws.ToString(instance.ImageId)); amiID != "" {
		result.Relationship = &collector.LiveRelationship{
			Region: region, ServiceKind: "ec2", RelationshipType: "ec2_instance_uses_ami",
			SourceResourceID: id, SourceARN: resource.ARN, TargetResourceID: amiID,
			TargetType: "aws_ec2_ami", SourceRecordID: id + "#ami#" + amiID,
		}
	}
	if launchTemplateID != "" {
		result.Relationships = append(result.Relationships, collector.LiveRelationship{
			Region:           region,
			ServiceKind:      "ec2",
			RelationshipType: catalog.RelationshipEC2InstanceUsesLaunchTemplate,
			SourceResourceID: id,
			SourceARN:        resource.ARN,
			TargetResourceID: launchTemplateID,
			TargetARN:        "arn:" + identity.Partition + ":ec2:" + region + ":" + identity.AccountID + ":launch-template/" + launchTemplateID,
			TargetType:       awsv1.ResourceTypeEC2LaunchTemplate,
			SourceRecordID:   id + "#launch-template#" + launchTemplateID,
		})
	}
	return result
}

// sanitizeEC2DisplayName extracts and sanitizes the EC2 Name tag: trims and
// collapses whitespace, strips control characters, rejects secret-shaped or
// credential-bearing text, and bounds length to ec2MaxDisplayNameRunes.
func sanitizeEC2DisplayName(tags []ec2types.Tag) string {
	return sanitizeEC2TagName(tags, "Name", ec2MaxDisplayNameRunes)
}

// sanitizeEC2AutoScalingGroupName extracts and sanitizes the AWS-managed
// aws:autoscaling:groupName tag with the same secret-rejection and control-char
// stripping rules as sanitizeEC2DisplayName, bounded to AWS's 255-rune limit.
func sanitizeEC2AutoScalingGroupName(tags []ec2types.Tag) string {
	return sanitizeEC2TagName(tags, "aws:autoscaling:groupName", ec2MaxAutoScalingGroupNameRunes)
}

func sanitizeEC2TagName(tags []ec2types.Tag, key string, maxRunes int) string {
	for _, tag := range tags {
		if aws.ToString(tag.Key) != key {
			continue
		}
		raw := aws.ToString(tag.Value)
		if strings.TrimSpace(raw) == "" {
			return ""
		}
		if ec2DisplayNameUnsafe(raw) {
			return ""
		}
		stripped := strings.Map(func(r rune) rune {
			if unicode.IsControl(r) && !unicode.IsSpace(r) {
				return -1
			}
			return r
		}, raw)
		cleaned := strings.Join(strings.Fields(stripped), " ")
		if cleaned == "" || ec2DisplayNameUnsafe(cleaned) {
			return ""
		}
		runes := []rune(cleaned)
		if len(runes) > maxRunes {
			cleaned = strings.TrimSpace(string(runes[:maxRunes]))
		}
		return cleaned
	}
	return ""
}

// extractEC2LaunchTemplateID extracts and strictly validates the AWS-managed
// aws:ec2launchtemplate:id tag (lt-<8..17 lowercase hex chars>).
func extractEC2LaunchTemplateID(tags []ec2types.Tag) string {
	for _, tag := range tags {
		if aws.ToString(tag.Key) != "aws:ec2launchtemplate:id" {
			continue
		}
		candidate := strings.TrimSpace(aws.ToString(tag.Value))
		if ec2LaunchTemplateIDPattern.MatchString(candidate) {
			return candidate
		}
		return ""
	}
	return ""
}

func ec2DisplayNameUnsafe(value string) bool {
	return collector.ContainsCredentialText(value) ||
		amiNamePairSensitive(value) ||
		ec2AccessKeyPattern.MatchString(value) ||
		ec2URLCredPattern.MatchString(value) ||
		ec2SchemeLessCredPattern.MatchString(value)
}

// appendAMIIdentityRecord appends one deduplicated bare-ID aws_ec2_ami record
// for amiID if it has not already been recorded in seenAMIIDs.
func appendAMIIdentityRecord(records []collector.Record, amiID, region string, seenAMIIDs map[string]struct{}) ([]collector.Record, error) {
	amiID = strings.TrimSpace(amiID)
	if amiID == "" || seenAMIIDs == nil {
		return records, nil
	}
	if _, exists := seenAMIIDs[amiID]; exists {
		return records, nil
	}
	ami := record(amiID, "ec2", region, amiID, "ami")
	ami.TypedOnly = true
	var err error
	records, err = appendEC2Record(records, ami)
	if err != nil {
		return nil, err
	}
	seenAMIIDs[amiID] = struct{}{}
	return records, nil
}

// appendInstanceRecords retains the instance, its AMI edge, and one bare-ID
// AMI target per distinct image reported in this regional EC2 scan. Instance
// ImageIds from DescribeInstances are passed through to DescribeImages
// unfiltered (preserving compatibility with existing synthetic AMI test
// fixtures, while launch-template user-authored ImageIds are gated by
// isValidEC2AMIID and DescribeImages isolates InvalidAMIID.Malformed).
func appendInstanceRecords(records []collector.Record, instance ec2types.Instance, region string, identity VerifiedIdentity, seenAMIIDs map[string]struct{}) ([]collector.Record, error) {
	var err error
	row := instanceRecord(instance, region, identity)
	row.EC2Posture = instancePostureObservation(instance, region, identity)
	records, err = appendEC2Record(records, row)
	if err != nil {
		return nil, err
	}
	return appendAMIIdentityRecord(records, aws.ToString(instance.ImageId), region, seenAMIIDs)
}

// instancePostureObservation maps the DescribeInstances row already fetched
// for the identity fact into the normalized ec2_instance_posture observation.
// It mirrors the in-tree instance mapper field for field: IMDS settings,
// derived booleans, the instance-profile ARN, tenancy, Nitro-enclave state,
// and per-volume block-device metadata. User-data presence stays nil
// (unknown): the presence-only contract never reads user-data content, and no
// bounded enrichment sets it on this pass. It adds no AWS API call.
func instancePostureObservation(instance ec2types.Instance, region string, identity VerifiedIdentity) *collector.EC2InstancePostureObservation {
	instanceID := strings.TrimSpace(aws.ToString(instance.InstanceId))
	arn := ""
	if instanceID != "" {
		arn = "arn:" + identity.Partition + ":ec2:" + region + ":" + identity.AccountID + ":instance/" + instanceID
	}
	state := ""
	if instance.State != nil {
		state = strings.TrimSpace(string(instance.State.Name))
	}
	sourceID := instanceID
	if sourceID == "" {
		sourceID = arn
	}
	return &collector.EC2InstancePostureObservation{
		Boundary:                collector.Boundary{Region: region, ServiceKind: "ec2"},
		ARN:                     arn,
		InstanceID:              instanceID,
		State:                   state,
		IMDSv2Required:          postureIMDSv2Required(instance.MetadataOptions),
		HTTPEndpoint:            postureIMDSHTTPEndpoint(instance.MetadataOptions),
		HTTPPutResponseHopLimit: postureIMDSHopLimit(instance.MetadataOptions),
		UserDataPresent:         nil,
		DetailedMonitoring:      postureDetailedMonitoring(instance.Monitoring),
		EBSOptimized:            aws.ToBool(instance.EbsOptimized),
		PublicIPAssociated:      strings.TrimSpace(aws.ToString(instance.PublicIpAddress)) != "",
		PublicIPAddress:         strings.TrimSpace(aws.ToString(instance.PublicIpAddress)),
		InstanceProfileARN:      postureInstanceProfileARN(instance.IamInstanceProfile),
		Tenancy:                 postureTenancy(instance.Placement),
		NitroEnclaveEnabled:     postureEnclaveEnabled(instance.EnclaveOptions),
		BlockDevices:            postureBlockDevices(instance.BlockDeviceMappings),
		SourceRecordID:          sourceID,
	}
}

func postureIMDSv2Required(options *ec2types.InstanceMetadataOptionsResponse) *bool {
	if options == nil {
		return nil
	}
	required := options.HttpTokens == ec2types.HttpTokensStateRequired
	return &required
}

func postureIMDSHTTPEndpoint(options *ec2types.InstanceMetadataOptionsResponse) string {
	if options == nil {
		return ""
	}
	return string(options.HttpEndpoint)
}

func postureIMDSHopLimit(options *ec2types.InstanceMetadataOptionsResponse) *int32 {
	if options == nil {
		return nil
	}
	return options.HttpPutResponseHopLimit
}

func postureDetailedMonitoring(monitoring *ec2types.Monitoring) bool {
	if monitoring == nil {
		return false
	}
	return monitoring.State == ec2types.MonitoringStateEnabled ||
		monitoring.State == ec2types.MonitoringStatePending
}

func postureInstanceProfileARN(profile *ec2types.IamInstanceProfile) string {
	if profile == nil {
		return ""
	}
	return strings.TrimSpace(aws.ToString(profile.Arn))
}

func postureTenancy(placement *ec2types.Placement) string {
	if placement == nil {
		return ""
	}
	return string(placement.Tenancy)
}

func postureEnclaveEnabled(options *ec2types.EnclaveOptions) bool {
	if options == nil {
		return false
	}
	return aws.ToBool(options.Enabled)
}

func postureBlockDevices(input []ec2types.InstanceBlockDeviceMapping) []collector.EC2BlockDevicePosture {
	if len(input) == 0 {
		return nil
	}
	output := make([]collector.EC2BlockDevicePosture, 0, len(input))
	for _, mapping := range input {
		device := collector.EC2BlockDevicePosture{
			DeviceName: strings.TrimSpace(aws.ToString(mapping.DeviceName)),
		}
		if mapping.Ebs != nil {
			device.VolumeID = strings.TrimSpace(aws.ToString(mapping.Ebs.VolumeId))
			device.DeleteOnTermination = aws.ToBool(mapping.Ebs.DeleteOnTermination)
			device.Status = strings.TrimSpace(string(mapping.Ebs.Status))
		}
		output = append(output, device)
	}
	return output
}
