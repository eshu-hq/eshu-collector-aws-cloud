// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

const inspector2ResourceTypeECRImage = "aws_ecr_image"

type inspector2FixBucket int

const (
	fixBucketNoFixYet inspector2FixBucket = iota
	fixBucketOSUpdate
	fixBucketKernelReboot
	fixBucketAppDep
)

type inspector2PostureIdentity struct {
	resourceType   string
	resourceID     string
	resourceARN    string
	imageDigest    string
	imageTags      []string
	repositoryName string
	platform       string
	region         string
	accountID      string
}

func classifyInspector2FixBucket(f inspectortypes.Finding) inspector2FixBucket {
	var pkgs []inspectortypes.VulnerablePackage
	if f.PackageVulnerabilityDetails != nil {
		pkgs = f.PackageVulnerabilityDetails.VulnerablePackages
	}
	switch f.FixAvailable {
	case inspectortypes.FixAvailableYes:
		return classifyInspector2Packages(pkgs, false)
	case inspectortypes.FixAvailablePartial:
		if !inspector2HasFixedPackageVersion(pkgs) {
			return fixBucketNoFixYet
		}
		return classifyInspector2Packages(pkgs, true)
	default:
		return fixBucketNoFixYet
	}
}

func classifyInspector2Packages(pkgs []inspectortypes.VulnerablePackage, requireFixedVersion bool) inspector2FixBucket {
	hasOS := false
	for _, pkg := range pkgs {
		if requireFixedVersion && !isValidInspector2FixedVersion(aws.ToString(pkg.FixedInVersion)) {
			continue
		}
		pm := strings.TrimSpace(string(pkg.PackageManager))
		isOS := isInspector2OSPackageManager(pkg.PackageManager)
		if (isOS || pm == "") && isInspector2KernelPackage(aws.ToString(pkg.Name)) {
			return fixBucketKernelReboot
		}
		if isOS {
			hasOS = true
		}
	}
	if hasOS {
		return fixBucketOSUpdate
	}
	return fixBucketAppDep
}

func inspector2HasFixedPackageVersion(pkgs []inspectortypes.VulnerablePackage) bool {
	for _, pkg := range pkgs {
		if isValidInspector2FixedVersion(aws.ToString(pkg.FixedInVersion)) {
			return true
		}
	}
	return false
}

func isValidInspector2FixedVersion(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	return lower != "notavailable" && lower != "not_available" && lower != "none"
}

func isInspector2OSPackageManager(pm inspectortypes.PackageManager) bool {
	switch strings.ToUpper(strings.TrimSpace(string(pm))) {
	case "OS", "APT", "YUM", "DNF", "APK", "RPM", "DPKG", "ZYPPER":
		return true
	default:
		return false
	}
}

func isInspector2KernelPackage(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	if n == "kernel" || strings.HasPrefix(n, "kernel-") || strings.HasPrefix(n, "kernel_") {
		return true
	}
	for _, prefix := range []string{
		"linux-image",
		"linux-headers",
		"linux-aws",
		"linux-generic",
		"linux-virtual",
		"linux-modules",
		"linux-signed",
		"linux-cloud",
		"linux-hwe",
		"linux-gcp",
		"linux-azure",
		"linux-kvm",
		"linux-oem",
	} {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}

func normalizeInspector2ScanStatus(status *inspectortypes.ScanStatus) (string, string) {
	if status == nil {
		return securityfindingv1.ScanStatusUnknown, ""
	}
	code := strings.ToUpper(strings.TrimSpace(string(status.StatusCode)))
	reason := strings.TrimSpace(string(status.Reason))
	switch code {
	case securityfindingv1.ScanStatusActive:
		return securityfindingv1.ScanStatusActive, reason
	case securityfindingv1.ScanStatusInactive:
		return classifyInspector2InactiveReason(reason), reason
	case securityfindingv1.ScanStatusUnsupported,
		securityfindingv1.ScanStatusSuspended,
		securityfindingv1.ScanStatusTruncated,
		securityfindingv1.ScanStatusUnknown:
		return code, reason
	default:
		return securityfindingv1.ScanStatusUnknown, reason
	}
}

func classifyInspector2InactiveReason(reason string) string {
	switch strings.ToUpper(strings.TrimSpace(reason)) {
	case string(inspectortypes.ScanStatusReasonUnsupportedOs),
		string(inspectortypes.ScanStatusReasonUnsupportedRuntime),
		string(inspectortypes.ScanStatusReasonUnsupportedMediaType),
		string(inspectortypes.ScanStatusReasonUnsupportedConfigFile),
		string(inspectortypes.ScanStatusReasonUnsupportedLanguage),
		string(inspectortypes.ScanStatusReasonUnsupportedCodeArtifacts),
		string(inspectortypes.ScanStatusReasonImageSizeExceeded),
		string(inspectortypes.ScanStatusReasonInvalidArtifact):
		return securityfindingv1.ScanStatusUnsupported
	case string(inspectortypes.ScanStatusReasonEc2InstanceStopped),
		string(inspectortypes.ScanStatusReasonResourceStopped),
		string(inspectortypes.ScanStatusReasonExcludedByTag),
		string(inspectortypes.ScanStatusReasonScanFrequencyManual),
		string(inspectortypes.ScanStatusReasonScanEligibilityExpired),
		string(inspectortypes.ScanStatusReasonPendingDisable),
		string(inspectortypes.ScanStatusReasonImageArchived),
		string(inspectortypes.ScanStatusReasonIntegrationConnectionLost):
		return securityfindingv1.ScanStatusSuspended
	default:
		return securityfindingv1.ScanStatusInactive
	}
}

func inspector2ScanStatusPriority(status string) int {
	switch status {
	case securityfindingv1.ScanStatusActive:
		return 5
	case securityfindingv1.ScanStatusSuspended:
		return 4
	case securityfindingv1.ScanStatusInactive:
		return 3
	case securityfindingv1.ScanStatusUnsupported:
		return 2
	case securityfindingv1.ScanStatusTruncated:
		return 1
	default:
		return 0
	}
}

func inspector2PlatformIsGeneric(platform string) bool {
	switch strings.ToUpper(strings.TrimSpace(platform)) {
	case "", "LINUX", "WINDOWS", "UNKNOWN", "MACOS":
		return true
	default:
		return false
	}
}

func extractCoveragePostureIdentity(c inspectortypes.CoveredResource, defaultRegion string, identity VerifiedIdentity) (inspector2PostureIdentity, bool) {
	rawID := strings.TrimSpace(aws.ToString(c.ResourceId))
	if rawID == "" {
		return inspector2PostureIdentity{}, false
	}
	resRegion := firstNonBlankString(aws.ToString(c.ProviderRegion), defaultRegion)
	resPartition := firstNonBlankString(aws.ToString(c.ProviderPartition), identity.Partition, partitionForRegion(resRegion))
	resAccount := firstNonBlankString(aws.ToString(c.ProviderAccountId), aws.ToString(c.AccountId), identity.AccountID)
	parsedARN, isARN := parseOptionalARN(rawID)
	resARN := ""
	if isARN {
		resARN = rawID
		resPartition = firstNonBlankString(parsedARN.Partition, resPartition)
		resRegion = firstNonBlankString(parsedARN.Region, resRegion)
		resAccount = firstNonBlankString(parsedARN.AccountID, resAccount)
	}

	switch c.ResourceType {
	case inspectortypes.CoverageResourceTypeAwsEc2Instance:
		instID := arnResourceTail(rawID, parsedARN, isARN, "instance/")
		if instID == "" {
			return inspector2PostureIdentity{}, false
		}
		var platform string
		if c.ResourceMetadata != nil && c.ResourceMetadata.Ec2 != nil {
			platform = strings.TrimSpace(string(c.ResourceMetadata.Ec2.Platform))
		}
		return inspector2PostureIdentity{
			resourceType: catalog.ResourceTypeEC2Instance,
			resourceID:   instID,
			resourceARN:  arnIfEmpty(resARN, resPartition, resRegion, resAccount, "ec2", "instance/"+instID),
			platform:     platform,
			region:       resRegion,
			accountID:    resAccount,
		}, true

	case inspectortypes.CoverageResourceTypeAwsEcrContainerImage:
		var repoName string
		var tags []string
		if c.ResourceMetadata != nil {
			if c.ResourceMetadata.EcrRepository != nil {
				repoName = strings.TrimSpace(aws.ToString(c.ResourceMetadata.EcrRepository.Name))
			}
			if c.ResourceMetadata.EcrImage != nil {
				tags = compactNonEmptyStrings(c.ResourceMetadata.EcrImage.Tags...)
			}
		}
		return buildECRImagePostureIdentity(rawID, resARN, parsedARN, isARN, repoName, "", "", tags, "", resPartition, resRegion, resAccount)

	case inspectortypes.CoverageResourceTypeAwsLambdaFunction:
		var fnName, platform string
		if c.ResourceMetadata != nil && c.ResourceMetadata.LambdaFunction != nil {
			fnName = strings.TrimSpace(aws.ToString(c.ResourceMetadata.LambdaFunction.FunctionName))
			platform = strings.TrimSpace(string(c.ResourceMetadata.LambdaFunction.Runtime))
		}
		return buildLambdaPostureIdentity(rawID, resARN, parsedARN, isARN, fnName, platform, resPartition, resRegion, resAccount)

	case inspectortypes.CoverageResourceTypeMachineImage:
		var platform string
		if c.ResourceMetadata != nil && c.ResourceMetadata.MachineImage != nil {
			platform = strings.TrimSpace(string(c.ResourceMetadata.MachineImage.Platform))
		}
		return buildAMIPostureIdentity(rawID, resARN, parsedARN, isARN, "", platform, resPartition, resRegion, resAccount)

	default:
		return inspector2PostureIdentity{}, false
	}
}

func extractFindingResourcePostureIdentity(r inspectortypes.Resource, defaultRegion string, identity VerifiedIdentity) (inspector2PostureIdentity, bool) {
	rawID := strings.TrimSpace(aws.ToString(r.Id))
	if rawID == "" {
		return inspector2PostureIdentity{}, false
	}
	resRegion := firstNonBlankString(aws.ToString(r.Region), defaultRegion)
	resPartition := firstNonBlankString(aws.ToString(r.Partition), identity.Partition, partitionForRegion(resRegion))
	resAccount := firstNonBlankString(aws.ToString(r.ProviderAccountId), identity.AccountID)
	parsedARN, isARN := parseOptionalARN(rawID)
	resARN := ""
	if isARN {
		resARN = rawID
		resPartition = firstNonBlankString(parsedARN.Partition, resPartition)
		resRegion = firstNonBlankString(parsedARN.Region, resRegion)
		resAccount = firstNonBlankString(parsedARN.AccountID, resAccount)
	}

	switch r.Type {
	case inspectortypes.ResourceTypeAwsEc2Instance:
		instID := arnResourceTail(rawID, parsedARN, isARN, "instance/")
		if instID == "" {
			return inspector2PostureIdentity{}, false
		}
		var platform string
		if r.Details != nil && r.Details.AwsEc2Instance != nil {
			platform = strings.TrimSpace(aws.ToString(r.Details.AwsEc2Instance.Platform))
		}
		return inspector2PostureIdentity{
			resourceType: catalog.ResourceTypeEC2Instance,
			resourceID:   instID,
			resourceARN:  arnIfEmpty(resARN, resPartition, resRegion, resAccount, "ec2", "instance/"+instID),
			platform:     platform,
			region:       resRegion,
			accountID:    resAccount,
		}, true

	case inspectortypes.ResourceTypeAwsEcrContainerImage:
		var registry, repoName, imageHash, platform string
		var tags []string
		if r.Details != nil && r.Details.AwsEcrContainerImage != nil {
			img := r.Details.AwsEcrContainerImage
			registry = strings.TrimSpace(aws.ToString(img.Registry))
			repoName = strings.TrimSpace(aws.ToString(img.RepositoryName))
			imageHash = strings.TrimSpace(aws.ToString(img.ImageHash))
			tags = compactNonEmptyStrings(img.ImageTags...)
			platform = firstNonBlankString(aws.ToString(img.Platform), aws.ToString(img.Architecture))
		}
		return buildECRImagePostureIdentity(rawID, resARN, parsedARN, isARN, repoName, imageHash, registry, tags, platform, resPartition, resRegion, resAccount)

	case inspectortypes.ResourceTypeAwsLambdaFunction:
		var fnName, platform string
		if r.Details != nil && r.Details.AwsLambdaFunction != nil {
			fnName = strings.TrimSpace(aws.ToString(r.Details.AwsLambdaFunction.FunctionName))
			platform = strings.TrimSpace(string(r.Details.AwsLambdaFunction.Runtime))
		}
		return buildLambdaPostureIdentity(rawID, resARN, parsedARN, isARN, fnName, platform, resPartition, resRegion, resAccount)

	case inspectortypes.ResourceTypeMachineImage:
		var amiID, platform string
		if r.Details != nil && r.Details.MachineImage != nil {
			amiID = strings.TrimSpace(aws.ToString(r.Details.MachineImage.MachineImageId))
			platform = strings.TrimSpace(aws.ToString(r.Details.MachineImage.Platform))
		}
		return buildAMIPostureIdentity(rawID, resARN, parsedARN, isARN, amiID, platform, resPartition, resRegion, resAccount)

	default:
		return inspector2PostureIdentity{}, false
	}
}

func buildECRImagePostureIdentity(
	rawID, resARN string,
	parsedARN interface{ String() string },
	isARN bool,
	repoName, imageHash, registry string,
	tags []string,
	platform, partition, region, accountID string,
) (inspector2PostureIdentity, bool) {
	_ = parsedARN
	if isARN {
		if parsed, ok := parseOptionalARN(rawID); ok && parsed.Service == "ecr" {
			if registry == "" {
				registry = parsed.AccountID
			}
			if rest, cut := strings.CutPrefix(parsed.Resource, "repository/"); cut {
				repoPart, hashPart := splitECRRepoAndDigest(rest)
				if repoName == "" {
					repoName = repoPart
				}
				if imageHash == "" {
					imageHash = hashPart
				}
			}
		}
	} else if strings.HasPrefix(rawID, "sha256:") {
		if imageHash == "" {
			imageHash = rawID
		}
	} else {
		repoPart, hashPart := splitECRRepoAndDigest(rawID)
		if repoName == "" && hashPart != "" {
			repoName = repoPart
		}
		if imageHash == "" {
			imageHash = hashPart
		}
	}

	resID := rawID
	if repoName != "" && imageHash != "" {
		resID = repoName + "@" + imageHash
	} else if imageHash != "" {
		resID = imageHash
	}
	if resID == "" {
		return inspector2PostureIdentity{}, false
	}

	outARN := resARN
	if outARN == "" && repoName != "" && imageHash != "" {
		owner := firstNonBlankString(registry, accountID)
		if partition != "" && region != "" && owner != "" {
			outARN = fmt.Sprintf("arn:%s:ecr:%s:%s:repository/%s/%s", partition, region, owner, repoName, imageHash)
		}
	}
	return inspector2PostureIdentity{
		resourceType:   inspector2ResourceTypeECRImage,
		resourceID:     resID,
		resourceARN:    outARN,
		imageDigest:    imageHash,
		imageTags:      tags,
		repositoryName: repoName,
		platform:       platform,
		region:         region,
		accountID:      firstNonBlankString(registry, accountID),
	}, true
}

func buildLambdaPostureIdentity(
	rawID, resARN string,
	parsedARN interface{ String() string },
	isARN bool,
	fnName, platform, partition, region, accountID string,
) (inspector2PostureIdentity, bool) {
	_ = parsedARN
	if fnName == "" {
		parsed, ok := parseOptionalARN(rawID)
		tail := arnResourceTail(rawID, parsed, ok && isARN, "function:")
		if idx := strings.IndexByte(tail, ':'); idx >= 0 {
			tail = strings.TrimSpace(tail[:idx])
		}
		fnName = tail
	}
	unqualifiedARN := arnIfEmpty("", partition, region, accountID, "lambda", "function:"+fnName)
	outARN := firstNonBlankString(unqualifiedARN, resARN)
	resID := firstNonBlankString(outARN, fnName, rawID)
	if resID == "" {
		return inspector2PostureIdentity{}, false
	}
	return inspector2PostureIdentity{
		resourceType: catalog.ResourceTypeLambdaFunction,
		resourceID:   resID,
		resourceARN:  outARN,
		platform:     platform,
		region:       region,
		accountID:    accountID,
	}, true
}

func buildAMIPostureIdentity(
	rawID, resARN string,
	parsedARN interface{ String() string },
	isARN bool,
	amiID, platform, partition, region, accountID string,
) (inspector2PostureIdentity, bool) {
	_ = parsedARN
	if amiID == "" {
		parsed, ok := parseOptionalARN(rawID)
		amiID = arnResourceTail(rawID, parsed, ok && isARN, "image/")
	}
	if amiID == "" {
		return inspector2PostureIdentity{}, false
	}
	outARN := resARN
	if outARN == "" && partition != "" && region != "" {
		outARN = fmt.Sprintf("arn:%s:ec2:%s::image/%s", partition, region, amiID)
	}
	return inspector2PostureIdentity{
		resourceType: catalog.ResourceTypeEC2AMI,
		resourceID:   amiID,
		resourceARN:  outARN,
		platform:     platform,
		region:       region,
		accountID:    accountID,
	}, true
}
