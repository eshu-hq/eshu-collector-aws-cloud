// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"math"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsarn "github.com/aws/aws-sdk-go-v2/aws/arn"
	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

const (
	inspector2MaxTitleRunes       = 256
	inspector2MaxFindingTypeRunes = 512
	inspector2MaxVulnIDRunes      = 64
	inspector2MaxPackageRunes     = 256
	inspector2MaxVersionRunes     = 128
	inspector2MaxRemediationRunes = 256
)

// inspector2FindingAccount resolves the account a finding is stamped with: its
// own AwsAccountId, else the account in its finding ARN, else the claim
// account. The loader's foreign-account check uses this same resolution so a
// finding is skipped exactly when the mapper would stamp a different account.
func inspector2FindingAccount(f inspectortypes.Finding, identity VerifiedIdentity) string {
	parsedARN, _ := parseOptionalARN(strings.TrimSpace(aws.ToString(f.FindingArn)))
	return firstNonBlankString(aws.ToString(f.AwsAccountId), parsedARN.AccountID, identity.AccountID)
}

func mapInspector2Finding(f inspectortypes.Finding, region string, identity VerifiedIdentity) (collector.SecurityFindingObservation, bool) {
	findingID := strings.TrimSpace(aws.ToString(f.FindingArn))
	if findingID == "" {
		return collector.SecurityFindingObservation{}, false
	}

	parsedARN, isARN := parseOptionalARN(findingID)
	findingARN := ""
	if isARN || strings.HasPrefix(findingID, "arn:") {
		findingARN = findingID
	}

	findingRegion := firstNonBlankString(inspector2FirstResourceRegion(f.Resources), parsedARN.Region, region)
	findingAccount := inspector2FindingAccount(f, identity)
	partition := firstNonBlankString(inspector2FirstResourcePartition(f.Resources), parsedARN.Partition, identity.Partition, partitionForRegion(findingRegion))

	sevLabel, sevScore := inspector2SeverityLabelAndScore(f.Severity, f.InspectorScore)
	recordState, workflowStatus := inspector2RecordStateAndWorkflow(f.Status)
	pkgName, installedVer, fixedVer, remediation := inspector2PackageEnrichment(f)

	return collector.SecurityFindingObservation{
		Boundary: collector.Boundary{
			AccountID:   findingAccount,
			Region:      findingRegion,
			ServiceKind: catalog.ServiceInspector2,
		},
		Provider:          "aws",
		SourceService:     catalog.ServiceInspector2,
		ProductName:       "Inspector",
		FindingID:         findingID,
		FindingARN:        findingARN,
		DedupKey:          findingID,
		Category:          securityfindingv1.CategoryVulnerability,
		FindingType:       inspector2FindingType(f),
		Title:             sanitizeBoundedText(aws.ToString(f.Title), inspector2MaxTitleRunes),
		SeverityScore:     sevScore,
		SeverityLabel:     sevLabel,
		RecordState:       recordState,
		WorkflowStatus:    workflowStatus,
		FirstSeenAt:       formatInspector2Timestamp(f.FirstObservedAt),
		LastSeenAt:        formatInspector2Timestamp(f.LastObservedAt, f.UpdatedAt),
		AffectedResources: inspector2AffectedResources(f.Resources, partition, findingRegion, findingAccount),
		ConsoleURL:        inspector2FindingConsoleURL(partition, findingRegion, findingARN),
		FixAvailable:      inspector2FixAvailableBool(f),
		ExploitAvailable:  inspector2ExploitAvailableBool(f.ExploitAvailable),
		EPSSScore:         inspector2EPSSScore(f.Epss),
		CVEID:             inspector2CVEID(f.PackageVulnerabilityDetails),
		PackageName:       pkgName,
		InstalledVersion:  installedVer,
		FixedVersion:      fixedVer,
		RemediationAction: remediation,
		SourceRecordID:    findingID,
	}, true
}

func inspector2FixAvailableBool(f inspectortypes.Finding) *bool {
	switch f.FixAvailable {
	case inspectortypes.FixAvailableYes:
		v := true
		return &v
	case inspectortypes.FixAvailableNo:
		v := false
		return &v
	case inspectortypes.FixAvailablePartial:
		var pkgs []inspectortypes.VulnerablePackage
		if f.PackageVulnerabilityDetails != nil {
			pkgs = f.PackageVulnerabilityDetails.VulnerablePackages
		}
		v := inspector2HasFixedPackageVersion(pkgs)
		return &v
	default:
		return nil
	}
}

func inspector2ExploitAvailableBool(raw inspectortypes.ExploitAvailable) *bool {
	switch raw {
	case inspectortypes.ExploitAvailableYes:
		v := true
		return &v
	case inspectortypes.ExploitAvailableNo:
		v := false
		return &v
	default:
		return nil
	}
}

func inspector2EPSSScore(epss *inspectortypes.EpssDetails) *float64 {
	if epss == nil {
		return nil
	}
	s := epss.Score
	if math.IsNaN(s) || math.IsInf(s, 0) || s < 0 || s > 1 {
		return nil
	}
	return &s
}

func inspector2CVEID(details *inspectortypes.PackageVulnerabilityDetails) string {
	if details == nil {
		return ""
	}
	primary := cleanInspector2VulnID(aws.ToString(details.VulnerabilityId))
	if strings.HasPrefix(strings.ToUpper(primary), "CVE-") {
		return primary
	}
	for _, rel := range details.RelatedVulnerabilities {
		if cleaned := cleanInspector2VulnID(rel); strings.HasPrefix(strings.ToUpper(cleaned), "CVE-") {
			return cleaned
		}
	}
	return primary
}

func inspector2PackageEnrichment(f inspectortypes.Finding) (pkgName, installedVer, fixedVer, remediation string) {
	if f.PackageVulnerabilityDetails != nil && len(f.PackageVulnerabilityDetails.VulnerablePackages) > 0 {
		pkgs := f.PackageVulnerabilityDetails.VulnerablePackages
		selected := -1
		for i, pkg := range pkgs {
			if strings.TrimSpace(aws.ToString(pkg.Name)) == "" {
				continue
			}
			if selected < 0 {
				selected = i
			}
			if isValidInspector2FixedVersion(aws.ToString(pkg.FixedInVersion)) {
				selected = i
				break
			}
		}
		if selected >= 0 {
			pkg := pkgs[selected]
			pkgName = sanitizeBoundedText(aws.ToString(pkg.Name), inspector2MaxPackageRunes)
			installedVer = formatInspector2InstalledVersion(aws.ToString(pkg.Version), aws.ToString(pkg.Release))
			if rawFixed := aws.ToString(pkg.FixedInVersion); isValidInspector2FixedVersion(rawFixed) {
				fixedVer = sanitizeBoundedText(rawFixed, inspector2MaxVersionRunes)
			}
			remediation = sanitizeInspector2Remediation(aws.ToString(pkg.Remediation))
		}
		if remediation == "" {
			for _, pkg := range pkgs {
				if rem := sanitizeInspector2Remediation(aws.ToString(pkg.Remediation)); rem != "" {
					remediation = rem
					break
				}
			}
		}
	}
	if remediation == "" && f.Remediation != nil && f.Remediation.Recommendation != nil {
		remediation = sanitizeInspector2Remediation(aws.ToString(f.Remediation.Recommendation.Text))
	}
	return pkgName, installedVer, fixedVer, remediation
}

func formatInspector2InstalledVersion(version, release string) string {
	v := sanitizeBoundedText(version, inspector2MaxVersionRunes)
	r := sanitizeBoundedText(release, inspector2MaxVersionRunes)
	if v == "" {
		return ""
	}
	if r != "" && !strings.HasSuffix(v, "-"+r) {
		return sanitizeBoundedText(v+"-"+r, inspector2MaxVersionRunes)
	}
	return v
}

func sanitizeInspector2Remediation(raw string) string {
	cleaned := sanitizeBoundedText(raw, inspector2MaxRemediationRunes)
	if cleaned == "" || collector.ContainsCredentialText(cleaned) {
		return ""
	}
	return cleaned
}

func inspector2FirstResourceRegion(resources []inspectortypes.Resource) string {
	for _, r := range resources {
		if reg := strings.TrimSpace(aws.ToString(r.Region)); reg != "" {
			return reg
		}
	}
	return ""
}

func inspector2FirstResourcePartition(resources []inspectortypes.Resource) string {
	for _, r := range resources {
		if part := strings.TrimSpace(aws.ToString(r.Partition)); part != "" {
			return part
		}
	}
	return ""
}

func inspector2FindingType(f inspectortypes.Finding) string {
	base := strings.TrimSpace(string(f.Type))
	if f.PackageVulnerabilityDetails != nil {
		if vulnID := cleanInspector2VulnID(aws.ToString(f.PackageVulnerabilityDetails.VulnerabilityId)); vulnID != "" {
			if base != "" {
				return sanitizeBoundedText(base+"/"+vulnID, inspector2MaxFindingTypeRunes)
			}
			return sanitizeBoundedText(vulnID, inspector2MaxFindingTypeRunes)
		}
	}
	if f.CodeVulnerabilityDetails != nil && len(f.CodeVulnerabilityDetails.Cwes) > 0 {
		if cwe := cleanInspector2VulnID(f.CodeVulnerabilityDetails.Cwes[0]); cwe != "" && base != "" {
			return sanitizeBoundedText(base+"/"+cwe, inspector2MaxFindingTypeRunes)
		}
	}
	return sanitizeBoundedText(firstNonBlankString(base, "Inspector2Finding"), inspector2MaxFindingTypeRunes)
}

func cleanInspector2VulnID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len([]rune(trimmed)) > inspector2MaxVulnIDRunes {
		return ""
	}
	for _, r := range trimmed {
		isAlphaNum := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if !isAlphaNum && r != '-' && r != '_' && r != '.' && r != ':' {
			return ""
		}
	}
	return trimmed
}

func inspector2SeverityLabelAndScore(sev inspectortypes.Severity, score *float64) (string, *float64) {
	normScore := normalizeGuardDutySeverityScore(score)
	normalized := strings.ToUpper(strings.TrimSpace(string(sev)))
	switch normalized {
	case securityfindingv1.SeverityLabelCritical,
		securityfindingv1.SeverityLabelHigh,
		securityfindingv1.SeverityLabelMedium,
		securityfindingv1.SeverityLabelLow,
		securityfindingv1.SeverityLabelInformational:
		return normalized, normScore
	case string(inspectortypes.SeverityUntriaged):
		return securityfindingv1.SeverityLabelInformational, normScore
	default:
		return guardDutySeverityLabel(score), normScore
	}
}

func inspector2RecordStateAndWorkflow(status inspectortypes.FindingStatus) (string, string) {
	switch status {
	case inspectortypes.FindingStatusSuppressed:
		return securityfindingv1.RecordStateArchived, securityfindingv1.WorkflowStatusSuppressed
	case inspectortypes.FindingStatusClosed:
		return securityfindingv1.RecordStateArchived, securityfindingv1.WorkflowStatusResolved
	default:
		return securityfindingv1.RecordStateActive, ""
	}
}

func formatInspector2Timestamp(candidates ...*time.Time) string {
	for _, ts := range candidates {
		if ts != nil && !ts.IsZero() {
			return ts.UTC().Format(time.RFC3339Nano)
		}
	}
	return ""
}

func inspector2FindingConsoleURL(partition, region, findingARN string) string {
	if region == "" || findingARN == "" {
		return ""
	}
	return fmt.Sprintf("https://%s.%s/inspector/v2/home?region=%s#/findings?findingArn=%s",
		url.PathEscape(region), consoleDomainForPartition(partition), url.QueryEscape(region), url.QueryEscape(findingARN))
}

func inspector2AffectedResources(resources []inspectortypes.Resource, partition, region, accountID string) []securityfindingv1.AffectedResource {
	if len(resources) == 0 {
		return nil
	}
	var out []securityfindingv1.AffectedResource
	for _, r := range resources {
		rawID := strings.TrimSpace(aws.ToString(r.Id))
		if rawID == "" {
			continue
		}
		resRegion := firstNonBlankString(aws.ToString(r.Region), region)
		resPartition := firstNonBlankString(aws.ToString(r.Partition), partition, partitionForRegion(resRegion))
		resAccount := firstNonBlankString(aws.ToString(r.ProviderAccountId), accountID)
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
			resARN = arnIfEmpty(resARN, resPartition, resRegion, resAccount, "ec2", "instance/"+instID)
			var platform string
			if r.Details != nil && r.Details.AwsEc2Instance != nil {
				platform = sanitizeBoundedText(aws.ToString(r.Details.AwsEc2Instance.Platform), 128)
			}
			out = appendAffectedResource(out, catalog.ResourceTypeEC2Instance, instID, resARN, instID, resARN)
			out[len(out)-1].Platform = strPtrIfNonEmpty(platform)
		case inspectortypes.ResourceTypeAwsEcrContainerImage, inspectortypes.ResourceTypeAwsEcrRepository:
			out = appendInspector2ECRResource(out, r, rawID, resARN, parsedARN, isARN, resPartition, resRegion, resAccount)
		case inspectortypes.ResourceTypeAwsLambdaFunction:
			var fnName, platform string
			if r.Details != nil && r.Details.AwsLambdaFunction != nil {
				fnName = strings.TrimSpace(aws.ToString(r.Details.AwsLambdaFunction.FunctionName))
				platform = sanitizeBoundedText(string(r.Details.AwsLambdaFunction.Runtime), 128)
			}
			if fnName == "" {
				tail := arnResourceTail(rawID, parsedARN, isARN, "function:")
				if idx := strings.IndexByte(tail, ':'); idx >= 0 {
					tail = strings.TrimSpace(tail[:idx])
				}
				fnName = tail
			}
			unqualifiedARN := arnIfEmpty("", resPartition, resRegion, resAccount, "lambda", "function:"+fnName)
			outARN := firstNonBlankString(unqualifiedARN, resARN)
			resID := firstNonBlankString(outARN, fnName, rawID)
			out = appendAffectedResource(out, catalog.ResourceTypeLambdaFunction, resID, outARN, outARN, fnName, rawID)
			out[len(out)-1].Platform = strPtrIfNonEmpty(platform)
		case inspectortypes.ResourceTypeMachineImage:
			var amiID, platform string
			if r.Details != nil && r.Details.MachineImage != nil {
				amiID = strings.TrimSpace(aws.ToString(r.Details.MachineImage.MachineImageId))
				platform = sanitizeBoundedText(aws.ToString(r.Details.MachineImage.Platform), 128)
			}
			if amiID == "" {
				amiID = arnResourceTail(rawID, parsedARN, isARN, "image/")
			}
			outARN := resARN
			if outARN == "" && resPartition != "" && resRegion != "" && amiID != "" {
				outARN = fmt.Sprintf("arn:%s:ec2:%s::image/%s", resPartition, resRegion, amiID)
			}
			out = appendAffectedResource(out, catalog.ResourceTypeEC2AMI, amiID, outARN, amiID, outARN)
			out[len(out)-1].Platform = strPtrIfNonEmpty(platform)
		default:
			mappedType := firstNonBlankString(string(r.Type), catalog.ResourceTypeGeneric)
			tail := arnResourceTail(rawID, parsedARN, isARN, "")
			resID := firstNonBlankString(resARN, tail, rawID)
			out = appendAffectedResource(out, mappedType, resID, resARN, resID, resARN, tail)
		}
	}
	return out
}

func appendInspector2ECRResource(
	out []securityfindingv1.AffectedResource,
	r inspectortypes.Resource,
	rawID, resARN string,
	parsedARN awsarn.ARN,
	isARN bool,
	partition, region, accountID string,
) []securityfindingv1.AffectedResource {
	var registry, repoName, imageHash, platform string
	var imageTags []string
	if r.Details != nil && r.Details.AwsEcrContainerImage != nil {
		img := r.Details.AwsEcrContainerImage
		registry = strings.TrimSpace(aws.ToString(img.Registry))
		repoName = strings.TrimSpace(aws.ToString(img.RepositoryName))
		imageHash = strings.TrimSpace(aws.ToString(img.ImageHash))
		imageTags = compactNonEmptyStrings(img.ImageTags...)
		platform = sanitizeBoundedText(firstNonBlankString(aws.ToString(img.Platform), aws.ToString(img.Architecture)), 128)
	}
	if isARN && parsedARN.Service == "ecr" {
		if registry == "" {
			registry = parsedARN.AccountID
		}
		if rest, ok := strings.CutPrefix(parsedARN.Resource, "repository/"); ok {
			repoPart, hashPart := splitECRRepoAndDigest(rest)
			if repoName == "" {
				repoName = repoPart
			}
			if imageHash == "" {
				imageHash = hashPart
			}
		}
	} else if !isARN && strings.HasPrefix(rawID, "sha256:") {
		if imageHash == "" {
			imageHash = rawID
		}
	} else if !isARN {
		repoPart, hashPart := splitECRRepoAndDigest(rawID)
		if repoName == "" {
			repoName = repoPart
		}
		if imageHash == "" {
			imageHash = hashPart
		}
	}

	var repoARN string
	if repoName != "" {
		repoARN = arnIfEmpty("", partition, region, firstNonBlankString(registry, accountID), "ecr", "repository/"+repoName)
	} else if isARN && !strings.Contains(rawID, "/sha256:") && !strings.Contains(rawID, "@sha256:") {
		repoARN = rawID
	}

	var repoDigestRef string
	if repoARN != "" && imageHash != "" {
		repoDigestRef = repoARN + "@" + imageHash
	}
	resID := firstNonBlankString(repoARN, rawID, repoName)
	outARN := firstNonBlankString(repoARN, resARN)
	out = appendAffectedResource(out, catalog.ResourceTypeECRRepository, resID, outARN, repoARN, rawID, repoName, imageHash, repoDigestRef)
	last := &out[len(out)-1]
	last.Platform = strPtrIfNonEmpty(platform)
	last.ImageDigest = strPtrIfNonEmpty(imageHash)
	last.ImageTags = imageTags
	last.RepositoryName = strPtrIfNonEmpty(repoName)
	return out
}

func splitECRRepoAndDigest(raw string) (repo, digest string) {
	for _, sep := range []string{"/sha256:", "@sha256:"} {
		if idx := strings.Index(raw, sep); idx >= 0 {
			return strings.TrimSpace(raw[:idx]), "sha256:" + strings.TrimSpace(raw[idx+len(sep):])
		}
	}
	return strings.TrimSpace(raw), ""
}
