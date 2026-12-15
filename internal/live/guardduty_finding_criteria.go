// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"math"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	guarddutytypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
)

func guardDutyFindingCriteria(cfg GuardDutyFindingsConfig, accountID string, now time.Time) *guarddutytypes.FindingCriteria {
	criterion := map[string]guarddutytypes.Condition{
		"service.archived": {Equals: []string{"false"}},
	}
	if !cfg.IncludeSampleFindings {
		// Sample findings (CreateSampleFindings) would otherwise spend the
		// MaxFindings cap on synthetic rows before any real finding is read.
		criterion[guardDutySampleCriterion] = guarddutytypes.Condition{NotEquals: []string{"true"}}
	}
	if strings.TrimSpace(accountID) != "" {
		criterion["accountId"] = guardDutyAccountCondition(accountID)
	}
	if cfg.MinSeverity != nil && *cfg.MinSeverity > 0 {
		floor := int64(math.Floor(*cfg.MinSeverity))
		criterion["severity"] = guarddutytypes.Condition{GreaterThanOrEqual: aws.Int64(floor)}
	}
	if cfg.LookbackDays > 0 {
		cutoff := now.UTC().AddDate(0, 0, -cfg.LookbackDays).UnixMilli()
		criterion["updatedAt"] = guarddutytypes.Condition{GreaterThanOrEqual: aws.Int64(cutoff)}
	}
	return &guarddutytypes.FindingCriteria{Criterion: criterion}
}
