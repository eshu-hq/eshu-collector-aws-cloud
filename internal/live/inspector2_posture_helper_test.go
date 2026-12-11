// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsinspector2 "github.com/aws/aws-sdk-go-v2/service/inspector2"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// listInspector2WithPosture reads one region the way a claim does: the bounded
// loader, then the posture read the collector runs after every service. The
// posture rows land on the account row, so a loader test can assert on both.
func listInspector2WithPosture(ctx context.Context, cfg aws.Config, identity VerifiedIdentity, findingsCfg Inspector2FindingsConfig, now time.Time) ([]collector.Record, error) {
	return listInspector2WithPostureBudget(ctx, cfg, identity, findingsCfg, newInspector2FindingBudget(findingsCfg), now)
}

// listInspector2WithPostureBudget is listInspector2WithPosture with an explicit
// claim finding budget. A tally already on ctx is used for both reads, as the
// collector uses the recorded read's tally for the posture read.
func listInspector2WithPostureBudget(ctx context.Context, cfg aws.Config, identity VerifiedIdentity, findingsCfg Inspector2FindingsConfig, budget *findingBudget, now time.Time) ([]collector.Record, error) {
	tally, ok := ctx.Value(foreignTallyContextKey{}).(*foreignAccountTally)
	if !ok {
		tally = &foreignAccountTally{}
		ctx = contextWithForeignAccountTally(ctx, tally)
	}
	rows, err := listInspector2WithBudget(ctx, cfg, identity, findingsCfg, budget, now)
	if !tally.posturePending {
		return rows, err
	}
	var denials []optionalDenial
	var denied *optionalReadDenied
	if errors.As(err, &denied) {
		denials = denied.denials
	}
	read, readErr := readInspector2Posture(ctx, awsinspector2.NewFromConfig(cfg), cfg.Region, identity, findingsCfg, tally, now)
	if readErr != nil {
		return nil, readErr
	}
	rows[0].VulnerabilityPostures = read.postures
	return rows, optionalReadDeniedFromSlice(append(denials, read.denials...))
}
