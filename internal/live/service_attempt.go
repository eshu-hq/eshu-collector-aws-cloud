// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// One aws_service_attempt per attempted service-region per generation
// (#12522) tells core a clean empty collection apart from one that never
// ran. recordServiceResult is the single place a service-region result is
// recorded, so it records the attempt too: succeeded for a clean read
// (an empty return included), degraded when optional reads were denied
// or truncated beside surviving records, and failed for an ordinary
// loader failure. A pair skipped for a spent claim budget records failed
// beside its loader_failed warning, never succeeded. The Inspector v2
// posture tail runs after the bounded loader, so its denials and
// truncations degrade an attempt that first read as succeeded.

// attemptOutcomeRank orders outcomes fail-closed: failed > degraded >
// succeeded.
func attemptOutcomeRank(outcome string) int {
	switch outcome {
	case awsv1.AttemptOutcomeFailed:
		return 3
	case awsv1.AttemptOutcomeDegraded:
		return 2
	case awsv1.AttemptOutcomeSucceeded:
		return 1
	default:
		return 0
	}
}

// recordServiceAttempt records one service-region pair, keeping the
// worse outcome on duplicates (failed > degraded > succeeded) so a
// generation carries at most one, fail-closed attempt per pair.
func (o *Outcome) recordServiceAttempt(accountID, service, region, outcome string) {
	for i := range o.ServiceAttempts {
		boundary := o.ServiceAttempts[i].Boundary
		if boundary.ServiceKind == service && boundary.Region == region {
			if attemptOutcomeRank(outcome) > attemptOutcomeRank(o.ServiceAttempts[i].Outcome) {
				o.ServiceAttempts[i].Outcome = outcome
			}
			return
		}
	}
	o.ServiceAttempts = append(o.ServiceAttempts, collector.ServiceAttemptObservation{
		Boundary: collector.Boundary{AccountID: accountID, Region: region, ServiceKind: service},
		Outcome:  outcome,
	})
}

// degradeServiceAttempt flips a succeeded attempt to degraded. It never
// upgrades a failed attempt: a pair that produced nothing usable stays
// failed even when a later pass also truncates.
func (o *Outcome) degradeServiceAttempt(service, region string) {
	for i := range o.ServiceAttempts {
		boundary := o.ServiceAttempts[i].Boundary
		if boundary.ServiceKind == service && boundary.Region == region &&
			o.ServiceAttempts[i].Outcome == awsv1.AttemptOutcomeSucceeded {
			o.ServiceAttempts[i].Outcome = awsv1.AttemptOutcomeDegraded
			return
		}
	}
}
