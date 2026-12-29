// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"log/slog"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	guarddutytypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	securityhubtypes "github.com/aws/aws-sdk-go-v2/service/securityhub/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// A delegated-administrator account reads member-account findings through its
// own GuardDuty, Security Hub, and Inspector v2 APIs. A claim scope is one
// account, and a member's findings belong to that member's own activation, so
// every finding loader asks AWS for the claim account only (server side) and
// also drops any finding whose non-blank account differs (local check). The
// helpers here are shared by those three loaders and by the fan-out guard.

type loggerContextKey struct{}

// contextWithLogger attaches the collector logger so loaders deep in the call
// tree can emit one operator-facing record per service-region without every
// loader signature carrying a logger. A nil logger leaves ctx unchanged.
func contextWithLogger(ctx context.Context, logger *slog.Logger) context.Context {
	if logger == nil {
		return ctx
	}
	return context.WithValue(ctx, loggerContextKey{}, logger)
}

// loggerFromContext returns the collector logger, or the discard logger
// when the caller attached none, so no plain-text default output can leak.
func loggerFromContext(ctx context.Context) *slog.Logger {
	if logger, ok := ctx.Value(loggerContextKey{}).(*slog.Logger); ok && logger != nil {
		return logger
	}
	return discardLogger()
}

// foreignAccountTally counts what a loader skipped because it belongs to an
// account other than the claim account: findings, and for Inspector v2 the
// vulnerability postures whose resource lives in another account. One tally
// covers one read attempt of one service-region. The collector attaches it to
// the read context (contextWithForeignAccountTally) and folds it into the
// Outcome only for the attempt whose result is recorded, so a throttled
// attempt that the end-of-pass retry re-reads is never counted twice. A nil
// tally discards counts.
type foreignAccountTally struct {
	skipped, skippedPostures int
	// ran is set when a loader took the tally, so the collector logs a skip
	// record (zero counts included) only for services that filter by account.
	ran bool
	// counted holds the ARN digests of the foreign findings already counted,
	// so the overlapping reads of one attempt count each finding once.
	counted map[[16]byte]struct{}
	// posturePending is set by the Inspector v2 loader when its bounded read
	// succeeded and left the region's vulnerability posture to be read at the
	// end of the claim, with this same tally.
	posturePending bool
	// postureDisabled is set when the bounded read proved Inspector v2
	// is cleanly disabled or not subscribed in the region, so the
	// posture cycle steps past it instead of wedging on its missing tail.
	postureDisabled bool
	// findingsDisabled is set when max_findings: 0 disabled the finding
	// reads of this attempt, so its coverage is degraded, never a clean
	// succeeded read.
	findingsDisabled bool
	// Delegated-admin admission counts for this attempt (zero when the
	// opt-in is off): member findings kept, member findings dropped to
	// a per-member cap, findings dropped because their account was past
	// the distinct-member bound, and the admitted member set.
	delegatedEnabled         bool
	admittedMemberFindings   int
	capDroppedMemberFindings int
	excessAccountDropped     int
	admittedMembers          map[string]struct{}
}

type foreignTallyContextKey struct{}

// contextWithForeignAccountTally attaches the per-attempt tally the loader
// counts into.
func contextWithForeignAccountTally(ctx context.Context, tally *foreignAccountTally) context.Context {
	return context.WithValue(ctx, foreignTallyContextKey{}, tally)
}

// foreignAccountTallyFrom returns the per-attempt tally and marks it as taken
// by a loader. A context without one (a loader called outside the collector)
// gets a throwaway tally that nothing reads.
func foreignAccountTallyFrom(ctx context.Context) *foreignAccountTally {
	if tally, ok := ctx.Value(foreignTallyContextKey{}).(*foreignAccountTally); ok && tally != nil {
		tally.ran = true
		return tally
	}
	return &foreignAccountTally{ran: true}
}

func (t *foreignAccountTally) skip() {
	if t != nil {
		t.skipped++
	}
}

// skipFinding counts one foreign finding once, however many reads return it.
func (t *foreignAccountTally) skipFinding(digest [16]byte) {
	if t == nil {
		return
	}
	if _, done := t.counted[digest]; done {
		return
	}
	if t.counted == nil {
		t.counted = make(map[[16]byte]struct{})
	}
	t.counted[digest] = struct{}{}
	t.skip()
}

func (t *foreignAccountTally) skipPosture() {
	if t != nil {
		t.skippedPostures++
	}
}

func (t *foreignAccountTally) count() int {
	if t == nil {
		return 0
	}
	return t.skipped
}

func (t *foreignAccountTally) postureCount() int {
	if t == nil {
		return 0
	}
	return t.skippedPostures
}

// noteAdmittedMember counts one kept member finding and its account.
func (t *foreignAccountTally) noteAdmittedMember(account string) {
	if t == nil {
		return
	}
	t.delegatedEnabled = true
	t.admittedMemberFindings++
	if t.admittedMembers == nil {
		t.admittedMembers = make(map[string]struct{})
	}
	t.admittedMembers[strings.TrimSpace(account)] = struct{}{}
}

func (t *foreignAccountTally) dropMemberCap() {
	if t != nil {
		t.delegatedEnabled = true
		t.capDroppedMemberFindings++
	}
}

func (t *foreignAccountTally) dropExcessAccount() {
	if t != nil {
		t.delegatedEnabled = true
		t.excessAccountDropped++
	}
}

func (t *foreignAccountTally) admittedMemberCount() int {
	if t == nil {
		return 0
	}
	return t.admittedMemberFindings
}

func (t *foreignAccountTally) admittedMemberAccountsCount() int {
	if t == nil {
		return 0
	}
	return len(t.admittedMembers)
}

func (t *foreignAccountTally) capDroppedCount() int {
	if t == nil {
		return 0
	}
	return t.capDroppedMemberFindings
}

func (t *foreignAccountTally) excessCount() int {
	if t == nil {
		return 0
	}
	return t.excessAccountDropped
}

// findingAccountIsForeign reports whether a finding names an account other
// than the claim account. A blank finding account is not foreign: the mappers
// fall back to the claim account for it.
func findingAccountIsForeign(findingAccount, claimAccount string) bool {
	finding := strings.TrimSpace(findingAccount)
	claim := strings.TrimSpace(claimAccount)
	return finding != "" && claim != "" && finding != claim
}

// logForeignAccountSkips emits the one structured record per service-region
// that tells an operator how many foreign-account findings and postures the
// loader dropped. The collector emits it when it records the service result,
// once per service-region, with zero counts when nothing was skipped.
func logForeignAccountSkips(ctx context.Context, service, region, accountID string, tally *foreignAccountTally) {
	loggerFromContext(ctx).LogAttrs(ctx, slog.LevelInfo, "skipped foreign-account findings",
		slog.String("account_id", accountID),
		slog.String("region", region),
		slog.String("service", service),
		slog.Int("skipped_foreign_account", tally.count()),
		slog.Int("skipped_foreign_account_postures", tally.postureCount()),
	)
}

// dropForeignAccountPostures removes vulnerability postures whose boundary
// account differs from the claim account, counting each in the tally. A posture
// is keyed by its resource's account, which can differ from the claim account
// when a finding or coverage row names a resource owned elsewhere.
func dropForeignAccountPostures(
	postures []collector.VulnerabilityPostureObservation,
	claimAccount string,
	tally *foreignAccountTally,
) []collector.VulnerabilityPostureObservation {
	kept := postures[:0:0]
	for _, posture := range postures {
		if findingAccountIsForeign(posture.Boundary.AccountID, claimAccount) {
			tally.skipPosture()
			continue
		}
		kept = append(kept, posture)
	}
	return kept
}

// logDelegatedAdmission emits the one admission record per
// service-region for a delegated-admin read: counts only, never member
// account IDs or finding identities.
func logDelegatedAdmission(ctx context.Context, service, region, accountID string, tally *foreignAccountTally) {
	loggerFromContext(ctx).LogAttrs(ctx, slog.LevelInfo, "delegated-admin member findings admitted",
		slog.String("account_id", accountID),
		slog.String("region", region),
		slog.String("service", service),
		slog.Int("admitted_member_findings", tally.admittedMemberCount()),
		slog.Int("admitted_member_accounts", tally.admittedMemberAccountsCount()),
		slog.Int("cap_dropped_member_findings", tally.capDroppedCount()),
		slog.Int("excess_account_dropped", tally.excessCount()),
		slog.Int("skipped_foreign_account", tally.count()),
	)
}

// recordForeignAccountSkips adds the recorded read's tally to the Outcome and
// logs the one skip record for the service-region. A read whose loader never
// took a tally (a service that does not filter by account) records nothing.
func (o *Outcome) recordForeignAccountSkips(ctx context.Context, accountID, service, region string, tally *foreignAccountTally) {
	if tally == nil || !tally.ran {
		return
	}
	o.SkippedForeignFindings += tally.count()
	o.SkippedForeignPostures += tally.postureCount()
	o.AdmittedMemberFindings += tally.admittedMemberCount()
	o.AdmittedMemberAccounts += tally.admittedMemberAccountsCount()
	o.DroppedMemberFindingsCap += tally.capDroppedCount()
	o.DroppedExcessAccountFindings += tally.excessCount()
	logForeignAccountSkips(ctx, service, region, accountID, tally)
	if tally.delegatedEnabled {
		logDelegatedAdmission(ctx, service, region, accountID, tally)
	}
}

// logFanOutForeignAccountSkips reports observations the fan-out guard rejected
// after a loader returned them. Loaders filter foreign accounts first, so this
// record signals a loader that let one through.
func logFanOutForeignAccountSkips(ctx context.Context, service, region, accountID string, skipped int) {
	loggerFromContext(ctx).LogAttrs(ctx, slog.LevelWarn, "fan-out rejected foreign-account observations",
		slog.String("account_id", accountID),
		slog.String("region", region),
		slog.String("service", service),
		slog.Int("skipped_foreign_account", skipped),
	)
}

// securityHubAccountFilter restricts GetFindings to the claim account, or
// returns nil when the claim account is blank.
func securityHubAccountFilter(accountID string) []securityhubtypes.StringFilter {
	acct := strings.TrimSpace(accountID)
	if acct == "" {
		return nil
	}
	return []securityhubtypes.StringFilter{{
		Comparison: securityhubtypes.StringFilterComparisonEquals,
		Value:      aws.String(acct),
	}}
}

// securityHubAccountFilters restricts GetFindings to the given accounts
// server side, or returns nil (unfiltered, client-side admission) when
// the list is empty or past the filter limit delegated collection
// sends, so an oversized allowlist never makes AWS reject the read.
func securityHubAccountFilters(accounts []string, filtered bool) []securityhubtypes.StringFilter {
	if !filtered || len(accounts) == 0 || len(accounts) > 20 {
		return nil
	}
	filters := make([]securityhubtypes.StringFilter, 0, len(accounts))
	for _, acct := range accounts {
		filters = append(filters, securityhubtypes.StringFilter{
			Comparison: securityhubtypes.StringFilterComparisonEquals,
			Value:      aws.String(acct),
		})
	}
	return filters
}

// inspector2AccountFilters is securityHubAccountFilters for Inspector
// v2 FilterCriteria on the emission streams only. Unlike Security Hub
// and GuardDuty, Inspector v2 does not document how several values
// within one criterion field combine, so a multi-account delegated
// read sends no AwsAccountId criterion and admits client side; only a
// single server account is ever filtered server side.
func inspector2AccountFilters(accounts []string, filtered bool) []inspectortypes.StringFilter {
	if !filtered || len(accounts) != 1 {
		return nil
	}
	filters := make([]inspectortypes.StringFilter, 0, len(accounts))
	for _, acct := range accounts {
		filters = append(filters, inspectortypes.StringFilter{
			Comparison: inspectortypes.StringComparisonEquals,
			Value:      aws.String(acct),
		})
	}
	return filters
}

// guardDutyAccountCondition restricts ListFindings to the claim account.
func guardDutyAccountCondition(accountID string) guarddutytypes.Condition {
	return guarddutytypes.Condition{Equals: []string{strings.TrimSpace(accountID)}}
}

// inspector2SkipForeignFinding reports whether an Inspector v2 finding belongs
// to an account other than the claim account, judged by the same account the
// mapper would stamp (awsAccountId, else the finding ARN's account). The
// emission streams and the posture fold read overlapping findings, so the
// tally they share counts each foreign finding once. A foreign finding with no
// finding ARN is skipped without counting: every stream drops it anyway, and
// without an ARN it cannot be deduplicated across streams.
func inspector2SkipForeignFinding(
	item inspectortypes.Finding,
	identity VerifiedIdentity,
	claimAccount string,
	tally *foreignAccountTally,
) bool {
	if !findingAccountIsForeign(inspector2FindingAccount(item, identity), claimAccount) {
		return false
	}
	if arn := strings.TrimSpace(aws.ToString(item.FindingArn)); arn != "" {
		tally.skipFinding(inspector2FindingDigestKey(arn))
	}
	return true
}

// inspector2SkipEmissionFinding is the emission-stream admission check
// with delegated-admin collection on: allowlisted (or any, with an
// empty allowlist) member findings pass to the per-account merge, and
// only a non-allowlisted account counts as skipped_foreign_account.
func inspector2SkipEmissionFinding(
	item inspectortypes.Finding,
	identity VerifiedIdentity,
	admission *delegatedAdmission,
	tally *foreignAccountTally,
) bool {
	account := inspector2FindingAccount(item, identity)
	if admission.allowlisted(account) {
		return false
	}
	if arn := strings.TrimSpace(aws.ToString(item.FindingArn)); arn != "" {
		tally.skipFinding(inspector2FindingDigestKey(arn))
	}
	return true
}

// inspector2SkipPostureFinding keeps the posture fold claim-account
// scoped with delegated-admin collection on: every non-claim finding
// is skipped for folding, but an admitted member is not counted as
// skipped_foreign_account (posture is out of delegated scope by
// design, not dropped as foreign evidence).
func inspector2SkipPostureFinding(
	item inspectortypes.Finding,
	identity VerifiedIdentity,
	claimAccount string,
	admission *delegatedAdmission,
	tally *foreignAccountTally,
) bool {
	account := inspector2FindingAccount(item, identity)
	if !findingAccountIsForeign(account, claimAccount) {
		return false
	}
	if admission == nil || !admission.allowlisted(account) {
		if arn := strings.TrimSpace(aws.ToString(item.FindingArn)); arn != "" {
			tally.skipFinding(inspector2FindingDigestKey(arn))
		}
	}
	return true
}
