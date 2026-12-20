// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// delegatedAdmission tracks, for one service across a whole claim, which
// member accounts delegated-admin collection has admitted and how much
// of each member's own finding cap it has spent. Member findings never
// spend the claim account's findingBudget: each member spends only from
// spent[account], bounded by memberCap. The configure*Loader closures
// own one tracker per service and snapshot/restore it around an
// invocation that fails ordinarily, mirroring the findingBudget
// fork/commit rule for the end-of-pass retry. Loaders called without a
// tracker in context build a per-invocation one from their findings
// config, which is exact for a single read.
type delegatedAdmission struct {
	mu           sync.Mutex
	cfg          DelegatedAdminFindingsConfig
	claim        string
	allow        map[string]struct{}
	maxMembers   int
	memberCap    int
	admittedSet  map[string]struct{}
	admittedList []string
	spent        map[string]int
	productSpent map[string]int
}

type daClass int

const (
	daClaim daClass = iota
	daMember
	daForeign
	daExcess
)

func newDelegatedAdmission(cfg DelegatedAdminFindingsConfig, memberCap int) *delegatedAdmission {
	return &delegatedAdmission{
		cfg:          cfg,
		allow:        cfg.allowlist(),
		maxMembers:   cfg.effectiveMaxMembers(),
		memberCap:    memberCap,
		admittedSet:  make(map[string]struct{}),
		spent:        make(map[string]int),
		productSpent: make(map[string]int),
	}
}

func (a *delegatedAdmission) bindClaim(claim string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.claim == "" {
		a.claim = strings.TrimSpace(claim)
	}
}

// saturatingMemberCapSum returns base + members*per without signed
// overflow: an oversized per-member cap saturates at MaxInt instead
// of wrapping negative and silently disabling the read.
func saturatingMemberCapSum(base, members, per int) int {
	if base < 0 {
		base = 0
	}
	if members <= 0 || per <= 0 {
		return base
	}
	if members > (math.MaxInt-base)/per {
		return math.MaxInt
	}
	return base + members*per
}

// totalCap is how many findings one read may fetch across the claim
// account and every admittable member, used only to bound paging.
func (a *delegatedAdmission) totalCap(claimRemaining int) int {
	if a == nil {
		return claimRemaining
	}
	return saturatingMemberCapSum(claimRemaining, a.maxMembers, a.memberCap)
}

// classify sorts a finding account without admitting it: blank and the
// claim account are claim findings, a non-allowlisted account is
// foreign, and a new member past the distinct bound is excess.
func (a *delegatedAdmission) classify(account string) daClass {
	if a == nil {
		return daForeign
	}
	acct := strings.TrimSpace(account)
	a.mu.Lock()
	defer a.mu.Unlock()
	if acct == "" || acct == a.claim {
		return daClaim
	}
	if !accountPattern.MatchString(acct) {
		return daForeign
	}
	if a.allow != nil {
		if _, ok := a.allow[acct]; !ok {
			return daForeign
		}
	}
	if _, ok := a.admittedSet[acct]; ok {
		return daMember
	}
	if len(a.admittedSet) >= a.maxMembers {
		return daExcess
	}
	return daMember
}

// allowlisted reports whether an account could ever be admitted,
// ignoring the distinct bound: the Inspector v2 emission streams admit
// on this and let the deterministic merge enforce the bound.
func (a *delegatedAdmission) allowlisted(account string) bool {
	if a == nil {
		return false
	}
	acct := strings.TrimSpace(account)
	if acct == "" {
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if acct == a.claim {
		return true
	}
	if !accountPattern.MatchString(acct) {
		return false
	}
	if a.allow == nil {
		return true
	}
	_, ok := a.allow[acct]
	return ok
}

func (a *delegatedAdmission) admitLocked(acct string) bool {
	if _, ok := a.admittedSet[acct]; ok {
		return true
	}
	if len(a.admittedSet) >= a.maxMembers {
		return false
	}
	a.admittedSet[acct] = struct{}{}
	a.admittedList = append(a.admittedList, acct)
	return true
}

// tryEmitMember spends one emitted member finding against the member's
// claim-wide cap (and its per-region per-product cap when product is
// set, matching the claim account's per-region fairness), admitting
// the account on first spend. Drops are counted on the attempt tally.
func (a *delegatedAdmission) tryEmitMember(account, region, product string, perProductCap int, tally *foreignAccountTally) bool {
	if a == nil {
		return false
	}
	acct := strings.TrimSpace(account)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.memberCap <= 0 || a.spent[acct] >= a.memberCap {
		tally.dropMemberCap()
		return false
	}
	productKey := strings.TrimSpace(region) + "\x00" + acct + "\x00" + product
	if product != "" && perProductCap > 0 && a.productSpent[productKey] >= perProductCap {
		tally.dropMemberCap()
		return false
	}
	if !a.admitLocked(acct) {
		tally.dropExcessAccount()
		return false
	}
	a.spent[acct]++
	if product != "" {
		a.productSpent[productKey]++
	}
	tally.noteAdmittedMember(acct)
	return true
}

// tryCountMemberID spends one fetched member finding ID against the
// member's cap, for the GuardDuty reader whose claim cap counts IDs.
// It does not count an admitted finding on the tally; the reader does
// that when the finding survives its local filters.
func (a *delegatedAdmission) tryCountMemberID(account string, tally *foreignAccountTally) bool {
	if a == nil {
		return false
	}
	acct := strings.TrimSpace(account)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.memberCap <= 0 || a.spent[acct] >= a.memberCap {
		tally.dropMemberCap()
		return false
	}
	if !a.admitLocked(acct) {
		tally.dropExcessAccount()
		return false
	}
	a.spent[acct]++
	return true
}

type delegatedSnapshot struct {
	admittedSet  map[string]struct{}
	admittedList []string
	spent        map[string]int
	productSpent map[string]int
}

func (a *delegatedAdmission) snapshot() delegatedSnapshot {
	if a == nil {
		return delegatedSnapshot{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	snap := delegatedSnapshot{
		admittedSet:  make(map[string]struct{}, len(a.admittedSet)),
		admittedList: append([]string(nil), a.admittedList...),
		spent:        make(map[string]int, len(a.spent)),
		productSpent: make(map[string]int, len(a.productSpent)),
	}
	for k := range a.admittedSet {
		snap.admittedSet[k] = struct{}{}
	}
	for k, v := range a.spent {
		snap.spent[k] = v
	}
	for k, v := range a.productSpent {
		snap.productSpent[k] = v
	}
	return snap
}

func (a *delegatedAdmission) restore(snap delegatedSnapshot) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.admittedSet = snap.admittedSet
	a.admittedList = snap.admittedList
	a.spent = snap.spent
	a.productSpent = snap.productSpent
	if a.admittedSet == nil {
		a.admittedSet = make(map[string]struct{})
	}
	if a.spent == nil {
		a.spent = make(map[string]int)
	}
	if a.productSpent == nil {
		a.productSpent = make(map[string]int)
	}
}

// resolveDelegated picks the delegated-admin config a loader runs
// with: the shared Config value when it enables collection (manual
// Configs set only that field), else the service config's mirror.
func resolveDelegated(service, shared DelegatedAdminFindingsConfig) DelegatedAdminFindingsConfig {
	if shared.Enabled {
		return shared
	}
	return service
}

type delegatedAdmissionContextKey struct{}

func contextWithDelegatedAdmission(ctx context.Context, admission *delegatedAdmission) context.Context {
	if admission == nil {
		return ctx
	}
	return context.WithValue(ctx, delegatedAdmissionContextKey{}, admission)
}

func delegatedAdmissionFromContext(ctx context.Context) *delegatedAdmission {
	if admission, ok := ctx.Value(delegatedAdmissionContextKey{}).(*delegatedAdmission); ok {
		return admission
	}
	return nil
}

// ensureDelegatedAdmission resolves the tracker for one loader
// invocation: the claim-wide tracker the configure closure attached,
// or a per-invocation one built from cfg. It returns nil when
// delegated-admin collection is off, so disabled reads keep the exact
// claim-account path.
func ensureDelegatedAdmission(ctx context.Context, cfg DelegatedAdminFindingsConfig, memberCap int, claim string) (context.Context, *delegatedAdmission) {
	if admission := delegatedAdmissionFromContext(ctx); admission != nil {
		admission.bindClaim(claim)
		return ctx, admission
	}
	if !cfg.Enabled {
		return ctx, nil
	}
	admission := newDelegatedAdmission(cfg, memberCap)
	admission.bindClaim(claim)
	return contextWithDelegatedAdmission(ctx, admission), admission
}

// delegatedLoader wraps one service loader with the claim-wide tracker:
// the tracker rides the context, and an ordinary failure restores the
// pre-read snapshot so the end-of-pass retry starts unspent.
func delegatedLoader(load Loader, admission *delegatedAdmission) Loader {
	if admission == nil {
		return load
	}
	return func(ctx context.Context, cfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
		admission.bindClaim(identity.AccountID)
		snap := admission.snapshot()
		records, err := load(contextWithDelegatedAdmission(ctx, admission), cfg, identity)
		if err != nil {
			var denied *optionalReadDenied
			if !errors.As(err, &denied) || len(denied.denials) == 0 {
				admission.restore(snap)
			}
		}
		return records, err
	}
}

// delegatedTruncationDenial reports that this attempt dropped member
// findings to a per-member cap or the distinct-member bound. Core must
// never read such a generation as a clean complete snapshot, or it
// would retract the member contributions this attempt omitted.
func delegatedTruncationDenial(operation, resource string, tally *foreignAccountTally) (optionalDenial, bool) {
	if tally == nil || (tally.capDroppedCount() == 0 && tally.excessCount() == 0) {
		return optionalDenial{}, false
	}
	return optionalDenial{
		operation: operation,
		resource:  resource,
		effect:    "delegated-admin-findings-truncated",
		message: fmt.Sprintf("%s delegated-admin member findings truncated for %s: %d cap-dropped, %d excess-account-dropped; member coverage is incomplete",
			operation, resource, tally.capDroppedCount(), tally.excessCount()),
		attributes: map[string]any{
			"cap_dropped_member_findings":   tally.capDroppedCount(),
			"excess_account_dropped":        tally.excessCount(),
			"admitted_member_findings":      tally.admittedMemberCount(),
			"admitted_member_account_count": tally.admittedMemberAccountsCount(),
		},
		warningKind: awsv1.WarningKindLoaderFailed,
		errorClass:  awsv1.ErrorClassLoaderError,
	}, true
}

// appendDelegatedTruncationDenial appends the truncation denial for one
// service-region read when its tally dropped member findings.
func appendDelegatedTruncationDenial(denials []optionalDenial, operation, resource string, tally *foreignAccountTally) []optionalDenial {
	if denial, ok := delegatedTruncationDenial(operation, resource, tally); ok {
		return append(denials, denial)
	}
	return denials
}

// appendRecordSecurityFindingsDelegated fans loader findings into dst
// with delegated-admin collection on: a blank boundary takes the claim
// account, an admitted member's boundary is preserved verbatim, and any
// other account is skipped and counted. Loader-side caps already ran;
// this guard only re-checks the allowlist so a stray finding can never
// be re-stamped with the claim account.
func appendRecordSecurityFindingsDelegated(
	dst []collector.SecurityFindingObservation,
	src []collector.SecurityFindingObservation,
	claimAccount string,
	cfg DelegatedAdminFindingsConfig,
) ([]collector.SecurityFindingObservation, int) {
	allow := cfg.allowlist()
	claim := strings.TrimSpace(claimAccount)
	var skipped int
	for _, finding := range src {
		acct := strings.TrimSpace(finding.Boundary.AccountID)
		switch {
		case acct == "":
			finding.Boundary.AccountID = claim
			dst = append(dst, finding)
		case acct != claim && !accountPattern.MatchString(acct):
			skipped++
		case acct == claim:
			finding.Boundary.AccountID = acct
			dst = append(dst, finding)
		case allow == nil:
			finding.Boundary.AccountID = acct
			dst = append(dst, finding)
		default:
			if _, ok := allow[acct]; ok {
				finding.Boundary.AccountID = acct
				dst = append(dst, finding)
			} else {
				skipped++
			}
		}
	}
	return dst, skipped
}

// countClaimFindings counts findings that spend the claim account's
// budget: its own findings and blank-account fallbacks to it.
func countClaimFindings(findings []collector.SecurityFindingObservation, claimAccount string) int {
	claim := strings.TrimSpace(claimAccount)
	n := 0
	for _, finding := range findings {
		acct := strings.TrimSpace(finding.Boundary.AccountID)
		if acct == "" || acct == claim {
			n++
		}
	}
	return n
}
