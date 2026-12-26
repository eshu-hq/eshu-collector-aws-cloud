// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/paging"
)

// ProtocolVersionV1Alpha3 is the third collector extension wire contract.
// It delegates to the pinned SDK's canonical constant: the satellite and
// the host SDK agree on the string by sharing code, not by mirroring it.
// TestResultPageJSONTagsMatchHostContract pins the page wire shape.
const ProtocolVersionV1Alpha3 = sdk.ProtocolVersionV1Alpha3

// FailureClassPageBudgetExceeded is the terminal failure class when one
// fact exceeds the whole per-page byte bound. It matches the bounded-token
// shape the host admission path requires.
const FailureClassPageBudgetExceeded = paging.FailureClassPageBudgetExceeded

const (
	// DefaultStdoutLimitBytes mirrors the host process runner's default
	// stdout cap (one bounded stdout write per satellite call).
	DefaultStdoutLimitBytes = paging.DefaultStdoutLimitBytes
	// PageEnvelopeHeadroomBytes reserves wire space around one page's
	// facts for the repeated claim and generation, the page envelope,
	// statuses, and JSON framing.
	PageEnvelopeHeadroomBytes = paging.PageEnvelopeHeadroomBytes
	// DefaultMaxPageBytes is the documented per-page byte budget on
	// default caps: the default host stdout limit minus envelope
	// headroom. Operators who raise the host stdout_limit_bytes raise
	// limits.maxPageBytes to match; a page that still exceeds the host
	// cap trips the host admission error with byte sizes (#9653).
	DefaultMaxPageBytes = paging.DefaultMaxPageBytes
)

// ResultPage carries versioned multi-call continuation for one result page.
// It is the SDK's intake shape: the satellite repeats claim and generation
// on every page, carries its facts in stable order, and names the resume
// cursor while more pages remain. TestResultPageJSONTagsMatchHostContract
// pins the JSON tags.
type ResultPage = sdk.ResultPage

// PageContinuation carries the resume cursor back to the satellite: absent
// on the first call, present with the previous page's cursor on every
// continuation call.
type PageContinuation = sdk.PageContinuation

// PagedResult is the v1alpha3 stdout document: one SDK result plus its page
// envelope. The envelope rides alongside exactly as the host decodes it
// (pagedWireResult).
type PagedResult struct {
	sdk.Result
	Page *ResultPage `json:"page,omitempty"`
}

// PageBoundForStdout derives the explicit per-call page byte bound from the
// host's stdout limit: the limit minus fixed envelope headroom. It delegates
// to the SDK so satellite and host agree on the bound without sharing code.
func PageBoundForStdout(stdoutLimitBytes int64) (int64, error) {
	return sdk.PageBoundForStdout(stdoutLimitBytes)
}

// FactWireBytes returns the exact JSON wire size of one SDK fact: the bytes
// a page carries for it. It delegates to the SDK's accounting.
func FactWireBytes(fact sdk.Fact) (int, error) {
	return sdk.FactWireBytes(fact)
}

// SplitFacts partitions facts into pages whose summed wire bytes each fit
// maxPageBytes. Order is preserved, no fact is lost or duplicated, and
// every page carries at least one fact. A single fact larger than the whole
// bound fails closed naming its kind, stable key, and size: callers fix the
// producer, never silently drop the fact. It delegates to the SDK's split,
// including the proportional page backing that keeps first-scan scale off
// the worker the paging contract exists to protect.
func SplitFacts(facts []sdk.Fact, maxPageBytes int64) ([][]sdk.Fact, error) {
	return sdk.SplitFacts(facts, maxPageBytes)
}

// canonicalFactOrder returns the facts in one deterministic emission order
// so page splits of identical sets are identical across stateless calls. It
// delegates to the SDK's canonical order, which the page digest keys so the
// digest a cursor pins always describes this same order.
func canonicalFactOrder(facts []sdk.Fact) []sdk.Fact {
	return paging.CanonicalFactOrder(facts)
}

// PageDigest returns the stable identity of one generation's fact stream:
// kind, stable key, and canonical payload of every fact in emission order.
// It delegates to the SDK's payload-inclusive digest (better accuracy than
// the former key-only hash: same-key payload churn now moves the digest, so
// a resumed call proves the source did not move before serving a later
// page). A payload marshal failure fails closed.
func PageDigest(facts []sdk.Fact) (string, error) {
	return paging.PageDigest(facts)
}

// countPagedFacts totals the facts a split holds. SplitFacts preserves the
// input set by contract; the count pins that contract at the paging
// boundary so a future split regression fails closed here instead of
// reaching the host as a declared-total mismatch.
func countPagedFacts(pages [][]sdk.Fact) int {
	total := 0
	for _, page := range pages {
		total += len(page)
	}
	return total
}

// effectivePageBound resolves the per-page byte budget: an explicit
// positive bound wins, anything else selects the documented default.
func effectivePageBound(maxPageBytes int64) int64 {
	if maxPageBytes > 0 {
		return maxPageBytes
	}
	return DefaultMaxPageBytes
}

// PaginateResult selects the one page this satellite call must emit for a
// host request. On a legacy (non-v1alpha3) protocol it returns the result
// untouched with no envelope, preserving the exact single-shot shape. On
// v1alpha3 it stamps the negotiated protocol, splits completable results
// into bounded pages, and serves either page zero (minting the resume
// cursor) or the cursored page (verifying the cursor digest against the
// re-collected facts and pinning the first page's generation). Every page
// carries the result statuses: the host validates each page as a standalone
// result, so stripping them from non-final pages fails partial claims on
// page zero (the host sums per-page statuses on reassembly, so the warning
// status repeats once per page). A single fact larger than the bound
// becomes a terminal page-budget result; source drift across calls is a
// hard error so the host retries the claim from page zero instead of
// committing a torn generation.
func PaginateResult(result sdk.Result, protocol string, continuation *PageContinuation, maxPageBytes int64) (sdk.Result, *ResultPage, error) {
	if strings.TrimSpace(protocol) != ProtocolVersionV1Alpha3 {
		if continuation != nil && strings.TrimSpace(continuation.Cursor) != "" {
			return sdk.Result{}, nil, fmt.Errorf("continuation requires protocol %q", ProtocolVersionV1Alpha3)
		}
		return result, nil, nil
	}
	result.ProtocolVersion = ProtocolVersionV1Alpha3
	if result.State != sdk.ResultComplete && result.State != sdk.ResultPartial {
		return result, nil, nil
	}
	if len(result.Facts) == 0 {
		return result, nil, nil
	}
	// Every continuation call re-collects, and the source orders nothing:
	// the identical fact set may arrive in a different order. The cursor
	// digest is order-insensitive by design, so the resume would split a
	// regrouped stream and the host would reassemble torn pages (duplicated
	// keys, a count off the declared total — eshu-hq/eshu#11085). Sorting
	// first gives every call one deterministic order to cut pages from.
	// Sorting alone is not enough: per-call wire-length drift (fresh
	// ObservedAt stamps marshal to different byte lengths under
	// RFC3339Nano trimming) still moves split boundaries on a resume
	// re-split with admission passing. The cursor therefore pins the
	// page-zero split and the resume slices at those boundaries instead
	// of re-splitting, so a pinned walk always partitions the admitted
	// set and reassembles exactly the declared total.
	result.Facts = canonicalFactOrder(result.Facts)
	bound := effectivePageBound(maxPageBytes)
	if continuation != nil {
		return emitResumePage(result, continuation, bound)
	}
	pages, err := SplitFacts(result.Facts, bound)
	if err != nil {
		return pageBudgetExceeded(result), nil, nil
	}
	if paged := countPagedFacts(pages); paged != len(result.Facts) {
		return sdk.Result{}, nil, fmt.Errorf(
			"paging split holds %d facts, want assembled total %d",
			paged, len(result.Facts),
		)
	}
	return emitFirstPage(result, pages)
}

// emitFirstPage serves page zero and mints the resume cursor. The cursor
// pins this call's generation and the full fact digest so resumed calls
// prove continuity. The token itself is minted by the SDK cursor codec; the
// pinned page-size split travels in the cursor body.
func emitFirstPage(result sdk.Result, pages [][]sdk.Fact) (sdk.Result, *ResultPage, error) {
	total := len(result.Facts)
	if len(pages) == 1 {
		result.Facts = pages[0]
		return result, &ResultPage{PageIndex: 0, TotalFacts: total}, nil
	}
	digest, err := PageDigest(result.Facts)
	if err != nil {
		return sdk.Result{}, nil, err
	}
	sizes := make([]int, 0, len(pages))
	for _, page := range pages {
		sizes = append(sizes, len(page))
	}
	cursor, err := paging.EncodeCursor(paging.Cursor{
		NextPage:        1,
		TotalFacts:      total,
		GenerationID:    result.Generation.ID,
		ObservedAtNanos: result.Generation.ObservedAt.UTC().UnixNano(),
		FreshnessHint:   result.Generation.FreshnessHint,
		TrustedDeletion: result.Generation.TrustedDeletion,
		Digest:          digest,
		PageSizes:       sizes,
		Offset:          len(pages[0]),
	})
	if err != nil {
		return sdk.Result{}, nil, err
	}
	result.Facts = pages[0]
	// Statuses ride every page, not just the final one: the host validates
	// each page as a standalone result, so a partial first page without its
	// warning status fails the whole claim. Reassembly sums per-page statuses
	// by design.
	return result, &ResultPage{Cursor: cursor, More: true, PageIndex: 0, TotalFacts: total}, nil
}

// emitResumePage serves the cursor's page after proving the re-collected
// facts still match the first page's stream. The generation repeats the
// cursor-pinned values, never the re-collection time, so the host's
// generation pin holds across pages. The page is sliced at the pinned
// page-zero boundaries, never re-split: per-call wire-length drift
// cannot regroup pages mid-walk, so the walk always partitions the
// admitted set and reassembles exactly the declared total
// (eshu-hq/eshu#11085 class 1).
func emitResumePage(result sdk.Result, continuation *PageContinuation, maxPageBytes int64) (sdk.Result, *ResultPage, error) {
	cursor, err := paging.DecodeCursor(continuation.Cursor)
	if err != nil {
		return sdk.Result{}, nil, err
	}
	digest, err := PageDigest(result.Facts)
	if err != nil {
		return sdk.Result{}, nil, err
	}
	if cursor.TotalFacts != len(result.Facts) || digest != cursor.Digest {
		return sdk.Result{}, nil, fmt.Errorf(
			"page cursor binds %d facts, re-collection produced %d: source moved, retry the claim",
			cursor.TotalFacts, len(result.Facts),
		)
	}
	// The SDK codec validates the pinned split (positive sizes summing to
	// the bound total, resume index in range) at decode time. Only a
	// cursor minted outside this path can arrive with no pinned split;
	// slicing from one would panic, so it fails closed here.
	if len(cursor.PageSizes) == 0 {
		return sdk.Result{}, nil, fmt.Errorf(
			"page cursor pins no page split: source moved, retry the claim",
		)
	}
	result.Generation = sdk.Generation{
		ID:              cursor.GenerationID,
		ObservedAt:      time.Unix(0, cursor.ObservedAtNanos).UTC(),
		FreshnessHint:   cursor.FreshnessHint,
		TrustedDeletion: cursor.TrustedDeletion,
	}
	index := cursor.NextPage
	offset := 0
	for _, size := range cursor.PageSizes[:index] {
		offset += size
	}
	result.Facts = result.Facts[offset : offset+cursor.PageSizes[index]]
	// A pinned page can outgrow the byte bound when the re-collection
	// marshals longer than page zero did. Failing closed retries the
	// claim from page zero, where a fresh split absorbs the growth;
	// emitting it would only trip the host cap instead.
	var pageBytes int64
	for _, fact := range result.Facts {
		size, err := FactWireBytes(fact)
		if err != nil {
			return sdk.Result{}, nil, err
		}
		pageBytes += int64(size)
	}
	if pageBytes > maxPageBytes {
		return sdk.Result{}, nil, fmt.Errorf(
			"page %d re-collected at %d bytes above page bound %d, retry the claim",
			index, pageBytes, maxPageBytes,
		)
	}
	if index == len(cursor.PageSizes)-1 {
		return result, &ResultPage{PageIndex: index, TotalFacts: cursor.TotalFacts}, nil
	}
	next, err := paging.EncodeCursor(paging.Cursor{
		NextPage:        index + 1,
		TotalFacts:      cursor.TotalFacts,
		GenerationID:    cursor.GenerationID,
		ObservedAtNanos: cursor.ObservedAtNanos,
		FreshnessHint:   cursor.FreshnessHint,
		TrustedDeletion: cursor.TrustedDeletion,
		Digest:          cursor.Digest,
		PageSizes:       cursor.PageSizes,
		Offset:          offset + len(result.Facts),
	})
	if err != nil {
		return sdk.Result{}, nil, err
	}
	// Same every-page statuses rule as emitFirstPage: intermediate pages
	// must validate standalone on the host.
	return result, &ResultPage{Cursor: next, More: true, PageIndex: index, TotalFacts: cursor.TotalFacts}, nil
}

// pageBudgetExceeded converts an unpageable fact into the bounded-failure
// shape the existing record and payload budgets use: explicit terminal
// state with a failure class, never an ambiguous complete and never an
// over-budget page write that would only surface at the host cap.
func pageBudgetExceeded(result sdk.Result) sdk.Result {
	return sdk.Result{
		ProtocolVersion: ProtocolVersionV1Alpha3,
		State:           sdk.ResultTerminal,
		Claim:           result.Claim,
		Generation:      result.Generation,
		Statuses: []sdk.Status{{
			Class: sdk.StatusFailure, FailureClass: FailureClassPageBudgetExceeded,
		}},
	}
}
