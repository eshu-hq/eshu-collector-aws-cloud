// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// ScopeCursorDigestVersion names how ScopeCursorDigest is built. It is
// both the digest's domain prefix and the digest_version guard the host
// stores in cursor metadata. Any change to the digest construction, or to
// what the satellite emits for the same source state, must bump it so
// every stored cursor misses and forces one full emit.
const ScopeCursorDigestVersion = "aws-cloud-cursor-v1"

// ScopeCursorUnconfirmed is the cursor_value advanced on every committed
// result that is not a clean complete collection (partial, any warning,
// any non-succeeded service attempt). The host commits such a generation
// with carried-forward rows the satellite never sees, so no digest the
// satellite can compute names it; a value that never equals a real digest
// is the only honest one. It forces the next claim to emit in full and
// re-arm a real cursor. A Hold would instead keep the previous clean
// digest stored against a generation that is no longer active.
const ScopeCursorUnconfirmed = "aws-cloud-unconfirmed"

// ScopeCursorDigest returns the host scope cursor value for one claim's
// complete fact stream (every page, placeholder kinds included, because
// they commit too). Each fact is neutralized of per-claim observation
// metadata (ObservedAt and SourceRef.GenerationID), encoded as its exact
// JSON wire bytes, ordered by kind, stable key, then bytes, and hashed
// length-framed so no payload can smuggle a separator. Every other wire
// field (payload, schema version, tombstone, redactions, confidence,
// source URI, record ID) moves the digest, so a same-key content change
// never confirms a stale cursor. An encoding failure is an error: a fact
// the digest cannot cover must never be skipped.
func ScopeCursorDigest(facts []sdk.Fact) (string, error) {
	type entry struct {
		kind, key string
		raw       []byte
		size      uint32
	}
	entries := make([]entry, 0, len(facts))
	for i, fact := range facts {
		fact.ObservedAt = time.Time{}
		fact.SourceRef.GenerationID = ""
		raw, err := json.Marshal(fact)
		if err != nil {
			return "", fmt.Errorf("scope cursor digest: encode fact %d: %w", i, err)
		}
		n := int64(len(raw))
		if n < 0 || n > math.MaxUint32 {
			return "", fmt.Errorf("scope cursor digest: fact %d exceeds the frame bound", i)
		}
		entries = append(entries, entry{kind: fact.Kind, key: fact.StableKey, raw: raw, size: uint32(n)})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].kind != entries[j].kind {
			return entries[i].kind < entries[j].kind
		}
		if entries[i].key != entries[j].key {
			return entries[i].key < entries[j].key
		}
		return bytes.Compare(entries[i].raw, entries[j].raw) < 0
	})
	writer := sha256.New()
	var frame [4]byte
	for _, e := range entries {
		binary.BigEndian.PutUint32(frame[:], e.size)
		writer.Write(frame[:])
		writer.Write(e.raw)
	}
	return ScopeCursorDigestVersion + ":" + hex.EncodeToString(writer.Sum(nil)), nil
}

// ScopeCursorClean reports whether a result is a clean, full complete
// collection whose committed generation equals the satellite's own stream:
// complete state, no warning or failure status, no partial flag or warning
// count, no aws_warning or placeholder warning fact, and every
// aws_service_attempt outcome succeeded. With no aws_warning the host
// carries nothing forward, so only a clean result may confirm (unchanged)
// or advance the cursor to a real digest. Claim-budget rotation skips and
// posture-cycle shards always surface as aws_warning facts, so a rotated
// claim that skipped anything is never clean.
func ScopeCursorClean(state sdk.ResultState, statuses []sdk.Status, facts []sdk.Fact) bool {
	if state != sdk.ResultComplete {
		return false
	}
	for _, status := range statuses {
		if status.Class == sdk.StatusWarning || status.Class == sdk.StatusFailure || status.Partial || status.WarningCount > 0 {
			return false
		}
	}
	for _, fact := range facts {
		switch fact.Kind {
		case AWSKindWarning, CloudKindWarning, FactKindWarning:
			return false
		case AWSKindServiceAttempt:
			decoded, err := factschema.DecodeAWSServiceAttempt(factschema.Envelope{
				FactKind: fact.Kind, SchemaVersion: fact.SchemaVersion, Payload: fact.Payload,
			})
			if err != nil || decoded.Outcome != awsv1.AttemptOutcomeSucceeded {
				return false
			}
		}
	}
	return true
}
