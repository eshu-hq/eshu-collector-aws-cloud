// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// Complete posture for the largest accounts (#108): one claim's record
// budget may not hold an account's whole posture, and the record-budget
// cut alone would drop the same tail resources on every claim until
// core's carry-forward expires. The posture therefore reads as a cycle
// of shards — sorted region (outer) by coverage resource type — taking
// at most the claim's row room per claim in sorted resource-key order
// from a persistent watermark. Every claim of a multi-claim cycle warns
// posture-truncated with stop_reason posture_cycle for every tail
// region, so core carries the rows this claim did not refresh; the
// truncated slice rows replace their carried counterparts. The cursor
// reuses the #95 resume discipline: it records the writing work item
// and its start, so a same-work retry reuses the start instead of
// advancing, and it stores a deterministic resource watermark, never an
// AWS page marker or an offset, so coverage churn between claims (a
// deleted watermark resource, a new one sorting before it) skips
// nothing. Without a surviving cursor the start shard is hashed from
// the per-claim seed (zero seed: the canonical start). The cycle
// engages only when the claim carries rotation state (a state
// directory, seed, or work key, as the command boundary always wires);
// the zero rotation config keeps the legacy one-pass tail.

// postureCycleTypes are the coverage resource types of the posture
// shards, the four cases of extractCoveragePostureIdentity.
var postureCycleTypes = []string{
	string(inspectortypes.CoverageResourceTypeAwsEc2Instance),
	string(inspectortypes.CoverageResourceTypeAwsEcrContainerImage),
	string(inspectortypes.CoverageResourceTypeAwsLambdaFunction),
	string(inspectortypes.CoverageResourceTypeMachineImage),
}

// postureShard is one unit of the cycle: one coverage resource type in
// one region.
type postureShard struct {
	region  string
	awsType string
}

// canonicalPostureShards builds the fixed shard list: sorted unique
// regions outer, postureCycleTypes inner.
func canonicalPostureShards(regions []string) []postureShard {
	sorted := slices.Clone(regions)
	sort.Strings(sorted)
	sorted = slices.Compact(sorted)
	var shards []postureShard
	for _, region := range sorted {
		for _, awsType := range postureCycleTypes {
			shards = append(shards, postureShard{region: region, awsType: awsType})
		}
	}
	return shards
}

func postureShardIndex(shards []postureShard, want postureShard) int {
	for i, shard := range shards {
		if shard == want {
			return i
		}
	}
	return -1
}

// postureCycleEnabled reports whether this claim carries the rotation
// state the cycle keys on. The zero config is the legacy tail.
func postureCycleEnabled(config Config) bool {
	rotation := config.ClaimRotation
	return strings.TrimSpace(rotation.StateDir) != "" ||
		strings.TrimSpace(rotation.Seed) != "" ||
		strings.TrimSpace(rotation.WorkKey) != ""
}

// postureCycleCursor is the parsed on-disk cycle cursor.
type postureCycleCursor struct {
	workHash       string
	start          postureShard
	startWatermark string
	next           postureShard
	nextWatermark  string
	cycleStartUnix int64
	claims         int
}

// postureCyclePlan is one claim's resolved cycle start.
type postureCyclePlan struct {
	shards         []postureShard
	startIndex     int
	startWatermark string
	workHash       string
	sameWork       bool
	claimsBefore   int
	cycleStart     time.Time
	cursorReset    bool
}

// shardRun is what one shard's visit this claim produced.
type shardRun struct {
	candidates []string
	// visited: the shard's coverage was read (or its region fell back).
	visited bool
	// streamComplete: coverage and findings both ended on their own.
	streamComplete bool
	// complete: streamComplete and every key after the watermark taken.
	complete bool
	cut      bool
	fallback bool
}

// postureCycleRun carries one claim's cycle state from the tail driver
// to the cursor save after payload and record bounding.
type postureCycleRun struct {
	plan    postureCyclePlan
	claims  int
	runs    []shardRun
	regions []string
}

// planPostureCycle resolves the claim's start shard and watermark: the
// persisted cursor's next (its start for a same-work retry), else the
// seed-hashed shard, else the canonical start.
func (c Collector) planPostureCycle(config Config, regions []string, now time.Time) postureCyclePlan {
	plan := postureCyclePlan{
		shards:     canonicalPostureShards(regions),
		workHash:   rotationWorkHash(config.ClaimRotation),
		cycleStart: now,
	}
	if len(plan.shards) == 0 {
		return plan
	}
	if cursor, ok, discarded := c.loadPostureCycleCursor(config, regions); ok {
		want, watermark := cursor.next, cursor.nextWatermark
		if plan.workHash != "" && cursor.workHash == plan.workHash {
			want, watermark = cursor.start, cursor.startWatermark
			plan.sameWork = true
		}
		if index := postureShardIndex(plan.shards, want); index >= 0 {
			plan.startIndex, plan.startWatermark = index, watermark
			plan.claimsBefore = cursor.claims
			if cursor.claims > 0 && cursor.cycleStartUnix > 0 {
				plan.cycleStart = time.Unix(cursor.cycleStartUnix, 0).UTC()
			}
			return plan
		}
		plan.cursorReset = true
	} else if discarded {
		plan.cursorReset = true
	}
	if seed := strings.TrimSpace(config.ClaimRotation.Seed); seed != "" {
		plan.startIndex = seedRotationOffset(rotationScopeKey(config)+"\x00posture-cycle", seed, len(plan.shards))
	}
	return plan
}

// order is the shard indexes this claim may visit, in order. A fresh
// cycle (no claims before this one) wraps once from its start shard; a
// cycle resumed from the cursor runs only to the end of the canonical
// list, because the shards before its start were refreshed by earlier
// claims of the same cycle and must not repeat.
func (p postureCyclePlan) order() []int {
	var out []int
	if p.claimsBefore > 0 {
		for i := p.startIndex; i < len(p.shards); i++ {
			out = append(out, i)
		}
		return out
	}
	for step := range p.shards {
		out = append(out, (p.startIndex+step)%len(p.shards))
	}
	return out
}

// claimsInCycle is this claim's number in its cycle: a same-work retry
// keeps the number its first attempt took.
func (p postureCyclePlan) claimsInCycle() int {
	if p.sameWork && p.claimsBefore > 0 {
		return p.claimsBefore
	}
	return p.claimsBefore + 1
}

// postureCycleCursorPath names the scope's posture cycle cursor file,
// keyed like the rotation cursor so an allowlist change starts fresh.
func postureCycleCursorPath(config Config, regions []string) (string, bool) {
	dir := strings.TrimSpace(config.ClaimRotation.StateDir)
	if dir == "" {
		return "", false
	}
	sorted := slices.Clone(regions)
	sort.Strings(sorted)
	key := strings.Join([]string{
		rotationScopeKey(config),
		strings.Join(sorted, ","),
		strings.Join(config.Services, ","),
		"posture-cycle-v1",
	}, "\x00")
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(dir, "posture-cycle-"+hex.EncodeToString(sum[:])+".cursor"), true
}

func encodeWatermark(watermark string) string {
	if watermark == "" {
		return "-"
	}
	return base64.RawURLEncoding.EncodeToString([]byte(watermark))
}

func decodeWatermark(field string) (string, error) {
	if field == "-" {
		return "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(field)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// loadPostureCycleCursor reads the scope's cycle cursor: one line,
// "v1 <workHash> <startRegion> <startType> <startWatermark>
// <nextRegion> <nextType> <nextWatermark> <cycleStartUnix>
// <claimsInCycle> stream", watermarks base64url ("-" for none). A
// missing cursor is silent; an unreadable or malformed one warns and
// reports discarded so the claim restarts canonically.
func (c Collector) loadPostureCycleCursor(config Config, regions []string) (postureCycleCursor, bool, bool) {
	path, ok := postureCycleCursorPath(config, regions)
	if !ok {
		return postureCycleCursor{}, false, false
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- path is the state dir joined with a hash of config the operator supplied
	if err != nil {
		if !os.IsNotExist(err) {
			c.logger().Warn("posture cycle cursor unreadable; canonical start applies",
				"account_id", config.AccountID)
			return postureCycleCursor{}, false, true
		}
		return postureCycleCursor{}, false, false
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 11 || fields[0] != "v1" || fields[10] != "stream" {
		c.logger().Warn("posture cycle cursor malformed; canonical start applies",
			"account_id", config.AccountID)
		return postureCycleCursor{}, false, true
	}
	startWatermark, err := decodeWatermark(fields[4])
	var nextWatermark string
	if err == nil {
		nextWatermark, err = decodeWatermark(fields[7])
	}
	var cycleStart, claims int64
	if err == nil {
		cycleStart, err = strconv.ParseInt(fields[8], 10, 64)
	}
	if err == nil {
		claims, err = strconv.ParseInt(fields[9], 10, 32)
	}
	if err != nil || claims < 0 {
		c.logger().Warn("posture cycle cursor malformed; canonical start applies",
			"account_id", config.AccountID)
		return postureCycleCursor{}, false, true
	}
	cursor := postureCycleCursor{
		start:          postureShard{region: fields[2], awsType: fields[3]},
		startWatermark: startWatermark,
		next:           postureShard{region: fields[5], awsType: fields[6]},
		nextWatermark:  nextWatermark,
		cycleStartUnix: cycleStart,
		claims:         int(claims),
	}
	if fields[1] != "-" {
		cursor.workHash = fields[1]
	}
	return cursor, true, false
}

// savePostureCycleCursor persists the cycle cursor atomically (temp
// file plus rename), best-effort like the rotation cursor: a failed
// write removes the stale cursor so it cannot pin the scope, and every
// removal error is logged, never discarded silently.
func (c Collector) savePostureCycleCursor(config Config, run *postureCycleRun, next postureShard, nextWatermark string, claims int, cycleStart time.Time) {
	path, ok := postureCycleCursorPath(config, run.regions)
	if !ok || len(run.plan.shards) == 0 {
		return
	}
	plan := run.plan
	start := plan.shards[plan.startIndex]
	work := plan.workHash
	if work == "" {
		work = "-"
	}
	dir := filepath.Dir(path)
	err := os.MkdirAll(dir, 0o700)
	var temp *os.File
	if err == nil {
		temp, err = os.CreateTemp(dir, ".posture-cycle-*")
	}
	if err == nil {
		_, err = fmt.Fprintf(temp, "v1 %s %s %s %s %s %s %s %d %d stream\n",
			work, start.region, start.awsType, encodeWatermark(plan.startWatermark),
			next.region, next.awsType, encodeWatermark(nextWatermark),
			cycleStart.Unix(), claims)
		if closeErr := temp.Close(); err == nil {
			err = closeErr
		}
		if err == nil {
			err = os.Rename(temp.Name(), path)
		}
		if err != nil {
			if removeErr := os.Remove(temp.Name()); removeErr != nil && !os.IsNotExist(removeErr) {
				c.logger().Warn("posture cycle cursor temp not removed", "account_id", config.AccountID)
			}
		}
	}
	if err != nil {
		if removeErr := os.Remove(path); removeErr != nil && !os.IsNotExist(removeErr) {
			c.logger().Warn("posture cycle stale cursor not removed", "account_id", config.AccountID)
		}
		c.logger().Warn("posture cycle cursor not persisted", "account_id", config.AccountID,
			"next_region", next.region, "next_type", next.awsType)
	}
}

// postureRowKeySet indexes posture rows by region and resource key,
// with the ECR digest alias the coverage key may carry before a finding
// promoted the row to repo@digest.
func postureRowKeySet(rows []collector.VulnerabilityPostureObservation) map[string]struct{} {
	set := make(map[string]struct{}, len(rows)*2)
	for _, row := range rows {
		set[row.Boundary.Region+"\x00"+row.ResourceType+"\x00"+row.ResourceID] = struct{}{}
		if row.ResourceType == inspector2ResourceTypeECRImage && row.ImageDigest != "" {
			set[row.Boundary.Region+"\x00"+row.ResourceType+"\x00"+row.ImageDigest] = struct{}{}
		}
	}
	return set
}

// postureDroppedKeys returns the keys in before that a bounding pass
// removed, given the rows that remain.
func postureDroppedKeys(before map[string]struct{}, remaining []collector.VulnerabilityPostureObservation) map[string]struct{} {
	kept := postureRowKeySet(remaining)
	dropped := make(map[string]struct{})
	for key := range before {
		if _, ok := kept[key]; !ok {
			dropped[key] = struct{}{}
		}
	}
	return dropped
}

// finishPostureCycle saves the cycle cursor after payload and record
// bounding, on the success path only, advancing the watermark over
// surviving rows (and past payload-dropped oversized rows, which would
// otherwise wedge the cycle), and logs the claim's cycle outcome. A
// shard cut mid-stream does not advance.
func (c Collector) finishPostureCycle(config Config, outcome *Outcome, payloadDropped map[string]struct{}) {
	run := outcome.postureCycle
	if run == nil || len(run.plan.shards) == 0 {
		return
	}
	plan := run.plan
	surviving := postureRowKeySet(outcome.VulnerabilityPostures)
	done := func(shard postureShard, key string) bool {
		rowKey := shard.region + "\x00" + key
		if _, ok := surviving[rowKey]; ok {
			return true
		}
		_, ok := payloadDropped[rowKey]
		return ok
	}
	next := plan.shards[plan.startIndex]
	nextWatermark := plan.startWatermark
	progress := false
	shardsDone := 0
	complete := true
	for _, index := range plan.order() {
		shard := plan.shards[index]
		shardRun := run.runs[index]
		prior := ""
		if index == plan.startIndex {
			prior = plan.startWatermark
		}
		if !shardRun.visited || shardRun.cut || shardRun.fallback {
			next, nextWatermark, complete = shard, prior, false
			break
		}
		if !shardRun.streamComplete {
			next, nextWatermark, complete = shard, prior, false
			break
		}
		watermark := prior
		stopped := false
		for _, key := range shardRun.candidates {
			if !done(shard, key) {
				next, nextWatermark, complete, stopped = shard, watermark, false, true
				break
			}
			watermark = key
			progress = true
		}
		if stopped {
			break
		}
		if !shardRun.complete {
			next, nextWatermark, complete = shard, watermark, false
			break
		}
		shardsDone++
		next = plan.shards[(index+1)%len(plan.shards)]
		nextWatermark = ""
	}
	now := c.now()
	claims, cycleStart := run.claims, plan.cycleStart
	outcomeKind := "advanced"
	switch {
	case complete:
		outcomeKind = "complete"
		next, nextWatermark = plan.shards[0], ""
		claims, cycleStart = 0, now
	case plan.cursorReset:
		outcomeKind = "reset"
	case !progress:
		outcomeKind = "stalled"
	}
	c.savePostureCycleCursor(config, run, next, nextWatermark, claims, cycleStart)
	age := max(int64(0), int64(now.Sub(plan.cycleStart).Seconds()))
	c.logger().Info("posture cycle",
		"account_id", config.AccountID,
		"claims_in_cycle", run.claims,
		"cycle_age_seconds", age,
		"oldest_row_age_seconds", age,
		"shards_done", shardsDone,
		"shards_total", len(plan.shards),
		"next_region", next.region,
		"next_type", next.awsType,
		"outcome", outcomeKind)
}
