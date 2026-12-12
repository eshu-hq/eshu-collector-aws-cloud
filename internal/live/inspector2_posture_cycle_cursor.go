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
)

// postureCycleCursorPath names the scope's posture cycle cursor file,
// keyed on the sorted configured regions like rotationCursorPath, so a
// transient tails subset never switches files and an allowlist change
// starts fresh. The regions parameter is the tails fallback for
// callers with no configured regions.
func postureCycleCursorPath(config Config, regions []string) (string, bool) {
	dir := strings.TrimSpace(config.ClaimRotation.StateDir)
	if dir == "" {
		return "", false
	}
	keyRegions := config.Regions
	if len(keyRegions) == 0 {
		keyRegions = regions
	}
	sorted := slices.Clone(keyRegions)
	sort.Strings(sorted)
	sorted = slices.Compact(sorted)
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
// "v3 <workHash> <startRegion> <startType> <startWatermark>
// <nextRegion> <nextType> <nextWatermark> <startCycleStartUnix>
// <startClaims> <nextCycleStartUnix> <nextClaims> <originRegion>
// <originType> <prevCycleStartUnix> <startShardsDone> <nextShardsDone>
// <startSpillWatermark> <nextSpillWatermark> <startStall fields>
// <nextStall fields> <startCycleSkipped> <nextCycleSkipped> stream",
// watermarks base64url ("-" for none) and a stall as region, type,
// watermark, spill watermark, count ("-" region for none). The prior
// v2 line (the first 17 fields then "stream") still loads, with no
// spill, stall, or skipped state. A missing cursor is silent; an
// unreadable or malformed one (a v1 line included) warns and reports
// discarded so the claim restarts from a fresh cycle start.
func (c Collector) loadPostureCycleCursor(config Config, regions []string) (postureCycleCursor, bool, bool) {
	path, ok := postureCycleCursorPath(config, regions)
	if !ok {
		return postureCycleCursor{}, false, false
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- path is the state dir joined with a hash of config the operator supplied
	if err != nil {
		if !os.IsNotExist(err) {
			c.logger().Warn("posture cycle cursor unreadable; fresh cycle start applies",
				"account_id", config.AccountID)
			return postureCycleCursor{}, false, true
		}
		return postureCycleCursor{}, false, false
	}
	fields := strings.Fields(string(raw))
	isV2 := len(fields) == 18 && fields[0] == "v2" && fields[17] == "stream"
	isV3 := len(fields) == 32 && fields[0] == "v3" && fields[31] == "stream"
	if !isV2 && !isV3 {
		c.logger().Warn("posture cycle cursor malformed; fresh cycle start applies",
			"account_id", config.AccountID)
		return postureCycleCursor{}, false, true
	}
	startWatermark, err := decodeWatermark(fields[4])
	var nextWatermark string
	if err == nil {
		nextWatermark, err = decodeWatermark(fields[7])
	}
	numFields := []string{fields[8], fields[9], fields[10], fields[11], fields[14], fields[15], fields[16]}
	if isV3 {
		numFields = append(numFields, fields[23], fields[28], fields[29], fields[30])
	}
	nums := make([]int64, 0, len(numFields))
	for _, field := range numFields {
		var value int64
		if err == nil {
			value, err = strconv.ParseInt(field, 10, 64)
			if err == nil && value < 0 {
				err = strconv.ErrSyntax
			}
		}
		nums = append(nums, value)
	}
	var startSpill, nextSpill string
	var startStall, nextStall postureStall
	if err == nil && isV3 {
		if startSpill, err = decodeWatermark(fields[17]); err == nil {
			nextSpill, err = decodeWatermark(fields[18])
		}
		if err == nil {
			startStall, err = decodeStall(fields[19:24], nums[7])
		}
		if err == nil {
			nextStall, err = decodeStall(fields[24:29], nums[8])
		}
	}
	if err != nil {
		c.logger().Warn("posture cycle cursor malformed; fresh cycle start applies",
			"account_id", config.AccountID)
		return postureCycleCursor{}, false, true
	}
	cursor := postureCycleCursor{
		start:               postureShard{region: fields[2], awsType: fields[3]},
		startWatermark:      startWatermark,
		startSpillWatermark: startSpill,
		startCycleStartUnix: nums[0],
		startClaims:         int(nums[1]),
		startStall:          startStall,
		next:                postureShard{region: fields[5], awsType: fields[6]},
		nextWatermark:       nextWatermark,
		nextSpillWatermark:  nextSpill,
		nextCycleStartUnix:  nums[2],
		nextClaims:          int(nums[3]),
		nextStall:           nextStall,
		origin:              postureShard{region: fields[12], awsType: fields[13]},
		prevCycleStartUnix:  nums[4],
		startShardsDone:     int(nums[5]),
		nextShardsDone:      int(nums[6]),
	}
	if isV3 {
		cursor.startCycleSkipped = nums[9] != 0
		cursor.nextCycleSkipped = nums[10] != 0
	}
	if fields[1] != "-" {
		cursor.workHash = fields[1]
	}
	return cursor, true, false
}

// decodeStall parses one stall's region, type, and watermarks; a "-"
// region is the zero stall and its count must read zero.
func decodeStall(parts []string, count int64) (postureStall, error) {
	if parts[0] == "-" {
		if count != 0 {
			return postureStall{}, strconv.ErrSyntax
		}
		return postureStall{}, nil
	}
	watermark, err := decodeWatermark(parts[2])
	if err != nil {
		return postureStall{}, err
	}
	spill, err := decodeWatermark(parts[3])
	if err != nil {
		return postureStall{}, err
	}
	return postureStall{
		shard:     postureShard{region: parts[0], awsType: parts[1]},
		watermark: watermark, spillWatermark: spill, count: int(count),
	}, nil
}

// stallFields renders one stall for the cursor line.
func stallFields(stall postureStall) (string, string, string, string, int) {
	if stall.count <= 0 {
		return "-", "-", "-", "-", 0
	}
	return stall.shard.region, stall.shard.awsType,
		encodeWatermark(stall.watermark), encodeWatermark(stall.spillWatermark), stall.count
}

func boolField(value bool) int {
	if value {
		return 1
	}
	return 0
}

// savePostureCycleCursor persists the cycle cursor atomically (temp
// file plus rename), best-effort like the rotation cursor: a failed
// write removes the stale cursor so it cannot pin the scope, and every
// removal error is logged, never discarded silently. The start state
// is the writing claim's own plan, so its same-work retry restores it
// exactly; the next state is where a new work item resumes.
func (c Collector) savePostureCycleCursor(config Config, run *postureCycleRun, next postureShard, nextWatermark, nextSpillWatermark string, nextClaims int, nextCycleStart, prevCycleStart time.Time, nextShardsDone int, nextStall postureStall, nextCycleSkipped bool) {
	path, ok := postureCycleCursorPath(config, run.regions)
	if !ok || len(run.plan.shards) == 0 {
		return
	}
	plan := run.plan
	start := plan.shards[plan.startIndex]
	origin := plan.shards[plan.originIndex]
	work := plan.workHash
	if work == "" {
		work = "-"
	}
	var prevUnix int64
	if !prevCycleStart.IsZero() {
		prevUnix = prevCycleStart.Unix()
	}
	dir := filepath.Dir(path)
	err := os.MkdirAll(dir, 0o700)
	var temp *os.File
	if err == nil {
		temp, err = os.CreateTemp(dir, ".posture-cycle-*")
	}
	if err == nil {
		sr, st, swm, ssp, sc := stallFields(plan.stall)
		nr, nt, nwm, nsp, nc := stallFields(nextStall)
		_, err = fmt.Fprintf(temp, "v3 %s %s %s %s %s %s %s %d %d %d %d %s %s %d %d %d %s %s %s %s %s %s %d %s %s %s %s %d %d %d stream\n",
			work, start.region, start.awsType, encodeWatermark(plan.startWatermark),
			next.region, next.awsType, encodeWatermark(nextWatermark),
			plan.cycleStart.Unix(), plan.claimsBefore,
			nextCycleStart.Unix(), nextClaims,
			origin.region, origin.awsType, prevUnix,
			plan.shardsDoneBefore, nextShardsDone,
			encodeWatermark(plan.startSpillWatermark), encodeWatermark(nextSpillWatermark),
			sr, st, swm, ssp, sc, nr, nt, nwm, nsp, nc,
			boolField(plan.cycleSkippedBefore), boolField(nextCycleSkipped))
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
