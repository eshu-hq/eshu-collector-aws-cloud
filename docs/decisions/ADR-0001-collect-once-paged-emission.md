# ADR-0001: Collect-once paged emission for large walks

- Status: accepted
- Date: 2026-11-21

## Context

Large initial AWS account scans can produce more facts than fit inside a
single host stdout read (4 MiB). The `collector-sdk/v1alpha3` protocol
supports collector-native paged emission where the host requests
subsequent pages by echoing an opaque continuation cursor back to the
collector, advancing the walk checkpoint on each next-page request.

Previously, every `v1alpha3` continuation call re-collected from AWS and
then sliced out the requested page (`paging.go` `PaginateResult`,
`cmd/collector/main.go`). Each page of a walk therefore observed the
live AWS account at a different instant. At large-account scale, that
re-collect window caused two failures:

1. **Mid-walk drift:** any resource mutation between page calls changed
   the collection digest, tripping fail-closed cursor digest mismatches
   (`emitResumePage`).
2. **API call amplification:** multiplying AWS reads by the page count
   amplified throttling under high concurrency and on tag-heavy scans
   such as SSM parameter reads.

Canonical fact ordering and cursor digest pinning make re-collections
deterministic for identical source sets, but they cannot freeze a live
AWS account across N separate collections. Collecting once per walk
removes the re-collect window itself.

### Architectural constraints

- **Stateless process boundary:** one collector process serves one page
  call. The host re-invokes the binary per page with `sdkRequest` (and
  an optional opaque `continuation.cursor`) on stdin and reads one page
  on stdout (`cmd/collector/main.go` `run`). No in-memory state survives
  between pages, so a collect-once snapshot must live in collector-local
  persistent storage rather than process memory.
- **Opaque cursor:** the cursor is base64url-encoded JSON owned by the
  SDK cursor codec (`paging.EncodeCursor`/`paging.DecodeCursor`, wrapped
  by `encodeSnapshotCursor`/`decodeSnapshotCursor` in
  `paging_cursor.go`). The host passes it back verbatim on the next
  call, so additional collector-side fields inside the token remain
  invisible to the host.
- **Existing resume-failure contract:** a drifted source or invalid
  cursor fails the run so the host retries the claim from page zero
  instead of committing torn evidence (`cmd/collector/main.go`,
  `PaginateResult`). Failing a walk closed is an established,
  host-consumed outcome.
- **Existing terminal budget shape:** terminal budget failures already
  use a collector-minted failure-class shape (`pageBudgetExceeded` with
  `FailureClassPageBudgetExceeded`), so a snapshot-cap terminal failure
  requires no new host vocabulary.
- **No cross-walk fact cache:** the only persisted resume state prior to
  walk snapshots is per-operation AWS API pagination tokens in
  `checkpoint`, which are per-operation rather than per-walk.
- **Fixed arithmetic defaults:** per-page bound `DefaultMaxPageBytes` =
  4 MiB stdout cap minus 64 KiB envelope headroom = 4,128,768 bytes;
  default claim wall bound = 300 s; `TotalFacts` declared on every page
  (`resource_use.go`, `paging.go`).

## Decision

Serve every page of a walk from a single collected snapshot. Each walk
attempt collects from AWS once; pages are deterministic slices of that
snapshot; the cursor binds the snapshot; a walk whose snapshot is
missing or invalid fails closed rather than silently re-collecting.

### Snapshot lifecycle

1. **Page-zero call (no cursor):** perform the single live AWS
   collection (`Collect`/`CollectPartial`, typed-evidence append),
   canonical-order the facts, compute `PageDigest`, and persist the
   ordered fact stream as one digest-addressed snapshot file before
   serving page 0. Write via temp file + `fsync` + atomic rename;
   filenames carry only instance, generation, and digest hex (logs emit
   counts and shapes only, never raw cloud identifiers).
2. **Cursor binding:** page zero mints a cursor binding
   `(snapshotID = digest, totalFacts, generationID, pageBoundUsed)`
   inside the opaque token while keeping all existing cursor fields.
3. **Resume call (cursor present):** load the snapshot file by
   `snapshotID`, verify its digest and fact count match the cursor,
   split using the cursor-pinned page bound, and serve the requested
   page. Generation metadata repeats the cursor-pinned values rather
   than a new collection time (preserving existing `emitResumePage`
   behavior).
4. **Fail-closed on miss or mismatch:** any snapshot miss or mismatch
   (file absent, expired, corrupt, or digest/count mismatch) fails the
   run with the existing retry-from-zero error shape. The host retries
   the claim from page zero, performing a fresh single collect and
   minting a new snapshot: the old walk terminates and the new walk is
   self-consistent. Re-collection across walks is explicit and total;
   re-collection inside a walk is impossible by construction.
5. **Concurrent page-zero safety:** concurrent page-zero calls for one
   generation (for example, a host retry racing an active walk) never
   clobber each other because snapshot files are digest-addressed and
   each walk's cursor binds its own digest. Orphaned snapshots are
   reaped by TTL.

### Checkpoint-advance-on-ack

The host's request for page N+1 acts as the delivery acknowledgement for
page N. The snapshot is the walk's checkpoint and must outlive every
page serve, including the final page, whose delivery is never
acknowledged.

Deletion rule: a snapshot is removed only when superseded (a newer
snapshot for the same instance and generation commits) or when its
modification time exceeds the snapshot TTL. The default TTL is 2 hours
(`DefaultSnapshotTTL`): for a 20-minute (1,200 s) walk bound, twice the
bound is 40 minutes, and 2 hours provides headroom for host retry
spacing across windows as well as the unacknowledged final page. No
explicit host completion signal is required, avoiding any protocol wire
change.

### Restart and failure rules

- **Process exit or crash between pages:** the next page call loads the
  surviving snapshot file and serves identical bytes. Restart is resume,
  not recovery: no replay, no catch-up, and no re-emission.
- **Snapshot loss (disk gone, different volume, TTL expiry, corrupt
  file):** fail the walk closed with the retry-from-zero error. The walk
  never continues with a partial stream.
- **Mid-walk source change (live AWS churn after collection):** later
  pages remain byte-identical to the snapshot by design. The walk serves
  a pinned observation instant, like a database snapshot read. Churn
  surfaces on the next walk's page zero, never as mid-walk drift.
- **Host retry from page zero after a fail-closed walk:** produces a new
  collect, new snapshot, and new cursor lineage. Old cursors stay bound
  to the dead snapshot and continue failing closed because the digest
  differs.

### Snapshot memory and bytes accounting

Representative sizing and timing measurements on a 31,732-fact corpus
(`FactWireBytes` across payload-size bands and full canonical sort,
digest, and page-split timings):

| Quantity | Measured value |
|---|---|
| Envelope floor per fact (empty payload) | 347 B |
| 150 B payload (tag-observation scale) | 562 B wire |
| 800 B payload (resource scale) | 1,212 B wire |
| 4,000 B payload (policy-document scale) | 4,417 B wire |
| 31,732 facts at resource scale, wire sum | 38,776,504 B (~37 MiB), avg 1,222 B |
| Canonical sort at 31,732 facts | ~89 ms |
| Digest at 31,732 facts | ~3 ms |
| Split at 31,732 facts | ~63 ms |
| Resume-call re-split | ~59 ms |
| 31,732 facts at policy scale, wire sum | ~140 MB, 35 pages |
| 31,732 facts at resource scale, page count | 10 pages at the 4,128,768 B bound |

Design bounds:

- **Snapshot file cap:** 256 MiB (`MaxSnapshotBytes`, equivalent to
  64 pages x 4 MiB). Exceeding this cap returns a terminal
  `snapshot-budget-exceeded` failure (`FailureClassSnapshotBudgetExceeded`)
  in the existing `pageBudgetExceeded` shape, never a partial persist or
  an over-budget page write. Typical resource-scale walks (~37 MiB) sit
  ~7x below the cap, and large policy-scale walks (~140 MB) fit within
  it.
- **Per-page-call transient memory budget:** 512 MiB (snapshot decode at
  ~1x file size plus split copies; typical ~120 MB transient). Resume
  calls load the full snapshot by default; a page-index sidecar (reading
  only the target page slice instead of decoding the entire snapshot) is
  the designated fallback if high-page-count serve latency or memory
  pressure requires it.
- **Resume serve latency:** each resume call costs snapshot load
  (~100–200 ms at 37 MiB) + re-split (~60 ms) + one page encode, putting
  total walk serve time at roughly `collect + pages x ~0.3 s` — well
  inside a 1,200 s total walk bound (keeping serve overhead well under
  100 s).
- **Single-collect wall time:** collect-once changes only post-collection
  persistence and paging, leaving AWS collection logic unchanged.
  Representative single-collect walls (~82 s for core multi-service
  scans and ~178–185 s for large IAM-heavy scans) remain within a 240 s
  single-collect target.

### Preserved pagination invariants

`DefaultMaxPageBytes`, the `TotalFacts`-on-every-page declaration,
canonical emission order, and `PageDigest` keying remain byte-for-byte
unchanged. New binding fields live inside the opaque cursor token;
`ResultPage` and `PageContinuation` wire shapes are untouched. Existing
paging tests (`paging_test.go`, `paging_resume_test.go`,
`paging_split_test.go`, `cmd/collector/paging_test.go`) continue to
pass unmodified and pin the bounds that collect-once paging inherits.

### Non-goal: cross-walk fact caching

The walk snapshot is not a cross-walk cache: it is one walk's pinned
state, digest-bound, TTL-reaped, and never served across separate walks.
Because identical source states produce byte-identical snapshots through
canonical ordering and digesting, any host-side memoization or scope
cursor optimization composes cleanly without adding a collector-side
cache.

### API call volume impact

Collecting once reduces per-walk AWS API volume from `calls x pages`
under re-collection to `calls x 1` with identical paging semantics — for
example, cutting SSM parameter tag reads from `params x pages` to
`params x 1`. This design is service-agnostic: if a single fresh serial
collection pass still throttles a specific service on its own,
service-specific pacing or limits remain orthogonal and must be
addressed separately.

## Why no host wire change is required

1. **Opaque cursor:** snapshot binding rides inside a token the host
   already passes back verbatim, leaving `ResultPage` and
   `PageContinuation` unchanged.
2. **Existing retry-from-zero contract:** fail-closed-then-retry-from-zero
   is already the host-consumed resume contract; snapshot miss exercises
   the identical error shape.
3. **Existing terminal failure precedent:** `snapshot-budget-exceeded`
   follows the existing collector-minted `page-budget-exceeded` shape
   that host admission already handles with byte sizes.
4. **Local configuration surface:** snapshot configuration
   (`snapshot.dir`, `snapshot.ttlSeconds`) reads from the collector's
   existing config surface alongside `limits.*` (`snapshot_config.go`).
   Any future requirement for new host-to-collector wire fields would
   require amending this record first.

## Consequences

### Easier

- Mid-walk drift is structurally impossible because every page serves
  one observation instant.
- AWS API call counts drop roughly by a factor of `pages` while keeping
  serial collection intact.
- Resume serving completes in milliseconds per page, keeping large walks
  comfortably inside walk wall-time bounds.
- Concurrent page-zero races are isolated safely through digest
  addressing.

### Harder

- The collector becomes locally stateful across page calls within a walk:
  snapshot directory permissions (`0700`), TTL sweeping, and disk-full
  handling become operational concerns.
- Resume calls pay a full snapshot load and re-split (bounded by the
  512 MiB transient budget, with a page-index sidecar as fallback).
- Abandoned-walk snapshots remain on disk until their TTL expires.

### Operational signals to watch

- Snapshot directory disk growth and TTL reap counts.
- Resume fail-closed rate (expected near zero outside pod or volume
  churn; clustered failures indicate a persistence or cursor defect).
- Snapshot file cap headroom on policy-heavy walks.

## Verification criteria

Hermetic tests (no live AWS) cover these invariants:

1. **Mid-walk source change:** collect snapshot S, mutate the source,
   request later pages, and assert pages are byte-identical to S's split
   with a passing digest check.
2. **Restart and snapshot loss:** serve page N, drop all in-process
   state, resume, and assert page N+1 is identical. Delete the snapshot
   file, resume, and assert the fail-closed retry-from-zero error; then
   verify page zero starts a fresh, self-consistent walk with a new
   digest.
3. **Unchanged pagination pins:** all existing paging tests pass
   unmodified (page bound, declared total, canonical order, digest
   keying).
4. **Concurrency:** interleave two page-zero collects for one generation
   and assert both walks remain self-consistent under their own cursors.
5. **Snapshot cap:** oversized snapshot construction trips terminal
   `snapshot-budget-exceeded` and never writes an over-budget page.

Operational validation targets for large walks: single-collect wall
<= 240 s, total walk wall <= 1,200 s, zero mid-walk drift failures,
per-kind fact identity vs unpaged collection, zero throttle-caused leg
failures, ~`pages`x reduction in per-walk AWS API calls vs
re-collection, snapshot size <= 256 MiB, and peak per-call RSS
<= 512 MiB.

## Operational considerations

- **Shared local filesystem across page calls:** collect-once resume
  assumes page calls for a walk execute against the same local snapshot
  directory (default `<os.TempDir()>/eshu-aws-cloud-snapshots`,
  configurable via `snapshot.dir`). If page calls land on different pods
  or ephemeral volumes, resume degrades safely to fail-closed plus a
  fresh page-zero retry (never silent re-collection), at the cost of
  repeating the collection.
- **Host retry on snapshot miss:** the host must retry a claim from page
  zero on a snapshot-miss error just as it does on a cursor drift error
  (the emitted error shape is identical).
- **Failure-class handling:** `snapshot-budget-exceeded` relies on the
  host admission path accepting collector-minted terminal failure
  classes without a static allowlist update (matching
  `page-budget-exceeded`).
- **Tunable defaults and fallback:** `snapshot.ttlSeconds` (default
  2 hours), `snapshot.dir`, and whether to add a page-index sidecar for
  very high page counts can be tuned without changing the cursor wire
  contract.
