# Security Disclosure: Unbounded Memory Growth in TON Simplex Consensus

**Severity:** High (Validator DoS / Liveness Failure)  
**Component:** `validator/consensus/simplex`  
**Affected files:**
- `validator/consensus/simplex/pool.cpp`
- `validator/consensus/simplex/candidate-resolver.cpp`
- `validator/consensus/simplex/state-resolver.cpp`

**Affected commit:** `4539cfabf2877e09d13032861f36c1490d13a941` (master, verified 2026-05-19)  
**Researcher:** Abhishek Srivastava  
**Contact:** bitsabhi@gmail.com, bitsabhiphiinverse@gmail.com  
**Date:** 2026-05-10  

---

## Summary

Three persistent in-memory maps in the TON Simplex consensus implementation grow without bound over the lifetime of a validator node. None of them have eviction policies tied to slot finalization or chain progression. A long-running honest validator will exhaust process memory under normal operation — causing OOM termination and consensus liveness failure. A Byzantine participant can accelerate this but is not required to trigger the bug.

**Note on scope:** The primary finding is a passive memory leak affecting honest long-running validators without any adversarial action. The Byzantine acceleration paths described below are supplementary. This report is NOT about forcing validators to do "useless work" — it is about a structural absence of eviction that causes memory exhaustion regardless of adversarial activity.

---

## Environment

- OS: Linux x86_64  
- Compiler: GCC 11 / Clang 14 (Release build)  
- Branch: `master`, commit `4539cfabf2877e09d13032861f36c1490d13a941`  
- Testnet slot rate used for sizing estimates: ~1 block/second  

---

## Bug 1: `seen_broadcasts_` in `PoolImpl` (pool.cpp:992)

### Code

```cpp
// pool.cpp:992
std::map<td::uint32, td::Bits256> seen_broadcasts_;
```

### Handler

```cpp
// pool.cpp:541-562
template <>
td::actor::Task<> process(BusHandle, std::shared_ptr<PrecheckCandidateBroadcast> query) {
  if (query->slot < first_nonfinalized_slot_) {
    co_return td::Status::Error("Slot is already finalized");   // early return, no erase
  }
  // ...
  auto [it, inserted] = seen_broadcasts_.emplace(query->slot, query->broadcast_id);
  // ...
}
```

### Finalization handler

```cpp
// pool.cpp:931
first_nonfinalized_slot_ = id.slot + 1;
// seen_broadcasts_ is never touched here
```

### Root Cause

When `first_nonfinalized_slot_` advances on every finalized block, entries in `seen_broadcasts_` for slots `< first_nonfinalized_slot_` become permanently unreachable. The early-return guard (line 544) prevents any new reads of old entries, but never erases them. Every slot that ever received a `PrecheckCandidateBroadcast` leaves a permanent 4+32 byte entry.

### Expected vs Actual

**Expected:** `seen_broadcasts_` should be bounded — entries for finalized slots should be removed when `first_nonfinalized_slot_` advances.  
**Actual:** `seen_broadcasts_` grows by one entry per slot and is never reduced. `grep -n "seen_broadcasts_.erase" pool.cpp` returns zero results. After 24 hours at 1 block/second, the map contains ~86,400 entries with no plateau.

### Impact

Over a validator session spanning thousands of slots (normal operation), the map grows to tens or hundreds of thousands of entries. A Byzantine node can accelerate this by broadcasting with valid-looking slot numbers near the current tip, each requiring only a signature check before inserting into the map.

### Fix

In `handle_typed_saved_certificate`, after advancing `first_nonfinalized_slot_`:

```cpp
first_nonfinalized_slot_ = id.slot + 1;
// Evict stale seen_broadcasts_ entries
seen_broadcasts_.erase(seen_broadcasts_.begin(),
                       seen_broadcasts_.lower_bound(first_nonfinalized_slot_));
```

---

## Bug 2: `state_` map in `CandidateResolverImpl` (candidate-resolver.cpp:221)

### Code

```cpp
// candidate-resolver.cpp:221-222
std::map<CandidateId, CandidateState> state_;
std::map<PeerValidatorId, td::RateLimiterWindow> rate_limiter_;
```

### Growth paths

Every event that names a `CandidateId` inserts into `state_`:

```cpp
// ResolveCandidate (line 159):
CandidateState &state = state_[request->id];

// StoreCandidate (line 178):
auto &state = state_[request->candidate->id];

// NotarizationObserved (line 205):
auto &state = state_[event->id];
```

### No eviction

`CandidateResolverImpl` does not handle `FinalizationObserved`. There is no code path that removes entries from `state_` once a candidate is finalized or superseded.

### Rate limiting gap

`rate_limiter_` guards only external overlay requests (the `IncomingOverlayRequest` handler, line 141). Internal events — `ResolveCandidate`, `StoreCandidate`, `NotarizationObserved` — are completely unthrottled. The resolver in `state-resolver.cpp` publishes `ResolveCandidate` unconditionally at:

- `state-resolver.cpp:126` — during `resolve_state_inner` for every parent in the chain
- `state-resolver.cpp:187` — during `finalize_blocks_inner` for every block in the finalization chain

### Expected vs Actual

**Expected:** `state_` entries should be evicted when the corresponding candidate is finalized.  
**Actual:** `state_` accumulates every candidate ever seen with no eviction. `grep -n "state_.erase\|state_.clear" candidate-resolver.cpp` returns zero results. No `FinalizationObserved` handler exists in `CandidateResolverImpl`.

### Attack scenario

A Byzantine validator participates honestly enough to trigger finalization events, but proposes a long chain of empty candidates (`candidate->is_empty() == true`). Each empty candidate causes recursive `resolve_state` calls (state-resolver.cpp:128), each publishing a separate `ResolveCandidate` with a unique `CandidateId`, each inserting into `state_`. A chain of depth D causes O(D) insertions per finalization event with no corresponding eviction.

### Fix

Subscribe to `FinalizationObserved` in `CandidateResolverImpl` and evict entries for finalized slots:

```cpp
template <>
void handle(BusHandle, std::shared_ptr<const FinalizationObserved> event) {
  auto it = state_.begin();
  while (it != state_.end()) {
    if (it->first.slot <= event->id.slot && it->second.candidate_and_cert.is_complete()) {
      it = state_.erase(it);
    } else {
      ++it;
    }
  }
}
```

---

## Bug 3: `state_cache_` in `StateResolverImpl` (state-resolver.cpp:88)

### Code

```cpp
// state-resolver.cpp:88
std::map<ParentId, CachedState> state_cache_;
```

### Growth

```cpp
// state-resolver.cpp:91
CachedState& entry = state_cache_[id];
// ...
if (result.is_ok()) {
  entry.result = result.move_as_ok();  // stays forever on success
} else {
  state_cache_.erase(id);             // only erased on failure
}
```

### No eviction on finalization

`StateResolverImpl` handles `FinalizationObserved` (line 68) only to trigger `finalize_blocks`. It does not evict `state_cache_` entries for resolved parent states that are no longer needed.

### Expected vs Actual

**Expected:** Successfully resolved parent states should be evicted from `state_cache_` once the corresponding block is finalized.  
**Actual:** Every `ParentId` whose state is successfully resolved stays in `state_cache_` indefinitely. The only erase is on the failure path (line 107). `grep -n "state_cache_.erase" state-resolver.cpp` returns exactly one result, on the failure branch only.

### Impact

Every `ParentId` whose state was successfully resolved stays in `state_cache_` indefinitely. Each `CachedState` holds a `ResolvedState` which contains a `ChainState` — a potentially large object with block data. This is the highest per-entry memory cost of the three bugs.

### Fix

In the `FinalizationObserved` handler, evict cache entries for finalized parent IDs:

```cpp
template <>
void handle(BusHandle, std::shared_ptr<const FinalizationObserved> event) {
  state_cache_.erase(ParentId{event->id});
  finalize_blocks(event->id, event->certificate, std::nullopt).start().detach();
}
```

---

## Combined Impact Assessment

| Bug | Map | Key type | Growth rate | Eviction |
|-----|-----|----------|-------------|----------|
| 1 | `seen_broadcasts_` | slot (uint32) | 1 entry/slot | None |
| 2 | `state_` | CandidateId | 1+ entry/candidate | None |
| 3 | `state_cache_` | ParentId | 1 entry/block | None |

All three bugs compound. A validator running for 24 hours on a chain producing one block per second accumulates ~86,400 entries across these maps with no GC. Memory footprint grows linearly with uptime. Validators running on constrained hardware (512MB–1GB RAM deployments) can be pushed to OOM by sustained operation alone, without any adversarial action.

---

## Reproduction

No special setup needed — these are passive memory leaks observable under normal validator operation.

1. Run a validator node against testnet for several hours  
2. Monitor RSS of the validator process: `ps -o rss= -p <pid>`  
3. Attach a debugger and inspect `seen_broadcasts_.size()`, `state_.size()`, `state_cache_.size()` over time  

**Expected:** all three grow monotonically with no plateau.  
**Actual:** confirmed via static analysis — zero erase calls exist for any of the three maps under normal operation paths. Map sizes grow by 1+ per finalized slot/block with no upper bound.

---

## Notes

- This is not a remote code execution vulnerability  
- The primary finding affects honest long-running validators with no adversarial action required  
- Exploitation for targeted DoS requires the attacker to be a validator (or influence a validator's behavior)  
- The `rate_limiter_` in `CandidateResolverImpl` correctly protects against external spam but has no analog for internal events  

---

*Abhishek Srivastava · bitsabhi@gmail.com · bitsabhiphiinverse@gmail.com · Originally submitted 2026-05-10 · v2 resubmission with self-check applied*
