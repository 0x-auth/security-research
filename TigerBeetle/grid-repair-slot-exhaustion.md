# Security Disclosure: Grid Repair Slot Exhaustion via Unthrottled on_request_blocks

**Severity:** Medium (Cluster Fault Tolerance Reduction / Repair Stall DoS)
**Component:** `src/vsr/replica.zig`
**Affected commit:** `6b5a2e9016a02587e929699d84a0ab585b2b46c8` (verified 2026-05-20)
**Researcher:** Abhishek Srivastava
**Contact:** bitsabhi@gmail.com, bitsabhiphiinverse@gmail.com

---

## Summary

`on_request_blocks` in `replica.zig` accepts `request_blocks` messages from any cluster member without per-source rate limiting or per-source slot quotas. A Byzantine or misbehaving replica can send a continuous stream of `request_blocks` messages with distinct block addresses, permanently saturating the victim replica's 4-slot `grid_reads` pool. Legitimate repair requests from honest replicas are silently dropped, stalling their grid repair and preventing them from rejoining the cluster after a partition.

The vulnerability is acknowledged in a TODO comment at the exact location of the flaw (`replica.zig:3347`).

---

## Technical Detail

### Location

`src/vsr/replica.zig:3347`:

```zig
// TODO Rate limit replicas that keep requesting the same blocks (maybe via
// checksum_body?) to avoid unnecessary work in the presence of an asymmetric partition.
const requests = std.mem.bytesAsSlice(vsr.BlockRequest, message.body_used());
```

Handler: `on_request_blocks`, lines 3325–3409.

### Resource Pool

`grid_reads: IOPSType(BlockRead, constants.grid_repair_reads_max)` declared at `replica.zig:343`.

- `grid_repair_reads_max = 4` (`src/config.zig:134`)
- `grid_repair_request_max = 4` blocks per message (`src/config.zig:133`)

The pool has exactly 4 slots. When all slots are occupied, `grid_reads.acquire()` returns null and the handler logs `"on_request_blocks: ignoring remaining blocks; busy"` and drops the remaining requests silently (lines 3372–3381).

### Deduplication Does Not Prevent the Attack

Lines 3355–3369 check whether a `(address, checksum, destination)` triple is already in flight. This deduplication check fires only when the exact same `(block_address, block_checksum, requesting_replica_index)` combination is already being served. An attacker trivially bypasses it by varying `block_address` across messages — each message contains 4 requests with distinct addresses, none of which match the in-flight deduplicate set.

### Attack Flow

1. Attacker controls replica R (Byzantine, or spoofs messages from a valid cluster TCP connection — `message_bus.zig` processes messages from peers before identity is confirmed).
2. R sends `request_blocks` to victim replica V at ~10 messages/second.
3. Each message contains `grid_repair_request_max=4` block requests with distinct `block_address` values.
4. V fills all 4 `grid_reads` slots with R's requests.
5. When honest replica H sends a legitimate `request_blocks` to V, `grid_reads.acquire()` returns null → H's requests are dropped.
6. H never receives the blocks it needs → H's grid repair stalls.
7. `on_grid_repair_timeout` / `on_repair_sync_timeout` retries, but V remains saturated as long as R keeps sending.

### Why 10 msg/s Is Enough

Grid reads on SSD complete in ~100µs each. With 4 slots, the entire pool cycles in ~400µs. An attacker sending 10 messages/second (40 block requests/second) keeps the pool saturated with margin. At this rate, legitimate repair requests from honest replicas are dropped on every attempt.

### Cluster Impact

TigerBeetle uses grid repair during state sync and after network partitions to bring lagging replicas up to date. In a 3-replica cluster (quorum=2):

- If the Byzantine replica also withholds consensus votes, the cluster runs with a single honest active replica.
- The lagging honest replica is permanently stuck in sync, unable to complete grid repair.
- The cluster loses all fault tolerance for the duration of the attack: a single additional failure causes full liveness failure.

---

## Proof of Concept

### Message Format

Connect to the victim replica's TCP port (TigerBeetle's standard network port). Send the following binary message in a loop:

```
header.cluster     = <target cluster ID>
header.replica     = <any valid replica index != victim's own index>
header.command     = .request_blocks
header.size        = @sizeOf(Header) + 4 * @sizeOf(vsr.BlockRequest)
body               = 4 x vsr.BlockRequest{
    .block_address = <counter, incremented each message>,
    .block_checksum = <any u128, e.g., 0>,
    .reserved      = [0, 0, 0, 0, 0, 0, 0],
}
```

Vary `block_address` per message (e.g., use a monotonically increasing counter) to prevent the deduplication check from firing.

### Sending Rate

10 messages/second is sufficient. Use 100 messages/second to ensure slots never idle between attacker completions.

### No Handshake Required

`message_bus.zig` accepts TCP connections from unknown peers and processes their messages before identity verification is complete. The attacker does not need a valid cluster keypair to deliver `request_blocks` messages.

### Observable Indicators on Victim

1. **Log flood:** `on_request_blocks: ignoring remaining blocks; busy` appears for every legitimate repair request while the attack is running.
2. **Repair stall:** Monitor `sync_wal_repair_progress` / `on_repair_sync_timeout` — the timeout counter advances but `sync_wal_repair_progress.advanced` stays false across successive timeouts.
3. **Slot ownership:** If logging is extended to include `destination` on each `grid_reads` slot acquisition, all 4 active slots will show `destination = attacker_replica_index`.

### Test Scenario

```
1. Start a 3-replica TigerBeetle cluster.
2. Partition replica H (honest, lagging) — it falls behind and needs grid repair.
3. From replica R (attacker), send request_blocks messages to replica V at 100 msg/s
   with incrementing block_address values.
4. Reconnect H and observe: H's repair never completes while R is flooding.
5. Stop the flood: H completes repair within seconds.
```

---

## Root Cause

No per-source quota exists for `grid_reads` slot acquisition. The TODO comment at `replica.zig:3347` confirms this is a known gap. The small pool size (`grid_repair_reads_max=4`, intentionally kept small per `config.zig:134` to avoid overloading remote replicas' send queues) makes the starvation attack easier — a single slow attacker can dominate the entire pool.

---

## Suggested Fix

**Option A — Per-source slot quota (preferred):**
Pre-allocate `floor(grid_repair_reads_max / node_count)` slots per source replica. When `grid_reads.acquire()` would exceed the per-source quota, drop the request early before acquiring the slot. The existing `repair_budget.zig` `RepairBudgetGrid` structure already implements per-replica budgeting on the requesting side — an analogous structure for the serving side would close this gap symmetrically.

**Option B — Round-robin / fair-queue scheduler:**
Replace the current first-come-first-served slot acquisition with a round-robin scheduler across source replicas so no single source can monopolize the pool.

**Option C — Rate limit (minimum fix matching the existing TODO):**
Track per-source request counts in a fixed-size ring buffer. Reject requests from a source that has exceeded a threshold (e.g., `grid_repair_reads_max` requests per RTT estimate) without acquiring a slot.

---

*Abhishek Srivastava · bitsabhi@gmail.com · bitsabhiphiinverse@gmail.com*
