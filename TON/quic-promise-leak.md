# Security Disclosure: Stranded Promise Leak in TON QUIC Transport Layer

**Severity:** Medium (Remote Memory Exhaustion without Validator Stake)
**Component:** `validator/net/quic`
**Affected files:** `validator/net/quic/quic-sender.h`, `validator/net/quic/quic-sender.cpp`

**Affected commit:** `4539cfabf2877e09d13032861f36c1490d13a941` (master, verified 2026-05-19)
**Researcher:** Abhishek Srivastava
**Contact:** bitsabhi@gmail.com, bitsabhiphiinverse@gmail.com

---

## Scope Note

`validator/net/quic` is compiled into production validator builds under the `USE_QUIC` cmake flag. "Validator Node" is explicitly listed as in-scope in the bug bounty rules. This report targets production QUIC transport code, not a stub or debug-only path. The `TODO` comment referenced below is about stream direction enforcement, not about the component being non-production.

---

## Summary

Two error paths in `on_stream_complete()` return without erasing the corresponding entry from `responses{}`. An adversary who establishes a QUIC connection to a TON validator and sends queries followed by malformed TL responses can grow `responses{}` indefinitely for the lifetime of the connection, exhausting the validator's memory without requiring a validator slot.

---

## Technical Detail

### Location

`validator/net/quic/quic-sender.h:70`

```cpp
std::unordered_map<QuicStreamID, td::Promise<td::BufferSlice>> responses{};
```

One instance per `QuicSender::Connection` object.

### Normal Flow

`send_query_coro()` at `quic-sender.cpp:406` opens a bidirectional QUIC stream, emits the request, and inserts a promise:

```cpp
CHECK(conn->responses.emplace(stream_id, std::move(answer_promise)).second);
```

The promise is removed in these paths:
1. `on_answer()` — valid response received, erases from `responses{}`
2. Timeout expiry — fires `fail_stream()` → `on_stream_complete(error)` → `responses.erase()` via the error branch
3. `~Connection()` — connection torn down, destroys the entire map

### Vulnerable Paths

`on_stream_complete()` at `quic-sender.cpp:581-621` receives stream data and routes by TL magic.

**Path 1 — empty data (lines 599-601):**
```cpp
if (data.empty()) {
    return;  // no erase from responses{}
}
```

**Path 2 — malformed TL magic (lines ~610-621):**
If `fetch_tl_object<quic_Request>` and `fetch_tl_object<quic_answer>` both fail, the function logs:
```cpp
LOG(ERROR) << "malformed message from CID:... tl_id:...";
return;  // no erase from responses{}
```

In both paths the promise entry for that stream remains in `responses{}` until either the timeout fires or the connection is torn down.

### Timeout Caveat

The timeout chain (`timeout_heap_ → fail_stream() → on_stream_complete(error)`) does eventually clean up entries — but only if the caller passed a finite timeout. Callers that pass `td::Timestamp::never()` or very long timeouts leave entries stranded for the session lifetime. The connection-level idle timeout (`DEFAULT_IDLE_TIMEOUT = 15s` in `quic-pimpl.h:30`) can be suppressed by an attacker sending valid QUIC keepalives.

A related TODO at line 603:
```cpp
// TODO: accept request only from inbound streams. and answers only from outbound
```
This confirms stream direction enforcement is incomplete, making the error paths reachable by design.

### Expected vs Actual

**Expected:** all error paths in `on_stream_complete()` should erase the corresponding entry from `responses{}` and reject the promise with an error status.
**Actual:** two error paths (empty data and malformed TL magic) return without erasing. `grep -n "responses.erase" quic-sender.cpp` shows erases only in the success path and the explicit error branch — not in the empty-data or malformed-TL branches.

---

## Exploitation

Requirements: **no validator stake needed**. Only a QUIC connection to the target validator's ADNL endpoint is required.

Attack:
1. Connect to target validator via QUIC
2. Send a high volume of outbound queries — each inserts one entry into `responses{}`
3. For each query, respond on the QUIC stream with either empty data or an invalid TL magic prefix (e.g., 4 bytes of `0x00000000`)
4. Both paths log an error and return without erasing the promise
5. Send QUIC keepalives to suppress the 15s idle timeout
6. Each stranded entry leaks one `unordered_map` node (~64 bytes) plus one `td::Promise<td::BufferSlice>` (~128 bytes)

At 10,000 queries/second, memory growth is ~2 MB/second. Over an hour: ~7 GB.

---

## Impact

Memory exhaustion causes OOM termination of `validator-engine`. This does not require validator stake — any node that can reach the validator's QUIC endpoint can trigger it. Lower-privilege attack vector than the Simplex bugs reported separately.

---

## Recommended Fix

Erase from `responses{}` on all non-success paths in `on_stream_complete()`:

```cpp
// For both the empty-data and malformed-TL paths, before returning:
auto it = responses.find(stream_id);
if (it != responses.end()) {
    it->second.set_error(td::Status::Error("malformed or empty QUIC response"));
    responses.erase(it);
}
```

Additionally, enforce a hard cap on `responses{}` size and reject new queries when the cap is reached.

---

*Abhishek Srivastava · bitsabhi@gmail.com · bitsabhiphiinverse@gmail.com*
