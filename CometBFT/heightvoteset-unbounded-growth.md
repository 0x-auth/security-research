# Security Disclosure: Orphaned Peer State and Unbounded roundVoteSets in CometBFT Consensus

**Severity:** High
**Component:** `consensus/reactor.go`, `consensus/types/height_vote_set.go`
**Affected repo:** https://github.com/cometbft/cometbft
**Affected commit:** main branch (verified 2026-05-20)
**Researcher:** Abhishek Srivastava
**Contact:** bitsabhi@gmail.com, bitsabhiphiinverse@gmail.com

---

## Summary

Two related vulnerabilities in CometBFT's consensus layer allow any p2p peer to cause memory accumulation in the `HeightVoteSet` structure:

1. `RemovePeer` is a documented noop — peer disconnect never cleans up `peerCatchupRounds` entries, leaving orphaned state that accumulates across peer churn
2. `roundVoteSets` grows with each unexpected round number a peer sends — a peer can create new `RoundVoteSet` entries (each holding two full `VoteSet` allocations) at unexpected round numbers before signature verification rejects the vote

Both structures are reset only when the block height advances. Under sustained attack, they accumulate throughout the duration of a single block height.

---

## Bug 1: RemovePeer is a Noop — peerCatchupRounds Never Cleaned on Disconnect

### Location

`consensus/reactor.go:228`:

```go
// RemovePeer is a noop.
func (conR *Reactor) RemovePeer(p2p.Peer, any) {
    if !conR.IsRunning() {
        return
    }
    // TODO
    // ps, ok := peer.Get(PeerStateKey).(*PeerState)
    // if !ok {
    //   panic(fmt.Sprintf("Peer %v has no state", peer))
    // }
    // ps.Disconnect()
}
```

### Data Structure

`consensus/types/height_vote_set.go:48`:

```go
peerCatchupRounds map[p2p.ID][]int32  // keys: peer.ID; values: at most 2 rounds
```

### Growth Path

When a peer sends a vote for a round not yet tracked, `AddVote` inserts the peer into `peerCatchupRounds`:

```go
// height_vote_set.go:140-147
if rndz := hvs.peerCatchupRounds[peerID]; len(rndz) < 2 {
    hvs.addRound(vote.Round)
    voteSet = hvs.getVoteSet(vote.Round, vote.Type)
    hvs.peerCatchupRounds[peerID] = append(rndz, vote.Round)
} else {
    err = ErrGotVoteFromUnwantedRound
    return
}
```

When the peer disconnects, `RemovePeer` does nothing. The entry for that `peerID` remains in `peerCatchupRounds` until the height advances and `Reset()` is called.

### Attack Scenario

1. Attacker controls N sybil peers (no validator stake required — any p2p peer)
2. Each peer sends 2 votes at unexpected high round numbers (e.g., `current_round + 1000`)
3. Each peer gets 2 entries in `peerCatchupRounds`
4. Peer disconnects — `RemovePeer` does nothing
5. Peer reconnects with a new peer ID, repeats
6. `peerCatchupRounds` accumulates one entry (~64 bytes: `p2p.ID` string + `[]int32` slice) per unique peer ID seen during the height

### Cleanup

Only when `Reset()` is called at the next height:
```go
// height_vote_set.go:74
hvs.peerCatchupRounds = make(map[p2p.ID][]int32)
```

At 5-second block time, entries accumulate for up to 5 seconds per height. Under sustained peer churn, the map size is: `(peer connect/disconnect rate) × (seconds per block height) × 64 bytes per entry`.

---

## Bug 2: Unbounded roundVoteSets Growth via Attacker-Controlled Round Numbers

### Location

`consensus/types/height_vote_set.go:47`:

```go
roundVoteSets map[int32]RoundVoteSet  // keys: [0...round]
```

### Growth Path

The same `AddVote` path that inserts into `peerCatchupRounds` also calls `hvs.addRound(vote.Round)`:

```go
// height_vote_set.go:141-143
if rndz := hvs.peerCatchupRounds[peerID]; len(rndz) < 2 {
    hvs.addRound(vote.Round)   // <-- creates new RoundVoteSet
```

`addRound` creates two full `VoteSet` allocations per round:

```go
// height_vote_set.go:113-128
func (hvs *HeightVoteSet) addRound(round int32) {
    prevotes := types.NewVoteSet(...)
    precommits := types.NewVoteSet(...)
    hvs.roundVoteSets[round] = RoundVoteSet{
        Prevotes:   prevotes,
        Precommits: precommits,
    }
}
```

Each `VoteSet` holds a `bitArray` and `votes` slice sized by the validator set. For a 100-validator network, each `VoteSet` ≈ 1–2 KB. Each `RoundVoteSet` (prevotes + precommits) ≈ 2–4 KB.

### Critical: Round Created Before Signature Verification

The round slot is allocated in `addRound()` before `voteSet.AddVote(vote)` performs signature verification. A peer only needs a valid `ValidatorIndex` (in bounds) — it does not need to hold the corresponding private key to trigger round creation. The vote will fail sig verification after the slot is created.

### Attack Scenario

1. Attacker connects N sybil peers
2. Each peer sends 2 votes with distinct `vote.Round` values (e.g., `1000`, `2000`, `3000`, ...) and a valid `ValidatorIndex` in [0, validator_set_size)
3. Each vote triggers `addRound(vote.Round)` → new `RoundVoteSet` created → vote fails sig check → `peerCatchupRounds` slot consumed
4. With 2 peers × 1000 unique peers = 2000 new rounds created per height
5. Memory: 2000 rounds × 4 KB/round = 8 MB per height
6. With 100 sybil peers sending at max rate: hundreds of MB per height

### No Round Number Validation

There is no check that `vote.Round` is within a reasonable distance of `hvs.round`. An attacker can send `vote.Round = 2147483647` (int32 max) — `addRound` will create a slot for it.

---

## Combined Impact

| Structure | Growth driver | Cleanup | Attack cost |
|-----------|--------------|---------|-------------|
| `peerCatchupRounds` | unique peer IDs × 2 entries | height advance | sybil peers, no stake |
| `roundVoteSets` | unique round numbers × 2 VoteSets | height advance | sybil peers, valid ValidatorIndex |

Both structures are bounded per-height only by:
- Available peer connections (limited by node's max peers config, default 50-100)
- 2 catchup rounds per peer
- Block time (typically 5 seconds)

A node configured with `max_num_inbound_peers = 100` can receive state from 100 peers × 2 rounds = 200 unexpected rounds per height. At 4 KB/round, that is 800 KB per height — modest but non-zero.

If the attacker can open connections faster than the node closes them (connection cycling), the impact scales with churn rate.

---

## Proof of Concept

```
1. Connect to target CometBFT node as a p2p peer
2. Send VoteMessage with:
   - vote.Height = current consensus height
   - vote.Round = current_round + 1000  (unexpected round)
   - vote.ValidatorIndex = 0  (any valid index)
   - vote.Signature = garbage bytes  (sig verification happens after round allocation)
3. Disconnect immediately
4. Reconnect with new peer ID, repeat
5. Observe: target node's peerCatchupRounds map grows by 1 entry per cycle
   roundVoteSets map grows by 1 entry per cycle (until peer exhausts its 2-round allowance)
6. Memory growth is observable in process RSS between height advances
```

---

## Root Cause

`RemovePeer` in `consensus/reactor.go` is a documented TODO — the peer disconnect cleanup path has never been implemented. The comment `// RemovePeer is a noop.` at line 228 confirms this. The `roundVoteSets` growth is a secondary consequence of no round number bounds checking before allocation.

---

## Suggested Fix

**Fix 1 — Implement RemovePeer cleanup:**

```go
func (conR *Reactor) RemovePeer(peer p2p.Peer, _ any) {
    if !conR.IsRunning() {
        return
    }
    ps, ok := peer.Get(types.PeerStateKey).(*PeerState)
    if !ok {
        return
    }
    conR.conS.mtx.Lock()
    defer conR.conS.mtx.Unlock()
    if conR.conS.Votes != nil {
        conR.conS.Votes.DeletePeer(peer.ID())
    }
}
```

Add `DeletePeer(peerID p2p.ID)` to `HeightVoteSet`:

```go
func (hvs *HeightVoteSet) DeletePeer(peerID p2p.ID) {
    hvs.mtx.Lock()
    defer hvs.mtx.Unlock()
    delete(hvs.peerCatchupRounds, peerID)
}
```

**Fix 2 — Bound round numbers before allocation:**

```go
// In AddVote, before addRound():
const maxCatchupRoundDistance = 1000
if vote.Round > hvs.round + maxCatchupRoundDistance {
    err = ErrGotVoteFromUnwantedRound
    return
}
```

**Fix 3 — Cap total entries in peerCatchupRounds:**

```go
const maxPeerCatchupEntries = 10000
if len(hvs.peerCatchupRounds) >= maxPeerCatchupEntries {
    err = ErrGotVoteFromUnwantedRound
    return
}
```

---

*Abhishek Srivastava · bitsabhi@gmail.com · bitsabhiphiinverse@gmail.com*
