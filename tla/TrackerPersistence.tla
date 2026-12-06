-------------------------- MODULE TrackerPersistence --------------------------
(*
 * Formal TLA+ model of ConnectionTracker <-> HistoryStore incremental SQLite
 * persistence and interval delta snapshot accounting.
 *
 * Maps exact code locations:
 *   - ConnectionTracker.Store()              : go-loader/pkg/tracker/connection_tracker.go:235-339
 *   - ConnectionTracker.deleteEntryLocked()  : go-loader/pkg/tracker/connection_tracker.go:677-687
 *   - ConnectionTracker.DrainIntervalDeltas(): go-loader/pkg/tracker/connection_tracker.go:529-535
 *   - ConnectionTracker.DrainDirty()         : go-loader/pkg/tracker/connection_tracker.go:538-561
 *   - HistoryStore.TakeSnapshot()            : go-loader/pkg/history/history.go:213-283
 *   - HistoryStore.FlushConnections()        : go-loader/pkg/history/history.go:320-332
 *   - HistoryStore.Close()                   : go-loader/pkg/history/history.go:176-194
 *   - DB.InsertSnapshot()                    : go-loader/pkg/history/store.go:176-202
 *   - DB.SaveConnectionsDelta()              : go-loader/pkg/history/store.go:465-526
 *
 * Bugs modeled & discoverable by TLC:
 *   1. Lost dirty/deleted persistence on SQLite error (history.go:329-331):
 *      FlushConnections calls ct.DrainDirty() (destructively clearing dirty/deleted)
 *      before SaveConnectionsDelta(). If SQLite fails transiently (SQLITE_BUSY / IO err),
 *      all drained upserts and deletes are permanently lost and never retried.
 *   2. Out-of-order concurrent FlushConnections() overwrites newer version or resurrects
 *      deleted key in SQLite (history.go:320-332): FlushConnections releases h.stateMu
 *      before DrainDirty() + SaveConnectionsDelta(). Flusher 1 drains v1, key is updated
 *      to v2 (or deleted), Flusher 2 drains and commits v2/delete first, then Flusher 1
 *      commits stale v1 via INSERT OR REPLACE.
 *   3. Lost traffic deltas on InsertSnapshot() failure (history.go:243, 260) AND
 *      same-millisecond timestamp collision via INSERT OR REPLACE (store.go:193):
 *      DrainIntervalDeltas() zeros ct.deltas before InsertSnapshot(); if InsertSnapshot
 *      fails OR shares a millisecond timestamp with an earlier snapshot, traffic bytes
 *      are permanently destroyed.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Keys,           \* Connection keys, e.g. {k1}
    Flushers,       \* Concurrent flusher actors (e.g. {f1, f2} for periodic + Close/manual)
    Snappers,       \* Concurrent TakeSnapshot actors (e.g. {s1, s2})
    MaxVer,         \* Max connection version (e.g. 2)
    MaxOps,         \* Bound on total Store() operations for finite state space (e.g. 2)
    MaxClock,       \* Discrete timestamp values (e.g. 2)
    AllowDBFailure  \* BOOLEAN: allow transient SQLite busy/write errors

ABSENT == 0

VARIABLES
    \* In-memory ConnectionTracker state
    memEntry,       \* [Keys -> 0..MaxVer] (0 = absent, 1..MaxVer = version)
    dirty,          \* SUBSET Keys
    deleted,        \* SUBSET Keys
    deltas,         \* Nat: accumulated interval bytes since last DrainIntervalDeltas
    totalProduced,  \* Ghost variable: cumulative bytes ever recorded via Store()

    \* SQLite DB state
    dbConn,         \* [Keys -> 0..MaxVer]
    dbSnap,         \* [1..MaxClock -> Nat] (timestamp -> bytes_in_delta; 0 if no row)
    clock,          \* 1..MaxClock

    \* Concurrent Flusher state (FlushConnections: DrainDirty -> SaveConnectionsDelta)
    flushPC,        \* [Flushers -> {"idle", "drained"}]
    flushUpserts,   \* [Flushers -> [Keys -> 0..MaxVer]] (0 = not in batch)
    flushDeletes,   \* [Flushers -> SUBSET Keys]

    \* Concurrent Snapshotter state (TakeSnapshot: readClock -> DrainDeltas -> InsertSnapshot)
    snapPC,         \* [Snappers -> {"idle", "read_clock", "drained_delta"}]
    snapTS,         \* [Snappers -> 1..MaxClock]
    snapDelta,      \* [Snappers -> Nat]

    \* Fault tracking for crisp diagnosis
    dbWriteFailed   \* BOOLEAN: whether a transient DB error occurred

vars == <<
    memEntry, dirty, deleted, deltas, totalProduced,
    dbConn, dbSnap, clock,
    flushPC, flushUpserts, flushDeletes,
    snapPC, snapTS, snapDelta,
    dbWriteFailed
>>

RECURSIVE SumSnap(_, _)
SumSnap(f, S) ==
    IF S = {} THEN 0
    ELSE LET x == CHOOSE y \in S : TRUE
         IN f[x] + SumSnap(f, S \ {x})

RECURSIVE SumSnapInFlight(_, _)
SumSnapInFlight(f, S) ==
    IF S = {} THEN 0
    ELSE LET x == CHOOSE y \in S : TRUE
         IN f[x] + SumSnapInFlight(f, S \ {x})

TypeOK ==
    /\ memEntry \in [Keys -> 0..MaxVer]
    /\ dirty \subseteq Keys
    /\ deleted \subseteq Keys
    /\ deltas \in Nat
    /\ totalProduced \in Nat
    /\ dbConn \in [Keys -> 0..MaxVer]
    /\ dbSnap \in [1..MaxClock -> Nat]
    /\ clock \in 1..MaxClock
    /\ flushPC \in [Flushers -> {"idle", "drained"}]
    /\ flushUpserts \in [Flushers -> [Keys -> 0..MaxVer]]
    /\ flushDeletes \in [Flushers -> SUBSET Keys]
    /\ snapPC \in [Snappers -> {"idle", "read_clock", "drained_delta"}]
    /\ snapTS \in [Snappers -> 1..MaxClock]
    /\ snapDelta \in [Snappers -> Nat]
    /\ dbWriteFailed \in BOOLEAN

Init ==
    /\ memEntry = [k \in Keys |-> ABSENT]
    /\ dirty = {}
    /\ deleted = {}
    /\ deltas = 0
    /\ totalProduced = 0
    /\ dbConn = [k \in Keys |-> ABSENT]
    /\ dbSnap = [t \in 1..MaxClock |-> 0]
    /\ clock = 1
    /\ flushPC = [f \in Flushers |-> "idle"]
    /\ flushUpserts = [f \in Flushers |-> [k \in Keys |-> ABSENT]]
    /\ flushDeletes = [f \in Flushers |-> {}]
    /\ snapPC = [s \in Snappers |-> "idle"]
    /\ snapTS = [s \in Snappers |-> 1]
    /\ snapDelta = [s \in Snappers |-> 0]
    /\ dbWriteFailed = FALSE

-----------------------------------------------------------------------------
\* Clock advances (bounded)
TickClock ==
    /\ clock < MaxClock
    /\ clock' = clock + 1
    /\ UNCHANGED <<memEntry, dirty, deleted, deltas, totalProduced,
                   dbConn, dbSnap, flushPC, flushUpserts, flushDeletes,
                   snapPC, snapTS, snapDelta, dbWriteFailed>>

\* ConnectionTracker.Store(k) (connection_tracker.go:235-323)
TrackerStore(k) ==
    /\ memEntry[k] < MaxVer
    /\ totalProduced < MaxOps
    /\ memEntry' = [memEntry EXCEPT ![k] = @ + 1]
    /\ dirty' = dirty \cup {k}
    /\ deleted' = deleted \ {k}
    /\ deltas' = deltas + 1
    /\ totalProduced' = totalProduced + 1
    /\ UNCHANGED <<dbConn, dbSnap, clock, flushPC, flushUpserts, flushDeletes,
                   snapPC, snapTS, snapDelta, dbWriteFailed>>

\* ConnectionTracker.deleteEntryLocked(k) via expireStale/evictLocked (connection_tracker.go:677-687)
TrackerDelete(k) ==
    /\ memEntry[k] /= ABSENT
    /\ memEntry' = [memEntry EXCEPT ![k] = ABSENT]
    /\ dirty' = dirty \ {k}
    /\ deleted' = deleted \cup {k}
    /\ UNCHANGED <<deltas, totalProduced, dbConn, dbSnap, clock,
                   flushPC, flushUpserts, flushDeletes,
                   snapPC, snapTS, snapDelta, dbWriteFailed>>

-----------------------------------------------------------------------------
\* HistoryStore.FlushConnections() (history.go:320-332)

\* Step 1: ct.DrainDirty() destructively snapshots and clears dirty & deleted
FlushDrainDirty(f) ==
    /\ flushPC[f] = "idle"
    /\ (dirty /= {} \/ deleted /= {})
    /\ flushUpserts' = [flushUpserts EXCEPT ![f] =
          [k \in Keys |-> IF k \in dirty THEN memEntry[k] ELSE ABSENT]]
    /\ flushDeletes' = [flushDeletes EXCEPT ![f] = deleted]
    /\ dirty' = {}
    /\ deleted' = {}
    /\ flushPC' = [flushPC EXCEPT ![f] = "drained"]
    /\ UNCHANGED <<memEntry, deltas, totalProduced, dbConn, dbSnap, clock,
                   snapPC, snapTS, snapDelta, dbWriteFailed>>

\* Step 2a: DB.SaveConnectionsDelta succeeds (atomic SQLite tx under d.mu) (store.go:465-526)
\* Applies upserts first (INSERT OR REPLACE), then deletes (DELETE WHERE key = ?)
FlushCommitSuccess(f) ==
    /\ flushPC[f] = "drained"
    /\ dbConn' = [k \in Keys |->
          IF k \in flushDeletes[f] THEN ABSENT
          ELSE IF flushUpserts[f][k] /= ABSENT THEN flushUpserts[f][k]
          ELSE dbConn[k]]
    /\ flushPC' = [flushPC EXCEPT ![f] = "idle"]
    /\ flushUpserts' = [flushUpserts EXCEPT ![f] = [k \in Keys |-> ABSENT]]
    /\ flushDeletes' = [flushDeletes EXCEPT ![f] = {}]
    /\ UNCHANGED <<memEntry, dirty, deleted, deltas, totalProduced, dbSnap, clock,
                   snapPC, snapTS, snapDelta, dbWriteFailed>>

\* Step 2b: DB.SaveConnectionsDelta fails (e.g. SQLITE_BUSY / IO error); drained batch is dropped!
FlushCommitFail(f) ==
    /\ AllowDBFailure
    /\ flushPC[f] = "drained"
    /\ flushPC' = [flushPC EXCEPT ![f] = "idle"]
    /\ flushUpserts' = [flushUpserts EXCEPT ![f] = [k \in Keys |-> ABSENT]]
    /\ flushDeletes' = [flushDeletes EXCEPT ![f] = {}]
    /\ dbWriteFailed' = TRUE
    /\ UNCHANGED <<memEntry, dirty, deleted, deltas, totalProduced, dbConn, dbSnap, clock,
                   snapPC, snapTS, snapDelta>>

-----------------------------------------------------------------------------
\* HistoryStore.TakeSnapshot() (history.go:213-262)

\* Step 1: capture nowMs (under stateMu, then release stateMu)
SnapReadClock(s) ==
    /\ snapPC[s] = "idle"
    /\ deltas > 0
    /\ snapTS' = [snapTS EXCEPT ![s] = clock]
    /\ snapPC' = [snapPC EXCEPT ![s] = "read_clock"]
    /\ UNCHANGED <<memEntry, dirty, deleted, deltas, totalProduced,
                   dbConn, dbSnap, clock, flushPC, flushUpserts, flushDeletes,
                   snapDelta, dbWriteFailed>>

\* Step 2: ct.DrainIntervalDeltas() destructively zeros ct.deltas (history.go:243)
SnapDrainDeltas(s) ==
    /\ snapPC[s] = "read_clock"
    /\ snapDelta' = [snapDelta EXCEPT ![s] = deltas]
    /\ deltas' = 0
    /\ snapPC' = [snapPC EXCEPT ![s] = "drained_delta"]
    /\ UNCHANGED <<memEntry, dirty, deleted, totalProduced,
                   dbConn, dbSnap, clock, flushPC, flushUpserts, flushDeletes,
                   snapTS, dbWriteFailed>>

\* Step 3a: DB.InsertSnapshot succeeds using INSERT OR REPLACE on PRIMARY KEY(timestamp) (store.go:193)
SnapInsertSuccess(s) ==
    /\ snapPC[s] = "drained_delta"
    /\ dbSnap' = [dbSnap EXCEPT ![snapTS[s]] = snapDelta[s]]
    /\ snapDelta' = [snapDelta EXCEPT ![s] = 0]
    /\ snapPC' = [snapPC EXCEPT ![s] = "idle"]
    /\ UNCHANGED <<memEntry, dirty, deleted, deltas, totalProduced,
                   dbConn, clock, flushPC, flushUpserts, flushDeletes,
                   snapTS, dbWriteFailed>>

\* Step 3b: DB.InsertSnapshot fails; drained interval deltas are dropped!
SnapInsertFail(s) ==
    /\ AllowDBFailure
    /\ snapPC[s] = "drained_delta"
    /\ snapDelta' = [snapDelta EXCEPT ![s] = 0]
    /\ snapPC' = [snapPC EXCEPT ![s] = "idle"]
    /\ dbWriteFailed' = TRUE
    /\ UNCHANGED <<memEntry, dirty, deleted, deltas, totalProduced,
                   dbConn, dbSnap, clock, flushPC, flushUpserts, flushDeletes,
                   snapTS>>

-----------------------------------------------------------------------------
Next ==
    \/ TickClock
    \/ \E k \in Keys :
        \/ TrackerStore(k)
        \/ TrackerDelete(k)
    \/ \E f \in Flushers :
        \/ FlushDrainDirty(f)
        \/ FlushCommitSuccess(f)
        \/ FlushCommitFail(f)
    \/ \E s \in Snappers :
        \/ SnapReadClock(s)
        \/ SnapDrainDeltas(s)
        \/ SnapInsertSuccess(s)
        \/ SnapInsertFail(s)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* Safety Invariants

\* INV 1: Dirty and deleted sets in ConnectionTracker are always disjoint
InvDirtyDeletedDisjoint ==
    dirty \cap deleted = {}

\* INV 2: Quiescent Persistence Consistency
\* Whenever no flushes are in flight and dirty/deleted are empty, SQLite MUST match memory!
\* Violated BOTH by:
\*   (a) out-of-order concurrent FlushConnections (even with AllowDBFailure = FALSE!)
\*   (b) transient SaveConnectionsDelta failure dropping drained batches
AllFlushersIdle == \A f \in Flushers : flushPC[f] = "idle"

InvQuiescentDBMatchesMemory ==
    (AllFlushersIdle /\ dirty = {} /\ deleted = {}) => (dbConn = memEntry)

\* Stronger split invariant: even when NO DB failure ever occurred, concurrent flushes corrupt DB!
InvNoOutOfOrderFlushCorruption ==
    (~dbWriteFailed /\ AllFlushersIdle /\ dirty = {} /\ deleted = {}) => (dbConn = memEntry)

\* INV 3: Traffic Delta Conservation
\* Total produced bytes MUST equal in-memory deltas + in-flight snapshot deltas + persisted snapshot bytes!
\* Violated BOTH by:
\*   (a) same-millisecond INSERT OR REPLACE overwriting an earlier snapshot's bytes
\*   (b) InsertSnapshot failure losing drained deltas
InvDeltaConservation ==
    deltas + SumSnapInFlight(snapDelta, Snappers) + SumSnap(dbSnap, 1..MaxClock) = totalProduced

InvNoTimestampOverwriteLoss ==
    (~dbWriteFailed) => InvDeltaConservation

=============================================================================
