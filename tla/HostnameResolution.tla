-------------------------- MODULE HostnameResolution --------------------------
(*
 * Formal TLA+ model of the ConnectionTracker <-> Resolver hostname resolution
 * and async PTR backfill state machine.
 *
 * Maps exact code locations:
 *   - ConnectionTracker.Store()              : go-loader/pkg/tracker/connection_tracker.go:235-339
 *   - ConnectionTracker.resolveOrQueueLocked : go-loader/pkg/tracker/connection_tracker.go:343-363
 *   - ConnectionTracker.dispatchLookup()     : go-loader/pkg/tracker/connection_tracker.go:365-378
 *   - ConnectionTracker.onPTRResolved()      : go-loader/pkg/tracker/connection_tracker.go:413-462
 *   - ConnectionTracker.onPassiveDNS()       : go-loader/pkg/tracker/connection_tracker.go:467-511
 *   - Resolver.RecordPassiveDNSForCgroup()   : go-loader/pkg/resolver/resolver.go:342-363
 *   - Resolver.LookupCachedForCgroup()       : go-loader/pkg/resolver/resolver.go:401-434
 *   - Resolver.EnqueueLookup()               : go-loader/pkg/resolver/resolver.go:439-475
 *   - Resolver.resolvePTR()                  : go-loader/pkg/resolver/resolver.go:539-589
 *   - HistoryStore.SummarizeOptionsFromTracker: go-loader/pkg/history/history.go:72-94
 *
 * Bugs modeled & discoverable by TLC:
 *   1. Optimistic inflight-marking race in Resolver.EnqueueLookup() (resolver.go:448-474):
 *      Caller A (e.g. HistoryStore.SummarizeOptionsFromTracker) sets inflight[ip] and
 *      releases inflightMu before attempting a non-blocking send to ptrQueue. Caller B
 *      (ConnectionTracker.Store) sees ip in inflight -> returns EnqueueQueued -> keeps k
 *      in pendingByIP[ip]. Caller A hits queue-full default -> deletes inflight[ip] ->
 *      returns EnqueueDropped. Result: k is PERMANENTLY ORPHANED in pendingByIP[ip]!
 *   2. Per-cgroup passive DNS isolation bypass (connection_tracker.go:486 vs resolver.go:360,
 *      444, 541, 563): onPassiveDNS skips pending connection k (cg1) when cg2 receives a
 *      DNS answer for shared IP, but global passiveCache[ip] is populated anyway. Both
 *      resolvePTR() and dispatchLookup()->EnqueueLookup() read global LookupCached(ip)
 *      and invoke onPTRResolved() without cgroup filtering, contaminating & freezing cg1!
 *   3. Stale PTR worker finalizing a newer waiter after clearInflight + ptrCache eviction
 *      (resolver.go:559-589 + connection_tracker.go:461): worker clears inflight before
 *      notifyResolve; if ptrCache evicts the negative entry, a new connection k queues a
 *      fresh lookup, then the old worker's delayed onPTRResolved wipes pendingByIP[ip]
 *      and prematurely finalizes k as empty while k's fresh lookup is still in flight.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Conns,          \* Connection keys, e.g. {"k1"}
    Cgroups,        \* Cgroup IDs, e.g. {"cg1", "cg2"}
    Hosts,          \* Non-empty hostnames, e.g. {"h1"}
    QueueCap        \* Capacity of ptrQueue (1 suffices to model full queue)

ConnCgroup(k) == IF k = "k1" THEN "cg1" ELSE "cg2"

NONE == "NONE"
NEG  == "NEG"

VARIABLES
    \* ConnectionTracker state (for a single target IP)
    connPresent,            \* [Conns -> BOOLEAN]
    connHost,               \* [Conns -> Hosts \cup {NONE}]
    connFinalized,          \* [Conns -> BOOLEAN]
    connHostOrigin,         \* [Conns -> Cgroups \cup {"PTR", NONE}]
    pending,                \* SUBSET Conns (entries in pendingByIP[ip])

    \* Resolver cache & queue state
    cgPassiveCache,         \* [Cgroups -> Hosts \cup {NONE}]
    globalPassive,          \* Hosts \cup {NONE}
    globalPassiveCg,        \* Cgroups \cup {NONE}
    ptrCache,               \* Hosts \cup {NEG, NONE}
    inflight,               \* BOOLEAN (whether ip \in r.inflight)
    queueLen,               \* 0..QueueCap
    ipInQueue,              \* BOOLEAN (whether target ip is queued in ptrQueue)

    \* Concurrent process PCs
    storePC,                \* [Conns -> {"idle", "dispatched", "enq_marked_inflight", "enq_cached_cb"}]
    storeCachedHost,        \* [Conns -> Hosts \cup {NONE}]
    storeCachedCg,          \* [Conns -> Cgroups \cup {"PTR", NONE}]
    sumPC,                  \* "idle" | "marked_inflight"
    workerPC,               \* "idle" | "lookup_running" | "cleared_inflight"
    workerResult,           \* Hosts \cup {NONE}
    workerOrigin,           \* Cgroups \cup {"PTR", NONE}

    \* Explicit bug latches for exact counterexample attribution
    pendingCgroupBypass,    \* TRUE if onPTRResolved stamped a pending conn with ANOTHER cgroup's DNS
    prematureNegFinalized,  \* TRUE if delayed WorkerNotifyResolve(NONE) finalized a conn whose new lookup is in flight
    hostOverwritten         \* TRUE if a non-NONE connHost was ever overwritten with a different host

vars == <<
    connPresent, connHost, connFinalized, connHostOrigin, pending,
    cgPassiveCache, globalPassive, globalPassiveCg, ptrCache,
    inflight, queueLen, ipInQueue,
    storePC, storeCachedHost, storeCachedCg,
    sumPC, workerPC, workerResult, workerOrigin,
    pendingCgroupBypass, prematureNegFinalized, hostOverwritten
>>

TypeOK ==
    /\ connPresent \in [Conns -> BOOLEAN]
    /\ connHost \in [Conns -> Hosts \cup {NONE}]
    /\ connFinalized \in [Conns -> BOOLEAN]
    /\ connHostOrigin \in [Conns -> Cgroups \cup {"PTR", NONE}]
    /\ pending \subseteq Conns
    /\ cgPassiveCache \in [Cgroups -> Hosts \cup {NONE}]
    /\ globalPassive \in Hosts \cup {NONE}
    /\ globalPassiveCg \in Cgroups \cup {NONE}
    /\ ptrCache \in Hosts \cup {NEG, NONE}
    /\ inflight \in BOOLEAN
    /\ queueLen \in 0..QueueCap
    /\ ipInQueue \in BOOLEAN
    /\ storePC \in [Conns -> {"idle", "dispatched", "enq_marked_inflight", "enq_cached_cb"}]
    /\ storeCachedHost \in [Conns -> Hosts \cup {NONE}]
    /\ storeCachedCg \in [Conns -> Cgroups \cup {"PTR", NONE}]
    /\ sumPC \in {"idle", "marked_inflight"}
    /\ workerPC \in {"idle", "lookup_running", "cleared_inflight"}
    /\ workerResult \in Hosts \cup {NONE}
    /\ workerOrigin \in Cgroups \cup {"PTR", NONE}
    /\ pendingCgroupBypass \in BOOLEAN
    /\ prematureNegFinalized \in BOOLEAN
    /\ hostOverwritten \in BOOLEAN

Init ==
    /\ connPresent = [k \in Conns |-> FALSE]
    /\ connHost = [k \in Conns |-> NONE]
    /\ connFinalized = [k \in Conns |-> FALSE]
    /\ connHostOrigin = [k \in Conns |-> NONE]
    /\ pending = {}
    /\ cgPassiveCache = [cg \in Cgroups |-> NONE]
    /\ globalPassive = NONE
    /\ globalPassiveCg = NONE
    /\ ptrCache = NONE
    /\ inflight = FALSE
    /\ queueLen = 0
    /\ ipInQueue = FALSE
    /\ storePC = [k \in Conns |-> "idle"]
    /\ storeCachedHost = [k \in Conns |-> NONE]
    /\ storeCachedCg = [k \in Conns |-> NONE]
    /\ sumPC = "idle"
    /\ workerPC = "idle"
    /\ workerResult = NONE
    /\ workerOrigin = NONE
    /\ pendingCgroupBypass = FALSE
    /\ prematureNegFinalized = FALSE
    /\ hostOverwritten = FALSE

-----------------------------------------------------------------------------
LookupGlobalHost ==
    IF globalPassive /= NONE THEN globalPassive
    ELSE IF ptrCache \in Hosts THEN ptrCache
    ELSE NONE

LookupGlobalResolved ==
    globalPassive /= NONE \/ ptrCache /= NONE

LookupGlobalOrigin ==
    IF globalPassive /= NONE THEN globalPassiveCg
    ELSE IF ptrCache \in Hosts THEN "PTR"
    ELSE NONE

LookupCgroupHost(cg) ==
    IF cgPassiveCache[cg] /= NONE THEN cgPassiveCache[cg]
    ELSE LookupGlobalHost

LookupCgroupResolved(cg) ==
    cgPassiveCache[cg] /= NONE \/ LookupGlobalResolved

LookupCgroupOrigin(cg) ==
    IF cgPassiveCache[cg] /= NONE THEN cg
    ELSE LookupGlobalOrigin

-----------------------------------------------------------------------------
OtherIPFillQueue ==
    /\ queueLen < QueueCap
    /\ queueLen' = queueLen + 1
    /\ UNCHANGED <<connPresent, connHost, connFinalized, connHostOrigin, pending,
                   cgPassiveCache, globalPassive, globalPassiveCg, ptrCache,
                   inflight, ipInQueue, storePC, storeCachedHost, storeCachedCg,
                   sumPC, workerPC, workerResult, workerOrigin,
                   pendingCgroupBypass, prematureNegFinalized, hostOverwritten>>

OtherIPDrainQueue ==
    /\ queueLen > (IF ipInQueue THEN 1 ELSE 0)
    /\ queueLen' = queueLen - 1
    /\ UNCHANGED <<connPresent, connHost, connFinalized, connHostOrigin, pending,
                   cgPassiveCache, globalPassive, globalPassiveCg, ptrCache,
                   inflight, ipInQueue, storePC, storeCachedHost, storeCachedCg,
                   sumPC, workerPC, workerResult, workerOrigin,
                   pendingCgroupBypass, prematureNegFinalized, hostOverwritten>>

EvictPTRCache ==
    /\ ptrCache /= NONE
    /\ ptrCache' = NONE
    /\ UNCHANGED <<connPresent, connHost, connFinalized, connHostOrigin, pending,
                   cgPassiveCache, globalPassive, globalPassiveCg,
                   inflight, queueLen, ipInQueue, storePC, storeCachedHost, storeCachedCg,
                   sumPC, workerPC, workerResult, workerOrigin,
                   pendingCgroupBypass, prematureNegFinalized, hostOverwritten>>

-----------------------------------------------------------------------------
StorePhase1(k) ==
    /\ storePC[k] = "idle"
    /\ LET cg == ConnCgroup(k)
       IN IF connPresent[k] /\ connFinalized[k]
          THEN UNCHANGED <<connPresent, connHost, connFinalized, connHostOrigin, pending,
                           storePC, storeCachedHost, storeCachedCg>>
          ELSE IF LookupCgroupResolved(cg)
               THEN /\ connPresent' = [connPresent EXCEPT ![k] = TRUE]
                    /\ connHost' = [connHost EXCEPT ![k] = LookupCgroupHost(cg)]
                    /\ connFinalized' = [connFinalized EXCEPT ![k] = TRUE]
                    /\ connHostOrigin' = [connHostOrigin EXCEPT ![k] = LookupCgroupOrigin(cg)]
                    /\ pending' = pending \ {k}
                    /\ UNCHANGED <<storePC, storeCachedHost, storeCachedCg>>
               ELSE /\ connPresent' = [connPresent EXCEPT ![k] = TRUE]
                    /\ connHost' = [connHost EXCEPT ![k] = NONE]
                    /\ connFinalized' = [connFinalized EXCEPT ![k] = FALSE]
                    /\ connHostOrigin' = [connHostOrigin EXCEPT ![k] = NONE]
                    /\ pending' = pending \cup {k}
                    /\ storePC' = [storePC EXCEPT ![k] = "dispatched"]
                    /\ UNCHANGED <<storeCachedHost, storeCachedCg>>
    /\ UNCHANGED <<cgPassiveCache, globalPassive, globalPassiveCg, ptrCache,
                   inflight, queueLen, ipInQueue,
                   sumPC, workerPC, workerResult, workerOrigin,
                   pendingCgroupBypass, prematureNegFinalized, hostOverwritten>>

StoreEnqueueCheck(k) ==
    /\ storePC[k] = "dispatched"
    /\ IF LookupGlobalResolved
       THEN /\ storePC' = [storePC EXCEPT ![k] = "enq_cached_cb"]
            /\ storeCachedHost' = [storeCachedHost EXCEPT ![k] = LookupGlobalHost]
            /\ storeCachedCg' = [storeCachedCg EXCEPT ![k] = LookupGlobalOrigin]
            /\ UNCHANGED inflight
       ELSE IF inflight
            THEN /\ storePC' = [storePC EXCEPT ![k] = "idle"]
                 /\ UNCHANGED <<inflight, storeCachedHost, storeCachedCg>>
            ELSE /\ inflight' = TRUE
                 /\ storePC' = [storePC EXCEPT ![k] = "enq_marked_inflight"]
                 /\ UNCHANGED <<storeCachedHost, storeCachedCg>>
    /\ UNCHANGED <<connPresent, connHost, connFinalized, connHostOrigin, pending,
                   cgPassiveCache, globalPassive, globalPassiveCg, ptrCache,
                   queueLen, ipInQueue, sumPC, workerPC, workerResult, workerOrigin,
                   pendingCgroupBypass, prematureNegFinalized, hostOverwritten>>

StoreEnqueuePush(k) ==
    /\ storePC[k] = "enq_marked_inflight"
    /\ IF queueLen < QueueCap
       THEN /\ queueLen' = queueLen + 1
            /\ ipInQueue' = TRUE
            /\ storePC' = [storePC EXCEPT ![k] = "idle"]
            /\ UNCHANGED <<inflight, pending>>
       ELSE /\ inflight' = FALSE
            /\ pending' = pending \ {k}
            /\ storePC' = [storePC EXCEPT ![k] = "idle"]
            /\ UNCHANGED <<queueLen, ipInQueue>>
    /\ UNCHANGED <<connPresent, connHost, connFinalized, connHostOrigin,
                   cgPassiveCache, globalPassive, globalPassiveCg, ptrCache,
                   storeCachedHost, storeCachedCg,
                   sumPC, workerPC, workerResult, workerOrigin,
                   pendingCgroupBypass, prematureNegFinalized, hostOverwritten>>

StoreEnqueueCachedCallback(k) ==
    /\ storePC[k] = "enq_cached_cb"
    /\ LET h == storeCachedHost[k]
           orig == storeCachedCg[k]
           bypassed == \E c \in pending :
               connPresent[c] /\ h /= NONE /\ connHost[c] = NONE /\
               orig \in Cgroups /\ orig /= ConnCgroup(c)
       IN /\ connHost' = [c \in Conns |->
                IF c \in pending /\ connPresent[c] /\ h /= NONE /\ connHost[c] = NONE
                THEN h ELSE connHost[c]]
          /\ connHostOrigin' = [c \in Conns |->
                IF c \in pending /\ connPresent[c] /\ h /= NONE /\ connHost[c] = NONE
                THEN orig ELSE connHostOrigin[c]]
          /\ connFinalized' = [c \in Conns |->
                IF c \in pending /\ connPresent[c] THEN TRUE ELSE connFinalized[c]]
          /\ pending' = {}
          /\ pendingCgroupBypass' = (pendingCgroupBypass \/ bypassed)
          /\ storePC' = [storePC EXCEPT ![k] = "idle"]
          /\ storeCachedHost' = [storeCachedHost EXCEPT ![k] = NONE]
          /\ storeCachedCg' = [storeCachedCg EXCEPT ![k] = NONE]
    /\ UNCHANGED <<connPresent, cgPassiveCache, globalPassive, globalPassiveCg, ptrCache,
                   inflight, queueLen, ipInQueue,
                   sumPC, workerPC, workerResult, workerOrigin,
                   prematureNegFinalized, hostOverwritten>>

-----------------------------------------------------------------------------
SummarizerEnqueueMark ==
    /\ sumPC = "idle"
    /\ ~LookupGlobalResolved
    /\ ~inflight
    /\ inflight' = TRUE
    /\ sumPC' = "marked_inflight"
    /\ UNCHANGED <<connPresent, connHost, connFinalized, connHostOrigin, pending,
                   cgPassiveCache, globalPassive, globalPassiveCg, ptrCache,
                   queueLen, ipInQueue, storePC, storeCachedHost, storeCachedCg,
                   workerPC, workerResult, workerOrigin,
                   pendingCgroupBypass, prematureNegFinalized, hostOverwritten>>

SummarizerEnqueuePush ==
    /\ sumPC = "marked_inflight"
    /\ IF queueLen < QueueCap
       THEN /\ queueLen' = queueLen + 1
            /\ ipInQueue' = TRUE
            /\ sumPC' = "idle"
            /\ UNCHANGED inflight
       ELSE /\ inflight' = FALSE
            /\ sumPC' = "idle"
            /\ UNCHANGED <<queueLen, ipInQueue>>
    /\ UNCHANGED <<connPresent, connHost, connFinalized, connHostOrigin, pending,
                   cgPassiveCache, globalPassive, globalPassiveCg, ptrCache,
                   storePC, storeCachedHost, storeCachedCg,
                   workerPC, workerResult, workerOrigin,
                   pendingCgroupBypass, prematureNegFinalized, hostOverwritten>>

-----------------------------------------------------------------------------
PassiveDNSIngest(cg, h) ==
    /\ cgPassiveCache' = [cgPassiveCache EXCEPT ![cg] = h]
    /\ globalPassive' = h
    /\ globalPassiveCg' = cg
    /\ LET matched == {c \in pending : connPresent[c] /\ ConnCgroup(c) = cg}
       IN /\ connHost' = [c \in Conns |->
                IF c \in matched /\ connHost[c] = NONE THEN h ELSE connHost[c]]
          /\ connHostOrigin' = [c \in Conns |->
                IF c \in matched /\ connHost[c] = NONE THEN cg ELSE connHostOrigin[c]]
          /\ connFinalized' = [c \in Conns |->
                IF c \in matched /\ connHost[c] = NONE THEN TRUE ELSE connFinalized[c]]
          /\ pending' = pending \ matched
    /\ UNCHANGED <<connPresent, ptrCache, inflight, queueLen, ipInQueue,
                   storePC, storeCachedHost, storeCachedCg,
                   sumPC, workerPC, workerResult, workerOrigin,
                   pendingCgroupBypass, prematureNegFinalized, hostOverwritten>>

-----------------------------------------------------------------------------
WorkerDequeue ==
    /\ workerPC = "idle"
    /\ ipInQueue
    /\ ipInQueue' = FALSE
    /\ queueLen' = queueLen - 1
    /\ workerPC' = "lookup_running"
    /\ UNCHANGED <<connPresent, connHost, connFinalized, connHostOrigin, pending,
                   cgPassiveCache, globalPassive, globalPassiveCg, ptrCache,
                   inflight, storePC, storeCachedHost, storeCachedCg,
                   sumPC, workerResult, workerOrigin,
                   pendingCgroupBypass, prematureNegFinalized, hostOverwritten>>

WorkerCompleteAndClearInflight(ptrOutcome) ==
    /\ workerPC = "lookup_running"
    /\ ptrOutcome \in Hosts \cup {NONE}
    /\ IF LookupGlobalResolved
       THEN /\ workerResult' = LookupGlobalHost
            /\ workerOrigin' = LookupGlobalOrigin
            /\ UNCHANGED ptrCache
       ELSE IF ptrOutcome \in Hosts
            THEN /\ ptrCache' = ptrOutcome
                 /\ workerResult' = IF globalPassive /= NONE THEN globalPassive ELSE ptrOutcome
                 /\ workerOrigin' = IF globalPassive /= NONE THEN globalPassiveCg ELSE "PTR"
            ELSE /\ ptrCache' = NEG
                 /\ workerResult' = IF globalPassive /= NONE THEN globalPassive ELSE NONE
                 /\ workerOrigin' = IF globalPassive /= NONE THEN globalPassiveCg ELSE "PTR"
    /\ inflight' = FALSE
    /\ workerPC' = "cleared_inflight"
    /\ UNCHANGED <<connPresent, connHost, connFinalized, connHostOrigin, pending,
                   cgPassiveCache, globalPassive, globalPassiveCg,
                   queueLen, ipInQueue, storePC, storeCachedHost, storeCachedCg,
                   sumPC, pendingCgroupBypass, prematureNegFinalized, hostOverwritten>>

WorkerNotifyResolve ==
    /\ workerPC = "cleared_inflight"
    /\ LET h == workerResult
           orig == workerOrigin
           bypassed == \E c \in pending :
               connPresent[c] /\ h /= NONE /\ connHost[c] = NONE /\
               orig \in Cgroups /\ orig /= ConnCgroup(c)
           premature == (h = NONE) /\ (inflight \/ ipInQueue) /\
               (\E c \in pending : connPresent[c] /\ ~connFinalized[c])
       IN /\ connHost' = [c \in Conns |->
                IF c \in pending /\ connPresent[c] /\ h /= NONE /\ connHost[c] = NONE
                THEN h ELSE connHost[c]]
          /\ connHostOrigin' = [c \in Conns |->
                IF c \in pending /\ connPresent[c] /\ h /= NONE /\ connHost[c] = NONE
                THEN orig ELSE connHostOrigin[c]]
          /\ connFinalized' = [c \in Conns |->
                IF c \in pending /\ connPresent[c] THEN TRUE ELSE connFinalized[c]]
          /\ pending' = {}
          /\ pendingCgroupBypass' = (pendingCgroupBypass \/ bypassed)
          /\ prematureNegFinalized' = (prematureNegFinalized \/ premature)
    /\ workerPC' = "idle"
    /\ workerResult' = NONE
    /\ workerOrigin' = NONE
    /\ UNCHANGED <<connPresent, cgPassiveCache, globalPassive, globalPassiveCg, ptrCache,
                   inflight, queueLen, ipInQueue, storePC, storeCachedHost, storeCachedCg,
                   sumPC, hostOverwritten>>

-----------------------------------------------------------------------------
Next ==
    \/ OtherIPFillQueue
    \/ OtherIPDrainQueue
    \/ EvictPTRCache
    \/ SummarizerEnqueueMark
    \/ SummarizerEnqueuePush
    \/ WorkerDequeue
    \/ \E res \in Hosts \cup {NONE} : WorkerCompleteAndClearInflight(res)
    \/ WorkerNotifyResolve
    \/ \E cg \in Cgroups, h \in Hosts : PassiveDNSIngest(cg, h)
    \/ \E k \in Conns :
        \/ StorePhase1(k)
        \/ StoreEnqueueCheck(k)
        \/ StoreEnqueuePush(k)
        \/ StoreEnqueueCachedCallback(k)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* Safety Invariants

HasActiveResolution ==
    \/ inflight
    \/ ipInQueue
    \/ workerPC /= "idle"
    \/ sumPC /= "idle"
    \/ \E k \in Conns : storePC[k] /= "idle"

InvNoOrphanedPendingWaiter ==
    (pending /= {}) => HasActiveResolution

InvNoPendingCgroupBypass == ~pendingCgroupBypass

InvNoPrematureNegativeFinalization == ~prematureNegFinalized

InvResolveOnceFreeze == ~hostOverwritten

=============================================================================
