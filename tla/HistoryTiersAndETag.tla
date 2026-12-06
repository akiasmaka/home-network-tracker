------------------------- MODULE HistoryTiersAndETag -------------------------
(*
 * Formal TLA+ model of:
 *   1. SQLite 3-tier time-series downsampling & pruning (history.go:270-280, store.go:361-445)
 *   2. /api/history ETag computation and 304 Not Modified caching (output.go:564-575)
 *   3. Frontend useHistory() React hook ETag + AbortController state machine (use-history.ts:5-89)
 *
 * Bugs modeled & discoverable by TLC:
 *   1. Unconditional Prune() after failed Downsample() (history.go:271-276):
 *      TakeSnapshot logs Downsample errors and immediately calls Prune(), permanently
 *      deleting un-downsampled raw/1m buckets older than 1h+1m / 24h+5m.
 *   2. Clock step-back + INSERT OR REPLACE in aggregateSQL() (store.go:393):
 *      If wall clock steps back into an already-downsampled bucket, subsequent
 *      Downsample replaces the entire aggregated 1m row with only the late raw row.
 *   3. Incomplete ETag omits DurationMs (output.go:567):
 *      ETag = "<range>-<len>-<lastTs>-<lastBytesIn>-<lastBytesOut>". When traffic
 *      occurs early in a bucket (e.g. 5m or 30m) followed by idle ticks, bytes stay
 *      constant while durationMs grows -> true bytes/sec drops sharply, yet server
 *      returns 304 Not Modified with identical ETag!
 *   4. Frontend useHistory() writes etagRef.current BEFORE await response.json()
 *      and setPoints() (use-history.ts:55-64): If aborted mid-body-parse (e.g. card
 *      scrolls offscreen / paused=true or 30s tick), points still holds the OLD range's
 *      data while etagRef holds the NEW range's ETag. On next fetch for the same range,
 *      server returns 304 -> setLoadedRange(range) clears loading -> UI displays OLD
 *      range's chart labeled as NEW range!
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Ranges,         \* {"1h", "24h"}
    AllowClockBack  \* BOOLEAN: whether NTP wall-clock step-back can occur

(*
 * Scaled discrete time model preserving exact relative semantics:
 *   - Raw ticks: 1..4 (grouped into 2-tick buckets: bucket 1 covers {1,2}, bucket 3 covers {3,4})
 *   - BucketOf(t) == ((t - 1) \div 2) * 2 + 1
 *   - At nowTick = 4: rawCutoff = 3 (bucket 1 complete & eligible for downsample),
 *     pruneCutoff = 2 (raw tick 1 older than retention+margin -> pruned even if Downsample failed!)
 *)
MaxTick == 4
RawBuckets == {1, 3}
Ticks == 1..MaxTick

BucketOf(t) == ((t - 1) \div 2) * 2 + 1

VARIABLES
    \* --- Subsystem A: 3-tier time-series downsampling & pruning ---
    nowTick,        \* Current wall-clock tick 1..MaxTick
    rawBytes,       \* [Ticks -> 0..1] (0 = absent/deleted, 1 = byte recorded at tick)
    m1Bytes,        \* [RawBuckets -> 0..2] (aggregated 1m tier bytes)
    totalInserted,  \* Ghost: cumulative bytes ever inserted into unexpired buckets

    \* --- Subsystem B: Server /api/history bucket rate & ETag ---
    srvBucketBytes, \* [Ranges -> 0..1]
    srvBucketDur,   \* [Ranges -> 1..2] (duration ticks in current bucket; rate = bytes / dur)

    \* --- Subsystem C: Frontend useHistory() client state ---
    uiRange,        \* Current selected range in Ranges
    uiPaused,       \* Offscreen content-visibility pause flag
    uiLoadedRange,  \* loadedRange state in useHistory (Ranges \cup {"NONE"})
    uiPointsRange,  \* Which range's data is actually stored in `points` (Ranges \cup {"NONE"})
    uiPointsBytes,  \* Cached bytes displayed by client
    uiPointsDur,    \* Cached duration displayed by client (rate = uiPointsBytes / uiPointsDur)
    uiEtagRange,    \* etagRef range component (Ranges \cup {"NONE"})
    uiEtagBytes,    \* etagRef bytes component (0..1) -- NOTE: server omits dur from ETag!
    reqPC,          \* "idle" | "sent" | "got_200_etag_set"
    reqRange,       \* Range of in-flight fetch
    reqRespBytes,   \* Bytes received in 200 response body waiting for response.json()
    reqRespDur,     \* Dur received in 200 response body waiting for response.json()

    \* Fault latches
    staleRate304

vars == <<
    nowTick, rawBytes, m1Bytes, totalInserted,
    srvBucketBytes, srvBucketDur,
    uiRange, uiPaused, uiLoadedRange, uiPointsRange, uiPointsBytes, uiPointsDur,
    uiEtagRange, uiEtagBytes, reqPC, reqRange, reqRespBytes, reqRespDur,
    staleRate304
>>

RECURSIVE SumFunc(_, _)
SumFunc(f, S) ==
    IF S = {} THEN 0
    ELSE LET x == CHOOSE y \in S : TRUE
         IN f[x] + SumFunc(f, S \ {x})

TypeOK ==
    /\ nowTick \in Ticks
    /\ rawBytes \in [Ticks -> 0..1]
    /\ m1Bytes \in [RawBuckets -> 0..2]
    /\ totalInserted \in 0..6
    /\ srvBucketBytes \in [Ranges -> 0..1]
    /\ srvBucketDur \in [Ranges -> 1..2]
    /\ uiRange \in Ranges
    /\ uiPaused \in BOOLEAN
    /\ uiLoadedRange \in Ranges \cup {"NONE"}
    /\ uiPointsRange \in Ranges \cup {"NONE"}
    /\ uiPointsBytes \in 0..1
    /\ uiPointsDur \in 1..2
    /\ uiEtagRange \in Ranges \cup {"NONE"}
    /\ uiEtagBytes \in 0..1
    /\ reqPC \in {"idle", "sent", "got_200_etag_set"}
    /\ reqRange \in Ranges
    /\ reqRespBytes \in 0..1
    /\ reqRespDur \in 1..2
    /\ staleRate304 \in BOOLEAN

Init ==
    /\ nowTick = 1
    /\ rawBytes = [t \in Ticks |-> 0]
    /\ m1Bytes = [b \in RawBuckets |-> 0]
    /\ totalInserted = 0
    /\ srvBucketBytes = [r \in Ranges |-> 1]
    /\ srvBucketDur = [r \in Ranges |-> 1]
    /\ uiRange = "24h"
    /\ uiPaused = FALSE
    /\ uiLoadedRange = "NONE"
    /\ uiPointsRange = "NONE"
    /\ uiPointsBytes = 0
    /\ uiPointsDur = 1
    /\ uiEtagRange = "NONE"
    /\ uiEtagBytes = 0
    /\ reqPC = "idle"
    /\ reqRange = "24h"
    /\ reqRespBytes = 0
    /\ reqRespDur = 1
    /\ staleRate304 = FALSE

-----------------------------------------------------------------------------
\* Subsystem A: Raw snapshot insert, clock advance/step-back, Downsample + Prune

InsertRawSnapshot ==
    /\ rawBytes[nowTick] = 0
    /\ totalInserted < 5
    /\ rawBytes' = [rawBytes EXCEPT ![nowTick] = 1]
    /\ totalInserted' = totalInserted + 1
    /\ UNCHANGED <<nowTick, m1Bytes, srvBucketBytes, srvBucketDur,
                   uiRange, uiPaused, uiLoadedRange, uiPointsRange, uiPointsBytes, uiPointsDur,
                   uiEtagRange, uiEtagBytes, reqPC, reqRange, reqRespBytes, reqRespDur,
                   staleRate304>>

AdvanceTick ==
    /\ nowTick < MaxTick
    /\ nowTick' = nowTick + 1
    /\ UNCHANGED <<rawBytes, m1Bytes, totalInserted, srvBucketBytes, srvBucketDur,
                   uiRange, uiPaused, uiLoadedRange, uiPointsRange, uiPointsBytes, uiPointsDur,
                   uiEtagRange, uiEtagBytes, reqPC, reqRange, reqRespBytes, reqRespDur,
                   staleRate304>>

ClockStepBack ==
    /\ AllowClockBack
    /\ nowTick = MaxTick
    /\ nowTick' = 1
    /\ UNCHANGED <<rawBytes, m1Bytes, totalInserted, srvBucketBytes, srvBucketDur,
                   uiRange, uiPaused, uiLoadedRange, uiPointsRange, uiPointsBytes, uiPointsDur,
                   uiEtagRange, uiEtagBytes, reqPC, reqRange, reqRespBytes, reqRespDur,
                   staleRate304>>

\* Maintenance: Downsample succeeds using INSERT OR REPLACE, then Prune runs (store.go:393)
MaintainDownsampleOK ==
    /\ nowTick = MaxTick
    /\ LET rawCutoff == BucketOf(nowTick - 1) \* = 3 (bucket 1 eligible)
           pruneCutoff == 2
           eligibleBuckets == {b \in RawBuckets : b < rawCutoff /\ (rawBytes[b] > 0 \/ rawBytes[b+1] > 0)}
       IN /\ m1Bytes' = [b \in RawBuckets |->
                IF b \in eligibleBuckets
                THEN rawBytes[b] + rawBytes[b+1]
                ELSE m1Bytes[b]]
          /\ rawBytes' = [t \in Ticks |->
                IF t < rawCutoff \/ t < pruneCutoff THEN 0 ELSE rawBytes[t]]
    /\ UNCHANGED <<nowTick, totalInserted, srvBucketBytes, srvBucketDur,
                   uiRange, uiPaused, uiLoadedRange, uiPointsRange, uiPointsBytes, uiPointsDur,
                   uiEtagRange, uiEtagBytes, reqPC, reqRange, reqRespBytes, reqRespDur,
                   staleRate304>>

\* Maintenance: Downsample FAILS, then TakeSnapshot STILL calls Prune()! (history.go:271-276)
MaintainDownsampleFailsThenPrunes ==
    /\ nowTick = MaxTick
    /\ rawBytes' = [t \in Ticks |-> IF t < 2 THEN 0 ELSE rawBytes[t]]
    /\ UNCHANGED <<nowTick, m1Bytes, totalInserted, srvBucketBytes, srvBucketDur,
                   uiRange, uiPaused, uiLoadedRange, uiPointsRange, uiPointsBytes, uiPointsDur,
                   uiEtagRange, uiEtagBytes, reqPC, reqRange, reqRespBytes, reqRespDur,
                   staleRate304>>

-----------------------------------------------------------------------------
\* Subsystem B: Idle traffic tick grows bucket duration without changing bytes

ServerIdleTick(r) ==
    /\ srvBucketDur[r] < 2
    /\ srvBucketDur' = [srvBucketDur EXCEPT ![r] = @ + 1]
    /\ UNCHANGED <<nowTick, rawBytes, m1Bytes, totalInserted, srvBucketBytes,
                   uiRange, uiPaused, uiLoadedRange, uiPointsRange, uiPointsBytes, uiPointsDur,
                   uiEtagRange, uiEtagBytes, reqPC, reqRange, reqRespBytes, reqRespDur,
                   staleRate304>>

-----------------------------------------------------------------------------
\* Subsystem C: Frontend useHistory() state machine (web/src/hooks/use-history.ts)

UISwitchRange(newRange) ==
    /\ newRange /= uiRange
    /\ uiRange' = newRange
    /\ uiEtagRange' = "NONE"
    /\ uiEtagBytes' = 0
    /\ reqPC' = "idle"
    /\ UNCHANGED <<nowTick, rawBytes, m1Bytes, totalInserted, srvBucketBytes, srvBucketDur,
                   uiPaused, uiLoadedRange, uiPointsRange, uiPointsBytes, uiPointsDur,
                   reqRange, reqRespBytes, reqRespDur, staleRate304>>

UITogglePaused ==
    /\ uiPaused' = ~uiPaused
    /\ reqPC' = "idle"
    /\ UNCHANGED <<nowTick, rawBytes, m1Bytes, totalInserted, srvBucketBytes, srvBucketDur,
                   uiRange, uiLoadedRange, uiPointsRange, uiPointsBytes, uiPointsDur,
                   uiEtagRange, uiEtagBytes, reqRange, reqRespBytes, reqRespDur, staleRate304>>

UISendFetch ==
    /\ ~uiPaused
    /\ reqPC' = "sent"
    /\ reqRange' = uiRange
    /\ UNCHANGED <<nowTick, rawBytes, m1Bytes, totalInserted, srvBucketBytes, srvBucketDur,
                   uiRange, uiPaused, uiLoadedRange, uiPointsRange, uiPointsBytes, uiPointsDur,
                   uiEtagRange, uiEtagBytes, reqRespBytes, reqRespDur, staleRate304>>

UIReceiveHeaders ==
    /\ reqPC = "sent"
    /\ reqRange = uiRange
    /\ LET sBytes == srvBucketBytes[reqRange]
           sDur   == srvBucketDur[reqRange]
           etagMatches == (uiEtagRange = reqRange /\ uiEtagBytes = sBytes)
       IN IF etagMatches
          THEN /\ uiLoadedRange' = reqRange
               /\ reqPC' = "idle"
               /\ staleRate304' = (staleRate304 \/ (uiPointsRange = reqRange /\ uiPointsDur /= sDur))
               /\ UNCHANGED <<uiEtagRange, uiEtagBytes, reqRespBytes, reqRespDur>>
          ELSE /\ uiEtagRange' = reqRange
               /\ uiEtagBytes' = sBytes
               /\ reqRespBytes' = sBytes
               /\ reqRespDur' = sDur
               /\ reqPC' = "got_200_etag_set"
               /\ UNCHANGED <<uiLoadedRange, staleRate304>>
    /\ UNCHANGED <<nowTick, rawBytes, m1Bytes, totalInserted, srvBucketBytes, srvBucketDur,
                   uiRange, uiPaused, uiPointsRange, uiPointsBytes, uiPointsDur, reqRange>>

UICompleteBodyParse ==
    /\ reqPC = "got_200_etag_set"
    /\ reqRange = uiRange
    /\ uiPointsRange' = reqRange
    /\ uiPointsBytes' = reqRespBytes
    /\ uiPointsDur' = reqRespDur
    /\ uiLoadedRange' = reqRange
    /\ reqPC' = "idle"
    /\ UNCHANGED <<nowTick, rawBytes, m1Bytes, totalInserted, srvBucketBytes, srvBucketDur,
                   uiRange, uiPaused, uiEtagRange, uiEtagBytes,
                   reqRange, reqRespBytes, reqRespDur, staleRate304>>

-----------------------------------------------------------------------------
Next ==
    \/ InsertRawSnapshot
    \/ AdvanceTick
    \/ ClockStepBack
    \/ MaintainDownsampleOK
    \/ MaintainDownsampleFailsThenPrunes
    \/ \E r \in Ranges : ServerIdleTick(r)
    \/ \E r \in Ranges : UISwitchRange(r)
    \/ UITogglePaused
    \/ UISendFetch
    \/ UIReceiveHeaders
    \/ UICompleteBodyParse

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* Safety Invariants
InvHistoryDataConserved ==
    SumFunc(rawBytes, Ticks) + SumFunc(m1Bytes, RawBuckets) = totalInserted

InvETagReflectsRate == ~staleRate304

InvDisplayedPointsMatchLoadedRange ==
    (uiLoadedRange = uiRange) => (uiPointsRange = uiRange)

=============================================================================
