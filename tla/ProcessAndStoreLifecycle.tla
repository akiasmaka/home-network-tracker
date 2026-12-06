---------------------- MODULE ProcessAndStoreLifecycle ----------------------
(*
 * Formal TLA+ model of:
 *   1. HistoryStore.StartSnapshotTicker() vs HistoryStore.Close() lifecycle
 *      (go-loader/pkg/history/history.go:176-194, 286-311)
 *   2. ConnectionTracker.Close() vs unjoined containermeta.Resolver goroutines
 *      (go-loader/pkg/tracker/connection_tracker.go:184-196,
 *       go-loader/pkg/containermeta/containermeta.go:147, 211-247)
 *   3. Frontend App.tsx ViewTransition rapid tab switch + useWebSocket lifecycle
 *      (web/src/App.tsx:95-123, web/src/hooks/use-websocket.ts:26-91)
 *
 * Bugs modeled & discoverable by TLC:
 *   1. HistoryStore.StartSnapshotTicker() calls h.wg.Add(1) OUTSIDE h.stateMu
 *      (history.go:289-294) and Close() has no closed flag (history.go:176-194):
 *      - Calling Close() concurrently with StartSnapshotTicker() races h.wg.Wait()
 *        against h.wg.Add(1) and allows a ticker goroutine to run against a closed DB.
 *      - Calling StartSnapshotTicker() twice overwrites h.cancel without canceling the
 *        first ticker -> Close() deadlocks forever in h.wg.Wait() waiting on an
 *        uncanceled ticker goroutine!
 *   2. ConnectionTracker.Close() does not join containermeta.Resolver's run() or
 *      TriggerRefreshAsync() goroutines (containermeta.go:147, 224), leaving
 *      background goroutines executing after Close() returns.
 *   3. App.tsx navigateToTab() attaches .finally(focusHeading) to transition.finished
 *      WITHOUT a .catch() handler (App.tsx:117-120): overlapping tab clicks cause the
 *      browser to skip/reject transition 1's finished promise, firing an
 *      UnhandledPromiseRejection AND focusing the heading from the aborted transition.
 *)
EXTENDS Naturals

VARIABLES
    \* --- Subsystem A: HistoryStore.StartSnapshotTicker vs Close ---
    hsState,        \* "open" | "closing_wg" | "closed"
    hsTickerCount,  \* 0..2 active ticker goroutines in h.wg
    hsCancelCount,  \* 0..1 active cancel handles stored in h.cancel (single slot!)
    hsStartPC,      \* "idle" | "set_cancel" (between stateMu.Unlock and wg.Add(1)!)
    hsWgRace,       \* Fault latch: wg.Add(1) executed while Close is in closing_wg or closed
    hsTickerAfterClose, \* Fault latch: ticker running after hsState = "closed"
    hsCloseDeadlock,\* Fault latch: Close waiting on ticker whose cancel handle was overwritten!

    \* --- Subsystem B: ConnectionTracker.Close vs containermeta goroutines ---
    ctClosed,       \* TRUE after ConnectionTracker.Close() returns
    cmRunAlive,     \* containermeta.run() goroutine still running
    cmAsyncAlive,   \* TriggerRefreshAsync() goroutine still running
    cmLeakedAfterClose, \* Fault latch: containermeta goroutine runs after ct.Close() returned

    \* --- Subsystem C: App.tsx ViewTransition rapid navigation ---
    activeTab,      \* "dashboard" | "connections" | "containers"
    vtInFlight,     \* 0..2 active view transitions
    vtUnhandledRej  \* Fault latch: aborted transition.finished rejected without .catch()

vars == <<
    hsState, hsTickerCount, hsCancelCount, hsStartPC,
    hsWgRace, hsTickerAfterClose, hsCloseDeadlock,
    ctClosed, cmRunAlive, cmAsyncAlive, cmLeakedAfterClose,
    activeTab, vtInFlight, vtUnhandledRej
>>

TypeOK ==
    /\ hsState \in {"open", "closing_wg", "closed"}
    /\ hsTickerCount \in 0..2
    /\ hsCancelCount \in 0..1
    /\ hsStartPC \in {"idle", "set_cancel"}
    /\ hsWgRace \in BOOLEAN
    /\ hsTickerAfterClose \in BOOLEAN
    /\ hsCloseDeadlock \in BOOLEAN
    /\ ctClosed \in BOOLEAN
    /\ cmRunAlive \in BOOLEAN
    /\ cmAsyncAlive \in BOOLEAN
    /\ cmLeakedAfterClose \in BOOLEAN
    /\ activeTab \in {"dashboard", "connections", "containers"}
    /\ vtInFlight \in 0..2
    /\ vtUnhandledRej \in BOOLEAN

Init ==
    /\ hsState = "open"
    /\ hsTickerCount = 0
    /\ hsCancelCount = 0
    /\ hsStartPC = "idle"
    /\ hsWgRace = FALSE
    /\ hsTickerAfterClose = FALSE
    /\ hsCloseDeadlock = FALSE
    /\ ctClosed = FALSE
    /\ cmRunAlive = TRUE
    /\ cmAsyncAlive = FALSE
    /\ cmLeakedAfterClose = FALSE
    /\ activeTab = "dashboard"
    /\ vtInFlight = 0
    /\ vtUnhandledRej = FALSE

-----------------------------------------------------------------------------
\* Subsystem A: HistoryStore.StartSnapshotTicker & Close (history.go:176-194, 286-311)

\* Step 1 (under h.stateMu): stores h.cancel = cancel (OVERWRITING any prior cancel!)
HSStartSetCancel ==
    /\ hsStartPC = "idle"
    /\ hsTickerCount < 2
    /\ hsCancelCount' = 1
    /\ hsStartPC' = "set_cancel"
    /\ UNCHANGED <<hsState, hsTickerCount, hsWgRace, hsTickerAfterClose, hsCloseDeadlock,
                   ctClosed, cmRunAlive, cmAsyncAlive, cmLeakedAfterClose,
                   activeTab, vtInFlight, vtUnhandledRej>>

\* Step 2 (OUTSIDE h.stateMu!): calls h.wg.Add(1) and spawns ticker goroutine
HSStartSpawnTicker ==
    /\ hsStartPC = "set_cancel"
    /\ hsTickerCount' = hsTickerCount + 1
    /\ hsStartPC' = "idle"
    /\ hsWgRace' = (hsWgRace \/ (hsState \in {"closing_wg", "closed"}))
    /\ hsTickerAfterClose' = (hsTickerAfterClose \/ (hsState = "closed"))
    /\ UNCHANGED <<hsState, hsCancelCount, hsCloseDeadlock,
                   ctClosed, cmRunAlive, cmAsyncAlive, cmLeakedAfterClose,
                   activeTab, vtInFlight, vtUnhandledRej>>

\* Close() phase 1 (under h.stateMu): reads & clears h.cancel, invokes cancel() (cancels AT MOST 1 ticker!)
\* Then enters h.wg.Wait() (hsState = "closing_wg").
HSCloseBegin ==
    /\ hsState = "open"
    /\ LET canceledTickers == IF hsCancelCount = 1 /\ hsTickerCount > 0 THEN 1 ELSE 0
           remaining == hsTickerCount - canceledTickers
       IN /\ hsTickerCount' = remaining
          /\ hsCancelCount' = 0
          /\ hsState' = "closing_wg"
          \* If a 2nd ticker's cancel was overwritten, it will NEVER receive cancel() -> deadlock!
          /\ hsCloseDeadlock' = (hsCloseDeadlock \/ (remaining > 0))
    /\ UNCHANGED <<hsStartPC, hsWgRace, hsTickerAfterClose,
                   ctClosed, cmRunAlive, cmAsyncAlive, cmLeakedAfterClose,
                   activeTab, vtInFlight, vtUnhandledRej>>

\* Close() phase 2: h.wg.Wait() returns when hsTickerCount = 0, then closes SQLite DB
HSCloseFinish ==
    /\ hsState = "closing_wg"
    /\ hsTickerCount = 0
    /\ hsState' = "closed"
    /\ UNCHANGED <<hsTickerCount, hsCancelCount, hsStartPC,
                   hsWgRace, hsTickerAfterClose, hsCloseDeadlock,
                   ctClosed, cmRunAlive, cmAsyncAlive, cmLeakedAfterClose,
                   activeTab, vtInFlight, vtUnhandledRej>>

-----------------------------------------------------------------------------
\* Subsystem B: ConnectionTracker.Close() vs containermeta.Resolver goroutines

\* TriggerRefreshAsync spawns an unjoined goroutine (containermeta.go:224)
CMTriggerAsync ==
    /\ ~ctClosed
    /\ ~cmAsyncAlive
    /\ cmAsyncAlive' = TRUE
    /\ UNCHANGED <<hsState, hsTickerCount, hsCancelCount, hsStartPC,
                   hsWgRace, hsTickerAfterClose, hsCloseDeadlock,
                   ctClosed, cmRunAlive, cmLeakedAfterClose,
                   activeTab, vtInFlight, vtUnhandledRej>>

\* ConnectionTracker.Close() cancels ctx and waits ONLY for ct.wg and resolver.wg (NOT containermeta!)
CTClose ==
    /\ ~ctClosed
    /\ ctClosed' = TRUE
    /\ cmLeakedAfterClose' = (cmLeakedAfterClose \/ cmRunAlive \/ cmAsyncAlive)
    /\ UNCHANGED <<hsState, hsTickerCount, hsCancelCount, hsStartPC,
                   hsWgRace, hsTickerAfterClose, hsCloseDeadlock,
                   cmRunAlive, cmAsyncAlive,
                   activeTab, vtInFlight, vtUnhandledRej>>

CMRunExit ==
    /\ cmRunAlive
    /\ ctClosed
    /\ cmRunAlive' = FALSE
    /\ UNCHANGED <<hsState, hsTickerCount, hsCancelCount, hsStartPC,
                   hsWgRace, hsTickerAfterClose, hsCloseDeadlock,
                   ctClosed, cmAsyncAlive, cmLeakedAfterClose,
                   activeTab, vtInFlight, vtUnhandledRej>>

CMAsyncFinish ==
    /\ cmAsyncAlive
    /\ cmAsyncAlive' = FALSE
    /\ UNCHANGED <<hsState, hsTickerCount, hsCancelCount, hsStartPC,
                   hsWgRace, hsTickerAfterClose, hsCloseDeadlock,
                   ctClosed, cmRunAlive, cmLeakedAfterClose,
                   activeTab, vtInFlight, vtUnhandledRej>>

-----------------------------------------------------------------------------
\* Subsystem C: App.tsx navigateToTab() View Transitions (App.tsx:95-123)

\* User clicks a different tab -> doc.startViewTransition(...) + void transition.finished.finally(focusHeading)
\* If a ViewTransition is already in flight, browser skips & rejects prior transition.finished!
\* Because .finally() does NOT catch rejections, an UnhandledPromiseRejection is emitted!
UINavigateTab(nextTab) ==
    /\ nextTab \in {"dashboard", "connections", "containers"}
    /\ nextTab /= activeTab
    /\ activeTab' = nextTab
    /\ IF vtInFlight > 0
       THEN /\ vtUnhandledRej' = TRUE
            /\ vtInFlight' = 1
       ELSE /\ vtInFlight' = 1
            /\ UNCHANGED vtUnhandledRej
    /\ UNCHANGED <<hsState, hsTickerCount, hsCancelCount, hsStartPC,
                   hsWgRace, hsTickerAfterClose, hsCloseDeadlock,
                   ctClosed, cmRunAlive, cmAsyncAlive, cmLeakedAfterClose>>

VTComplete ==
    /\ vtInFlight > 0
    /\ vtInFlight' = 0
    /\ UNCHANGED <<hsState, hsTickerCount, hsCancelCount, hsStartPC,
                   hsWgRace, hsTickerAfterClose, hsCloseDeadlock,
                   ctClosed, cmRunAlive, cmAsyncAlive, cmLeakedAfterClose,
                   activeTab, vtUnhandledRej>>

-----------------------------------------------------------------------------
Next ==
    \/ HSStartSetCancel
    \/ HSStartSpawnTicker
    \/ HSCloseBegin
    \/ HSCloseFinish
    \/ CMTriggerAsync
    \/ CTClose
    \/ CMRunExit
    \/ CMAsyncFinish
    \/ \E t \in {"dashboard", "connections", "containers"} : UINavigateTab(t)
    \/ VTComplete

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* Safety Invariants
InvNoHSWaitGroupRace == ~hsWgRace
InvNoHSTickerAfterClose == ~hsTickerAfterClose
InvNoHSCloseDeadlock == ~hsCloseDeadlock
InvNoLeakedContainerMetaGoroutines == ~cmLeakedAfterClose
InvNoUnhandledViewTransitionRejection == ~vtUnhandledRej

=============================================================================
