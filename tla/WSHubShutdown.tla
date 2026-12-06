---------------------------- MODULE WSHubShutdown ----------------------------
(*
 * Formal TLA+ model of the WebSocket Hub & HTTP Server shutdown state machine
 * in go-loader/pkg/output/output.go and go-loader/cmd/main.go.
 *
 * Maps exact code locations:
 *   - Server.Run()        : go-loader/pkg/output/output.go:624-671
 *   - broadcastLoop()     : go-loader/pkg/output/output.go:408-427
 *   - /ws handler         : go-loader/pkg/output/output.go:510-526
 *   - wsHub.add()         : go-loader/pkg/output/output.go:264-278
 *   - wsHub.remove()      : go-loader/pkg/output/output.go:280-288
 *   - wsHub.broadcast()   : go-loader/pkg/output/output.go:298-316
 *   - wsHub.closeAll()    : go-loader/pkg/output/output.go:318-337
 *   - wsHub.runClientPumps: go-loader/pkg/output/output.go:339-391
 *   - cmd/main.go caller  : go-loader/cmd/main.go:506-533
 *
 * Bugs modeled & discoverable by TLC:
 *   1. Panic (send on closed channel) in runClientPumps (output.go:342) when
 *      closeAll() or broadcast() closes c.send between hub.add() and runClientPumps().
 *   2. WaitGroup Add/Wait race & leaked pumps (output.go:336 vs 347) because
 *      hub.add() releases h.mu before runClientPumps() calls h.wg.Add(2).
 *   3. Circular deadlock in Server.Run() (output.go:658-668 + main.go:509-511):
 *      when httpServer.Serve() returns a fatal error (without ctx cancellation),
 *      Server.Run() blocks on loopWG.Wait() waiting for broadcastLoop(ctx),
 *      while main.go only calls cancelRun() after Server.Run() returns.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Clients,        \* Set of WebSocket client IDs, e.g. {c1, c2}
    QueueCap,       \* wsClientQueueSize (4 in Go; 1 or 2 suffices for model checking)
    AllowServeErr   \* BOOLEAN: whether Serve() can fail with a non-ErrServerClosed error

VARIABLES
    \* Context / caller state (cmd/main.go:468, 507-514)
    ctxCanceled,    \* TRUE when runCtx is canceled (SIGINT or after Server.Run returns error)

    \* Server.Run() state (output.go:624-671)
    serverPC,       \* "listening" | "shutting_http" | "closing_hub" | "waiting_loop" | "returned"
    serveErr,       \* TRUE if httpServer.Serve(ln) returned a fatal error

    \* broadcastLoop() state (output.go:408-427)
    loopPC,         \* "running" | "exited"

    \* wsHub state (output.go:253-258)
    hubClosed,      \* h.closed
    hubClients,     \* SUBSET Clients (keys in h.clients)
    hubWG,          \* WaitGroup counter (number of active client pumps)
    hubClosePC,     \* "idle" | "waiting_wg" | "done"

    \* Per-client /ws handler + channel + pump states
    handlerPC,      \* [Clients -> {"idle", "upgraded", "added", "prepped", "sending_init", "adding_wg", "done"}]
    chanState,      \* [Clients -> {"none", "open", "closed"}]
    chanLen,        \* [Clients -> 0..QueueCap]
    pumpsRunning,   \* [Clients -> 0..2] (reader + writer pump goroutines)

    \* Explicit fault latches (violate safety invariants when triggered)
    sendOnClosedPanic,  \* TRUE if c.send <- initial executed while chanState[c] = "closed"
    wgAddWaitRace,      \* TRUE if h.wg.Add(2) executed while closeAll is in waiting_wg or done
    leakedPumps         \* TRUE if pumps start after hub.closeAll() already completed

vars == <<
    ctxCanceled, serverPC, serveErr, loopPC,
    hubClosed, hubClients, hubWG, hubClosePC,
    handlerPC, chanState, chanLen, pumpsRunning,
    sendOnClosedPanic, wgAddWaitRace, leakedPumps
>>

TypeOK ==
    /\ ctxCanceled \in BOOLEAN
    /\ serverPC \in {"listening", "shutting_http", "closing_hub", "waiting_loop", "returned"}
    /\ serveErr \in BOOLEAN
    /\ loopPC \in {"running", "exited"}
    /\ hubClosed \in BOOLEAN
    /\ hubClients \subseteq Clients
    /\ hubWG \in 0..(2 * Cardinality(Clients))
    /\ hubClosePC \in {"idle", "waiting_wg", "done"}
    /\ handlerPC \in [Clients -> {"idle", "upgraded", "added", "prepped", "sending_init", "adding_wg", "done"}]
    /\ chanState \in [Clients -> {"none", "open", "closed"}]
    /\ chanLen \in [Clients -> 0..QueueCap]
    /\ pumpsRunning \in [Clients -> 0..2]
    /\ sendOnClosedPanic \in BOOLEAN
    /\ wgAddWaitRace \in BOOLEAN
    /\ leakedPumps \in BOOLEAN

Init ==
    /\ ctxCanceled = FALSE
    /\ serverPC = "listening"
    /\ serveErr = FALSE
    /\ loopPC = "running"
    /\ hubClosed = FALSE
    /\ hubClients = {}
    /\ hubWG = 0
    /\ hubClosePC = "idle"
    /\ handlerPC = [c \in Clients |-> "idle"]
    /\ chanState = [c \in Clients |-> "none"]
    /\ chanLen = [c \in Clients |-> 0]
    /\ pumpsRunning = [c \in Clients |-> 0]
    /\ sendOnClosedPanic = FALSE
    /\ wgAddWaitRace = FALSE
    /\ leakedPumps = FALSE

-----------------------------------------------------------------------------
\* External / OS / Serve events

\* SIGINT/SIGTERM cancels parent ctx and runCtx (cmd/main.go:376, 468)
SignalShutdown ==
    /\ ~ctxCanceled
    /\ ctxCanceled' = TRUE
    /\ UNCHANGED <<serverPC, serveErr, loopPC, hubClosed, hubClients, hubWG, hubClosePC,
                   handlerPC, chanState, chanLen, pumpsRunning,
                   sendOnClosedPanic, wgAddWaitRace, leakedPumps>>

\* httpServer.Serve(ln) fails with a non-ErrServerClosed error (output.go:651-653)
ServeFails ==
    /\ AllowServeErr
    /\ serverPC = "listening"
    /\ ~serveErr
    /\ serveErr' = TRUE
    /\ UNCHANGED <<ctxCanceled, serverPC, loopPC, hubClosed, hubClients, hubWG, hubClosePC,
                   handlerPC, chanState, chanLen, pumpsRunning,
                   sendOnClosedPanic, wgAddWaitRace, leakedPumps>>

-----------------------------------------------------------------------------
\* Server.Run() shutdown sequence (output.go:657-670)

\* select wakes on ctx.Done() OR errCh, then calls httpServer.Shutdown()
\* Note: hijacked /ws connections are NOT waited on by httpServer.Shutdown()!
ServerBeginShutdown ==
    /\ serverPC = "listening"
    /\ (ctxCanceled \/ serveErr)
    /\ serverPC' = "shutting_http"
    /\ UNCHANGED <<ctxCanceled, serveErr, loopPC, hubClosed, hubClients, hubWG, hubClosePC,
                   handlerPC, chanState, chanLen, pumpsRunning,
                   sendOnClosedPanic, wgAddWaitRace, leakedPumps>>

\* httpServer.Shutdown() finishes immediately for hijacked WS handlers
ServerFinishHTTPShutdown ==
    /\ serverPC = "shutting_http"
    /\ serverPC' = "closing_hub"
    /\ UNCHANGED <<ctxCanceled, serveErr, loopPC, hubClosed, hubClients, hubWG, hubClosePC,
                   handlerPC, chanState, chanLen, pumpsRunning,
                   sendOnClosedPanic, wgAddWaitRace, leakedPumps>>

\* hub.closeAll() phase 1: acquires h.mu, sets h.closed=TRUE, closes all c.send, releases h.mu (output.go:319-331)
HubCloseAllMarkClosed ==
    /\ serverPC = "closing_hub"
    /\ hubClosePC = "idle"
    /\ hubClosed' = TRUE
    /\ chanState' = [c \in Clients |-> IF c \in hubClients THEN "closed" ELSE chanState[c]]
    /\ hubClients' = {}
    /\ hubClosePC' = "waiting_wg"
    /\ UNCHANGED <<ctxCanceled, serverPC, serveErr, loopPC, hubWG,
                   handlerPC, chanLen, pumpsRunning,
                   sendOnClosedPanic, wgAddWaitRace, leakedPumps>>

\* hub.closeAll() phase 2: h.wg.Wait() returns when hubWG = 0 (output.go:336)
HubCloseAllWaitDone ==
    /\ serverPC = "closing_hub"
    /\ hubClosePC = "waiting_wg"
    /\ hubWG = 0
    /\ hubClosePC' = "done"
    /\ serverPC' = "waiting_loop"
    /\ UNCHANGED <<ctxCanceled, serveErr, loopPC, hubClosed, hubClients, hubWG,
                   handlerPC, chanState, chanLen, pumpsRunning,
                   sendOnClosedPanic, wgAddWaitRace, leakedPumps>>

\* loopWG.Wait() returns only after broadcastLoop exits (output.go:668)
\* Then cmd/main.go:511 calls cancelRun() if serveErr was returned
ServerFinishWaitLoop ==
    /\ serverPC = "waiting_loop"
    /\ loopPC = "exited"
    /\ serverPC' = "returned"
    /\ ctxCanceled' = IF serveErr THEN TRUE ELSE ctxCanceled
    /\ UNCHANGED <<serveErr, loopPC, hubClosed, hubClients, hubWG, hubClosePC,
                   handlerPC, chanState, chanLen, pumpsRunning,
                   sendOnClosedPanic, wgAddWaitRace, leakedPumps>>

-----------------------------------------------------------------------------
\* broadcastLoop() (output.go:408-427)

BroadcastLoopExit ==
    /\ loopPC = "running"
    /\ ctxCanceled
    /\ loopPC' = "exited"
    /\ UNCHANGED <<ctxCanceled, serverPC, serveErr, hubClosed, hubClients, hubWG, hubClosePC,
                   handlerPC, chanState, chanLen, pumpsRunning,
                   sendOnClosedPanic, wgAddWaitRace, leakedPumps>>

\* 1 Hz tick: hub.broadcast(msg) enqueues into open channels or drops & closes full ones (output.go:298-316)
BroadcastTick ==
    /\ loopPC = "running"
    /\ ~ctxCanceled
    /\ hubClients /= {}
    /\ LET full == {c \in hubClients : chanLen[c] = QueueCap}
           open == hubClients \ full
       IN /\ hubClients' = open
          /\ chanLen' = [c \in Clients |-> IF c \in open THEN chanLen[c] + 1 ELSE chanLen[c]]
          /\ chanState' = [c \in Clients |-> IF c \in full THEN "closed" ELSE chanState[c]]
    /\ UNCHANGED <<ctxCanceled, serverPC, serveErr, loopPC, hubClosed, hubWG, hubClosePC,
                   handlerPC, pumpsRunning,
                   sendOnClosedPanic, wgAddWaitRace, leakedPumps>>

-----------------------------------------------------------------------------
\* /ws HTTP handler & client pump lifecycle (output.go:510-526, 264-288, 339-391)

\* Step 1: upgrader.Upgrade(w, r, nil) hijacks connection while server is listening
WSUpgrade(c) ==
    /\ serverPC = "listening"
    /\ handlerPC[c] = "idle"
    /\ handlerPC' = [handlerPC EXCEPT ![c] = "upgraded"]
    /\ UNCHANGED <<ctxCanceled, serverPC, serveErr, loopPC, hubClosed, hubClients, hubWG, hubClosePC,
                   chanState, chanLen, pumpsRunning,
                   sendOnClosedPanic, wgAddWaitRace, leakedPumps>>

\* Step 2: client, ok := hub.add(conn) (output.go:264-278, 520)
WSHubAdd(c) ==
    /\ handlerPC[c] = "upgraded"
    /\ IF hubClosed
       THEN /\ handlerPC' = [handlerPC EXCEPT ![c] = "done"]
            /\ UNCHANGED <<hubClients, chanState, chanLen>>
       ELSE /\ hubClients' = hubClients \cup {c}
            /\ chanState' = [chanState EXCEPT ![c] = "open"]
            /\ chanLen' = [chanLen EXCEPT ![c] = 0]
            /\ handlerPC' = [handlerPC EXCEPT ![c] = "added"]
    /\ UNCHANGED <<ctxCanceled, serverPC, serveErr, loopPC, hubClosed, hubWG, hubClosePC,
                   pumpsRunning, sendOnClosedPanic, wgAddWaitRace, leakedPumps>>

\* Step 3: initial, _ := s.prepareSummaryMessage() (output.go:524, outside hub.mu!)
WSPrepareInit(c) ==
    /\ handlerPC[c] = "added"
    /\ handlerPC' = [handlerPC EXCEPT ![c] = "prepped"]
    /\ UNCHANGED <<ctxCanceled, serverPC, serveErr, loopPC, hubClosed, hubClients, hubWG, hubClosePC,
                   chanState, chanLen, pumpsRunning,
                   sendOnClosedPanic, wgAddWaitRace, leakedPumps>>

\* Step 4: runClientPumps sends initial on c.send (output.go:340-345)
\* BUG: if chanState[c] = "closed", Go panics with "send on closed channel"!
WSSendInitial(c) ==
    /\ handlerPC[c] = "prepped"
    /\ IF chanState[c] = "closed"
       THEN /\ sendOnClosedPanic' = TRUE
            /\ handlerPC' = [handlerPC EXCEPT ![c] = "done"]
            /\ UNCHANGED chanLen
       ELSE /\ IF chanLen[c] < QueueCap
               THEN chanLen' = [chanLen EXCEPT ![c] = @ + 1]
               ELSE UNCHANGED chanLen
            /\ handlerPC' = [handlerPC EXCEPT ![c] = "adding_wg"]
            /\ UNCHANGED sendOnClosedPanic
    /\ UNCHANGED <<ctxCanceled, serverPC, serveErr, loopPC, hubClosed, hubClients, hubWG, hubClosePC,
                   chanState, pumpsRunning, wgAddWaitRace, leakedPumps>>

\* Step 4b: alternate path where initial == nil (marshal error) skips send and goes straight to wg.Add(2)
WSSkipNilInitial(c) ==
    /\ handlerPC[c] = "prepped"
    /\ handlerPC' = [handlerPC EXCEPT ![c] = "adding_wg"]
    /\ UNCHANGED <<ctxCanceled, serverPC, serveErr, loopPC, hubClosed, hubClients, hubWG, hubClosePC,
                   chanState, chanLen, pumpsRunning,
                   sendOnClosedPanic, wgAddWaitRace, leakedPumps>>

\* Step 5: runClientPumps executes h.wg.Add(2) and spawns writer+reader pumps (output.go:347-390)
\* BUG: if hubClosePC \in {"waiting_wg", "done"}, this races with h.wg.Wait() / leaks pumps!
WSStartPumps(c) ==
    /\ handlerPC[c] = "adding_wg"
    /\ hubWG' = hubWG + 2
    /\ pumpsRunning' = [pumpsRunning EXCEPT ![c] = 2]
    /\ handlerPC' = [handlerPC EXCEPT ![c] = "done"]
    /\ wgAddWaitRace' = (wgAddWaitRace \/ (hubClosePC \in {"waiting_wg", "done"}))
    /\ leakedPumps' = (leakedPumps \/ (hubClosePC = "done"))
    /\ UNCHANGED <<ctxCanceled, serverPC, serveErr, loopPC, hubClosed, hubClients, hubClosePC,
                   chanState, chanLen, sendOnClosedPanic>>

\* Writer pump drains one message from c.send (output.go:357-366)
PumpDrainMsg(c) ==
    /\ pumpsRunning[c] > 0
    /\ chanLen[c] > 0
    /\ chanLen' = [chanLen EXCEPT ![c] = @ - 1]
    /\ UNCHANGED <<ctxCanceled, serverPC, serveErr, loopPC, hubClosed, hubClients, hubWG, hubClosePC,
                   handlerPC, chanState, pumpsRunning,
                   sendOnClosedPanic, wgAddWaitRace, leakedPumps>>

\* One pump goroutine exits, calls defer h.remove(c) and defer h.wg.Done() (output.go:350-351, 378-379)
PumpExit(c) ==
    /\ pumpsRunning[c] > 0
    /\ pumpsRunning' = [pumpsRunning EXCEPT ![c] = @ - 1]
    /\ hubWG' = hubWG - 1
    /\ IF c \in hubClients
       THEN /\ hubClients' = hubClients \ {c}
            /\ chanState' = [chanState EXCEPT ![c] = "closed"]
       ELSE UNCHANGED <<hubClients, chanState>>
    /\ UNCHANGED <<ctxCanceled, serverPC, serveErr, loopPC, hubClosed, hubClosePC,
                   handlerPC, chanLen, sendOnClosedPanic, wgAddWaitRace, leakedPumps>>

-----------------------------------------------------------------------------
Next ==
    \/ SignalShutdown
    \/ ServeFails
    \/ ServerBeginShutdown
    \/ ServerFinishHTTPShutdown
    \/ HubCloseAllMarkClosed
    \/ HubCloseAllWaitDone
    \/ ServerFinishWaitLoop
    \/ BroadcastLoopExit
    \/ BroadcastTick
    \/ \E c \in Clients :
        \/ WSUpgrade(c)
        \/ WSHubAdd(c)
        \/ WSPrepareInit(c)
        \/ WSSendInitial(c)
        \/ WSSkipNilInitial(c)
        \/ WSStartPumps(c)
        \/ PumpDrainMsg(c)
        \/ PumpExit(c)

\* Fairness: internal server/pump progress steps eventually execute if continuously enabled
Fairness ==
    /\ WF_vars(ServerBeginShutdown)
    /\ WF_vars(ServerFinishHTTPShutdown)
    /\ WF_vars(HubCloseAllMarkClosed)
    /\ WF_vars(HubCloseAllWaitDone)
    /\ WF_vars(ServerFinishWaitLoop)
    /\ WF_vars(BroadcastLoopExit)
    /\ \A c \in Clients :
        /\ WF_vars(WSHubAdd(c))
        /\ WF_vars(WSPrepareInit(c))
        /\ WF_vars(WSSendInitial(c))
        /\ WF_vars(WSStartPumps(c))
        /\ WF_vars(PumpExit(c))

Spec == Init /\ [][Next]_vars /\ Fairness

-----------------------------------------------------------------------------
\* Safety Invariants
InvNoSendOnClosedChannel == ~sendOnClosedPanic
InvNoWaitGroupAddWaitRace == ~wgAddWaitRace
InvNoLeakedPumps == ~leakedPumps

\* Combined safety invariant
SafetyOK ==
    /\ TypeOK
    /\ InvNoSendOnClosedChannel
    /\ InvNoWaitGroupAddWaitRace
    /\ InvNoLeakedPumps

\* Liveness: If Serve() fails OR ctx is canceled, Server.Run() must eventually return!
\* VIOLATED when ServeFails occurs without SignalShutdown (circular deadlock on loopWG.Wait()).
PropShutdownTerminates ==
    (serveErr \/ ctxCanceled) ~> (serverPC = "returned")

=============================================================================
