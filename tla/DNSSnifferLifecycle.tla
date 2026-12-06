------------------------- MODULE DNSSnifferLifecycle -------------------------
(*
 * Formal TLA+ model of:
 *   1. DNSSniffer raw socket FD & BPF lifecycle (go-loader/pkg/resolver/dns_sniffer.go:109-277)
 *   2. Resolver.StartDNSSniffer() vs Resolver.Close() race (go-loader/pkg/resolver/resolver.go:273-308)
 *   3. lazyCompressedResponseWriter HTTP status/body state machine (go-loader/pkg/output/output.go:145-223)
 *
 * Bugs modeled & discoverable by TLC:
 *   1. FD Reuse Race & Potential Stop() Deadlock (dns_sniffer.go:196-277):
 *      Stop() calls closeResources() -> syscall.Close(fd) BEFORE waiting for <-done!
 *      Between run() checking s.isStopped() (line 197) and calling syscall.Recvfrom(fd)
 *      (line 202), Stop() closes fd, returning that integer FD to the OS pool. Another
 *      subsystem (HTTP/Docker/SQLite) opens a new socket receiving the SAME fd number.
 *      run() then calls syscall.Recvfrom(fd) on the UNRELATED socket, stealing bytes
 *      or blocking forever (deadlocking Stop() on <-done if foreign fd has no RCVTIMEO)!
 *   2. Resolver.StartDNSSniffer() vs Resolver.Close() race (resolver.go:273-308):
 *      Resolver has no `closed` guard in StartDNSSniffer(). If Close() runs while
 *      StartDNSSniffer() is creating/starting the sniffer (before acquiring snifferMu),
 *      Close() sees r.sniffer == nil and returns, after which StartDNSSniffer() installs
 *      a live sniffer with a caller-supplied context -> permanent goroutine & FD leak!
 *   3. lazyCompressedResponseWriter 1xx Informational Status Corruption (output.go:160-209):
 *      WriteHeader(100/103) sets wroteHeader=TRUE and statusCode=100; subsequent final
 *      WriteHeader(200) is silently dropped and Write(body) returns http.ErrBodyNotAllowed!
 *)
EXTENDS Naturals

VARIABLES
    \* --- Subsystem A: DNSSniffer FD & goroutine lifecycle ---
    fdOwner,        \* "free" | "sniffer" | "foreign_socket"
    snifferStopped, \* s.stopped
    runPC,          \* "not_started" | "loop_top" | "checked_not_stopped" | "in_recvfrom" | "exited"
    stopPC,         \* "idle" | "closed_resources" | "waiting_done" | "done"
    foreignFDRead,  \* Fault latch: run() called Recvfrom on foreign_socket or free fd!
    stopDeadlocked, \* Fault latch: run() blocked on foreign_socket with no RCVTIMEO while Stop waits!

    \* --- Subsystem B: Resolver.StartDNSSniffer vs Resolver.Close ---
    resClosed,      \* TRUE once Resolver.Close() completed
    resSnifferSlot, \* "none" | "running"
    startPC,        \* "idle" | "sniffer_started" | "installed"
    closePC,        \* "idle" | "stopped_sniffer" | "returned"
    leakedSniffer,  \* Fault latch: sniffer running after Resolver.Close() returned!

    \* --- Subsystem C: lazyCompressedResponseWriter (output.go:145-223) ---
    cwWroteHeader,  \* w.wroteHeader
    cwStatus,       \* 0 | 100 | 200 | 304
    cwWriterOpen,   \* BOOLEAN (w.writer /= nil)
    cwContentEnc,   \* BOOLEAN (Content-Encoding header set)
    cwErrorOn200    \* Fault latch: 1xx -> 200 -> Write(body) failed with ErrBodyNotAllowed!

vars == <<
    fdOwner, snifferStopped, runPC, stopPC, foreignFDRead, stopDeadlocked,
    resClosed, resSnifferSlot, startPC, closePC, leakedSniffer,
    cwWroteHeader, cwStatus, cwWriterOpen, cwContentEnc, cwErrorOn200
>>

TypeOK ==
    /\ fdOwner \in {"free", "sniffer", "foreign_socket"}
    /\ snifferStopped \in BOOLEAN
    /\ runPC \in {"not_started", "loop_top", "checked_not_stopped", "in_recvfrom", "exited"}
    /\ stopPC \in {"idle", "closed_resources", "waiting_done", "done"}
    /\ foreignFDRead \in BOOLEAN
    /\ stopDeadlocked \in BOOLEAN
    /\ resClosed \in BOOLEAN
    /\ resSnifferSlot \in {"none", "running"}
    /\ startPC \in {"idle", "sniffer_started", "installed"}
    /\ closePC \in {"idle", "stopped_sniffer", "returned"}
    /\ leakedSniffer \in BOOLEAN
    /\ cwWroteHeader \in BOOLEAN
    /\ cwStatus \in {0, 100, 200, 304}
    /\ cwWriterOpen \in BOOLEAN
    /\ cwContentEnc \in BOOLEAN
    /\ cwErrorOn200 \in BOOLEAN

Init ==
    \* Start with DNSSniffer just started on fd owned by "sniffer"
    /\ fdOwner = "sniffer"
    /\ snifferStopped = FALSE
    /\ runPC = "loop_top"
    /\ stopPC = "idle"
    /\ foreignFDRead = FALSE
    /\ stopDeadlocked = FALSE
    \* Resolver initially open with no sniffer yet
    /\ resClosed = FALSE
    /\ resSnifferSlot = "none"
    /\ startPC = "idle"
    /\ closePC = "idle"
    /\ leakedSniffer = FALSE
    \* Fresh lazyCompressedResponseWriter
    /\ cwWroteHeader = FALSE
    /\ cwStatus = 0
    /\ cwWriterOpen = FALSE
    /\ cwContentEnc = FALSE
    /\ cwErrorOn200 = FALSE

-----------------------------------------------------------------------------
\* Subsystem A: DNSSniffer.run() vs DNSSniffer.Stop() + OS FD reuse

\* run() line 197: checks ctx.Err() == nil && !s.isStopped()
RunCheckStopped ==
    /\ runPC = "loop_top"
    /\ IF snifferStopped
       THEN runPC' = "exited"
       ELSE runPC' = "checked_not_stopped"
    /\ UNCHANGED <<fdOwner, snifferStopped, stopPC, foreignFDRead, stopDeadlocked,
                   resClosed, resSnifferSlot, startPC, closePC, leakedSniffer,
                   cwWroteHeader, cwStatus, cwWriterOpen, cwContentEnc, cwErrorOn200>>

\* run() line 202: executes syscall.Recvfrom(fd, buf, 0)
\* BUG: if Stop() already closed fd and OS reassigned fd to foreign_socket, Recvfrom reads foreign FD!
RunCallRecvfrom ==
    /\ runPC = "checked_not_stopped"
    /\ IF fdOwner = "sniffer"
       THEN /\ runPC' = "in_recvfrom"
            /\ UNCHANGED <<foreignFDRead, stopDeadlocked>>
       ELSE IF fdOwner = "foreign_socket"
            THEN \* Steals data or blocks forever (foreign socket has no SO_RCVTIMEO!)
                 /\ foreignFDRead' = TRUE
                 /\ stopDeadlocked' = (stopPC \in {"closed_resources", "waiting_done"})
                 /\ runPC' = "in_recvfrom"
            ELSE \* fdOwner = "free" -> EBADF -> exits cleanly
                 /\ foreignFDRead' = TRUE
                 /\ runPC' = "exited"
                 /\ UNCHANGED stopDeadlocked
    /\ UNCHANGED <<fdOwner, snifferStopped, stopPC,
                   resClosed, resSnifferSlot, startPC, closePC, leakedSniffer,
                   cwWroteHeader, cwStatus, cwWriterOpen, cwContentEnc, cwErrorOn200>>

\* Recvfrom on sniffer socket times out (1s SO_RCVTIMEO -> EAGAIN) and loops
RunRecvfromReturn ==
    /\ runPC = "in_recvfrom"
    /\ ~stopDeadlocked
    /\ runPC' = "loop_top"
    /\ UNCHANGED <<fdOwner, snifferStopped, stopPC, foreignFDRead, stopDeadlocked,
                   resClosed, resSnifferSlot, startPC, closePC, leakedSniffer,
                   cwWroteHeader, cwStatus, cwWriterOpen, cwContentEnc, cwErrorOn200>>

\* Stop() lines 272: calls closeResources() -> sets stopped=TRUE and syscall.Close(fd) BEFORE <-done!
StopCloseResources ==
    /\ stopPC = "idle"
    /\ snifferStopped' = TRUE
    /\ fdOwner' = IF fdOwner = "sniffer" THEN "free" ELSE fdOwner
    /\ stopPC' = "waiting_done"
    /\ UNCHANGED <<runPC, foreignFDRead, stopDeadlocked,
                   resClosed, resSnifferSlot, startPC, closePC, leakedSniffer,
                   cwWroteHeader, cwStatus, cwWriterOpen, cwContentEnc, cwErrorOn200>>

\* Stop() line 275: <-done completes once run() exits
StopWaitDone ==
    /\ stopPC = "waiting_done"
    /\ runPC = "exited"
    /\ stopPC' = "done"
    /\ UNCHANGED <<fdOwner, snifferStopped, runPC, foreignFDRead, stopDeadlocked,
                   resClosed, resSnifferSlot, startPC, closePC, leakedSniffer,
                   cwWroteHeader, cwStatus, cwWriterOpen, cwContentEnc, cwErrorOn200>>

\* Another goroutine (HTTP/Docker/SQLite) opens a new socket, reusing the freed OS fd number!
OtherOpenSocket ==
    /\ fdOwner = "free"
    /\ fdOwner' = "foreign_socket"
    /\ UNCHANGED <<snifferStopped, runPC, stopPC, foreignFDRead, stopDeadlocked,
                   resClosed, resSnifferSlot, startPC, closePC, leakedSniffer,
                   cwWroteHeader, cwStatus, cwWriterOpen, cwContentEnc, cwErrorOn200>>

-----------------------------------------------------------------------------
\* Subsystem B: Resolver.StartDNSSniffer() vs Resolver.Close() (resolver.go:273-308)

\* StartDNSSniffer lines 274-277: creates & starts sniffer BEFORE acquiring r.snifferMu
ResolverStartBegin ==
    /\ startPC = "idle"
    /\ startPC' = "sniffer_started"
    /\ UNCHANGED <<fdOwner, snifferStopped, runPC, stopPC, foreignFDRead, stopDeadlocked,
                   resClosed, resSnifferSlot, closePC, leakedSniffer,
                   cwWroteHeader, cwStatus, cwWriterOpen, cwContentEnc, cwErrorOn200>>

\* StartDNSSniffer lines 279-282: acquires snifferMu, installs sniffer (no r.closed check!)
ResolverStartInstall ==
    /\ startPC = "sniffer_started"
    /\ resSnifferSlot' = "running"
    /\ startPC' = "installed"
    /\ leakedSniffer' = (leakedSniffer \/ resClosed)
    /\ UNCHANGED <<fdOwner, snifferStopped, runPC, stopPC, foreignFDRead, stopDeadlocked,
                   resClosed, closePC,
                   cwWroteHeader, cwStatus, cwWriterOpen, cwContentEnc, cwErrorOn200>>

\* Resolver.Close() line 303: StopDNSSniffer() reads and clears r.sniffer under snifferMu
ResolverCloseStopSniffer ==
    /\ closePC = "idle"
    /\ resSnifferSlot' = "none"
    /\ closePC' = "stopped_sniffer"
    /\ UNCHANGED <<fdOwner, snifferStopped, runPC, stopPC, foreignFDRead, stopDeadlocked,
                   resClosed, startPC, leakedSniffer,
                   cwWroteHeader, cwStatus, cwWriterOpen, cwContentEnc, cwErrorOn200>>

\* Resolver.Close() lines 304-308: cancels worker ctx, wg.Wait(), returns
ResolverCloseFinish ==
    /\ closePC = "stopped_sniffer"
    /\ resClosed' = TRUE
    /\ closePC' = "returned"
    /\ UNCHANGED <<fdOwner, snifferStopped, runPC, stopPC, foreignFDRead, stopDeadlocked,
                   resSnifferSlot, startPC, leakedSniffer,
                   cwWroteHeader, cwStatus, cwWriterOpen, cwContentEnc, cwErrorOn200>>

-----------------------------------------------------------------------------
\* Subsystem C: lazyCompressedResponseWriter (output.go:160-223)

\* Handler writes 1xx informational header (e.g. 103 Early Hints / 100 Continue)
CWWriteHeader100 ==
    /\ ~cwWroteHeader
    /\ cwStatus' = 100
    /\ cwWroteHeader' = TRUE
    /\ UNCHANGED <<fdOwner, snifferStopped, runPC, stopPC, foreignFDRead, stopDeadlocked,
                   resClosed, resSnifferSlot, startPC, closePC, leakedSniffer,
                   cwWriterOpen, cwContentEnc, cwErrorOn200>>

\* Handler writes 304 Not Modified
CWWriteHeader304 ==
    /\ ~cwWroteHeader
    /\ cwStatus' = 304
    /\ cwWroteHeader' = TRUE
    /\ UNCHANGED <<fdOwner, snifferStopped, runPC, stopPC, foreignFDRead, stopDeadlocked,
                   resClosed, resSnifferSlot, startPC, closePC, leakedSniffer,
                   cwWriterOpen, cwContentEnc, cwErrorOn200>>

\* Handler writes final 200 OK followed by body Write(b)
\* BUG: if 100 was already written, WriteHeader(200) is ignored and Write(b) returns ErrBodyNotAllowed!
CWWrite200Body ==
    /\ cwStatus \in {0, 100}
    /\ IF cwWroteHeader /\ cwStatus = 100
       THEN /\ cwErrorOn200' = TRUE
            /\ UNCHANGED <<cwWroteHeader, cwStatus, cwWriterOpen, cwContentEnc>>
       ELSE /\ cwWroteHeader' = TRUE
            /\ cwStatus' = 200
            /\ cwWriterOpen' = TRUE
            /\ cwContentEnc' = TRUE
            /\ UNCHANGED cwErrorOn200
    /\ UNCHANGED <<fdOwner, snifferStopped, runPC, stopPC, foreignFDRead, stopDeadlocked,
                   resClosed, resSnifferSlot, startPC, closePC, leakedSniffer>>

-----------------------------------------------------------------------------
Next ==
    \/ RunCheckStopped
    \/ RunCallRecvfrom
    \/ RunRecvfromReturn
    \/ StopCloseResources
    \/ StopWaitDone
    \/ OtherOpenSocket
    \/ ResolverStartBegin
    \/ ResolverStartInstall
    \/ ResolverCloseStopSniffer
    \/ ResolverCloseFinish
    \/ CWWriteHeader100
    \/ CWWriteHeader304
    \/ CWWrite200Body

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* Safety Invariants

\* INV 1: DNSSniffer never calls Recvfrom on a closed or reused foreign FD
InvNoForeignFDRead == ~foreignFDRead

\* INV 2: DNSSniffer.Stop() never deadlocks waiting for a run() blocked on a foreign FD
InvNoStopDeadlock == ~stopDeadlocked

\* INV 3: No sniffer can remain running after Resolver.Close() returns
InvNoLeakedSnifferAfterClose == ~leakedSniffer

\* INV 4: 304 responses NEVER set Content-Encoding (verifies existing critical invariant #5!)
InvNo304Compression == (cwStatus = 304) => ~cwContentEnc

\* INV 5: 1xx informational header followed by 200 OK + body must succeed per net/http contract
Inv1xxThen200BodyAllowed == ~cwErrorOn200

=============================================================================
