----------------------- MODULE FrontendUIStateMachines -----------------------
(*
 * Formal TLA+ model of the Frontend React/DOM implicit state machines:
 *   1. ConnectionDetail top-layer <dialog> & closeDialogSmoothly()
 *      (web/src/components/connections/connection-detail.tsx:73-143,
 *       web/src/lib/top-layer.ts:32-52)
 *   2. ConnectionsView search debounce, pagination bounds & useConnections loading
 *      (web/src/components/connections/connections-view.tsx:44-168, 270-275,
 *       web/src/hooks/use-connections.ts:51-106)
 *   3. Color-scheme toggle with blocked localStorage
 *      (web/src/lib/theme.ts:16-69)
 *
 * Bugs modeled & discoverable by TLC:
 *   1. Reopen-during-exit-animation kills new dialog (Firefox/Safari where
 *      supportsTopLayerExit() = FALSE): closeDialogSmoothly sets data-closing=""
 *      and awaits animations while dialog.open stays TRUE. Selecting Connection B
 *      runs useEffect([connection]) which checks (connection && !dialog.open) ->
 *      FALSE! It fails to remove data-closing, so closeDialogSmoothly finishes,
 *      calls dialog.close(), fires onOpenChange(false), and closes Connection B!
 *   2. Out-of-bounds pagination stuck empty ("Page 2 of 1"): when backend total
 *      shrinks below pageIndex * pageSize, ConnectionsView never clamps pageIndex.
 *   3. Spurious search debounce page reset: useEffect([searchInput]) runs on mount
 *      and reset, scheduling a 300ms timer that calls setPageIndex(0) even when
 *      searchInput == debouncedSearch, snapping a user who paginated back to page 0.
 *   4. Stuck loading=TRUE in useConnections when enabled transitions true -> false
 *      mid-fetch (cleanup sets active=false so finally skips setLoading(false)).
 *   5. Color-scheme toggle lockup when localStorage throws: toggleColorScheme()
 *      reads currentStored = null every time, so the 1st toggle flips away from
 *      system preference, and every subsequent toggle computes the same target
 *      and can NEVER toggle back!
 *)
EXTENDS Naturals

CONSTANTS
    SupportsNativeExit, \* FALSE models Firefox/Safari fallback path
    StorageBlocked      \* TRUE models private browsing / blocked localStorage

VARIABLES
    \* --- Subsystem A: ConnectionDetail <dialog> state machine ---
    selectedConn,       \* "none" | "connA" | "connB"
    dialogOpen,         \* dialog.open DOM property
    dataClosing,        \* dialog.hasAttribute("data-closing")
    animInFlight,       \* pending Promise.race([animations, 600ms]) in closeDialogSmoothly
    reopenedKilled,     \* Fault latch: user selected connB while closing, and close() killed connB!

    \* --- Subsystem B: ConnectionsView pagination / debounce / useConnections ---
    searchInput,        \* "empty" | "q1"
    debouncedSearch,    \* "empty" | "q1"
    debounceTimer,      \* BOOLEAN: 300ms setTimeout scheduled
    pageIndex,          \* 0..2
    totalPages,         \* 1..3 (derived from backend total)
    ucEnabled,          \* useConnections(filters, enabled)
    ucLoading,          \* useConnections `loading` state
    ucFetchInFlight,    \* active fetch() call
    spuriousPageReset,  \* Fault latch: debounce timer reset pageIndex when search hadn't changed!

    \* --- Subsystem C: theme.ts color-scheme toggle ---
    systemPref,         \* "dark" | "light"
    storedOverride,     \* "none" | "dark" | "light"
    renderedTheme,      \* "dark" | "light"
    toggleNoOp          \* Fault latch: user clicked toggle button and renderedTheme did NOT change!

vars == <<
    selectedConn, dialogOpen, dataClosing, animInFlight, reopenedKilled,
    searchInput, debouncedSearch, debounceTimer, pageIndex, totalPages,
    ucEnabled, ucLoading, ucFetchInFlight, spuriousPageReset,
    systemPref, storedOverride, renderedTheme, toggleNoOp
>>

TypeOK ==
    /\ selectedConn \in {"none", "connA", "connB"}
    /\ dialogOpen \in BOOLEAN
    /\ dataClosing \in BOOLEAN
    /\ animInFlight \in BOOLEAN
    /\ reopenedKilled \in BOOLEAN
    /\ searchInput \in {"empty", "q1"}
    /\ debouncedSearch \in {"empty", "q1"}
    /\ debounceTimer \in BOOLEAN
    /\ pageIndex \in 0..2
    /\ totalPages \in 1..3
    /\ ucEnabled \in BOOLEAN
    /\ ucLoading \in BOOLEAN
    /\ ucFetchInFlight \in BOOLEAN
    /\ spuriousPageReset \in BOOLEAN
    /\ systemPref \in {"dark", "light"}
    /\ storedOverride \in {"none", "dark", "light"}
    /\ renderedTheme \in {"dark", "light"}
    /\ toggleNoOp \in BOOLEAN

Init ==
    \* Dialog initially closed
    /\ selectedConn = "none"
    /\ dialogOpen = FALSE
    /\ dataClosing = FALSE
    /\ animInFlight = FALSE
    /\ reopenedKilled = FALSE
    \* ConnectionsView mounts with empty search, page 0, 3 pages available;
    \* NOTE: useEffect([searchInput]) ALWAYS schedules debounceTimer = TRUE on mount!
    /\ searchInput = "empty"
    /\ debouncedSearch = "empty"
    /\ debounceTimer = TRUE
    /\ pageIndex = 0
    /\ totalPages = 3
    /\ ucEnabled = TRUE
    /\ ucLoading = TRUE
    /\ ucFetchInFlight = TRUE
    /\ spuriousPageReset = FALSE
    \* Theme starts matching system preference ("dark") with no stored override
    /\ systemPref = "dark"
    /\ storedOverride = "none"
    /\ renderedTheme = "dark"
    /\ toggleNoOp = FALSE

-----------------------------------------------------------------------------
\* Subsystem A: ConnectionDetail <dialog> + closeDialogSmoothly()

\* User selects Connection A (or B) -> setSelectedSnapshot(c) + useEffect([connection])
\* connection-detail.tsx:90-91: only calls showModal() when !dialog.open; NEVER removes data-closing!
DialogSelect(c) ==
    /\ c \in {"connA", "connB"}
    /\ selectedConn /= c
    /\ selectedConn' = c
    /\ dialogOpen' = TRUE  \* If already open (during exit anim!), remains TRUE, dataClosing UNCHANGED!
    /\ UNCHANGED <<dataClosing, animInFlight, reopenedKilled,
                   searchInput, debouncedSearch, debounceTimer, pageIndex, totalPages,
                   ucEnabled, ucLoading, ucFetchInFlight, spuriousPageReset,
                   systemPref, storedOverride, renderedTheme, toggleNoOp>>

\* User clicks Close or parent clears selection -> calls closeDialogSmoothly(dialog)
\* top-layer.ts:32-52
DialogBeginClose ==
    /\ dialogOpen
    /\ ~animInFlight
    /\ IF SupportsNativeExit
       THEN \* Native top-layer exit: immediately closes and fires close -> onOpenChange(false)
            /\ dialogOpen' = FALSE
            /\ selectedConn' = "none"
            /\ UNCHANGED <<dataClosing, animInFlight>>
       ELSE \* Firefox/Safari fallback: sets data-closing="" and awaits animation (dialog.open stays TRUE!)
            /\ dataClosing' = TRUE
            /\ animInFlight' = TRUE
            /\ selectedConn' = "none"
            /\ UNCHANGED dialogOpen
    /\ UNCHANGED <<reopenedKilled,
                   searchInput, debouncedSearch, debounceTimer, pageIndex, totalPages,
                   ucEnabled, ucLoading, ucFetchInFlight, spuriousPageReset,
                   systemPref, storedOverride, renderedTheme, toggleNoOp>>

\* closeDialogSmoothly() animation finishes -> checks data-closing, calls dialog.close() ->
\* fires native 'close' event -> onOpenChange(false) sets selectedConn = "none"!
\* BUG: if user selected connB while animInFlight, dataClosing is STILL TRUE, so connB is killed!
DialogCloseAnimFinish ==
    /\ animInFlight
    /\ animInFlight' = FALSE
    /\ IF dataClosing
       THEN /\ dataClosing' = FALSE
            /\ dialogOpen' = FALSE
            /\ reopenedKilled' = (reopenedKilled \/ (selectedConn /= "none"))
            /\ selectedConn' = "none"
       ELSE UNCHANGED <<dataClosing, dialogOpen, selectedConn, reopenedKilled>>
    /\ UNCHANGED <<searchInput, debouncedSearch, debounceTimer, pageIndex, totalPages,
                   ucEnabled, ucLoading, ucFetchInFlight, spuriousPageReset,
                   systemPref, storedOverride, renderedTheme, toggleNoOp>>

-----------------------------------------------------------------------------
\* Subsystem B: ConnectionsView pagination, search debounce & useConnections

\* User clicks Next Page (connections-view.tsx:273-275)
UserNextPage ==
    /\ pageIndex + 1 < totalPages
    /\ pageIndex' = pageIndex + 1
    /\ UNCHANGED <<selectedConn, dialogOpen, dataClosing, animInFlight, reopenedKilled,
                   searchInput, debouncedSearch, debounceTimer, totalPages,
                   ucEnabled, ucLoading, ucFetchInFlight, spuriousPageReset,
                   systemPref, storedOverride, renderedTheme, toggleNoOp>>

\* 300ms search debounce timer fires (connections-view.tsx:72-75):
\* Unconditionally sets debouncedSearch = searchInput AND pageIndex = 0!
DebounceTimerFire ==
    /\ debounceTimer
    /\ spuriousPageReset' = (spuriousPageReset \/ (searchInput = debouncedSearch /\ pageIndex > 0))
    /\ debouncedSearch' = searchInput
    /\ pageIndex' = 0
    /\ debounceTimer' = FALSE
    /\ UNCHANGED <<selectedConn, dialogOpen, dataClosing, animInFlight, reopenedKilled,
                   searchInput, totalPages, ucEnabled, ucLoading, ucFetchInFlight,
                   systemPref, storedOverride, renderedTheme, toggleNoOp>>

\* Backend connection count shrinks (TTL expiry / eviction) -> totalPages decreases,
\* while ConnectionsView NEVER clamps pageIndex! (connections-view.tsx:166-167)
BackendTotalShrinks ==
    /\ totalPages > 1
    /\ totalPages' = totalPages - 1
    /\ UNCHANGED <<selectedConn, dialogOpen, dataClosing, animInFlight, reopenedKilled,
                   searchInput, debouncedSearch, debounceTimer, pageIndex,
                   ucEnabled, ucLoading, ucFetchInFlight, spuriousPageReset,
                   systemPref, storedOverride, renderedTheme, toggleNoOp>>

\* useConnections fetch completes normally (use-connections.ts:80-91)
UCFetchComplete ==
    /\ ucEnabled
    /\ ucFetchInFlight
    /\ ucFetchInFlight' = FALSE
    /\ ucLoading' = FALSE
    /\ UNCHANGED <<selectedConn, dialogOpen, dataClosing, animInFlight, reopenedKilled,
                   searchInput, debouncedSearch, debounceTimer, pageIndex, totalPages,
                   ucEnabled, spuriousPageReset,
                   systemPref, storedOverride, renderedTheme, toggleNoOp>>

\* useConnections enabled flips true -> false mid-fetch (use-connections.ts:60-62, 88-90, 97-102):
\* Effect cleanup sets active=false and aborts; finally checks (active && ...) -> skips setLoading(false)!
UCDisable ==
    /\ ucEnabled
    /\ ucEnabled' = FALSE
    /\ ucFetchInFlight' = FALSE
    \* BUG: ucLoading is NOT reset to FALSE!
    /\ UNCHANGED <<selectedConn, dialogOpen, dataClosing, animInFlight, reopenedKilled,
                   searchInput, debouncedSearch, debounceTimer, pageIndex, totalPages,
                   ucLoading, spuriousPageReset,
                   systemPref, storedOverride, renderedTheme, toggleNoOp>>

-----------------------------------------------------------------------------
\* Subsystem C: theme.ts toggleColorScheme() (web/src/lib/theme.ts:44-69)

\* User clicks theme toggle button:
\*   currentStored = readStoredOverride() (always "none" if StorageBlocked!)
\*   rendered = currentStored ?? systemPref
\*   target = opposite(rendered)
\*   if target == systemPref -> removeItem, apply(none)
\*   else -> setItem (ignored if StorageBlocked!), apply(target)
ThemeToggleClick ==
    /\ LET readStored == IF StorageBlocked THEN "none" ELSE storedOverride
           assumedRendered == IF readStored /= "none" THEN readStored ELSE systemPref
           target == IF assumedRendered = "dark" THEN "light" ELSE "dark"
           nextStored == IF StorageBlocked THEN "none"
                         ELSE IF target = systemPref THEN "none"
                         ELSE target
           nextRendered == IF target = systemPref THEN systemPref ELSE target
       IN /\ storedOverride' = nextStored
          /\ renderedTheme' = nextRendered
          /\ toggleNoOp' = (toggleNoOp \/ (nextRendered = renderedTheme))
    /\ UNCHANGED <<selectedConn, dialogOpen, dataClosing, animInFlight, reopenedKilled,
                   searchInput, debouncedSearch, debounceTimer, pageIndex, totalPages,
                   ucEnabled, ucLoading, ucFetchInFlight, spuriousPageReset,
                   systemPref>>

-----------------------------------------------------------------------------
Next ==
    \/ \E c \in {"connA", "connB"} : DialogSelect(c)
    \/ DialogBeginClose
    \/ DialogCloseAnimFinish
    \/ UserNextPage
    \/ DebounceTimerFire
    \/ BackendTotalShrinks
    \/ UCFetchComplete
    \/ UCDisable
    \/ ThemeToggleClick

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* Safety Invariants

\* INV 1: Reopening dialog with connB while connA is exiting must NOT kill connB
InvReopenedDialogStaysOpen == ~reopenedKilled

\* INV 2: Active pageIndex must always stay within [0, totalPages - 1]
InvPageIndexInBounds == pageIndex < totalPages

\* INV 3: Search debounce must never reset pageIndex when search term did not change
InvNoSpuriousPageReset == ~spuriousPageReset

\* INV 4: Disabled useConnections hook must never remain stuck in loading=TRUE
InvDisabledNotStuckLoading == (~ucEnabled) => ~ucLoading

\* INV 5: Clicking the color-scheme toggle must ALWAYS flip the rendered theme
InvThemeAlwaysToggles == ~toggleNoOp

=============================================================================
