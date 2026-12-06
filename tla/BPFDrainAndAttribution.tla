------------------------ MODULE BPFDrainAndAttribution ------------------------
(*
 * Formal TLA+ model of:
 *   1. eBPF per-CPU LRU hash map updates (probe/cgroup_tracker.bpf.c:238-259)
 *   2. Userspace two-pass mapDrainer (go-loader/cmd/main.go:173-305)
 *   3. Docker container discovery cache & async refresh (containermeta.go:210-457)
 *   4. Interface resolution & key mutation (go-loader/cmd/main.go:117-159, 248-272)
 *
 * Bugs modeled & discoverable by TLC:
 *   1. Non-atomic GetValue + DeleteKey fallback packet loss (cmd/main.go:210-224):
 *      Linux BPF_MAP_TYPE_LRU_PERCPU_HASH does not implement single-key
 *      BPF_MAP_LOOKUP_AND_DELETE_ELEM; mapDrainer latches useFallbackDelete=TRUE
 *      on the first key, losing every packet arriving between GetValue and DeleteKey.
 *   2. Per-CPU BPF_NOEXIST retry-lookup packet drop (cgroup_tracker.bpf.c:239-258):
 *      CPU1 misses lookup -> CPU2 creates entry -> CPU1's BPF_NOEXIST fails ->
 *      userspace deletes entry -> CPU1's retry lookup returns NULL -> packet dropped.
 *   3. Host-bridge ifindex collision & permanent split flow key (cmd/main.go:122-158,
 *      254-271 + containermeta.go:319-327, 451): When container metadata is cold (new
 *      container), transiently dropped (inspect error), or evicted (stopping container),
 *      ResolveContainer(cg) returns nil -> ifaceResolver.Resolve(rawIf=4, nil) falls
 *      into the HOST branch and maps container-local ifindex 4 to host bridge br0 (if=4)!
 *      Once Docker refresh populates the container, subsequent packets resolve to host
 *      veth (if=43) and SetIfIndexInKey() mutates the key -> permanently splitting one
 *      logical flow into TWO entries (ghost Host/br0 + real Container/veth43)!
 *   4. Docker daemon failure retry storm (containermeta.go:211-230, 454):
 *      lastRefresh is only updated on refresh success, so when Docker fails fast,
 *      TriggerRefreshAsync fires unbounded back-to-back refresh attempts with zero backoff.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    CPUs,               \* Kernel CPUs, e.g. {cpu1, cpu2}
    MaxPkts,            \* Bound on packets generated for finite state space (e.g. 3)
    LookupDeleteWorks   \* FALSE on Linux for BPF_MAP_TYPE_LRU_PERCPU_HASH (forces fallback)

\* Concrete interface indices modeling the exact collision from cmd/main_test.go:
\* Container's internal eth0/wg0 has rawIfIndex = 4; Host bridge br-xxx ALSO has ifindex = 4;
\* Container's host veth peer has ifindex = 43.
CONTAINER_RAW_IF == 4
HOST_BRIDGE_IF   == 4
HOST_VETH_IF     == 43

VARIABLES
    \* --- Kernel BPF per-CPU LRU hash map (for 1 logical container flow) ---
    mapExists,          \* BOOLEAN: whether key exists in BPF map
    mapPerCPU,          \* [CPUs -> 0..MaxPkts]
    cpuPC,              \* [CPUs -> {"idle", "missed_lookup", "noexist_failed"}]
    totalPktsSent,      \* Ghost: packets observed by cgroup_skb hook

    \* --- Userspace mapDrainer state (cmd/main.go:173-299) ---
    useFallbackDelete,  \* d.useFallbackDelete
    drainPC,            \* "idle" | "collected" | "got_value" | "deleted_key"
    drainedPkts,        \* 0..MaxPkts captured by GetValue / GetValueAndDeleteKey

    \* --- Container & containermeta cache state (containermeta.go) ---
    containerAlive,     \* BOOLEAN: container running in Docker
    dockerHealthy,      \* BOOLEAN: Docker API reachable
    cacheKnown,         \* BOOLEAN: cgroupID present in containermeta.byCgroupID
    refreshInFlight,    \* BOOLEAN: r.refreshMu held by async refresh
    refreshStale,       \* BOOLEAN: time.Since(r.lastRefresh) >= minInterval
    failedRefreshes,    \* 0..3 count of consecutive unthrottled failed async refreshes

    \* --- ConnectionTracker entries for this logical container flow ---
    \* Keyed by resolved ifindex (4 = collided host bridge, 43 = real host veth)
    trackerBridgePkts,  \* Packets stored under key (cg, ifindex=4, "br-host", Container=nil)
    trackerVethPkts,    \* Packets stored under key (cg, ifindex=43, "veth43", Container=ctr)
    bridgeCollided      \* Fault latch: isolated container packet attributed to host bridge!

vars == <<
    mapExists, mapPerCPU, cpuPC, totalPktsSent,
    useFallbackDelete, drainPC, drainedPkts,
    containerAlive, dockerHealthy, cacheKnown, refreshInFlight, refreshStale, failedRefreshes,
    trackerBridgePkts, trackerVethPkts, bridgeCollided
>>

RECURSIVE SumCPU(_, _)
SumCPU(f, S) ==
    IF S = {} THEN 0
    ELSE LET x == CHOOSE y \in S : TRUE
         IN f[x] + SumCPU(f, S \ {x})

TypeOK ==
    /\ mapExists \in BOOLEAN
    /\ mapPerCPU \in [CPUs -> 0..MaxPkts]
    /\ cpuPC \in [CPUs -> {"idle", "missed_lookup", "noexist_failed"}]
    /\ totalPktsSent \in 0..MaxPkts
    /\ useFallbackDelete \in BOOLEAN
    /\ drainPC \in {"idle", "collected", "got_value", "deleted_key"}
    /\ drainedPkts \in 0..MaxPkts
    /\ containerAlive \in BOOLEAN
    /\ dockerHealthy \in BOOLEAN
    /\ cacheKnown \in BOOLEAN
    /\ refreshInFlight \in BOOLEAN
    /\ refreshStale \in BOOLEAN
    /\ failedRefreshes \in 0..3
    /\ trackerBridgePkts \in 0..MaxPkts
    /\ trackerVethPkts \in 0..MaxPkts
    /\ bridgeCollided \in BOOLEAN

Init ==
    /\ mapExists = FALSE
    /\ mapPerCPU = [c \in CPUs |-> 0]
    /\ cpuPC = [c \in CPUs |-> "idle"]
    /\ totalPktsSent = 0
    /\ useFallbackDelete = FALSE
    /\ drainPC = "idle"
    /\ drainedPkts = 0
    /\ containerAlive = TRUE
    /\ dockerHealthy = TRUE
    /\ cacheKnown = FALSE      \* Cold cache when a brand-new container starts sending packets!
    /\ refreshInFlight = FALSE
    /\ refreshStale = TRUE
    /\ failedRefreshes = 0
    /\ trackerBridgePkts = 0
    /\ trackerVethPkts = 0
    /\ bridgeCollided = FALSE

-----------------------------------------------------------------------------
\* Kernel eBPF program: update_percpu_stats (probe/cgroup_tracker.bpf.c:238-259)

\* Fast path: bpf_map_lookup_elem hits -> increment per-CPU counter
\* Miss path: bpf_map_lookup_elem returns NULL -> proceed to BPF_NOEXIST insert
CPUReceivePacket(c) ==
    /\ containerAlive
    /\ cpuPC[c] = "idle"
    /\ totalPktsSent < MaxPkts
    /\ totalPktsSent' = totalPktsSent + 1
    /\ IF mapExists
       THEN /\ mapPerCPU' = [mapPerCPU EXCEPT ![c] = @ + 1]
            /\ UNCHANGED cpuPC
       ELSE /\ cpuPC' = [cpuPC EXCEPT ![c] = "missed_lookup"]
            /\ UNCHANGED mapPerCPU
    /\ UNCHANGED <<mapExists, useFallbackDelete, drainPC, drainedPkts,
                   containerAlive, dockerHealthy, cacheKnown, refreshInFlight,
                   refreshStale, failedRefreshes,
                   trackerBridgePkts, trackerVethPkts, bridgeCollided>>

\* bpf_map_update_elem(map, key, &init_stats, BPF_NOEXIST) (cgroup_tracker.bpf.c:252)
CPUNoExistInsert(c) ==
    /\ cpuPC[c] = "missed_lookup"
    /\ IF ~mapExists
       THEN \* Succeeds: creates map entry with CPU c = 1, other CPUs = 0
            /\ mapExists' = TRUE
            /\ mapPerCPU' = [x \in CPUs |-> IF x = c THEN 1 ELSE 0]
            /\ cpuPC' = [cpuPC EXCEPT ![c] = "idle"]
       ELSE \* Another CPU inserted concurrently -> returns -EEXIST -> proceed to retry lookup
            /\ cpuPC' = [cpuPC EXCEPT ![c] = "noexist_failed"]
            /\ UNCHANGED <<mapExists, mapPerCPU>>
    /\ UNCHANGED <<totalPktsSent, useFallbackDelete, drainPC, drainedPkts,
                   containerAlive, dockerHealthy, cacheKnown, refreshInFlight,
                   refreshStale, failedRefreshes,
                   trackerBridgePkts, trackerVethPkts, bridgeCollided>>

\* Retry bpf_map_lookup_elem after BPF_NOEXIST failed (cgroup_tracker.bpf.c:253-257)
\* BUG: if userspace deleted the key right before this lookup, stats == NULL -> packet DROPPED!
CPURetryLookup(c) ==
    /\ cpuPC[c] = "noexist_failed"
    /\ IF mapExists
       THEN mapPerCPU' = [mapPerCPU EXCEPT ![c] = @ + 1]
       ELSE UNCHANGED mapPerCPU   \* SILENT PACKET LOSS!
    /\ cpuPC' = [cpuPC EXCEPT ![c] = "idle"]
    /\ UNCHANGED <<mapExists, totalPktsSent, useFallbackDelete, drainPC, drainedPkts,
                   containerAlive, dockerHealthy, cacheKnown, refreshInFlight,
                   refreshStale, failedRefreshes,
                   trackerBridgePkts, trackerVethPkts, bridgeCollided>>

-----------------------------------------------------------------------------
\* Userspace mapDrainer (go-loader/cmd/main.go:188-299)

\* Pass 1: Iterator collects key if present in map
DrainCollectKey ==
    /\ drainPC = "idle"
    /\ mapExists
    /\ drainPC' = "collected"
    /\ UNCHANGED <<mapExists, mapPerCPU, cpuPC, totalPktsSent,
                   useFallbackDelete, drainedPkts,
                   containerAlive, dockerHealthy, cacheKnown, refreshInFlight,
                   refreshStale, failedRefreshes,
                   trackerBridgePkts, trackerVethPkts, bridgeCollided>>

\* Pass 2 (Atomic path, if kernel supports GetValueAndDeleteKey)
DrainLookupAndDeleteAtomic ==
    /\ drainPC = "collected"
    /\ ~useFallbackDelete
    /\ LookupDeleteWorks
    /\ IF mapExists
       THEN /\ drainedPkts' = SumCPU(mapPerCPU, CPUs)
            /\ mapExists' = FALSE
            /\ mapPerCPU' = [c \in CPUs |-> 0]
            /\ drainPC' = "deleted_key"
       ELSE /\ drainPC' = "idle"  \* ENOENT
            /\ UNCHANGED <<mapExists, mapPerCPU, drainedPkts>>
    /\ UNCHANGED <<cpuPC, totalPktsSent, useFallbackDelete,
                   containerAlive, dockerHealthy, cacheKnown, refreshInFlight,
                   refreshStale, failedRefreshes,
                   trackerBridgePkts, trackerVethPkts, bridgeCollided>>

\* Pass 2 (Fallback path: GetValueAndDeleteKey returns EOPNOTSUPP/EINVAL -> latches useFallbackDelete,
\* then calls GetValue(k) WITHOUT deleting yet!) (cmd/main.go:212-221)
DrainFallbackGetValue ==
    /\ drainPC = "collected"
    /\ (useFallbackDelete \/ ~LookupDeleteWorks)
    /\ useFallbackDelete' = TRUE
    /\ IF mapExists
       THEN /\ drainedPkts' = SumCPU(mapPerCPU, CPUs)
            /\ drainPC' = "got_value"
       ELSE /\ drainPC' = "idle"
            /\ UNCHANGED drainedPkts
    /\ UNCHANGED <<mapExists, mapPerCPU, cpuPC, totalPktsSent,
                   containerAlive, dockerHealthy, cacheKnown, refreshInFlight,
                   refreshStale, failedRefreshes,
                   trackerBridgePkts, trackerVethPkts, bridgeCollided>>

\* Pass 2 (Fallback delete: m.DeleteKey(kPtr) in a separate syscall!) (cmd/main.go:216, 222)
\* BUG: any packets added to mapPerCPU between DrainFallbackGetValue and DrainFallbackDelete are LOST!
DrainFallbackDelete ==
    /\ drainPC = "got_value"
    /\ mapExists' = FALSE
    /\ mapPerCPU' = [c \in CPUs |-> 0]
    /\ drainPC' = "deleted_key"
    /\ UNCHANGED <<cpuPC, totalPktsSent, useFallbackDelete, drainedPkts,
                   containerAlive, dockerHealthy, cacheKnown, refreshInFlight,
                   refreshStale, failedRefreshes,
                   trackerBridgePkts, trackerVethPkts, bridgeCollided>>

\* Pass 2 Store: ResolveContainer + ifaceResolver.Resolve + SetIfIndexInKey + ct.Store (cmd/main.go:254-271)
DrainResolveAndStore ==
    /\ drainPC = "deleted_key"
    /\ IF cacheKnown
       THEN \* Container known -> resolves rawIf=4 to host veth 43 -> SetIfIndexInKey(43)!
            /\ trackerVethPkts' = trackerVethPkts + drainedPkts
            /\ UNCHANGED <<trackerBridgePkts, bridgeCollided, refreshInFlight>>
       ELSE \* Container cache miss (nil) -> TriggerRefreshAsync + ifaceResolver treats as HOST!
            \* BUG: rawIf=4 collides with host bridge br-xxx (ifindex=4)!
            /\ trackerBridgePkts' = trackerBridgePkts + drainedPkts
            /\ bridgeCollided' = (bridgeCollided \/ drainedPkts > 0)
            /\ refreshInFlight' = IF (refreshStale /\ ~refreshInFlight) THEN TRUE ELSE refreshInFlight
            /\ UNCHANGED trackerVethPkts
    /\ drainedPkts' = 0
    /\ drainPC' = "idle"
    /\ UNCHANGED <<mapExists, mapPerCPU, cpuPC, totalPktsSent, useFallbackDelete,
                   containerAlive, dockerHealthy, cacheKnown, refreshStale, failedRefreshes>>

-----------------------------------------------------------------------------
\* Docker / containermeta refresh state machine (containermeta.go:211-457)

\* Async refresh succeeds: updates byCgroupID and sets lastRefresh = now (refreshStale = FALSE)
DockerRefreshSuccess ==
    /\ refreshInFlight
    /\ dockerHealthy
    /\ cacheKnown' = containerAlive
    /\ refreshInFlight' = FALSE
    /\ refreshStale' = FALSE
    /\ failedRefreshes' = 0
    /\ UNCHANGED <<mapExists, mapPerCPU, cpuPC, totalPktsSent,
                   useFallbackDelete, drainPC, drainedPkts,
                   containerAlive, dockerHealthy,
                   trackerBridgePkts, trackerVethPkts, bridgeCollided>>

\* Async refresh fails (e.g. Docker daemon restarting / ECONNREFUSED):
\* BUG (containermeta.go:454): lastRefresh is NOT updated, so refreshStale stays TRUE!
DockerRefreshFail ==
    /\ refreshInFlight
    /\ ~dockerHealthy
    /\ refreshInFlight' = FALSE
    /\ failedRefreshes' = IF failedRefreshes < 3 THEN failedRefreshes + 1 ELSE failedRefreshes
    /\ UNCHANGED <<mapExists, mapPerCPU, cpuPC, totalPktsSent,
                   useFallbackDelete, drainPC, drainedPkts,
                   containerAlive, dockerHealthy, cacheKnown, refreshStale,
                   trackerBridgePkts, trackerVethPkts, bridgeCollided>>

\* Periodic 30s refresh finds container gone (stopped) or transient inspect error drops container
DockerPeriodicRefreshDrop ==
    /\ ~refreshInFlight
    /\ cacheKnown
    /\ cacheKnown' = FALSE
    /\ UNCHANGED <<mapExists, mapPerCPU, cpuPC, totalPktsSent,
                   useFallbackDelete, drainPC, drainedPkts,
                   containerAlive, dockerHealthy, refreshInFlight, refreshStale, failedRefreshes,
                   trackerBridgePkts, trackerVethPkts, bridgeCollided>>

ToggleDockerHealth ==
    /\ dockerHealthy' = ~dockerHealthy
    /\ UNCHANGED <<mapExists, mapPerCPU, cpuPC, totalPktsSent,
                   useFallbackDelete, drainPC, drainedPkts,
                   containerAlive, cacheKnown, refreshInFlight, refreshStale, failedRefreshes,
                   trackerBridgePkts, trackerVethPkts, bridgeCollided>>

-----------------------------------------------------------------------------
Next ==
    \/ \E c \in CPUs :
        \/ CPUReceivePacket(c)
        \/ CPUNoExistInsert(c)
        \/ CPURetryLookup(c)
    \/ DrainCollectKey
    \/ DrainLookupAndDeleteAtomic
    \/ DrainFallbackGetValue
    \/ DrainFallbackDelete
    \/ DrainResolveAndStore
    \/ DockerRefreshSuccess
    \/ DockerRefreshFail
    \/ DockerPeriodicRefreshDrop
    \/ ToggleDockerHealth

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* Safety Invariants

InFlightCPUPkts ==
    Cardinality({c \in CPUs : cpuPC[c] /= "idle"})

\* INV 1: Exact Packet Conservation (no packets silently lost between kernel & tracker)
\* Note: during DrainFallbackGetValue..DrainFallbackDelete, drainedPkts overlaps with mapPerCPU
\* until Delete executes, so check conservation whenever drainPC /= "got_value".
InvPacketConservation ==
    (drainPC /= "got_value") =>
        (SumCPU(mapPerCPU, CPUs) + InFlightCPUPkts + drainedPkts + trackerBridgePkts + trackerVethPkts = totalPktsSent)

\* INV 2: Critical Engineering Invariant #3 — Never misattribute isolated container ifindex to host bridge
InvNoHostBridgeCollision ==
    ~bridgeCollided

\* INV 3: Single Flow Key Per Logical Flow — never split one flow across two ifindex keys (4 and 43)
InvNoSplitFlowKey ==
    ~(trackerBridgePkts > 0 /\ trackerVethPkts > 0)

\* INV 4: Bounded Failure Backoff — TriggerRefreshAsync must not retry back-to-back without cooldown
InvRefreshFailureBackoff ==
    failedRefreshes <= 1

=============================================================================
