# TLA+ Formal State Machine Specifications

This directory contains 8 self-contained, TLC-ready TLA+ specifications modeling the implicit state machines discovered across `home-network-tracker` (`probe/`, `go-loader/`, and `web/`).

## Running with TLC

Assuming `tla2tools.jar` (from [tlaplus/tlaplus](https://github.com/tlaplus/tlaplus/releases)) is on your machine:

```bash
# Run any individual model (add -continue to collect all violated invariants in one run)
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -continue -config WSHubShutdown.cfg WSHubShutdown.tla
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -continue -config HostnameResolution.cfg HostnameResolution.tla
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -continue -config TrackerPersistence.cfg TrackerPersistence.tla
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -continue -config HistoryTiersAndETag.cfg HistoryTiersAndETag.tla
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -continue -config BPFDrainAndAttribution.cfg BPFDrainAndAttribution.tla
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -continue -config DNSSnifferLifecycle.cfg DNSSnifferLifecycle.tla
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -continue -config FrontendUIStateMachines.cfg FrontendUIStateMachines.tla
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -continue -config ProcessAndStoreLifecycle.cfg ProcessAndStoreLifecycle.tla
```

## Model Inventory & Verification Summary

| Specification | Modeled Subsystems | Distinct States | Violated Invariants / Properties |
|---|---|---:|---|
| [`WSHubShutdown.tla`](WSHubShutdown.tla) | `output.go` `wsHub`, `Server.Run`, `broadcastLoop`, `/ws` + `cmd/main.go` | 582 | `InvNoSendOnClosedChannel`, `InvNoWaitGroupAddWaitRace`, `InvNoLeakedPumps`, **`PropShutdownTerminates` (liveness deadlock)** |
| [`HostnameResolution.tla`](HostnameResolution.tla) | `connection_tracker.go` + `resolver.go` + `history.go` (`SummarizeOptionsFromTracker`) | 3,302 | `InvNoOrphanedPendingWaiter`, `InvNoPendingCgroupBypass`, `InvNoPrematureNegativeFinalization` (`InvResolveOnceFreeze` holds) |
| [`TrackerPersistence.tla`](TrackerPersistence.tla) | `connection_tracker.go` `dirty`/`deleted`/`deltas` + `history.go` + `store.go` | 59,357 | `InvQuiescentDBMatchesMemory`, `InvNoOutOfOrderFlushCorruption`, `InvDeltaConservation`, `InvNoTimestampOverwriteLoss` (`InvDirtyDeletedDisjoint` holds) |
| [`HistoryTiersAndETag.tla`](HistoryTiersAndETag.tla) | `history.go`/`store.go` 3-tier downsample+prune, `/api/history` ETag, `use-history.ts` | 86,000+ | `InvHistoryDataConserved`, `InvETagReflectsRate`, `InvDisplayedPointsMatchLoadedRange` |
| [`BPFDrainAndAttribution.tla`](BPFDrainAndAttribution.tla) | `cgroup_tracker.bpf.c` per-CPU map + `cmd/main.go` `mapDrainer`/`ifaceResolver` + `containermeta.go` | 912 | `InvPacketConservation`, `InvNoHostBridgeCollision`, `InvNoSplitFlowKey`, `InvRefreshFailureBackoff` |
| [`DNSSnifferLifecycle.tla`](DNSSnifferLifecycle.tla) | `dns_sniffer.go` FD lifecycle + `resolver.go` `StartDNSSniffer`/`Close` + `lazyCompressedResponseWriter` | 1,080 | `InvNoForeignFDRead`, `InvNoStopDeadlock`, `InvNoLeakedSnifferAfterClose`, `Inv1xxThen200BodyAllowed` (`InvNo304Compression` holds) |
| [`FrontendUIStateMachines.tla`](FrontendUIStateMachines.tla) | `connection-detail.tsx`/`top-layer.ts`, `connections-view.tsx`/`use-connections.ts`, `theme.ts` | 3,888 | `InvReopenedDialogStaysOpen`, `InvPageIndexInBounds`, `InvNoSpuriousPageReset`, `InvDisabledNotStuckLoading`, `InvThemeAlwaysToggles` |
| [`ProcessAndStoreLifecycle.tla`](ProcessAndStoreLifecycle.tla) | `history.go` ticker/Close, `containermeta.go` goroutines, `App.tsx` View Transitions | 1,584 | `InvNoHSWaitGroupRace`, `InvNoHSTickerAfterClose`, `InvNoHSCloseDeadlock`, `InvNoLeakedContainerMetaGoroutines`, `InvNoUnhandledViewTransitionRejection` |

All specs passed `TypeOK` with 0 type violations across every explored state. Fixed-model variants for the core specs (`WSHubShutdown`, `HostnameResolution`, `TrackerPersistence`, `HistoryTiersAndETag`, `DNSSnifferLifecycle`, `FrontendUIStateMachines`) were exhaustively checked with 0 invariant or liveness violations.
