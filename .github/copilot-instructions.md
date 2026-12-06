# Home Network Tracker - Agent & Developer Context

## Repository Summary

eBPF `cgroup_skb` network traffic monitor with a Go userspace loader/API (`go-loader/`) and a React/Vite web dashboard (`web/`).

- **eBPF probes (`probe/`)**:
  - `probe/cgroup_tracker.bpf.c` → `build/cgroup_tracker.bpf.o`: `SEC("cgroup_skb/ingress")` and `SEC("cgroup_skb/egress")` programs attached **once** to the cgroup v2 root (`/sys/fs/cgroup`). Uses `bpf_skb_cgroup_id(skb)`, `skb->len`, lockless `BPF_MAP_TYPE_LRU_PERCPU_HASH` maps (`ipv4_connection_tracker`, `ipv6_connection_tracker`, `max_entries: 16384`), and a `BPF_MAP_TYPE_RINGBUF` map (`dns_events`, 256 KB) that streams ingress UDP 53/5353 and TCP 53 DNS/mDNS responses from all host and container network namespaces (including `127.0.0.53`, Docker `127.0.0.11`, and VPN tunnels) with owning `cgroup_id`.
  - `probe/dns_sniffer.bpf.c` → `build/dns_sniffer.bpf.o`: `SEC("socket")` BPF filter matching UDP port 53/5353 responses over Ethernet, 802.1Q/802.1AD VLANs, IPv6 extension headers, and raw L3 interfaces (WireGuard/TUN).
  - `probe/CMakeLists.txt`: Builds static `libbpf` (`build/libbpf/libbpf.a`) from `libbpf-bootstrap/libbpf/src` and compiles both `.bpf.o` objects directly with `clang -Wall -Wextra -Werror -target bpf` (no `bpftool` or `vmlinux.h` needed).
- **Go service (`go-loader/`)**:
  - `cmd/main.go`: Loads & attaches BPF programs to `/sys/fs/cgroup`, drains per-CPU maps every 1s (two-pass key collection + `GetValueAndDeleteKey` with older-kernel fallback), resolves host interfaces and Docker host `veth` peers (`ifaceResolver`), runs the HTTP/WS server and history store, and orchestrates race-free shutdown (`signal.NotifyContext` + `WaitGroup` → close `HistoryStore` → close `ConnectionTracker` → close `bpf.Runner` last).
  - `pkg/bpf/bpf_runner.go`: Mutex-guarded `libbpfgo` wrapper (`Runner`) with idempotent `Close()`.
  - `pkg/network/ip.go`: Exact binary key encoders/decoders matching C struct layouts (`IPv4KeySize = 24`, `IPv6KeySize = 48`, zero implicit holes), `EncodeIPKey`, `NormalizeKernelKey`, `SetIfIndexInKey`, `DirectionLabel`, `ProtocolLabel`.
  - `pkg/containermeta/containermeta.go`: Polls running Docker containers (`/containers/json`, no `?all=1`), compares `/proc/<pid>/ns/net` inode to host netns for `HostNetNS`, deduplicates async refreshes (`TriggerRefreshAsync`), and returns defensive copies from `LookupCgroupID`.
  - `pkg/resolver/resolver.go` & `dns_sniffer.go`: Multi-namespace passive DNS/mDNS ingestion from the `cgroup_skb/ingress` `dns_events` ring buffer (`IngestDNSPayload` covering A, AAAA, HTTPS/SVCB hints, Extra/glue, and PTR records) plus `AF_PACKET` socket fallback (`ifindex=0`, `SO_ATTACH_BPF` before `Bind`). Lookup order: `/etc/hosts` → per-cgroup passive DNS → global passive DNS → local PTR cache (positive 24h / negative 6h / transient-timeout 5m) → prioritized non-blocking async PTR worker pool (24 workers, priority queue for host/private IPs, 8192 standard queue, 3s timeout, host-interface fallback to `os.Hostname()`). Normalizes hostnames (strips trailing dots, rejects IP literals and `.in-addr.arpa`/`.ip6.arpa`). All caches are bounded (`65536` entries) with periodic eviction.
  - `pkg/tracker/connection_tracker.go`: Mutex-guarded typed map with bounded `MaxEntries` (default 50,000, oldest-10% eviction), configurable `ConnectionTTL` (default `24h`, swept every `5m`), preserved `CgroupID`, exact per-interval byte/packet deltas (`DrainIntervalDeltas`), incremental dirty/delete tracking (`DrainDirty`), zero blocking I/O in `Store()`, and resolve-once-and-freeze hostname backfill (pending async PTR / passive DNS callbacks write resolved names directly into waiting connections and mark them dirty for SQLite persistence without ever overwriting already-resolved names).
  - `pkg/history/history.go` & `store.go`: SQLite WAL store (`modernc.org/sqlite`) with single-mutex serialization, schema migration for `bytes_in_delta`/`bytes_out_delta`/`duration_ms`, O(1)-memory SQL-only downsampling (`snapshots_raw → snapshots_1m → snapshots_5m`), periodic `PRAGMA wal_checkpoint(PASSIVE)` (and `TRUNCATE` on close), incremental `SaveConnectionsDelta`, and lightweight `QueryHistoryPoints` returning uniformly bucketed `HistoryPoint[]` across disjoint tier boundaries.
  - `pkg/output/output.go`: HTTP/WebSocket server with timeouts, graceful `Shutdown`, same-origin CORS & WebSocket `CheckOrigin` (+ optional `ALLOWED_ORIGINS`), RFC-compliant lazy gzip/brotli `withCompression` (never touches `304 Not Modified` bodies, respects `q=0`), per-client queued WS hub (drops slow clients, skips summarizing when 0 clients connected, shares `HistoryStore.LatestSummary()`), and `404` for unknown `/api/*` paths.
- **Web dashboard (`web/`)**:
  - React 19 + TypeScript + Vite 7 + Tailwind CSS v4 (`@tailwindcss/vite` + `src/index.css`) + Recharts + TanStack Table.
  - Built with modern web standards: system-aware `<meta name="color-scheme">` + `light-dark()` light/dark tokens (`src/lib/theme.ts`), compact sticky top bar with CSS Anchor Positioning sliding tab underline, same-document View Transitions with focus routing, native top-layer `<dialog closedby="any">` detail modal with discrete exit animation & Invoker Commands copy buttons (`src/lib/top-layer.ts`), container-queried responsive sortable tables, and `content-visibility: auto` offscreen history polling pause (`src/hooks/use-history.ts`).
  - Consumes `/ws` (1 Hz summary), `/api/history?range=...` (`HistoryPoint[]`, polled every 30s with `If-None-Match` ETag), and `/api/connections` (filtered/sorted/paginated, 300ms debounced search, clickable column sorting).
  - `TrafficHistoryCard` is isolated from 1 Hz WS state; `ConnectionsView` receives primitive-key-stabilized interface/container dropdown options.

## Binary Key Layout Invariants (C ↔ Go)

Any change to key/value structs in `probe/cgroup_tracker.bpf.c` MUST stay synchronized with `go-loader/pkg/network/ip.go` and `go-loader/pkg/tracker/connection_tracker.go`:

- `struct ipv4_key` (24 bytes, zero holes): `cgroup_id` `[0:8]`, `saddr` `[8:12]` (BE), `daddr` `[12:16]` (BE), `ifindex` `[16:20]`, `proto` `[20]`, `direction` `[21]`, `pad[2]` `[22:24]`.
- `struct ipv6_key` (48 bytes, zero holes): `cgroup_id` `[0:8]`, `saddr` `[8:24]`, `daddr` `[24:40]`, `ifindex` `[40:44]`, `proto` `[44]`, `direction` `[45]`, `pad[2]` `[46:48]`.
- `struct connection_stats` (16 bytes per CPU slot): `packets` `[0:8]`, `bytes` `[8:16]` (`NativeEndian`, summed across all possible CPUs by `tracker.ParseConnectionStats`).
- `struct dns_event` (1520 bytes, zero holes): `cgroup_id` `[0:8]`, `payload_len` `[8:12]`, `src_port` `[12:14]`, `flags` `[14:16]` (`1=TCP`, `2=mDNS`), `payload[1504]` `[16:1520]` (`NativeEndian` header parsed by `resolver.ParseDNSEvent`).

## Critical Engineering Invariants

1. **Never use `bpf_get_current_cgroup_id()` in `cgroup_skb/*`**: Ingress and async egress run in softirq/kworker context; always use `bpf_skb_cgroup_id(skb)`.
2. **Never do blocking network/DNS/Docker I/O inside BPF map draining or `ConnectionTracker.Store()`**: Blocking stalls map drains and drops kernel LRU entries.
3. **Never look up an isolated container's `skb->ifindex` in the host `net.Interfaces()` table**: Container-netns indexes (e.g., `wg0` = 4) collide with host bridges (`br-*` = 4). Use `ifaceResolver.Resolve` (unique host `veth` via `iflink`, else `container-if<N>`).
4. **Never close `bpf.Runner` before `pollLoop` exits**: Closing `libbpf` while map operations are in flight causes C use-after-free.
5. **Never write to a compressed writer on `204`/`304` responses**: Compression must remain lazily initialized in `lazyCompressedResponseWriter`.
6. **Keep `web/package.json` and `web/pnpm-lock.yaml` in sync**: `build/build.sh --build-web` uses `pnpm install --frozen-lockfile`.

## Build, Test & Run Commands

Always run build scripts from the repo root.

- **Submodules**: `git submodule update --init --recursive`
- **Full Docker build**: `./build/build.sh --all`
- **Individual build targets**:
  - `./build/build.sh --build-builder-image`
  - `./build/build.sh --generate-cmake --build-probe`
  - `./build/build.sh --build-loader`
  - `./build/build.sh --build-web`
  - `./build/build.sh --build-app-image [--image-tag <tag>]`
- **Go unit tests (with race detector)**: `cd go-loader && go test -race -v ./...`
- **Go vet**: `cd go-loader && go vet ./...`
- **Frontend checks**: `cd web && pnpm lint && pnpm build` (or `./node_modules/.bin/tsc -b && ./node_modules/.bin/eslint . && ./node_modules/.bin/vite build`)
- **Integration test** (requires Docker, cgroup v2, and `homenetworktracker:latest`): `cd tools/integration && go test -v ./...`
- **Run container**:
  ```bash
  docker run -d --name homenetworktracker --privileged --pid host --network host --cgroupns host \
    -v /sys/fs/cgroup:/sys/fs/cgroup:ro -v /var/run/docker.sock:/var/run/docker.sock \
    -v "$(pwd)/history:/history" homenetworktracker:latest
  ```

## API & Environment Variables

- **Endpoints**: `GET /data`, `GET /api/connections`, `GET /api/history?range=1h|6h|24h|7d`, `GET /ws`, static SPA at `/` (unknown `/api/*` returns `404`).
- **Env vars**: `HISTORY_PATH` (`/history/history.db`), `BPF_TRACKER_PATH` (`build/cgroup_tracker.bpf.o`), `BPF_DNS_PATH` (`build/dns_sniffer.bpf.o`), `CGROUP_ROOT` (`/sys/fs/cgroup`), `DOCKER_SOCK` (`/var/run/docker.sock`), `WEB_DIR` (`web/dist`), `LISTEN_ADDR` (`""`), `PORT` (`5000`), `MAX_CONNECTIONS` (`50000`), `CONNECTION_TTL` (`24h`), `ALLOWED_ORIGINS` (`""`).
