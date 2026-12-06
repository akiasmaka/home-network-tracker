# home-network-tracker

A network traffic monitor for personal servers built on eBPF. It attaches `cgroup_skb` BPF programs to the Linux cgroup v2 root hierarchy to track per-connection bytes and packets for both IPv4 and IPv6 using lockless per-CPU LRU maps, passively sniffs DNS responses for hostname resolution, enriches connections with Docker container metadata, stores historical throughput in SQLite with automatic SQL downsampling, and serves everything through a real-time web dashboard.

## Features

- **eBPF cgroup v2 packet tracking** — counts bytes and packets per connection (IPv4/IPv6, TCP/UDP) using `cgroup_skb/ingress` and `cgroup_skb/egress` attached once to `/sys/fs/cgroup`, attributing sockets via `bpf_skb_cgroup_id()` and `BPF_MAP_TYPE_LRU_PERCPU_HASH`
- **Passive DNS + async PTR resolution** — single shared BPF socket filter (`ifindex=0`) across all interfaces (Ethernet, 802.1Q/802.1AD VLANs, and L3 tunnels like WireGuard) paired with bounded TTL caches, negative caching, and non-blocking background PTR workers
- **Docker container awareness** — resolves socket cgroup IDs to running container names/images via the Docker socket API without blocking packet accounting, and avoids container-netns vs. host-bridge interface index collisions
- **Historical time-series** — SQLite-backed delta throughput storage with 3-tier SQL downsampling (1s → 1m → 5m), incremental connection persistence, automatic WAL checkpointing, and lightweight rate series queries
- **REST + WebSocket API** — filtered/sorted/paginated connection queries (`/api/connections`), uniformly bucketed throughput rates (`/api/history`), raw active connection dump (`/data`), and 1 Hz summary streaming via WebSocket (`/ws`)
- **React dashboard** — interactive throughput rate charts (`B/s`), protocol breakdown, top remote/container talkers, sortable/filterable connection table, and per-container view

## Prerequisites

- **Docker** — all build steps can run inside Docker containers via `build/build.sh`
- **Linux host with cgroup v2** — required for the BPF cgroup hooks
- **Git submodules** — depends on vendored `libbpf-bootstrap` sources (`libbpf`)

## Building

### Quick start (full build)

```bash
git clone --recursive https://github.com/akiasmaka/home-network-tracker.git
cd home-network-tracker
./build/build.sh --all
```

`--all` runs the complete pipeline: builder image → cmake generation → eBPF probe compilation → Go loader build → web UI build → Docker app image (`homenetworktracker:latest`).

### Individual build targets

```bash
# Initialize submodules (if not cloned with --recursive)
git submodule update --init --recursive

# Build the Docker builder image (Go 1.25.7, clang, cmake, libelf, libdw, libzstd, etc.)
./build/build.sh --build-builder-image

# Generate CMake files
./build/build.sh --generate-cmake

# Compile eBPF probes (produces build/cgroup_tracker.bpf.o, build/dns_sniffer.bpf.o, and build/libbpf/libbpf.a)
./build/build.sh --build-probe

# Build the Go loader binary (produces go-loader/go-loader)
./build/build.sh --build-loader

# Build the web UI (produces web/dist/)
./build/build.sh --build-web

# Package into runtime Docker image (default: homenetworktracker:latest)
./build/build.sh --build-app-image

# Use a custom image tag
./build/build.sh --build-app-image --image-tag myregistry/tracker:v1
```

## Running

```bash
docker run -d \
  --name homenetworktracker \
  --privileged \
  --pid host \
  --network host \
  --cgroupns host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(pwd)/history:/history" \
  homenetworktracker:latest
```

The web UI and API are available at `http://<host>:5000`.

### Required container flags

| Flag | Purpose |
|------|---------|
| `--privileged` | Load BPF programs, attach to cgroup v2, and open raw packet socket for passive DNS |
| `--pid host` | Read `/proc/<pid>/cgroup` and `/proc/<pid>/ns/net` for container resolution |
| `--network host` | Monitor host interfaces, host veth peers, and serve the web UI on host port 5000 |
| `--cgroupns host` | Attach to the host cgroup v2 hierarchy |
| `-v /sys/fs/cgroup:/sys/fs/cgroup:ro` | Attach cgroup hooks and resolve cgroup inodes |
| `-v /var/run/docker.sock:/var/run/docker.sock` | Query running container metadata from Docker |
| `-v .../history:/history` | Persist SQLite history database across restarts |

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `HISTORY_PATH` | `/history/history.db` | Path to the SQLite history database |
| `BPF_TRACKER_PATH` | `build/cgroup_tracker.bpf.o` | Path to the cgroup tracker BPF ELF object |
| `BPF_DNS_PATH` | `build/dns_sniffer.bpf.o` | Path to the passive DNS filter BPF ELF object |
| `CGROUP_ROOT` | `/sys/fs/cgroup` | Host cgroup v2 mount point |
| `DOCKER_SOCK` | `/var/run/docker.sock` | Docker daemon Unix socket path |
| `WEB_DIR` | `web/dist` | Directory containing built frontend assets |
| `LISTEN_ADDR` | `""` | HTTP bind address |
| `PORT` | `5000` | HTTP/WebSocket listen port |
| `MAX_CONNECTIONS` | `50000` | Maximum in-memory tracked connections before oldest-first eviction |
| `CONNECTION_TTL` | `24h` | Duration after last activity before connections expire |
| `ALLOWED_ORIGINS` | `""` | Optional comma-separated extra origins allowed for CORS/WebSocket (same-origin is always allowed) |

## API Endpoints

- `GET /api/connections` — filtered, sorted, paginated active connections (`interface`, `direction`, `proto`, `container`, `search`, `sort`, `order`, `page`, `pageSize`)
- `GET /api/history?range=1h|6h|24h|7d` — uniformly bucketed throughput rate points (`{ timestamp, bytesIn, bytesOut, bytesInPerSec, bytesOutPerSec, durationMs }`) with `ETag` / `304 Not Modified` support
- `GET /ws` — 1 Hz live summary stream (`totalConnections`, `bytesIn/Out`, `packetsIn/Out`, `uniqueIps`, `perInterface`, `perProtocol`, `perContainer`, `topTalkers`)
- `GET /data` — sorted snapshot of all tracked connections (JSON)

## Testing

```bash
# Go unit tests (with race detector)
cd go-loader && go test -race -v ./...

# Frontend typecheck, lint, and production build
cd web && pnpm lint && pnpm build

# End-to-end Docker integration test (requires built homenetworktracker:latest image + cgroup v2)
cd tools/integration && go test -v ./...
```

## How It Works

1. **Kernel packet accounting (`probe/cgroup_tracker.bpf.c`)**: `cgroup_skb/ingress` and `cgroup_skb/egress` programs attach once to `/sys/fs/cgroup`, automatically covering host processes and all current/future containers. Each packet is keyed by `(cgroup_id, saddr, daddr, ifindex, proto, direction)` using `bpf_skb_cgroup_id(skb)` and accumulated locklessly via `skb->len` in `BPF_MAP_TYPE_LRU_PERCPU_HASH` maps.
2. **Passive DNS sniffing (`probe/dns_sniffer.bpf.c`)**: A single `AF_PACKET` raw socket with `SO_ATTACH_BPF` attached before `Bind` captures UDP port-53 responses across all interfaces (including VLANs and WireGuard/TUN L3 interfaces) into a bounded TTL cache.
3. **Userspace aggregation (`go-loader/`)**: Every second, `go-loader` drains the kernel maps (lookup-and-delete with fallback for older kernels), sums per-CPU counters, maps container-netns interfaces without colliding with host bridges, and updates a bounded in-memory `ConnectionTracker` without blocking on DNS or Docker I/O. Unresolved IPs are queued to background PTR workers with negative caching.
4. **History & API (`pkg/history`, `pkg/output`)**: Every second, a summary and exact interval byte deltas are recorded in SQLite. Complete buckets are downsampled purely in SQL (`raw → 1m → 5m`), dirty connection deltas are flushed incrementally every 30s, and WAL checkpoints prevent unbounded disk growth. The HTTP/WebSocket server exposes same-origin APIs and serves the built React UI from `web/dist/`.
