package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	probeRunner "github.com/akiasmaka/home-network-tracker/go-loader/pkg/bpf"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/containermeta"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/history"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/network"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/output"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/resolver"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/tracker"
	bpf "github.com/aquasecurity/libbpfgo"
	"go.uber.org/zap"
)

type hostVethInfo struct {
	IfIndex uint32
	IfName  string
}

// ifaceResolver caches host network interfaces and unique host veth peer mappings,
// refreshing periodically so dynamically created Docker bridges/veths are discovered
// without misattributing container-local interface indexes to host bridges.
type ifaceResolver struct {
	refreshMu   sync.Mutex
	mu          sync.RWMutex
	hostNames   map[uint32]string
	vethByPeer  map[uint32]hostVethInfo
	vethLookup  func(netNSInode uint64, containerIfIndex uint32) (containermeta.HostVethInfo, bool)
	lastRefresh time.Time
	lastAttempt time.Time
	sysClassNet string
	refreshMin  time.Duration
}

func newIfaceResolver(containers *containermeta.Resolver) *ifaceResolver {
	r := &ifaceResolver{
		hostNames:   make(map[uint32]string),
		vethByPeer:  make(map[uint32]hostVethInfo),
		sysClassNet: "/sys/class/net",
		refreshMin:  5 * time.Second,
	}
	if containers != nil {
		r.vethLookup = containers.LookupHostVeth
	}
	r.refresh()
	return r
}

func (r *ifaceResolver) refresh() {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()

	now := time.Now()
	r.mu.Lock()
	r.lastAttempt = now
	r.mu.Unlock()

	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}

	hostNames := make(map[uint32]string, len(ifaces))
	for _, iface := range ifaces {
		hostNames[uint32(iface.Index)] = iface.Name
	}

	// Map container-side peer ifindex (iflink) -> host veth interface, only when unique.
	peerCounts := make(map[uint32]int)
	peerCandidates := make(map[uint32]hostVethInfo)
	if entries, err := os.ReadDir(r.sysClassNet); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			ifindex, err := readUint32File(filepath.Join(r.sysClassNet, name, "ifindex"))
			if err != nil || ifindex == 0 {
				continue
			}
			iflink, err := readUint32File(filepath.Join(r.sysClassNet, name, "iflink"))
			if err != nil || iflink == 0 || iflink == ifindex {
				continue
			}
			peerCounts[iflink]++
			peerCandidates[iflink] = hostVethInfo{IfIndex: ifindex, IfName: name}
		}
	}

	vethByPeer := make(map[uint32]hostVethInfo)
	for peerIdx, info := range peerCandidates {
		if peerCounts[peerIdx] == 1 {
			vethByPeer[peerIdx] = info
		}
	}

	r.mu.Lock()
	r.hostNames = hostNames
	r.vethByPeer = vethByPeer
	r.lastRefresh = time.Now()
	r.lastAttempt = r.lastRefresh
	r.mu.Unlock()
}

func (r *ifaceResolver) maybeRefresh() {
	r.mu.RLock()
	last := r.lastAttempt
	if last.IsZero() {
		last = r.lastRefresh
	}
	stale := time.Since(last) >= r.refreshMin
	r.mu.RUnlock()
	if stale {
		r.refresh()
	}
}

// Resolve maps a kernel skb->ifindex to (resolvedIfIndex, resolvedIfName).
// For packets originating inside an isolated container netns, it NEVER falls back to
// host interface names (preventing collisions like container wg0 ifindex=4 -> host br-xxx).
func (r *ifaceResolver) Resolve(rawIfIndex uint32, container *containermeta.ContainerInfo) (uint32, string) {
	if rawIfIndex == 0 {
		return 0, ""
	}

	if container == nil || container.HostNetNS {
		r.mu.RLock()
		name := r.hostNames[rawIfIndex]
		r.mu.RUnlock()
		if name == "" {
			r.maybeRefresh()
			r.mu.RLock()
			name = r.hostNames[rawIfIndex]
			r.mu.RUnlock()
		}
		return rawIfIndex, name
	}

	// Container has an isolated network namespace.
	// Prefer exact per-netns peer mapping (handles modern kernels where every container's
	// eth0 shares ifindex=2), falling back to unique host iflink matching when unavailable.
	if container.NetNSInode != 0 && r.vethLookup != nil {
		if veth, ok := r.vethLookup(container.NetNSInode, rawIfIndex); ok {
			return veth.IfIndex, veth.IfName
		}
	}

	r.mu.RLock()
	veth, ok := r.vethByPeer[rawIfIndex]
	r.mu.RUnlock()
	if !ok {
		r.maybeRefresh()
		r.mu.RLock()
		veth, ok = r.vethByPeer[rawIfIndex]
		r.mu.RUnlock()
	}
	if ok {
		return veth.IfIndex, veth.IfName
	}

	// Unmapped container-internal interface (e.g. wg0/tun0 inside VPN container).
	return rawIfIndex, fmt.Sprintf("container-if%d", rawIfIndex)
}

func readUint32File(path string) (uint32, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(v), nil
}

const defaultIdleDeletePolls = 15

// mapDrainer reads monotonic per-CPU counters from BPF_MAP_TYPE_LRU_PERCPU_HASH maps
// and computes exact userspace deltas without deleting active keys every second.
// Deleting only idle keys (after idleDeleteAfter zero-delta polls) eliminates the
// non-atomic GetValue + DeleteKey packet-loss window on active traffic.
type mapDrainer struct {
	useFallbackDelete bool
	idleDeleteAfter   int
	lastSeen          map[tracker.ConnectionKey]tracker.ConnectionStats
	idlePolls         map[tracker.ConnectionKey]int
}

func (d *mapDrainer) ensureInit() {
	if d.lastSeen == nil {
		d.lastSeen = make(map[tracker.ConnectionKey]tracker.ConnectionStats)
	}
	if d.idlePolls == nil {
		d.idlePolls = make(map[tracker.ConnectionKey]int)
	}
	if d.idleDeleteAfter <= 0 {
		d.idleDeleteAfter = defaultIdleDeletePolls
	}
}

// computeDelta computes the traffic delta from monotonic per-CPU totals, handling
// kernel LRU eviction + re-insertion seamlessly when curr drops below prev.
func (d *mapDrainer) computeDelta(rawKey tracker.ConnectionKey, curr tracker.ConnectionStats) tracker.ConnectionStats {
	d.ensureInit()
	prev, ok := d.lastSeen[rawKey]
	d.lastSeen[rawKey] = curr
	if ok && curr.Packets >= prev.Packets && curr.Bytes >= prev.Bytes {
		return tracker.ConnectionStats{
			Packets: curr.Packets - prev.Packets,
			Bytes:   curr.Bytes - prev.Bytes,
		}
	}
	return curr
}

func (d *mapDrainer) deleteIdleKey(m *bpf.BPFMap, kPtr unsafe.Pointer) ([]byte, error) {
	if !d.useFallbackDelete {
		valBytes, err := m.GetValueAndDeleteKey(kPtr)
		if err != nil && isLookupAndDeleteUnsupported(err) {
			d.useFallbackDelete = true
			valBytes, err = m.GetValue(kPtr)
			if err == nil {
				_ = m.DeleteKey(kPtr)
			}
		}
		return valBytes, err
	}
	valBytes, err := m.GetValue(kPtr)
	if err == nil {
		_ = m.DeleteKey(kPtr)
	}
	return valBytes, err
}

func (d *mapDrainer) drain(
	m *bpf.BPFMap,
	connType int,
	ct *tracker.ConnectionTracker,
	ifaces *ifaceResolver,
	l *zap.Logger,
) {
	if m == nil {
		return
	}
	d.ensureInit()

	// Pass 1: collect keys without mutating the map (deleting mid-iteration resets bpf_map_get_next_key).
	it := m.Iterator()
	var keys [][]byte
	for it.Next() {
		raw := it.Key()
		kCopy := make([]byte, len(raw))
		copy(kCopy, raw)
		keys = append(keys, kCopy)
	}
	if err := it.Err(); err != nil {
		l.Warn("BPF map iteration error", zap.Int("ipVersion", connType), zap.Error(err))
	}

	seen := make(map[tracker.ConnectionKey]struct{}, len(keys))

	// Pass 2: read monotonic per-CPU stats, compute userspace deltas, and delete only idle keys.
	for _, k := range keys {
		if len(k) == 0 {
			continue
		}
		normalizedKey, err := network.NormalizeKernelKey(k, connType)
		if err != nil {
			l.Error("Failed to normalize BPF key", zap.Int("ipVersion", connType), zap.Error(err))
			continue
		}
		seen[normalizedKey] = struct{}{}

		kPtr := unsafe.Pointer(&k[0])
		valBytes, err := m.GetValue(kPtr)
		if err != nil {
			if !errors.Is(err, syscall.ENOENT) {
				l.Debug("Failed to read BPF map entry", zap.Int("ipVersion", connType), zap.Error(err))
			}
			continue
		}

		currStats, err := tracker.ParseConnectionStats(valBytes)
		if err != nil {
			l.Error("Failed to parse connection stats", zap.Int("ipVersion", connType), zap.Error(err))
			continue
		}

		delta := d.computeDelta(normalizedKey, currStats)
		if delta.Packets == 0 && delta.Bytes == 0 {
			d.idlePolls[normalizedKey]++
			if d.idlePolls[normalizedKey] >= d.idleDeleteAfter {
				// Reclaim idle kernel LRU slot; capture any last-moment delta before removing.
				if finalBytes, delErr := d.deleteIdleKey(m, kPtr); delErr == nil {
					if finalStats, parseErr := tracker.ParseConnectionStats(finalBytes); parseErr == nil {
						delta = d.computeDelta(normalizedKey, finalStats)
					}
				}
				delete(d.lastSeen, normalizedKey)
				delete(d.idlePolls, normalizedKey)
				delete(seen, normalizedKey)
			}
			if delta.Packets == 0 && delta.Bytes == 0 {
				continue
			}
		} else {
			d.idlePolls[normalizedKey] = 0
		}

		// Keep normalizedKey immutable (raw kernel cgroup_id + raw ifindex) so a flow never
		// splits across two tracker entries when Docker container metadata resolves asynchronously.
		switch connType {
		case network.IPV4:
			kData, err := network.ParseIPv4Key(k)
			if err != nil {
				l.Debug("Failed to parse IPv4 key", zap.Error(err))
				continue
			}
			containerInfo := ct.ResolveContainer(kData.CgroupID)
			resolvedIdx, resolvedName := ifaces.Resolve(kData.IfIndex, containerInfo)

			ct.Store(normalizedKey, tracker.Connection{
				ConnectionStats: delta,
				Saddr:           network.IntToIPv4(kData.Saddr).String(),
				Daddr:           network.IntToIPv4(kData.Daddr).String(),
				IfIndex:         resolvedIdx,
				IfName:          resolvedName,
				CgroupID:        kData.CgroupID,
				Direction:       kData.Direction,
				Proto:           kData.Proto,
				Container:       containerInfo,
				Type:            network.IPV4,
			})

		case network.IPV6:
			kData, err := network.ParseIPv6Key(k)
			if err != nil {
				l.Debug("Failed to parse IPv6 key", zap.Error(err))
				continue
			}
			containerInfo := ct.ResolveContainer(kData.CgroupID)
			resolvedIdx, resolvedName := ifaces.Resolve(kData.IfIndex, containerInfo)

			ct.Store(normalizedKey, tracker.Connection{
				ConnectionStats: delta,
				Saddr:           net.IP(kData.Saddr.Addr[:]).String(),
				Daddr:           net.IP(kData.Daddr.Addr[:]).String(),
				IfIndex:         resolvedIdx,
				IfName:          resolvedName,
				CgroupID:        kData.CgroupID,
				Direction:       kData.Direction,
				Proto:           kData.Proto,
				Container:       containerInfo,
				Type:            network.IPV6,
			})
		}
	}

	// Prune baseline entries for keys evicted by the kernel LRU so memory stays bounded.
	for k := range d.lastSeen {
		if _, ok := seen[k]; !ok {
			delete(d.lastSeen, k)
			delete(d.idlePolls, k)
		}
	}
}

func isLookupAndDeleteUnsupported(err error) bool {
	return errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.EINVAL)
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envIntOrDefault(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(v)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func envDurationOrDefault(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(v)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func parseAllowedOrigins(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func run() int {
	logCfg := zap.NewDevelopmentConfig()
	logCfg.Level = zap.NewAtomicLevelAt(zap.InfoLevel)
	logCfg.DisableStacktrace = true
	l, err := logCfg.Build()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to initialize logger: %v\n", err)
		return 1
	}
	defer func() { _ = l.Sync() }()

	bpf.SetLoggerCbs(bpf.Callbacks{
		Log: func(level int, msg string) {
			if level <= bpf.LibbpfWarnLevel {
				fmt.Fprint(os.Stderr, msg)
			}
		},
		LogFilters: []func(libLevel int, msg string) bool{
			func(libLevel int, msg string) bool {
				return libLevel > bpf.LibbpfWarnLevel
			},
		},
	})

	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	trackerBpfPath := envOrDefault("BPF_TRACKER_PATH", "build/cgroup_tracker.bpf.o")
	dnsBpfPath := envOrDefault("BPF_DNS_PATH", "build/dns_sniffer.bpf.o")
	historyPath := envOrDefault("HISTORY_PATH", "/history/history.db")
	cgroupRoot := envOrDefault("CGROUP_ROOT", "/sys/fs/cgroup")
	webDir := envOrDefault("WEB_DIR", "web/dist")
	listenAddr := os.Getenv("LISTEN_ADDR")
	listenPort := envIntOrDefault("PORT", 5000)
	maxConns := envIntOrDefault("MAX_CONNECTIONS", tracker.DefaultMaxEntries)
	connTTL := envDurationOrDefault("CONNECTION_TTL", tracker.DefaultExpirationDuration)
	allowedOrigins := parseAllowedOrigins(os.Getenv("ALLOWED_ORIGINS"))

	if _, err := os.Stat(cgroupRoot); err != nil {
		l.Error("Cgroup v2 root path unavailable", zap.String("path", cgroupRoot), zap.Error(err))
		return 1
	}

	runner, err := probeRunner.NewRunner(trackerBpfPath)
	if err != nil {
		l.Error("Failed to load BPF tracker object", zap.String("path", trackerBpfPath), zap.Error(err))
		return 1
	}
	// Close BPF runner LAST after all map readers have stopped (LIFO defer order).
	defer runner.Close()

	mV4, err := runner.GetMap("ipv4_connection_tracker")
	if err != nil {
		l.Error("Failed to get IPv4 BPF map", zap.Error(err))
		return 1
	}
	mV6, err := runner.GetMap("ipv6_connection_tracker")
	if err != nil {
		l.Error("Failed to get IPv6 BPF map", zap.Error(err))
		return 1
	}

	if err := runner.LoadProgram("cgroup_count_ingress"); err != nil {
		l.Error("Failed to load ingress BPF program", zap.Error(err))
		return 1
	}
	if err := runner.LoadProgram("cgroup_count_egress"); err != nil {
		l.Error("Failed to load egress BPF program", zap.Error(err))
		return 1
	}

	// Attach once to root cgroup v2 so all host and container cgroups (including
	// future containers) are tracked immediately with zero per-container link leaks.
	if err := runner.AttachCgroup("cgroup_count_ingress", cgroupRoot); err != nil {
		l.Error("Failed to attach ingress cgroup program", zap.String("cgroupRoot", cgroupRoot), zap.Error(err))
		return 1
	}
	if err := runner.AttachCgroup("cgroup_count_egress", cgroupRoot); err != nil {
		l.Error("Failed to attach egress cgroup program", zap.String("cgroupRoot", cgroupRoot), zap.Error(err))
		return 1
	}
	l.Info("Attached cgroup_skb ingress/egress programs to root cgroup", zap.String("path", cgroupRoot))

	ct := tracker.NewConnectionTracker(ctx, tracker.Config{
		ExpirationDuration: connTTL,
		CheckInterval:      tracker.DefaultCheckInterval,
		MaxEntries:         maxConns,
		DNSBpfPath:         dnsBpfPath,
	}, l)
	defer ct.Close()

	historyStore, err := history.NewHistoryStore(historyPath, 7*24*time.Hour, 1*time.Second, l)
	if err != nil {
		l.Error("Failed to open history store", zap.String("path", historyPath), zap.Error(err))
		return 1
	}
	defer func() {
		if closeErr := historyStore.Close(); closeErr != nil {
			l.Warn("Error closing history store", zap.Error(closeErr))
		}
	}()
	historyStore.AttachTracker(ct)

	entries, keys, loadErr := historyStore.LoadConnections(connTTL)
	if loadErr != nil {
		l.Warn("Failed to load persisted connections", zap.Error(loadErr))
	} else if len(entries) > 0 {
		seeded := ct.SeedEntries(entries, keys)
		l.Info("Seeded non-expired connections from history database", zap.Int("count", seeded))
	}

	if err := historyStore.TakeSnapshot(ct); err != nil {
		l.Warn("Failed to take initial snapshot", zap.Error(err))
	}
	historyStore.StartSnapshotTicker(ctx, ct)

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	ifaces := newIfaceResolver(ct.ContainerResolver())
	if cr := ct.ContainerResolver(); cr != nil {
		cr.SetOnRefresh(func() {
			ifaces.refresh()
			ct.BackfillContainers(ifaces.Resolve)
		})
	}
	server := &output.Server{
		Addr:           listenAddr,
		Port:           listenPort,
		Tracker:        ct,
		History:        historyStore,
		WebDir:         webDir,
		AllowedOrigins: allowedOrigins,
		Logger:         l,
	}

	var wg sync.WaitGroup
	serverErrCh := make(chan error, 1)

	// Stream ingress DNS/mDNS responses from all host and container network namespaces
	// (including 127.0.0.11 Docker DNS, 127.0.0.53 systemd-resolved, and VPN tunnels).
	var dnsRingBuf *bpf.RingBuffer
	dnsEventsCh := make(chan []byte, 1024)
	if rb, rbErr := runner.InitRingBuf("dns_events", dnsEventsCh); rbErr != nil {
		l.Warn("Cgroup DNS ring buffer unavailable; relying on AF_PACKET DNS sniffer", zap.Error(rbErr))
	} else {
		dnsRingBuf = rb
		dnsRingBuf.Poll(100)
		l.Info("Started multi-namespace cgroup DNS ring buffer consumer")
		wg.Add(1)
		go func() {
			defer wg.Done()
			for raw := range dnsEventsCh {
				if cgroupID, payload, isTCP, ok := resolver.ParseDNSEvent(raw); ok {
					ct.Resolver().IngestDNSPayload(cgroupID, payload, isTCP)
				}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		if srvErr := server.Run(runCtx); srvErr != nil {
			serverErrCh <- srvErr
			cancelRun()
		}
		close(serverErrCh)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		pollLoop(runCtx, mV4, mV6, ct, ifaces, l)
	}()

	<-runCtx.Done()
	l.Info("Shutdown signal received; draining workers cleanly")

	// Close the BPF ring buffer first so its polling thread stops and closes dnsEventsCh.
	if dnsRingBuf != nil {
		dnsRingBuf.Close()
	}

	// Wait for HTTP server, DNS ring buffer consumer, and BPF map poll loop to finish
	// BEFORE defers close historyStore, tracker, and BPF module (eliminates C use-after-free).
	wg.Wait()

	if srvErr := <-serverErrCh; srvErr != nil {
		l.Error("HTTP server exited with error", zap.Error(srvErr))
		return 1
	}

	l.Info("Shutdown complete")
	return 0
}

func pollLoop(
	ctx context.Context,
	mV4 *bpf.BPFMap,
	mV6 *bpf.BPFMap,
	ct *tracker.ConnectionTracker,
	ifaces *ifaceResolver,
	l *zap.Logger,
) {
	pollTicker := time.NewTicker(1 * time.Second)
	defer pollTicker.Stop()

	ifaceTicker := time.NewTicker(30 * time.Second)
	defer ifaceTicker.Stop()

	var drainerV4, drainerV6 mapDrainer

	for {
		select {
		case <-ctx.Done():
			return
		case <-ifaceTicker.C:
			ifaces.refresh()
		case <-pollTicker.C:
			drainerV4.drain(mV4, network.IPV4, ct, ifaces, l)
			drainerV6.drain(mV6, network.IPV6, ct, ifaces, l)
		}
	}
}

func main() {
	os.Exit(run())
}
