package tracker

import (
	"context"
	"encoding/binary"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/containermeta"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/network"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/resolver"
	"go.uber.org/zap"
)

const (
	DefaultExpirationDuration = 24 * time.Hour
	DefaultCheckInterval      = 5 * time.Minute
	DefaultMaxEntries         = 50000
	connectionStatsSize       = 16

	needSrcHost uint8 = 1 << 0
	needDstHost uint8 = 1 << 1
)

type Config struct {
	ExpirationDuration time.Duration
	CheckInterval      time.Duration
	MaxEntries         int
	DNSBpfPath         string
	DNSInterface       string
	DisableDocker      bool
	DisableDNSSniffer  bool
	// Optional pre-built Resolver (primarily for testing). If nil, one is created.
	Resolver *resolver.Resolver
}

type ConnectionStats struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

type Connection struct {
	ConnectionStats
	Saddr     string                       `json:"saddr"`
	Daddr     string                       `json:"addr"`
	IfIndex   uint32                       `json:"ifindex"`
	IfName    string                       `json:"ifname"`
	CgroupID  uint64                       `json:"cgroupId"`
	Direction uint8                        `json:"direction"`
	Proto     uint8                        `json:"proto"`
	SHost     []string                     `json:"sHost"`
	DHost     []string                     `json:"dHost"`
	Container *containermeta.ContainerInfo `json:"container,omitempty"`
	Type      int                          `json:"type"`
}

type Entry struct {
	Connection     Connection `json:"connection"`
	LastUpdated    int64      `json:"last_updated"`
	sHostFinalized bool
	dHostFinalized bool
}

type ConnectionKey = [64]byte

type KeyedEntry struct {
	Key   ConnectionKey
	Entry Entry
}

type IntervalDelta struct {
	BytesIn    uint64
	BytesOut   uint64
	PacketsIn  uint64
	PacketsOut uint64
}

type ConnectionTracker struct {
	mu          sync.RWMutex
	entries     map[ConnectionKey]Entry
	dirty       map[ConnectionKey]struct{}
	deleted     map[ConnectionKey]struct{}
	pendingByIP map[string]map[ConnectionKey]uint8
	deltas      IntervalDelta

	expirationDuration time.Duration
	checkInterval      time.Duration
	maxEntries         int

	l                 *zap.Logger
	resolver          *resolver.Resolver
	ownsResolver      bool
	containerResolver *containermeta.Resolver

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// ParseConnectionStats parses either a single 16-byte connection_stats struct
// or a per-CPU array of 16-byte structs (summing all CPU slots).
func ParseConnectionStats(raw []byte) (ConnectionStats, error) {
	if len(raw) < connectionStatsSize || len(raw)%connectionStatsSize != 0 {
		return ConnectionStats{}, fmt.Errorf("invalid connection_stats length %d", len(raw))
	}
	var total ConnectionStats
	for off := 0; off < len(raw); off += connectionStatsSize {
		total.Packets += binary.NativeEndian.Uint64(raw[off : off+8])
		total.Bytes += binary.NativeEndian.Uint64(raw[off+8 : off+16])
	}
	return total, nil
}

func NewConnectionTracker(parentCtx context.Context, cfg Config, l *zap.Logger) *ConnectionTracker {
	if l == nil {
		l = zap.NewNop()
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if cfg.ExpirationDuration <= 0 {
		cfg.ExpirationDuration = DefaultExpirationDuration
	}
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = DefaultCheckInterval
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = DefaultMaxEntries
	}

	ctx, cancel := context.WithCancel(parentCtx)

	r := cfg.Resolver
	ownsResolver := false
	if r == nil {
		r = resolver.NewResolver(ctx, l)
		ownsResolver = true
	}
	if !cfg.DisableDNSSniffer && cfg.DNSBpfPath != "" {
		if err := r.StartDNSSniffer(ctx, cfg.DNSInterface, cfg.DNSBpfPath); err != nil {
			l.Warn("Failed to start DNS sniffer; continuing without AF_PACKET passive DNS", zap.Error(err))
		}
	}

	var containerResolver *containermeta.Resolver
	if !cfg.DisableDocker {
		var err error
		containerResolver, err = containermeta.NewResolver(ctx, l, 30*time.Second)
		if err != nil {
			l.Warn("Docker metadata resolver unavailable; tracking without container labels", zap.Error(err))
		}
	}

	ct := &ConnectionTracker{
		entries:            make(map[ConnectionKey]Entry),
		dirty:              make(map[ConnectionKey]struct{}),
		deleted:            make(map[ConnectionKey]struct{}),
		pendingByIP:        make(map[string]map[ConnectionKey]uint8),
		expirationDuration: cfg.ExpirationDuration,
		checkInterval:      cfg.CheckInterval,
		maxEntries:         cfg.MaxEntries,
		l:                  l,
		resolver:           r,
		ownsResolver:       ownsResolver,
		containerResolver:  containerResolver,
		ctx:                ctx,
		cancel:             cancel,
	}

	r.SetCallbacks(ct.onPTRResolved, ct.onPassiveDNS)

	ct.wg.Add(1)
	go func() {
		defer ct.wg.Done()
		ct.monitor(ctx)
	}()

	return ct
}

// Close stops background monitoring, container discovery, the DNS sniffer, and async resolvers.
func (m *ConnectionTracker) Close() {
	if m.cancel != nil {
		m.cancel()
	}
	m.wg.Wait()
	if m.containerResolver != nil {
		m.containerResolver.SetOnRefresh(nil)
		m.containerResolver.Close()
	}
	if m.resolver != nil {
		if m.ownsResolver {
			m.resolver.Close()
		} else {
			m.resolver.SetCallbacks(nil, nil)
		}
	}
}

func (m *ConnectionTracker) ExpirationDuration() time.Duration {
	return m.expirationDuration
}

func (m *ConnectionTracker) Resolver() *resolver.Resolver {
	return m.resolver
}

func (m *ConnectionTracker) ContainerResolver() *containermeta.Resolver {
	return m.containerResolver
}

// InterfaceContainers returns a non-blocking snapshot of running containers attached to
// host interfaces (veths and Docker bridges), or nil if Docker metadata is unavailable.
func (m *ConnectionTracker) InterfaceContainers() map[string][]containermeta.ContainerInfo {
	if m == nil || m.containerResolver == nil {
		return nil
	}
	return m.containerResolver.InterfaceContainers()
}

// ResolveContainer performs a strictly non-blocking in-memory lookup for container metadata.
// If the cgroup ID is unknown, it triggers an asynchronous background refresh (rate-limited).
func (m *ConnectionTracker) ResolveContainer(cgroupID uint64) *containermeta.ContainerInfo {
	if m == nil || m.containerResolver == nil || cgroupID == 0 {
		return nil
	}
	if info := m.containerResolver.LookupCgroupID(cgroupID); info != nil {
		return info
	}
	m.containerResolver.TriggerRefreshAsync(m.ctx, 15*time.Second)
	return nil
}

// Store records a delta observation for key k without blocking on network/Docker I/O.
// Hostnames are captured at the time of resolution (either immediately from cache or
// backfilled once when the initial async lookup finishes) and are never overwritten later.
func (m *ConnectionTracker) Store(k ConnectionKey, v Connection) {
	nowMs := time.Now().UnixMilli()

	if v.Container == nil && v.CgroupID != 0 {
		v.Container = m.ResolveContainer(v.CgroupID)
	}

	sIP := resolver.CanonicalIP(v.Saddr)
	dIP := resolver.CanonicalIP(v.Daddr)

	var enqueueSrc string
	var enqueueDst string

	m.mu.Lock()

	switch v.Direction {
	case network.DirectionIngress:
		m.deltas.BytesIn += v.Bytes
		m.deltas.PacketsIn += v.Packets
	case network.DirectionEgress:
		m.deltas.BytesOut += v.Bytes
		m.deltas.PacketsOut += v.Packets
	}

	var sFinalized bool
	var dFinalized bool

	if existingEntry, ok := m.entries[k]; ok {
		existing := existingEntry.Connection
		v.Packets += existing.Packets
		v.Bytes += existing.Bytes

		// Preserve already-resolved or finalized hostnames without re-querying or overwriting.
		if hasHosts(existing.SHost) {
			v.SHost = existing.SHost
			sFinalized = true
		} else if existingEntry.sHostFinalized {
			v.SHost = []string{""}
			sFinalized = true
		} else {
			v.SHost, sFinalized, enqueueSrc = m.resolveOrQueueLocked(k, v.CgroupID, sIP, needSrcHost)
		}

		if hasHosts(existing.DHost) {
			v.DHost = existing.DHost
			dFinalized = true
		} else if existingEntry.dHostFinalized {
			v.DHost = []string{""}
			dFinalized = true
		} else {
			v.DHost, dFinalized, enqueueDst = m.resolveOrQueueLocked(k, v.CgroupID, dIP, needDstHost)
		}

		if v.Container == nil && existing.Container != nil {
			// Preserve container identity and resolved host veth if the container just stopped
			// and dropped out of Docker metadata while final packets drained.
			v.Container = existing.Container
			if existing.IfIndex != 0 {
				v.IfIndex = existing.IfIndex
			}
			if existing.IfName != "" {
				v.IfName = existing.IfName
			}
		} else if v.IfName == "" {
			v.IfName = existing.IfName
		}
	} else {
		if len(m.entries) >= m.maxEntries {
			m.evictLocked(nowMs)
		}

		if hasHosts(v.SHost) {
			v.SHost = cloneStrings(v.SHost)
			sFinalized = true
		} else {
			v.SHost, sFinalized, enqueueSrc = m.resolveOrQueueLocked(k, v.CgroupID, sIP, needSrcHost)
		}

		if hasHosts(v.DHost) {
			v.DHost = cloneStrings(v.DHost)
			dFinalized = true
		} else {
			v.DHost, dFinalized, enqueueDst = m.resolveOrQueueLocked(k, v.CgroupID, dIP, needDstHost)
		}
	}

	m.entries[k] = Entry{
		Connection:     v,
		LastUpdated:    nowMs,
		sHostFinalized: sFinalized,
		dHostFinalized: dFinalized,
	}
	m.dirty[k] = struct{}{}
	delete(m.deleted, k)

	m.mu.Unlock()

	if m.resolver == nil {
		return
	}

	if enqueueSrc != "" && enqueueSrc == enqueueDst {
		m.dispatchLookup(k, enqueueSrc, needSrcHost|needDstHost)
		return
	}
	if enqueueSrc != "" {
		m.dispatchLookup(k, enqueueSrc, needSrcHost)
	}
	if enqueueDst != "" {
		m.dispatchLookup(k, enqueueDst, needDstHost)
	}
}

// resolveOrQueueLocked checks in-memory caches (never blocking I/O) and registers k as
// waiting on canonicalIP if an async PTR lookup is needed. Caller must hold m.mu.
func (m *ConnectionTracker) resolveOrQueueLocked(
	k ConnectionKey,
	cgroupID uint64,
	canonicalIP string,
	bit uint8,
) (hosts []string, finalized bool, toEnqueue string) {
	if canonicalIP == "" || m.resolver == nil {
		return []string{""}, true, ""
	}
	cached, resolved := m.resolver.LookupCachedForCgroup(cgroupID, canonicalIP)
	if hasHosts(cached) {
		m.removePendingLocked(canonicalIP, k, bit)
		return cached, true, ""
	}
	if resolved {
		m.removePendingLocked(canonicalIP, k, bit)
		return []string{""}, true, ""
	}
	m.addPendingLocked(canonicalIP, k, bit)
	return []string{""}, false, canonicalIP
}

func (m *ConnectionTracker) dispatchLookup(k ConnectionKey, ip string, bit uint8) {
	hosts, status := m.resolver.EnqueueLookup(ip)
	switch status {
	case resolver.EnqueueCached:
		// Resolved concurrently between releasing m.mu and calling EnqueueLookup.
		m.onPTRResolved(ip, hosts, true)
	case resolver.EnqueueDropped:
		// Queue was full; stop waiting for this callback so pendingByIP stays accurate,
		// leaving the entry unfinalized so a future packet can retry once space frees up.
		m.mu.Lock()
		m.removePendingLocked(ip, k, bit)
		m.mu.Unlock()
	}
}

func (m *ConnectionTracker) addPendingLocked(ip string, k ConnectionKey, bit uint8) {
	if ip == "" {
		return
	}
	waiters := m.pendingByIP[ip]
	if waiters == nil {
		waiters = make(map[ConnectionKey]uint8)
		m.pendingByIP[ip] = waiters
	}
	waiters[k] |= bit
}

func (m *ConnectionTracker) removePendingLocked(ip string, k ConnectionKey, bit uint8) {
	if ip == "" {
		return
	}
	waiters := m.pendingByIP[ip]
	if waiters == nil {
		return
	}
	rem := waiters[k] &^ bit
	if rem == 0 {
		delete(waiters, k)
	} else {
		waiters[k] = rem
	}
	if len(waiters) == 0 {
		delete(m.pendingByIP, ip)
	}
}

// onPTRResolved backfills waiting connections once an async PTR lookup finishes
// (or a passive PTR is sniffed) and marks updated entries dirty so SQLite persists them.
func (m *ConnectionTracker) onPTRResolved(ip string, hostnames []string, final bool) {
	if ip == "" {
		return
	}
	resolved := hasHosts(hostnames)
	if !resolved && !final {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Do not let a delayed negative PTR completion wipe pendingByIP if a newer lookup
	// for ip is already queued/in flight (e.g. after a negative-cache eviction).
	if !resolved && final && m.resolver != nil && m.resolver.IsInflight(ip) {
		return
	}

	waiters := m.pendingByIP[ip]
	if len(waiters) == 0 {
		return
	}

	for k, mask := range waiters {
		entry, ok := m.entries[k]
		if !ok {
			continue
		}
		changed := false
		if mask&needSrcHost != 0 {
			if resolved && !hasHosts(entry.Connection.SHost) {
				entry.Connection.SHost = cloneStrings(hostnames)
				changed = true
			}
			if resolved || final {
				entry.sHostFinalized = true
			}
		}
		if mask&needDstHost != 0 {
			if resolved && !hasHosts(entry.Connection.DHost) {
				entry.Connection.DHost = cloneStrings(hostnames)
				changed = true
			}
			if resolved || final {
				entry.dHostFinalized = true
			}
		}
		m.entries[k] = entry
		if changed {
			m.dirty[k] = struct{}{}
			delete(m.deleted, k)
		}
	}

	delete(m.pendingByIP, ip)
}

// onPassiveDNS backfills any connection currently awaiting initial resolution for ip
// (catching the race where a DNS response is processed immediately after the first packet).
// Already-resolved connections are never overwritten.
func (m *ConnectionTracker) onPassiveDNS(cgroupID uint64, ip string, hostnames []string) {
	if ip == "" || !hasHosts(hostnames) {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	waiters := m.pendingByIP[ip]
	if len(waiters) == 0 {
		return
	}

	for k, mask := range waiters {
		entry, ok := m.entries[k]
		if !ok {
			delete(waiters, k)
			continue
		}
		if cgroupID != 0 && entry.Connection.CgroupID != 0 && entry.Connection.CgroupID != cgroupID {
			continue
		}
		changed := false
		if mask&needSrcHost != 0 && !hasHosts(entry.Connection.SHost) {
			entry.Connection.SHost = cloneStrings(hostnames)
			entry.sHostFinalized = true
			changed = true
		}
		if mask&needDstHost != 0 && !hasHosts(entry.Connection.DHost) {
			entry.Connection.DHost = cloneStrings(hostnames)
			entry.dHostFinalized = true
			changed = true
		}
		if changed {
			m.entries[k] = entry
			m.dirty[k] = struct{}{}
			delete(m.deleted, k)
		}
		delete(waiters, k)
	}

	if len(waiters) == 0 {
		delete(m.pendingByIP, ip)
	}
}

func hasHosts(hosts []string) bool {
	for _, h := range hosts {
		if h != "" {
			return true
		}
	}
	return false
}

func cloneStrings(src []string) []string {
	out := make([]string, len(src))
	copy(out, src)
	return out
}

// DrainIntervalDeltas atomically returns and resets bytes/packets deltas accumulated since last call.
func (m *ConnectionTracker) DrainIntervalDeltas() IntervalDelta {
	m.mu.Lock()
	d := m.deltas
	m.deltas = IntervalDelta{}
	m.mu.Unlock()
	return d
}

// RestoreIntervalDeltas adds previously drained deltas back into the accumulator when
// persisting a snapshot fails, preventing silent traffic loss.
func (m *ConnectionTracker) RestoreIntervalDeltas(d IntervalDelta) {
	if d.BytesIn == 0 && d.BytesOut == 0 && d.PacketsIn == 0 && d.PacketsOut == 0 {
		return
	}
	m.mu.Lock()
	m.deltas.BytesIn += d.BytesIn
	m.deltas.BytesOut += d.BytesOut
	m.deltas.PacketsIn += d.PacketsIn
	m.deltas.PacketsOut += d.PacketsOut
	m.mu.Unlock()
}

// DrainDirty returns all connections created/modified and keys deleted since the last flush.
func (m *ConnectionTracker) DrainDirty() (upserts []KeyedEntry, deletes []ConnectionKey) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.dirty) > 0 {
		upserts = make([]KeyedEntry, 0, len(m.dirty))
		for k := range m.dirty {
			if entry, ok := m.entries[k]; ok {
				upserts = append(upserts, KeyedEntry{Key: k, Entry: entry})
			}
		}
		m.dirty = make(map[ConnectionKey]struct{})
	}

	if len(m.deleted) > 0 {
		deletes = make([]ConnectionKey, 0, len(m.deleted))
		for k := range m.deleted {
			deletes = append(deletes, k)
		}
		m.deleted = make(map[ConnectionKey]struct{})
	}

	return upserts, deletes
}

// RestoreDirty re-queues upserts and deletes after a failed persistence attempt so the next
// flush retries them, without clobbering newer state changes on the same keys.
func (m *ConnectionTracker) RestoreDirty(upserts []KeyedEntry, deletes []ConnectionKey) {
	if len(upserts) == 0 && len(deletes) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, item := range upserts {
		if _, exists := m.entries[item.Key]; exists {
			if _, isDeleted := m.deleted[item.Key]; !isDeleted {
				m.dirty[item.Key] = struct{}{}
			}
		}
	}
	for _, k := range deletes {
		if _, exists := m.entries[k]; !exists {
			if _, isDirty := m.dirty[k]; !isDirty {
				m.deleted[k] = struct{}{}
			}
		}
	}
}

// BackfillContainers upgrades tracked entries whose CgroupID was initially unmapped
// (e.g. cold container metadata cache) once Docker metadata becomes available, correcting
// container labels and host veth interface attribution without splitting keys.
func (m *ConnectionTracker) BackfillContainers(resolveIface func(rawIfIndex uint32, c *containermeta.ContainerInfo) (uint32, string)) int {
	if m == nil || m.containerResolver == nil {
		return 0
	}

	type candidate struct {
		key       ConnectionKey
		cgroupID  uint64
		rawIfIdx  uint32
		connType  int
	}

	m.mu.RLock()
	var candidates []candidate
	for k, entry := range m.entries {
		if entry.Connection.Container == nil && entry.Connection.CgroupID != 0 {
			candidates = append(candidates, candidate{
				key:      k,
				cgroupID: entry.Connection.CgroupID,
				rawIfIdx: rawIfIndexFromKey(k, entry.Connection.Type, entry.Connection.IfIndex),
				connType: entry.Connection.Type,
			})
		}
	}
	m.mu.RUnlock()

	if len(candidates) == 0 {
		return 0
	}

	type upgrade struct {
		key       ConnectionKey
		container *containermeta.ContainerInfo
		ifIdx     uint32
		ifName    string
	}
	var upgrades []upgrade
	for _, cand := range candidates {
		info := m.containerResolver.LookupCgroupID(cand.cgroupID)
		if info == nil {
			continue
		}
		resIdx := cand.rawIfIdx
		resName := ""
		if resolveIface != nil {
			resIdx, resName = resolveIface(cand.rawIfIdx, info)
		}
		upgrades = append(upgrades, upgrade{
			key:       cand.key,
			container: info,
			ifIdx:     resIdx,
			ifName:    resName,
		})
	}
	if len(upgrades) == 0 {
		return 0
	}

	updated := 0
	m.mu.Lock()
	for _, u := range upgrades {
		entry, ok := m.entries[u.key]
		if !ok || entry.Connection.Container != nil {
			continue
		}
		entry.Connection.Container = u.container
		if u.ifIdx != 0 {
			entry.Connection.IfIndex = u.ifIdx
		}
		if u.ifName != "" {
			entry.Connection.IfName = u.ifName
		}
		m.entries[u.key] = entry
		m.dirty[u.key] = struct{}{}
		delete(m.deleted, u.key)
		updated++
	}
	m.mu.Unlock()
	return updated
}

func rawIfIndexFromKey(k ConnectionKey, connType int, fallback uint32) uint32 {
	switch connType {
	case network.IPV4:
		if parsed, err := network.ParseIPv4Key(k[:network.IPv4KeySize]); err == nil {
			return parsed.IfIndex
		}
	case network.IPV6:
		if parsed, err := network.ParseIPv6Key(k[:network.IPv6KeySize]); err == nil {
			return parsed.IfIndex
		}
	}
	return fallback
}

// SnapshotConnections returns a copy of all currently tracked connections.
func (m *ConnectionTracker) SnapshotConnections() []Connection {
	m.mu.RLock()
	conns := make([]Connection, 0, len(m.entries))
	for _, entry := range m.entries {
		conns = append(conns, entry.Connection)
	}
	m.mu.RUnlock()
	return conns
}

// Len returns the current number of tracked connections.
func (m *ConnectionTracker) Len() int {
	m.mu.RLock()
	n := len(m.entries)
	m.mu.RUnlock()
	return n
}

// SeedEntries loads persisted entries into memory, filtering out expired records
// and enforcing the maxEntries cap (keeping the most recently updated entries).
// Already-resolved hostnames are frozen; unresolved seeded entries do not trigger
// startup PTR storms, and will attempt resolution once if the flow becomes active again.
func (m *ConnectionTracker) SeedEntries(entries []Entry, keys []ConnectionKey) int {
	n := len(entries)
	if len(keys) < n {
		n = len(keys)
	}
	if n == 0 {
		return 0
	}

	cutoff := time.Now().Add(-m.expirationDuration).UnixMilli()
	valid := make([]KeyedEntry, 0, n)
	dirtyKeys := make([]ConnectionKey, 0)
	for i := 0; i < n; i++ {
		if entries[i].LastUpdated < cutoff {
			continue
		}
		conn := entries[i].Connection
		if conn.Direction == network.DirectionUnknown {
			conn.Direction = network.DirectionIngress
		}
		enriched := false
		if !hasHosts(conn.SHost) {
			if m.resolver != nil {
				if hosts, ok := m.resolver.LookupCachedForCgroup(conn.CgroupID, conn.Saddr); ok && hasHosts(hosts) {
					conn.SHost = hosts
					enriched = true
				}
			}
			if len(conn.SHost) == 0 {
				conn.SHost = []string{""}
			}
		}
		if !hasHosts(conn.DHost) {
			if m.resolver != nil {
				if hosts, ok := m.resolver.LookupCachedForCgroup(conn.CgroupID, conn.Daddr); ok && hasHosts(hosts) {
					conn.DHost = hosts
					enriched = true
				}
			}
			if len(conn.DHost) == 0 {
				conn.DHost = []string{""}
			}
		}
		valid = append(valid, KeyedEntry{
			Key: keys[i],
			Entry: Entry{
				Connection:     conn,
				LastUpdated:    entries[i].LastUpdated,
				sHostFinalized: hasHosts(conn.SHost),
				dHostFinalized: hasHosts(conn.DHost),
			},
		})
		if enriched {
			dirtyKeys = append(dirtyKeys, keys[i])
		}
	}

	if len(valid) > m.maxEntries {
		sort.Slice(valid, func(i, j int) bool {
			return valid[i].Entry.LastUpdated > valid[j].Entry.LastUpdated
		})
		valid = valid[:m.maxEntries]
	}

	m.mu.Lock()
	nowMs := time.Now().UnixMilli()
	for _, item := range valid {
		if _, exists := m.entries[item.Key]; !exists && len(m.entries) >= m.maxEntries {
			m.evictLocked(nowMs)
		}
		m.entries[item.Key] = item.Entry
		delete(m.deleted, item.Key)
	}
	for _, k := range dirtyKeys {
		if _, exists := m.entries[k]; exists {
			m.dirty[k] = struct{}{}
			delete(m.deleted, k)
		}
	}
	m.mu.Unlock()
	return len(valid)
}

func (m *ConnectionTracker) monitor(ctx context.Context) {
	ticker := time.NewTicker(m.checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			m.expireStale(time.Now().UnixMilli())
		case <-ctx.Done():
			return
		}
	}
}

func (m *ConnectionTracker) deleteEntryLocked(k ConnectionKey, entry Entry) {
	delete(m.entries, k)
	delete(m.dirty, k)
	m.deleted[k] = struct{}{}
	if !entry.sHostFinalized {
		m.removePendingLocked(resolver.CanonicalIP(entry.Connection.Saddr), k, needSrcHost)
	}
	if !entry.dHostFinalized {
		m.removePendingLocked(resolver.CanonicalIP(entry.Connection.Daddr), k, needDstHost)
	}
}

func (m *ConnectionTracker) expireStale(nowMs int64) int {
	cutoff := nowMs - m.expirationDuration.Milliseconds()
	expired := 0

	m.mu.Lock()
	for k, entry := range m.entries {
		if entry.LastUpdated <= cutoff {
			m.deleteEntryLocked(k, entry)
			expired++
		}
	}
	m.mu.Unlock()
	return expired
}

// evictLocked first purges expired entries; if still at capacity, evicts the oldest ~10%.
func (m *ConnectionTracker) evictLocked(nowMs int64) {
	cutoff := nowMs - m.expirationDuration.Milliseconds()
	for k, entry := range m.entries {
		if entry.LastUpdated <= cutoff {
			m.deleteEntryLocked(k, entry)
		}
	}
	if len(m.entries) < m.maxEntries {
		return
	}

	type ageItem struct {
		key         ConnectionKey
		lastUpdated int64
	}
	items := make([]ageItem, 0, len(m.entries))
	for k, entry := range m.entries {
		items = append(items, ageItem{key: k, lastUpdated: entry.LastUpdated})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].lastUpdated < items[j].lastUpdated
	})

	evictCount := m.maxEntries / 10
	if evictCount < 1 {
		evictCount = 1
	}
	if evictCount > len(items) {
		evictCount = len(items)
	}
	for i := 0; i < evictCount; i++ {
		k := items[i].key
		if entry, ok := m.entries[k]; ok {
			m.deleteEntryLocked(k, entry)
		}
	}
}
