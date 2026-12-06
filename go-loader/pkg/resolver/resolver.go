package resolver

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

const (
	positiveCacheTTL    = 24 * time.Hour
	negativeCacheTTL    = 6 * time.Hour
	negativeTimeoutTTL  = 5 * time.Minute
	defaultMaxEntries   = 65536
	cacheSweepPeriod    = 5 * time.Minute
	ptrWorkerCount      = 24
	ptrQueueCapacity    = 8192
	priorityPtrQueueCap = 1024
	ptrLookupTimeout    = 3 * time.Second
)

// EnqueueStatus describes the outcome of attempting to schedule an async PTR lookup.
type EnqueueStatus int

const (
	// EnqueueQueued means the IP is now queued or already in flight; OnResolve will fire.
	EnqueueQueued EnqueueStatus = iota
	// EnqueueCached means the IP was already resolved (positively or negatively) in memory.
	EnqueueCached
	// EnqueueDropped means the PTR queue was completely full and the lookup was not scheduled.
	EnqueueDropped
)

// OnResolveFunc is called without holding any Resolver lock when a PTR lookup finishes
// (or a passive PTR response is sniffed). When final is true and hostnames is empty,
// the PTR lookup completed with a negative result.
type OnResolveFunc func(ip string, hostnames []string, final bool)

// OnPassiveDNSFunc is called without holding any Resolver lock when a passive forward
// DNS response maps an IP to hostnames. cgroupID is 0 when observed outside cgroup_skb.
type OnPassiveDNSFunc func(cgroupID uint64, ip string, hostnames []string)

type cacheEntry struct {
	hostnames []string
	expiresAt time.Time
	negative  bool
}

type ttlCache struct {
	mu         sync.RWMutex
	entries    map[string]cacheEntry
	maxEntries int
}

func newTTLCache(maxEntries int) *ttlCache {
	if maxEntries <= 0 {
		maxEntries = defaultMaxEntries
	}
	return &ttlCache{
		entries:    make(map[string]cacheEntry),
		maxEntries: maxEntries,
	}
}

func (c *ttlCache) get(key string, now time.Time) (hostnames []string, negative bool, ok bool) {
	c.mu.RLock()
	entry, exists := c.entries[key]
	c.mu.RUnlock()
	if !exists || now.After(entry.expiresAt) {
		return nil, false, false
	}
	if entry.negative {
		return nil, true, true
	}
	out := make([]string, len(entry.hostnames))
	copy(out, entry.hostnames)
	return out, false, true
}

func (c *ttlCache) set(key string, hostnames []string, ttl time.Duration, negative bool, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxEntries {
		c.evictLocked(now)
	}

	var stored []string
	if !negative && len(hostnames) > 0 {
		stored = make([]string, len(hostnames))
		copy(stored, hostnames)
	}
	c.entries[key] = cacheEntry{
		hostnames: stored,
		expiresAt: now.Add(ttl),
		negative:  negative,
	}
}

func (c *ttlCache) sweep(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.entries {
		if now.After(e.expiresAt) {
			delete(c.entries, k)
		}
	}
}

func (c *ttlCache) clear() {
	c.mu.Lock()
	c.entries = make(map[string]cacheEntry)
	c.mu.Unlock()
}

func (c *ttlCache) len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// evictLocked removes all expired entries first; if still at capacity, evicts
// the oldest ~10% of entries by expiration time.
func (c *ttlCache) evictLocked(now time.Time) {
	for k, e := range c.entries {
		if now.After(e.expiresAt) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) < c.maxEntries {
		return
	}

	type kv struct {
		key       string
		expiresAt time.Time
	}
	all := make([]kv, 0, len(c.entries))
	for k, e := range c.entries {
		all = append(all, kv{key: k, expiresAt: e.expiresAt})
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].expiresAt.Before(all[j].expiresAt)
	})

	evictCount := c.maxEntries / 10
	if evictCount < 1 {
		evictCount = 1
	}
	if evictCount > len(all) {
		evictCount = len(all)
	}
	for i := 0; i < evictCount; i++ {
		delete(c.entries, all[i].key)
	}
}

type ptrJob struct {
	ip  string
	gen uint64
}

// Resolver provides non-blocking cached hostname resolution backed by
// /etc/hosts, per-cgroup and global passive DNS/mDNS sniffing, and a prioritized
// asynchronous bounded PTR worker pool.
type Resolver struct {
	hostsMu            sync.RWMutex
	hosts              map[string][]string
	localIPsMu         sync.RWMutex
	localIPs           map[string]struct{}
	localHostname      string
	cgroupPassiveCache *ttlCache
	passiveCache       *ttlCache
	ptrCache           *ttlCache
	logger             *zap.Logger

	ptrLookup func(ctx context.Context, ip string) ([]string, error)

	inflightMu       sync.Mutex
	inflight         map[string]uint64
	nextGen          uint64
	priorityPtrQueue chan ptrJob
	ptrQueue         chan ptrJob

	cbMu         sync.RWMutex
	onResolve    OnResolveFunc
	onPassiveDNS OnPassiveDNSFunc

	snifferMu sync.Mutex
	sniffer   *DNSSniffer
	closed    bool

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewResolver creates a Resolver with background cache sweeping and async PTR workers.
func NewResolver(ctx context.Context, logger *zap.Logger) *Resolver {
	return NewResolverWithLookup(ctx, logger, defaultMaxEntries, func(c context.Context, ip string) ([]string, error) {
		return net.DefaultResolver.LookupAddr(c, ip)
	})
}

// NewResolverWithLookup creates a Resolver with a custom PTR lookup function and cache bound.
func NewResolverWithLookup(
	ctx context.Context,
	logger *zap.Logger,
	maxEntries int,
	ptrLookup func(ctx context.Context, ip string) ([]string, error),
) *Resolver {
	return newResolverWithLookup(ctx, logger, maxEntries, ptrLookup)
}

func newResolverWithLookup(
	ctx context.Context,
	logger *zap.Logger,
	maxEntries int,
	ptrLookup func(ctx context.Context, ip string) ([]string, error),
) *Resolver {
	if logger == nil {
		logger = zap.NewNop()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rCtx, cancel := context.WithCancel(ctx)
	r := &Resolver{
		hosts:              make(map[string][]string),
		localIPs:           make(map[string]struct{}),
		cgroupPassiveCache: newTTLCache(maxEntries),
		passiveCache:       newTTLCache(maxEntries),
		ptrCache:           newTTLCache(maxEntries),
		logger:             logger,
		ptrLookup:          ptrLookup,
		inflight:           make(map[string]uint64),
		priorityPtrQueue:   make(chan ptrJob, priorityPtrQueueCap),
		ptrQueue:           make(chan ptrJob, ptrQueueCapacity),
		cancel:             cancel,
	}
	r.loadHostsFile("/etc/hosts")
	r.loadLocalInterfaceIPs()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.sweepLoop(rCtx)
	}()

	for i := 0; i < ptrWorkerCount; i++ {
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			r.ptrWorker(rCtx)
		}()
	}

	return r
}

// SetCallbacks registers notification callbacks invoked when async PTR lookups or
// passive DNS observations complete. Callbacks are always called without holding any Resolver lock.
func (r *Resolver) SetCallbacks(onResolve OnResolveFunc, onPassiveDNS OnPassiveDNSFunc) {
	r.cbMu.Lock()
	r.onResolve = onResolve
	r.onPassiveDNS = onPassiveDNS
	r.cbMu.Unlock()
}

// StartDNSSniffer starts a single passive DNS sniffer socket covering all host interfaces
// (or a specific interface if iface is non-empty).
func (r *Resolver) StartDNSSniffer(ctx context.Context, iface string, bpfPath string) error {
	r.snifferMu.Lock()
	if r.closed {
		r.snifferMu.Unlock()
		return errors.New("resolver is closed")
	}
	r.snifferMu.Unlock()

	sniffer := NewDNSSniffer(r, iface, r.logger)
	if err := sniffer.Start(ctx, bpfPath); err != nil {
		return err
	}

	r.snifferMu.Lock()
	if r.closed {
		r.snifferMu.Unlock()
		sniffer.Stop()
		return errors.New("resolver is closed")
	}
	old := r.sniffer
	r.sniffer = sniffer
	r.snifferMu.Unlock()

	if old != nil {
		old.Stop()
	}
	return nil
}

// StopDNSSniffer stops the active DNS sniffer, if any.
func (r *Resolver) StopDNSSniffer() {
	r.snifferMu.Lock()
	s := r.sniffer
	r.sniffer = nil
	r.snifferMu.Unlock()
	if s != nil {
		s.Stop()
	}
}

// Close stops the DNS sniffer, cancels background workers, and waits for them to exit.
func (r *Resolver) Close() {
	r.snifferMu.Lock()
	r.closed = true
	s := r.sniffer
	r.sniffer = nil
	r.snifferMu.Unlock()

	if s != nil {
		s.Stop()
	}
	if r.cancel != nil {
		r.cancel()
	}
	r.wg.Wait()
}

// IngestDNSPayload parses a raw DNS or mDNS message (UDP or single-segment TCP) and records
// all discovered IP -> hostname mappings into the passive caches.
func (r *Resolver) IngestDNSPayload(cgroupID uint64, payload []byte, isTCP bool) {
	if len(payload) == 0 {
		return
	}
	msg := payload
	if isTCP {
		var ok bool
		msg, ok = unwrapTCPDNS(payload)
		if !ok {
			return
		}
	}

	records := ParseDNSRecords(msg)
	for _, rec := range records {
		if rec.FromPTR {
			r.RecordPassivePTR(rec.IP, rec.Hostname)
		} else {
			r.RecordPassiveDNSForCgroup(cgroupID, rec.IP, rec.Hostname)
		}
	}
}

// RecordPassiveDNS stores a global IP -> hostname mapping observed passively from DNS responses.
func (r *Resolver) RecordPassiveDNS(ip net.IP, hostname string) {
	r.RecordPassiveDNSForCgroup(0, ip, hostname)
}

// RecordPassiveDNSForCgroup stores an IP -> hostname mapping observed passively from DNS/mDNS
// responses, attributing it both to the receiving socket's cgroup (when non-zero) and globally.
func (r *Resolver) RecordPassiveDNSForCgroup(cgroupID uint64, ip net.IP, hostname string) {
	if ip == nil {
		return
	}
	clean := normalizeHostname(hostname)
	if clean == "" || isServiceOrReverseName(clean) {
		return
	}
	canonical := canonicalIP(ip.String())
	if canonical == "" {
		return
	}

	now := time.Now()
	hosts := []string{clean}
	if cgroupID != 0 {
		r.cgroupPassiveCache.set(cgroupCacheKey(cgroupID, canonical), hosts, positiveCacheTTL, false, now)
	}
	r.passiveCache.set(canonical, hosts, positiveCacheTTL, false, now)

	r.notifyPassiveDNS(cgroupID, canonical, hosts)
}

// RecordPassivePTR stores a PTR mapping observed passively on the wire without
// overriding forward passive DNS entries.
func (r *Resolver) RecordPassivePTR(ip net.IP, hostname string) {
	if ip == nil {
		return
	}
	clean := normalizeHostname(hostname)
	if clean == "" || isServiceOrReverseName(clean) {
		return
	}
	canonical := canonicalIP(ip.String())
	if canonical == "" {
		return
	}

	now := time.Now()
	hosts := []string{clean}
	r.ptrCache.set(canonical, hosts, positiveCacheTTL, false, now)
	r.notifyResolve(canonical, hosts, false)
}

// LookupCached resolves an IP purely from local memory without any network I/O.
func (r *Resolver) LookupCached(ip string) ([]string, bool) {
	return r.LookupCachedForCgroup(0, ip)
}

// LookupCachedForCgroup resolves an IP purely from local memory without any network I/O.
// Resolution order:
//  1. /etc/hosts
//  2. Per-cgroup passive DNS cache (when cgroupID != 0)
//  3. Global passive DNS cache
//  4. Local PTR cache (positive or negative)
//  5. Special unresolvable IP check (unspecified / link-local / IPv6 multicast / broadcast)
//
// Returns (hostnames, resolved). When resolved is true and hostnames is nil,
// a negative result is cached (or the IP is unresolvable) and callers do not need to enqueue PTR.
func (r *Resolver) LookupCachedForCgroup(cgroupID uint64, ip string) ([]string, bool) {
	canonical := canonicalIP(ip)
	if canonical == "" {
		return nil, true
	}

	if hosts := r.lookupHosts(canonical); len(hosts) > 0 {
		return hosts, true
	}

	now := time.Now()
	if cgroupID != 0 {
		if hosts, _, ok := r.cgroupPassiveCache.get(cgroupCacheKey(cgroupID, canonical), now); ok && len(hosts) > 0 {
			return hosts, true
		}
	}

	if hosts, _, ok := r.passiveCache.get(canonical, now); ok && len(hosts) > 0 {
		return hosts, true
	}

	if hosts, neg, ok := r.ptrCache.get(canonical, now); ok {
		if neg {
			return nil, true
		}
		return hosts, true
	}

	if isUnresolvableSpecialIP(canonical) {
		return nil, true
	}

	return nil, false
}

// lookupPTRCached checks non-cgroup-scoped resolution sources (/etc/hosts, PTR cache,
// and special unresolvable IPs) without leaking another cgroup's passive DNS mapping.
func (r *Resolver) lookupPTRCached(canonical string) ([]string, bool) {
	if canonical == "" {
		return nil, true
	}
	if hosts := r.lookupHosts(canonical); len(hosts) > 0 {
		return hosts, true
	}
	now := time.Now()
	if hosts, neg, ok := r.ptrCache.get(canonical, now); ok {
		if neg {
			return nil, true
		}
		return hosts, true
	}
	if isUnresolvableSpecialIP(canonical) {
		return nil, true
	}
	return nil, false
}

// IsInflight reports whether an async PTR lookup for ip is currently queued or running.
func (r *Resolver) IsInflight(ip string) bool {
	canonical := canonicalIP(ip)
	if canonical == "" {
		return false
	}
	r.inflightMu.Lock()
	_, pending := r.inflight[canonical]
	r.inflightMu.Unlock()
	return pending
}

// EnqueueLookup schedules an asynchronous PTR lookup if the IP is not already
// cached (positively or negatively) and not already in flight. Never blocks.
// Returns (cachedHosts, status): when status == EnqueueCached, cachedHosts holds any resolved names.
func (r *Resolver) EnqueueLookup(ip string) ([]string, EnqueueStatus) {
	canonical := canonicalIP(ip)
	if canonical == "" {
		return nil, EnqueueCached
	}
	if hosts, resolved := r.lookupPTRCached(canonical); resolved {
		return hosts, EnqueueCached
	}

	// Compute priority outside inflightMu to preserve strict lock hierarchy.
	priority := r.isPriorityIP(canonical)

	r.inflightMu.Lock()
	if _, pending := r.inflight[canonical]; pending {
		r.inflightMu.Unlock()
		return nil, EnqueueQueued
	}

	r.nextGen++
	job := ptrJob{ip: canonical, gen: r.nextGen}

	// Perform non-blocking channel push while holding inflightMu so inflight[ip] is
	// never transiently visible for a lookup that gets dropped on a full queue.
	if priority {
		select {
		case r.priorityPtrQueue <- job:
			r.inflight[canonical] = job.gen
			r.inflightMu.Unlock()
			return nil, EnqueueQueued
		default:
			// Priority queue full; fall through to standard queue.
		}
	}

	select {
	case r.ptrQueue <- job:
		r.inflight[canonical] = job.gen
		r.inflightMu.Unlock()
		return nil, EnqueueQueued
	default:
		r.inflightMu.Unlock()
		return nil, EnqueueDropped
	}
}

// LookupAddr performs a synchronous lookup respecting the cache hierarchy:
// 1. /etc/hosts, 2. Passive DNS cache, 3. Local PTR cache, 4. Live PTR lookup (cached).
func (r *Resolver) LookupAddr(ctx context.Context, ip string) ([]string, error) {
	canonical := canonicalIP(ip)
	if canonical == "" {
		return nil, fmt.Errorf("invalid IP address %q", ip)
	}

	if hosts, resolved := r.LookupCached(canonical); resolved {
		if len(hosts) > 0 {
			return hosts, nil
		}
		return nil, fmt.Errorf("no reverse DNS found for %s (cached)", canonical)
	}

	lookupCtx, cancel := context.WithTimeout(ctx, ptrLookupTimeout)
	defer cancel()

	rawNames, err := r.ptrLookup(lookupCtx, canonical)
	names := normalizeHostnames(rawNames)
	now := time.Now()
	if err == nil && len(names) > 0 {
		r.ptrCache.set(canonical, names, positiveCacheTTL, false, now)
		return names, nil
	}

	if fallback := r.localHostFallback(canonical); len(fallback) > 0 {
		r.ptrCache.set(canonical, fallback, positiveCacheTTL, false, now)
		return fallback, nil
	}

	r.ptrCache.set(canonical, nil, negativeTTLForError(err), true, now)
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("no reverse DNS found for %s", canonical)
}

func (r *Resolver) ptrWorker(ctx context.Context) {
	for {
		// Always check high-priority local/host queue first so bulk public/torrent
		// traffic cannot starve host or LAN reverse DNS resolution.
		select {
		case <-ctx.Done():
			return
		case job := <-r.priorityPtrQueue:
			r.resolvePTR(ctx, job)
			continue
		default:
		}

		select {
		case <-ctx.Done():
			return
		case job := <-r.priorityPtrQueue:
			r.resolvePTR(ctx, job)
		case job := <-r.ptrQueue:
			r.resolvePTR(ctx, job)
		}
	}
}

func (r *Resolver) resolvePTR(ctx context.Context, job ptrJob) {
	ip := job.ip
	// Re-check PTR/hosts cache only (never cross-cgroup passive DNS) to preserve cgroup isolation.
	if hosts, resolved := r.lookupPTRCached(ip); resolved {
		r.clearInflight(ip, job.gen)
		r.notifyResolve(ip, hosts, true)
		return
	}

	lookupCtx, cancel := context.WithTimeout(ctx, ptrLookupTimeout)
	defer cancel()

	rawNames, err := r.ptrLookup(lookupCtx, ip)
	if ctx.Err() != nil {
		r.clearInflight(ip, job.gen)
		return
	}

	names := normalizeHostnames(rawNames)
	now := time.Now()
	if err == nil && len(names) > 0 {
		r.ptrCache.set(ip, names, positiveCacheTTL, false, now)
		r.clearInflight(ip, job.gen)
		r.logger.Debug("Async PTR resolved", zap.String("ip", ip), zap.Strings("hostnames", names))
		r.notifyResolve(ip, names, true)
		return
	}

	if fallback := r.localHostFallback(ip); len(fallback) > 0 {
		r.ptrCache.set(ip, fallback, positiveCacheTTL, false, now)
		r.clearInflight(ip, job.gen)
		r.logger.Debug("Async PTR fell back to local hostname", zap.String("ip", ip), zap.Strings("hostnames", fallback))
		r.notifyResolve(ip, fallback, true)
		return
	}

	r.ptrCache.set(ip, nil, negativeTTLForError(err), true, now)
	r.clearInflight(ip, job.gen)
	if err != nil {
		r.logger.Debug("Async PTR lookup missed", zap.String("ip", ip), zap.Error(err))
	}
	r.notifyResolve(ip, nil, true)
}

func (r *Resolver) clearInflight(ip string, gen uint64) {
	r.inflightMu.Lock()
	if cur, ok := r.inflight[ip]; ok && cur == gen {
		delete(r.inflight, ip)
	}
	r.inflightMu.Unlock()
}

func (r *Resolver) notifyResolve(ip string, hostnames []string, final bool) {
	r.cbMu.RLock()
	cb := r.onResolve
	r.cbMu.RUnlock()
	if cb != nil {
		cb(ip, hostnames, final)
	}
}

func (r *Resolver) notifyPassiveDNS(cgroupID uint64, ip string, hostnames []string) {
	r.cbMu.RLock()
	cb := r.onPassiveDNS
	r.cbMu.RUnlock()
	if cb != nil {
		cb(cgroupID, ip, hostnames)
	}
}

func (r *Resolver) sweepLoop(ctx context.Context) {
	ticker := time.NewTicker(cacheSweepPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			r.cgroupPassiveCache.sweep(now)
			r.passiveCache.sweep(now)
			r.ptrCache.sweep(now)
		}
	}
}

func (r *Resolver) loadHostsFile(path string) {
	file, err := os.Open(path)
	if err != nil {
		r.logger.Warn("Failed to open hosts file", zap.String("path", path), zap.Error(err))
		return
	}
	defer file.Close()

	loaded := make(map[string][]string)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if idx := strings.Index(line, "#"); idx != -1 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		canonical := canonicalIP(fields[0])
		if canonical == "" {
			continue
		}
		loaded[canonical] = append(loaded[canonical], fields[1:]...)
	}

	for ip, names := range loaded {
		loaded[ip] = normalizeHostnames(names)
	}

	r.hostsMu.Lock()
	r.hosts = loaded
	r.hostsMu.Unlock()

	r.logger.Info("Loaded hosts file", zap.String("path", path), zap.Int("entries", len(loaded)))
}

func (r *Resolver) loadLocalInterfaceIPs() {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = ""
	}
	hostname = normalizeHostname(hostname)

	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return
	}

	localIPs := make(map[string]struct{}, len(addrs))
	for _, addr := range addrs {
		var ip net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			continue
		}
		if canonical := canonicalIP(ip.String()); canonical != "" {
			localIPs[canonical] = struct{}{}
		}
	}

	r.localIPsMu.Lock()
	r.localIPs = localIPs
	r.localHostname = hostname
	r.localIPsMu.Unlock()
}

func (r *Resolver) isLocalHostIP(canonical string) bool {
	r.localIPsMu.RLock()
	_, ok := r.localIPs[canonical]
	r.localIPsMu.RUnlock()
	return ok
}

func (r *Resolver) localHostFallback(canonical string) []string {
	r.localIPsMu.RLock()
	_, ok := r.localIPs[canonical]
	host := r.localHostname
	r.localIPsMu.RUnlock()
	if !ok || host == "" {
		return nil
	}
	return []string{host}
}

func (r *Resolver) isPriorityIP(canonical string) bool {
	if r.isLocalHostIP(canonical) {
		return true
	}
	parsed := net.ParseIP(canonical)
	if parsed == nil {
		return false
	}
	return parsed.IsPrivate()
}

func (r *Resolver) lookupHosts(ip string) []string {
	r.hostsMu.RLock()
	hostnames, ok := r.hosts[ip]
	if !ok || len(hostnames) == 0 {
		r.hostsMu.RUnlock()
		return nil
	}
	out := make([]string, len(hostnames))
	copy(out, hostnames)
	r.hostsMu.RUnlock()
	return out
}

func normalizeHostnames(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, name := range raw {
		clean := normalizeHostname(name)
		if clean == "" || isServiceOrReverseName(clean) {
			continue
		}
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func negativeTTLForError(err error) time.Duration {
	if isTransientLookupErr(err) {
		return negativeTimeoutTTL
	}
	return negativeCacheTTL
}

func isTransientLookupErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return false
		}
		return dnsErr.IsTimeout || dnsErr.IsTemporary
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return netErr.Timeout()
	}
	return false
}

// isUnresolvableSpecialIP returns true for non-unicast/link-local/unspecified addresses
// that never have meaningful DNS PTR records and would only waste PTR worker slots.
func isUnresolvableSpecialIP(canonical string) bool {
	ip := net.ParseIP(canonical)
	if ip == nil {
		return true
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// Limited broadcast 255.255.255.255
		return v4[0] == 255 && v4[1] == 255 && v4[2] == 255 && v4[3] == 255
	}
	// IPv6 multicast (e.g. ff02::fb, ff02::1)
	return ip.IsMulticast()
}

func cgroupCacheKey(cgroupID uint64, canonical string) string {
	return strconv.FormatUint(cgroupID, 16) + "|" + canonical
}

// CanonicalIP normalizes an IPv4 or IPv6 string to its canonical representation.
func CanonicalIP(ipStr string) string {
	return canonicalIP(ipStr)
}

func canonicalIP(ipStr string) string {
	parsed := net.ParseIP(strings.TrimSpace(ipStr))
	if parsed == nil {
		return ""
	}
	if v4 := parsed.To4(); v4 != nil {
		return v4.String()
	}
	return parsed.String()
}
