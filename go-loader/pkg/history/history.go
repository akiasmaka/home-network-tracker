package history

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/containermeta"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/network"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/resolver"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/tracker"
	"go.uber.org/zap"
)

type Snapshot struct {
	Timestamp     int64   `json:"timestamp"`
	Summary       Summary `json:"summary"`
	BytesInDelta  uint64  `json:"bytesInDelta"`
	BytesOutDelta uint64  `json:"bytesOutDelta"`
	DurationMs    int64   `json:"durationMs"`
}

// HistoryPoint is a lightweight, uniformly-bucketed time-series point returned by /api/history.
type HistoryPoint struct {
	Timestamp      int64   `json:"timestamp"`
	BytesIn        uint64  `json:"bytesIn"`
	BytesOut       uint64  `json:"bytesOut"`
	BytesInPerSec  float64 `json:"bytesInPerSec"`
	BytesOutPerSec float64 `json:"bytesOutPerSec"`
	DurationMs     int64   `json:"durationMs"`
}

type Summary struct {
	TotalConnections int                         `json:"totalConnections"`
	BytesIn          uint64                      `json:"bytesIn"`
	BytesOut         uint64                      `json:"bytesOut"`
	PacketsIn        uint64                      `json:"packetsIn"`
	PacketsOut       uint64                      `json:"packetsOut"`
	UniqueIPs        int                         `json:"uniqueIps"`
	UniqueSrcIPs     int                         `json:"uniqueSrcIps"`
	UniqueDstIPs     int                         `json:"uniqueDstIps"`
	PerInterface     map[string]InterfaceSummary `json:"perInterface"`
	PerProtocol      map[string]uint64           `json:"perProtocol"`
	PerContainer     map[string]ContainerSummary `json:"perContainer"`
	TopTalkers       []Talker                    `json:"topTalkers"`
}

type InterfaceContainer struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type InterfaceSummary struct {
	Connections int                  `json:"connections"`
	BytesIn     uint64               `json:"bytesIn"`
	BytesOut    uint64               `json:"bytesOut"`
	PacketsIn   uint64               `json:"packetsIn"`
	PacketsOut  uint64               `json:"packetsOut"`
	Containers  []InterfaceContainer `json:"containers,omitempty"`
}

// SummarizeOptions supplies optional live topology and cached DNS lookups to SummarizeConnectionsWithOptions.
type SummarizeOptions struct {
	InterfaceContainers map[string][]containermeta.ContainerInfo
	ResolveHost         func(ip string) string
}

// SummarizeOptionsFromTracker builds non-blocking summary enrichment options from a ConnectionTracker.
func SummarizeOptionsFromTracker(ct *tracker.ConnectionTracker) SummarizeOptions {
	if ct == nil {
		return SummarizeOptions{}
	}
	opts := SummarizeOptions{
		InterfaceContainers: ct.InterfaceContainers(),
	}
	if r := ct.Resolver(); r != nil {
		opts.ResolveHost = func(ip string) string {
			hosts, resolved := r.LookupCached(ip)
			if h := firstNonEmptyHost(hosts); h != "" {
				return h
			}
			if !resolved {
				if cached, status := r.EnqueueLookup(ip); status == resolver.EnqueueCached {
					return firstNonEmptyHost(cached)
				}
			}
			return ""
		}
	}
	return opts
}

type Talker struct {
	Addr  string `json:"addr"`
	Host  string `json:"host,omitempty"`
	Bytes uint64 `json:"bytes"`
}

type ContainerSummary struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Image           string   `json:"image"`
	Pid             int      `json:"pid"`
	Connections     int      `json:"connections"`
	BytesIn         uint64   `json:"bytesIn"`
	BytesOut        uint64   `json:"bytesOut"`
	PacketsIn       uint64   `json:"packetsIn"`
	PacketsOut      uint64   `json:"packetsOut"`
	TopDestinations []Talker `json:"topDestinations"`
}

// HistoryStore manages time-series snapshots and incremental connection persistence in SQLite.
type HistoryStore struct {
	db      *DB
	tracker *tracker.ConnectionTracker
	l       *zap.Logger

	retention           time.Duration
	interval            time.Duration
	connSaveInterval    time.Duration
	maintenanceInterval time.Duration

	snapMu  sync.Mutex
	flushMu sync.Mutex

	stateMu         sync.Mutex
	lastSnapshotAt  time.Time
	lastConnSave    time.Time
	lastMaintenance time.Time
	closed          bool

	summaryMu     sync.RWMutex
	latestSummary Summary
	hasSummary    bool

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewHistoryStore(dbPath string, retention, interval time.Duration, l *zap.Logger) (*HistoryStore, error) {
	if l == nil {
		l = zap.NewNop()
	}
	if retention <= 0 {
		retention = 7 * 24 * time.Hour
	}
	if interval <= 0 {
		interval = time.Second
	}

	db, err := OpenDB(dbPath)
	if err != nil {
		return nil, fmt.Errorf("open history db: %w", err)
	}
	now := time.Now()
	return &HistoryStore{
		db:                  db,
		retention:           retention,
		interval:            interval,
		l:                   l,
		connSaveInterval:    30 * time.Second,
		maintenanceInterval: 60 * time.Second,
		lastConnSave:        now,
		lastMaintenance:     now,
	}, nil
}

// AttachTracker binds the ConnectionTracker used for persistence and snapshots.
func (h *HistoryStore) AttachTracker(ct *tracker.ConnectionTracker) {
	h.stateMu.Lock()
	h.tracker = ct
	h.stateMu.Unlock()
}

// Close stops the background ticker goroutine, flushes pending connection changes,
// checkpoints the WAL, and closes SQLite cleanly.
func (h *HistoryStore) Close() error {
	h.stateMu.Lock()
	h.closed = true
	cancel := h.cancel
	h.cancel = nil
	h.stateMu.Unlock()

	if cancel != nil {
		cancel()
	}
	h.wg.Wait()

	if err := h.FlushConnections(); err != nil {
		h.l.Warn("Failed to flush connections on close", zap.Error(err))
	}
	if err := h.db.Checkpoint("TRUNCATE"); err != nil {
		h.l.Debug("Final WAL checkpoint failed", zap.Error(err))
	}
	return h.db.Close()
}

// LoadConnections reads persisted non-expired connections from SQLite.
func (h *HistoryStore) LoadConnections(maxAge time.Duration) ([]tracker.Entry, []tracker.ConnectionKey, error) {
	cutoffMs := int64(0)
	if maxAge > 0 {
		cutoffMs = time.Now().Add(-maxAge).UnixMilli()
	}
	return h.db.LoadConnections(cutoffMs)
}

// LatestSummary returns the most recently computed connection summary (avoids recomputing per WS tick).
func (h *HistoryStore) LatestSummary() (Summary, bool) {
	h.summaryMu.RLock()
	defer h.summaryMu.RUnlock()
	return h.latestSummary, h.hasSummary
}

// TakeSnapshot computes a summary and records exact interval traffic deltas.
func (h *HistoryStore) TakeSnapshot(ct *tracker.ConnectionTracker) error {
	if ct == nil {
		return fmt.Errorf("tracker is nil")
	}

	h.snapMu.Lock()

	now := time.Now()
	nowMs := now.UnixMilli()

	h.stateMu.Lock()
	durationMs := h.interval.Milliseconds()
	if !h.lastSnapshotAt.IsZero() {
		elapsed := now.Sub(h.lastSnapshotAt).Milliseconds()
		if elapsed > 0 {
			durationMs = elapsed
		}
	}
	h.lastSnapshotAt = now
	if h.tracker == nil {
		h.tracker = ct
	}
	shouldSaveConns := now.Sub(h.lastConnSave) >= h.connSaveInterval
	if shouldSaveConns {
		h.lastConnSave = now
	}
	shouldMaintain := now.Sub(h.lastMaintenance) >= h.maintenanceInterval
	if shouldMaintain {
		h.lastMaintenance = now
	}
	h.stateMu.Unlock()

	delta := ct.DrainIntervalDeltas()
	connections := ct.SnapshotConnections()
	summary := SummarizeConnectionsWithOptions(connections, SummarizeOptionsFromTracker(ct))

	h.summaryMu.Lock()
	h.latestSummary = summary
	h.hasSummary = true
	h.summaryMu.Unlock()

	snapshot := Snapshot{
		Timestamp:     nowMs,
		Summary:       summary,
		BytesInDelta:  delta.BytesIn,
		BytesOutDelta: delta.BytesOut,
		DurationMs:    durationMs,
	}

	if err := h.db.InsertSnapshot(snapshot); err != nil {
		// Restore drained interval deltas so a transient SQLite failure never loses traffic bytes.
		ct.RestoreIntervalDeltas(delta)
		h.snapMu.Unlock()
		return fmt.Errorf("insert snapshot: %w", err)
	}
	h.snapMu.Unlock()

	if shouldSaveConns {
		if err := h.FlushConnections(); err != nil {
			h.l.Warn("Failed to save connection deltas", zap.Error(err))
		}
	}

	if shouldMaintain {
		if err := h.db.Downsample(nowMs); err != nil {
			h.l.Warn("Downsample failed; skipping prune to preserve un-downsampled data", zap.Error(err))
		} else if err := h.db.Prune(nowMs, h.retention.Milliseconds()); err != nil {
			h.l.Warn("Prune failed", zap.Error(err))
		}
		if err := h.db.Checkpoint("PASSIVE"); err != nil {
			h.l.Debug("WAL checkpoint failed", zap.Error(err))
		}
	}

	return nil
}

// StartSnapshotTicker starts the periodic snapshot goroutine cleanly managed by Close().
func (h *HistoryStore) StartSnapshotTicker(parentCtx context.Context, ct *tracker.ConnectionTracker) {
	ctx, cancel := context.WithCancel(parentCtx)

	h.stateMu.Lock()
	if h.closed {
		h.stateMu.Unlock()
		cancel()
		return
	}
	oldCancel := h.cancel
	h.tracker = ct
	h.cancel = cancel
	// Increment WaitGroup inside stateMu so Close() can never race h.wg.Wait() with h.wg.Add(1).
	h.wg.Add(1)
	h.stateMu.Unlock()

	if oldCancel != nil {
		oldCancel()
	}

	go func() {
		defer h.wg.Done()
		ticker := time.NewTicker(h.interval)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				if err := h.TakeSnapshot(ct); err != nil {
					h.l.Warn("Snapshot failed", zap.Error(err))
				}
			case <-ctx.Done():
				return
			}
		}
	}()
}

// GetHistoryPoints returns lightweight, uniformly-bucketed throughput points for rangeDuration.
func (h *HistoryStore) GetHistoryPoints(rangeDuration time.Duration) ([]HistoryPoint, error) {
	nowMs := time.Now().UnixMilli()
	return h.db.QueryHistoryPoints(rangeDuration, nowMs)
}

// FlushConnections incrementally persists modified/deleted tracker entries and prunes expired rows.
func (h *HistoryStore) FlushConnections() error {
	h.flushMu.Lock()
	defer h.flushMu.Unlock()

	h.stateMu.Lock()
	ct := h.tracker
	h.stateMu.Unlock()

	if ct == nil {
		return nil
	}

	upserts, deletes := ct.DrainDirty()
	expireBeforeMs := time.Now().Add(-ct.ExpirationDuration()).UnixMilli()
	if err := h.db.SaveConnectionsDelta(upserts, deletes, expireBeforeMs); err != nil {
		ct.RestoreDirty(upserts, deletes)
		return err
	}
	return nil
}

// SummarizeConnections aggregates live connection records into dashboard/WS summary metrics.
func SummarizeConnections(conns []tracker.Connection) Summary {
	return SummarizeConnectionsWithOptions(conns, SummarizeOptions{})
}

// SummarizeConnectionsWithOptions aggregates live connection records and enriches interfaces
// with attached container topology and top talkers with cached DNS hostnames.
func SummarizeConnectionsWithOptions(conns []tracker.Connection, opts SummarizeOptions) Summary {
	perInterface := make(map[string]InterfaceSummary)
	perProtocol := make(map[string]uint64)
	perContainer := make(map[string]ContainerSummary)
	containerPeers := make(map[string]map[string]uint64)
	ifaceContainerBytes := make(map[string]map[string]uint64)
	ifaceContainerNames := make(map[string]map[string]string)
	srcIPs := make(map[string]struct{})
	dstIPs := make(map[string]struct{})
	allIPs := make(map[string]struct{})
	talkerBytes := make(map[string]uint64)
	peerHostBytes := make(map[string]map[string]uint64)

	summary := Summary{
		TotalConnections: len(conns),
		PerInterface:     perInterface,
		PerProtocol:      perProtocol,
		PerContainer:     perContainer,
	}

	for _, conn := range conns {
		if conn.Saddr != "" {
			srcIPs[conn.Saddr] = struct{}{}
			allIPs[conn.Saddr] = struct{}{}
		}
		if conn.Daddr != "" {
			dstIPs[conn.Daddr] = struct{}{}
			allIPs[conn.Daddr] = struct{}{}
		}

		containerKey := "host"
		containerName := "Host"
		containerImage := ""
		containerPid := 0
		if conn.Container != nil {
			if conn.Container.ID != "" {
				containerKey = conn.Container.ID
			}
			if conn.Container.Name != "" {
				containerName = conn.Container.Name
			} else if conn.Container.ID != "" {
				containerName = conn.Container.ID
			}
			containerImage = conn.Container.Image
			containerPid = conn.Container.Pid
		}

		container := perContainer[containerKey]
		if container.ID == "" {
			container.ID = containerKey
		}
		if container.Name == "" {
			container.Name = containerName
		}
		if container.Image == "" && containerImage != "" {
			container.Image = containerImage
		}
		if container.Pid == 0 && containerPid != 0 {
			container.Pid = containerPid
		}
		container.Connections++

		// Attribute top talkers to the remote peer (Saddr for ingress, Daddr for egress).
		peer, host := remotePeer(conn)
		if peer != "" {
			talkerBytes[peer] += conn.Bytes
			if host != "" {
				hosts := peerHostBytes[peer]
				if hosts == nil {
					hosts = make(map[string]uint64)
					peerHostBytes[peer] = hosts
				}
				hosts[host] += conn.Bytes
			}
			bucket := containerPeers[containerKey]
			if bucket == nil {
				bucket = make(map[string]uint64)
				containerPeers[containerKey] = bucket
			}
			bucket[peer] += conn.Bytes
		}

		perProtocol[network.ProtocolLabel(conn.Proto)]++

		ifName := conn.IfName
		if ifName == "" {
			ifName = fmt.Sprintf("ifindex-%d", conn.IfIndex)
		}
		iface := perInterface[ifName]
		iface.Connections++

		if conn.Container != nil {
			cID := conn.Container.ID
			cName := conn.Container.Name
			if cID == "" {
				cID = cName
			}
			if cName == "" {
				cName = cID
			}
			if cID != "" {
				bytesBucket := ifaceContainerBytes[ifName]
				if bytesBucket == nil {
					bytesBucket = make(map[string]uint64)
					ifaceContainerBytes[ifName] = bytesBucket
				}
				bytesBucket[cID] += conn.Bytes

				nameBucket := ifaceContainerNames[ifName]
				if nameBucket == nil {
					nameBucket = make(map[string]string)
					ifaceContainerNames[ifName] = nameBucket
				}
				if nameBucket[cID] == "" || cName != cID {
					nameBucket[cID] = cName
				}
			}
		}

		switch conn.Direction {
		case network.DirectionIngress:
			summary.BytesIn += conn.Bytes
			summary.PacketsIn += conn.Packets
			iface.BytesIn += conn.Bytes
			iface.PacketsIn += conn.Packets
			container.BytesIn += conn.Bytes
			container.PacketsIn += conn.Packets
		case network.DirectionEgress:
			summary.BytesOut += conn.Bytes
			summary.PacketsOut += conn.Packets
			iface.BytesOut += conn.Bytes
			iface.PacketsOut += conn.Packets
			container.BytesOut += conn.Bytes
			container.PacketsOut += conn.Packets
		}

		perInterface[ifName] = iface
		perContainer[containerKey] = container
	}

	// Merge observed per-interface containers with Docker bridge/veth topology.
	for ifName, iface := range perInterface {
		merged := make(map[string]string)
		if attached, ok := opts.InterfaceContainers[ifName]; ok {
			for _, info := range attached {
				cID := info.ID
				cName := info.Name
				if cID == "" {
					cID = cName
				}
				if cName == "" {
					cName = cID
				}
				if cID != "" {
					merged[cID] = cName
				}
			}
		}
		if observed, ok := ifaceContainerNames[ifName]; ok {
			for cID, cName := range observed {
				if existing, exists := merged[cID]; !exists || existing == "" {
					merged[cID] = cName
				}
			}
		}
		if len(merged) > 0 {
			bytesByID := ifaceContainerBytes[ifName]
			list := make([]InterfaceContainer, 0, len(merged))
			for cID, cName := range merged {
				list = append(list, InterfaceContainer{ID: cID, Name: cName})
			}
			sort.Slice(list, func(i, j int) bool {
				bi := bytesByID[list[i].ID]
				bj := bytesByID[list[j].ID]
				if bi != bj {
					return bi > bj
				}
				li := strings.ToLower(list[i].Name)
				lj := strings.ToLower(list[j].Name)
				if li != lj {
					return li < lj
				}
				return list[i].ID < list[j].ID
			})
			iface.Containers = list
			perInterface[ifName] = iface
		}
	}

	// Deterministically select the highest-volume hostname for each remote peer IP.
	peerHost := make(map[string]string, len(peerHostBytes))
	for peer, hosts := range peerHostBytes {
		var bestHost string
		var bestBytes uint64
		for host, b := range hosts {
			if bestHost == "" || b > bestBytes || (b == bestBytes && host < bestHost) {
				bestHost = host
				bestBytes = b
			}
		}
		if bestHost != "" {
			peerHost[peer] = bestHost
		}
	}

	// Memoized fallback DNS lookup invoked only for top talkers / top destinations lacking a host.
	var resolvedFallback map[string]string
	enrichTalkers := func(items []Talker) []Talker {
		if opts.ResolveHost == nil || len(items) == 0 {
			return items
		}
		if resolvedFallback == nil {
			resolvedFallback = make(map[string]string)
		}
		for i := range items {
			if items[i].Host != "" || items[i].Addr == "" {
				continue
			}
			host, seen := resolvedFallback[items[i].Addr]
			if !seen {
				host = cleanHostname(opts.ResolveHost(items[i].Addr))
				resolvedFallback[items[i].Addr] = host
			}
			items[i].Host = host
		}
		return items
	}

	for key, container := range perContainer {
		if peers, ok := containerPeers[key]; ok {
			container.TopDestinations = enrichTalkers(topTalkers(peers, peerHost, 3))
		} else {
			container.TopDestinations = []Talker{}
		}
		perContainer[key] = container
	}

	summary.UniqueIPs = len(allIPs)
	summary.UniqueSrcIPs = len(srcIPs)
	summary.UniqueDstIPs = len(dstIPs)
	summary.TopTalkers = enrichTalkers(topTalkers(talkerBytes, peerHost, 10))

	return summary
}

func remotePeer(conn tracker.Connection) (string, string) {
	if conn.Direction == network.DirectionIngress && conn.Saddr != "" {
		return conn.Saddr, firstNonEmptyHost(conn.SHost)
	}
	if conn.Daddr != "" {
		return conn.Daddr, firstNonEmptyHost(conn.DHost)
	}
	return conn.Saddr, firstNonEmptyHost(conn.SHost)
}

func firstNonEmptyHost(hosts []string) string {
	for _, h := range hosts {
		if clean := cleanHostname(h); clean != "" {
			return clean
		}
	}
	return ""
}

func cleanHostname(h string) string {
	return strings.TrimSuffix(strings.TrimSpace(h), ".")
}

func topTalkers(bytesByAddr map[string]uint64, hostByAddr map[string]string, limit int) []Talker {
	if limit <= 0 || len(bytesByAddr) == 0 {
		return []Talker{}
	}

	talkers := make([]Talker, 0, len(bytesByAddr))
	for addr, b := range bytesByAddr {
		talkers = append(talkers, Talker{Addr: addr, Host: hostByAddr[addr], Bytes: b})
	}

	sort.Slice(talkers, func(i, j int) bool {
		if talkers[i].Bytes == talkers[j].Bytes {
			return talkers[i].Addr < talkers[j].Addr
		}
		return talkers[i].Bytes > talkers[j].Bytes
	})

	if len(talkers) > limit {
		return talkers[:limit]
	}
	return talkers
}
