package tracker

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/containermeta"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/network"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/resolver"
	"go.uber.org/zap"
)

func TestParseConnectionStatsPerCPU(t *testing.T) {
	buf := make([]byte, 16*3)
	// CPU 0: 10 pkts, 1000 bytes
	binary.NativeEndian.PutUint64(buf[0:8], 10)
	binary.NativeEndian.PutUint64(buf[8:16], 1000)
	// CPU 1: 0 pkts, 0 bytes
	// CPU 2: 5 pkts, 500 bytes
	binary.NativeEndian.PutUint64(buf[32:40], 5)
	binary.NativeEndian.PutUint64(buf[40:48], 500)

	stats, err := ParseConnectionStats(buf)
	if err != nil {
		t.Fatalf("ParseConnectionStats failed: %v", err)
	}
	if stats.Packets != 15 || stats.Bytes != 1500 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	if _, err := ParseConnectionStats(make([]byte, 12)); err == nil {
		t.Fatal("expected error for malformed stats length")
	}
}

func TestTrackerPreservesCgroupIDAndEnforcesCap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ct := NewConnectionTracker(ctx, Config{
		ExpirationDuration: time.Hour,
		CheckInterval:      time.Hour,
		MaxEntries:         10,
		DisableDocker:      true,
		DisableDNSSniffer:  true,
	}, zap.NewNop())
	defer ct.Close()

	ct.Resolver().RecordPassiveDNS(net.ParseIP("93.184.216.34"), "example.com")

	k, err := network.EncodeIPKey(network.IPKey{
		CgroupID:  424242,
		Saddr:     "10.0.0.2",
		Daddr:     "93.184.216.34",
		IfIndex:   2,
		Proto:     6,
		Direction: network.DirectionEgress,
		Type:      network.IPV4,
	})
	if err != nil {
		t.Fatal(err)
	}

	ct.Store(k, Connection{
		ConnectionStats: ConnectionStats{Packets: 3, Bytes: 300},
		Saddr:           "10.0.0.2",
		Daddr:           "93.184.216.34",
		IfIndex:         2,
		IfName:          "eth0",
		CgroupID:        424242,
		Direction:       network.DirectionEgress,
		Proto:           6,
		Type:            network.IPV4,
	})
	ct.Store(k, Connection{
		ConnectionStats: ConnectionStats{Packets: 2, Bytes: 200},
		Saddr:           "10.0.0.2",
		Daddr:           "93.184.216.34",
		IfIndex:         2,
		IfName:          "eth0",
		CgroupID:        424242,
		Direction:       network.DirectionEgress,
		Proto:           6,
		Type:            network.IPV4,
	})

	conns := ct.SnapshotConnections()
	if len(conns) != 1 {
		t.Fatalf("expected 1 connection, got %d", len(conns))
	}
	if conns[0].CgroupID != 424242 {
		t.Fatalf("expected CgroupID=424242 to be preserved, got %d", conns[0].CgroupID)
	}
	if conns[0].Packets != 5 || conns[0].Bytes != 500 {
		t.Fatalf("expected accumulated 5/500, got %d/%d", conns[0].Packets, conns[0].Bytes)
	}
	if len(conns[0].DHost) != 1 || conns[0].DHost[0] != "example.com" {
		t.Fatalf("expected passive DNS dHost example.com, got %v", conns[0].DHost)
	}

	deltas := ct.DrainIntervalDeltas()
	if deltas.BytesOut != 500 || deltas.PacketsOut != 5 {
		t.Fatalf("unexpected interval deltas: %+v", deltas)
	}
	if again := ct.DrainIntervalDeltas(); again.BytesOut != 0 {
		t.Fatalf("expected drained deltas to reset, got %+v", again)
	}

	// Insert 25 distinct flows; tracker must stay bounded <= MaxEntries (10).
	for i := 0; i < 25; i++ {
		key, _ := network.EncodeIPKey(network.IPKey{
			CgroupID:  uint64(i + 1),
			Saddr:     "10.0.0.2",
			Daddr:     net.IPv4(198, 51, 100, byte(i+1)).String(),
			IfIndex:   2,
			Proto:     6,
			Direction: network.DirectionEgress,
			Type:      network.IPV4,
		})
		ct.Store(key, Connection{
			ConnectionStats: ConnectionStats{Packets: 1, Bytes: 64},
			Saddr:           "10.0.0.2",
			Daddr:           net.IPv4(198, 51, 100, byte(i+1)).String(),
			IfIndex:         2,
			CgroupID:        uint64(i + 1),
			Direction:       network.DirectionEgress,
			Proto:           6,
			Type:            network.IPV4,
		})
	}
	if ct.Len() > 10 {
		t.Fatalf("tracker exceeded MaxEntries cap: got %d want <= 10", ct.Len())
	}
	upserts, deletes := ct.DrainDirty()
	if len(upserts) == 0 || len(deletes) == 0 {
		t.Fatalf("expected dirty upserts (%d) and evicted deletes (%d)", len(upserts), len(deletes))
	}
}

func TestSeedEntriesSkipsExpiredAndConcurrentAccess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ct := NewConnectionTracker(ctx, Config{
		ExpirationDuration: time.Hour,
		CheckInterval:      time.Hour,
		MaxEntries:         100,
		DisableDocker:      true,
		DisableDNSSniffer:  true,
	}, zap.NewNop())
	defer ct.Close()

	now := time.Now().UnixMilli()
	kOld := ConnectionKey{1}
	kFresh := ConnectionKey{2}

	seeded := ct.SeedEntries(
		[]Entry{
			{Connection: Connection{Saddr: "10.0.0.1", Daddr: "1.1.1.1", Direction: network.DirectionEgress}, LastUpdated: now - (2 * time.Hour).Milliseconds()},
			{Connection: Connection{Saddr: "10.0.0.2", Daddr: "8.8.8.8", Direction: network.DirectionEgress}, LastUpdated: now - 1000},
		},
		[]ConnectionKey{kOld, kFresh},
	)
	if seeded != 1 || ct.Len() != 1 {
		t.Fatalf("expected only 1 non-expired seeded entry, got seeded=%d len=%d", seeded, ct.Len())
	}

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				var k ConnectionKey
				k[0] = byte(id)
				k[1] = byte(i)
				ct.Store(k, Connection{
					ConnectionStats: ConnectionStats{Packets: 1, Bytes: 100},
					Saddr:           "10.0.0.5",
					Daddr:           "1.1.1.1",
					Direction:       network.DirectionIngress,
					Proto:           17,
				})
				_ = ct.SnapshotConnections()
				_ = ct.DrainIntervalDeltas()
				_, _ = ct.DrainDirty()
			}
		}(g)
	}
	wg.Wait()
}

func TestAsyncPTRBackfillsExistingConnectionAndMarksDirty(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	unblock := make(chan struct{})
	var lookupCount atomic.Int32
	customRes := resolver.NewResolverWithLookup(ctx, zap.NewNop(), 128, func(_ context.Context, ip string) ([]string, error) {
		lookupCount.Add(1)
		<-unblock
		switch ip {
		case "198.51.100.10":
			return []string{"peer-alpha.example.net."}, nil
		case "198.51.100.11":
			return []string{"peer-beta.example.net."}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	})
	defer customRes.Close()

	ct := NewConnectionTracker(ctx, Config{
		ExpirationDuration: time.Hour,
		CheckInterval:      time.Hour,
		MaxEntries:         100,
		DisableDocker:      true,
		DisableDNSSniffer:  true,
		Resolver:           customRes,
	}, zap.NewNop())
	defer ct.Close()

	// Store a short-lived connection that never receives another packet.
	k := ConnectionKey{10}
	ct.Store(k, Connection{
		ConnectionStats: ConnectionStats{Packets: 1, Bytes: 120},
		Saddr:           "198.51.100.10",
		Daddr:           "198.51.100.11",
		Direction:       network.DirectionEgress,
		Proto:           6,
		Type:            network.IPV4,
	})

	// Drain dirty before PTR finishes (simulates SQLite flush while lookup is still in flight).
	upserts, _ := ct.DrainDirty()
	if len(upserts) != 1 || upserts[0].Entry.Connection.SHost[0] != "" || upserts[0].Entry.Connection.DHost[0] != "" {
		t.Fatalf("expected initial unresolved dirty entry, got %+v", upserts)
	}

	// Let async PTR workers finish.
	close(unblock)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conns := ct.SnapshotConnections()
		if len(conns) == 1 &&
			len(conns[0].SHost) == 1 && conns[0].SHost[0] == "peer-alpha.example.net" &&
			len(conns[0].DHost) == 1 && conns[0].DHost[0] == "peer-beta.example.net" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	conns := ct.SnapshotConnections()
	if len(conns) != 1 || conns[0].SHost[0] != "peer-alpha.example.net" || conns[0].DHost[0] != "peer-beta.example.net" {
		t.Fatalf("expected connection to be backfilled by async PTR, got %+v", conns)
	}

	// Backfill MUST have re-marked k dirty so SQLite persists the resolved hostnames even with no more packets.
	upserts2, _ := ct.DrainDirty()
	if len(upserts2) != 1 || upserts2[0].Entry.Connection.SHost[0] != "peer-alpha.example.net" ||
		upserts2[0].Entry.Connection.DHost[0] != "peer-beta.example.net" {
		t.Fatalf("expected backfilled connection to be marked dirty for persistence, got %+v", upserts2)
	}
}

func TestResolvedHostnamesAreFrozenAtResolveTime(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var ptrCalls atomic.Int32
	customRes := resolver.NewResolverWithLookup(ctx, zap.NewNop(), 128, func(_ context.Context, _ string) ([]string, error) {
		ptrCalls.Add(1)
		return nil, errors.New("nxdomain")
	})
	defer customRes.Close()

	ct := NewConnectionTracker(ctx, Config{
		ExpirationDuration: time.Hour,
		CheckInterval:      time.Hour,
		MaxEntries:         100,
		DisableDocker:      true,
		DisableDNSSniffer:  true,
		Resolver:           customRes,
	}, zap.NewNop())
	defer ct.Close()

	cdnIP := "203.0.113.20"
	customRes.RecordPassiveDNS(net.ParseIP(cdnIP), "site-a.example.com")

	k1 := ConnectionKey{1}
	ct.Store(k1, Connection{
		ConnectionStats: ConnectionStats{Packets: 1, Bytes: 100},
		Saddr:           "192.0.2.1",
		Daddr:           cdnIP,
		CgroupID:        100,
		Direction:       network.DirectionEgress,
		Proto:           6,
		Type:            network.IPV4,
	})

	// Later, passive DNS maps the same shared CDN IP to a different domain.
	customRes.RecordPassiveDNS(net.ParseIP(cdnIP), "site-b.example.com")

	// More packets arrive on k1 -> k1 MUST keep "site-a.example.com" (frozen at resolve time).
	ct.Store(k1, Connection{
		ConnectionStats: ConnectionStats{Packets: 2, Bytes: 200},
		Saddr:           "192.0.2.1",
		Daddr:           cdnIP,
		CgroupID:        100,
		Direction:       network.DirectionEgress,
		Proto:           6,
		Type:            network.IPV4,
	})

	// A brand new connection k2 to the same CDN IP gets "site-b.example.com".
	k2 := ConnectionKey{2}
	ct.Store(k2, Connection{
		ConnectionStats: ConnectionStats{Packets: 1, Bytes: 100},
		Saddr:           "192.0.2.1",
		Daddr:           cdnIP,
		CgroupID:        200,
		Direction:       network.DirectionEgress,
		Proto:           6,
		Type:            network.IPV4,
	})

	byCgroup := make(map[uint64]Connection)
	for _, c := range ct.SnapshotConnections() {
		byCgroup[c.CgroupID] = c
	}
	if got := byCgroup[100].DHost; len(got) != 1 || got[0] != "site-a.example.com" {
		t.Fatalf("k1 hostname should remain frozen at site-a.example.com, got %v", got)
	}
	if got := byCgroup[200].DHost; len(got) != 1 || got[0] != "site-b.example.com" {
		t.Fatalf("k2 hostname should resolve to site-b.example.com, got %v", got)
	}
}

func TestPassiveDNSBackfillsPendingConnectionAndSelfConnectionResolvesOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	blockPTR := make(chan struct{})
	defer close(blockPTR)

	var ptrCalls atomic.Int32
	customRes := resolver.NewResolverWithLookup(ctx, zap.NewNop(), 128, func(c context.Context, ip string) ([]string, error) {
		ptrCalls.Add(1)
		if ip == "198.51.100.77" {
			return []string{"self.example.net."}, nil
		}
		select {
		case <-blockPTR:
			return []string{"generic.ptr.net."}, nil
		case <-c.Done():
			return nil, c.Err()
		}
	})
	defer customRes.Close()

	ct := NewConnectionTracker(ctx, Config{
		ExpirationDuration: time.Hour,
		CheckInterval:      time.Hour,
		MaxEntries:         100,
		DisableDocker:      true,
		DisableDNSSniffer:  true,
		Resolver:           customRes,
	}, zap.NewNop())
	defer ct.Close()

	// 1. Connection arrives slightly before passive DNS response (race window).
	kRace := ConnectionKey{3}
	ct.Store(kRace, Connection{
		ConnectionStats: ConnectionStats{Packets: 1, Bytes: 64},
		Saddr:           "192.0.2.5",
		Daddr:           "203.0.113.55",
		CgroupID:        555,
		Direction:       network.DirectionEgress,
		Proto:           6,
		Type:            network.IPV4,
	})

	// Passive DNS arrives for cgroup 555 -> must backfill kRace immediately and freeze it.
	customRes.RecordPassiveDNSForCgroup(555, net.ParseIP("203.0.113.55"), "api.service.example")

	// 2. Self-connection (saddr == daddr) must resolve both SHost and DHost.
	kSelf := ConnectionKey{4}
	ct.Store(kSelf, Connection{
		ConnectionStats: ConnectionStats{Packets: 1, Bytes: 64},
		Saddr:           "198.51.100.77",
		Daddr:           "198.51.100.77",
		CgroupID:        666,
		Direction:       network.DirectionIngress,
		Proto:           17,
		Type:            network.IPV4,
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var raceOK, selfOK bool
		for _, c := range ct.SnapshotConnections() {
			if c.CgroupID == 555 && len(c.DHost) == 1 && c.DHost[0] == "api.service.example" {
				raceOK = true
			}
			if c.CgroupID == 666 && len(c.SHost) == 1 && c.SHost[0] == "self.example.net" &&
				len(c.DHost) == 1 && c.DHost[0] == "self.example.net" {
				selfOK = true
			}
		}
		if raceOK && selfOK {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for passive race backfill or self-connection backfill; snapshot=%+v", ct.SnapshotConnections())
}

func TestNegativePTRFinalizesConnectionAndSeededDoesNotStorm(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var ptrCalls atomic.Int32
	customRes := resolver.NewResolverWithLookup(ctx, zap.NewNop(), 128, func(_ context.Context, _ string) ([]string, error) {
		ptrCalls.Add(1)
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	})
	defer customRes.Close()

	ct := NewConnectionTracker(ctx, Config{
		ExpirationDuration: time.Hour,
		CheckInterval:      time.Hour,
		MaxEntries:         100,
		DisableDocker:      true,
		DisableDNSSniffer:  true,
		Resolver:           customRes,
	}, zap.NewNop())
	defer ct.Close()

	// Seed 20 unresolved historical connections: must NOT trigger startup PTR storm.
	now := time.Now().UnixMilli()
	entries := make([]Entry, 20)
	keys := make([]ConnectionKey, 20)
	for i := 0; i < 20; i++ {
		keys[i] = ConnectionKey{byte(i + 50)}
		entries[i] = Entry{
			Connection: Connection{
				Saddr:     "192.0.2.1",
				Daddr:     net.IPv4(203, 0, 113, byte(i+1)).String(),
				Direction: network.DirectionEgress,
				Proto:     6,
				Type:      network.IPV4,
			},
			LastUpdated: now - 1000,
		}
	}
	ct.SeedEntries(entries, keys)
	time.Sleep(30 * time.Millisecond)
	if ptrCalls.Load() != 0 {
		t.Fatalf("expected 0 PTR calls on SeedEntries, got %d", ptrCalls.Load())
	}

	// Store a live connection with unresolvable peer -> should query PTR once and finalize.
	k := ConnectionKey{99}
	ct.Store(k, Connection{
		ConnectionStats: ConnectionStats{Packets: 1, Bytes: 64},
		Saddr:           "192.0.2.9",
		Daddr:           "203.0.113.99",
		Direction:       network.DirectionEgress,
		Proto:           6,
		Type:            network.IPV4,
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && ptrCalls.Load() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	// Give callback a moment to finalize the entry.
	time.Sleep(30 * time.Millisecond)

	// Clear pending check: subsequent packets must NOT re-trigger PTR lookups.
	for i := 0; i < 5; i++ {
		ct.Store(k, Connection{
			ConnectionStats: ConnectionStats{Packets: 1, Bytes: 64},
			Saddr:           "192.0.2.9",
			Daddr:           "203.0.113.99",
			Direction:       network.DirectionEgress,
			Proto:           6,
			Type:            network.IPV4,
		})
	}
	time.Sleep(30 * time.Millisecond)
	if ptrCalls.Load() != 2 {
		t.Fatalf("expected exactly 2 PTR calls (one per IP), got %d", ptrCalls.Load())
	}
}

func TestCgroupPassiveDNSNotBypassedByPTRWorker(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	releasePTR := make(chan struct{})
	customRes := resolver.NewResolverWithLookup(ctx, zap.NewNop(), 128, func(c context.Context, _ string) ([]string, error) {
		select {
		case <-releasePTR:
			return []string{"shared-cdn.ptr.example."}, nil
		case <-c.Done():
			return nil, c.Err()
		}
	})
	defer customRes.Close()

	ct := NewConnectionTracker(ctx, Config{
		ExpirationDuration: time.Hour,
		CheckInterval:      time.Hour,
		MaxEntries:         100,
		DisableDocker:      true,
		DisableDNSSniffer:  true,
		Resolver:           customRes,
	}, zap.NewNop())
	defer ct.Close()

	sharedIP := "203.0.113.21"
	// Container A (cgroup 100) connects to sharedIP before any DNS is cached; queues PTR.
	kA := ConnectionKey{101}
	ct.Store(kA, Connection{
		ConnectionStats: ConnectionStats{Packets: 1, Bytes: 100},
		Saddr:           "10.0.0.10",
		Daddr:           sharedIP,
		CgroupID:        100,
		Direction:       network.DirectionEgress,
		Proto:           6,
		Type:            network.IPV4,
	})

	// Container B (cgroup 200) resolves beta.example.com -> sharedIP.
	// onPassiveDNS must skip Container A, AND the in-flight PTR worker must NOT stamp beta.example.com onto Container A!
	customRes.RecordPassiveDNSForCgroup(200, net.ParseIP(sharedIP), "beta.example.com")
	close(releasePTR)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, c := range ct.SnapshotConnections() {
			if c.CgroupID == 100 && len(c.DHost) == 1 && c.DHost[0] != "" {
				if c.DHost[0] == "beta.example.com" {
					t.Fatalf("cgroup 100 was contaminated by cgroup 200 passive DNS: %v", c.DHost)
				}
				if c.DHost[0] != "shared-cdn.ptr.example" {
					t.Fatalf("expected PTR fallback shared-cdn.ptr.example, got %v", c.DHost)
				}
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for cgroup 100 PTR resolution; conns=%+v", ct.SnapshotConnections())
}

func TestRestoreDirtyAndRestoreIntervalDeltas(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ct := NewConnectionTracker(ctx, Config{
		ExpirationDuration: time.Hour,
		CheckInterval:      time.Hour,
		MaxEntries:         100,
		DisableDocker:      true,
		DisableDNSSniffer:  true,
	}, zap.NewNop())
	defer ct.Close()

	k1 := ConnectionKey{1}
	ct.Store(k1, Connection{
		ConnectionStats: ConnectionStats{Packets: 5, Bytes: 500},
		Saddr:           "10.0.0.1",
		Daddr:           "1.1.1.1",
		Direction:       network.DirectionEgress,
		Proto:           6,
		Type:            network.IPV4,
	})

	// Simulate failed snapshot write: drain deltas and restore them.
	d := ct.DrainIntervalDeltas()
	if d.BytesOut != 500 || d.PacketsOut != 5 {
		t.Fatalf("unexpected drained deltas: %+v", d)
	}
	ct.RestoreIntervalDeltas(d)
	d2 := ct.DrainIntervalDeltas()
	if d2.BytesOut != 500 || d2.PacketsOut != 5 {
		t.Fatalf("expected restored deltas (500/5), got %+v", d2)
	}

	// Simulate failed FlushConnections: drain dirty, restore, verify re-drained.
	upserts, deletes := ct.DrainDirty()
	if len(upserts) != 1 || len(deletes) != 0 {
		t.Fatalf("expected 1 upsert, got upserts=%d deletes=%d", len(upserts), len(deletes))
	}
	ct.RestoreDirty(upserts, deletes)
	upserts2, _ := ct.DrainDirty()
	if len(upserts2) != 1 {
		t.Fatalf("expected restored dirty entry to be re-drained, got %d", len(upserts2))
	}
}

func TestContainerMetadataPreservedOnExitAndSeedRespectsMaxEntries(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ct := NewConnectionTracker(ctx, Config{
		ExpirationDuration: time.Hour,
		CheckInterval:      time.Hour,
		MaxEntries:         3,
		DisableDocker:      true,
		DisableDNSSniffer:  true,
	}, zap.NewNop())
	defer ct.Close()

	k := ConnectionKey{11}
	ctr := &containermeta.ContainerInfo{ID: "ctr-1", Name: "worker", Image: "alpine:3.21", Pid: 42}
	ct.Store(k, Connection{
		ConnectionStats: ConnectionStats{Packets: 2, Bytes: 200},
		Saddr:           "172.17.0.2",
		Daddr:           "1.1.1.1",
		IfIndex:         43,
		IfName:          "vethabc123",
		CgroupID:        999,
		Direction:       network.DirectionEgress,
		Proto:           6,
		Type:            network.IPV4,
		Container:       ctr,
	})

	// Simulate trailing packet after container disappeared from Docker list (v.Container == nil).
	ct.Store(k, Connection{
		ConnectionStats: ConnectionStats{Packets: 1, Bytes: 100},
		Saddr:           "172.17.0.2",
		Daddr:           "1.1.1.1",
		IfIndex:         2,
		IfName:          "eth0",
		CgroupID:        999,
		Direction:       network.DirectionEgress,
		Proto:           6,
		Type:            network.IPV4,
		Container:       nil,
	})

	conns := ct.SnapshotConnections()
	if len(conns) != 1 {
		t.Fatalf("expected 1 connection, got %d", len(conns))
	}
	if conns[0].Container == nil || conns[0].Container.Name != "worker" {
		t.Fatalf("expected preserved container metadata, got %+v", conns[0].Container)
	}
	if conns[0].IfIndex != 43 || conns[0].IfName != "vethabc123" {
		t.Fatalf("expected preserved host veth (43, vethabc123), got (%d, %q)", conns[0].IfIndex, conns[0].IfName)
	}
	if conns[0].Bytes != 300 || conns[0].Packets != 3 {
		t.Fatalf("expected accumulated 300 bytes / 3 packets, got %+v", conns[0].ConnectionStats)
	}

	// Seeding more than MaxEntries must enforce the cap cleanly.
	now := time.Now().UnixMilli()
	entries := make([]Entry, 5)
	keys := make([]ConnectionKey, 5)
	for i := 0; i < 5; i++ {
		keys[i] = ConnectionKey{byte(20 + i)}
		entries[i] = Entry{
			Connection:  Connection{Saddr: "10.0.0.1", Daddr: "10.0.0.2", Proto: 6, Type: network.IPV4},
			LastUpdated: now - int64(i*1000),
		}
	}
	ct.SeedEntries(entries, keys)
	if got := len(ct.SnapshotConnections()); got > 3 {
		t.Fatalf("expected SeedEntries to respect MaxEntries=3, got %d", got)
	}
}
