package history

import (
	"context"
	"database/sql"
	"math"
	"path/filepath"
	"testing"
	"time"

	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/containermeta"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/network"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/tracker"
	"go.uber.org/zap"
)

func TestLegacySchemaMigration(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")

	// Create a legacy DB missing bytes_in_delta, bytes_out_delta, duration_ms.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawDB.Exec(`
		CREATE TABLE snapshots_raw (timestamp INTEGER PRIMARY KEY, summary TEXT NOT NULL);
		CREATE TABLE snapshots_1m  (timestamp INTEGER PRIMARY KEY, summary TEXT NOT NULL);
		CREATE TABLE snapshots_5m  (timestamp INTEGER PRIMARY KEY, summary TEXT NOT NULL);
		CREATE TABLE connections   (key BLOB PRIMARY KEY, data TEXT NOT NULL, last_updated INTEGER NOT NULL);
		INSERT INTO snapshots_raw (timestamp, summary) VALUES (1000, '{}');
	`)
	if err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	db, err := OpenDB(dbPath)
	if err != nil {
		t.Fatalf("OpenDB migration failed: %v", err)
	}
	defer db.Close()

	if err := db.InsertSnapshot(Snapshot{
		Timestamp:     2000,
		Summary:       Summary{},
		BytesInDelta:  500,
		BytesOutDelta: 1000,
		DurationMs:    1000,
	}); err != nil {
		t.Fatalf("InsertSnapshot after migration failed: %v", err)
	}
}

func TestDownsamplePruneAndDisjointHistoryPoints(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Align base timestamp cleanly on a 5-minute boundary.
	nowMs := int64(1_700_000_000_000 / fiveMinMs) * fiveMinMs

	// Insert 60 raw snapshots inside a complete 1-minute bucket 2 hours ago (100 B/s in, 200 B/s out).
	oldBucketStart := nowMs - 2*oneHourMs
	for i := int64(0); i < 60; i++ {
		if err := db.InsertSnapshot(Snapshot{
			Timestamp:     oldBucketStart + i*1000,
			Summary:       Summary{TotalConnections: int(i + 1)},
			BytesInDelta:  100,
			BytesOutDelta: 200,
			DurationMs:    1000,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Insert 10 recent raw snapshots (5 minutes ago) at 500 B/s in, 1000 B/s out.
	recentStart := nowMs - fiveMinMs
	for i := int64(0); i < 10; i++ {
		if err := db.InsertSnapshot(Snapshot{
			Timestamp:     recentStart + i*1000,
			Summary:       Summary{TotalConnections: 99},
			BytesInDelta:  500,
			BytesOutDelta: 1000,
			DurationMs:    1000,
		}); err != nil {
			t.Fatal(err)
		}
	}

	if err := db.Downsample(nowMs); err != nil {
		t.Fatalf("Downsample failed: %v", err)
	}
	if err := db.Prune(nowMs, 7*oneDayMs); err != nil {
		t.Fatalf("Prune failed: %v", err)
	}

	// Query 6h range -> should span both snapshots_1m (old bucket) and snapshots_raw (recent) without duplicates.
	points, err := db.QueryHistoryPoints(6*time.Hour, nowMs)
	if err != nil {
		t.Fatalf("QueryHistoryPoints failed: %v", err)
	}
	if len(points) != 2 {
		t.Fatalf("expected 2 bucketed points, got %d: %+v", len(points), points)
	}

	// Point 0: downsampled 1m bucket -> sum 6000 in / 12000 out over 60s => 100 B/s in, 200 B/s out.
	if points[0].BytesIn != 6000 || points[0].BytesOut != 12000 {
		t.Fatalf("unexpected point[0] totals: %+v", points[0])
	}
	if math.Abs(points[0].BytesInPerSec-100) > 0.01 || math.Abs(points[0].BytesOutPerSec-200) > 0.01 {
		t.Fatalf("unexpected point[0] rates: %+v", points[0])
	}

	// Point 1: recent raw bucket -> sum 5000 in / 10000 out over 10s => 500 B/s in, 1000 B/s out.
	if points[1].BytesIn != 5000 || points[1].BytesOut != 10000 {
		t.Fatalf("unexpected point[1] totals: %+v", points[1])
	}
	if math.Abs(points[1].BytesInPerSec-500) > 0.01 || math.Abs(points[1].BytesOutPerSec-1000) > 0.01 {
		t.Fatalf("unexpected point[1] rates: %+v", points[1])
	}
}

func TestSaveConnectionsDeltaAndSummarize(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "conns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Now().UnixMilli()
	k1 := tracker.ConnectionKey{1}
	k2 := tracker.ConnectionKey{2}

	err = db.SaveConnectionsDelta([]tracker.KeyedEntry{
		{Key: k1, Entry: tracker.Entry{Connection: tracker.Connection{Saddr: "10.0.0.1", Daddr: "1.1.1.1"}, LastUpdated: now}},
		{Key: k2, Entry: tracker.Entry{Connection: tracker.Connection{Saddr: "10.0.0.2", Daddr: "8.8.8.8"}, LastUpdated: now - 10_000}},
	}, nil, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Delete k1 and expire rows older than now - 5_000 -> both removed.
	if err := db.SaveConnectionsDelta(nil, []tracker.ConnectionKey{k1}, now-5_000); err != nil {
		t.Fatal(err)
	}
	entries, _, err := db.LoadConnections(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 remaining connections after delete+expire, got %d", len(entries))
	}

	// SummarizeConnections: verify deduplicated UniqueIPs and remote-peer TopTalkers (with Host).
	summary := SummarizeConnections([]tracker.Connection{
		{
			ConnectionStats: tracker.ConnectionStats{Packets: 10, Bytes: 1000},
			Saddr:           "192.168.1.10", // local
			Daddr:           "93.184.216.34", // remote peer (egress)
			DHost:           []string{"example.com"},
			Direction:       network.DirectionEgress,
			Proto:           6,
			IfName:          "eth0",
		},
		{
			ConnectionStats: tracker.ConnectionStats{Packets: 20, Bytes: 4000},
			Saddr:           "93.184.216.34", // remote peer (ingress)
			SHost:           []string{"example.com"},
			Daddr:           "192.168.1.10",  // local
			Direction:       network.DirectionIngress,
			Proto:           6,
			IfName:          "eth0",
		},
	})

	if summary.UniqueIPs != 2 {
		t.Fatalf("expected UniqueIPs=2 (deduplicated union), got %d", summary.UniqueIPs)
	}
	if len(summary.TopTalkers) != 1 || summary.TopTalkers[0].Addr != "93.184.216.34" ||
		summary.TopTalkers[0].Host != "example.com" || summary.TopTalkers[0].Bytes != 5000 {
		t.Fatalf("expected remote peer 93.184.216.34 (example.com) with 5000 bytes, got %+v", summary.TopTalkers)
	}
}

func TestSummarizeEnrichesInterfaceContainersAndTalkerHosts(t *testing.T) {
	resolveCalls := 0
	conns := []tracker.Connection{
		// Bridge interface with host-only traffic; containers come from Docker topology.
		{
			ConnectionStats: tracker.ConnectionStats{Packets: 5, Bytes: 500},
			Saddr:           "172.18.0.1",
			Daddr:           "172.18.0.2",
			Direction:       network.DirectionEgress,
			Proto:           6,
			IfName:          "br-aabbccddeeff",
		},
		// Shared container-if4 with two active containers (worker-a dominates bytes).
		{
			ConnectionStats: tracker.ConnectionStats{Packets: 50, Bytes: 5000},
			Saddr:           "10.0.0.2",
			Daddr:           "203.0.113.10",
			DHost:           []string{"dominant.example.com."},
			Direction:       network.DirectionEgress,
			Proto:           6,
			IfName:          "container-if4",
			Container:       &containermeta.ContainerInfo{ID: "worker-a-id", Name: "worker-a"},
		},
		{
			ConnectionStats: tracker.ConnectionStats{Packets: 2, Bytes: 100},
			Saddr:           "10.0.0.2",
			Daddr:           "203.0.113.10",
			DHost:           []string{"minor.example.com."},
			Direction:       network.DirectionEgress,
			Proto:           6,
			IfName:          "container-if4",
			Container:       &containermeta.ContainerInfo{ID: "worker-b-id", Name: "worker-b"},
		},
		// Talker missing host on connection record -> enriched via ResolveHost fallback.
		{
			ConnectionStats: tracker.ConnectionStats{Packets: 10, Bytes: 3000},
			Saddr:           "10.0.0.2",
			Daddr:           "198.51.100.7",
			Direction:       network.DirectionEgress,
			Proto:           17,
			IfName:          "enp3s0",
		},
	}

	summary := SummarizeConnectionsWithOptions(conns, SummarizeOptions{
		InterfaceContainers: map[string][]containermeta.ContainerInfo{
			"br-aabbccddeeff": {
				{ID: "cache-id", Name: "cache-svc"},
				{ID: "web-id", Name: "web-svc"},
			},
			// Duplicate entry with traffic-observed container must be deduplicated.
			"container-if4": {
				{ID: "worker-a-id", Name: "worker-a"},
			},
		},
		ResolveHost: func(ip string) string {
			resolveCalls++
			if ip == "198.51.100.7" {
				return "api.service.example."
			}
			return ""
		},
	})

	// Bridge has topology-attached containers sorted alphabetically.
	br := summary.PerInterface["br-aabbccddeeff"]
	if len(br.Containers) != 2 || br.Containers[0].Name != "cache-svc" || br.Containers[1].Name != "web-svc" {
		t.Fatalf("br-aabbccddeeff containers = %+v, want [cache-svc, web-svc]", br.Containers)
	}

	// container-if4 deduplicates worker-a and orders by bytes descending (worker-a before worker-b).
	if4 := summary.PerInterface["container-if4"]
	if len(if4.Containers) != 2 || if4.Containers[0].Name != "worker-a" || if4.Containers[1].Name != "worker-b" {
		t.Fatalf("container-if4 containers = %+v, want [worker-a, worker-b]", if4.Containers)
	}

	// enp3s0 has only host traffic -> no containers attached.
	if len(summary.PerInterface["enp3s0"].Containers) != 0 {
		t.Fatalf("expected no containers on host-only enp3s0, got %+v", summary.PerInterface["enp3s0"].Containers)
	}

	// TopTalkers: highest-byte host wins for 203.0.113.10 with trailing dot trimmed,
	// and 198.51.100.7 is resolved via ResolveHost fallback (memoized across summary + container destinations).
	if len(summary.TopTalkers) < 2 {
		t.Fatalf("expected >= 2 top talkers, got %+v", summary.TopTalkers)
	}
	if summary.TopTalkers[0].Addr != "203.0.113.10" || summary.TopTalkers[0].Host != "dominant.example.com" {
		t.Fatalf("top talker[0] = %+v, want 203.0.113.10 / dominant.example.com", summary.TopTalkers[0])
	}
	if summary.TopTalkers[1].Addr != "198.51.100.7" || summary.TopTalkers[1].Host != "api.service.example" {
		t.Fatalf("top talker[1] = %+v, want 198.51.100.7 / api.service.example", summary.TopTalkers[1])
	}
	// ResolveHost should be memoized (198.51.100.7 appears in both Host TopDestinations and TopTalkers).
	if resolveCalls > 2 {
		t.Fatalf("expected memoized ResolveHost calls <= 2, got %d", resolveCalls)
	}
}

func TestHistoryStoreLifecycleRaceFree(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ct := tracker.NewConnectionTracker(ctx, tracker.Config{
		DisableDocker:     true,
		DisableDNSSniffer: true,
	}, zap.NewNop())
	defer ct.Close()

	store, err := NewHistoryStore(filepath.Join(t.TempDir(), "store.db"), time.Hour, 25*time.Millisecond, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	store.AttachTracker(ct)
	store.StartSnapshotTicker(ctx, ct)

	ct.Store(tracker.ConnectionKey{9}, tracker.Connection{
		ConnectionStats: tracker.ConnectionStats{Packets: 4, Bytes: 400},
		Saddr:           "10.0.0.1",
		Daddr:           "1.1.1.1",
		Direction:       network.DirectionEgress,
		Proto:           6,
	})

	time.Sleep(80 * time.Millisecond)
	if _, ok := store.LatestSummary(); !ok {
		t.Fatal("expected LatestSummary to be populated")
	}
	if err := store.Close(); err != nil {
		t.Fatalf("store.Close failed: %v", err)
	}
}

func TestDownsampleAdditiveOnClockStepBackAndSameMsSnapshot(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "additive.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	nowMs := int64(1_700_000_000_000/fiveMinMs) * fiveMinMs
	bucketStart := nowMs - 2*oneHourMs

	// Two InsertSnapshot calls landing on the exact same millisecond must sum deltas rather than overwrite.
	if err := db.InsertSnapshot(Snapshot{
		Timestamp:     bucketStart,
		Summary:       Summary{TotalConnections: 1},
		BytesInDelta:  100,
		BytesOutDelta: 200,
		DurationMs:    1000,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertSnapshot(Snapshot{
		Timestamp:     bucketStart,
		Summary:       Summary{TotalConnections: 2},
		BytesInDelta:  300,
		BytesOutDelta: 400,
		DurationMs:    1000,
	}); err != nil {
		t.Fatal(err)
	}

	if err := db.Downsample(nowMs); err != nil {
		t.Fatalf("first Downsample failed: %v", err)
	}
	if err := db.Prune(nowMs, 7*oneDayMs); err != nil {
		t.Fatalf("Prune failed: %v", err)
	}

	// Simulate an NTP backward clock step adding a late raw snapshot into the already-downsampled bucket.
	if err := db.InsertSnapshot(Snapshot{
		Timestamp:     bucketStart + 5000,
		Summary:       Summary{TotalConnections: 3},
		BytesInDelta:  500,
		BytesOutDelta: 600,
		DurationMs:    1000,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Downsample(nowMs); err != nil {
		t.Fatalf("second Downsample failed: %v", err)
	}
	if err := db.Prune(nowMs, 7*oneDayMs); err != nil {
		t.Fatalf("second Prune failed: %v", err)
	}

	points, err := db.QueryHistoryPoints(6*time.Hour, nowMs)
	if err != nil {
		t.Fatalf("QueryHistoryPoints failed: %v", err)
	}
	if len(points) != 1 {
		t.Fatalf("expected 1 merged bucket point, got %d: %+v", len(points), points)
	}
	// Total must be (100+300+500)=900 in, (200+400+600)=1200 out, 3000ms duration.
	if points[0].BytesIn != 900 || points[0].BytesOut != 1200 || points[0].DurationMs != 3000 {
		t.Fatalf("expected additive merge (900/1200/3000ms), got %+v", points[0])
	}
}

func TestFlushConnectionsRestoresDirtyOnErrorAndDoubleStartTickerSafe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ct := tracker.NewConnectionTracker(ctx, tracker.Config{
		DisableDocker:     true,
		DisableDNSSniffer: true,
	}, zap.NewNop())
	defer ct.Close()

	store, err := NewHistoryStore(filepath.Join(t.TempDir(), "restore.db"), time.Hour, 15*time.Millisecond, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	store.AttachTracker(ct)

	// Starting the ticker twice must cancel the prior ticker cleanly without leaking goroutines.
	store.StartSnapshotTicker(ctx, ct)
	store.StartSnapshotTicker(ctx, ct)
	time.Sleep(35 * time.Millisecond)

	if err := store.Close(); err != nil {
		t.Fatalf("store.Close failed: %v", err)
	}

	// StartSnapshotTicker after Close must be a safe no-op.
	store.StartSnapshotTicker(ctx, ct)

	// With DB closed, FlushConnections fails and must restore drained dirty entries so nothing is silently lost.
	ct.Store(tracker.ConnectionKey{42}, tracker.Connection{
		ConnectionStats: tracker.ConnectionStats{Packets: 3, Bytes: 300},
		Saddr:           "10.0.0.1",
		Daddr:           "8.8.8.8",
		Direction:       network.DirectionEgress,
		Proto:           17,
	})
	if err := store.FlushConnections(); err == nil {
		t.Fatal("expected FlushConnections to fail on closed DB")
	}
	upserts, _ := ct.DrainDirty()
	if len(upserts) != 1 {
		t.Fatalf("expected failed FlushConnections to restore dirty connection, got %d", len(upserts))
	}
}
