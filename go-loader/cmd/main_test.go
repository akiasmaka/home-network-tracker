package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/containermeta"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/tracker"
)

func TestIfaceResolverPreventsContainerCollision(t *testing.T) {
	sysNet := t.TempDir()

	// Host bridge br-111111111111 has ifindex=4, iflink=4 (NOT a veth).
	writeSysNet := func(name, ifindex, iflink string) {
		dir := filepath.Join(sysNet, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "ifindex"), []byte(ifindex+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "iflink"), []byte(iflink+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	writeSysNet("enp3s0", "2", "2")
	writeSysNet("br-111111111111", "4", "4")
	// Docker bridge container eth0 has container-side ifindex=42, host veth has ifindex=43, iflink=42.
	writeSysNet("vethabc123", "43", "42")
	// Ambiguous duplicate peer iflink=99 across two veths must not be mapped falsely.
	writeSysNet("vethdup1", "50", "99")
	writeSysNet("vethdup2", "51", "99")

	r := &ifaceResolver{
		hostNames: map[uint32]string{
			2:  "enp3s0",
			4:  "br-111111111111",
			43: "vethabc123",
		},
		vethByPeer:  make(map[uint32]hostVethInfo),
		sysClassNet: sysNet,
		refreshMin:  time.Hour,
		lastRefresh: time.Now(),
	}
	// Populate vethByPeer using the same logic as refresh() against our fake sysfs.
	r.refresh()
	// Restore controlled hostNames so test doesn't depend on host's real net.Interfaces().
	r.mu.Lock()
	r.hostNames = map[uint32]string{
		2:  "enp3s0",
		4:  "br-111111111111",
		43: "vethabc123",
	}
	r.lastRefresh = time.Now()
	r.mu.Unlock()

	// 1. Host process on ifindex 4 -> resolves to host br-111111111111.
	idx, name := r.Resolve(4, nil)
	if idx != 4 || name != "br-111111111111" {
		t.Fatalf("host ifindex 4: got (%d, %q), want (4, br-111111111111)", idx, name)
	}

	// 2. Host-network container on ifindex 2 -> resolves to host enp3s0.
	hostCtr := &containermeta.ContainerInfo{ID: "host-app", Name: "host-app", HostNetNS: true}
	idx, name = r.Resolve(2, hostCtr)
	if idx != 2 || name != "enp3s0" {
		t.Fatalf("host-netns container ifindex 2: got (%d, %q), want (2, enp3s0)", idx, name)
	}

	// 3. Isolated VPN container with wg0 at ifindex=4 -> MUST NOT collide with host br-111111111111!
	vpnCtr := &containermeta.ContainerInfo{ID: "vpn-client", Name: "vpn-client", HostNetNS: false}
	idx, name = r.Resolve(4, vpnCtr)
	if idx != 4 || name != "container-if4" {
		t.Fatalf("isolated container ifindex 4: got (%d, %q), want (4, container-if4)", idx, name)
	}

	// 4. Isolated bridge container with eth0 at peer ifindex=42 -> maps cleanly to host vethabc123 (ifindex 43).
	bridgeCtr := &containermeta.ContainerInfo{ID: "web", Name: "nginx", HostNetNS: false}
	idx, name = r.Resolve(42, bridgeCtr)
	if idx != 43 || name != "vethabc123" {
		t.Fatalf("isolated container peer ifindex 42: got (%d, %q), want (43, vethabc123)", idx, name)
	}

	// 5. Ambiguous peer iflink=99 -> must NOT pick an arbitrary veth.
	idx, name = r.Resolve(99, bridgeCtr)
	if idx != 99 || name != "container-if99" {
		t.Fatalf("ambiguous peer ifindex 99: got (%d, %q), want (99, container-if99)", idx, name)
	}

	// 6. Per-netns veth lookup disambiguates containers sharing container-local ifindex=99.
	r.vethLookup = func(netNSInode uint64, containerIfIndex uint32) (containermeta.HostVethInfo, bool) {
		if netNSInode == 5001 && containerIfIndex == 99 {
			return containermeta.HostVethInfo{IfIndex: 50, IfName: "vethdup1"}, true
		}
		if netNSInode == 5002 && containerIfIndex == 99 {
			return containermeta.HostVethInfo{IfIndex: 51, IfName: "vethdup2"}, true
		}
		return containermeta.HostVethInfo{}, false
	}
	ctrA := &containermeta.ContainerInfo{ID: "a", Name: "app-a", HostNetNS: false, NetNSInode: 5001}
	ctrB := &containermeta.ContainerInfo{ID: "b", Name: "app-b", HostNetNS: false, NetNSInode: 5002}
	if gotIdx, gotName := r.Resolve(99, ctrA); gotIdx != 50 || gotName != "vethdup1" {
		t.Fatalf("ctrA netns lookup: got (%d, %q), want (50, vethdup1)", gotIdx, gotName)
	}
	if gotIdx, gotName := r.Resolve(99, ctrB); gotIdx != 51 || gotName != "vethdup2" {
		t.Fatalf("ctrB netns lookup: got (%d, %q), want (51, vethdup2)", gotIdx, gotName)
	}
}

func TestEnvHelpersAndLookupFallbackDetection(t *testing.T) {
	t.Setenv("TEST_INT", "123")
	if got := envIntOrDefault("TEST_INT", 50); got != 123 {
		t.Fatalf("envIntOrDefault = %d, want 123", got)
	}
	t.Setenv("TEST_INT_BAD", "-5")
	if got := envIntOrDefault("TEST_INT_BAD", 50); got != 50 {
		t.Fatalf("envIntOrDefault invalid = %d, want 50", got)
	}

	t.Setenv("TEST_DUR", "12h")
	if got := envDurationOrDefault("TEST_DUR", time.Hour); got != 12*time.Hour {
		t.Fatalf("envDurationOrDefault = %v, want 12h", got)
	}

	origins := parseAllowedOrigins(" http://a.local:5173 , , https://b.local ")
	if len(origins) != 2 || origins[0] != "http://a.local:5173" || origins[1] != "https://b.local" {
		t.Fatalf("unexpected parsed origins: %v", origins)
	}

	if !isLookupAndDeleteUnsupported(syscall.EOPNOTSUPP) || !isLookupAndDeleteUnsupported(syscall.EINVAL) {
		t.Fatal("expected EOPNOTSUPP/EINVAL to trigger fallback")
	}
	if isLookupAndDeleteUnsupported(errors.New("other error")) {
		t.Fatal("unexpected fallback for unrelated error")
	}
}

func TestMapDrainerMonotonicDeltaAndLRUReset(t *testing.T) {
	var d mapDrainer
	key := tracker.ConnectionKey{7}

	// First observation: delta equals full current counters.
	if got := d.computeDelta(key, tracker.ConnectionStats{Packets: 10, Bytes: 1500}); got.Packets != 10 || got.Bytes != 1500 {
		t.Fatalf("first delta = %+v, want {10 1500}", got)
	}

	// Monotonic increase across polls: exact difference, zero loss without deleting active key.
	if got := d.computeDelta(key, tracker.ConnectionStats{Packets: 14, Bytes: 2100}); got.Packets != 4 || got.Bytes != 600 {
		t.Fatalf("second delta = %+v, want {4 600}", got)
	}

	// Zero-traffic poll: zero delta.
	if got := d.computeDelta(key, tracker.ConnectionStats{Packets: 14, Bytes: 2100}); got.Packets != 0 || got.Bytes != 0 {
		t.Fatalf("idle delta = %+v, want {0 0}", got)
	}

	// Kernel LRU eviction + re-insertion causes curr < prev: reset cleanly to curr.
	if got := d.computeDelta(key, tracker.ConnectionStats{Packets: 2, Bytes: 256}); got.Packets != 2 || got.Bytes != 256 {
		t.Fatalf("post-eviction delta = %+v, want {2 256}", got)
	}
}
