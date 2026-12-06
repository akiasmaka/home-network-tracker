package containermeta

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

func TestNewResolverErrorsWithoutSocket(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	_, err := NewResolverWithConfig(ctx, zap.NewNop(), Config{
		DockerSocket: filepath.Join(t.TempDir(), "missing.sock"),
	})
	if err == nil {
		t.Fatal("expected error when docker socket does not exist")
	}
}

func TestResolverDiscoversRunningContainersAndNetNS(t *testing.T) {
	tmp := t.TempDir()
	sockPath := filepath.Join(tmp, "docker.sock")
	cgroupRoot := filepath.Join(tmp, "cgroup")
	procRoot := filepath.Join(tmp, "proc")

	// Set up fake host and container netns files (distinct inodes) + cgroup directories.
	hostNS := filepath.Join(procRoot, "self", "ns", "net")
	bridgeNS := filepath.Join(procRoot, "1001", "ns", "net")
	hostModeNS := filepath.Join(procRoot, "1002", "ns", "net")
	for _, p := range []string{hostNS, bridgeNS} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("ns"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Hard-link hostModeNS to hostNS so it shares the exact host netns inode.
	if err := os.MkdirAll(filepath.Dir(hostModeNS), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hostNS, hostModeNS); err != nil {
		t.Fatal(err)
	}

	cg1 := filepath.Join(cgroupRoot, "system.slice", "docker-c1.scope")
	cg2 := filepath.Join(cgroupRoot, "system.slice", "docker-c2.scope")
	for _, d := range []string{cg1, cg2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(procRoot, "1001", "cgroup"), []byte("0::/system.slice/docker-c1.scope\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procRoot, "1002", "cgroup"), []byte("0::/system.slice/docker-c2.scope\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var listCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		listCalls.Add(1)
		if r.URL.Query().Get("all") != "" {
			t.Errorf("expected running-only /containers/json without ?all=1, got query %q", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode([]dockerContainer{
			{ID: "c1-full-id", Names: []string{"/worker-a"}, Image: "worker-a:latest"},
			{ID: "c2-full-id", Names: []string{"/host-app"}, Image: "host-app:latest"},
		})
	})
	mux.HandleFunc("/containers/c1-full-id/json", func(w http.ResponseWriter, r *http.Request) {
		var resp dockerContainerInspect
		resp.State.Pid = 1001
		resp.HostConfig.NetworkMode = "bridge"
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/containers/c2-full-id/json", func(w http.ResponseWriter, r *http.Request) {
		var resp dockerContainerInspect
		resp.State.Pid = 1002
		resp.HostConfig.NetworkMode = "host"
		_ = json.NewEncoder(w).Encode(resp)
	})

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		_ = srv.Close()
		_ = ln.Close()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resolver, err := NewResolverWithConfig(ctx, zap.NewNop(), Config{
		DockerSocket:    sockPath,
		CgroupRoot:      cgroupRoot,
		ProcRoot:        procRoot,
		RefreshInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewResolverWithConfig failed: %v", err)
	}

	stat1, _ := os.Stat(cg1)
	ino1 := stat1.Sys().(*syscall.Stat_t).Ino
	stat2, _ := os.Stat(cg2)
	ino2 := stat2.Sys().(*syscall.Stat_t).Ino

	info1 := resolver.LookupCgroupID(ino1)
	if info1 == nil || info1.Name != "worker-a" || info1.HostNetNS {
		t.Fatalf("unexpected info1: %+v", info1)
	}
	// Mutating returned copy must not affect internal cache.
	info1.Name = "mutated"
	if again := resolver.LookupCgroupID(ino1); again.Name != "worker-a" {
		t.Fatalf("LookupCgroupID leaked internal pointer; got %q", again.Name)
	}

	info2 := resolver.LookupCgroupID(ino2)
	if info2 == nil || info2.Name != "host-app" || !info2.HostNetNS {
		t.Fatalf("unexpected info2 (expected HostNetNS=true): %+v", info2)
	}

	// Concurrent TriggerRefreshAsync should not race.
	for i := 0; i < 8; i++ {
		resolver.TriggerRefreshAsync(ctx, 0)
	}
	time.Sleep(50 * time.Millisecond)
	if listCalls.Load() < 1 {
		t.Fatal("expected docker list calls")
	}
}

func TestParseNetlinkLinks(t *testing.T) {
	appendAttr := func(dst []byte, attrType uint16, payload []byte) []byte {
		rawLen := unix.SizeofRtAttr + len(payload)
		alignedLen := (rawLen + 3) &^ 3
		attr := make([]byte, alignedLen)
		binary.NativeEndian.PutUint16(attr[0:2], uint16(rawLen))
		binary.NativeEndian.PutUint16(attr[2:4], attrType)
		copy(attr[unix.SizeofRtAttr:], payload)
		return append(dst, attr...)
	}
	u32 := func(v uint32) []byte {
		b := make([]byte, 4)
		binary.NativeEndian.PutUint32(b, v)
		return b
	}
	buildNewLink := func(ifIndex uint32, attrs []byte) []byte {
		body := make([]byte, unix.SizeofIfInfomsg)
		binary.NativeEndian.PutUint32(body[4:8], ifIndex)
		body = append(body, attrs...)
		total := unix.NLMSG_HDRLEN + len(body)
		aligned := (total + 3) &^ 3
		msg := make([]byte, aligned)
		binary.NativeEndian.PutUint32(msg[0:4], uint32(total))
		binary.NativeEndian.PutUint16(msg[4:6], unix.RTM_NEWLINK)
		copy(msg[unix.NLMSG_HDRLEN:], body)
		return msg
	}

	var attrs []byte
	attrs = appendAttr(attrs, unix.IFLA_IFNAME, append([]byte("eth0"), 0))
	attrs = appendAttr(attrs, unix.IFLA_LINK, u32(43))
	attrs = appendAttr(attrs, unix.IFLA_LINK_NETNSID, u32(0))

	var raw []byte
	raw = append(raw, buildNewLink(2, attrs)...)

	doneMsg := make([]byte, unix.NLMSG_HDRLEN)
	binary.NativeEndian.PutUint32(doneMsg[0:4], unix.NLMSG_HDRLEN)
	binary.NativeEndian.PutUint16(doneMsg[4:6], unix.NLMSG_DONE)
	raw = append(raw, doneMsg...)

	links, done, err := parseNetlinkLinks(raw)
	if err != nil {
		t.Fatalf("parseNetlinkLinks failed: %v", err)
	}
	if !done {
		t.Fatal("expected done=true after NLMSG_DONE")
	}
	if len(links) != 1 {
		t.Fatalf("expected 1 link, got %d: %+v", len(links), links)
	}
	if links[0].IfIndex != 2 || links[0].IfName != "eth0" || links[0].PeerIfIndex != 43 || !links[0].CrossNetNS {
		t.Fatalf("unexpected parsed link: %+v", links[0])
	}
}

func TestResolverMapsVethsAndBridgesIncludingSharedNetNS(t *testing.T) {
	tmp := t.TempDir()
	sockPath := filepath.Join(tmp, "docker.sock")
	cgroupRoot := filepath.Join(tmp, "cgroup")
	procRoot := filepath.Join(tmp, "proc")
	sysNet := filepath.Join(tmp, "sysnet")

	// Create distinct netns files: host (self), web (2001), shared vpn netns (2002 + hard-linked 2003).
	hostNS := filepath.Join(procRoot, "self", "ns", "net")
	webNS := filepath.Join(procRoot, "2001", "ns", "net")
	vpnNS := filepath.Join(procRoot, "2002", "ns", "net")
	qbitNS := filepath.Join(procRoot, "2003", "ns", "net")
	for _, p := range []string{hostNS, webNS, vpnNS} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("ns"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(qbitNS), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(vpnNS, qbitNS); err != nil {
		t.Fatal(err)
	}

	for pid, scope := range map[string]string{
		"2001": "docker-web.scope",
		"2002": "docker-vpngw.scope",
		"2003": "docker-worker.scope",
	} {
		cgDir := filepath.Join(cgroupRoot, "system.slice", scope)
		if err := os.MkdirAll(cgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(procRoot, pid, "cgroup"), []byte("0::/system.slice/"+scope+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Fake /sys/class/net with host veths and master bridge symlinks.
	writeSysIface := func(name, ifindex, master string) {
		dir := filepath.Join(sysNet, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "ifindex"), []byte(ifindex+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if master != "" {
			if err := os.Symlink("../"+master, filepath.Join(dir, "master")); err != nil {
				t.Fatal(err)
			}
		}
	}
	writeSysIface("br-aabbccddeeff", "10", "")
	writeSysIface("vethweb01", "21", "br-aabbccddeeff")
	writeSysIface("vethvpn02", "22", "br-aabbccddeeff")

	mux := http.NewServeMux()
	mux.HandleFunc("/networks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]dockerNetwork{
			{
				ID:     "aabbccddeeff0000000000",
				Name:   "app_net",
				Driver: "bridge",
			},
		})
	})
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]dockerContainer{
			{ID: "web-id", Names: []string{"/web-app"}, Image: "web:latest"},
			{ID: "vpngw-id", Names: []string{"/vpn-gw"}, Image: "vpngw:latest"},
			{ID: "worker-id", Names: []string{"/worker-a"}, Image: "worker:latest"},
		})
	})
	mux.HandleFunc("/containers/web-id/json", func(w http.ResponseWriter, r *http.Request) {
		var resp dockerContainerInspect
		resp.State.Pid = 2001
		resp.HostConfig.NetworkMode = "app_net"
		resp.NetworkSettings.Networks = map[string]struct {
			NetworkID string `json:"NetworkID"`
		}{"app_net": {NetworkID: "aabbccddeeff0000000000"}}
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/containers/vpngw-id/json", func(w http.ResponseWriter, r *http.Request) {
		var resp dockerContainerInspect
		resp.State.Pid = 2002
		resp.HostConfig.NetworkMode = "app_net"
		resp.NetworkSettings.Networks = map[string]struct {
			NetworkID string `json:"NetworkID"`
		}{"app_net": {NetworkID: "aabbccddeeff0000000000"}}
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/containers/worker-id/json", func(w http.ResponseWriter, r *http.Request) {
		var resp dockerContainerInspect
		resp.State.Pid = 2003
		resp.HostConfig.NetworkMode = "container:vpngw-id"
		// Shared-netns container has empty NetworkSettings.Networks in Docker.
		_ = json.NewEncoder(w).Encode(resp)
	})

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		_ = srv.Close()
		_ = ln.Close()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resolver, err := NewResolverWithConfig(ctx, zap.NewNop(), Config{
		DockerSocket:    sockPath,
		CgroupRoot:      cgroupRoot,
		ProcRoot:        procRoot,
		SysClassNet:     sysNet,
		RefreshInterval: time.Hour,
		InspectNetNS: func(_ string, pid int) ([]NetNSLink, error) {
			// Both netns have eth0 at ifindex=2, pointing to distinct host veths 21 and 22.
			if pid == 2001 {
				return []NetNSLink{{IfIndex: 2, IfName: "eth0", PeerIfIndex: 21, CrossNetNS: true}}, nil
			}
			return []NetNSLink{
				{IfIndex: 2, IfName: "eth0", PeerIfIndex: 22, CrossNetNS: true},
				{IfIndex: 4, IfName: "wg0", PeerIfIndex: 0, CrossNetNS: false},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewResolverWithConfig failed: %v", err)
	}

	webIno, _ := readNetNSInode(webNS)
	vpnIno, _ := readNetNSInode(vpnNS)

	if veth, ok := resolver.LookupHostVeth(webIno, 2); !ok || veth.IfName != "vethweb01" || veth.IfIndex != 21 {
		t.Fatalf("LookupHostVeth(web, 2) = (%+v, %v), want vethweb01 (21)", veth, ok)
	}
	if veth, ok := resolver.LookupHostVeth(vpnIno, 2); !ok || veth.IfName != "vethvpn02" || veth.IfIndex != 22 {
		t.Fatalf("LookupHostVeth(vpn, 2) = (%+v, %v), want vethvpn02 (22)", veth, ok)
	}
	if _, ok := resolver.LookupHostVeth(vpnIno, 4); ok {
		t.Fatal("expected container-internal wg0 (ifindex=4) not to map to a host veth")
	}

	byIface := resolver.InterfaceContainers()
	if got := byIface["vethweb01"]; len(got) != 1 || got[0].Name != "web-app" {
		t.Fatalf("vethweb01 containers = %+v, want [web-app]", got)
	}
	if got := byIface["vethvpn02"]; len(got) != 2 || got[0].Name != "vpn-gw" || got[1].Name != "worker-a" {
		t.Fatalf("vethvpn02 containers = %+v, want [vpn-gw, worker-a]", got)
	}
	if got := byIface["br-aabbccddeeff"]; len(got) != 3 ||
		got[0].Name != "vpn-gw" || got[1].Name != "web-app" || got[2].Name != "worker-a" {
		t.Fatalf("br-aabbccddeeff containers = %+v, want [vpn-gw, web-app, worker-a]", got)
	}
}

func TestContainerMetaFailureBackoffRetentionAndCleanClose(t *testing.T) {
	tmp := t.TempDir()
	sockPath := filepath.Join(tmp, "docker.sock")
	cgroupRoot := filepath.Join(tmp, "cgroup")
	procRoot := filepath.Join(tmp, "proc")

	hostNS := filepath.Join(procRoot, "self", "ns", "net")
	ctrNS := filepath.Join(procRoot, "3001", "ns", "net")
	for _, p := range []string{hostNS, ctrNS} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("ns"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cgDir := filepath.Join(cgroupRoot, "system.slice", "docker-temp.scope")
	if err := os.MkdirAll(cgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procRoot, "3001", "cgroup"), []byte("0::/system.slice/docker-temp.scope\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var mode atomic.Int32 // 0=normal, 1=empty list (container stopped), 2=500 error
	var listCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		listCalls.Add(1)
		switch mode.Load() {
		case 1:
			_ = json.NewEncoder(w).Encode([]dockerContainer{})
		case 2:
			http.Error(w, "daemon unavailable", http.StatusInternalServerError)
		default:
			_ = json.NewEncoder(w).Encode([]dockerContainer{
				{ID: "temp-id", Names: []string{"/ephemeral"}, Image: "alpine:latest"},
			})
		}
	})
	mux.HandleFunc("/containers/temp-id/json", func(w http.ResponseWriter, r *http.Request) {
		var resp dockerContainerInspect
		resp.State.Pid = 3001
		resp.HostConfig.NetworkMode = "bridge"
		_ = json.NewEncoder(w).Encode(resp)
	})

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		_ = srv.Close()
		_ = ln.Close()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resolver, err := NewResolverWithConfig(ctx, zap.NewNop(), Config{
		DockerSocket:    sockPath,
		CgroupRoot:      cgroupRoot,
		ProcRoot:        procRoot,
		RefreshInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewResolverWithConfig failed: %v", err)
	}

	var onRefreshCalls atomic.Int32
	resolver.SetOnRefresh(func() {
		onRefreshCalls.Add(1)
	})

	stat, _ := os.Stat(cgDir)
	cgIno := stat.Sys().(*syscall.Stat_t).Ino
	if info := resolver.LookupCgroupID(cgIno); info == nil || info.Name != "ephemeral" {
		t.Fatalf("expected ephemeral container initially, got %+v", info)
	}

	// Container stops (empty list): LookupCgroupID must still retain it briefly via staleRetentionTTL
	// and onRefresh callback must fire after successful refresh.
	mode.Store(1)
	if err := resolver.refresh(ctx); err != nil {
		t.Fatalf("refresh with empty list failed: %v", err)
	}
	if onRefreshCalls.Load() != 1 {
		t.Fatalf("expected onRefresh callback to fire once, got %d", onRefreshCalls.Load())
	}
	if info := resolver.LookupCgroupID(cgIno); info == nil || info.Name != "ephemeral" {
		t.Fatalf("expected recently stopped container to be retained during grace window, got %+v", info)
	}

	// Docker starts returning 500: repeated TriggerRefreshAsync within minInterval must throttle.
	mode.Store(2)
	before := listCalls.Load()
	resolver.TriggerRefreshAsync(ctx, 10*time.Second)
	time.Sleep(40 * time.Millisecond)
	for i := 0; i < 10; i++ {
		resolver.TriggerRefreshAsync(ctx, 10*time.Second)
	}
	time.Sleep(40 * time.Millisecond)
	if delta := listCalls.Load() - before; delta > 1 {
		t.Fatalf("expected failure backoff to throttle retries to <=1, got %d calls", delta)
	}

	// Close must terminate cleanly and reject subsequent async refreshes.
	resolver.Close()
	afterClose := listCalls.Load()
	resolver.TriggerRefreshAsync(ctx, 0)
	time.Sleep(30 * time.Millisecond)
	if listCalls.Load() != afterClose {
		t.Fatal("expected TriggerRefreshAsync after Close to be ignored")
	}
}
