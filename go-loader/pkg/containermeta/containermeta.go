package containermeta

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.uber.org/zap"
)

const (
	defaultDockerSocket = "/var/run/docker.sock"
	defaultCgroupRoot   = "/sys/fs/cgroup"
	defaultProcRoot     = "/proc"
	defaultSysClassNet  = "/sys/class/net"
	perRequestTimeout   = 2 * time.Second
	maxRefreshTimeout   = 15 * time.Second
	staleRetentionTTL   = 5 * time.Minute
)

type ContainerInfo struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Image      string `json:"image"`
	Pid        int    `json:"pid"`
	CgroupPath string `json:"cgroupPath"`
	HostNetNS  bool   `json:"-"`
	NetNSInode uint64 `json:"-"`
}

type Config struct {
	DockerSocket    string
	CgroupRoot      string
	ProcRoot        string
	SysClassNet     string
	RefreshInterval time.Duration
	// Optional hook for inspecting links in a container netns (primarily for testing).
	InspectNetNS func(procRoot string, pid int) ([]NetNSLink, error)
}

type cachedContainer struct {
	info     ContainerInfo
	lastSeen time.Time
}

type cachedHostVeth struct {
	info     HostVethInfo
	lastSeen time.Time
}

type Resolver struct {
	client          *http.Client
	transport       *http.Transport
	logger          *zap.Logger
	cgroupRoot      string
	procRoot        string
	sysClassNet     string
	hostNetNSIno    uint64
	refreshInterval time.Duration
	inspectNetNS    func(procRoot string, pid int) ([]NetNSLink, error)

	refreshMu       sync.Mutex
	mu              sync.RWMutex
	byCgroupID      map[uint64]ContainerInfo
	recentByCgroup  map[uint64]cachedContainer
	byInterface     map[string][]ContainerInfo
	hostVethByNetNS map[NetNSLinkKey]HostVethInfo
	recentHostVeth  map[NetNSLinkKey]cachedHostVeth
	lastRefresh     time.Time
	lastAttempt     time.Time
	onRefresh       func()
	closed          bool

	baseCtx context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func NewResolver(ctx context.Context, logger *zap.Logger, refreshInterval time.Duration) (*Resolver, error) {
	socketPath := os.Getenv("DOCKER_SOCK")
	if socketPath == "" {
		socketPath = defaultDockerSocket
	}
	cgroupRoot := os.Getenv("CGROUP_ROOT")
	if cgroupRoot == "" {
		cgroupRoot = defaultCgroupRoot
	}
	return NewResolverWithConfig(ctx, logger, Config{
		DockerSocket:    socketPath,
		CgroupRoot:      cgroupRoot,
		ProcRoot:        defaultProcRoot,
		RefreshInterval: refreshInterval,
	})
}

func NewResolverWithConfig(ctx context.Context, logger *zap.Logger, cfg Config) (*Resolver, error) {
	if logger == nil {
		logger = zap.NewNop()
	}
	if cfg.DockerSocket == "" {
		cfg.DockerSocket = defaultDockerSocket
	}
	if cfg.CgroupRoot == "" {
		cfg.CgroupRoot = defaultCgroupRoot
	}
	if cfg.ProcRoot == "" {
		cfg.ProcRoot = defaultProcRoot
	}
	if cfg.SysClassNet == "" {
		cfg.SysClassNet = defaultSysClassNet
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = 30 * time.Second
	}
	inspectFn := cfg.InspectNetNS
	if inspectFn == nil {
		inspectFn = inspectNetNSLinks
	}

	if _, err := os.Stat(cfg.DockerSocket); err != nil {
		return nil, fmt.Errorf("docker socket %s unavailable: %w", cfg.DockerSocket, err)
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: perRequestTimeout}).DialContext(ctx, "unix", cfg.DockerSocket)
		},
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		DisableCompression:    true,
		ResponseHeaderTimeout: perRequestTimeout,
	}
	client := &http.Client{Transport: transport}

	hostNetNSIno, _ := readNetNSInode(filepath.Join(cfg.ProcRoot, "self", "ns", "net"))

	if ctx == nil {
		ctx = context.Background()
	}
	rCtx, cancel := context.WithCancel(ctx)

	r := &Resolver{
		client:          client,
		transport:       transport,
		logger:          logger,
		cgroupRoot:      cfg.CgroupRoot,
		procRoot:        cfg.ProcRoot,
		sysClassNet:     cfg.SysClassNet,
		hostNetNSIno:    hostNetNSIno,
		refreshInterval: cfg.RefreshInterval,
		inspectNetNS:    inspectFn,
		byCgroupID:      make(map[uint64]ContainerInfo),
		recentByCgroup:  make(map[uint64]cachedContainer),
		byInterface:     make(map[string][]ContainerInfo),
		hostVethByNetNS: make(map[NetNSLinkKey]HostVethInfo),
		recentHostVeth:  make(map[NetNSLinkKey]cachedHostVeth),
		baseCtx:         rCtx,
		cancel:          cancel,
	}

	if err := r.refresh(rCtx); err != nil {
		cancel()
		transport.CloseIdleConnections()
		return nil, fmt.Errorf("initial docker metadata refresh failed: %w", err)
	}

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.run(rCtx)
	}()
	return r, nil
}

// SetOnRefresh registers a callback invoked (outside locks) after a successful metadata refresh.
func (r *Resolver) SetOnRefresh(fn func()) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.onRefresh = fn
	r.mu.Unlock()
}

// Close cancels background periodic and async refreshes and waits for all goroutines to exit.
func (r *Resolver) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	if r.cancel != nil {
		r.cancel()
	}
	r.wg.Wait()
	r.transport.CloseIdleConnections()
}

// LookupCgroupID returns a copy of ContainerInfo for the given cgroup ID, or nil if not a container.
// Falls back to recently seen entries within staleRetentionTTL so transient inspect timeouts
// or final packets from a stopping container never misattribute isolated ifindexes to the host.
func (r *Resolver) LookupCgroupID(cgroupID uint64) *ContainerInfo {
	if r == nil || cgroupID == 0 {
		return nil
	}
	r.mu.RLock()
	info, ok := r.byCgroupID[cgroupID]
	if !ok {
		if recent, found := r.recentByCgroup[cgroupID]; found && time.Since(recent.lastSeen) <= staleRetentionTTL {
			info = recent.info
			ok = true
		}
	}
	r.mu.RUnlock()
	if !ok {
		return nil
	}
	copyInfo := info
	return &copyInfo
}

// InterfaceContainers returns a snapshot mapping host interface names (e.g. veth*, br-*, docker0)
// to the deduplicated, sorted list of running containers attached to them.
func (r *Resolver) InterfaceContainers() map[string][]ContainerInfo {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.byInterface) == 0 {
		return nil
	}
	out := make(map[string][]ContainerInfo, len(r.byInterface))
	for iface, list := range r.byInterface {
		copied := make([]ContainerInfo, len(list))
		copy(copied, list)
		out[iface] = copied
	}
	return out
}

// LookupHostVeth resolves a (containerNetNSInode, containerIfIndex) pair to its host veth peer.
func (r *Resolver) LookupHostVeth(netNSInode uint64, containerIfIndex uint32) (HostVethInfo, bool) {
	if r == nil || netNSInode == 0 || containerIfIndex == 0 {
		return HostVethInfo{}, false
	}
	key := NetNSLinkKey{NetNSInode: netNSInode, IfIndex: containerIfIndex}
	r.mu.RLock()
	info, ok := r.hostVethByNetNS[key]
	if !ok {
		if recent, found := r.recentHostVeth[key]; found && time.Since(recent.lastSeen) <= staleRetentionTTL {
			info = recent.info
			ok = true
		}
	}
	r.mu.RUnlock()
	return info, ok
}

func (r *Resolver) Snapshot() []ContainerInfo {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	entries := make([]ContainerInfo, 0, len(r.byCgroupID))
	for _, info := range r.byCgroupID {
		entries = append(entries, info)
	}
	return entries
}

// TriggerRefreshAsync triggers a non-blocking background refresh if at least minInterval
// has elapsed since the previous refresh attempt (including failed attempts, preventing
// retry storms when the Docker daemon is unavailable).
func (r *Resolver) TriggerRefreshAsync(ctx context.Context, minInterval time.Duration) {
	if r == nil {
		return
	}
	now := time.Now()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	if !r.lastAttempt.IsZero() && now.Sub(r.lastAttempt) < minInterval {
		r.mu.Unlock()
		return
	}
	if !r.refreshMu.TryLock() {
		r.mu.Unlock()
		return
	}
	r.lastAttempt = now
	r.wg.Add(1)
	r.mu.Unlock()

	go func() {
		defer r.wg.Done()
		defer r.refreshMu.Unlock()
		asyncCtx, asyncCancel := context.WithCancel(r.baseCtx)
		defer asyncCancel()
		if ctx != nil && ctx != r.baseCtx {
			stopAfter := context.AfterFunc(ctx, asyncCancel)
			defer stopAfter()
		}
		if err := r.refreshLocked(asyncCtx); err != nil && asyncCtx.Err() == nil {
			r.logger.Debug("Async Docker metadata refresh failed", zap.Error(err))
		}
	}()
}

func (r *Resolver) run(ctx context.Context) {
	ticker := time.NewTicker(r.refreshInterval)
	defer ticker.Stop()
	defer r.transport.CloseIdleConnections()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.refresh(ctx); err != nil && ctx.Err() == nil {
				r.logger.Warn("Periodic Docker metadata refresh failed", zap.Error(err))
			}
		}
	}
}

func (r *Resolver) refresh(ctx context.Context) error {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()
	return r.refreshLocked(ctx)
}

func (r *Resolver) refreshLocked(ctx context.Context) error {
	refreshCtx, cancel := context.WithTimeout(ctx, maxRefreshTimeout)
	defer cancel()

	listCtx, listCancel := context.WithTimeout(refreshCtx, perRequestTimeout)
	request, err := http.NewRequestWithContext(listCtx, http.MethodGet, "http://unix/containers/json", nil)
	if err != nil {
		listCancel()
		return fmt.Errorf("create docker list request: %w", err)
	}

	response, err := r.client.Do(request)
	if err != nil {
		listCancel()
		return fmt.Errorf("query docker API: %w", err)
	}

	var containers []dockerContainer
	statusCode := response.StatusCode
	if statusCode >= http.StatusOK && statusCode < http.StatusMultipleChoices {
		err = json.NewDecoder(response.Body).Decode(&containers)
	}
	response.Body.Close()
	listCancel()

	if statusCode < http.StatusOK || statusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("docker API returned status %d", statusCode)
	}
	if err != nil {
		return fmt.Errorf("decode docker containers list: %w", err)
	}

	updated := make(map[uint64]ContainerInfo, len(containers))
	ifaceBuckets := make(map[string]map[string]ContainerInfo)
	addIfaceContainer := func(ifName string, info ContainerInfo) {
		if ifName == "" {
			return
		}
		bucket := ifaceBuckets[ifName]
		if bucket == nil {
			bucket = make(map[string]ContainerInfo)
			ifaceBuckets[ifName] = bucket
		}
		bucket[info.ID] = info
	}

	networksByID, networksByName := r.listNetworks(refreshCtx)
	hostIfNameByIndex, bridgeMasterByIfName := readHostSysClassNet(r.sysClassNet)

	isolatedByNetNS := make(map[uint64][]ContainerInfo)
	pidByNetNS := make(map[uint64]int)
	bridgesByNetNS := make(map[uint64]map[string]struct{})

	for _, container := range containers {
		if refreshCtx.Err() != nil {
			return refreshCtx.Err()
		}

		name := container.ID
		if len(container.Names) > 0 {
			name = strings.TrimPrefix(container.Names[0], "/")
		}

		inspectCtx, inspectCancel := context.WithTimeout(refreshCtx, perRequestTimeout)
		result, err := r.inspectContainer(inspectCtx, container.ID)
		inspectCancel()
		if err != nil || result.Pid <= 0 {
			r.logger.Debug("Skipping container without running PID",
				zap.String("name", name),
				zap.String("id", container.ID),
				zap.Error(err))
			continue
		}

		cgroupPath, err := readCgroupPath(r.procRoot, result.Pid)
		if err != nil {
			r.logger.Debug("Failed to read container cgroup path",
				zap.String("name", name),
				zap.Int("pid", result.Pid),
				zap.Error(err))
			continue
		}

		fullPath := filepath.Join(r.cgroupRoot, cgroupPath)
		cgroupID, err := inodeFromPath(fullPath)
		if err != nil {
			r.logger.Debug("Failed to resolve container cgroup ID",
				zap.String("name", name),
				zap.String("path", fullPath),
				zap.Error(err))
			continue
		}

		netNSIno, _ := readNetNSInode(filepath.Join(r.procRoot, fmt.Sprintf("%d", result.Pid), "ns", "net"))
		hostNetNS := result.NetworkMode == "host"
		if !hostNetNS && r.hostNetNSIno != 0 && netNSIno != 0 {
			hostNetNS = netNSIno == r.hostNetNSIno
		}

		info := ContainerInfo{
			ID:         container.ID,
			Name:       name,
			Image:      container.Image,
			Pid:        result.Pid,
			CgroupPath: fullPath,
			HostNetNS:  hostNetNS,
			NetNSInode: netNSIno,
		}
		updated[cgroupID] = info

		if !hostNetNS {
			for netName, netID := range result.Networks {
				bridgeIf := resolveDockerBridgeName(netName, netID, networksByID, networksByName)
				if bridgeIf == "" {
					continue
				}
				addIfaceContainer(bridgeIf, info)
				if netNSIno != 0 {
					if bridgesByNetNS[netNSIno] == nil {
						bridgesByNetNS[netNSIno] = make(map[string]struct{})
					}
					bridgesByNetNS[netNSIno][bridgeIf] = struct{}{}
				}
			}
			if netNSIno != 0 {
				isolatedByNetNS[netNSIno] = append(isolatedByNetNS[netNSIno], info)
				if pidByNetNS[netNSIno] == 0 {
					pidByNetNS[netNSIno] = result.Pid
				}
			}
		}
	}

	hostVethByNetNS := make(map[NetNSLinkKey]HostVethInfo)
	for netNSIno, ctrs := range isolatedByNetNS {
		// Containers sharing a netns (e.g. network_mode: container:<vpn>) share its bridges too.
		for bridgeIf := range bridgesByNetNS[netNSIno] {
			for _, info := range ctrs {
				addIfaceContainer(bridgeIf, info)
			}
		}

		pid := pidByNetNS[netNSIno]
		if pid <= 0 || r.inspectNetNS == nil {
			continue
		}
		links, err := r.inspectNetNS(r.procRoot, pid)
		if err != nil {
			r.logger.Debug("Failed to inspect container network namespace links",
				zap.Int("pid", pid),
				zap.Uint64("netNSIno", netNSIno),
				zap.Error(err))
			continue
		}
		for _, link := range links {
			if link.PeerIfIndex == 0 {
				continue
			}
			if !link.CrossNetNS && link.PeerIfIndex == link.IfIndex {
				continue
			}
			hostIfName := hostIfNameByIndex[link.PeerIfIndex]
			if hostIfName == "" {
				continue
			}
			hostVethByNetNS[NetNSLinkKey{NetNSInode: netNSIno, IfIndex: link.IfIndex}] = HostVethInfo{
				IfIndex: link.PeerIfIndex,
				IfName:  hostIfName,
			}
			for _, info := range ctrs {
				addIfaceContainer(hostIfName, info)
				if masterBridge := bridgeMasterByIfName[hostIfName]; masterBridge != "" {
					addIfaceContainer(masterBridge, info)
				}
			}
		}
	}

	byInterface := make(map[string][]ContainerInfo, len(ifaceBuckets))
	for ifName, bucket := range ifaceBuckets {
		list := make([]ContainerInfo, 0, len(bucket))
		for _, info := range bucket {
			list = append(list, info)
		}
		sort.Slice(list, func(i, j int) bool {
			li := strings.ToLower(list[i].Name)
			lj := strings.ToLower(list[j].Name)
			if li != lj {
				return li < lj
			}
			return list[i].ID < list[j].ID
		})
		byInterface[ifName] = list
	}

	now := time.Now()
	r.mu.Lock()
	r.byCgroupID = updated
	for cgID, info := range updated {
		r.recentByCgroup[cgID] = cachedContainer{info: info, lastSeen: now}
	}
	for cgID, entry := range r.recentByCgroup {
		if now.Sub(entry.lastSeen) > staleRetentionTTL {
			delete(r.recentByCgroup, cgID)
		}
	}
	r.byInterface = byInterface
	r.hostVethByNetNS = hostVethByNetNS
	for k, info := range hostVethByNetNS {
		r.recentHostVeth[k] = cachedHostVeth{info: info, lastSeen: now}
	}
	for k, entry := range r.recentHostVeth {
		if now.Sub(entry.lastSeen) > staleRetentionTTL {
			delete(r.recentHostVeth, k)
		}
	}
	r.lastRefresh = now
	r.lastAttempt = now
	cb := r.onRefresh
	r.mu.Unlock()

	if cb != nil {
		cb()
	}
	return nil
}

type dockerContainer struct {
	ID    string   `json:"Id"`
	Names []string `json:"Names"`
	Image string   `json:"Image"`
}

type dockerNetwork struct {
	ID      string            `json:"Id"`
	Name    string            `json:"Name"`
	Driver  string            `json:"Driver"`
	Options map[string]string `json:"Options"`
}

type dockerContainerInspect struct {
	State struct {
		Pid int `json:"Pid"`
	} `json:"State"`
	HostConfig struct {
		NetworkMode string `json:"NetworkMode"`
	} `json:"HostConfig"`
	NetworkSettings struct {
		Networks map[string]struct {
			NetworkID string `json:"NetworkID"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

type containerInspectResult struct {
	Pid         int
	NetworkMode string
	Networks    map[string]string
}

func (r *Resolver) listNetworks(ctx context.Context) (byID map[string]dockerNetwork, byName map[string]dockerNetwork) {
	byID = make(map[string]dockerNetwork)
	byName = make(map[string]dockerNetwork)

	netCtx, cancel := context.WithTimeout(ctx, perRequestTimeout)
	defer cancel()

	request, err := http.NewRequestWithContext(netCtx, http.MethodGet, "http://unix/networks", nil)
	if err != nil {
		return byID, byName
	}
	response, err := r.client.Do(request)
	if err != nil {
		return byID, byName
	}
	defer response.Body.Close()

	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return byID, byName
	}

	var networks []dockerNetwork
	if err := json.NewDecoder(response.Body).Decode(&networks); err != nil {
		return byID, byName
	}
	for _, n := range networks {
		if n.ID != "" {
			byID[n.ID] = n
		}
		if n.Name != "" {
			byName[n.Name] = n
		}
	}
	return byID, byName
}

func resolveDockerBridgeName(
	netName string,
	netID string,
	byID map[string]dockerNetwork,
	byName map[string]dockerNetwork,
) string {
	if netName == "host" || netName == "none" {
		return ""
	}
	var netMeta dockerNetwork
	var hasMeta bool
	if netID != "" {
		netMeta, hasMeta = byID[netID]
	}
	if !hasMeta && netName != "" {
		netMeta, hasMeta = byName[netName]
	}

	if hasMeta {
		if netMeta.Driver != "" && netMeta.Driver != "bridge" {
			return ""
		}
		if custom := strings.TrimSpace(netMeta.Options["com.docker.network.bridge.name"]); custom != "" {
			return custom
		}
		if netMeta.Name == "bridge" {
			return "docker0"
		}
		if len(netMeta.ID) >= 12 {
			return "br-" + netMeta.ID[:12]
		}
	}

	if netName == "bridge" {
		return "docker0"
	}
	if len(netID) >= 12 {
		return "br-" + netID[:12]
	}
	return ""
}

func readHostSysClassNet(sysClassNet string) (nameByIndex map[uint32]string, masterByName map[string]string) {
	nameByIndex = make(map[uint32]string)
	masterByName = make(map[string]string)

	entries, err := os.ReadDir(sysClassNet)
	if err != nil {
		return nameByIndex, masterByName
	}
	for _, entry := range entries {
		name := entry.Name()
		if raw, err := os.ReadFile(filepath.Join(sysClassNet, name, "ifindex")); err == nil {
			if idx, parseErr := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 32); parseErr == nil && idx > 0 {
				nameByIndex[uint32(idx)] = name
			}
		}
		if target, err := os.Readlink(filepath.Join(sysClassNet, name, "master")); err == nil && target != "" {
			masterByName[name] = filepath.Base(target)
		}
	}
	return nameByIndex, masterByName
}

func (r *Resolver) inspectContainer(ctx context.Context, containerID string) (containerInspectResult, error) {
	url := fmt.Sprintf("http://unix/containers/%s/json", containerID)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return containerInspectResult{}, err
	}

	response, err := r.client.Do(request)
	if err != nil {
		return containerInspectResult{}, err
	}
	defer response.Body.Close()

	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return containerInspectResult{}, fmt.Errorf("unexpected status %d", response.StatusCode)
	}

	var inspect dockerContainerInspect
	if err := json.NewDecoder(response.Body).Decode(&inspect); err != nil {
		return containerInspectResult{}, err
	}

	networks := make(map[string]string, len(inspect.NetworkSettings.Networks))
	for netName, netCfg := range inspect.NetworkSettings.Networks {
		networks[netName] = netCfg.NetworkID
	}

	return containerInspectResult{
		Pid:         inspect.State.Pid,
		NetworkMode: inspect.HostConfig.NetworkMode,
		Networks:    networks,
	}, nil
}

func readCgroupPath(procRoot string, pid int) (string, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, fmt.Sprintf("%d", pid), "cgroup"))
	if err != nil {
		return "", err
	}

	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "0::") {
			return strings.TrimSpace(strings.TrimPrefix(line, "0::")), nil
		}
	}

	return "", fmt.Errorf("cgroup v2 entry not found for pid %d", pid)
}

func readNetNSInode(path string) (uint64, error) {
	return inodeFromPath(path)
}

func inodeFromPath(fullPath string) (uint64, error) {
	info, err := os.Stat(fullPath)
	if err != nil {
		return 0, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("unsupported stat type")
	}
	return stat.Ino, nil
}
