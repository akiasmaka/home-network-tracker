package integration

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	productImage     = "homenetworktracker:latest"
	productContainer = "hnt-integration-product"
	clientContainer  = "hnt-integration-client"
	clientImage      = "alpine:3.21"
	productPort      = 5000
	directionEgress  = 2
	protoTCP         = 6
	productStartWait = 30 * time.Second
	pollJSONTimeout  = 30 * time.Second
)

type Connection struct {
	Packets   uint64         `json:"packets"`
	Bytes     uint64         `json:"bytes"`
	Saddr     string         `json:"saddr"`
	Daddr     string         `json:"addr"`
	IfIndex   uint32         `json:"ifindex"`
	IfName    string         `json:"ifname"`
	CgroupID  uint64         `json:"cgroupId"`
	Direction uint8          `json:"direction"`
	Proto     uint8          `json:"proto"`
	SHost     []string       `json:"sHost"`
	DHost     []string       `json:"dHost"`
	Container *ContainerInfo `json:"container"`
}

type ContainerInfo struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Image string `json:"image"`
	Pid   int    `json:"pid"`
}

type dockerInspect struct {
	ID     string `json:"Id"`
	Name   string `json:"Name"`
	Config struct {
		Image string `json:"Image"`
	} `json:"Config"`
	State struct {
		Pid int `json:"Pid"`
	} `json:"State"`
	NetworkSettings struct {
		Networks map[string]struct {
			IPAddress string `json:"IPAddress"`
			Gateway   string `json:"Gateway"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

type Harness struct {
	t *testing.T

	clientInfo   dockerInspect
	clientIP     string
	cgroupID     uint64
	hostIfName   string
	hostIfIndex  uint32
	resolvedAddr []string
}

func TestContainerTrafficCaptured(t *testing.T) {
	ctx := context.Background()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not available")
	}
	if err := ensureImageExists(ctx, productImage); err != nil {
		t.Skip(err.Error())
	}

	cleanupContainers(t)
	(&Harness{t: t}).Run()
}

type connectionsAPIResponse struct {
	Data  []Connection `json:"data"`
	Total int          `json:"total"`
}

type historyPoint struct {
	Timestamp      int64   `json:"timestamp"`
	BytesIn        uint64  `json:"bytesIn"`
	BytesOut       uint64  `json:"bytesOut"`
	BytesInPerSec  float64 `json:"bytesInPerSec"`
	BytesOutPerSec float64 `json:"bytesOutPerSec"`
	DurationMs     int64   `json:"durationMs"`
}

type summaryPayload struct {
	TotalConnections int                        `json:"totalConnections"`
	BytesIn          uint64                     `json:"bytesIn"`
	BytesOut         uint64                     `json:"bytesOut"`
	PerContainer     map[string]json.RawMessage `json:"perContainer"`
}

// TestColdStartContainerBackfillAndNoSplitKey verifies that a container started AFTER
// homenetworktracker is already running still gets its container metadata and host veth
// backfilled onto the single immutable kernel key (no split host/br-* ghost entry),
// and that monotonic per-CPU counters accumulate across subsequent requests.
func TestColdStartContainerBackfillAndNoSplitKey(t *testing.T) {
	ctx := context.Background()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not available")
	}
	if err := ensureImageExists(ctx, productImage); err != nil {
		t.Skip(err.Error())
	}

	cleanupContainers(t)
	historyDir := t.TempDir()

	// Start product BEFORE the client container exists to exercise the cold-start cache path.
	startProductContainerWithOptions(t, productContainerOptions{
		historyDir: historyDir,
		autoRemove: true,
	})

	h := &Harness{t: t}
	h.startClient()
	h.generateTraffic("example.com")

	// Wait for container metadata + host veth backfill to settle on the captured flow.
	deadline := time.Now().Add(pollJSONTimeout)
	daddrSet := make(map[string]struct{}, len(h.resolvedAddr))
	for _, a := range h.resolvedAddr {
		daddrSet[a] = struct{}{}
	}
	var matched Connection
	for time.Now().Before(deadline) {
		conns, err := fetchConnections()
		if err == nil {
			if c, ok := findConnection(conns, h.clientIP, daddrSet, h.cgroupID); ok &&
				c.Container != nil && c.IfName == h.hostIfName && c.IfIndex == h.hostIfIndex {
				matched = c
				break
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	if matched.Container == nil {
		t.Fatalf("cold-start container was not backfilled with container metadata + veth %s (%d)", h.hostIfName, h.hostIfIndex)
	}
	h.assertConnection(matched)

	// Verify there is NO duplicate/split key for the same (cgroupID, saddr, daddr, proto, direction).
	allConns, err := fetchConnections()
	if err != nil {
		t.Fatalf("fetchConnections: %v", err)
	}
	sameFlowCount := 0
	for _, c := range allConns {
		if c.CgroupID == h.cgroupID && c.Saddr == h.clientIP && c.Daddr == matched.Daddr &&
			c.Proto == protoTCP && c.Direction == directionEgress {
			sameFlowCount++
		}
	}
	if sameFlowCount != 1 {
		t.Fatalf("expected exactly 1 connection entry (no split key on backfill), got %d", sameFlowCount)
	}

	// Generate a second request to the same IP and confirm monotonic BPF delta counters increase.
	initialBytes := matched.Bytes
	initialPackets := matched.Packets
	_, err = runCommand(ctx, "docker", "exec", clientContainer, "sh", "-c",
		fmt.Sprintf("wget -qO- --header='Host: example.com' http://%s/ >/dev/null", matched.Daddr))
	if err != nil {
		t.Fatalf("second traffic request: %v", err)
	}

	incDeadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(incDeadline) {
		conns, err := fetchConnections()
		if err == nil {
			if c, ok := findConnection(conns, h.clientIP, map[string]struct{}{matched.Daddr: {}}, h.cgroupID); ok &&
				c.Bytes > initialBytes && c.Packets > initialPackets {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("expected packets/bytes to increase after second request (initial pkts=%d bytes=%d)", initialPackets, initialBytes)
}

// TestAPIEndpointsWebSocketHistoryETagAndRestartPersistence validates the HTTP API,
// WebSocket origin enforcement & concurrent broadcasting, history weak-ETag invalidation
// with gzip + 304 empty bodies, graceful SIGTERM shutdown (no panic, exit 0), and SQLite
// connection + history persistence across container restarts.
func TestAPIEndpointsWebSocketHistoryETagAndRestartPersistence(t *testing.T) {
	ctx := context.Background()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not available")
	}
	if err := ensureImageExists(ctx, productImage); err != nil {
		t.Skip(err.Error())
	}

	cleanupContainers(t)
	historyDir := t.TempDir()

	h := &Harness{t: t}
	h.startClient()
	startProductContainerWithOptions(t, productContainerOptions{
		historyDir: historyDir,
		autoRemove: false,
	})
	h.generateTraffic("example.com")

	conn := waitForConnection(h.t, h.clientIP, h.resolvedAddr, h.cgroupID)
	h.assertConnection(conn)

	// 1. Verify /api/connections filtering, sorting, and pagination.
	apiURL := fmt.Sprintf(
		"http://localhost:%d/api/connections?container=%s&proto=tcp&direction=egress&search=example.com&sort=bytes&order=desc&page=0&pageSize=10",
		productPort, h.clientInfo.ID,
	)
	resp, err := httpClient.Get(apiURL)
	if err != nil {
		t.Fatalf("GET /api/connections: %v", err)
	}
	var apiRes connectionsAPIResponse
	if err := json.NewDecoder(resp.Body).Decode(&apiRes); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode /api/connections: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || apiRes.Total < 1 || len(apiRes.Data) < 1 {
		t.Fatalf("unexpected /api/connections response: status=%d total=%d len=%d", resp.StatusCode, apiRes.Total, len(apiRes.Data))
	}
	for _, item := range apiRes.Data {
		if item.Proto != protoTCP || item.Direction != directionEgress || item.Container == nil || item.Container.Name != clientContainer {
			t.Fatalf("filtered /api/connections returned mismatched item: %+v", item)
		}
	}

	// 2. Verify SPA HTML on / and strict 404 on unknown /api/* route.
	rootResp, err := httpClient.Get(fmt.Sprintf("http://localhost:%d/", productPort))
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	rootBody, _ := io.ReadAll(rootResp.Body)
	_ = rootResp.Body.Close()
	if rootResp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(string(rootBody)), "<!doctype html>") {
		t.Fatalf("expected 200 SPA HTML on /, got status=%d", rootResp.StatusCode)
	}

	notFoundResp, err := httpClient.Get(fmt.Sprintf("http://localhost:%d/api/does-not-exist", productPort))
	if err != nil {
		t.Fatalf("GET /api/does-not-exist: %v", err)
	}
	_ = notFoundResp.Body.Close()
	if notFoundResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown /api route, got %d", notFoundResp.StatusCode)
	}

	// 3. Verify WebSocket origin check (403 on untrusted origin) and concurrent live streams.
	if status, err := wsDialCheckStatus(productPort, "https://evil.example"); err != nil {
		t.Fatalf("wsDialCheckStatus untrusted origin: %v", err)
	} else if status != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted WS Origin, got %d", status)
	}

	const wsClients = 4
	var wg sync.WaitGroup
	errCh := make(chan error, wsClients)
	for i := 0; i < wsClients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			wsConn, br, err := wsDial(productPort, fmt.Sprintf("http://localhost:%d", productPort))
			if err != nil {
				errCh <- err
				return
			}
			defer wsConn.Close()

			// Read initial summary + live 1s tick broadcasts; confirm we see >=2 valid
			// JSON frames and live traffic reflected in totalConnections & perContainer.
			seenLive := false
			for frameIdx := 0; frameIdx < 4; frameIdx++ {
				_ = wsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
				payload, err := wsReadTextFrame(br, wsConn)
				if err != nil {
					errCh <- fmt.Errorf("frame %d: %w", frameIdx, err)
					return
				}
				var summary summaryPayload
				if err := json.Unmarshal(payload, &summary); err != nil {
					errCh <- fmt.Errorf("unmarshal summary frame %d: %w", frameIdx, err)
					return
				}
				if summary.TotalConnections >= 1 {
					if _, ok := summary.PerContainer[h.clientInfo.ID]; ok {
						seenLive = true
					}
				}
				if frameIdx >= 1 && seenLive {
					break
				}
			}
			if !seenLive {
				errCh <- fmt.Errorf("never observed live client container %s in WS summary frames", h.clientInfo.ID)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent WebSocket client failed: %v", err)
	}

	// 4. Verify /api/history gzip + weak ETag + 304 empty body + ETag invalidation as bucket grows.
	rawClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableCompression: true},
	}
	historyURL := fmt.Sprintf("http://localhost:%d/api/history?range=1h", productPort)

	var initialETag string
	var initialPoints []historyPoint
	histDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(histDeadline) {
		req, _ := http.NewRequest(http.MethodGet, historyURL, nil)
		req.Header.Set("Accept-Encoding", "gzip")
		r, err := rawClient.Do(req)
		if err != nil {
			t.Fatalf("GET /api/history: %v", err)
		}
		pts, err := decodeMaybeGzipHistory(r)
		etag := r.Header.Get("ETag")
		status := r.StatusCode
		_ = r.Body.Close()
		if err != nil {
			t.Fatalf("decode /api/history: %v", err)
		}
		if status == http.StatusOK && len(pts) > 0 && strings.HasPrefix(etag, `W/"1h-`) {
			initialETag = etag
			initialPoints = pts
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if initialETag == "" || len(initialPoints) == 0 {
		t.Fatalf("expected non-empty /api/history with weak ETag, got etag=%q points=%d", initialETag, len(initialPoints))
	}

	// Immediate conditional request must return 304 Not Modified with empty body and no Content-Encoding.
	// Retry up to 3 times in case a 1s snapshot tick happened in the ~2ms window between requests.
	got304 := false
	for attempt := 0; attempt < 3; attempt++ {
		req, _ := http.NewRequest(http.MethodGet, historyURL, nil)
		req.Header.Set("Accept-Encoding", "gzip")
		req.Header.Set("If-None-Match", initialETag)
		r, err := rawClient.Do(req)
		if err != nil {
			t.Fatalf("conditional GET /api/history: %v", err)
		}
		rawBody, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode == http.StatusNotModified {
			if len(rawBody) != 0 {
				t.Fatalf("expected empty 304 body, got %d bytes", len(rawBody))
			}
			if ce := r.Header.Get("Content-Encoding"); ce != "" {
				t.Fatalf("expected empty Content-Encoding on 304, got %q", ce)
			}
			got304 = true
			break
		}
		if r.StatusCode == http.StatusOK && r.Header.Get("ETag") != "" {
			initialETag = r.Header.Get("ETag")
			continue
		}
		t.Fatalf("unexpected conditional status %d", r.StatusCode)
	}
	if !got304 {
		t.Fatal("failed to observe 304 Not Modified on immediate conditional /api/history request")
	}

	// Wait >2s so new 1s snapshots grow DurationMs (and/or bytes) in the active bucket -> ETag MUST invalidate.
	time.Sleep(2500 * time.Millisecond)
	reqAfter, _ := http.NewRequest(http.MethodGet, historyURL, nil)
	reqAfter.Header.Set("Accept-Encoding", "gzip")
	reqAfter.Header.Set("If-None-Match", initialETag)
	respAfter, err := rawClient.Do(reqAfter)
	if err != nil {
		t.Fatalf("post-tick conditional GET /api/history: %v", err)
	}
	newETag := respAfter.Header.Get("ETag")
	_, decodeErr := decodeMaybeGzipHistory(respAfter)
	_ = respAfter.Body.Close()
	if respAfter.StatusCode != http.StatusOK || decodeErr != nil {
		t.Fatalf("expected 200 OK after active bucket grew, got status=%d err=%v", respAfter.StatusCode, decodeErr)
	}
	if newETag == initialETag {
		t.Fatalf("expected weak ETag to invalidate after bucket duration grew, remained %q", newETag)
	}

	// 5. Verify graceful SIGTERM shutdown (exit code 0, zero panics) and persistence across restart.
	if _, err := runCommand(ctx, "docker", "stop", "-t", "15", productContainer); err != nil {
		t.Fatalf("docker stop product: %v", err)
	}
	exitCodeOut, err := runCommand(ctx, "docker", "inspect", "--format", "{{.State.ExitCode}}", productContainer)
	if err != nil {
		t.Fatalf("inspect stopped product: %v", err)
	}
	logsOut, _ := runCommand(ctx, "docker", "logs", productContainer)
	if strings.TrimSpace(exitCodeOut) != "0" {
		t.Fatalf("expected graceful exit code 0, got %q; logs:\n%s", strings.TrimSpace(exitCodeOut), logsOut)
	}
	for _, bad := range []string{"panic:", "DATA RACE", "fatal error:"} {
		if strings.Contains(logsOut, bad) {
			t.Fatalf("found %q in product logs:\n%s", bad, logsOut)
		}
	}

	dbPath := filepath.Join(historyDir, "history.db")
	info, err := os.Stat(dbPath)
	if err != nil || info.Size() == 0 {
		t.Fatalf("expected persisted SQLite DB at %s, stat err=%v", dbPath, err)
	}

	// Remove client & old product container, then restart product with the SAME /history mount.
	runQuiet("docker", "rm", "-f", clientContainer)
	runQuiet("docker", "rm", "-f", productContainer)

	startProductContainerWithOptions(t, productContainerOptions{
		historyDir: historyDir,
		autoRemove: true,
	})

	// Without generating any new traffic, verify both the client's connection and history points survived restart.
	connsAfter, err := fetchConnections()
	if err != nil {
		t.Fatalf("fetchConnections after restart: %v", err)
	}
	daddrSet := map[string]struct{}{conn.Daddr: {}}
	persisted, ok := findConnection(connsAfter, h.clientIP, daddrSet, h.cgroupID)
	if !ok {
		t.Fatalf("persisted connection for saddr=%s daddr=%s cgroup=%d missing after restart", h.clientIP, conn.Daddr, h.cgroupID)
	}
	if persisted.Bytes < conn.Bytes || persisted.Packets < conn.Packets {
		t.Fatalf("persisted stats regressed after restart: before=%+v after=%+v", conn, persisted)
	}

	histResp, err := httpClient.Get(historyURL)
	if err != nil {
		t.Fatalf("GET /api/history after restart: %v", err)
	}
	var pointsAfter []historyPoint
	if err := json.NewDecoder(histResp.Body).Decode(&pointsAfter); err != nil {
		_ = histResp.Body.Close()
		t.Fatalf("decode /api/history after restart: %v", err)
	}
	_ = histResp.Body.Close()
	if len(pointsAfter) == 0 {
		t.Fatal("expected persisted history points after restart, got 0")
	}
}

func (h *Harness) Run() {
	h.startClient()
	h.startProduct()
	h.generateTraffic("example.com")

	conn := waitForConnection(h.t, h.clientIP, h.resolvedAddr, h.cgroupID)
	h.assertConnection(conn)
}

func (h *Harness) startClient() {
	startClientContainer(h.t)
	h.clientInfo = inspectContainer(h.t, clientContainer)
	h.clientIP = pickClientIP(h.t, h.clientInfo)
	h.cgroupID = resolveCgroupID(h.t, h.clientInfo.State.Pid)
	h.hostIfName, h.hostIfIndex = resolveHostVeth(h.t, clientContainer)
	h.resolvedAddr = resolveContainerIPv4s(h.t, "example.com")
}

func (h *Harness) startProduct() {
	startProductContainer(h.t)
}

func (h *Harness) generateTraffic(hostname string) {
	generateTraffic(h.t, hostname)
}

func (h *Harness) assertConnection(conn Connection) {
	if conn.Proto != protoTCP {
		h.t.Fatalf("expected proto %d, got %d", protoTCP, conn.Proto)
	}
	if conn.Direction != directionEgress {
		h.t.Fatalf("expected direction %d, got %d", directionEgress, conn.Direction)
	}
	if conn.IfIndex != h.hostIfIndex {
		h.t.Fatalf("expected ifindex %d, got %d", h.hostIfIndex, conn.IfIndex)
	}
	if conn.IfName != h.hostIfName {
		h.t.Fatalf("expected ifname %q, got %q", h.hostIfName, conn.IfName)
	}
	if conn.Packets == 0 || conn.Bytes == 0 {
		h.t.Fatalf("expected packets/bytes > 0, got packets=%d bytes=%d", conn.Packets, conn.Bytes)
	}
	assertHostsMatch(h.t, h.clientIP, conn.SHost, "sHost")
	assertHostContains(h.t, conn.DHost, "example.com", "dHost")
	assertContainerInfo(h.t, h.clientInfo, conn.Container)
}

func cleanupContainers(t *testing.T) {
	runQuiet("docker", "rm", "-f", productContainer)
	runQuiet("docker", "rm", "-f", clientContainer)
	t.Cleanup(func() {
		runQuiet("docker", "rm", "-f", clientContainer)
		runQuiet("docker", "rm", "-f", productContainer)
	})
}

func ensureImageExists(ctx context.Context, image string) error {
	cmd := exec.CommandContext(ctx, "docker", "image", "inspect", image)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("missing image %s; run ./build/build.sh --all", image)
	}
	return nil
}

type productContainerOptions struct {
	historyDir string
	autoRemove bool
}

func startProductContainer(t *testing.T) {
	startProductContainerWithOptions(t, productContainerOptions{
		historyDir: t.TempDir(),
		autoRemove: true,
	})
}

func startProductContainerWithOptions(t *testing.T, opts productContainerOptions) {
	args := []string{"run", "-d"}
	if opts.autoRemove {
		args = append(args, "--rm")
	}
	args = append(args,
		"--name", productContainer,
		"--privileged",
		"--network", "host",
		"--pid", "host",
		"--cgroupns", "host",
		"-v", "/sys/fs/cgroup:/sys/fs/cgroup:ro",
		"-v", "/var/run/docker.sock:/var/run/docker.sock",
	)
	if opts.historyDir != "" {
		args = append(args, "-v", opts.historyDir+":/history")
	}
	args = append(args, productImage)
	if _, err := runCommand(context.Background(), "docker", args...); err != nil {
		t.Fatalf("start product container: %v", err)
	}
	waitForHTTP(t, fmt.Sprintf("http://localhost:%d/data", productPort))
}

func startClientContainer(t *testing.T) {
	args := []string{
		"run", "-d", "--rm",
		"--name", clientContainer,
		clientImage,
		"sleep", "300",
	}
	if _, err := runCommand(context.Background(), "docker", args...); err != nil {
		t.Fatalf("start client container: %v", err)
	}
}

func generateTraffic(t *testing.T, hostname string) {
	url := fmt.Sprintf("http://%s/", hostname)
	cmd := []string{"exec", clientContainer, "sh", "-c", fmt.Sprintf("wget -qO- %s >/dev/null", url)}
	if _, err := runCommand(context.Background(), "docker", cmd...); err != nil {
		t.Fatalf("generate traffic: %v", err)
	}
}

var httpClient = &http.Client{Timeout: 5 * time.Second}

func waitForHTTP(t *testing.T, url string) {
	deadline := time.Now().Add(productStartWait)
	for time.Now().Before(deadline) {
		resp, err := httpClient.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("product API not ready at %s", url)
}

func waitForConnection(t *testing.T, saddr string, daddrs []string, cgroupID uint64) Connection {
	deadline := time.Now().Add(pollJSONTimeout)
	var lastErr error
	daddrSet := make(map[string]struct{}, len(daddrs))
	for _, addr := range daddrs {
		if addr == "" {
			continue
		}
		daddrSet[addr] = struct{}{}
	}
	for time.Now().Before(deadline) {
		conns, err := fetchConnections()
		if err != nil {
			lastErr = err
			time.Sleep(500 * time.Millisecond)
			continue
		}
		if conn, ok := findConnection(conns, saddr, daddrSet, cgroupID); ok {
			return conn
		}
		time.Sleep(500 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("failed to fetch connections: %v", lastErr)
	}
	t.Fatalf("connection not found for saddr=%s daddrs=%v cgroupId=%d", saddr, daddrs, cgroupID)
	return Connection{}
}

func fetchConnections() ([]Connection, error) {
	resp, err := httpClient.Get(fmt.Sprintf("http://localhost:%d/data", productPort))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	var conns []Connection
	if err := json.NewDecoder(resp.Body).Decode(&conns); err != nil {
		return nil, err
	}
	return conns, nil
}

func findConnection(conns []Connection, saddr string, daddrSet map[string]struct{}, cgroupID uint64) (Connection, bool) {
	for _, conn := range conns {
		if conn.CgroupID != cgroupID {
			continue
		}
		if conn.Saddr != saddr {
			continue
		}
		if _, ok := daddrSet[conn.Daddr]; !ok {
			continue
		}
		if conn.Direction != directionEgress || conn.Proto != protoTCP {
			continue
		}
		return conn, true
	}
	return Connection{}, false
}

func inspectContainer(t *testing.T, name string) dockerInspect {
	out, err := runCommand(context.Background(), "docker", "inspect", name)
	if err != nil {
		t.Fatalf("docker inspect %s: %v", name, err)
	}
	var result []dockerInspect
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("decode inspect: %v", err)
	}
	if len(result) == 0 {
		t.Fatalf("inspect returned empty for %s", name)
	}
	return result[0]
}

func pickClientIP(t *testing.T, info dockerInspect) string {
	for _, netInfo := range info.NetworkSettings.Networks {
		if netInfo.IPAddress != "" {
			return netInfo.IPAddress
		}
	}
	t.Fatalf("no networks found for container")
	return ""
}

func resolveCgroupID(t *testing.T, pid int) uint64 {
	path, err := cgroupPath(pid)
	if err != nil {
		t.Fatalf("read cgroup path: %v", err)
	}
	cgroupID, err := cgroupIDFromPath(path)
	if err != nil {
		t.Fatalf("resolve cgroup id: %v", err)
	}
	return cgroupID
}

func cgroupPath(pid int) (string, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", err
	}
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "0::") {
			return strings.TrimPrefix(line, "0::"), nil
		}
	}
	return "", fmt.Errorf("cgroup v2 entry not found")
}

func cgroupIDFromPath(cgroupPath string) (uint64, error) {
	fullPath := filepath.Join("/sys/fs/cgroup", cgroupPath)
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

func resolveHostVeth(t *testing.T, containerName string) (string, uint32) {
	// Inside the container's netns, eth0/iflink holds the peer host veth's ifindex.
	// (eth0/ifindex is usually 2 in every container netns on modern kernels, which
	// collides with host NIC ifindex=2 and with other containers' veths.)
	out, err := runCommand(context.Background(), "docker", "exec", containerName, "cat", "/sys/class/net/eth0/iflink")
	if err != nil {
		t.Fatalf("read container iflink: %v", err)
	}
	hostVethIfIndex, err := strconv.ParseUint(strings.TrimSpace(out), 10, 32)
	if err != nil {
		t.Fatalf("parse container iflink: %v", err)
	}

	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		t.Fatalf("read /sys/class/net: %v", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		ifindexPath := filepath.Join("/sys/class/net", name, "ifindex")
		ifindex, err := readUint32File(ifindexPath)
		if err != nil {
			continue
		}
		if ifindex == uint32(hostVethIfIndex) {
			return name, ifindex
		}
	}
	t.Fatalf("failed to find host veth for peer ifindex %d", hostVethIfIndex)
	return "", 0
}

func resolveContainerIPv4s(t *testing.T, hostname string) []string {
	cmd := []string{"exec", clientContainer, "sh", "-c", fmt.Sprintf("nslookup -type=A %s", hostname)}
	out, err := runCommand(context.Background(), "docker", cmd...)
	if err != nil {
		t.Fatalf("resolve %s in container: %v", hostname, err)
	}
	addrs := extractIPv4s(out)
	if len(addrs) == 0 {
		t.Fatalf("no IPv4 addresses resolved for %s", hostname)
	}
	return uniqueStrings(addrs)
}

func readUint32File(path string) (uint32, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	value, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(value), nil
}

func assertHostsMatch(t *testing.T, ip string, actual []string, label string) {
	if len(actual) == 0 {
		actual = []string{""}
	}
	expected := expectedHosts(t, ip)
	if !sameStringSlice(actual, expected) {
		t.Fatalf("%s mismatch for %s: expected=%v got=%v", label, ip, expected, actual)
	}
}

func expectedHosts(t *testing.T, ip string) []string {
	hosts := loadHosts(t)
	if names, ok := hosts[ip]; ok && len(names) > 0 {
		return names
	}

	names, err := net.LookupAddr(ip)
	if err == nil && len(names) > 0 {
		return names
	}
	return []string{""}
}

func loadHosts(t *testing.T) map[string][]string {
	file, err := os.Open("/etc/hosts")
	if err != nil {
		t.Fatalf("open /etc/hosts: %v", err)
	}
	defer file.Close()

	result := make(map[string][]string)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, "#"); idx != -1 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := fields[0]
		if net.ParseIP(ip) == nil {
			continue
		}
		result[ip] = append(result[ip], fields[1:]...)
	}
	return result
}

func sameStringSlice(a, b []string) bool {
	a = normalizeSlice(a)
	b = normalizeSlice(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func normalizeSlice(in []string) []string {
	out := append([]string{}, in...)
	for i, v := range out {
		out[i] = strings.TrimSuffix(strings.TrimSpace(v), ".")
	}
	sort.Strings(out)
	return out
}

func assertHostContains(t *testing.T, actual []string, expected string, label string) {
	for _, value := range actual {
		if strings.TrimSuffix(strings.TrimSpace(value), ".") == expected {
			return
		}
	}
	t.Fatalf("%s mismatch: expected to contain %q, got=%v", label, expected, actual)
}

func extractIPv4s(text string) []string {
	fields := strings.Fields(text)
	var addrs []string
	for _, field := range fields {
		ip := net.ParseIP(strings.TrimSpace(field))
		if ip == nil || ip.To4() == nil {
			continue
		}
		addrs = append(addrs, ip.To4().String())
	}
	return addrs
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	var out []string
	for _, v := range values {
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func assertContainerInfo(t *testing.T, info dockerInspect, container *ContainerInfo) {
	if container == nil {
		t.Fatalf("expected container info, got nil")
	}
	expected := ContainerInfo{
		ID:    info.ID,
		Name:  strings.TrimPrefix(info.Name, "/"),
		Image: info.Config.Image,
		Pid:   info.State.Pid,
	}
	if *container != expected {
		t.Fatalf("container mismatch: expected=%+v got=%+v", expected, *container)
	}
}

func runQuiet(name string, args ...string) {
	cmd := exec.Command(name, args...)
	_ = cmd.Run()
}

func runCommand(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.String(), nil
	}
	msg := strings.TrimSpace(stderr.String())
	if msg == "" {
		msg = strings.TrimSpace(stdout.String())
	}
	if msg == "" {
		msg = err.Error()
	}
	return stdout.String(), fmt.Errorf("%s %v: %s", name, args, msg)
}

func decodeMaybeGzipHistory(resp *http.Response) ([]historyPoint, error) {
	var reader io.Reader = resp.Body
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		reader = gz
	}
	var points []historyPoint
	if err := json.NewDecoder(reader).Decode(&points); err != nil {
		return nil, err
	}
	return points, nil
}

func wsHandshake(port int, origin string) (net.Conn, *bufio.Reader, *http.Response, error) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("localhost:%d", port), 5*time.Second)
	if err != nil {
		return nil, nil, nil, err
	}
	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)

	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "GET /ws HTTP/1.1\r\n")
	fmt.Fprintf(&reqBuf, "Host: localhost:%d\r\n", port)
	fmt.Fprintf(&reqBuf, "Upgrade: websocket\r\n")
	fmt.Fprintf(&reqBuf, "Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Version: 13\r\n")
	if origin != "" {
		fmt.Fprintf(&reqBuf, "Origin: %s\r\n", origin)
	}
	reqBuf.WriteString("\r\n")

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		_ = conn.Close()
		return nil, nil, nil, err
	}

	br := bufio.NewReader(conn)
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://localhost:%d/ws", port), nil)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, br, resp, nil
}

func wsDialCheckStatus(port int, origin string) (int, error) {
	conn, _, resp, err := wsHandshake(port, origin)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	return resp.StatusCode, nil
}

func wsDial(port int, origin string) (net.Conn, *bufio.Reader, error) {
	conn, br, resp, err := wsHandshake(port, origin)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		_ = conn.Close()
		return nil, nil, fmt.Errorf("expected 101 Switching Protocols, got %d", resp.StatusCode)
	}
	return conn, br, nil
}

func wsReadTextFrame(br *bufio.Reader, conn net.Conn) ([]byte, error) {
	var msg bytes.Buffer
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return nil, err
		}
		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		length := uint64(hdr[1] & 0x7f)

		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				return nil, err
			}
			length = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				return nil, err
			}
			length = binary.BigEndian.Uint64(ext[:])
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(br, maskKey[:]); err != nil {
				return nil, err
			}
		}

		payload := make([]byte, length)
		if _, err := io.ReadFull(br, payload); err != nil {
			return nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}

		switch opcode {
		case 0x9: // Ping -> reply with masked Pong
			var pong bytes.Buffer
			pong.WriteByte(0x8a)
			pong.WriteByte(0x80 | byte(len(payload)))
			var mk [4]byte
			pong.Write(mk[:])
			pong.Write(payload)
			_, _ = conn.Write(pong.Bytes())
			continue
		case 0xA: // Pong -> ignore
			continue
		case 0x8: // Close
			return nil, io.EOF
		case 0x1, 0x0: // Text or continuation
			msg.Write(payload)
			if fin {
				return msg.Bytes(), nil
			}
		}
	}
}
