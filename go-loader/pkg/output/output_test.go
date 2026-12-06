package output

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/history"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/network"
	ct "github.com/akiasmaka/home-network-tracker/go-loader/pkg/tracker"
	"github.com/gorilla/websocket"
	"go.uber.org/zap"
)

func TestSelectEncodingRespectsQualityValues(t *testing.T) {
	cases := []struct {
		header string
		want   string
	}{
		{"gzip, deflate, br", "br"},
		{"br;q=0, gzip;q=1", "gzip"},
		{"br;q=0, gzip;q=0", ""},
		{"gzip;q=0.8, br;q=0.5", "gzip"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := selectEncoding(tc.header); got != tc.want {
			t.Errorf("selectEncoding(%q) = %q, want %q", tc.header, got, tc.want)
		}
	}
}

func TestHistoryEndpoint304WithCompressionHasEmptyBody(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tr := ct.NewConnectionTracker(ctx, ct.Config{DisableDocker: true, DisableDNSSniffer: true}, zap.NewNop())
	defer tr.Close()

	store, err := history.NewHistoryStore(filepath.Join(t.TempDir(), "h.db"), time.Hour, time.Second, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	tr.Store(ct.ConnectionKey{1}, ct.Connection{
		ConnectionStats: ct.ConnectionStats{Packets: 5, Bytes: 500},
		Saddr:           "10.0.0.2",
		Daddr:           "1.1.1.1",
		Direction:       network.DirectionEgress,
		Proto:           6,
		IfName:          "eth0",
	})
	if err := store.TakeSnapshot(tr); err != nil {
		t.Fatal(err)
	}

	srv := &Server{Tracker: tr, History: store, Logger: zap.NewNop()}
	mux, hub := srv.buildHandler()
	defer hub.closeAll()

	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Request 1: compressed gzip 200 OK with ETag.
	req1, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/history?range=1h", nil)
	req1.Header.Set("Accept-Encoding", "gzip")
	resp1, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp1.Body.Close()

	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp1.StatusCode)
	}
	if resp1.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding: gzip, got %q", resp1.Header.Get("Content-Encoding"))
	}
	etag := resp1.Header.Get("ETag")
	if etag == "" {
		t.Fatal("expected ETag header")
	}
	gr, err := gzip.NewReader(resp1.Body)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	var pts []history.HistoryPoint
	if err := json.NewDecoder(gr).Decode(&pts); err != nil {
		t.Fatalf("decode gzipped points: %v", err)
	}
	_ = gr.Close()
	if len(pts) != 1 || pts[0].BytesOut != 500 {
		t.Fatalf("unexpected history points: %+v", pts)
	}

	// Request 2: matching If-None-Match -> MUST return 304 with NO Content-Encoding and ZERO body bytes.
	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/history?range=1h", nil)
	req2.Header.Set("Accept-Encoding", "gzip")
	req2.Header.Set("If-None-Match", etag)
	resp2, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()

	if resp2.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304, got %d", resp2.StatusCode)
	}
	if ce := resp2.Header.Get("Content-Encoding"); ce != "" {
		t.Fatalf("304 response must not set Content-Encoding, got %q", ce)
	}
	body, _ := io.ReadAll(resp2.Body)
	if len(body) != 0 {
		t.Fatalf("304 response must have empty body, got %d bytes", len(body))
	}
}

func TestConnectionsQueryAndOriginSecurityAndWS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tr := ct.NewConnectionTracker(ctx, ct.Config{DisableDocker: true, DisableDNSSniffer: true}, zap.NewNop())
	defer tr.Close()

	tr.Store(ct.ConnectionKey{1}, ct.Connection{
		ConnectionStats: ct.ConnectionStats{Packets: 10, Bytes: 2000},
		Saddr:           "10.0.0.1",
		Daddr:           "1.1.1.1",
		Direction:       network.DirectionEgress,
		Proto:           6,
		IfName:          "eth0",
	})
	tr.Store(ct.ConnectionKey{2}, ct.Connection{
		ConnectionStats: ct.ConnectionStats{Packets: 2, Bytes: 100},
		Saddr:           "10.0.0.2",
		Daddr:           "8.8.8.8",
		Direction:       network.DirectionIngress,
		Proto:           17,
		IfName:          "eth1",
	})

	srv := &Server{
		Tracker:        tr,
		WebDir:         t.TempDir(),
		AllowedOrigins: []string{"http://trusted.local:5173"},
		Logger:         zap.NewNop(),
	}
	mux, hub := srv.buildHandler()
	defer hub.closeAll()

	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Unknown /api route must return 404, not SPA index.html.
	resp404, err := http.Get(ts.URL + "/api/nonexistent")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown /api path, got %d", resp404.StatusCode)
	}

	// Filtering & sorting on /api/connections.
	resp, err := http.Get(ts.URL + "/api/connections?proto=tcp&sort=bytes&order=desc")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var parsed connectionsResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Total != 1 || len(parsed.Data) != 1 || parsed.Data[0].Daddr != "1.1.1.1" {
		t.Fatalf("unexpected filtered connections: %+v", parsed)
	}

	// Disallowed cross-origin WebSocket upgrade must be rejected (403).
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	_, badResp, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Origin": {"https://evil.example"}})
	if err == nil {
		t.Fatal("expected cross-origin WebSocket dial to be rejected")
	}
	if badResp != nil && badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed origin, got %d", badResp.StatusCode)
	}

	// Allowed origin WebSocket connects and immediately receives initial summary.
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Origin": {"http://trusted.local:5173"}})
	if err != nil {
		t.Fatalf("expected trusted origin WS dial to succeed: %v", err)
	}
	defer wsConn.Close()

	_ = wsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, msgBytes, err := wsConn.ReadMessage()
	if err != nil {
		t.Fatalf("read initial WS summary: %v", err)
	}
	var sum history.Summary
	if err := json.Unmarshal(msgBytes, &sum); err != nil {
		t.Fatalf("unmarshal WS summary: %v", err)
	}
	if sum.TotalConnections != 2 {
		t.Fatalf("expected 2 connections in initial WS summary, got %d", sum.TotalConnections)
	}
}

func TestWSHubConcurrentRegisterBroadcastAndCloseAllNoPanicOrRace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tr := ct.NewConnectionTracker(ctx, ct.Config{DisableDocker: true, DisableDNSSniffer: true}, zap.NewNop())
	defer tr.Close()

	srv := &Server{Tracker: tr, Logger: zap.NewNop()}
	mux, hub := srv.buildHandler()
	ts := httptest.NewServer(mux)
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	var wg sync.WaitGroup
	// Concurrent WebSocket clients dialing while broadcasts and hub.closeAll() fire.
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
			if err != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_, _, _ = conn.ReadMessage()
			_ = conn.Close()
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		msg, err := srv.prepareSummaryMessage()
		if err != nil {
			return
		}
		for i := 0; i < 20; i++ {
			hub.broadcast(msg)
			time.Sleep(time.Millisecond)
		}
	}()

	time.Sleep(10 * time.Millisecond)
	hub.closeAll()
	wg.Wait()
}

func TestHistoryETagInvalidatesWhenBucketDurationGrows(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tr := ct.NewConnectionTracker(ctx, ct.Config{DisableDocker: true, DisableDNSSniffer: true}, zap.NewNop())
	defer tr.Close()

	store, err := history.NewHistoryStore(filepath.Join(t.TempDir(), "etag.db"), time.Hour, time.Second, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	tr.Store(ct.ConnectionKey{1}, ct.Connection{
		ConnectionStats: ct.ConnectionStats{Packets: 10, Bytes: 10000},
		Saddr:           "10.0.0.2",
		Daddr:           "1.1.1.1",
		Direction:       network.DirectionEgress,
		Proto:           6,
		IfName:          "eth0",
	})
	if err := store.TakeSnapshot(tr); err != nil {
		t.Fatal(err)
	}

	srv := &Server{Tracker: tr, History: store, Logger: zap.NewNop()}
	mux, hub := srv.buildHandler()
	defer hub.closeAll()
	ts := httptest.NewServer(mux)
	defer ts.Close()

	resp1, err := http.Get(ts.URL + "/api/history?range=24h")
	if err != nil {
		t.Fatal(err)
	}
	etag1 := resp1.Header.Get("ETag")
	_ = resp1.Body.Close()
	if !strings.HasPrefix(etag1, `W/"`) {
		t.Fatalf("expected weak ETag, got %q", etag1)
	}

	// Record an idle snapshot (0 new bytes, additional durationMs in the SAME 5m bucket).
	time.Sleep(5 * time.Millisecond)
	if err := store.TakeSnapshot(tr); err != nil {
		t.Fatal(err)
	}

	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/history?range=24h", nil)
	req2.Header.Set("If-None-Match", etag1)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()

	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK after DurationMs grew in bucket, got %d (ETag1=%q ETag2=%q)", resp2.StatusCode, etag1, resp2.Header.Get("ETag"))
	}
	if resp2.Header.Get("ETag") == etag1 {
		t.Fatalf("expected ETag to change when DurationMs grew; still %q", etag1)
	}
}

func TestLazyCompressedResponseWriterAllows1xxBefore200Body(t *testing.T) {
	handler := withCompression(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Link", "</app.css>; rel=preload; as=style")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte(`{"ok":true}`)); err != nil {
			t.Errorf("Write after 103 Early Hints failed: %v", err)
		}
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	handler(rec, req)

	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip Content-Encoding, got %q", rec.Header().Get("Content-Encoding"))
	}
	gr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader failed: %v", err)
	}
	body, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil || string(body) != `{"ok":true}` {
		t.Fatalf("unexpected decoded body=%q err=%v", string(body), err)
	}
}

func TestServerRunShutdownClean(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	srv := &Server{Addr: "127.0.0.1", Port: 0, Logger: zap.NewNop()}
	done := make(chan error, 1)
	go func() {
		done <- srv.Run(ctx)
	}()
	time.Sleep(40 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Server.Run returned unexpected error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Server.Run timed out waiting to shut down")
	}
}
