package output

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/history"
	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/network"
	ct "github.com/akiasmaka/home-network-tracker/go-loader/pkg/tracker"
	"github.com/andybalholm/brotli"
	"github.com/gorilla/websocket"
	"go.uber.org/zap"
)

const (
	wsWriteTimeout    = 5 * time.Second
	wsPongTimeout     = 70 * time.Second
	wsPingPeriod      = 30 * time.Second
	wsReadLimitBytes  = 4096
	wsClientQueueSize = 4
)

type Server struct {
	Addr           string
	Port           int
	Tracker        *ct.ConnectionTracker
	History        *history.HistoryStore
	WebDir         string
	AllowedOrigins []string
	Logger         *zap.Logger
}

func (s *Server) logger() *zap.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return zap.NewNop()
}

func (s *Server) isOriginAllowed(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}

	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return false
	}

	if strings.EqualFold(parsed.Host, r.Host) {
		return true
	}

	for _, allowed := range s.AllowedOrigins {
		allowed = strings.TrimSpace(allowed)
		if allowed == "" {
			continue
		}
		if allowed == "*" || strings.EqualFold(allowed, origin) {
			return true
		}
	}
	return false
}

func (s *Server) withCors(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		w.Header().Add("Vary", "Origin")
		if origin != "" && s.isOriginAllowed(r) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, If-None-Match")
		}
		if r.Method == http.MethodOptions {
			if origin != "" && !s.isOriginAllowed(r) {
				http.Error(w, "Origin not allowed", http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}

// selectEncoding parses Accept-Encoding honoring q=0 rejections, preferring br over gzip.
func selectEncoding(acceptEncoding string) string {
	var brQ, gzipQ float64
	hasBr := false
	hasGzip := false

	for _, part := range strings.Split(acceptEncoding, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		segs := strings.Split(part, ";")
		enc := strings.ToLower(strings.TrimSpace(segs[0]))
		q := 1.0
		for _, param := range segs[1:] {
			param = strings.TrimSpace(param)
			if strings.HasPrefix(strings.ToLower(param), "q=") {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(param[2:]), 64); err == nil {
					q = parsed
				}
			}
		}
		switch enc {
		case "br":
			hasBr = true
			brQ = q
		case "gzip":
			hasGzip = true
			gzipQ = q
		}
	}

	if hasBr && brQ > 0 && (!hasGzip || brQ >= gzipQ) {
		return "br"
	}
	if hasGzip && gzipQ > 0 {
		return "gzip"
	}
	return ""
}

// lazyCompressedResponseWriter only sets Content-Encoding and allocates a compressor
// when a compressible response body is actually written (never corrupting 204/304 responses).
type lazyCompressedResponseWriter struct {
	http.ResponseWriter
	encoding    string
	statusCode  int
	wroteHeader bool
	writer      io.WriteCloser
}

func (w *lazyCompressedResponseWriter) statusAllowsBody(code int) bool {
	if code >= 100 && code < 200 {
		return false
	}
	return code != http.StatusNoContent && code != http.StatusNotModified
}

func (w *lazyCompressedResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	// Informational 1xx responses (e.g. 100 Continue, 103 Early Hints) are non-final
	// and must be forwarded without locking out the subsequent final status or body.
	if code >= 100 && code < 200 {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	w.statusCode = code
	w.wroteHeader = true
	if !w.statusAllowsBody(code) {
		w.ResponseWriter.WriteHeader(code)
	}
}

func (w *lazyCompressedResponseWriter) initWriter() error {
	if w.writer != nil {
		return nil
	}
	w.Header().Del("Content-Length")
	w.Header().Set("Content-Encoding", w.encoding)
	code := w.statusCode
	if code == 0 {
		code = http.StatusOK
	}
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(code)

	switch w.encoding {
	case "br":
		w.writer = brotli.NewWriterLevel(w.ResponseWriter, 2)
	case "gzip":
		gw, err := gzip.NewWriterLevel(w.ResponseWriter, gzip.BestSpeed)
		if err != nil {
			return err
		}
		w.writer = gw
	default:
		return fmt.Errorf("unsupported encoding %s", w.encoding)
	}
	return nil
}

func (w *lazyCompressedResponseWriter) Write(b []byte) (int, error) {
	if w.wroteHeader && !w.statusAllowsBody(w.statusCode) {
		return 0, http.ErrBodyNotAllowed
	}
	if len(b) == 0 {
		return 0, nil
	}
	if err := w.initWriter(); err != nil {
		return 0, err
	}
	return w.writer.Write(b)
}

func (w *lazyCompressedResponseWriter) close() {
	if w.writer != nil {
		_ = w.writer.Close()
		w.writer = nil
		return
	}
	// If WriteHeader was called with a body-allowing code (e.g. 200/405/500)
	// and nothing was written, flush the buffered header uncompressed.
	if w.wroteHeader && w.statusAllowsBody(w.statusCode) {
		w.ResponseWriter.WriteHeader(w.statusCode)
	}
}

func withCompression(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			next(w, r)
			return
		}

		w.Header().Add("Vary", "Accept-Encoding")
		encoding := selectEncoding(r.Header.Get("Accept-Encoding"))
		if encoding == "" {
			next(w, r)
			return
		}

		cw := &lazyCompressedResponseWriter{
			ResponseWriter: w,
			encoding:       encoding,
		}
		defer cw.close()
		next(cw, r)
	}
}

type wsClient struct {
	conn *websocket.Conn
	send chan *websocket.PreparedMessage
}

type wsHub struct {
	mu      sync.Mutex
	clients map[*wsClient]struct{}
	closed  bool
	wg      sync.WaitGroup
}

func newHub() *wsHub {
	return &wsHub{clients: make(map[*wsClient]struct{})}
}

// registerAndStart atomically checks hub closure, buffers any initial message on the
// client's fresh channel, registers the client, increments h.wg under h.mu, and launches
// reader/writer pumps. This eliminates both send-on-closed-channel panics and
// WaitGroup Add/Wait races with closeAll().
func (h *wsHub) registerAndStart(conn *websocket.Conn, initial *websocket.PreparedMessage) bool {
	c := &wsClient{
		conn: conn,
		send: make(chan *websocket.PreparedMessage, wsClientQueueSize),
	}
	if initial != nil {
		c.send <- initial
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = conn.Close()
		return false
	}
	h.clients[c] = struct{}{}
	h.wg.Add(2)
	h.mu.Unlock()

	h.startClientPumps(c)
	return true
}

func (h *wsHub) remove(c *wsClient) {
	h.mu.Lock()
	if _, ok := h.clients[c]; ok {
		delete(h.clients, c)
		close(c.send)
	}
	h.mu.Unlock()
	_ = c.conn.Close()
}

func (h *wsHub) clientCount() int {
	h.mu.Lock()
	n := len(h.clients)
	h.mu.Unlock()
	return n
}

// broadcast enqueues msg without ever blocking on slow network I/O under h.mu.
func (h *wsHub) broadcast(msg *websocket.PreparedMessage) {
	h.mu.Lock()
	var slow []*wsClient
	for c := range h.clients {
		select {
		case c.send <- msg:
		default:
			// Client is stalled; drop it so it cannot pile up memory or stall others.
			delete(h.clients, c)
			close(c.send)
			slow = append(slow, c)
		}
	}
	h.mu.Unlock()

	for _, c := range slow {
		_ = c.conn.Close()
	}
}

func (h *wsHub) closeAll() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	conns := make([]*websocket.Conn, 0, len(h.clients))
	for c := range h.clients {
		delete(h.clients, c)
		close(c.send)
		conns = append(conns, c.conn)
	}
	h.mu.Unlock()

	for _, conn := range conns {
		_ = conn.Close()
	}
	h.wg.Wait()
}

func (h *wsHub) startClientPumps(c *wsClient) {
	// Writer pump
	go func() {
		defer h.wg.Done()
		defer h.remove(c)
		pingTicker := time.NewTicker(wsPingPeriod)
		defer pingTicker.Stop()

		for {
			select {
			case msg, ok := <-c.send:
				if !ok {
					_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
					_ = c.conn.WriteMessage(websocket.CloseMessage, []byte{})
					return
				}
				_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
				if err := c.conn.WritePreparedMessage(msg); err != nil {
					return
				}
			case <-pingTicker.C:
				_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
				if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
					return
				}
			}
		}
	}()

	// Reader pump
	go func() {
		defer h.wg.Done()
		defer h.remove(c)
		c.conn.SetReadLimit(wsReadLimitBytes)
		_ = c.conn.SetReadDeadline(time.Now().Add(wsPongTimeout))
		c.conn.SetPongHandler(func(string) error {
			return c.conn.SetReadDeadline(time.Now().Add(wsPongTimeout))
		})
		for {
			if _, _, err := c.conn.ReadMessage(); err != nil {
				return
			}
		}
	}()
}

func (s *Server) currentSummary() history.Summary {
	if s.History != nil {
		if summary, ok := s.History.LatestSummary(); ok {
			return summary
		}
	}
	if s.Tracker != nil {
		return history.SummarizeConnectionsWithOptions(
			s.Tracker.SnapshotConnections(),
			history.SummarizeOptionsFromTracker(s.Tracker),
		)
	}
	return history.SummarizeConnections(nil)
}

func (s *Server) broadcastLoop(ctx context.Context, hub *wsHub) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if hub.clientCount() == 0 {
				continue
			}
			msg, err := s.prepareSummaryMessage()
			if err != nil {
				continue
			}
			hub.broadcast(msg)
		}
	}
}

func (s *Server) prepareSummaryMessage() (*websocket.PreparedMessage, error) {
	payload, err := json.Marshal(s.currentSummary())
	if err != nil {
		return nil, err
	}
	return websocket.NewPreparedMessage(websocket.TextMessage, payload)
}

// buildHandler constructs the HTTP mux and associated WebSocket hub.
func (s *Server) buildHandler() (*http.ServeMux, *wsHub) {
	mux := http.NewServeMux()
	hub := newHub()

	upgrader := websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 4096,
		CheckOrigin:     s.isOriginAllowed,
	}

	mux.HandleFunc("/data", s.withCors(withCompression(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Invalid request method", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sortedConnections(s.Tracker))
	})))

	mux.HandleFunc("/api/connections", s.withCors(withCompression(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Invalid request method", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if s.Tracker == nil {
			_ = json.NewEncoder(w).Encode(connectionsResponse{Data: []ct.Connection{}, Total: 0})
			return
		}

		query := r.URL.Query()
		interfaceFilter := strings.TrimSpace(query.Get("interface"))
		directionFilter := strings.ToLower(strings.TrimSpace(query.Get("direction")))
		protoFilter := strings.ToLower(strings.TrimSpace(query.Get("proto")))
		containerFilter := strings.TrimSpace(query.Get("container"))
		search := strings.ToLower(strings.TrimSpace(query.Get("search")))
		sortField := strings.TrimSpace(query.Get("sort"))
		order := strings.ToLower(strings.TrimSpace(query.Get("order")))
		page := parseInt(query.Get("page"), 0)
		pageSize := parseInt(query.Get("pageSize"), 50)
		if page < 0 {
			page = 0
		}
		if pageSize <= 0 {
			pageSize = 50
		} else if pageSize > 200 {
			pageSize = 200
		}

		filtered := filterConnections(s.Tracker.SnapshotConnections(), connectionsQuery{
			Interface: interfaceFilter,
			Direction: directionFilter,
			Proto:     protoFilter,
			Container: containerFilter,
			Search:    search,
		})
		total := len(filtered)
		sortConnections(filtered, sortField, order)

		start := page * pageSize
		if start > total {
			start = total
		}
		end := start + pageSize
		if end > total {
			end = total
		}
		paged := filtered[start:end]

		_ = json.NewEncoder(w).Encode(connectionsResponse{Data: paged, Total: total})
	})))

	mux.HandleFunc("/ws", s.withCors(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Invalid request method", http.StatusMethodNotAllowed)
			return
		}

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		initial, _ := s.prepareSummaryMessage()
		hub.registerAndStart(conn, initial)
	}))

	mux.HandleFunc("/api/history", s.withCors(withCompression(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Invalid request method", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if s.History == nil {
			_ = json.NewEncoder(w).Encode([]history.HistoryPoint{})
			return
		}

		rangeKey := r.URL.Query().Get("range")
		duration, ok := parseRange(rangeKey)
		if !ok {
			s.logger().Warn("Unknown history range; defaulting to 24h", zap.String("range", rangeKey))
			rangeKey = "24h"
		}

		queryStart := time.Now()
		points, err := s.History.GetHistoryPoints(duration)
		elapsed := time.Since(queryStart)
		if err != nil {
			s.logger().Warn("History query failed",
				zap.String("range", rangeKey),
				zap.Duration("elapsed", elapsed),
				zap.Error(err))
			http.Error(w, "History query failed", http.StatusInternalServerError)
			return
		}
		if elapsed > 500*time.Millisecond {
			s.logger().Warn("History query slow",
				zap.String("range", rangeKey),
				zap.Duration("elapsed", elapsed),
				zap.Int("count", len(points)))
		}

		etag := fmt.Sprintf(`W/"%s-0"`, rangeKey)
		if len(points) > 0 {
			first := points[0]
			last := points[len(points)-1]
			etag = fmt.Sprintf(
				`W/"%s-%d-%d-%d-%d-%d-%d-%d-%d-%d"`,
				rangeKey, len(points),
				first.Timestamp, first.BytesIn, first.BytesOut, first.DurationMs,
				last.Timestamp, last.BytesIn, last.BytesOut, last.DurationMs,
			)
		}
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", "no-cache")
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}

		_ = json.NewEncoder(w).Encode(points)
	})))

	webDir := s.WebDir
	if webDir == "" {
		webDir = "web/dist"
	}
	absWebDir, _ := filepath.Abs(webDir)
	indexPath := filepath.Join(absWebDir, "index.html")

	mux.HandleFunc("/", s.withCors(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Invalid request method", http.StatusMethodNotAllowed)
			return
		}

		// Never serve SPA HTML for unknown API routes.
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}

		cleanPath := filepath.Clean("/" + r.URL.Path)
		relPath := strings.TrimPrefix(cleanPath, "/")
		candidate := filepath.Join(absWebDir, relPath)

		relCheck, err := filepath.Rel(absWebDir, candidate)
		if err != nil || strings.HasPrefix(relCheck, "..") {
			http.NotFound(w, r)
			return
		}

		if filepath.Ext(cleanPath) == "" {
			http.ServeFile(w, r, indexPath)
			return
		}

		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			http.ServeFile(w, r, candidate)
			return
		}
		http.NotFound(w, r)
	}))

	return mux, hub
}

// Run starts the HTTP/WebSocket server and blocks until ctx is canceled or a fatal error occurs.
func (s *Server) Run(ctx context.Context) error {
	mux, hub := s.buildHandler()

	addr := fmt.Sprintf("%s:%d", s.Addr, s.Port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}

	httpServer := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	loopCtx, cancelLoop := context.WithCancel(ctx)
	defer cancelLoop()

	var loopWG sync.WaitGroup
	loopWG.Add(1)
	go func() {
		defer loopWG.Done()
		s.broadcastLoop(loopCtx, hub)
	}()

	errCh := make(chan error, 1)
	go func() {
		s.logger().Info("HTTP server listening", zap.String("addr", ln.Addr().String()))
		if serveErr := httpServer.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case err := <-errCh:
		runErr = err
	}

	cancelLoop()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	hub.closeAll()
	loopWG.Wait()

	return runErr
}

func parseRange(value string) (time.Duration, bool) {
	switch value {
	case "1h":
		return time.Hour, true
	case "6h":
		return 6 * time.Hour, true
	case "24h":
		return 24 * time.Hour, true
	case "7d":
		return 7 * 24 * time.Hour, true
	default:
		return 24 * time.Hour, false
	}
}

type connectionsQuery struct {
	Interface string
	Direction string
	Proto     string
	Container string
	Search    string
}

type connectionsResponse struct {
	Data  []ct.Connection `json:"data"`
	Total int             `json:"total"`
}

func parseInt(value string, fallback int) int {
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func filterConnections(conns []ct.Connection, query connectionsQuery) []ct.Connection {
	if len(conns) == 0 {
		return []ct.Connection{}
	}
	filtered := make([]ct.Connection, 0, len(conns))
	for _, conn := range conns {
		if query.Interface != "" && query.Interface != "all" {
			if interfaceName(conn) != query.Interface {
				continue
			}
		}
		if query.Direction != "" && query.Direction != "all" {
			switch query.Direction {
			case "ingress":
				if conn.Direction != network.DirectionIngress {
					continue
				}
			case "egress":
				if conn.Direction != network.DirectionEgress {
					continue
				}
			default:
				continue
			}
		}
		if query.Proto != "" && query.Proto != "all" {
			if network.ProtocolLabel(conn.Proto) != query.Proto {
				continue
			}
		}
		if query.Container != "" && query.Container != "all" {
			if strings.EqualFold(query.Container, "host") {
				if conn.Container != nil && conn.Container.ID != "" {
					continue
				}
			} else if conn.Container == nil || conn.Container.ID != query.Container {
				continue
			}
		}
		if query.Search != "" && !matchesSearch(conn, query.Search) {
			continue
		}
		filtered = append(filtered, conn)
	}
	return filtered
}

func matchesSearch(conn ct.Connection, query string) bool {
	if query == "" {
		return true
	}
	if strings.Contains(strings.ToLower(conn.Saddr), query) {
		return true
	}
	if strings.Contains(strings.ToLower(conn.Daddr), query) {
		return true
	}
	if strings.Contains(strings.ToLower(interfaceName(conn)), query) {
		return true
	}
	if strings.Contains(strings.ToLower(network.ProtocolLabel(conn.Proto)), query) {
		return true
	}
	if conn.Container != nil {
		if strings.Contains(strings.ToLower(conn.Container.ID), query) {
			return true
		}
		if strings.Contains(strings.ToLower(conn.Container.Name), query) {
			return true
		}
	}
	for _, name := range conn.SHost {
		if strings.Contains(strings.ToLower(name), query) {
			return true
		}
	}
	for _, name := range conn.DHost {
		if strings.Contains(strings.ToLower(name), query) {
			return true
		}
	}
	return false
}

func sortConnections(conns []ct.Connection, sortField, order string) {
	if len(conns) < 2 {
		return
	}
	field := strings.ToLower(strings.TrimSpace(sortField))
	if field == "" {
		field = "bytes"
	}
	if order != "asc" && order != "desc" {
		order = "desc"
	}
	useDesc := order == "desc"
	sort.Slice(conns, func(i, j int) bool {
		left := conns[i]
		right := conns[j]
		cmp := 0
		switch field {
		case "packets":
			cmp = compareUint64(left.Packets, right.Packets)
		case "saddr":
			cmp = compareString(left.Saddr, right.Saddr)
		case "addr", "daddr":
			cmp = compareString(left.Daddr, right.Daddr)
		case "ifname", "interface":
			cmp = compareString(interfaceName(left), interfaceName(right))
		case "direction":
			cmp = compareUint8(left.Direction, right.Direction)
		case "proto":
			cmp = compareString(network.ProtocolLabel(left.Proto), network.ProtocolLabel(right.Proto))
		case "container":
			cmp = compareString(containerName(left), containerName(right))
		default:
			cmp = compareUint64(left.Bytes, right.Bytes)
		}
		if useDesc {
			return cmp > 0
		}
		return cmp < 0
	})
}

func interfaceName(conn ct.Connection) string {
	if conn.IfName != "" {
		return conn.IfName
	}
	return fmt.Sprintf("ifindex-%d", conn.IfIndex)
}

func containerName(conn ct.Connection) string {
	if conn.Container == nil {
		return "Host"
	}
	if conn.Container.Name != "" {
		return conn.Container.Name
	}
	if conn.Container.ID != "" {
		return conn.Container.ID
	}
	return "Host"
}

func compareString(left, right string) int {
	if left == right {
		return 0
	}
	if left < right {
		return -1
	}
	return 1
}

func compareUint64(left, right uint64) int {
	if left == right {
		return 0
	}
	if left < right {
		return -1
	}
	return 1
}

func compareUint8(left, right uint8) int {
	if left == right {
		return 0
	}
	if left < right {
		return -1
	}
	return 1
}

func sortedConnections(tr *ct.ConnectionTracker) []ct.Connection {
	if tr == nil {
		return []ct.Connection{}
	}
	data := tr.SnapshotConnections()
	sort.Slice(data, func(i, j int) bool {
		if data[i].IfIndex != data[j].IfIndex {
			return data[i].IfIndex < data[j].IfIndex
		}
		if data[i].CgroupID != data[j].CgroupID {
			return data[i].CgroupID < data[j].CgroupID
		}
		if data[i].Direction != data[j].Direction {
			return data[i].Direction < data[j].Direction
		}
		if data[i].Saddr != data[j].Saddr {
			return data[i].Saddr < data[j].Saddr
		}
		return data[i].Daddr < data[j].Daddr
	})
	return data
}
