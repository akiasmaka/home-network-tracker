package history

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/akiasmaka/home-network-tracker/go-loader/pkg/tracker"
	_ "modernc.org/sqlite"
)

const (
	oneMinMs   = int64(60 * 1000)
	fiveMinMs  = int64(5 * 60 * 1000)
	oneHourMs  = int64(60 * 60 * 1000)
	sixHoursMs = int64(6 * 60 * 60 * 1000)
	oneDayMs   = int64(24 * 60 * 60 * 1000)
)

var errDBClosed = errors.New("history database is closed")

// DB wraps a SQLite database for persisting snapshots and connections safely under one mutex.
type DB struct {
	mu     sync.Mutex
	db     *sql.DB
	closed bool
}

const schema = `
CREATE TABLE IF NOT EXISTS snapshots_raw (
	timestamp      INTEGER PRIMARY KEY,
	summary        TEXT    NOT NULL,
	bytes_in_delta INTEGER NOT NULL DEFAULT 0,
	bytes_out_delta INTEGER NOT NULL DEFAULT 0,
	duration_ms    INTEGER NOT NULL DEFAULT 1000
);

CREATE TABLE IF NOT EXISTS snapshots_1m (
	timestamp      INTEGER PRIMARY KEY,
	summary        TEXT    NOT NULL,
	bytes_in_delta INTEGER NOT NULL DEFAULT 0,
	bytes_out_delta INTEGER NOT NULL DEFAULT 0,
	duration_ms    INTEGER NOT NULL DEFAULT 60000
);

CREATE TABLE IF NOT EXISTS snapshots_5m (
	timestamp      INTEGER PRIMARY KEY,
	summary        TEXT    NOT NULL,
	bytes_in_delta INTEGER NOT NULL DEFAULT 0,
	bytes_out_delta INTEGER NOT NULL DEFAULT 0,
	duration_ms    INTEGER NOT NULL DEFAULT 300000
);

CREATE TABLE IF NOT EXISTS connections (
	key          BLOB    PRIMARY KEY,
	data         TEXT    NOT NULL,
	last_updated INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_connections_last_updated ON connections(last_updated);
`

// OpenDB opens (or creates) a SQLite database at dbPath, applies schema and migrations.
func OpenDB(dbPath string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}

	dsn := dbPath + "?_pragma=journal_mode(wal)&_pragma=busy_timeout(5000)&_pragma=synchronous(normal)&_pragma=wal_autocheckpoint(1000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	db.SetMaxOpenConns(1)

	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}

	if err := migrateSnapshotTables(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}

	return &DB{db: db}, nil
}

func migrateSnapshotTables(db *sql.DB) error {
	tables := []struct {
		name         string
		defaultDurMs int64
	}{
		{"snapshots_raw", 1000},
		{"snapshots_1m", oneMinMs},
		{"snapshots_5m", fiveMinMs},
	}

	for _, tbl := range tables {
		cols, err := tableColumns(db, tbl.name)
		if err != nil {
			return err
		}
		if !cols["bytes_in_delta"] {
			if _, err := db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN bytes_in_delta INTEGER NOT NULL DEFAULT 0`, tbl.name)); err != nil {
				return err
			}
		}
		if !cols["bytes_out_delta"] {
			if _, err := db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN bytes_out_delta INTEGER NOT NULL DEFAULT 0`, tbl.name)); err != nil {
				return err
			}
		}
		if !cols["duration_ms"] {
			if _, err := db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT %d`, tbl.name, tbl.defaultDurMs)); err != nil {
				return err
			}
		}
	}
	return nil
}

func tableColumns(db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cols := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[name] = true
	}
	return cols, rows.Err()
}

// Close closes the underlying database safely.
func (d *DB) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	return d.db.Close()
}

// Checkpoint runs a SQLite WAL checkpoint ("PASSIVE" or "TRUNCATE") to prevent unbounded WAL growth.
func (d *DB) Checkpoint(mode string) error {
	if mode != "PASSIVE" && mode != "TRUNCATE" && mode != "RESTART" {
		mode = "PASSIVE"
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	_, err := d.db.Exec(fmt.Sprintf(`PRAGMA wal_checkpoint(%s)`, mode))
	return err
}

// InsertSnapshot inserts a snapshot into the raw (1-second) table.
func (d *DB) InsertSnapshot(snap Snapshot) error {
	summaryJSON, err := json.Marshal(snap.Summary)
	if err != nil {
		return fmt.Errorf("marshal summary: %w", err)
	}
	durMs := snap.DurationMs
	if durMs <= 0 {
		durMs = 1000
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errDBClosed
	}

	_, err = d.db.Exec(
		`INSERT INTO snapshots_raw (timestamp, summary, bytes_in_delta, bytes_out_delta, duration_ms)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(timestamp) DO UPDATE SET
		   summary = excluded.summary,
		   bytes_in_delta = snapshots_raw.bytes_in_delta + excluded.bytes_in_delta,
		   bytes_out_delta = snapshots_raw.bytes_out_delta + excluded.bytes_out_delta,
		   duration_ms = snapshots_raw.duration_ms + excluded.duration_ms`,
		snap.Timestamp,
		string(summaryJSON),
		int64(snap.BytesInDelta),
		int64(snap.BytesOutDelta),
		durMs,
	)
	return err
}

// QueryHistoryPoints returns uniformly bucketed throughput points for rangeDuration ending at nowMs.
// It queries only integer delta columns (never reading or unmarshaling JSON blobs) across
// strictly disjoint tier boundaries to avoid boundary duplicates and mixed-resolution jumps.
func (d *DB) QueryHistoryPoints(rangeDuration time.Duration, nowMs int64) ([]HistoryPoint, error) {
	spanMs := rangeDuration.Milliseconds()
	if spanMs <= 0 {
		spanMs = oneDayMs
	}
	sinceMs := nowMs - spanMs

	var bucketMs int64
	switch {
	case spanMs <= oneHourMs:
		bucketMs = 10 * 1000 // 10s buckets (~360 points for 1h)
	case spanMs <= sixHoursMs:
		bucketMs = oneMinMs // 1m buckets (~360 points for 6h)
	case spanMs <= oneDayMs:
		bucketMs = fiveMinMs // 5m buckets (~288 points for 24h)
	default:
		bucketMs = 30 * oneMinMs // 30m buckets (~336 points for 7d)
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, errDBClosed
	}

	// Discover actual tier boundaries so rows waiting for the next downsampling tick
	// are never dropped and boundary timestamps are never double-counted.
	rawMin := d.minTimestampLocked("snapshots_raw", nowMs+1)
	m1Min := d.minTimestampBeforeLocked("snapshots_1m", rawMin, rawMin)

	var query string
	var args []any

	switch {
	case spanMs <= oneHourMs:
		// If snapshots_raw covers sinceMs, only query raw; otherwise include 1m before rawMin.
		if sinceMs >= rawMin {
			query = `
				SELECT (timestamp / ?) * ? AS bts,
				       SUM(bytes_in_delta),
				       SUM(bytes_out_delta),
				       SUM(duration_ms)
				FROM snapshots_raw
				WHERE timestamp >= ? AND timestamp <= ?
				GROUP BY bts
				ORDER BY bts ASC`
			args = []any{bucketMs, bucketMs, sinceMs, nowMs}
		} else {
			query = `
				SELECT (timestamp / ?) * ? AS bts,
				       SUM(bytes_in_delta),
				       SUM(bytes_out_delta),
				       SUM(duration_ms)
				FROM (
					SELECT timestamp, bytes_in_delta, bytes_out_delta, duration_ms
					FROM snapshots_1m
					WHERE timestamp >= ? AND timestamp < ?
					UNION ALL
					SELECT timestamp, bytes_in_delta, bytes_out_delta, duration_ms
					FROM snapshots_raw
					WHERE timestamp >= ? AND timestamp <= ?
				)
				GROUP BY bts
				ORDER BY bts ASC`
			args = []any{bucketMs, bucketMs, sinceMs, rawMin, maxInt64(sinceMs, rawMin), nowMs}
		}

	case spanMs <= oneDayMs:
		query = `
			SELECT (timestamp / ?) * ? AS bts,
			       SUM(bytes_in_delta),
			       SUM(bytes_out_delta),
			       SUM(duration_ms)
			FROM (
				SELECT timestamp, bytes_in_delta, bytes_out_delta, duration_ms
				FROM snapshots_1m
				WHERE timestamp >= ? AND timestamp < ?
				UNION ALL
				SELECT timestamp, bytes_in_delta, bytes_out_delta, duration_ms
				FROM snapshots_raw
				WHERE timestamp >= ? AND timestamp <= ?
			)
			GROUP BY bts
			ORDER BY bts ASC`
		args = []any{bucketMs, bucketMs, sinceMs, rawMin, maxInt64(sinceMs, rawMin), nowMs}

	default:
		query = `
			SELECT (timestamp / ?) * ? AS bts,
			       SUM(bytes_in_delta),
			       SUM(bytes_out_delta),
			       SUM(duration_ms)
			FROM (
				SELECT timestamp, bytes_in_delta, bytes_out_delta, duration_ms
				FROM snapshots_5m
				WHERE timestamp >= ? AND timestamp < ?
				UNION ALL
				SELECT timestamp, bytes_in_delta, bytes_out_delta, duration_ms
				FROM snapshots_1m
				WHERE timestamp >= ? AND timestamp < ?
				UNION ALL
				SELECT timestamp, bytes_in_delta, bytes_out_delta, duration_ms
				FROM snapshots_raw
				WHERE timestamp >= ? AND timestamp <= ?
			)
			GROUP BY bts
			ORDER BY bts ASC`
		args = []any{
			bucketMs, bucketMs,
			sinceMs, m1Min,
			maxInt64(sinceMs, m1Min), rawMin,
			maxInt64(sinceMs, rawMin), nowMs,
		}
	}

	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	points := make([]HistoryPoint, 0, 256)
	for rows.Next() {
		var ts, sumIn, sumOut, sumDur int64
		if err := rows.Scan(&ts, &sumIn, &sumOut, &sumDur); err != nil {
			return nil, err
		}
		if sumIn < 0 {
			sumIn = 0
		}
		if sumOut < 0 {
			sumOut = 0
		}
		if sumDur <= 0 {
			sumDur = bucketMs
		}
		sec := float64(sumDur) / 1000.0
		points = append(points, HistoryPoint{
			Timestamp:      ts,
			BytesIn:        uint64(sumIn),
			BytesOut:       uint64(sumOut),
			BytesInPerSec:  float64(sumIn) / sec,
			BytesOutPerSec: float64(sumOut) / sec,
			DurationMs:     sumDur,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return points, nil
}

// Downsample aggregates complete buckets from raw -> 1m (older than 1h) and
// 1m -> 5m (older than 24h) entirely in SQL with O(1) Go memory.
func (d *DB) Downsample(nowMs int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errDBClosed
	}

	rawCutoff := ((nowMs - oneHourMs) / oneMinMs) * oneMinMs
	if err := d.aggregateSQL("snapshots_raw", "snapshots_1m", rawCutoff, oneMinMs); err != nil {
		return fmt.Errorf("downsample raw->1m: %w", err)
	}

	cutoff1m := ((nowMs - oneDayMs) / fiveMinMs) * fiveMinMs
	if err := d.aggregateSQL("snapshots_1m", "snapshots_5m", cutoff1m, fiveMinMs); err != nil {
		return fmt.Errorf("downsample 1m->5m: %w", err)
	}

	return nil
}

func (d *DB) aggregateSQL(srcTable, dstTable string, cutoff, bucketMs int64) error {
	if cutoff <= 0 {
		return nil
	}

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	insertQuery := fmt.Sprintf(`
		INSERT INTO %s (timestamp, summary, bytes_in_delta, bytes_out_delta, duration_ms)
		SELECT
			agg.bucket_ts,
			src.summary,
			agg.sum_in,
			agg.sum_out,
			agg.sum_dur
		FROM (
			SELECT
				(timestamp / ?) * ? AS bucket_ts,
				MAX(timestamp) AS max_ts,
				SUM(bytes_in_delta) AS sum_in,
				SUM(bytes_out_delta) AS sum_out,
				SUM(duration_ms) AS sum_dur
			FROM %s
			WHERE timestamp < ?
			GROUP BY bucket_ts
		) agg
		JOIN %s src ON src.timestamp = agg.max_ts
		ON CONFLICT(timestamp) DO UPDATE SET
			summary = excluded.summary,
			bytes_in_delta = %s.bytes_in_delta + excluded.bytes_in_delta,
			bytes_out_delta = %s.bytes_out_delta + excluded.bytes_out_delta,
			duration_ms = %s.duration_ms + excluded.duration_ms`,
		dstTable, srcTable, srcTable, dstTable, dstTable, dstTable,
	)

	if _, err := tx.Exec(insertQuery, bucketMs, bucketMs, cutoff); err != nil {
		return err
	}

	if _, err := tx.Exec(fmt.Sprintf(`DELETE FROM %s WHERE timestamp < ?`, srcTable), cutoff); err != nil {
		return err
	}

	return tx.Commit()
}

// Prune deletes data older than retention windows, leaving one full bucket margin
// on raw/1m tiers so Downsample always aggregates complete buckets before pruning.
func (d *DB) Prune(nowMs int64, retentionMs int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errDBClosed
	}

	if _, err := d.db.Exec(`DELETE FROM snapshots_raw WHERE timestamp < ?`, nowMs-oneHourMs-oneMinMs); err != nil {
		return err
	}
	if _, err := d.db.Exec(`DELETE FROM snapshots_1m WHERE timestamp < ?`, nowMs-oneDayMs-fiveMinMs); err != nil {
		return err
	}
	if _, err := d.db.Exec(`DELETE FROM snapshots_5m WHERE timestamp < ?`, nowMs-retentionMs); err != nil {
		return err
	}
	return nil
}

func (d *DB) minTimestampLocked(table string, fallback int64) int64 {
	var ts sql.NullInt64
	if err := d.db.QueryRow(fmt.Sprintf(`SELECT MIN(timestamp) FROM %s`, table)).Scan(&ts); err != nil || !ts.Valid {
		return fallback
	}
	return ts.Int64
}

func (d *DB) minTimestampBeforeLocked(table string, before int64, fallback int64) int64 {
	var ts sql.NullInt64
	if err := d.db.QueryRow(fmt.Sprintf(`SELECT MIN(timestamp) FROM %s WHERE timestamp < ?`, table), before).Scan(&ts); err != nil || !ts.Valid {
		return fallback
	}
	return ts.Int64
}

// SaveConnectionsDelta incrementally upserts dirty connections, removes deleted keys,
// and prunes expired persisted records instead of rewriting the entire table.
func (d *DB) SaveConnectionsDelta(upserts []tracker.KeyedEntry, deletes []tracker.ConnectionKey, expireBeforeMs int64) error {
	if len(upserts) == 0 && len(deletes) == 0 && expireBeforeMs <= 0 {
		return nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errDBClosed
	}

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if len(upserts) > 0 {
		stmt, err := tx.Prepare(`INSERT OR REPLACE INTO connections (key, data, last_updated) VALUES (?, ?, ?)`)
		if err != nil {
			return err
		}
		for _, item := range upserts {
			data, err := json.Marshal(item.Entry.Connection)
			if err != nil {
				_ = stmt.Close()
				return err
			}
			if _, err := stmt.Exec(item.Key[:], string(data), item.Entry.LastUpdated); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		if err := stmt.Close(); err != nil {
			return err
		}
	}

	if len(deletes) > 0 {
		delStmt, err := tx.Prepare(`DELETE FROM connections WHERE key = ?`)
		if err != nil {
			return err
		}
		for _, k := range deletes {
			if _, err := delStmt.Exec(k[:]); err != nil {
				_ = delStmt.Close()
				return err
			}
		}
		if err := delStmt.Close(); err != nil {
			return err
		}
	}

	if expireBeforeMs > 0 {
		if _, err := tx.Exec(`DELETE FROM connections WHERE last_updated < ?`, expireBeforeMs); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// LoadConnections reads non-expired persisted connections from SQLite.
func (d *DB) LoadConnections(minLastUpdatedMs int64) ([]tracker.Entry, []tracker.ConnectionKey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, nil, errDBClosed
	}

	rows, err := d.db.Query(`SELECT key, data, last_updated FROM connections WHERE last_updated >= ?`, minLastUpdatedMs)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	var entries []tracker.Entry
	var keys []tracker.ConnectionKey
	for rows.Next() {
		var keyBlob []byte
		var dataJSON string
		var lastUpdated int64
		if err := rows.Scan(&keyBlob, &dataJSON, &lastUpdated); err != nil {
			return nil, nil, err
		}
		var conn tracker.Connection
		if err := json.Unmarshal([]byte(dataJSON), &conn); err != nil {
			// Skip corrupted individual rows instead of failing the entire startup load.
			continue
		}
		var key tracker.ConnectionKey
		copy(key[:], keyBlob)
		entries = append(entries, tracker.Entry{
			Connection:  conn,
			LastUpdated: lastUpdated,
		})
		keys = append(keys, key)
	}
	return entries, keys, rows.Err()
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
