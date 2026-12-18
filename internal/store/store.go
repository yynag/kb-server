// Package store persists normalized knowledge-base documents in a local SQLite
// file (no external database service).
//
// Concurrency model: all writes go through one serialized writer connection
// (MaxOpenConns=1, WAL, BEGIN IMMEDIATE); reads use a separate pool of
// read-only connections (mode=ro, query_only). WAL lets readers run while the
// writer commits, and busy_timeout absorbs the brief contention of checkpoints.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	_ "modernc.org/sqlite"
)

// Store owns the writer and reader pools for one SQLite database file.
type Store struct {
	path    string
	writeDB *sql.DB
	readDB  *sql.DB
}

// Open creates the database file (and its parent directory) when missing,
// applies pending migrations from the given *.sql filesystem through the
// writer, then opens the read-only pool.
func Open(ctx context.Context, path string, migrations fs.FS) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve db path %q: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return nil, fmt.Errorf("create db directory: %w", err)
	}

	writeDB, err := sql.Open("sqlite", dsn(abs, false))
	if err != nil {
		return nil, fmt.Errorf("open sqlite writer: %w", err)
	}
	// Exactly one writer connection: every write transaction is serialized in
	// this process, which keeps concurrent ingestion free of SQLITE_BUSY.
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	writeDB.SetConnMaxLifetime(0)
	writeDB.SetConnMaxIdleTime(0)
	if err := writeDB.PingContext(ctx); err != nil {
		writeDB.Close()
		return nil, fmt.Errorf("ping sqlite writer: %w", err)
	}
	if err := migrate(ctx, writeDB, migrations); err != nil {
		writeDB.Close()
		return nil, err
	}

	// Readers: several connections so read requests never queue behind each
	// other. The writer connection above stays open, so the WAL/SHM files exist
	// before the first read-only connection is opened.
	readers := runtime.GOMAXPROCS(0)
	if readers < 4 {
		readers = 4
	}
	if readers > 16 {
		readers = 16
	}
	readDB, err := sql.Open("sqlite", dsn(abs, true))
	if err != nil {
		writeDB.Close()
		return nil, fmt.Errorf("open sqlite readers: %w", err)
	}
	readDB.SetMaxOpenConns(readers)
	readDB.SetMaxIdleConns(readers)
	readDB.SetConnMaxLifetime(0)
	readDB.SetConnMaxIdleTime(5 * time.Minute)
	if err := readDB.PingContext(ctx); err != nil {
		readDB.Close()
		writeDB.Close()
		return nil, fmt.Errorf("ping sqlite readers: %w", err)
	}

	return &Store{path: abs, writeDB: writeDB, readDB: readDB}, nil
}

// Close closes the reader and writer pools.
func (s *Store) Close() error {
	errRead := s.readDB.Close()
	errWrite := s.writeDB.Close()
	if errWrite != nil {
		return errWrite
	}
	return errRead
}

// busyTimeout is how long any SQLite connection waits on a lock before failing.
const busyTimeout = 10 * time.Second

// dsn builds a modernc.org/sqlite file URI. Pragmas are applied to every new
// connection: busy_timeout and foreign_keys on both pools; WAL, NORMAL sync
// and immediate write transactions on the writer; mode=ro + query_only on readers.
func dsn(absPath string, readOnly bool) string {
	q := url.Values{}
	q.Set("_busy_timeout", strconv.FormatInt(busyTimeout.Milliseconds(), 10))
	q.Set("_foreign_keys", "ON")
	if readOnly {
		q.Set("mode", "ro")
		q.Set("_query_only", "ON")
	} else {
		q.Set("_journal_mode", "WAL")
		q.Set("_synchronous", "NORMAL")
		q.Set("_txlock", "immediate")
	}
	u := url.URL{Scheme: "file", Path: absPath, RawQuery: q.Encode()}
	return u.String()
}
