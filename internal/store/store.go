// Package store is the database layer: SQLite (default) and Postgres, with embedded numbered SQL
// migrations applied at startup.
//
// Queries are written once with ? placeholders; DB and Tx rewrite them to $1, $2, … for Postgres.
// Times are always stored in UTC. On SQLite they are TEXT in a fixed layout that sorts in time
// order, so comparisons in SQL work on both databases as long as every time comes from Go.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver
	_ "modernc.org/sqlite"             // registers the "sqlite" database/sql driver
)

// Dialect is the SQL database in use.
type Dialect int

// Dialects.
const (
	SQLite Dialect = iota + 1
	Postgres
)

func (d Dialect) String() string {
	switch d {
	case SQLite:
		return "sqlite"
	case Postgres:
		return "postgres"
	}
	return "unknown"
}

// ErrNotFound is returned when a looked-up row does not exist.
var ErrNotFound = errors.New("not found")

// Querier is implemented by DB and Tx.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	Dialect() Dialect
}

// DB is an open database.
type DB struct {
	db      *sql.DB
	dialect Dialect
}

// sqliteParams are applied to every SQLite connection.
//   - WAL lets readers run alongside the single writer.
//   - foreign keys are off by default in SQLite.
//   - busy_timeout waits for the write lock instead of failing at once.
//   - _txlock=immediate takes the write lock at BEGIN, avoiding lock-upgrade deadlocks.
//   - _time_format=sqlite with _timezone=UTC writes "2006-01-02 15:04:05.999999999+00:00",
//     which sorts lexically in time order.
//   - temp_store=memory: the container image has no /tmp.
const sqliteParams = "_busy_timeout=10000&_foreign_keys=1&_journal_mode=WAL&_synchronous=NORMAL" +
	"&_txlock=immediate&_time_format=sqlite&_timezone=UTC&_pragma=temp_store(memory)"

// Open connects to databaseURL: sqlite://path (relative, or sqlite:///absolute/path) or
// postgres://… . It does not run migrations; call Migrate.
func Open(ctx context.Context, databaseURL string) (*DB, error) {
	var (
		db      *sql.DB
		dialect Dialect
		err     error
	)
	switch {
	case strings.HasPrefix(databaseURL, "sqlite://"):
		path := strings.TrimPrefix(databaseURL, "sqlite://")
		if path == "" || strings.ContainsAny(path, "?#") {
			return nil, errors.New("opening database: sqlite:// needs a plain file path")
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("opening database: creating directory: %w", err)
		}
		dialect = SQLite
		db, err = sql.Open("sqlite", path+"?"+sqliteParams)
	case strings.HasPrefix(databaseURL, "postgres://"), strings.HasPrefix(databaseURL, "postgresql://"):
		if _, perr := url.Parse(databaseURL); perr != nil {
			// Do not wrap perr: it quotes the URL, password included.
			return nil, errors.New("opening database: postgres URL does not parse")
		}
		dialect = Postgres
		db, err = sql.Open("pgx", databaseURL)
	default:
		return nil, errors.New("opening database: URL must start with sqlite:// or postgres://")
	}
	if err != nil {
		return nil, fmt.Errorf("opening %s database: %w", dialect, err)
	}
	if dialect == SQLite {
		// One file, one writer: a small pool is plenty and keeps lock waits short.
		db.SetMaxOpenConns(4)
	} else {
		db.SetMaxOpenConns(20)
		db.SetConnMaxIdleTime(5 * time.Minute)
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connecting to %s database: %w", dialect, err)
	}
	return &DB{db: db, dialect: dialect}, nil
}

// Dialect reports which database this is.
func (db *DB) Dialect() Dialect { return db.dialect }

// SQL returns the underlying *sql.DB. Queries sent through it are not rebound.
func (db *DB) SQL() *sql.DB { return db.db }

// Close closes the database.
func (db *DB) Close() error { return db.db.Close() }

// ExecContext runs a statement written with ? placeholders.
func (db *DB) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return db.db.ExecContext(ctx, Rebind(db.dialect, query), args...)
}

// QueryContext runs a query written with ? placeholders.
func (db *DB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return db.db.QueryContext(ctx, Rebind(db.dialect, query), args...)
}

// QueryRowContext runs a query written with ? placeholders.
func (db *DB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return db.db.QueryRowContext(ctx, Rebind(db.dialect, query), args...)
}

// Tx is a transaction. Its methods take ? placeholders like DB's.
type Tx struct {
	tx      *sql.Tx
	dialect Dialect
}

// Dialect reports which database this is.
func (tx *Tx) Dialect() Dialect { return tx.dialect }

// ExecContext runs a statement written with ? placeholders.
func (tx *Tx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return tx.tx.ExecContext(ctx, Rebind(tx.dialect, query), args...)
}

// QueryContext runs a query written with ? placeholders.
func (tx *Tx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return tx.tx.QueryContext(ctx, Rebind(tx.dialect, query), args...)
}

// QueryRowContext runs a query written with ? placeholders.
func (tx *Tx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return tx.tx.QueryRowContext(ctx, Rebind(tx.dialect, query), args...)
}

// InTx runs fn in a transaction, committing if fn returns nil and rolling back otherwise.
func (db *DB) InTx(ctx context.Context, fn func(tx *Tx) error) error {
	sqlTx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	if err := fn(&Tx{tx: sqlTx, dialect: db.dialect}); err != nil {
		_ = sqlTx.Rollback()
		return err
	}
	if err := sqlTx.Commit(); err != nil {
		return fmt.Errorf("committing transaction: %w", err)
	}
	return nil
}

// Rebind rewrites ? placeholders to $1, $2, … for Postgres. ? inside single-quoted string
// literals is left alone. SQLite queries are returned unchanged.
func Rebind(d Dialect, query string) string {
	if d != Postgres || !strings.Contains(query, "?") {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 8)
	n, inString := 0, false
	for i := 0; i < len(query); i++ {
		c := query[i]
		switch {
		case c == '\'':
			inString = !inString
			b.WriteByte(c)
		case c == '?' && !inString:
			n++
			fmt.Fprintf(&b, "$%d", n)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// Now returns the current time in UTC, truncated to microseconds (Postgres precision), so a
// time written and read back compares equal.
func Now() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }
