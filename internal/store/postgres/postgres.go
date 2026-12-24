// Package postgres is Meridian's PostgreSQL store. Every SQL statement the
// API runs lives in this package.
package postgres

import (
	"context"
	"embed"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Store wraps a PostgreSQL connection pool.
type Store struct{ pg *pgxpool.Pool }

// Open connects to databaseURL and checks the connection.
func Open(ctx context.Context, databaseURL string) (*Store, error) {
	pg, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, err
	}
	if err = pg.Ping(ctx); err != nil {
		pg.Close()
		return nil, err
	}
	return &Store{pg: pg}, nil
}

// Close releases the pool.
func (s *Store) Close() { s.pg.Close() }

// Ping checks that PostgreSQL is reachable.
func (s *Store) Ping(ctx context.Context) error { return s.pg.Ping(ctx) }

// Migrate applies every migration in name order. Each migration is
// idempotent, so Migrate runs at every start.
func (s *Store) Migrate(ctx context.Context) error {
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		return err
	}
	for _, entry := range entries { // ReadDir returns entries sorted by name
		b, err := migrations.ReadFile("migrations/" + entry.Name())
		if err != nil {
			return err
		}
		if _, err = s.pg.Exec(ctx, string(b)); err != nil {
			return fmt.Errorf("migration %s: %w", entry.Name(), err)
		}
	}
	return nil
}

// SeedAdmin creates the configured administrator, or restores the admin role
// of an existing account with that email. An existing password is kept.
func (s *Store) SeedAdmin(ctx context.Context, email, password string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = s.pg.Exec(ctx, `INSERT INTO users (email,password_hash,role) VALUES ($1,$2,'admin') ON CONFLICT (email) DO UPDATE SET role='admin'`, email, string(hash))
	return err
}
