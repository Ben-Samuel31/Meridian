// Package testdb gives integration tests their own throwaway databases.
//
// Tests that need PostgreSQL or MongoDB call Postgres or Mongo. When the
// matching environment variable is unset the test is skipped, so `go test
// ./...` passes without databases. Start the databases with
//
//	docker compose --profile test up -d --wait postgres-test mongo-test
//
// and set
//
//	MERIDIAN_TEST_DATABASE_URL=postgres://meridian:meridian@localhost:55432/meridian?sslmode=disable
//	MERIDIAN_TEST_MONGO_URL=mongodb://localhost:57017
//
// Each call creates a new database and drops it when the test ends, so tests
// never see each other's rows and counts are exact.
package testdb

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Environment variables that enable the integration tests.
const (
	PostgresEnv = "MERIDIAN_TEST_DATABASE_URL"
	MongoEnv    = "MERIDIAN_TEST_MONGO_URL"
)

func name() string { return "meridian_t_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16] }

// Postgres creates an empty database on the server named by
// MERIDIAN_TEST_DATABASE_URL and returns its URL. The database is dropped
// when the test ends.
func Postgres(t testing.TB) string {
	t.Helper()
	admin := os.Getenv(PostgresEnv)
	if admin == "" {
		t.Skip(PostgresEnv + " is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatalf("connect to %s: %v", PostgresEnv, err)
	}
	defer conn.Close(context.Background())
	db := name()
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+db); err != nil {
		t.Fatalf("create test database: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		conn, err := pgx.Connect(ctx, admin)
		if err != nil {
			t.Logf("drop test database %s: %v", db, err)
			return
		}
		defer conn.Close(context.Background())
		if _, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db+" WITH (FORCE)"); err != nil {
			t.Logf("drop test database %s: %v", db, err)
		}
	})
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatalf("parse %s: %v", PostgresEnv, err)
	}
	u.Path = "/" + db
	return u.String()
}

// Mongo returns the MongoDB URI from MERIDIAN_TEST_MONGO_URL and a fresh
// database name. The caller drops the database (see store/mongo.Store.Drop).
func Mongo(t testing.TB) (uri, database string) {
	t.Helper()
	uri = os.Getenv(MongoEnv)
	if uri == "" {
		t.Skip(MongoEnv + " is not set")
	}
	return uri, name()
}
