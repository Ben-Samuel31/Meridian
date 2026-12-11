package postgres

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/store"
)

// These tests run against a real PostgreSQL only when
// MERIDIAN_TEST_DATABASE_URL is set, e.g.
// postgres://meridian:meridian@localhost:5432/meridian?sslmode=disable.
// They create uniquely named rows and clean up after themselves.
func openTestStore(t *testing.T) *Store {
	t.Helper()
	url := os.Getenv("MERIDIAN_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("MERIDIAN_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	s, err := Open(ctx, url)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(s.Close)
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return s
}

func TestTargetLifecycle(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	name := "store-test-" + uuid.NewString()
	created, err := s.CreateTarget(ctx, name, "https://example.com", "rest")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.CreateTarget(ctx, strings.ToUpper(name), "https://example.com", "rest"); !errors.Is(err, store.ErrDuplicateTargetName) {
		t.Fatalf("duplicate name: got %v, want ErrDuplicateTargetName", err)
	}
	got, err := s.Target(ctx, created.ID)
	if err != nil || got.Name != name {
		t.Fatalf("target: %+v %v", got, err)
	}
	updated, agentID, err := s.SetSchedule(ctx, created.ID, 60)
	if err != nil || updated.ScheduleIntervalSeconds != 60 || agentID != nil {
		t.Fatalf("set schedule: %+v %v %v", updated, agentID, err)
	}
	deleted, err := s.DeleteTarget(ctx, created.ID)
	if err != nil || !deleted {
		t.Fatalf("delete: %v %v", deleted, err)
	}
	deleted, err = s.DeleteTarget(ctx, created.ID)
	if err != nil || deleted {
		t.Fatalf("second delete should report not found: %v %v", deleted, err)
	}
}

func TestResetPasswordRejectsUnknownToken(t *testing.T) {
	s := openTestStore(t)
	err := s.ResetPassword(context.Background(), "not-a-real-token-hash", "hash")
	if !errors.Is(err, store.ErrResetTokenInvalid) {
		t.Fatalf("got %v, want ErrResetTokenInvalid", err)
	}
}

func TestLayerFailuresAlwaysListsFourLayers(t *testing.T) {
	s := openTestStore(t)
	counts, err := s.LayerFailures(context.Background(), 24, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	for layer := 1; layer <= 4; layer++ {
		if _, ok := counts[layer]; !ok {
			t.Fatalf("layer %d missing from %v", layer, counts)
		}
	}
}
