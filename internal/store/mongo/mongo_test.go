package mongo

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/probe"
)

// These tests need a MongoDB server; set MERIDIAN_TEST_MONGO_URL to run them.
func testStore(t *testing.T) *Store {
	t.Helper()
	uri := os.Getenv("MERIDIAN_TEST_MONGO_URL")
	if uri == "" {
		t.Skip("MERIDIAN_TEST_MONGO_URL is not set")
	}
	s, err := Connect(uri, "meridian_test_"+uuid.NewString()[:8])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.configs.Database().Drop(context.Background()) })
	return s
}

func TestConfigRoundTrip(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	if _, err := s.Config(ctx, id); err == nil {
		t.Fatal("missing config must return an error")
	}
	var cfg probe.Config
	cfg.TargetID = id.String()
	cfg.L1.TimeoutMS = 1500
	cfg.L3 = probe.ContractConfig{Path: "/health", ExpectedStatus: 200, ExpectedShape: map[string]any{"status": "string"}}
	cfg.L4.Assertions = []probe.Assertion{{Field: "count", Rule: "greater_than", Value: int32(2)}}
	if err := s.SaveConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	cfg.L1.TimeoutMS = 2500 // a second save replaces the document
	if err := s.SaveConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := s.Config(ctx, id)
	if err != nil || got.L1.TimeoutMS != 2500 || got.L3.Path != "/health" || got.L3.ExpectedShape["status"] != "string" || len(got.L4.Assertions) != 1 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if n, _ := s.configs.CountDocuments(ctx, map[string]any{"target_id": id.String()}); n != 1 {
		t.Fatalf("expected exactly one document, got %d", n)
	}
	if err := s.DeleteConfig(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Config(ctx, id); err == nil {
		t.Fatal("deleted config must be gone")
	}
}
