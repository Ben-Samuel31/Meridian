// Package mongo stores probe configurations in MongoDB, one document per
// target in the probe_configs collection.
package mongo

import (
	"context"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	driver "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/meridian-observability/meridian/internal/probe"
)

// Store is the MongoDB probe-configuration store.
type Store struct {
	client  *driver.Client
	configs *driver.Collection
}

// Connect creates a client for uri. Like the driver, it does not wait for
// the server; use Ping to check it.
func Connect(uri, database string) (*Store, error) {
	client, err := driver.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		return nil, err
	}
	return &Store{client: client, configs: client.Database(database).Collection("probe_configs")}, nil
}

// Ping checks that MongoDB is reachable.
func (s *Store) Ping(ctx context.Context) error { return s.client.Ping(ctx, nil) }

// Config returns a target's probe configuration.
func (s *Store) Config(ctx context.Context, targetID uuid.UUID) (probe.Config, error) {
	var cfg probe.Config
	err := s.configs.FindOne(ctx, bson.M{"target_id": targetID.String()}).Decode(&cfg)
	return cfg, err
}

// SaveConfig creates or replaces the configuration for cfg.TargetID.
func (s *Store) SaveConfig(ctx context.Context, cfg probe.Config) error {
	_, err := s.configs.ReplaceOne(ctx, bson.M{"target_id": cfg.TargetID}, cfg, options.Replace().SetUpsert(true))
	return err
}

// DeleteConfig removes a target's configuration, if any.
func (s *Store) DeleteConfig(ctx context.Context, targetID uuid.UUID) error {
	_, err := s.configs.DeleteOne(ctx, bson.M{"target_id": targetID.String()})
	return err
}

// Close disconnects the client.
func (s *Store) Close(ctx context.Context) error { return s.client.Disconnect(ctx) }

// Drop deletes the whole database. It exists for tests, which each use a
// throwaway database.
func (s *Store) Drop(ctx context.Context) error { return s.configs.Database().Drop(ctx) }
