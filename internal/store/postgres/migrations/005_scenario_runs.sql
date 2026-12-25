-- Runs reported by a CentralWatch agent (D18). client_run_id is the agent's own
-- ID, so a resent result is stored once. It is unique per target, not globally.
ALTER TABLE probe_runs ADD COLUMN IF NOT EXISTS client_run_id UUID;
ALTER TABLE probe_runs ADD COLUMN IF NOT EXISTS steps JSONB;
ALTER TABLE probe_runs ADD COLUMN IF NOT EXISTS error_reason TEXT;
-- Set in the statement that counts the run on an incident or resolves with it,
-- so repeating that step does nothing.
ALTER TABLE probe_runs ADD COLUMN IF NOT EXISTS incident_recorded_at TIMESTAMPTZ;
CREATE UNIQUE INDEX IF NOT EXISTS probe_runs_client_run_idx
  ON probe_runs(target_id, client_run_id) WHERE client_run_id IS NOT NULL;
