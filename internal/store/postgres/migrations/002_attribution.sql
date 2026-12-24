-- Attribution Engine v1: the ranked likely causes of each incident, as
-- produced by incident.Score (see docs/ATTRIBUTION.md). Incidents recorded
-- before this migration keep an empty list.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS causes JSONB NOT NULL DEFAULT '[]'::jsonb;
-- "Is another target failing right now?" reads each target's latest finished run.
CREATE INDEX IF NOT EXISTS probe_runs_finished_idx ON probe_runs(finished_at DESC) WHERE overall_status IN ('pass','fail');
