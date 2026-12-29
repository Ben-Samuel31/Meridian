-- When an agent's target stopped being monitored (D19). Existing targets start
-- counting when this migration first runs, so upgrading alerts nobody.
-- watched_from is the last change of agent or schedule. last_result_at is when
-- the server received the agent's last pass or fail, by the server's clock.
ALTER TABLE targets ADD COLUMN IF NOT EXISTS watched_from TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE targets ADD COLUMN IF NOT EXISTS last_result_at TIMESTAMPTZ;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS unmonitored_since TIMESTAMPTZ;
