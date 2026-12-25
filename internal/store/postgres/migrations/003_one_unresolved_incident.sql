-- One unresolved incident per target and failed layer (D16). Duplicates
-- recorded before this migration are resolved first, or the index cannot be
-- built; the most recently seen one stays.
UPDATE incidents SET status='resolved', resolved_at=now(), resolution_note='Merged into a newer incident for the same failure'
 WHERE id IN (
  SELECT id FROM (
    SELECT id, row_number() OVER (PARTITION BY target_id, failed_layer ORDER BY last_seen_at DESC, id DESC) AS n
      FROM incidents WHERE status IN ('open','acknowledged')) ranked
   WHERE n > 1);
CREATE UNIQUE INDEX IF NOT EXISTS incidents_one_unresolved_idx
  ON incidents(target_id, failed_layer) WHERE status IN ('open','acknowledged');
