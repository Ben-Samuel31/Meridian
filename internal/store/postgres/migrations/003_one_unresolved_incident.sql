-- One unresolved incident per target and failed layer (D16). Duplicates
-- recorded before this migration are resolved first, or the index cannot be
-- built; the most recently seen one stays.

-- First, an open survivor takes over the latest acknowledgement among its
-- duplicates, so whoever owned the failure still does.
WITH survivors AS (
  SELECT DISTINCT ON (target_id, failed_layer) id, target_id, failed_layer
    FROM incidents WHERE status IN ('open','acknowledged')
   ORDER BY target_id, failed_layer, last_seen_at DESC, id DESC),
acknowledged AS (
  SELECT DISTINCT ON (target_id, failed_layer) target_id, failed_layer, owner, acknowledged_at, acknowledgement_note
    FROM incidents WHERE status='acknowledged'
   ORDER BY target_id, failed_layer, acknowledged_at DESC NULLS LAST, id DESC)
UPDATE incidents i SET status='acknowledged', owner=a.owner, acknowledged_at=a.acknowledged_at, acknowledgement_note=a.acknowledgement_note
  FROM survivors s JOIN acknowledged a USING (target_id, failed_layer)
 WHERE i.id=s.id AND i.status='open';

UPDATE incidents SET status='resolved', resolved_at=now(), resolution_note='Merged into a newer incident for the same failure'
 WHERE id IN (
  SELECT id FROM (
    SELECT id, row_number() OVER (PARTITION BY target_id, failed_layer ORDER BY last_seen_at DESC, id DESC) AS n
      FROM incidents WHERE status IN ('open','acknowledged')) ranked
   WHERE n > 1);
CREATE UNIQUE INDEX IF NOT EXISTS incidents_one_unresolved_idx
  ON incidents(target_id, failed_layer) WHERE status IN ('open','acknowledged');
