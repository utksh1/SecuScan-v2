-- Fix NULL workspace_id uniqueness gap in finding_groups and fp_memory.
-- SQLite treats NULL != NULL in table-level UNIQUE(workspace_id, ...),
-- allowing duplicate personal-scope rows and bypassing ON CONFLICT upserts.

-- 1. Re-point any findings referencing duplicate finding_groups rows to the
-- canonical (lowest rowid) group row before pruning duplicates.
UPDATE findings
SET group_id = (
    SELECT fg_keep.id
    FROM finding_groups fg_dup
    JOIN finding_groups fg_keep
      ON fg_keep.rowid = (
          SELECT MIN(fg2.rowid)
          FROM finding_groups fg2
          WHERE COALESCE(fg2.workspace_id, '') = COALESCE(fg_dup.workspace_id, '')
            AND fg2.plugin_id = fg_dup.plugin_id
            AND fg2.title_norm = fg_dup.title_norm
            AND fg2.target_fingerprint = fg_dup.target_fingerprint
      )
    WHERE fg_dup.id = findings.group_id
)
WHERE group_id IN (
    SELECT id FROM finding_groups
    WHERE rowid NOT IN (
        SELECT MIN(rowid)
        FROM finding_groups
        GROUP BY COALESCE(workspace_id, ''), plugin_id, title_norm, target_fingerprint
    )
);

-- 2. Remove duplicate finding_groups rows.
DELETE FROM finding_groups
WHERE rowid NOT IN (
    SELECT MIN(rowid)
    FROM finding_groups
    GROUP BY COALESCE(workspace_id, ''), plugin_id, title_norm, target_fingerprint
);

-- 3. Remove duplicate fp_memory rows, preserving the most recent decision.
DELETE FROM fp_memory
WHERE rowid NOT IN (
    SELECT rowid FROM (
        SELECT rowid,
               ROW_NUMBER() OVER (
                   PARTITION BY COALESCE(workspace_id, ''), plugin_id, title_norm, target_fingerprint
                   ORDER BY decided_at DESC, rowid DESC
               ) AS rn
        FROM fp_memory
    )
    WHERE rn = 1
);

-- 4. Expression unique indexes so personal-scope (workspace_id IS NULL) rows
-- enforce uniqueness and support atomic ON CONFLICT upserts.
CREATE UNIQUE INDEX IF NOT EXISTS idx_fg_unique_scope
    ON finding_groups(COALESCE(workspace_id, ''), plugin_id, title_norm, target_fingerprint);

CREATE UNIQUE INDEX IF NOT EXISTS idx_fp_memory_unique_scope
    ON fp_memory(COALESCE(workspace_id, ''), plugin_id, title_norm, target_fingerprint);
