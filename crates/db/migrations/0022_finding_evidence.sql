-- #35: typed, hash-addressed evidence records linked to findings.
CREATE TABLE finding_evidence (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    evidence_type TEXT NOT NULL CHECK (evidence_type IN ('http_pair', 'screenshot', 'command_output', 'other')),
    content_json TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_finding_evidence_finding ON finding_evidence(finding_id, created_at, id);
