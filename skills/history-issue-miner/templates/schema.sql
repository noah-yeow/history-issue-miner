PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA secure_delete = ON;

CREATE TABLE IF NOT EXISTS db_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS root_issues (
    root_issue_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    category TEXT NOT NULL CHECK (category IN ('code_bug', 'ai_behavior', 'workflow_tool', 'decision_preference')),
    severity TEXT NOT NULL DEFAULT 'P1' CHECK (severity IN ('P0', 'P1', 'P2', 'info')),
    project TEXT NOT NULL DEFAULT 'general',
    solution_track TEXT NOT NULL DEFAULT 'triage_needed' CHECK (
        solution_track IN ('harden_guardrails', 'non_deterministic', 'decision_distill', 'one_off_fix', 'triage_needed')
    ),
    status TEXT NOT NULL DEFAULT 'open' CHECK (
        status IN ('open', 'in_progress', 'fixed_unverified', 'verified_closed', 'wont_fix')
    ),
    occurrence_count INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT,
    last_seen TEXT,
    summary TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS issue_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    root_issue_id TEXT REFERENCES root_issues(root_issue_id),
    occurred_at TEXT NOT NULL,
    source_type TEXT NOT NULL CHECK (
        source_type IN (
            'antigravity', 'claude_code', 'codex', 'cursor', 'generic_jsonl',
            'git_repo', 'review_doc', 'notes', 'semantic_mining', 'manual'
        )
    ),
    -- Keyed HMAC source ownership key for stale-event pruning; '' only for manual/untracked inserts
    source_key TEXT NOT NULL DEFAULT '',
    source_ref TEXT NOT NULL,
    project TEXT NOT NULL DEFAULT 'general',
    problem_kind TEXT NOT NULL CHECK (problem_kind IN ('code_bug', 'ai_behavior', 'workflow_tool', 'decision_preference')),
    detection_channel TEXT NOT NULL CHECK (
        detection_channel IN (
            'user_correction', 'review_rejection', 'git_rework', 'tool_error',
            'repeat_loop', 'notes_entry', 'semantic_mining', 'manual'
        )
    ),
    severity TEXT NOT NULL DEFAULT 'P1' CHECK (severity IN ('P0', 'P1', 'P2', 'info')),
    title TEXT NOT NULL,
    raw_input_redacted TEXT NOT NULL DEFAULT '',
    raw_bad_output_redacted TEXT NOT NULL DEFAULT '',
    human_correction_redacted TEXT NOT NULL DEFAULT '',
    eval_ready INTEGER NOT NULL DEFAULT 0 CHECK (eval_ready IN (0, 1)),
    metadata_json TEXT NOT NULL DEFAULT '{}',
    ingested_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_watermarks (
    source_name TEXT PRIMARY KEY,
    source_path TEXT NOT NULL,
    last_watermark TEXT NOT NULL,
    discovered_count INTEGER NOT NULL DEFAULT 0 CHECK (discovered_count >= 0),
    included_count INTEGER NOT NULL DEFAULT 0 CHECK (included_count >= 0),
    filtered_noise_count INTEGER NOT NULL DEFAULT 0 CHECK (filtered_noise_count >= 0),
    sealed_or_unreadable_count INTEGER NOT NULL DEFAULT 0 CHECK (sealed_or_unreadable_count >= 0),
    conservation_ok INTEGER NOT NULL DEFAULT 1 CHECK (
        conservation_ok = CASE
            WHEN discovered_count = included_count + filtered_noise_count + sealed_or_unreadable_count
            THEN 1 ELSE 0 END
    ),
    boundary_note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scanned_files (
    source_name TEXT NOT NULL,
    -- Keyed HMAC digest of relative file path (never stores raw paths or sealed folder names)
    file_rel_path TEXT NOT NULL,
    file_mtime_ns INTEGER NOT NULL,
    file_size INTEGER NOT NULL,
    bucket TEXT NOT NULL CHECK (bucket IN ('included', 'filtered_noise', 'sealed_or_unreadable')),
    read_failed INTEGER NOT NULL DEFAULT 0 CHECK (read_failed IN (0, 1)),
    updated_at TEXT NOT NULL,
    PRIMARY KEY (source_name, file_rel_path)
);

CREATE INDEX IF NOT EXISTS idx_events_root ON issue_events(root_issue_id);
CREATE INDEX IF NOT EXISTS idx_events_kind ON issue_events(problem_kind);
CREATE INDEX IF NOT EXISTS idx_events_source ON issue_events(source_type);
CREATE INDEX IF NOT EXISTS idx_events_source_key ON issue_events(source_key);
CREATE INDEX IF NOT EXISTS idx_events_project ON issue_events(project);
CREATE INDEX IF NOT EXISTS idx_events_eval_ready ON issue_events(eval_ready);
CREATE INDEX IF NOT EXISTS idx_events_occurred ON issue_events(occurred_at);
CREATE INDEX IF NOT EXISTS idx_roots_status ON root_issues(status);
CREATE INDEX IF NOT EXISTS idx_roots_track ON root_issues(solution_track);

-- FTS5_SECTION_BEGIN
CREATE VIRTUAL TABLE IF NOT EXISTS issue_events_fts USING fts5(
    event_id UNINDEXED,
    title,
    project,
    source_ref,
    raw_input_redacted,
    raw_bad_output_redacted,
    human_correction_redacted,
    content='issue_events',
    content_rowid='id'
);

CREATE TRIGGER IF NOT EXISTS issue_events_ai AFTER INSERT ON issue_events BEGIN
    INSERT INTO issue_events_fts(rowid, event_id, title, project, source_ref, raw_input_redacted, raw_bad_output_redacted, human_correction_redacted)
    VALUES (new.id, new.event_id, new.title, new.project, new.source_ref, new.raw_input_redacted, new.raw_bad_output_redacted, new.human_correction_redacted);
END;

CREATE TRIGGER IF NOT EXISTS issue_events_ad AFTER DELETE ON issue_events BEGIN
    INSERT INTO issue_events_fts(issue_events_fts, rowid, event_id, title, project, source_ref, raw_input_redacted, raw_bad_output_redacted, human_correction_redacted)
    VALUES ('delete', old.id, old.event_id, old.title, old.project, old.source_ref, old.raw_input_redacted, old.raw_bad_output_redacted, old.human_correction_redacted);
END;

CREATE TRIGGER IF NOT EXISTS issue_events_au AFTER UPDATE OF event_id, title, project, source_ref, raw_input_redacted, raw_bad_output_redacted, human_correction_redacted ON issue_events BEGIN
    INSERT INTO issue_events_fts(issue_events_fts, rowid, event_id, title, project, source_ref, raw_input_redacted, raw_bad_output_redacted, human_correction_redacted)
    VALUES ('delete', old.id, old.event_id, old.title, old.project, old.source_ref, old.raw_input_redacted, old.raw_bad_output_redacted, old.human_correction_redacted);
    INSERT INTO issue_events_fts(rowid, event_id, title, project, source_ref, raw_input_redacted, raw_bad_output_redacted, human_correction_redacted)
    VALUES (new.id, new.event_id, new.title, new.project, new.source_ref, new.raw_input_redacted, new.raw_bad_output_redacted, new.human_correction_redacted);
END;
