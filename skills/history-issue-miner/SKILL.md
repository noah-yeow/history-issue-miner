---
name: history-issue-miner
description: >-
  Mine recurring real-world bugs, AI behavior blind spots, workflow failures,
  and preference friction from a user's own local AI logs, Git repositories,
  review verdicts, and issue notes into one incremental SQLite database—with
  Step 0 dynamic local source discovery, 100% coverage conservation,
  entity-preserving redaction, and spoiler-free micro-benchmark exports for
  honest-eval. Trigger on mining past failures, building a local issue
  database, auditing AI logs or git rework history, or exporting real cases
  for backtesting. Skip for single-bug debugging, routine code search, or
  cloud-only SaaS log aggregation.
---

# Local History Issue Miner (`history-issue-miner`)

A portable, privacy-first Agent Skill that turns scattered historical failure signals on **any** developer's machine into **one single-source-of-truth, incrementally updated SQLite issue database**—and exports spoiler-free test packs ready for [`honest-eval`](https://github.com/noah-yeow/honest-eval).

Bundled zero-dependency assets (pure Python 3 stdlib; paths below are relative to this skill directory):
- `templates/schema.sql` — Two-tier SQLite + optional FTS5 schema (`root_issues`, `issue_events`, `scan_watermarks`, `scanned_files`, `db_meta`)
- `templates/source-manifest-example.json` — Example Step 0 source manifest
- `scripts/redactor.py` — Per-DB keyed HMAC-SHA256 entity-preserving PII/secret redactor + configurable seal guard
- `scripts/miner_db.py` — CLI (`discover`, `init`, `ingest`, `query`, `stats`, `export-eval`, `verify`)

---

## 0. Hard Privacy & Read-Only Boundaries (Non-Negotiable)

1. **100% read-only on all upstream sources**: Never modify, move, or delete user chat logs, Git repos, or note folders.
2. **Strictly local and private**: The generated `issues.db`, `sources.json`, and `exports/` stay local. Never push them to a public repository or upload them to cloud storage unless the user explicitly asks and verifies redaction.
3. **Never bypass encryption or access controls**: Encrypted desktop caches (e.g., OS Keychain-encrypted chat databases) and cloud-only web histories are recorded honestly as unreadable boundaries in `scan_watermarks`—never decrypted or scraped around auth gates.
4. **Fail-closed sealed patterns**: Any file or commit whose path or content matches a user-configured `sealed_patterns` entry is hard-blocked before storage and counted in `sealed_or_unreadable_count`. Adding new patterns later automatically triggers a purge and full rescan on the next `ingest`.

---

## 1. Step 0 — Dynamic Local Source Discovery (Never Hardcode Paths)

Never assume where AI logs or Git repos live on the user's machine. Always run dynamic discovery first:

1. Run the read-only discovery command against the user's workspace root(s), writing outputs to a dedicated private directory outside any project Git tree (e.g. `~/history-issue-db/`):
   ```bash
   python3 scripts/miner_db.py discover --workspace <USER_WORKSPACE_DIR> --out ~/history-issue-db/sources.json
   ```
   The script inspects standard local JSONL log locations across macOS / Linux / Windows (`~/.claude/projects`, `~/.codex/sessions`, `~/.gemini/antigravity/brain`, `~/.cursor/projects`, plus non-symlink Git repos under `--workspace` and any `--extra-log-dir` / `--review-dir` / `--notes-file` passed by the user; on Windows use `py -3` if `python3` is not on `PATH`).
2. Present the discovered **Source Inventory** clearly to the user:
   - Each detected source, path, file count, and approximate size on disk;
   - Explicit **unreadable / cloud boundaries** (e.g., encrypted desktop app caches, cloud-only web chats requiring manual export);
   - Recommended fixed local directory for the permanent database (e.g., `~/history-issue-db/` — never scatter date-stamped one-off folders).
3. **Wait for user confirmation** of `sources.json` (which sources to keep `enabled: true`, optional `watermark_cutoff`, and any `sealed_patterns` for confidential projects) before ingesting. **If running inside a cloud-backed agent, ask the user to edit `sources.json` manually in their terminal when adding sensitive `sealed_patterns` (and run `discover` in their own terminal too if repository folder names themselves are confidential). After the user edits `sealed_patterns`, do NOT read or print `sources.json` again—pass only its file path to `ingest` and `verify`.**

---

## 2. Step 1 — Coverage Conservation & Local Entity-Preserving Redaction

1. **Zero silent drops (`conservation_ok = 1`)**: Every discovered file or commit in a source must land in **exactly one** bucket:
   $$\text{discovered} = \text{included} + \text{filtered\_noise} + \text{sealed\_or\_unreadable}$$
   Store exact counts in `scan_watermarks` (conservation is tracked at file/commit granularity; malformed JSONL lines inside an included file are skipped safely without aborting the file). If spot-checking `filtered_noise` samples, either have the user inspect them locally in their terminal or pass excerpts through `matches_sealed()` and `EntityRedactor.redact()` first—never read raw unredacted logs into a cloud-backed agent.
2. **Entity-preserving redaction before storage or LLM reading**:
   - Scrub PEM/PGP private keys (including truncated blocks and `END` fragments), JWTs, common API keys/tokens, URI passwords, `Authorization`/`Bearer`/`Cookie` headers, common credential key-value pairs, home-directory usernames (including Windows/WSL/Git Bash and Claude Code `-Users-<name>-` paths), emails, CN/US/UK phones (US/UK require `+1`/`+44`), Chinese IDs, and bank card numbers locally via `scripts/redactor.py`.
   - Preserve entity distinction using per-DB keyed HMAC-SHA256 tags (`[EMAIL_A1B2C3D4E5]` vs `[EMAIL_9F8E7D6C5B]`, non-reversible from exported JSON) instead of flattening everything to bare `[REDACTED]`. Keep `issues.db` (`0600` on POSIX) strictly local—sharing the DB also shares its HMAC key and stored `sealed_patterns`.
   - Run `scan_for_leaks()` during `verify` to check for 0 leaks detected by built-in patterns; add custom internal terms to `sealed_patterns` (literal case-insensitive NFKC-normalized substrings, not regexes or globs) for anything outside built-in regex coverage.

---

## 3. Step 2 — Two-Tier Structured SQLite Database (Single Source of Truth)

Initialize and maintain **one fixed SQLite database** (`issues.db`) with four core tables plus local `db_meta` (for the local-only HMAC key and persisted `sealed_patterns`):

1. **`issue_events` (atomic failure incidents — finest grain)**:
   - Classifies every incident into 4 `problem_kind` buckets: `code_bug`, `ai_behavior`, `workflow_tool`, `decision_preference`.
   - Captures `detection_channel`: `user_correction`, `review_rejection`, `git_rework`, `tool_error`, `repeat_loop`, `notes_entry`, `semantic_mining`, `manual`.
   - **Spoiler isolation**: Stores `raw_input_redacted` (original prompt/context), `raw_bad_output_redacted` (flawed AI output), and `human_correction_redacted` (the human's correction) in **separate columns**. Marks `eval_ready = 1` only when all three are present and meaningful.
2. **`root_issues` (deduplicated root causes — decision layer)**:
   - Groups recurring events under one `root_issue_id`, automatically recomputing `occurrence_count`, `first_seen`, and `last_seen` from `issue_events`.
   - Tracks `solution_track` (`harden_guardrails`, `non_deterministic`, `decision_distill`, `one_off_fix`, `triage_needed`) and lifecycle `status` (`open`, `in_progress`, `fixed_unverified`, `verified_closed`, `wont_fix`).
3. **`scan_watermarks` & `scanned_files` (per-file cursors & honest boundaries)**:
   - Tracks per-file `(HMAC-hashed file_rel_path, mtime_ns, size, bucket, read_failed)` state in `scanned_files` (never storing raw relative paths) alongside aggregate source cursors (`HEAD` SHAs for Git repos and redacted source paths) in `scan_watermarks`. Backfilled older-mtime files and recovered previously unreadable files are never skipped, edits/appends UPSERT cleanly, and unchanged re-runs remain 100% idempotent (0 duplicate events).
   - *Log pruning & mount safety*: Deleting an upstream log file removes its derived events on the next `ingest` (archive logs first if your AI tool auto-prunes old sessions; `manual` and `semantic_mining` events with empty `source_key` are not pruned by file sync unless they match `sealed_patterns`). If a source root is temporarily unavailable, unexpectedly empty (e.g., an unmounted volume), or hits subdirectory permission errors, existing rows are preserved and an error is reported—however, newly added `sealed_patterns` always take precedence and purge matching DB rows even while a source root is unavailable.

---

## 4. Step 3 — Two-Pass Extraction (Deterministic First, Semantic Optional)

1. **Pass 1 — Deterministic rule pass (fast, zero LLM cost)**:
   ```bash
   python3 scripts/miner_db.py ingest --manifest ~/history-issue-db/sources.json --db ~/history-issue-db/issues.db
   python3 scripts/miner_db.py verify --db ~/history-issue-db/issues.db --manifest ~/history-issue-db/sources.json
   ```
   Captures tool errors, single-session repeat error loops (`>= 3`), Git `fix`/`revert`/`hotfix` commits and high-rework hotspot files (`>= 4` fixes on the same file), code/blind review rejections (`BLOCK` / `REVISE_REQUIRED`), notes/inbox items, and explicit user pushbacks.
   - Before reporting high-frequency anomaly rules, verify sample hits locally (for example, distinguish intentional silent turn-yields waiting on background tasks from true silent blank stops)—always scrub samples through `matches_sealed()` + `EntityRedactor.redact()` first or let the user inspect raw samples locally in their terminal.
2. **Pass 2 — Optional LLM semantic deep-read pass (for subtle/polite friction)**:
   - *Agent & LLM data-flow honesty*: The Python scripts make zero network calls, but anything a cloud-backed coding agent reads (command output, `sources.json`, or files) may be sent to its model provider.
   - Deterministic keywords miss polite pushbacks, implicit AI blind spots, and subtle intent mismatches.
   - *Strict local shard gate (`verify` checks `issues.db` ONLY, not external shard files)*: Before sending any Pass 2 shard to an LLM, build the shard locally by running (a) `matches_sealed()` to drop any matching conversation, (b) `EntityRedactor.redact()` to scrub PII/secrets, and (c) both `matches_sealed()` and `scan_for_leaks()` on the final shard bytes—abort immediately on any hit.
   - Require verbatim `source_ref` citations from the shard, validate every cited `source_ref` against the shard index (rejecting hallucinated refs), insert via Python calling `miner_db.insert_event(..., source_type="semantic_mining", detection_channel="semantic_mining")` + `refresh_root_aggregates()` (never ad hoc raw SQL that bypasses redaction/sealing/aggregates), and re-run `verify`.
   - Always disclose clearly in reports what came from Pass 1 (deterministic) vs. Pass 2 (LLM semantic read).

---

## 5. Step 4 — Spoiler-Free Export for `honest-eval` & Verification Gate

1. **Export spoiler-free micro-benchmarks (`<= 30` cases per pack; `--limit` > 30 is clamped to 30)**:
   ```bash
   python3 scripts/miner_db.py export-eval --db ~/history-issue-db/issues.db --out ~/history-issue-db/exports/eval-pack --limit 20
   ```
   - `blind_cases.json`: Contains **only** unspoiled `raw_input_redacted` + `raw_bad_output_redacted` + neutral metadata (opaque `case_id`, anonymized `[PROJECT_...]` tag in `project` by default, `occurred_at`). **Strictly strips `human_correction_redacted` and post-hoc answer labels (`root_issue_id`, `problem_kind`, `severity`)**, marks consecutive back-to-back correction turns `eval_ready = 0`, and deduplicates to **at most 1 case per session** so turn N's human correction can never leak into turn N+1's `raw_input_redacted`. Note that project names appearing inside free-text prompts/logs may remain unless listed in `sealed_patterns`.
   - `answer_key.json`: Holds `human_correction_redacted`, raw `project`, and post-hoc labels (`root_issue_id`, `problem_kind`, `severity`, `title`, `source_ref`) separately for grading after blind replay. **Before running a blind replay, copy ONLY `blind_cases.json` into a clean isolated directory and block the replay agent from reading `~/history-issue-db/` (`issues.db`, `answer_key.json`, `sources.json`) or the raw local AI/Git logs.**
   - `manifest.json`: Records case count, spoiler-check assertion, and SHA-256 checksums (post-hoc `--kind`/`--project` filters are intentionally omitted from `manifest.json`).
   - *Note*: `query` searches `human_correction_redacted` as well — do not run `query` on cases you are about to blind-evaluate.
2. **Mandatory pre-report verification**:
   Always run `python3 scripts/miner_db.py verify --db ~/history-issue-db/issues.db --manifest ~/history-issue-db/sources.json` (and re-run `ingest` once on initial setup to prove 0-duplicate idempotency). Never declare success unless `verify` exits 0 (`integrity_check == "ok"`, 100% watermark/file conservation, 0 sealed hits, 0 leaks detected by built-in patterns, 0 FTS5/aggregate drift).
