# history-issue-miner

A **local-first, privacy-safe history issue mining & database** Agent Skill that turns scattered AI coding logs, Git fix/revert history, code-review rejections, and issue notes into **one incremental SQLite issue database**—and exports spoiler-free micro-benchmarks directly for [`honest-eval`](https://github.com/noah-yeow/honest-eval).

Works with Claude Code, Codex, Antigravity, and any `SKILL.md`-compatible coding agent (reads JSONL logs from Claude Code, Codex, Antigravity, Cursor JSONL directories, or custom JSONL sources; Cursor's SQLite `state.vscdb` is not parsed directly). Zero third-party Python dependencies (pure Python 3 stdlib; use `py -3` or `python` on Windows if `python3` is not on `PATH`).

**Languages:** English | [中文](README.zh.md)

---

## Why This Exists

Every developer using AI coding tools accumulates thousands of real failure signals across chat logs, terminal errors, Git rollbacks, and review rejections—yet almost nobody can query or reuse them because:
- **Static scripts break on another machine**: hardcoding local log paths fails the moment someone uses a different OS or AI client.
- **One-off markdown reports rot in days**: a 100 KB summary cannot be queried by project, deduplicated across runs, or tracked from `open` to `verified_closed`.
- **Silent drops fake "full coverage"**: skipping unreadable, oversized, or machine-generated files without accounting for them creates blind spots.
- **Unredacted logs leak secrets, and post-mortems spoil backtests**: feeding raw logs to an LLM risks leaking API keys/PII, while mixing your post-hoc correction into the test prompt ruins closed-book evaluation.

`history-issue-miner` solves all four with a **Step 0 dynamic discovery workflow + zero-dependency SQLite engine**.

## How It Works (5 Steps)

1. **Step 0 · Dynamic Local Discovery (Zero Hardcoded Paths)**: Your local agent inspects *your* machine first (AI coding clients installed, workspace Git repos, review/issue folders), reports file counts, disk sizes, and unreadable cloud/encrypted boundaries, and writes an editable `sources.json` manifest for your approval before reading anything.
2. **Step 1 · Coverage Conservation & Entity-Preserving Redaction**: Every discovered file lands in exactly one bucket (`discovered == included + filtered_noise + sealed_or_unreadable` — zero silent drops). Built-in redaction scrubs common secrets, PII, and home-directory usernames locally using per-DB keyed HMAC-SHA256 tags (`[EMAIL_A1B2C3D4E5]` vs `[EMAIL_9F8E7D6C5B]`, non-reversible from exports, never bare `[REDACTED]`), and user-defined `sealed_patterns` are enforced fail-closed (including automatic purge & rescan when new patterns are added).
3. **Step 2 · Two-Tier SQLite Issue Database**: Stores atomic incidents in `issue_events` (preserving unspoiled `raw_input_redacted` + `raw_bad_output_redacted` + isolated `human_correction_redacted`), aggregates recurring causes in `root_issues` (with `solution_track` triage and lifecycle status), and tracks per-file state in `scanned_files` + source cursors in `scan_watermarks` (idempotent re-runs with zero duplicates).
4. **Step 3 · Two-Pass Extraction**: Fast deterministic pass first (tool errors, repeat loops, Git fix/revert hotspots, explicit `VERDICT:` review rejections, explicit user corrections), plus an optional LLM semantic deep-read pass over leak-verified redacted shards to catch subtle/polite pushbacks and AI blind spots.
5. **Step 4 · Spoiler-Free Export to `honest-eval`**: Exports up to 30 cases per pack (`--limit` values above 30 are automatically clamped). `blind_cases.json` strictly strips human corrections and post-hoc root/kind/severity labels, uses opaque `case_id`s and anonymized `[PROJECT_...]` tags by default, marks consecutive correction turns `eval_ready=0`, and deduplicates per session to prevent cross-turn spoiler leakage; `answer_key.json` stays isolated; `manifest.json` records SHA-256 checksums.

---

## Repository Layout

```text
skills/
├── history-issue-miner/                    # English skill (recommended for EN workflows)
│   ├── SKILL.md
│   ├── agents/openai.yaml
│   ├── templates/
│   │   ├── schema.sql                      # 2-tier SQLite + FTS5 schema
│   │   └── source-manifest-example.json    # Example Step 0 manifest
│   └── scripts/
│       ├── redactor.py                     # Entity-preserving PII/secret redactor + seal guard
│       └── miner_db.py                     # Zero-dependency CLI (discover/init/ingest/query/stats/export-eval/verify)
└── history-issue-miner-zh/                 # Chinese skill (recommended for ZH workflows)
    ├── SKILL.md
    ├── agents/openai.yaml
    ├── templates/
    │   ├── schema.sql
    │   └── source-manifest-example.json
    └── scripts/
        ├── redactor.py
        └── miner_db.py
tests/
└── test_miner.py                           # Automated unit & end-to-end verification suite
```

> Pick **one** language skill to install (`history-issue-miner` or `history-issue-miner-zh`) to avoid duplicate triggers.

---

## Install

### Option 1: Skills CLI (Claude Code, Codex, Cursor, etc.)

```bash
# English version
npx skills add noah-yeow/history-issue-miner --skill history-issue-miner

# Chinese version
npx skills add noah-yeow/history-issue-miner --skill history-issue-miner-zh
```

### Option 2: Manual copy

Clone this repo and copy `skills/history-issue-miner` (or `skills/history-issue-miner-zh`) into your agent's skills directory:
- **Claude Code**: `~/.claude/skills/history-issue-miner` or `.claude/skills/history-issue-miner`
- **Codex / Open Agent Skills**: `~/.agents/skills/history-issue-miner` or `.agents/skills/history-issue-miner`

---

## Quick CLI Walkthrough

Run from the repository root (or replace the script path with `scripts/miner_db.py` when running inside an installed skill directory; on Windows use `py -3` if `python3` is unavailable):

```bash
# 1. Step 0: Discover local AI logs & Git repos on this machine (read-only)
# Optional flags: --extra-log-dir KIND:PATH, --review-dir DIR, --notes-file FILE
python3 skills/history-issue-miner/scripts/miner_db.py discover \
  --workspace ~/projects \
  --review-dir ~/projects/reviews \
  --notes-file ~/projects/ISSUES.md \
  --extra-log-dir generic_jsonl:~/custom-logs \
  --out ~/history-issue-db/sources.json

# 2. Review/edit sources.json (toggle enabled, add sealed_patterns if needed), then ingest
python3 skills/history-issue-miner/scripts/miner_db.py ingest --manifest ~/history-issue-db/sources.json --db ~/history-issue-db/issues.db

# 3. Verify integrity, 100% coverage conservation, and 0 leaks detected by built-in patterns
python3 skills/history-issue-miner/scripts/miner_db.py verify --db ~/history-issue-db/issues.db --manifest ~/history-issue-db/sources.json

# 4. Inspect stats or search issues
python3 skills/history-issue-miner/scripts/miner_db.py stats --db ~/history-issue-db/issues.db
python3 skills/history-issue-miner/scripts/miner_db.py query --db ~/history-issue-db/issues.db --q "timeout" --limit 20

# 5. Export a spoiler-free micro-benchmark pack for honest-eval (clamped to <= 30 cases)
# Copy ONLY blind_cases.json into a clean isolated directory before blind replay (isolate ~/history-issue-db/ and raw logs)
python3 skills/history-issue-miner/scripts/miner_db.py export-eval --db ~/history-issue-db/issues.db --out ~/history-issue-db/exports/eval-pack --limit 20
```

## Limitations & Threat Model

- **Built-in redaction is pattern-based, not an absolute DLP guarantee**: `scripts/redactor.py` scrubs PEM/PGP private keys (including truncated blocks and `END` fragments), JWTs, common provider tokens (`sk-`, `ghp_`, `glpat-`, `hf_`, `npm_`, `pypi-`, `xox*`/`xapp-`, `AIza`/`ya29.`/`GOCSPX-`, `AKIA`/`ASIA`, etc.), URI userinfo passwords, `Authorization`/`Bearer`/`Cookie` headers (including quoted/escaped JSON forms), common secret key-value pairs, home-directory usernames (macOS/Linux/WSL/Git Bash/Windows and Claude Code `-Users-<name>-` paths), emails, CN/US/UK phones (US/UK require `+1`/`+44`), Chinese ID numbers, and bank card numbers. Unstructured domain secrets, free-form names, or custom internal identifiers should be added to `sealed_patterns` (literal case-insensitive NFKC-normalized substrings, not regexes or globs) and spot-checked manually before sharing any export outside your machine.
- **Local-only database, HMAC key, permissions & sealed patterns**: `issues.db` is created and enforced with `0600` permissions on POSIX (Windows relies on inherited user-profile ACLs) and stores a per-database random HMAC key plus plaintext `sealed_patterns` in `db_meta` (and redacted local paths in `scan_watermarks`; per-file tracking in `scanned_files` and `source_key` stores only keyed HMAC digests). Treat `issues.db` (plus its SQLite `-wal`/`-shm` companion files), `sources.json`, and `answer_key.json` as strictly local and private—never share the raw `.db` file (sharing the DB also shares its HMAC key, which allows testing guesses against low-entropy entities).
- **Default project anonymization & strict answer isolation**: `export-eval` anonymizes non-`general` project names in `blind_cases.json`'s `project` field as keyed `[PROJECT_...]` tags and uses opaque `case_id`s (pass `--no-anonymize-project` only for local-only runs). Note that project names mentioned inside free-text prompts or logs may remain unless listed in `sealed_patterns`. Before running a blind replay, copy **only** `blind_cases.json` into a clean isolated directory and ensure the replay agent cannot access `~/history-issue-db/` (`issues.db`, `answer_key.json`, `sources.json`) or the original local AI/Git logs.
- **LLM & agent data-flow boundary**: The Python scripts (`discover` / `ingest` / `verify` / `query` / `stats` / `export-eval`) make **zero network calls** and run 100% locally. However, if you invoke this skill through a cloud-backed coding agent (such as Claude Code or Codex), **anything that agent reads—including command output, `sources.json`, or log snippets—may be transmitted to its model provider**. Edit `sources.json` manually outside the agent session when adding sensitive `sealed_patterns` (and if repository folder names themselves are confidential, run `discover` in your own terminal too; never have the agent reopen `sources.json` afterward), never feed raw unredacted logs into a cloud agent, and note that `verify` checks `issues.db` only (not external Pass 2 shards—run `matches_sealed()`, `EntityRedactor.redact()`, and both `matches_sealed()` + `scan_for_leaks()` locally on the final shard bytes and abort on any hit before sending shards to any LLM).
- **Log retention, `enabled: false`, seal precedence & coverage granularity**: Deterministic parsing covers JSONL logs (Claude Code, Codex, Antigravity, Cursor JSONL dirs, generic JSONL), local Git repos (`git` CLI required; `estimated_files` in `sources.json` reports commit count for Git repos), markdown review verdicts, and bullet-list notes. Coverage conservation (`conservation_ok = 1`) accounts for every discovered file or commit (malformed JSONL lines inside an included file are skipped safely without aborting the file, while still checked for `sealed_patterns`). Deleting a single source log removes its derived events on the next `ingest` (archive logs first if your tool auto-prunes old sessions); setting a source to `enabled: false` skips future scans without deleting previously ingested rows, and if a source root directory is temporarily unavailable, unexpectedly empty (e.g., an unmounted volume), or hits subdirectory permission errors, existing rows are preserved and an error is reported—except that newly added `sealed_patterns` always take precedence and purge matching DB rows even while a source root is unavailable. To intentionally wipe derived history after disabling or emptying a source, delete `issues.db` (plus its `-wal`/`-shm` files) and re-run `ingest`. Encrypted desktop caches and cloud-only web chats are never bypassed and are recorded as unreadable boundaries.

## Pairing with `honest-eval`

- **`history-issue-miner` (upstream)**: Mines real, redacted failure incidents from your own machine into one living SQLite database and exports spoiler-free `blind_cases.json` + isolated `answer_key.json`.
- **[`honest-eval`](https://github.com/noah-yeow/honest-eval) (downstream)**: Runs blind sandbox replays, paired TPR/TNR checks, and mutation experiments on those real cases before you ship prompt, skill, or guardrail changes.

## License

[MIT](LICENSE)
