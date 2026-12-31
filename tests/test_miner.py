#!/usr/bin/env python3
"""Automated test suite for history-issue-miner (portable open-source skill repo)."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
EN_SKILL = REPO_ROOT / "skills" / "history-issue-miner"
ZH_SKILL = REPO_ROOT / "skills" / "history-issue-miner-zh"

sys.path.insert(0, str(EN_SKILL / "scripts"))
import miner_db  # noqa: E402
from redactor import EntityRedactor, matches_sealed, scan_for_leaks  # noqa: E402


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "dev@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Dev"], check=True)


def _git_commit(repo: Path, filename: str, content: str, msg: str, *, date_iso: str | None = None) -> None:
    (repo / filename).write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    env = os.environ.copy()
    if date_iso:
        env["GIT_AUTHOR_DATE"] = date_iso
        env["GIT_COMMITTER_DATE"] = date_iso
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", msg], check=True, env=env)


class TestRedactorAndPrivacy(unittest.TestCase):
    def test_entity_preserving_redaction(self) -> None:
        r = EntityRedactor(secret_key=b"0" * 32)
        raw = (
            "Emails: alice@corp.io, bob@vendor.net, alice@corp.io, icon@2x.png. "
            "Home: /Users/jdoe/work/app and C:\\Users\\jdoe\\repo. "
            "Phones: 13800138000 and +1-415-555-0199. "
            "HexSHA: a13911112222b9f4e2c1. "
            "Secrets: " + "sk-" + "proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456 " + "ghp" + "_1234567890abcdefghijklmnopqrstuvwx "
            "password=Hunter2!xyz token=\"my secret val\"\n"
            "Cookie: sid=abcdef123456\n"
            "Authorization: Bearer tok_1234567890abcdef redis://:p@ss123@cache.local:6379/0"
        )
        out = r.redact(raw)
        self.assertNotIn("alice@corp.io", out)
        self.assertNotIn("bob@vendor.net", out)
        self.assertNotIn("/Users/jdoe/", out)
        self.assertNotIn("\\Users\\jdoe\\", out)
        self.assertIn("icon@2x.png", out)
        self.assertIn("a13911112222b9f4e2c1", out)
        self.assertNotIn("13800138000", out)
        self.assertNotIn("415-555-0199", out)
        self.assertNotIn("sk-proj-", out)
        self.assertNotIn("ghp_", out)
        self.assertNotIn("Hunter2!xyz", out)
        self.assertNotIn("my secret val", out)
        self.assertNotIn("abcdef123456", out)
        self.assertNotIn("p@ss123", out)
        self.assertIn("redis://:[SCRUBBED_URI_PASS]@cache.local:6379/0", out)
        self.assertNotIn("[REDACTED]", out)
        self.assertEqual(r.tag_value("EMAIL", "alice@corp.io"), r.tag_value("EMAIL", "ALICE@corp.io"))
        self.assertNotEqual(r.tag_value("EMAIL", "alice@corp.io"), r.tag_value("EMAIL", "bob@vendor.net"))
        # Different HMAC keys produce different tags (non-reversible across DBs)
        r_other = EntityRedactor(secret_key=b"1" * 32)
        self.assertNotEqual(r.tag_value("EMAIL", "alice@corp.io"), r_other.tag_value("EMAIL", "alice@corp.io"))
        self.assertEqual(scan_for_leaks(out), [])
        # scan_for_leaks catches KV, URI password, Auth header, Cookie, Home path, truncated PEM
        self.assertIn("KV_SECRET", scan_for_leaks("password=Hunter2!xyz"))
        self.assertIn("URI_PASSWORD", scan_for_leaks("postgres://u:secretpass@db.local/app"))
        self.assertIn("AUTH_HEADER", scan_for_leaks("Authorization: Bearer supersecrettoken123"))
        self.assertIn("COOKIE", scan_for_leaks("Cookie: session=abc123def456"))
        self.assertIn("HOME_PATH", scan_for_leaks("/Users/alice/code/app.py"))
        self.assertIn("PEM_PRIVATE_KEY", scan_for_leaks("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA..."))

    def test_configurable_sealed_patterns(self) -> None:
        pats = ["TOP_SECRET_ALPHA", "nda-client-x"]
        self.assertTrue(matches_sealed("normal", "/tmp/nda-client-x/file.md", pats))
        self.assertTrue(matches_sealed("leaked top_secret_alpha value", "", pats))
        self.assertFalse(matches_sealed("regular bug report", "/tmp/normal.md", pats))

    def test_en_and_zh_shared_assets_identical(self) -> None:
        for rel in (
            "templates/schema.sql",
            "templates/source-manifest-example.json",
            "scripts/redactor.py",
            "scripts/miner_db.py",
        ):
            self.assertEqual(
                (EN_SKILL / rel).read_bytes(),
                (ZH_SKILL / rel).read_bytes(),
                msg=f"EN and ZH copies diverged for {rel}",
            )

    def test_repo_contains_zero_personal_paths_or_private_tokens(self) -> None:
        cur_home = os.path.expanduser("~")
        cur_user = os.path.basename(cur_home.rstrip("/\\"))
        extra_env = os.environ.get("MINER_REPO_FORBIDDEN_TOKENS", "")
        forbidden: list[str] = [tok.strip() for tok in extra_env.split(",") if tok.strip()]
        if cur_home and len(cur_home) > 4:
            forbidden.append(cur_home)
        for p in REPO_ROOT.rglob("*"):
            if p.is_dir() or ".git" in p.parts or "__pycache__" in p.parts:
                continue
            txt = p.read_text(encoding="utf-8", errors="replace")
            for tok in forbidden:
                self.assertNotIn(tok, txt, msg=f"Private token {tok!r} leaked into {p.relative_to(REPO_ROOT)}")
            if p.name == "test_miner.py":
                continue
            self.assertEqual(
                scan_for_leaks(txt, home_username=cur_user or None),
                [],
                msg=f"PII/secret leak in {p.relative_to(REPO_ROOT)}",
            )


class TestDiscoverIngestExportVerify(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_step0_discover_ingest_idempotent_and_spoiler_free_export(self) -> None:
        fake_home = self.root / "home"
        ws = self.root / "workspace"
        (fake_home / ".claude" / "projects" / "projA").mkdir(parents=True)
        (fake_home / ".gemini" / "antigravity" / "brain" / "conv1" / ".system_generated" / "logs").mkdir(parents=True)
        (fake_home / ".gemini" / "antigravity" / "brain" / "conv_sealed" / ".system_generated" / "logs").mkdir(parents=True)

        # Synthetic Claude Code log (includes non-dict JSONL lines to verify robustness)
        claude_log = fake_home / ".claude" / "projects" / "projA" / "sess1.jsonl"
        claude_lines = [
            "123",
            "null",
            '["not", "a", "dict"]',
            '"just a string"',
            json.dumps({"type": "user", "timestamp": "2026-12-30T10:00:00Z", "message": {"role": "user", "content": "Please sync every config file and verify all tests pass."}}),
            json.dumps({"type": "assistant", "timestamp": "2026-12-30T10:00:10Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "Done! Contact dev@private.io for details."}]}}),
            json.dumps({"type": "user", "timestamp": "2026-12-30T10:01:00Z", "message": {"role": "user", "content": "That's wrong, you missed a file and it is still broken!"}}),
        ]
        claude_log.write_text("\n".join(claude_lines), encoding="utf-8")

        # Synthetic AGY log (consecutive corrections + real blank stop + benign bg-wait blank yield)
        agy_log = fake_home / ".gemini" / "antigravity" / "brain" / "conv1" / ".system_generated" / "logs" / "transcript.jsonl"
        agy_lines = [
            {"step_index": 1, "type": "USER_INPUT", "created_at": "2026-12-30T11:00:00Z", "content": "<USER_REQUEST>\nCan we turn this local workflow into an open-source skill?\n</USER_REQUEST>"},
            {"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": "2026-12-30T11:00:05Z", "content": "No, because it depends on hardcoded paths and " + "sk-" + "proj-SECRET1234567890abcdefg."},
            {"step_index": 3, "type": "USER_INPUT", "created_at": "2026-12-30T11:00:30Z", "content": "<USER_REQUEST>\nThat is your blind spot! Why not discover paths dynamically in Step 0?\n</USER_REQUEST>"},
            {"step_index": 4, "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": "2026-12-30T11:00:40Z", "content": "Here is an opaque jargon-filled protocol matrix for you to select."},
            {"step_index": 5, "type": "USER_INPUT", "created_at": "2026-12-30T11:00:50Z", "content": "<USER_REQUEST>\nUse plain english please, this is too complicated.\n</USER_REQUEST>"},
            {"step_index": 6, "type": "PLANNER_RESPONSE", "status": "DONE", "output_tokens": 500, "thinking": "Thinking block that never emits user text...", "tool_calls": [], "content": "\n", "created_at": "2026-12-30T11:01:00Z"},
            {"step_index": 7, "type": "GENERIC", "content": "Tool is running as a background task with task id: conv1/task-7", "created_at": "2026-12-30T11:01:05Z"},
            {"step_index": 8, "type": "PLANNER_RESPONSE", "status": "DONE", "output_tokens": 200, "thinking": "Waiting for background task...", "tool_calls": [], "content": "\n", "created_at": "2026-12-30T11:01:06Z"},
            {"step_index": 9, "type": "SYSTEM_MESSAGE", "content": "Task finished", "created_at": "2026-12-30T11:01:20Z"},
        ]
        agy_log.write_text("\n".join(json.dumps(x) for x in agy_lines), encoding="utf-8")

        # Sealed AGY conversation (must be blocked)
        sealed_log = fake_home / ".gemini" / "antigravity" / "brain" / "conv_sealed" / ".system_generated" / "logs" / "transcript.jsonl"
        sealed_log.write_text(json.dumps({"type": "USER_INPUT", "content": "CONFIDENTIAL_TOKEN_XYZ payload"}), encoding="utf-8")

        # Synthetic Git repo
        repo = ws / "demo-service"
        _init_git_repo(repo)
        _git_commit(repo, "main.py", "v = 0\n", "feat: init")
        for i in range(4):
            _git_commit(repo, "main.py", f"v = {i + 1}\n", f"fix: patch bug {i + 1}")

        # Synthetic review dir + notes file
        rdir = self.root / "reviews"
        rdir.mkdir()
        (rdir / "r1-verdict.md").write_text("VERDICT: BLOCK\nMissing auth check for admin@real.io.\n", encoding="utf-8")
        (rdir / "r2-verdict.md").write_text("VERDICT: PASS\nLooks good.\n", encoding="utf-8")
        nfile = self.root / "ISSUES.md"
        nfile.write_text("- [example] sample line\n- Real production issue with timeout on checkout\n- CONFIDENTIAL_TOKEN_XYZ secret note\n", encoding="utf-8")

        # Step 0: Dynamic discovery
        manifest = miner_db.discover_sources(
            workspaces=[ws],
            review_dirs=[rdir],
            notes_files=[nfile],
            home_dir=fake_home,
        )
        manifest["sealed_patterns"] = ["CONFIDENTIAL_TOKEN_XYZ"]
        manifest_path = self.root / "sources.json"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        # Step 1 & 2: First ingest
        db_path = self.root / "issues.db"
        res1 = miner_db.ingest_from_manifest(db_path, manifest_path)
        self.assertGreaterEqual(res1["new_events_total"], 8)
        # Only 2 eval_ready events (step 5 consecutive correction must be eval_ready=0!)
        self.assertEqual(res1["db_totals"]["eval_ready_events"], 2)

        # Verify passes with 0 leaks, 0 sealed hits, 100% conservation, real FTS5 integrity-check
        ver1 = miner_db.verify_db(db_path, sealed_patterns=manifest["sealed_patterns"])
        self.assertTrue(ver1["PASS"], msg=f"verify failed: {ver1}")
        self.assertEqual(ver1["sealed_hits"], 0)
        self.assertEqual(ver1["leak_hits_count"], 0)
        if ver1["fts_available"]:
            self.assertEqual(ver1["fts_integrity"], "ok")

        # Verify silent blank stop caught ONLY step 6 (not step 8 bg wait)
        conn = miner_db.connect_db(db_path)
        try:
            blank_cnt = conn.execute(
                "SELECT occurrence_count FROM root_issues WHERE root_issue_id = 'root_silent_blank_stop'"
            ).fetchone()["occurrence_count"]
            self.assertEqual(blank_cnt, 1)
        finally:
            conn.close()

        # Re-run ingest: 100% idempotent (0 new events, 0 re-scanned files)
        res2 = miner_db.ingest_from_manifest(db_path, manifest_path)
        self.assertEqual(res2["new_events_total"], 0)
        self.assertEqual(res2["db_totals"], res1["db_totals"])
        self.assertEqual(res2["by_source"]["antigravity_brain"]["files_scanned"], 0)
        self.assertEqual(res2["by_source"]["claude_code"]["files_scanned"], 0)

        # Export-eval: deduped per session, capped <= 30, 0 spoiler leakage & 0 post-hoc labels
        out_dir = self.root / "eval_export"
        exp = miner_db.export_eval_pack(db_path, out_dir, limit=50)
        self.assertEqual(exp["limit_cap"], 30)
        self.assertEqual(exp["case_count"], 2)
        blind_cases = json.loads((out_dir / "blind_cases.json").read_text(encoding="utf-8"))
        answer_key = json.loads((out_dir / "answer_key.json").read_text(encoding="utf-8"))
        blind_txt = (out_dir / "blind_cases.json").read_text(encoding="utf-8")

        # Neither turn 1 correction nor turn 2 correction may appear in blind_cases.json
        self.assertNotIn("blind spot", blind_txt.lower())
        self.assertNotIn("plain english please", blind_txt.lower())
        self.assertNotIn("still broken", blind_txt.lower())
        for case in blind_cases:
            for forbidden_key in ("human_correction_redacted", "root_issue_id", "problem_kind", "severity"):
                self.assertNotIn(forbidden_key, case)
        # Answer key retains the post-hoc labels cleanly
        for ans in answer_key:
            for expected_key in ("root_issue_id", "problem_kind", "severity", "human_correction_redacted"):
                self.assertIn(expected_key, ans)

    def test_same_named_git_repos_and_same_named_logs_do_not_collide(self) -> None:
        fake_home = self.root / "home"
        ws = self.root / "ws"
        # Two different directories with identical repo name "app"
        repo_a = ws / "team_a" / "app"
        repo_b = ws / "team_b" / "app"
        _init_git_repo(repo_a)
        _init_git_repo(repo_b)
        _git_commit(repo_a, "a.py", "1\n", "fix: team a bug")
        _git_commit(repo_b, "b.py", "2\n", "fix: team b bug")

        # Two different project dirs with identical log filename "sess1.jsonl" & identical line numbers
        (fake_home / ".claude" / "projects" / "projA").mkdir(parents=True)
        (fake_home / ".claude" / "projects" / "projB").mkdir(parents=True)
        for proj, topic in (("projA", "database schema migration"), ("projB", "frontend router redirect")):
            p = fake_home / ".claude" / "projects" / proj / "sess1.jsonl"
            lines = [
                {"type": "user", "timestamp": "2026-12-30T10:00:00Z", "message": {"role": "user", "content": f"Please carefully update the {topic} configuration."}},
                {"type": "assistant", "timestamp": "2026-12-30T10:00:10Z", "message": {"role": "assistant", "content": [{"type": "text", "text": f"All done with {topic} changes!"}]}},
                {"type": "user", "timestamp": "2026-12-30T10:01:00Z", "message": {"role": "user", "content": f"That's wrong, you missed {topic} validation!"}},
            ]
            p.write_text("\n".join(json.dumps(x) for x in lines), encoding="utf-8")

        manifest = miner_db.discover_sources(workspaces=[ws], home_dir=fake_home)
        git_names = [s["name"] for s in manifest["sources"] if s["kind"] == "git_repo"]
        self.assertEqual(len(git_names), 2)
        self.assertEqual(len(set(git_names)), 2)

        manifest_path = self.root / "sources.json"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        db_path = self.root / "issues.db"
        miner_db.ingest_from_manifest(db_path, manifest_path)

        conn = miner_db.connect_db(db_path)
        try:
            git_cnt = conn.execute("SELECT COUNT(*) FROM issue_events WHERE source_type = 'git_repo'").fetchone()[0]
            log_cnt = conn.execute("SELECT COUNT(*) FROM issue_events WHERE source_type = 'claude_code'").fetchone()[0]
            self.assertEqual(git_cnt, 2)
            self.assertEqual(log_cnt, 2)
        finally:
            conn.close()

        # Both projA/sess1.jsonl and projB/sess1.jsonl should export as 2 distinct sessions
        exp = miner_db.export_eval_pack(db_path, self.root / "eval_out", limit=10)
        self.assertEqual(exp["case_count"], 2)

    def test_backfilled_older_file_recovered_unreadable_file_and_appended_loop_upgrade(self) -> None:
        log_dir = self.root / "logs"
        log_dir.mkdir()
        newer = log_dir / "newer.jsonl"
        newer.write_text(
            "\n".join(
                json.dumps({"type": "user", "timestamp": f"2026-12-30T10:00:0{i}Z", "message": {"role": "user", "content": [{"type": "tool_result", "is_error": True, "content": "Error: ECONNRESET timeout"}]}})
                for i in range(2)
            )
            + "\n",
            encoding="utf-8",
        )
        # Unreadable file (simulated via chmod 000 when non-root, plus mock fallback)
        locked = log_dir / "locked.jsonl"
        locked.write_text(
            json.dumps({"type": "user", "timestamp": "2026-12-30T10:00:00Z", "message": {"role": "user", "content": [{"type": "tool_result", "is_error": True, "content": "Error: 429 rate limit exceeded"}]}})
            + "\n",
            encoding="utf-8",
        )

        manifest = {
            "manifest_version": 1,
            "generated_at": "2026-12-31T00:00:00Z",
            "watermark_cutoff": None,
            "sealed_patterns": [],
            "sources": [{"name": "custom_claude", "kind": "claude_code", "path": str(log_dir), "enabled": True}],
            "unreadable_boundaries": [],
        }
        mpath = self.root / "sources.json"
        mpath.write_text(json.dumps(manifest), encoding="utf-8")
        db_path = self.root / "issues.db"

        orig_read_text = Path.read_text

        def flaky_read_text(self_path: Path, *args, **kwargs):
            if self_path.name == "locked.jsonl":
                raise PermissionError("Simulated permission denied")
            return orig_read_text(self_path, *args, **kwargs)

        # Run 1: locked.jsonl fails read; newer.jsonl has 2 errors -> tool_error (x2)
        with mock.patch.object(Path, "read_text", flaky_read_text):
            miner_db.ingest_from_manifest(db_path, mpath)

        conn = miner_db.connect_db(db_path)
        try:
            ev = conn.execute("SELECT detection_channel, title FROM issue_events WHERE source_type = 'claude_code'").fetchall()
            self.assertEqual(len(ev), 1)
            self.assertEqual(ev[0]["detection_channel"], "tool_error")
            self.assertIn("(x2)", ev[0]["title"])
            wm1 = conn.execute("SELECT * FROM scan_watermarks WHERE source_name = 'custom_claude'").fetchone()
            self.assertEqual((wm1["discovered_count"], wm1["included_count"], wm1["sealed_or_unreadable_count"]), (2, 1, 1))
        finally:
            conn.close()

        # Backfill a file with an OLDER mtime than newer.jsonl
        older = log_dir / "older_backfill.jsonl"
        older.write_text(
            json.dumps({"type": "user", "timestamp": "2026-12-28T08:00:00Z", "message": {"role": "user", "content": [{"type": "tool_result", "is_error": True, "content": "Error: permission denied by hook"}]}})
            + "\n",
            encoding="utf-8",
        )
        old_ts = 1700000000.0
        os.utime(older, (old_ts, old_ts))

        # Append 2 more identical errors to newer.jsonl -> must upgrade in place from tool_error to repeat_loop (x4)
        with newer.open("a", encoding="utf-8") as f:
            for i in range(2, 4):
                f.write(
                    json.dumps({"type": "user", "timestamp": f"2026-12-30T10:00:0{i}Z", "message": {"role": "user", "content": [{"type": "tool_result", "is_error": True, "content": "Error: ECONNRESET timeout"}]}})
                    + "\n"
                )

        # Run 2: locked.jsonl is now readable (without mtime change!), older_backfill.jsonl is present, newer.jsonl appended
        miner_db.ingest_from_manifest(db_path, mpath)

        conn = miner_db.connect_db(db_path)
        try:
            rows = conn.execute("SELECT source_ref, detection_channel, title FROM issue_events WHERE source_type = 'claude_code' ORDER BY source_ref").fetchall()
            self.assertEqual(len(rows), 3)  # locked + older_backfill + upgraded newer (NO duplicate stale tool_error!)
            newer_rows = [r for r in rows if "newer.jsonl" in r["source_ref"]]
            self.assertEqual(len(newer_rows), 1)
            self.assertEqual(newer_rows[0]["detection_channel"], "repeat_loop")
            self.assertIn("(x4)", newer_rows[0]["title"])
            wm2 = conn.execute("SELECT * FROM scan_watermarks WHERE source_name = 'custom_claude'").fetchone()
            self.assertEqual((wm2["discovered_count"], wm2["included_count"], wm2["sealed_or_unreadable_count"]), (3, 3, 0))
        finally:
            conn.close()
        self.assertTrue(miner_db.verify_db(db_path)["PASS"])

    def test_cross_batch_git_hotspot_and_git_failure_safety(self) -> None:
        repo = self.root / "inc_repo"
        _init_git_repo(repo)
        manifest = {
            "manifest_version": 1,
            "generated_at": "2026-12-31T00:00:00Z",
            "watermark_cutoff": None,
            "sealed_patterns": [],
            "sources": [{"name": "git_repo:inc_repo", "kind": "git_repo", "path": str(repo), "enabled": True}],
            "unreadable_boundaries": [],
        }
        mpath = self.root / "sources.json"
        mpath.write_text(json.dumps(manifest), encoding="utf-8")
        db_path = self.root / "issues.db"

        # 4 separate incremental ingests with mixed timezone offsets (earlier +08 vs later Z)
        dates = [
            "2026-12-30T10:00:00+08:00",  # 02:00:00Z (earliest!)
            "2026-12-30T03:00:00Z",
            "2026-12-30T04:00:00Z",
            "2026-12-30T05:00:00Z",
        ]
        for i, d_iso in enumerate(dates, 1):
            _git_commit(repo, "core.py", f"v = {i}\n", f"fix: incremental patch {i}", date_iso=d_iso)
            miner_db.ingest_from_manifest(db_path, mpath)

        conn = miner_db.connect_db(db_path)
        try:
            hot = conn.execute(
                "SELECT root_issue_id, occurrence_count, first_seen, last_seen FROM root_issues WHERE root_issue_id LIKE 'root_git_hotspot_%'"
            ).fetchone()
            self.assertIsNotNone(hot)
            # All 4 historical commits across 4 separate batches are linked to the hotspot root!
            self.assertEqual(hot["occurrence_count"], 4)
            # Timezone normalization: 10:00+08 -> 02:00Z must be first_seen, 05:00Z must be last_seen
            self.assertEqual(hot["first_seen"], "2026-12-30T02:00:00Z")
            self.assertEqual(hot["last_seen"], "2026-12-30T05:00:00Z")
            head_before = conn.execute("SELECT last_watermark FROM scan_watermarks WHERE source_name = 'git_repo:inc_repo'").fetchone()[0]
        finally:
            conn.close()

        # Simulate git log failure on a new commit -> HEAD watermark must NOT advance!
        _git_commit(repo, "core.py", "v = 5\n", "fix: commit during git outage")
        orig_run_git = miner_db._run_git

        def failing_log_git(repo_p: Path, args: list[str]):
            if args and args[0] == "log":
                return 128, "", "fatal: simulated git log error"
            return orig_run_git(repo_p, args)

        with mock.patch.object(miner_db, "_run_git", side_effect=failing_log_git):
            res_fail = miner_db.ingest_from_manifest(db_path, mpath)
        self.assertIn("error", res_fail["by_source"]["git_repo:inc_repo"])

        conn = miner_db.connect_db(db_path)
        try:
            head_after_fail = conn.execute("SELECT last_watermark FROM scan_watermarks WHERE source_name = 'git_repo:inc_repo'").fetchone()[0]
            self.assertEqual(head_after_fail, head_before)
        finally:
            conn.close()

        # Once git recovers, the 5th commit is ingested cleanly
        res_recover = miner_db.ingest_from_manifest(db_path, mpath)
        self.assertEqual(res_recover["new_events_total"], 1)

        # Simulate missing git executable (FileNotFoundError) in discover_sources
        with mock.patch.object(subprocess, "run", side_effect=FileNotFoundError("git not found")):
            disc_missing = miner_db.discover_sources(workspaces=[self.root], home_dir=self.root / "empty_home")
        self.assertTrue(any(b["name"] == "git_executable_missing" for b in disc_missing["unreadable_boundaries"]))

    def test_review_verdict_upsert_and_notes_content_fingerprint_dedup(self) -> None:
        rdir = self.root / "rev"
        rdir.mkdir()
        rfile = rdir / "r1-verdict.md"
        rfile.write_text("VERDICT: REVISE_REQUIRED\nPlease improve error handling.\n", encoding="utf-8")

        nfile = self.root / "NOTES.md"
        nfile.write_text(
            "- First stable issue with enough characters to be indexed cleanly in the database version A\n"
            "- Second stable issue with enough characters to survive line shift without duplicating\n",
            encoding="utf-8",
        )

        manifest = {
            "manifest_version": 1,
            "generated_at": "2026-12-31T00:00:00Z",
            "watermark_cutoff": None,
            "sealed_patterns": [],
            "sources": [
                {"name": "rev_src", "kind": "review_doc", "path": str(rdir), "enabled": True},
                {"name": "note_src", "kind": "notes", "path": str(nfile), "enabled": True},
            ],
            "unreadable_boundaries": [],
        }
        mpath = self.root / "sources.json"
        mpath.write_text(json.dumps(manifest), encoding="utf-8")
        db_path = self.root / "issues.db"

        miner_db.ingest_from_manifest(db_path, mpath)

        # 1. Escalate review doc from REVISE_REQUIRED -> BLOCK
        rfile.write_text("VERDICT: BLOCK\nCritical security regression found!\n", encoding="utf-8")
        # 2. Insert a new note line at top AND edit text AFTER char 40 of first note
        nfile.write_text(
            "- Newly inserted top bullet issue that shifts all line numbers downward cleanly\n"
            "- First stable issue with enough characters to be indexed cleanly in the database version B_EDITED\n"
            "- Second stable issue with enough characters to survive line shift without duplicating\n",
            encoding="utf-8",
        )

        miner_db.ingest_from_manifest(db_path, mpath)

        conn = miner_db.connect_db(db_path)
        try:
            rev_row = conn.execute("SELECT root_issue_id, severity, title FROM issue_events WHERE source_type = 'review_doc'").fetchone()
            self.assertEqual(rev_row["root_issue_id"], "root_review_block")
            self.assertEqual(rev_row["severity"], "P0")
            self.assertIn("BLOCK", rev_row["title"])

            note_rows = conn.execute("SELECT human_correction_redacted FROM issue_events WHERE source_type = 'notes'").fetchall()
            texts = [r["human_correction_redacted"] for r in note_rows]
            # Exactly 3 note events (no duplicate for shifted line 2; old version A replaced by version B_EDITED)
            self.assertEqual(len(texts), 3)
            self.assertTrue(any("version B_EDITED" in t for t in texts))
            self.assertFalse(any("version A" in t for t in texts))
        finally:
            conn.close()
        self.assertTrue(miner_db.verify_db(db_path)["PASS"])

    def test_export_eval_no_limit5_bias_and_no_fts5_fallback(self) -> None:
        db_path = self.root / "nofts.db"
        # Initialize explicitly without FTS5 to verify graceful fallback
        miner_db.init_db(db_path, enable_fts5=False)
        conn = miner_db.connect_db(db_path)
        redactor = EntityRedactor()
        try:
            miner_db.ensure_canonical_roots(conn, redactor, [])
            # Insert 25 events in heavy session S0 (newest) + 2 events in older sessions S1, S2
            for i in range(25):
                miner_db.insert_event(
                    conn,
                    redactor,
                    [],
                    event_id=f"ev_heavy_{i}",
                    root_issue_id="root_ai_blind_spot",
                    occurred_at=f"2026-12-30T12:{i:02d}:00Z",
                    source_type="claude_code",
                    source_ref=f"claude_code/heavy.jsonl#L{i + 1}",
                    project="demo",
                    problem_kind="ai_behavior",
                    detection_channel="user_correction",
                    severity="P1",
                    title=f"heavy event {i}",
                    raw_input="Original user prompt for heavy session",
                    raw_bad_output="Flawed AI output with specific keyword unicorn_fallback",
                    human_correction="Correction text that must stay isolated from blind cases",
                    eval_ready=1,
                )
            for idx in (1, 2):
                miner_db.insert_event(
                    conn,
                    redactor,
                    [],
                    event_id=f"ev_other_{idx}",
                    root_issue_id="root_ai_missed_detail",
                    occurred_at=f"2026-12-29T10:0{idx}:00Z",
                    source_type="claude_code",
                    source_ref=f"claude_code/other_{idx}.jsonl#L1",
                    project="demo",
                    problem_kind="ai_behavior",
                    detection_channel="user_correction",
                    severity="P1",
                    title=f"other session {idx}",
                    raw_input=f"Original user prompt for other session {idx}",
                    raw_bad_output=f"Flawed AI output for other session {idx}",
                    human_correction=f"Human correction for other session {idx}",
                    eval_ready=1,
                )
            miner_db.refresh_root_aggregates(conn)
            conn.commit()
        finally:
            conn.close()

        # Query works via LIKE fallback when FTS5 table is absent
        qres = miner_db.run_query(db_path, q="unicorn_fallback", limit=5)
        self.assertEqual(len(qres), 5)

        # Verify passes gracefully when FTS5 is absent
        ver = miner_db.verify_db(db_path)
        self.assertTrue(ver["PASS"], msg=f"verify without FTS5 failed: {ver}")
        self.assertFalse(ver["fts_available"])

        # export-eval with limit=3 MUST find all 3 sessions even though 25 events (> 3*5=15) belong to heavy.jsonl
        exp = miner_db.export_eval_pack(db_path, self.root / "eval_bias", limit=3)
        self.assertEqual(exp["case_count"], 3)
        b_cases = json.loads((self.root / "eval_bias" / "blind_cases.json").read_text(encoding="utf-8"))
        # Opaque case_id hides source_type and project is anonymized by default
        for bc in b_cases:
            self.assertNotIn("claude_code", bc["case_id"])
            self.assertTrue(bc["project"].startswith("[PROJECT_"))

    def test_r1_blind_review_hardening_sealed_purge_verdict_and_stale_prune(self) -> None:
        log_dir = self.root / "logs_r1"
        log_dir.mkdir()
        f1 = log_dir / "s1.jsonl"
        f1.write_text(
            json.dumps({"type": "user", "timestamp": "2026-12-30T10:00:00Z", "message": {"role": "user", "content": [{"type": "tool_result", "is_error": True, "content": "Error: ECONNRESET secret_proj_zeta timeout"}]}}) + "\n",
            encoding="utf-8",
        )
        rdir = self.root / "rev_r1"
        rdir.mkdir()
        # REVISE_REQUIRED doc with "BLOCKERS: none" must NOT escalate to BLOCK/P0
        r_revise = rdir / "r1-verdict.md"
        r_revise.write_text("VERDICT: REVISE_REQUIRED\n\n### BLOCKERS\nNone.\n\n### MINORS\nPolish docs.\n", encoding="utf-8")
        # Multi-round doc with earlier PASS then later BLOCK must parse as BLOCK
        r_multi = rdir / "r2-verdict.md"
        r_multi.write_text("Round 1\nVERDICT: PASS\n\nRound 2\nVERDICT: BLOCK\nRegression found.\n", encoding="utf-8")

        # Git repo with sealed touched file path must not fail FK or leak path
        repo = self.root / "git_sealed"
        _init_git_repo(repo)
        for i in range(4):
            _git_commit(repo, "secret_proj_zeta.py", f"x = {i}\n", f"fix: update file {i}")
        _git_commit(repo, "public.py", "y = 1\n", "fix: public fix")

        manifest = {
            "manifest_version": 1,
            "generated_at": "2026-12-31T00:00:00Z",
            "watermark_cutoff": None,
            "sealed_patterns": [],
            "sources": [
                {"name": "logs_s", "kind": "claude_code", "path": str(log_dir), "enabled": True},
                {"name": "rev_s", "kind": "review_doc", "path": str(rdir), "enabled": True},
                {"name": "git_s", "kind": "git_repo", "path": str(repo), "enabled": True},
            ],
            "unreadable_boundaries": [],
        }
        mpath = self.root / "sources.json"
        mpath.write_text(json.dumps(manifest), encoding="utf-8")
        db_path = self.root / "issues.db"

        miner_db.ingest_from_manifest(db_path, mpath)
        conn = miner_db.connect_db(db_path)
        try:
            r1_row = conn.execute("SELECT root_issue_id, severity FROM issue_events WHERE source_ref = 'r1-verdict.md'").fetchone()
            self.assertEqual(r1_row["root_issue_id"], "root_review_revise")
            self.assertEqual(r1_row["severity"], "P1")
            r2_row = conn.execute("SELECT root_issue_id, severity FROM issue_events WHERE source_ref = 'r2-verdict.md'").fetchone()
            self.assertEqual(r2_row["root_issue_id"], "root_review_block")
            self.assertEqual(r2_row["severity"], "P0")
        finally:
            conn.close()

        # Now add sealed_patterns AFTER first ingest -> unchanged files MUST be rescanned & purged!
        manifest["sealed_patterns"] = ["secret_proj_zeta"]
        mpath.write_text(json.dumps(manifest), encoding="utf-8")
        res_purge = miner_db.ingest_from_manifest(db_path, mpath)
        self.assertGreater(res_purge["purged_sealed_events"], 0)

        # verify without explicit --manifest still enforces DB-persisted sealed_patterns + VACUUM safe FTS5!
        conn = miner_db.connect_db(db_path)
        try:
            conn.execute("VACUUM")
        finally:
            conn.close()
        ver = miner_db.verify_db(db_path)
        self.assertTrue(ver["PASS"], msg=f"verify after sealed purge + VACUUM failed: {ver}")
        self.assertEqual(ver["sealed_patterns_checked"], 1)
        self.assertEqual(ver["sealed_hits"], 0)

        # Delete r1-verdict.md from disk -> stale event and scanned_files row must be pruned cleanly
        r_revise.unlink()
        miner_db.ingest_from_manifest(db_path, mpath)
        conn = miner_db.connect_db(db_path)
        try:
            gone = conn.execute("SELECT COUNT(*) FROM issue_events WHERE source_ref = 'r1-verdict.md'").fetchone()[0]
            self.assertEqual(gone, 0)
        finally:
            conn.close()
        self.assertTrue(miner_db.verify_db(db_path)["PASS"])

        # CLI missing --db / missing --manifest returns non-zero exit code cleanly
        self.assertEqual(miner_db.main(["verify", "--db", str(self.root / "does_not_exist.db")]), 1)
        self.assertEqual(miner_db.main(["verify", "--db", str(db_path), "--manifest", str(self.root / "missing.json")]), 1)

    def test_r2_redactor_hardening_all_bypass_vectors(self) -> None:
        import unicodedata

        # Short HMAC key rejected
        with self.assertRaises(ValueError):
            EntityRedactor(secret_key=b"")
        with self.assertRaises(ValueError):
            EntityRedactor(secret_key=b"short")

        r = EntityRedactor(secret_key=b"k" * 32, home_username="john-doe")

        leak_cases = [
            # Pack 1 Blocker 1: Cookie headers
            ("Cookie: theme=dark; connect.sid=s%3AabcSECRET123", "abcSECRET123", "COOKIE"),
            ("Cookie: _ga=GA1.2.345; JSESSIONID=9F8E7D6C5B4A", "9F8E7D6C5B4A", "COOKIE"),
            ('{"Cookie": "sid=abc987654321; csrf=xyz123456"}', "abc987654321", "COOKIE"),
            (r'{\"Cookie\": \"sid=escaped98765; b=2\"}', "escaped98765", "COOKIE"),
            # Pack 1 Blocker 2: Auth headers
            ('{"Authorization": "Basic dXNlcjpwYXNzd29yZA=="}', "dXNlcjpwYXNzd29yZA==", "AUTH_HEADER"),
            ("Authorization: my-raw-token-998877", "my-raw-token-998877", "AUTH_HEADER"),
            # Pack 1 Blocker 3: KV secrets
            (r'\"password\": \"hunter2secret\"', "hunter2secret", "KV_SECRET"),
            ('password := "hunter2secret"', "hunter2secret", "KV_SECRET"),
            ("password == 'hunter2secret'", "hunter2secret", "KV_SECRET"),
            ("'password' => 'hunter2secret'", "hunter2secret", "KV_SECRET"),
            ('password: str = "hunter2secret"', "hunter2secret", "KV_SECRET"),
            ('token: string = "realsecretval99"', "realsecretval99", "KV_SECRET"),
            ('"SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCY"', "wJalrXUtnFEMI", "KV_SECRET"),
            ("PGPASSWORD=pgSuperSecret99", "pgSuperSecret99", "KV_SECRET"),
            ('dbPassword: "dbSuperSecret99"', "dbSuperSecret99", "KV_SECRET"),
            ("account_key=acctSecretKey99", "acctSecretKey99", "KV_SECRET"),
            # Pack 1 Blocker 4: Home paths (dash-encoded, WSL, Git Bash, Docker, escaped Win, spaced Win, Unicode)
            ("~/.claude/projects/-Users-alice-work-app/x.jsonl", "alice", "HOME_PATH"),
            ("~/.claude/projects/-Users-john-doe-work/x.jsonl", "john-doe", "HOME_PATH"),
            ("/c/Users/alice/repo/main.py", "alice", "HOME_PATH"),
            ("/mnt/c/Users/alice/repo/main.py", "alice", "HOME_PATH"),
            ("docker -v /Users/alice:/work", "alice", "HOME_PATH"),
            (r"C:\\Users\\alice\\repo", "alice", "HOME_PATH"),
            (r"C:\Users\John Smith\repo", "John Smith", "HOME_PATH"),
            ("/home/张三/work/app.py", "张三", "HOME_PATH"),
            # Pack 1 Blocker 5: URI userinfo passwords
            ("postgres://app:s3cret@my_db:5432/app", "s3cret", "URI_PASSWORD"),
            ("redis://:s3cret@10.0.0.1，报错", "s3cret", "URI_PASSWORD"),
            ("postgres://u:s3cret@${DB_HOST}/x", "s3cret", "URI_PASSWORD"),
            ("postgres://u:s3cret@host?ssl=1", "s3cret", "URI_PASSWORD"),
            # Pack 1 Minors: PGP, orphaned END, new provider tokens, PII formats
            ("-----BEGIN PGP PRIVATE KEY BLOCK-----\nxsBNBF...\n-----END PGP PRIVATE KEY BLOCK-----", "xsBNBF", "PEM_PRIVATE_KEY"),
            ("MIIEowIBAAKCAQEA1234567890abcdef\n-----END RSA PRIVATE KEY-----", "MIIEowIBAAKCAQEA", "PEM_PRIVATE_KEY"),
            ("npm" + "_1234567890abcdefghijklmnop", "npm" + "_1234567890", "NPM_TOKEN"),
            ("pypi" + "-AgEIcHlwaS5vcmc1234567890abcdef", "pypi" + "-AgEI", "PYPI_TOKEN"),
            ("xapp-1-A0123456789-9876543210-abcdef", "xapp-1-", "SLACK_TOKEN"),
            ("ya29.a0AfH6SMBx1234567890abcdef", "ya29.a0Af", "GOOGLE_KEY"),
            ("GOCSPX-1234567890abcdefghijklmn", "GOCSPX-", "GOOGLE_KEY"),
            ("phone 138-0013-8000", "138-0013-8000", "PHONE"),
            ("card 6222 0212 3456 7890", "6222 0212 3456 7890", "BANK_CARD"),
            ("card number: 4111-1111-1111-1111", "4111-1111-1111-1111", "BANK_CARD"),
            ("alice@corp.io-backup", "alice@corp.io", "EMAIL"),
        ]
        for raw, secret_sub, expected_cat in leak_cases:
            leaks = scan_for_leaks(raw)
            self.assertIn(expected_cat, leaks, msg=f"scan_for_leaks missed {expected_cat} in {raw!r} (got {leaks})")
            redacted = r.redact(raw)
            self.assertNotIn(secret_sub, redacted, msg=f"redact() left {secret_sub!r} in {redacted!r}")
            self.assertEqual(scan_for_leaks(redacted), [], msg=f"residual leak after redact({raw!r}) -> {redacted!r}")

        # False-positive safety: code expressions, PascalCase type annotations, SSH git remotes
        safe_code = "const token = await getToken(); function f(session: Session) { return 'git@github.com:org/repo.git'; }"
        self.assertEqual(r.redact(safe_code), safe_code)
        self.assertEqual(scan_for_leaks(safe_code), [])

        # NFKC normalization prevents NFD macOS path bypass
        nfd_path = unicodedata.normalize("NFD", "/tmp/café-secret/file.md")
        nfc_pat = unicodedata.normalize("NFC", "café-secret")
        self.assertTrue(matches_sealed("", nfd_path, [nfc_pat]))

    def test_r2_engine_part1_redaction_sealing_ids_and_cutoff(self) -> None:
        # 1. Truncation must happen AFTER redaction (no secret fragments at tail slice!)
        r = EntityRedactor(secret_key=b"a" * 32)
        long_secret_text = ("A" * 2990) + " " + "sk-" + "proj-SECRET1234567890abcdefghij"
        clipped = miner_db.clean_redact(r, long_secret_text, max_len=200)
        self.assertNotIn("SECRET123456", clipped)
        self.assertEqual(scan_for_leaks(clipped), [])

        # 2. JSON \uXXXX escaped sealed term, dash-encoded path hiding, ms epoch, lone surrogate, U+2028, cutoff
        d1 = self.root / "extra_a" / "-Users-alice-AcmeSecret"
        d2 = self.root / "extra_b"
        d1.mkdir(parents=True)
        d2.mkdir(parents=True)

        # File with JSON-escaped Chinese sealed term \u673a\u5bc6\u9879\u76ee ("机密项目") + an earlier benign error
        escaped_sealed = d1 / "escaped.jsonl"
        escaped_lines = [
            json.dumps({"type": "user", "timestamp": 1735689600000, "message": {"role": "user", "content": [{"type": "tool_result", "is_error": True, "content": "Error: ECONNRESET timeout"}]}}),
            json.dumps({"type": "user", "timestamp": 1735689605000, "message": {"role": "user", "content": "内部代号 机密项目 请勿泄露"}}, ensure_ascii=True),
        ]
        escaped_sealed.write_text("\n".join(escaped_lines) + "\n", encoding="utf-8")

        # Same-named session.jsonl in two separate extra-log dirs (must NOT collide on event_id!)
        # Also tests ms epoch, lone surrogate, U+2028 inside JSON string, long prompt context (>1500 chars)
        long_prompt = "Please review this very long architecture specification. " + ("detail " * 250)
        for idx, base in enumerate((d1, d2), 1):
            p = base / "session.jsonl"
            # Manually craft JSON line with U+2028 inside string & UTF-8 BOM
            rows = [
                json.dumps({"type": "user", "timestamp": 1735689600000, "message": {"role": "user", "content": long_prompt}}),
                json.dumps({"type": "assistant", "timestamp": 1735689601000, "message": {"role": "assistant", "content": f"Sure thing\u2028reply {idx} with surrogate \ud83d done"}}),
                json.dumps({"type": "user", "timestamp": 1735689602000, "message": {"role": "user", "content": f"That's wrong! You missed validation in source {idx}"}}),
            ]
            p.write_text("\ufeff" + "\n".join(rows) + "\n", encoding="utf-8", errors="surrogatepass")

        # Old file to test watermark_cutoff persistence across force_rescan and recovery when cutoff lifted
        old_log = d2 / "old_cutoff.jsonl"
        old_log.write_text(
            json.dumps({"type": "user", "timestamp": "2025-01-01T00:00:00Z", "message": {"role": "user", "content": [{"type": "tool_result", "is_error": True, "content": "Error: 429 quota exceeded"}]}}) + "\n",
            encoding="utf-8",
        )
        old_ts = 1735700000.0  # 2025-01-01
        os.utime(old_log, (old_ts, old_ts))

        # Discover order independence for --extra-log-dir
        m_ab = miner_db.discover_sources(workspaces=[], extra_log_dirs=[("claude_code", d1.parent), ("claude_code", d2)], home_dir=self.root / "nohome")
        m_ba = miner_db.discover_sources(workspaces=[], extra_log_dirs=[("claude_code", d2), ("claude_code", d1.parent)], home_dir=self.root / "nohome")
        self.assertEqual({s["name"] for s in m_ab["sources"]}, {s["name"] for s in m_ba["sources"]})

        # Add sealed pattern "constraint" (matches canonical root_ai_blind_spot summary!) AND "机密项目"
        m_ab["sealed_patterns"] = ["机密项目", "constraint"]
        m_ab["watermark_cutoff"] = "2025-06-01T00:00:00Z"
        mpath = self.root / "sources_r2.json"
        mpath.write_text(json.dumps(m_ab, ensure_ascii=False, indent=2), encoding="utf-8")
        db_path = self.root / "r2.db"

        res1 = miner_db.ingest_from_manifest(db_path, mpath)
        self.assertFalse(res1["had_errors"])
        conn = miner_db.connect_db(db_path)
        try:
            # Both extra sources' session.jsonl persisted (2 events, no collision), escaped.jsonl fully sealed (0 events)
            evs = conn.execute("SELECT event_id, source_key, occurred_at, raw_input_redacted FROM issue_events").fetchall()
            self.assertEqual(len(evs), 2)
            for e in evs:
                self.assertEqual(e["occurred_at"], "2025-01-01T00:00:02Z")  # ms epoch normalized cleanly
                self.assertNotIn("alice", e["source_key"])
                self.assertNotIn("AcmeSecret", e["source_key"])
                self.assertIn("very long architecture specification", e["raw_input_redacted"])  # >1500 char prompt preserved!
            sf_paths = [r["file_rel_path"] for r in conn.execute("SELECT file_rel_path FROM scanned_files").fetchall()]
            self.assertTrue(all(fp.startswith("fp_") and "alice" not in fp and "AcmeSecret" not in fp for fp in sf_paths))
        finally:
            conn.close()
        self.assertTrue(miner_db.verify_db(db_path)["PASS"])

        # Trigger force_rescan by adding another sealed pattern: old_cutoff.jsonl must STAY skipped!
        m_ab["sealed_patterns"].append("another_sealed_token")
        mpath.write_text(json.dumps(m_ab, ensure_ascii=False, indent=2), encoding="utf-8")
        miner_db.ingest_from_manifest(db_path, mpath)
        conn = miner_db.connect_db(db_path)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM issue_events").fetchone()[0], 2)
        finally:
            conn.close()

        # Lift watermark_cutoff -> old_cutoff.jsonl MUST now be ingested!
        m_ab["watermark_cutoff"] = None
        mpath.write_text(json.dumps(m_ab, ensure_ascii=False, indent=2), encoding="utf-8")
        res_lift = miner_db.ingest_from_manifest(db_path, mpath)
        self.assertEqual(res_lift["new_events_total"], 1)

        # Temporarily unavailable source root must NOT wipe existing rows and must return error
        d2_moved = self.root / "extra_b_unmounted"
        d2.rename(d2_moved)
        try:
            res_unavail = miner_db.ingest_from_manifest(db_path, mpath)
            self.assertTrue(res_unavail["had_errors"])
            conn = miner_db.connect_db(db_path)
            try:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM issue_events").fetchone()[0], 3)
            finally:
                conn.close()
        finally:
            d2_moved.rename(d2)

        # Word-boundary classification checks
        self.assertEqual(miner_db.classify_error_text("blocked by hook guardrail"), "hook_block_or_false_positive")
        self.assertEqual(miner_db.classify_error_text("TypeError: typeof x is undefined"), "shell_cmd_nonzero_or_script_err")
        self.assertEqual(miner_db.infer_severity("UNIT test regression", default="P1"), "P1")
        self.assertEqual(miner_db.infer_problem_kind("fix specific edge case", "git_rework"), "code_bug")

    def test_r2_engine_part2_git_seal_per_source_digest_and_query(self) -> None:
        # 1. Parent-directory-only sealed Git repo + per-source seal digest survival across Git error
        repo = self.root / "clients" / "nda-client-x" / "api"
        _init_git_repo(repo)
        _git_commit(repo, "app.py", "a = 1\n", "fix: 请求超时了 fallback patch")

        repo2 = self.root / "public_repo"
        _init_git_repo(repo2)
        _git_commit(repo2, "main.py", "b = 1\n", "fix: patch secret_in_body\n\n" + ("x" * 1600) + "\nNDA_TAIL_MARKER")
        _git_commit(repo2, "main.py", "b = 2\n", "fix: benign second patch")

        nfile = self.root / "NOTES.md"
        nfile.write_text("- Sensitive project note that must vanish cleanly when deleted\n", encoding="utf-8")

        manifest = {
            "manifest_version": 1,
            "generated_at": "2026-12-31T00:00:00Z",
            "watermark_cutoff": None,
            "sealed_patterns": [],
            "sources": [
                {"name": "git_nda", "kind": "git_repo", "path": str(repo), "enabled": True},
                {"name": "git_pub", "kind": "git_repo", "path": str(repo2), "enabled": True},
                {"name": "notes_s", "kind": "notes", "path": str(nfile), "enabled": True},
            ],
            "unreadable_boundaries": [],
        }
        mpath = self.root / "sources_p3.json"
        mpath.write_text(json.dumps(manifest), encoding="utf-8")
        db_path = self.root / "p3.db"

        res1 = miner_db.ingest_from_manifest(db_path, mpath)
        self.assertFalse(res1["had_errors"])
        # CJK substring query works even with default FTS5 unicode61!
        cjk_hits = miner_db.run_query(db_path, q="超时", limit=-5)
        self.assertEqual(len(cjk_hits), 1)

        # Now seal BOTH parent-dir name "nda-client-x" AND post-1500-char body marker "NDA_TAIL_MARKER",
        # while simulating a Git failure on repo2!
        manifest["sealed_patterns"] = ["nda-client-x", "NDA_TAIL_MARKER"]
        mpath.write_text(json.dumps(manifest), encoding="utf-8")

        orig_run_git = miner_db._run_git

        def fail_repo2_log(repo_p: Path, args: list[str]):
            if repo_p.resolve() == repo2.resolve() and args and args[0] == "log":
                return 128, "", "fatal: simulated outage during seal change"
            return orig_run_git(repo_p, args)

        with mock.patch.object(miner_db, "_run_git", side_effect=fail_repo2_log):
            res_fail = miner_db.ingest_from_manifest(db_path, mpath)
        self.assertTrue(res_fail["had_errors"])

        # repo1 (parent dir sealed) MUST already be purged to 0 events!
        conn = miner_db.connect_db(db_path)
        try:
            nda_cnt = conn.execute("SELECT COUNT(*) FROM issue_events WHERE project = 'api'").fetchone()[0]
            self.assertEqual(nda_cnt, 0)
        finally:
            conn.close()

        # Once repo2 recovers (HEAD unchanged!), per-source seal digest was NOT updated, so it MUST still rescan & purge NDA_TAIL_MARKER commit!
        res_rec = miner_db.ingest_from_manifest(db_path, mpath)
        self.assertFalse(res_rec["had_errors"])
        conn = miner_db.connect_db(db_path)
        try:
            pub_rows = conn.execute("SELECT title FROM issue_events WHERE project = 'public_repo'").fetchall()
            self.assertEqual(len(pub_rows), 1)
            self.assertIn("benign second patch", pub_rows[0]["title"])
        finally:
            conn.close()

        # Empty --manifest passed to verify must NOT weaken DB-persisted sealed_patterns (union semantics)
        empty_m = self.root / "empty_m.json"
        empty_m.write_text(json.dumps({"sealed_patterns": []}), encoding="utf-8")
        ver_union = miner_db.verify_db(db_path, sealed_patterns=[])
        self.assertTrue(ver_union["PASS"], msg=f"verify failed: {ver_union}")
        self.assertEqual(ver_union["sealed_patterns_checked"], 2)

        # Delete notes file -> orphan root_note_* row (with 500-char summary) MUST be pruned!
        nfile.unlink()
        miner_db.ingest_from_manifest(db_path, mpath)
        conn = miner_db.connect_db(db_path)
        try:
            orphan_notes = conn.execute("SELECT COUNT(*) FROM root_issues WHERE root_issue_id LIKE 'root_note_%'").fetchone()[0]
            self.assertEqual(orphan_notes, 0)
        finally:
            conn.close()

        # discover preserves existing sealed_patterns when overwriting --out (isolated from real home)
        with mock.patch.object(Path, "home", return_value=self.root / "nohome"):
            rc_disc = miner_db.main(["discover", "--workspace", str(self.root / "no_ws"), "--out", str(mpath)])
        self.assertEqual(rc_disc, 0)
        preserved = json.loads(mpath.read_text(encoding="utf-8"))
        self.assertEqual(sorted(preserved["sealed_patterns"]), sorted(["nda-client-x", "NDA_TAIL_MARKER"]))

        # Schema version guard rejects future user_version > 2
        fut_db = self.root / "future.db"
        miner_db.init_db(fut_db)
        c_fut = miner_db.connect_db(fut_db)
        try:
            c_fut.execute("PRAGMA user_version = 99;")
            c_fut.commit()
        finally:
            c_fut.close()
        with self.assertRaises(RuntimeError):
            miner_db.init_db(fut_db)

    def test_r3_redactor_hardening_and_redos_safety(self) -> None:
        import time

        r = EntityRedactor(secret_key=b"r" * 32, home_username="jane.doe")
        r3_cases = [
            # 1. Adjacent KV tokens must NOT be swallowed as a type annotation
            ("password: hunter2secret user=alice", "hunter2secret", "KV_SECRET"),
            ('password: Optional[str] = "optSecret99"', "optSecret99", "KV_SECRET"),
            # 2. CLI flags, SECRET_KEY, DB_PASS, camelCase, long prefix, escaped quotes, bare commas
            ("--password=cliSuperSecret99", "cliSuperSecret99", "KV_SECRET"),
            ("SECRET_KEY=envSecretKey99", "envSecretKey99", "KV_SECRET"),
            ("DB_PASS=dbPassSecret99", "dbPassSecret99", "KV_SECRET"),
            ('openaiApiKey: "camelSecret99"', "camelSecret99", "KV_SECRET"),
            ("svc_prod_cluster_primary_auth_password=longPrefixSec99", "longPrefixSec99", "KV_SECRET"),
            (r'"password": "a\"b\"cSecret99"', "cSecret99", "KV_SECRET"),
            ("password=part1,part2,Secret99", "part2,Secret99", "KV_SECRET"),
            # 3. JSON-escaped Unix home path, WSL dash-encoded path, dotted home username
            (r'{"path": "/Users/alice\"/app"}', "alice", "HOME_PATH"),
            ("~/.claude/projects/-mnt-c-Users-alice-work/x.jsonl", "alice", "HOME_PATH"),
            ("~/.claude/projects/-Users-jane-doe-work/x.jsonl", "jane-doe", "HOME_PATH"),
            # 4. Short final line before PEM END fragment
            ("ab==\n-----END RSA PRIVATE KEY-----", "ab==", "PEM_PRIVATE_KEY"),
            ("MIIEowIBAAKCAQEA1234567890abcdef\nabc=\n-----END PRIVATE KEY-----", "abc=", "PEM_PRIVATE_KEY"),
            # 5. Empty & quoted Cookie values + arbitrary Auth schemes + Digest/AWS4 multi-param
            ('Cookie: a=; sid="secret val 123"; HttpOnly', "secret val 123", "COOKIE"),
            ("Authorization: Negotiate YIIFsecretToken123456", "YIIFsecretToken123456", "AUTH_HEADER"),
            ('Authorization: Digest username="Mufasa", realm="test", response="deadbeef123456"', "deadbeef123456", "AUTH_HEADER"),
            (
                '{"Authorization": "Digest username=\\"Mufasa\\", response=\\"escDigest99\\""}',
                "escDigest99",
                "AUTH_HEADER",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=" + "AKIA" + "1234567890ABCDEF/2026/us/s3/aws4_request, "
                "SignedHeaders=host;x-amz-date, Signature=fe5f80f77d5fa3beca038a248ff027d044",
                "fe5f80f77d5fa3beca038a248ff027d044",
                "AUTH_HEADER",
            ),
        ]
        for raw, secret_sub, expected_cat in r3_cases:
            leaks = scan_for_leaks(raw)
            self.assertIn(expected_cat, leaks, msg=f"R3 scan_for_leaks missed {expected_cat} in {raw!r} (got {leaks})")
            red = r.redact(raw)
            self.assertNotIn(secret_sub, red, msg=f"R3 redact left {secret_sub!r} in {red!r}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"R3 residual leak after redact({raw!r}) -> {red!r}")

        # 100 KB base64 ReDoS timing checks (both without END and with trailing END)
        blob_lines = ("QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB\n" * 1600)
        t0 = time.monotonic()
        self.assertEqual(scan_for_leaks(blob_lines), [])
        _ = r.redact(blob_lines)
        elapsed_no_end = time.monotonic() - t0
        self.assertLess(elapsed_no_end, 0.5, msg=f"100KB base64 scan/redact too slow: {elapsed_no_end:.3f}s")

        blob_with_end = blob_lines + "ab==\n-----END RSA PRIVATE KEY-----"
        t1 = time.monotonic()
        self.assertIn("PEM_PRIVATE_KEY", scan_for_leaks(blob_with_end))
        red_end = r.redact(blob_with_end)
        elapsed_with_end = time.monotonic() - t1
        self.assertLess(elapsed_with_end, 0.5, msg=f"100KB base64+END too slow: {elapsed_with_end:.3f}s")
        self.assertNotIn("-----END RSA PRIVATE KEY-----", red_end)

    def test_r3_git_rename_merge_seal_mount_protection_and_manifest_fail_closed(self) -> None:
        # 1. Git rename + merge commit sealed detection + control char \x1e in commit body
        repo = self.root / "r3_repo"
        _init_git_repo(repo)
        _git_commit(repo, "secret_old_module.py", "a = 1\n", "feat: initial file")
        # Rename secret_old_module.py -> public_new.py (with --no-renames old path must still be checked!)
        subprocess.run(["git", "-C", str(repo), "mv", "secret_old_module.py", "public_new.py"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "fix: rename module cleanup"], check=True)
        # Create branch adding secret_merged_file.py and merge with --no-ff (with --diff-merges=first-parent must catch!)
        subprocess.run(["git", "-C", str(repo), "checkout", "-q", "-b", "feat_secret"], check=True)
        _git_commit(repo, "secret_merged_file.py", "secret = 1\n", "feat: add side file")
        subprocess.run(["git", "-C", str(repo), "checkout", "-q", "-"], check=True)
        subprocess.run(
            ["git", "-C", str(repo), "merge", "--no-ff", "-q", "feat_secret", "-m", "fix: merge branch patch"],
            check=True,
        )
        # Commit whose body contains \x1e and a normal fix commit
        _git_commit(repo, "ok.py", "v = 1\n", "fix: normal bug with rs\n\nbody\x1eafter_rs")
        _git_commit(repo, "ok.py", "v = 2\n", "fix: second clean patch")

        log_dir = self.root / "r3_logs"
        sub_dir = log_dir / "proj1"
        sub_dir.mkdir(parents=True)
        lfile = sub_dir / "sess.jsonl"
        lfile.write_text(
            json.dumps({
                "type": "user",
                "timestamp": "2026-12-30T10:00:00Z",
                "message": {"role": "user", "content": [{"type": "tool_result", "is_error": True, "content": "Error: ETIMEDOUT custom_subtok_alpha"}]},
            }) + "\n",
            encoding="utf-8",
        )

        manifest = {
            "manifest_version": 1,
            "generated_at": "2026-12-31T00:00:00Z",
            "watermark_cutoff": None,
            "sealed_patterns": ["secret_old_module", "secret_merged_file"],
            "sources": [
                {"name": "git_r3", "kind": "git_repo", "path": str(repo), "enabled": True},
                {"name": "logs_r3", "kind": "claude_code", "path": str(log_dir), "enabled": True},
            ],
            "unreadable_boundaries": [],
        }
        mpath = self.root / "r3_sources.json"
        mpath.write_text(json.dumps(manifest), encoding="utf-8")
        db_path = self.root / "r3.db"

        res = miner_db.ingest_from_manifest(db_path, mpath)
        self.assertFalse(res["had_errors"], msg=f"unexpected errors: {res}")
        conn = miner_db.connect_db(db_path)
        try:
            git_titles = [r["title"] for r in conn.execute("SELECT title FROM issue_events WHERE source_type = 'git_repo'").fetchall()]
            # Rename commit and merge commit must both be sealed out; the 2 ok.py commits stay!
            self.assertEqual(len(git_titles), 2, msg=f"unexpected git titles: {git_titles}")
            self.assertFalse(any("rename" in t or "merge" in t for t in git_titles))
            wm_git = conn.execute("SELECT * FROM scan_watermarks WHERE source_name = 'git_r3'").fetchone()
            self.assertGreaterEqual(wm_git["sealed_or_unreadable_count"], 3)
        finally:
            conn.close()
        self.assertTrue(miner_db.verify_db(db_path)["PASS"])

        # 2. Query FTS + LIKE union (finds both exact word and partial substring)
        sub_hits = miner_db.run_query(db_path, q="subtok_alpha", limit=500)
        self.assertEqual(len(sub_hits), 1)

        # 3. Subdirectory permission error during os.walk MUST NOT prune existing rows
        def walk_with_err(top, followlinks=False, onerror=None):
            if onerror is not None:
                onerror(PermissionError("simulated subdir denied"))
            return iter([])

        with mock.patch.object(os, "walk", side_effect=walk_with_err):
            res_werr = miner_db.ingest_from_manifest(db_path, mpath)
        self.assertTrue(res_werr["had_errors"])
        conn = miner_db.connect_db(db_path)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM issue_events WHERE source_type = 'claude_code'").fetchone()[0], 1)
        finally:
            conn.close()

        # 4. Empty mountpoint protection: emptying a previously populated log_dir MUST NOT wipe DB rows
        lfile.unlink()
        sub_dir.rmdir()
        res_empty = miner_db.ingest_from_manifest(db_path, mpath)
        self.assertTrue(res_empty["had_errors"])
        conn = miner_db.connect_db(db_path)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM issue_events WHERE source_type = 'claude_code'").fetchone()[0], 1)
        finally:
            conn.close()

        # 5. discover fail-closed on corrupt existing manifest + preserves enabled:false & project on valid manifest
        corrupt_m = self.root / "corrupt_sources.json"
        corrupt_raw = "{not valid json"
        corrupt_m.write_text(corrupt_raw, encoding="utf-8")
        with mock.patch.object(Path, "home", return_value=self.root / "nohome"):
            rc_bad = miner_db.main(["discover", "--workspace", str(self.root / "no_ws"), "--out", str(corrupt_m)])
        self.assertEqual(rc_bad, 1)
        self.assertEqual(corrupt_m.read_text(encoding="utf-8"), corrupt_raw)  # untouched!

        # Valid manifest with enabled:false & custom project preserved across discover
        valid_ws = self.root / "ws_preserve"
        pres_repo = valid_ws / "demo_keep"
        _init_git_repo(pres_repo)
        _git_commit(pres_repo, "a.py", "1\n", "fix: init")
        with mock.patch.object(Path, "home", return_value=self.root / "nohome"):
            self.assertEqual(miner_db.main(["discover", "--workspace", str(valid_ws), "--out", str(mpath)]), 0)
        m_obj = json.loads(mpath.read_text(encoding="utf-8"))
        m_obj["sources"][0]["enabled"] = False
        m_obj["sources"][0]["project"] = "custom_proj_name"
        mpath.write_text(json.dumps(m_obj), encoding="utf-8")
        with mock.patch.object(Path, "home", return_value=self.root / "nohome"):
            self.assertEqual(miner_db.main(["discover", "--workspace", str(valid_ws), "--out", str(mpath)]), 0)
        m_after = json.loads(mpath.read_text(encoding="utf-8"))
        self.assertFalse(m_after["sources"][0]["enabled"])
        self.assertEqual(m_after["sources"][0]["project"], "custom_proj_name")

        # 6. Invalid sealed_patterns type (string instead of list) fails closed on ingest
        bad_sp = self.root / "bad_sp.json"
        bad_sp.write_text(json.dumps({"sealed_patterns": "not_a_list", "sources": []}), encoding="utf-8")
        with self.assertRaises(ValueError):
            miner_db.ingest_from_manifest(db_path, bad_sp)

        # 7. verify_db catches orphan scanned_files rows
        conn = miner_db.connect_db(db_path)
        try:
            conn.execute(
                "INSERT INTO scanned_files (source_name, file_rel_path, file_mtime_ns, file_size, bucket, read_failed, updated_at) "
                "VALUES ('ghost_source', 'fp_abc', 1, 1, 'included', 0, '2026-12-31T00:00:00Z')"
            )
            conn.commit()
        finally:
            conn.close()
        ver_orphan = miner_db.verify_db(db_path)
        self.assertFalse(ver_orphan["PASS"])
        self.assertTrue(any("orphan scanned_files" in f for f in ver_orphan["failures"]))

    def test_r4_redactor_engine_and_manifest_hardening(self) -> None:
        import time

        r = EntityRedactor(secret_key=b"4" * 32)

        # 1. Pack 1B blockers 1-6: Token/OAuth auth, escaped-quote tail, bare parens, JSON/valueless Cookie,
        # macOS /System/Volumes/Data & /Volumes & /var/home & WSL UNC, single-char email domains
        r4_cases = [
            ('Authorization: Token token="abcdef123456"', "abcdef123456", "AUTH_HEADER"),
            ('Authorization: OAuth oauth_consumer_key="ck1234", oauth_signature="sigSecret99"', "sigSecret99", "AUTH_HEADER"),
            (r'password="pass\"word1234"', "word1234", "KV_SECRET"),
            ('password="unterminatedSecret99', "unterminatedSecret99", "KV_SECRET"),
            ("password=`backtickSecret99`", "backtickSecret99", "KV_SECRET"),
            ("DB_PASSWORD=Abc(123xyz", "Abc(123xyz", "KV_SECRET"),
            ("password=P@ss(w0rd)99", "P@ss(w0rd)99", "KV_SECRET"),
            ("SECRET_KEY_BASE=railsSecretBase99", "railsSecretBase99", "KV_SECRET"),
            ("--password cliSpaceSecret99", "cliSpaceSecret99", "KV_SECRET"),
            ("密码：myChinesePwd99", "myChinesePwd99", "KV_SECRET"),
            ('Cookie: prefs={"a":1}; sid=s3cr3tvalue', "s3cr3tvalue", "COOKIE"),
            ("Cookie: foo; sid=valuelessFirst99", "valuelessFirst99", "COOKIE"),
            ("/System/Volumes/Data/Users/alice/proj/app.py", "alice", "HOME_PATH"),
            ("/Volumes/Backup/Users/alice/docs", "alice", "HOME_PATH"),
            ("/var/home/alice/work", "alice", "HOME_PATH"),
            (r"\\wsl$\Ubuntu\home\alice\code", "alice", "HOME_PATH"),
            ("alice@x.com", "alice@x.com", "EMAIL"),
            ("me@t.co", "me@t.co", "EMAIL"),
            ("phone13800138000", "13800138000", "PHONE"),
            ("card number: 6222-0212-3456-7890-123", "7890-123", "BANK_CARD"),
        ]
        for raw, secret_sub, expected_cat in r4_cases:
            leaks = scan_for_leaks(raw)
            self.assertIn(expected_cat, leaks, msg=f"R4 scan_for_leaks missed {expected_cat} in {raw!r} (got {leaks})")
            red = r.redact(raw)
            self.assertNotIn(secret_sub, red, msg=f"R4 redact left {secret_sub!r} in {red!r}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"R4 residual leak after redact({raw!r}) -> {red!r}")

        # Phone tag consistency across separator formats
        self.assertEqual(r.tag_value("PHONE", "138 0013 8000"), r.tag_value("PHONE", "13800138000"))

        # Strict scrubbed-tag check: suffix after tag must NOT bypass redaction
        self.assertIn("KV_SECRET", scan_for_leaks('password="[SCRUBBED_API_KEY]:realpass99"'))
        self.assertNotIn("realpass99", r.redact('password="[SCRUBBED_API_KEY]:realpass99"'))

        # Unicode Cf stripping BEFORE NFKC (e + U+200B + U+0301 matches é)
        self.assertTrue(matches_sealed("caf\u0065\u200b\u0301-proj", "", ["café-proj"]))

        # 2. ReDoS regression suite: 100KB backslashes, repeated Cookie:, 5000 blank lines & 100KB spaces in VERDICT,
        # and unclosed <USER_REQUEST> + 100KB spaces
        t0 = time.monotonic()
        bs_blob = "\\" * 100_000 + "password=abc"
        _ = scan_for_leaks(bs_blob)
        _ = r.redact(bs_blob)
        cookie_blob = ("Cookie: " * 12_000) + "x"
        _ = scan_for_leaks(cookie_blob)
        _ = r.redact(cookie_blob)
        self.assertLess(time.monotonic() - t0, 1.0, msg="R4 redactor ReDoS timing exceeded 1.0s")

        t1 = time.monotonic()
        self.assertIsNone(miner_db._parse_review_verdict("\n" * 5000 + "x"))
        self.assertIsNone(miner_db._parse_review_verdict(" " * 100_000 + "x"))
        _ = miner_db._strip_user_tags("<USER_REQUEST>" + (" " * 100_000))
        _ = miner_db._strip_user_tags("<USER_REQUEST>" * 5000)
        self.assertLess(time.monotonic() - t1, 0.5, msg="R4 miner_db ReDoS timing exceeded 0.5s")

        # 3. Pack 2B Blocker 2: readable, non-searchable subdir (chmod 444) records walk_errors & never prunes rows
        if os.name == "posix" and os.geteuid() != 0:
            perm_root = self.root / "perm_logs"
            good_sub = perm_root / "good"
            bad_sub = perm_root / "noexec"
            good_sub.mkdir(parents=True)
            bad_sub.mkdir(parents=True)
            (good_sub / "g.jsonl").write_text(
                json.dumps({"type": "user", "timestamp": "2026-12-30T10:00:00Z", "message": {"role": "user", "content": [{"type": "tool_result", "is_error": True, "content": "Error: timeout"}]}}) + "\n",
                encoding="utf-8",
            )
            (bad_sub / "b.jsonl").write_text(
                json.dumps({"type": "user", "timestamp": "2026-12-30T10:00:00Z", "message": {"role": "user", "content": [{"type": "tool_result", "is_error": True, "content": "Error: 429 quota"}]}}) + "\n",
                encoding="utf-8",
            )
            pm = self.root / "perm_m.json"
            pm.write_text(json.dumps({"manifest_version": 1, "sealed_patterns": [], "sources": [{"name": "perm_src", "kind": "claude_code", "path": str(perm_root), "enabled": True}]}), encoding="utf-8")
            pdb = self.root / "perm.db"
            self.assertFalse(miner_db.ingest_from_manifest(pdb, pm)["had_errors"])
            try:
                os.chmod(bad_sub, 0o444)
                res_noexec = miner_db.ingest_from_manifest(pdb, pm)
                self.assertTrue(res_noexec["had_errors"])
                conn = miner_db.connect_db(pdb)
                try:
                    self.assertEqual(conn.execute("SELECT COUNT(*) FROM issue_events").fetchone()[0], 2)
                finally:
                    conn.close()
            finally:
                os.chmod(bad_sub, 0o755)

        # 4. Pack 2C Blocker 1: Notes empty-mountpoint & read OSError preserve existing events
        mount_dir = self.root / "notes_mount"
        mount_dir.mkdir()
        nfile = mount_dir / "NOTES.md"
        nfile.write_text("- Important production issue that must survive an unmounted volume\n", encoding="utf-8")
        nm = self.root / "notes_m.json"
        nm.write_text(json.dumps({"manifest_version": 1, "sealed_patterns": [], "sources": [{"name": "n_mount", "kind": "notes", "path": str(nfile), "enabled": True}]}), encoding="utf-8")
        ndb = self.root / "notes_mount.db"
        self.assertFalse(miner_db.ingest_from_manifest(ndb, nm)["had_errors"])
        # Empty parent directory (simulated unmounted volume): must preserve rows and report error
        nfile.unlink()
        res_empty_mount = miner_db.ingest_from_manifest(ndb, nm)
        self.assertTrue(res_empty_mount["had_errors"])
        conn = miner_db.connect_db(ndb)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM issue_events").fetchone()[0], 1)
        finally:
            conn.close()

        # 5. Pack 3 Blockers 1 & 2 + Minors: opt-out survival across omitted flags, strict bool/list validation,
        # unknown kind error, missing sealed_patterns key refusal, and dangling symlink manifest refusal
        extra_dir = self.root / "extra_optout"
        extra_dir.mkdir()
        (extra_dir / "s.jsonl").write_text("{}\n", encoding="utf-8")
        m_opt = self.root / "opt_sources.json"
        with mock.patch.object(Path, "home", return_value=self.root / "nohome"):
            self.assertEqual(miner_db.main(["discover", "--workspace", str(self.root / "no_ws"), "--extra-log-dir", f"claude_code:{extra_dir}", "--out", str(m_opt)]), 0)
            m_data = json.loads(m_opt.read_text(encoding="utf-8"))
            m_data["sources"][0]["enabled"] = False
            m_opt.write_text(json.dumps(m_data), encoding="utf-8")
            # Re-run discover WITHOUT --extra-log-dir -> disabled entry MUST stay carried over!
            self.assertEqual(miner_db.main(["discover", "--workspace", str(self.root / "no_ws"), "--out", str(m_opt)]), 0)
            # Re-run discover WITH --extra-log-dir again -> MUST remain enabled: false!
            self.assertEqual(miner_db.main(["discover", "--workspace", str(self.root / "no_ws"), "--extra-log-dir", f"claude_code:{extra_dir}", "--out", str(m_opt)]), 0)
            m_final = json.loads(m_opt.read_text(encoding="utf-8"))
            self.assertEqual(len(m_final["sources"]), 1)
            self.assertFalse(m_final["sources"][0]["enabled"])

        # Strict validation: string "false" for enabled, dict for sources, unknown kind -> fail-closed
        bad_en = self.root / "bad_en.json"
        bad_en.write_text(json.dumps({"sealed_patterns": [], "sources": [{"name": "x", "kind": "claude_code", "path": str(extra_dir), "enabled": "false"}]}), encoding="utf-8")
        with self.assertRaises(ValueError):
            miner_db.ingest_from_manifest(ndb, bad_en)
        bad_srcs = self.root / "bad_srcs.json"
        bad_srcs.write_text(json.dumps({"sealed_patterns": [], "sources": {"a": {}}}), encoding="utf-8")
        with self.assertRaises(ValueError):
            miner_db.ingest_from_manifest(ndb, bad_srcs)
        unk_kind = self.root / "unk_kind.json"
        unk_kind.write_text(json.dumps({"sealed_patterns": [], "sources": [{"name": "u", "kind": "claude-code", "path": str(extra_dir), "enabled": True}]}), encoding="utf-8")
        self.assertTrue(miner_db.ingest_from_manifest(ndb, unk_kind)["had_errors"])

        # Missing sealed_patterns key when DB holds active seals -> fail-closed ValueError
        s_db = self.root / "seal_keep.db"
        m_with_seal = self.root / "m_with_seal.json"
        m_with_seal.write_text(json.dumps({"sealed_patterns": ["TOP_SECRET_KEEP"], "sources": []}), encoding="utf-8")
        miner_db.ingest_from_manifest(s_db, m_with_seal)
        m_no_seal_key = self.root / "m_no_seal_key.json"
        m_no_seal_key.write_text(json.dumps({"sources": []}), encoding="utf-8")
        with self.assertRaises(ValueError):
            miner_db.ingest_from_manifest(s_db, m_no_seal_key)

        # Dangling symlink manifest -> discover must refuse (exit 1) rather than overwrite without seals
        if os.name == "posix":
            dangling = self.root / "dangling_sources.json"
            os.symlink(self.root / "nonexistent_target.json", dangling)
            with mock.patch.object(Path, "home", return_value=self.root / "nohome"):
                rc_dang = miner_db.main(["discover", "--workspace", str(self.root / "no_ws"), "--out", str(dangling)])
            self.assertEqual(rc_dang, 1)

    def test_r5_blind_review_hardening_all_blockers(self) -> None:
        """Verify all R5 blind-review blockers: CJK boundaries, URI homes, single-quoted cookies,
        prefixed CLI flags, O(n) URI/hex ReDoS, notes dangling symlink, review transient read
        failure preservation, multi-source same-path opt-out merge, parent-repo guard, and stdout seal omission.
        """
        import io
        import time

        r = EntityRedactor(secret_key=b"r" * 32, home_username="testdev")

        # 1. CJK-adjacent secrets & headers (ASCII lookarounds instead of Unicode \b)
        gh_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        aws_key = "AKIA" + "0123456789ABCDEF"
        cjk_cases = [
            (f"把{gh_tok}换掉", gh_tok),
            (f"{gh_tok}的权限太高", gh_tok),
            (f"密钥是{aws_key}请轮换", aws_key),
            ("请求头Cookie: sid=31d4d96e407aad42; theme=dark", "31d4d96e407aad42"),
            ("请求头Authorization: Basic dXNlcjpwYXNzMTIzNA==", "dXNlcjpwYXNzMTIzNA=="),
        ]
        for raw, secret in cjk_cases:
            self.assertTrue(scan_for_leaks(raw), msg=f"scan_for_leaks missed: {raw}")
            red = r.redact(raw)
            self.assertNotIn(secret, red, msg=f"redact leaked {secret} in {red}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"post-redact leaks in {red}")

        # 2. Editor & WSL URI home paths + forward-slash Windows multi-word username
        uri_home_cases = [
            ("file:///c%3A/Users/alice/proj", "alice"),
            ("vscode-remote://wsl%2Bubuntu/home/alice/proj", "alice"),
            ("//wsl.localhost/Ubuntu/home/alice/proj", "alice"),
            ("//wsl$/Ubuntu/home/alice/proj", "alice"),
            ("C:/Users/John Smith/projects/app", "John Smith"),
        ]
        for raw, uname in uri_home_cases:
            self.assertIn("HOME_PATH", scan_for_leaks(raw), msg=f"missed HOME_PATH: {raw}")
            red = r.redact(raw)
            self.assertNotIn(uname, red, msg=f"leaked {uname} in {red}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"post-redact leaks in {red}")

        # 3. Single-quoted dict cookies & unterminated JSON cookies
        cookie_cases = [
            ("headers = {'Cookie': 'sid=31d4d96e407aad42'}", "31d4d96e407aad42"),
            ('{"Cookie": "sid=unterminated998877', "unterminated998877"),
            (r'{\"Cookie\":\"sid=escaped_unterm9988', "escaped_unterm9988"),
        ]
        for raw, secret in cookie_cases:
            self.assertIn("COOKIE", scan_for_leaks(raw), msg=f"missed COOKIE: {raw}")
            red = r.redact(raw)
            self.assertNotIn(secret, red, msg=f"leaked cookie in {red}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"post-redact cookie leak in {red}")

        # 4. Prefixed space-separated CLI secret flags + KV edge cases (YAML PascalCase, paren, brace, escaped unterm, literal \n PEM)
        cli_kv_cases = [
            ("cli --access-token tok_alpha998877 --verbose", "tok_alpha998877"),
            ("cli --client-secret sec_beta998877", "sec_beta998877"),
            ("cli --secret-key sk_gamma998877", "sk_gamma998877"),
            ("cli --api_key key_delta998877", "key_delta998877"),
            ("password: CorrectHorseBattery", "CorrectHorseBattery"),
            ("password: Summer(2024)", "Summer(2024)"),
            ("DB_PASSWORD=Secret}tail99", "Secret}tail99"),
            (r'\"password\":\"hunter2hunter2', "hunter2hunter2"),
            (r'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----', "MIIEvQIBADANBgkqhkiG9w0"),
        ]
        for raw, secret in cli_kv_cases:
            self.assertTrue(scan_for_leaks(raw), msg=f"scan_for_leaks missed: {raw}")
            red = r.redact(raw)
            self.assertNotIn(secret, red, msg=f"leaked {secret} in {red}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"post-redact leaks in {red}")

        # 5. O(n) ReDoS protection on URI scanner & hex phone walk + URI path '/@handle' precision
        t0 = time.perf_counter()
        self.assertEqual(r.redact("a://:" * 20000), "a://:" * 20000)
        self.assertLess(time.perf_counter() - t0, 0.5)

        t1 = time.perf_counter()
        _ = r.redact("a13812345678" * 8000)
        self.assertLess(time.perf_counter() - t1, 0.5)

        huge_uri = "postgres://u:" + ("x" * 20000) + "@db.internal:5432/app"
        t2 = time.perf_counter()
        huge_red = r.redact(huge_uri)
        self.assertLess(time.perf_counter() - t2, 0.5)
        self.assertEqual(huge_red, "postgres://u:[SCRUBBED_URI_PASS]@db.internal:5432/app")

        self.assertEqual(r.redact("https://example.com:8443/@profile"), "https://example.com:8443/@profile")
        self.assertEqual(
            r.redact("https://user:s3cr3tPass@example.com/@profile"),
            "https://user:[SCRUBBED_URI_PASS]@example.com/@profile",
        )

        # 6. Notes dangling symlink (unmounted volume target) MUST preserve rows and report error
        if os.name == "posix":
            db_r5 = self.root / "r5.db"
            vol_dir = self.root / "ext_vol"
            vol_dir.mkdir()
            real_notes = vol_dir / "ISSUES.md"
            real_notes.write_text("- Important recurring timeout bug in sync worker\n", encoding="utf-8")
            link_dir = self.root / "notes_links"
            link_dir.mkdir()
            link_notes = link_dir / "ISSUES.md"
            os.symlink(real_notes, link_notes)
            m_notes = self.root / "m_notes.json"
            m_notes.write_text(
                json.dumps({"sealed_patterns": [], "sources": [{"name": "n_sym", "kind": "notes", "path": str(link_notes), "enabled": True}]}),
                encoding="utf-8",
            )
            r_n1 = miner_db.ingest_from_manifest(db_r5, m_notes)
            self.assertFalse(r_n1["had_errors"])
            self.assertEqual(r_n1["db_totals"]["total_events"], 1)
            # Simulate volume unmount by removing symlink target while symlink remains in link_dir
            real_notes.unlink()
            r_n2 = miner_db.ingest_from_manifest(db_r5, m_notes)
            self.assertTrue(r_n2["had_errors"])
            self.assertIn("symlink target unavailable", r_n2["by_source"]["n_sym"]["error"])
            self.assertEqual(r_n2["db_totals"]["total_events"], 1)

        # 7. Review transient read error (chmod 000) MUST preserve existing rows and report error
        if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0:
            rev_dir = self.root / "rev_transient"
            rev_dir.mkdir()
            rev_f = rev_dir / "blind_review_r5.md"
            rev_f.write_text("VERDICT: BLOCK\nCritical defect.\n", encoding="utf-8")
            m_rev = self.root / "m_rev.json"
            m_rev.write_text(
                json.dumps({"sealed_patterns": [], "sources": [{"name": "rev_t", "kind": "review_doc", "path": str(rev_dir), "enabled": True}]}),
                encoding="utf-8",
            )
            db_rev = self.root / "r5_rev.db"
            res_r1 = miner_db.ingest_from_manifest(db_rev, m_rev)
            self.assertFalse(res_r1["had_errors"])
            self.assertEqual(res_r1["db_totals"]["total_events"], 1)
            try:
                os.chmod(rev_f, 0o000)
                # Force mtime/rescan trigger via new sealed pattern to guarantee read_text runs
                m_rev.write_text(
                    json.dumps({"sealed_patterns": ["unrelated_term"], "sources": [{"name": "rev_t", "kind": "review_doc", "path": str(rev_dir), "enabled": True}]}),
                    encoding="utf-8",
                )
                res_r2 = miner_db.ingest_from_manifest(db_rev, m_rev)
                self.assertTrue(res_r2["had_errors"])
                self.assertIn("existing rows preserved", res_r2["by_source"]["rev_t"]["error"])
                self.assertEqual(res_r2["db_totals"]["total_events"], 1)
            finally:
                os.chmod(rev_f, 0o644)
            res_r3 = miner_db.ingest_from_manifest(db_rev, m_rev)
            self.assertFalse(res_r3["had_errors"])
            self.assertEqual(res_r3["db_totals"]["total_events"], 1)

        # 8. _merge_existing_manifest with two sources sharing one path & opposite enabled (both orders!)
        shared_dir = self.root / "shared_logs"
        shared_dir.mkdir()
        (shared_dir / "a.jsonl").write_text("{}\n", encoding="utf-8")
        for order_tag, old_entries in (
            (
                "disabled_first",
                [
                    {"name": "src_a", "kind": "claude_code", "path": str(shared_dir), "enabled": False, "project": "pA"},
                    {"name": "src_b", "kind": "codex", "path": str(shared_dir), "enabled": True, "project": "pB"},
                ],
            ),
            (
                "enabled_first",
                [
                    {"name": "src_b", "kind": "codex", "path": str(shared_dir), "enabled": True, "project": "pB"},
                    {"name": "src_a", "kind": "claude_code", "path": str(shared_dir), "enabled": False, "project": "pA"},
                ],
            ),
        ):
            m_old = self.root / f"m_same_path_{order_tag}.json"
            m_old.write_text(json.dumps({"sealed_patterns": ["CONFIDENTIAL_HIDE_ME"], "sources": old_entries}), encoding="utf-8")
            new_m = {
                "manifest_version": 1,
                "sealed_patterns": [],
                "sources": [
                    {"name": "src_a", "kind": "claude_code", "path": str(shared_dir), "enabled": True},
                    {"name": "src_b", "kind": "codex", "path": str(shared_dir), "enabled": True},
                ],
            }
            merged = miner_db._merge_existing_manifest(new_m, m_old)
            by_nm = {s["name"]: s for s in merged["sources"]}
            self.assertFalse(by_nm["src_a"]["enabled"], msg=f"src_a wrongly re-enabled in {order_tag}")
            self.assertTrue(by_nm["src_b"]["enabled"], msg=f"src_b wrongly disabled in {order_tag}")
            self.assertEqual(by_nm["src_a"].get("project"), "pA")
            # Ambiguous brand-new name on same path must fail-closed to enabled=False
            ambig = miner_db._merge_existing_manifest(
                {"manifest_version": 1, "sealed_patterns": [], "sources": [{"name": "src_new", "kind": "generic_jsonl", "path": str(shared_dir), "enabled": True}]},
                m_old,
            )
            self.assertFalse(ambig["sources"][0]["enabled"], msg=f"ambiguous path failed open in {order_tag}")

        # 9. discover stdout omits plaintext sealed_patterns while file preserves them + short CJK correction + malformed JSONL seal + huge int timestamp + non-repo subdir guard
        buf = io.StringIO()
        m_stdout = self.root / "m_stdout_seal.json"
        m_stdout.write_text(json.dumps({"sealed_patterns": ["SECRET_CODENAME_Z9"], "sources": []}), encoding="utf-8")
        with mock.patch.object(Path, "home", return_value=self.root / "nohome"), mock.patch("sys.stdout", buf):
            rc = miner_db.main(["discover", "--workspace", str(self.root / "no_ws"), "--out", str(m_stdout)])
        self.assertEqual(rc, 0)
        self.assertNotIn("SECRET_CODENAME_Z9", buf.getvalue())
        self.assertEqual(json.loads(m_stdout.read_text(encoding="utf-8"))["sealed_patterns"], ["SECRET_CODENAME_Z9"])

        self.assertTrue(miner_db._is_human_context_msg("不对"))
        self.assertEqual(len(miner_db.normalize_utc_iso(10**400)), 20)
        evs_bad, sealed_bad = miner_db._parse_log_file(
            "claude_code",
            self.root / "bad.jsonl",
            '{"not valid json SECRET_CODENAME_Z9\n{"role":"user","content":"normal"}\n',
            r,
            ["SECRET_CODENAME_Z9"],
        )
        self.assertTrue(sealed_bad)
        self.assertEqual(evs_bad, [])

        # Parent-repo isolation: a plain subdir inside a Git repo must NOT ingest the parent repo
        parent_repo = self.root / "parent_git"
        parent_repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=parent_repo, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=parent_repo, check=True)
        subprocess.run(["git", "config", "user.name", "T"], cwd=parent_repo, check=True)
        (parent_repo / "a.txt").write_text("v1\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=parent_repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "fix: hotfix修复登录 crash"], cwd=parent_repo, check=True)
        plain_sub = parent_repo / "plain_subdir"
        plain_sub.mkdir()
        m_sub = self.root / "m_sub.json"
        m_sub.write_text(
            json.dumps({"sealed_patterns": [], "sources": [{"name": "sub_git", "kind": "git_repo", "path": str(plain_sub), "enabled": True}]}),
            encoding="utf-8",
        )
        db_sub = self.root / "r5_sub.db"
        res_sub = miner_db.ingest_from_manifest(db_sub, m_sub)
        self.assertTrue(res_sub["had_errors"])
        self.assertEqual(res_sub["db_totals"]["total_events"], 0)
        # Meanwhile real parent_repo ingests and classifies 'hotfix修复登录' as P0
        m_par = self.root / "m_par.json"
        m_par.write_text(
            json.dumps({"sealed_patterns": [], "sources": [{"name": "par_git", "kind": "git_repo", "path": str(parent_repo), "enabled": True}]}),
            encoding="utf-8",
        )
        res_par = miner_db.ingest_from_manifest(db_sub, m_par)
        self.assertFalse(res_par["had_errors"])
        q_par = miner_db.run_query(db_sub, q="hotfix")
        self.assertEqual(len(q_par), 1)
        self.assertEqual(q_par[0]["severity"], "P0")

    def test_r6_blind_review_hardening_all_blockers(self) -> None:
        """Verify all R6 blind-review blockers & key minors:
        1. redactor.py: JSON \\n/\\r/\\t left boundaries + email boundary precision, subscript assignments,
           prefixed literals (b/r/f) & wrapper calls (SecretStr) with os.getenv(UPPER) exemption,
           Final/Annotated/String?/&str type annotations, matched-depth escaped quotes, bare values with
           backslashes/single-quotes, short complete quotes not swallowing line, URI pass ending with '/',
           CN ID hex check + 8-prefixed residence permit, multi-segment key suffixes, /host_mnt & /usr/home.
        2. miner_db.py _resolve_git_executable & _run_git: rejects relative/empty PATH (CWD git planting)
           and strips GIT_CONFIG* env vars.
        3. miner_db.py ingest_from_manifest / review / notes: refuses 'sealed_patterns': null when DB has
           active seals, purges offline review/notes on configured-path seal, deduplicates notes by content_fp.
        """
        r = EntityRedactor(secret_key=b"6" * 32, home_username="r6dev")

        # 1a. Leak + redact round-trip cases
        r6_cases = [
            # JSON-escaped \n / \r / \t boundaries
            (r"\n" + "ghp" + "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", "A1b2C3d4E5f6", "GH_TOKEN"),
            (r"\tAuthorization: Bearer secretTok1234567890abcd", "secretTok1234567890abcd", "AUTH_HEADER"),
            (r"\rCookie: sid=cookieEsc987654321", "cookieEsc987654321", "COOKIE"),
            (r"\npassword=escNewlinePwd99", "escNewlinePwd99", "KV_SECRET"),
            (r"\n/Users/alice/work/app.py", "alice", "HOME_PATH"),
            (r"\nC:/Users/alice/work/app.py", "alice", "HOME_PATH"),
            # Subscript assignments
            ('os.environ["DB_PASSWORD"] = "subEnvSecret99"', "subEnvSecret99", "KV_SECRET"),
            ("cfg['API_KEY'] = 'subDictSecret99'", "subDictSecret99", "KV_SECRET"),
            # Prefixed string literals & wrapper calls
            ('password = b"byteLiteralSec99"', "byteLiteralSec99", "KV_SECRET"),
            ('token = r"rawLiteralSec99"', "rawLiteralSec99", "KV_SECRET"),
            ('password = SecretStr("wrappedSecret99")', "wrappedSecret99", "KV_SECRET"),
            ('api_key = pydantic.SecretStr("modWrapSec99")', "modWrapSec99", "KV_SECRET"),
            # Extended type annotations (Final, Annotated, nullable String?, Rust &str / &'static str)
            ('password: Final[str] = "finalAnnotSec99"', "finalAnnotSec99", "KV_SECRET"),
            ('token: Annotated[str, "auth"] = "annotTypeSec99"', "annotTypeSec99", "KV_SECRET"),
            ('password: String? = "swiftNullSec99"', "swiftNullSec99", "KV_SECRET"),
            ('password: &str = "rustRefSec99"', "rustRefSec99", "KV_SECRET"),
            ("token: &'static str = \"rustStaticSec99\"", "rustStaticSec99", "KV_SECRET"),
            # Nested escaped quotes closed at matching depth (must NOT leak tail after inner \\")
            (r'\"password\": \"abcd\\\"efghSecret99\"', "efghSecret99", "KV_SECRET"),
            # Bare values with backslash and interior single quote
            (r"password=foo\barSecret99", "barSecret99", "KV_SECRET"),
            ("password=O'ReillySecret99", "ReillySecret99", "KV_SECRET"),
            # URI password ending with '/'
            ("https://user:abc123/@host.internal/app", "abc123/", "URI_PASSWORD"),
            # Multi-segment key suffixes
            ("API_KEY_PROD_V2=prodV2Secret99", "prodV2Secret99", "KV_SECRET"),
            ("password2=secondPwdSecret99", "secondPwdSecret99", "KV_SECRET"),
            # 8-prefixed HK/MO/TW residence permit ID
            ("id 81000019900101123X", "81000019900101123X", "CN_ID"),
            # /host_mnt and /usr/home paths
            ("/host_mnt/Users/alice/repo/main.py", "alice", "HOME_PATH"),
            ("/usr/home/alice/repo/main.py", "alice", "HOME_PATH"),
        ]
        for raw, secret_sub, expected_cat in r6_cases:
            leaks = scan_for_leaks(raw)
            self.assertIn(expected_cat, leaks, msg=f"R6 scan_for_leaks missed {expected_cat} in {raw!r} (got {leaks})")
            red = r.redact(raw)
            self.assertNotIn(secret_sub, red, msg=f"R6 redact left {secret_sub!r} in {red!r}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"R6 residual leak after redact({raw!r}) -> {red!r}")

        # 1b. Precision & false-positive safety checks
        # JSON \n before email must NOT swallow the 'n' into the email local-part
        self.assertEqual(r.redact(r"\nalice@corp.io"), r"\n" + r.tag_value("EMAIL", "alice@corp.io"))
        self.assertIn("EMAIL", scan_for_leaks(r"\nalice@corp.io"))
        # os.getenv / os.environ.get with uppercase env var name is exempt
        for env_expr in ('token = os.getenv("API_TOKEN")', 'password = os.environ.get("DB_PASSWORD")'):
            self.assertEqual(r.redact(env_expr), env_expr)
            self.assertEqual(scan_for_leaks(env_expr), [])
        # 0-3 char complete quotes must NOT drop into unterminated branch and swallow trailing text
        for short_q in ('password="" next_field=hello', 'password="abc" other=world', "token='' keep=yes"):
            self.assertEqual(r.redact(short_q), short_q)
            self.assertEqual(scan_for_leaks(short_q), [])
        # Port-like :8443/@profile stays untouched while real password abc123/@host is scrubbed
        self.assertEqual(r.redact("https://example.com:8443/@profile"), "https://example.com:8443/@profile")
        self.assertEqual(
            r.redact("https://user:abc123/@host.internal/app"),
            "https://user:[SCRUBBED_URI_PASS]@host.internal/app",
        )
        # CN ID embedded inside a >=16-char contiguous hex hash is NOT falsely flagged
        hex_with_id = "deadbeef110101199001011234cafe"
        self.assertEqual(r.redact(hex_with_id), hex_with_id)
        self.assertEqual(scan_for_leaks(hex_with_id), [])

        # 2. _resolve_git_executable ignores empty/relative PATH dirs & _run_git strips GIT_CONFIG*
        cwd_fake_dir = self.root / "fake_cwd_git"
        cwd_fake_dir.mkdir()
        fake_git = cwd_fake_dir / ("git.exe" if os.name == "nt" else "git")
        fake_git.write_text("#!/bin/sh\necho planted\n", encoding="utf-8")
        if os.name != "nt":
            os.chmod(fake_git, 0o755)
        abs_good_dir = self.root / "abs_bin"
        abs_good_dir.mkdir()
        abs_git = abs_good_dir / ("git.exe" if os.name == "nt" else "git")
        abs_git.write_text("#!/bin/sh\necho real\n", encoding="utf-8")
        if os.name != "nt":
            os.chmod(abs_git, 0o755)
        orig_cwd = os.getcwd()
        try:
            os.chdir(cwd_fake_dir)
            with mock.patch.dict(os.environ, {"PATH": os.pathsep.join(["", ".", "./", str(abs_good_dir)])}):
                resolved = miner_db._resolve_git_executable()
            self.assertEqual(Path(resolved).resolve(), abs_git.resolve())
            with mock.patch.dict(os.environ, {"PATH": os.pathsep.join(["", "."])}):
                self.assertIsNone(miner_db._resolve_git_executable())
        finally:
            os.chdir(orig_cwd)

        captured_env: dict[str, str] = {}

        def _fake_subproc_run(cmd, **kwargs):
            captured_env.update(kwargs.get("env") or {})
            return subprocess.CompletedProcess(cmd, 0, b"ok\n", b"")

        with mock.patch.dict(
            os.environ,
            {
                "GIT_CONFIG": "/tmp/evil",
                "GIT_CONFIG_PARAMETERS": "'core.fsmonitor=evil'",
                "GIT_CONFIG_COUNT": "1",
                "GIT_DIR": "/tmp/wrong",
            },
        ), mock.patch.object(miner_db, "_resolve_git_executable", return_value="/usr/bin/git"), mock.patch.object(
            subprocess, "run", side_effect=_fake_subproc_run
        ):
            rc, _out, _err = miner_db._run_git(self.root, ["status"])
        self.assertEqual(rc, 0)
        for stripped_key in ("GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_DIR"):
            self.assertNotIn(stripped_key, captured_env)

        # 3a. "sealed_patterns": null refuses to clear active DB seals (explicit [] clears)
        db_r6 = self.root / "r6_pack2d.db"
        m_r6 = self.root / "m_r6.json"
        m_r6.write_text(json.dumps({"sealed_patterns": ["KEEP_ME_SEALED"], "sources": []}), encoding="utf-8")
        self.assertFalse(miner_db.ingest_from_manifest(db_r6, m_r6)["had_errors"])
        m_r6.write_text(json.dumps({"sealed_patterns": None, "sources": []}), encoding="utf-8")
        with self.assertRaises(ValueError):
            miner_db.ingest_from_manifest(db_r6, m_r6)
        m_r6.write_text(json.dumps({"sealed_patterns": [], "sources": []}), encoding="utf-8")
        self.assertFalse(miner_db.ingest_from_manifest(db_r6, m_r6)["had_errors"])

        # 3b. Offline review dir & offline notes file still purge when configured path matches sealed_patterns
        rev_off = self.root / "offline_client_alpha" / "reviews"
        rev_off.mkdir(parents=True)
        (rev_off / "r1-verdict.md").write_text("VERDICT: BLOCK\nSevere defect.\n", encoding="utf-8")
        notes_off_dir = self.root / "offline_client_alpha" / "docs"
        notes_off_dir.mkdir(parents=True)
        notes_off = notes_off_dir / "NOTES.md"
        # 3c. Also test duplicate note lines deduplicated by content_fp (2 identical + 1 unique -> 2 stored rows)
        notes_off.write_text(
            "- Repeated flaky test failure in payment retry worker\n"
            "- Repeated flaky test failure in payment retry worker\n"
            "- Distinct timeout issue in webhook dispatcher service\n",
            encoding="utf-8",
        )
        m_off = self.root / "m_offline_seal.json"
        m_off.write_text(
            json.dumps({
                "sealed_patterns": [],
                "sources": [
                    {"name": "rev_off", "kind": "review_doc", "path": str(rev_off), "enabled": True},
                    {"name": "notes_off", "kind": "notes", "path": str(notes_off), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        db_off = self.root / "r6_offline.db"
        res_off1 = miner_db.ingest_from_manifest(db_off, m_off)
        self.assertFalse(res_off1["had_errors"])
        conn = miner_db.connect_db(db_off)
        try:
            note_cnt = conn.execute("SELECT COUNT(*) FROM issue_events WHERE source_type = 'notes'").fetchone()[0]
            wm_notes = conn.execute("SELECT * FROM scan_watermarks WHERE source_name = 'notes_off'").fetchone()
            self.assertEqual(note_cnt, 2)
            self.assertEqual((wm_notes["discovered_count"], wm_notes["included_count"], wm_notes["filtered_noise_count"]), (3, 2, 1))
        finally:
            conn.close()
        self.assertTrue(miner_db.verify_db(db_off)["PASS"])

        # Take BOTH sources offline (remove from disk), then add 'offline_client_alpha' to sealed_patterns
        (rev_off / "r1-verdict.md").unlink()
        rev_off.rmdir()
        notes_off.unlink()
        notes_off_dir.rmdir()
        (self.root / "offline_client_alpha").rmdir()

        m_off.write_text(
            json.dumps({
                "sealed_patterns": ["offline_client_alpha"],
                "sources": [
                    {"name": "rev_off", "kind": "review_doc", "path": str(rev_off), "enabled": True},
                    {"name": "notes_off", "kind": "notes", "path": str(notes_off), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        res_off2 = miner_db.ingest_from_manifest(db_off, m_off)
        self.assertFalse(res_off2["had_errors"])
        self.assertEqual(res_off2["db_totals"]["total_events"], 0)
        self.assertTrue(miner_db.verify_db(db_off)["PASS"])

    def test_r7_blind_review_hardening_all_blockers(self) -> None:
        """Verify all R7 blind-review blockers & key minors:
        1. redactor.py: hardcoded fallback secrets (os.getenv default / || / ?? / or), non-colon Authorization
           forms (subscript / setRequestHeader / f-string / backtick), empty-host Cloud SQL URIs, JSON-escaped
           CLI secrets, column-aligned assignments (>6 spaces), triple-quoted strings (\"\"\" / '''), YAML
           secret containing '=' not treated as type annotation, compiler flags (-I/-L) home paths, ANSI color
           codes (raw & JSON-escaped), Slack token O(n) ReDoS & trailing '_' fix, structured card_number fields,
           camelCase sshPassphrase/dbPwd, matches_sealed Cf-whitespace/empty-error/Windows-slash, literal \\r\\n PEM.
        2. miner_db.py pack_2a: Windows _resolve_git_executable rejects git.cmd/git.bat (BatBadBut), JSON
           numeric sealed/leak detection, Chinese question false-positive guards (对不对/是不是这样),
           negated P0/reject guards.
        3. miner_db.py pack_2d: seal change -> partial error -> revert still triggers rescan via 'pending'
           sentinel, disabled sources matching sealed_patterns still purge existing rows without ingesting,
           exact case-sensitive scanned_files purge, unsealed empty review dir resets stale sealed watermark.
        """
        import time

        r = EntityRedactor(secret_key=b"7" * 32, home_username="r7dev")

        # 1a. All R7 redactor blockers
        r7_cases = [
            # Blocker 1: Hardcoded fallback secrets
            ('DB_PASSWORD = os.getenv("DB_PASSWORD", "SuperSecret123!")', "SuperSecret123!", "KV_SECRET"),
            ('DB_PASSWORD = os.environ.get("DB_PASSWORD", default="FallbackSec99!")', "FallbackSec99!", "KV_SECRET"),
            ('dbPassword = process.env.DB_PASSWORD || "SuperSecret123!"', "SuperSecret123!", "KV_SECRET"),
            ('dbPassword = process.env.DB_PASSWORD ?? "NullishSec99!"', "NullishSec99!", "KV_SECRET"),
            ("token = os.getenv('API_TOKEN') or 'OrFallbackSec99!'", "OrFallbackSec99!", "KV_SECRET"),
            # Blocker 2: Non-colon Authorization forms
            ('headers["Authorization"] = "Basic YWRtaW46aHVudGVyMg=="', "YWRtaW46aHVudGVyMg==", "AUTH_HEADER"),
            ('xhr.setRequestHeader("Authorization", "Basic YWRtaW46aHVudGVyMg==")', "YWRtaW46aHVudGVyMg==", "AUTH_HEADER"),
            ('"Authorization": f"Basic YWRtaW46aHVudGVyMg=="', "YWRtaW46aHVudGVyMg==", "AUTH_HEADER"),
            ('headers.Authorization = `Basic YWRtaW46aHVudGVyMg==`', "YWRtaW46aHVudGVyMg==", "AUTH_HEADER"),
            # Blocker 3: Empty-host Unix-socket / Cloud SQL URIs
            ("postgresql://dbuser:SuperSecret123@/mydb?host=/cloudsql/proj:us:inst", "SuperSecret123", "URI_PASSWORD"),
            ("redis://:UnixSockPass99@/var/run/redis.sock", "UnixSockPass99", "URI_PASSWORD"),
            # Blocker 4: JSON-escaped quoted CLI secrets
            (r'cmd --password \"SuperSecret123\" --verbose', "SuperSecret123", "KV_SECRET"),
            (r'cmd --api-key \"UnterminatedCli99', "UnterminatedCli99", "KV_SECRET"),
            # Blocker 5: Column-aligned assignments (>6 spaces)
            ('db_password            = "AlignedSecret123"', "AlignedSecret123", "KV_SECRET"),
            ('api_key    :              "YamlAlignedSec99"', "YamlAlignedSec99", "KV_SECRET"),
            # Blocker 6: Triple-quoted secrets
            ('password = """TripleDoubleSec123"""', "TripleDoubleSec123", "KV_SECRET"),
            ("password = '''\nTripleSingleSec123\n'''", "TripleSingleSec123", "KV_SECRET"),
            ('password = """UnterminatedTriple99', "UnterminatedTriple99", "KV_SECRET"),
            # Blocker 7: YAML secret with '=' must NOT expose leading part as type annotation
            ("password: Passw0rd=Extra99", "Passw0rd", "KV_SECRET"),
            # Blocker 8: Compiler flags -I / -L home paths
            ("clang -I/Users/alice/include -L/home/bob/lib main.c", "alice", "HOME_PATH"),
            ("clang -I/Users/alice/include -L/home/bob/lib main.c", "bob", "HOME_PATH"),
            # Blocker 9: Raw and JSON-escaped ANSI color codes before tokens
            ("\x1b[32m" + "ghp" + "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\x1b[0m", "A1b2C3d4E5f6", "GH_TOKEN"),
            (r"\u001b[32m" + "ghp" + "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + r"\u001b[0m", "A1b2C3d4E5f6", "GH_TOKEN"),
            # Blocker 10: Slack token with trailing '_'
            ("xox" + "b-123456789012-123456789012-abcdefghijklmnop_extra", "123456789012", "SLACK_TOKEN"),
            # Blocker 11: Structured card_number fields
            ('"card_number": "4111111111111111"', "4111111111111111", "BANK_CARD"),
            ("cardNumber=4111111111111111", "4111111111111111", "BANK_CARD"),
            # Blocker 12: camelCase passphrase / pwd / credentials
            ('"sshPassphrase": "SshPassSec99"', "SshPassSec99", "KV_SECRET"),
            ("dbPwd=DbPwdSecret99", "DbPwdSecret99", "KV_SECRET"),
            # Minor 4: literal \r\n before PEM END marker
            (r"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\r\n-----END PRIVATE KEY-----", "MIIEvQIBADAN", "PEM_PRIVATE_KEY"),
        ]
        for raw, secret_sub, expected_cat in r7_cases:
            leaks = scan_for_leaks(raw)
            self.assertIn(expected_cat, leaks, msg=f"R7 scan_for_leaks missed {expected_cat} in {raw!r} (got {leaks})")
            red = r.redact(raw)
            self.assertNotIn(secret_sub, red, msg=f"R7 redact left {secret_sub!r} in {red!r}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"R7 residual leak after redact({raw!r}) -> {red!r}")

        # Blocker 1 false-positive safety: JSON adjacent key after password must NOT be redacted
        json_adj = '{"password": "secretVal99", "username": "alice_normal"}'
        red_adj = r.redact(json_adj)
        self.assertIn('"username": "alice_normal"', red_adj)
        self.assertNotIn("secretVal99", red_adj)

        # Blocker 10 ReDoS regression: Slack token O(n) on repeated prefixes + trailing '_'
        t0 = time.perf_counter()
        slack_adv = ("xoxb-" * 10000) + "_"
        _ = scan_for_leaks(slack_adv)
        _ = r.redact(slack_adv)
        self.assertLess(time.perf_counter() - t0, 0.5, msg="Slack token ReDoS regression")

        # Minors 1, 2, 3 in matches_sealed: Cf+whitespace trim, empty-after-Cf raises ValueError, Windows slash match
        self.assertTrue(matches_sealed("", "/acme/repo", ["\ufeff Acme"]))
        self.assertTrue(matches_sealed("", r"C:\clients\acme\app.py", ["clients/acme"]))
        with self.assertRaises(ValueError):
            matches_sealed("text", "", ["\u200b"])

        # 2. pack_2a: Windows _resolve_git_executable rejects git.cmd/git.bat; JSON numeric sealed/leak; Chinese/negation guards
        win_bin = self.root / "win_bin"
        win_bin.mkdir()
        (win_bin / "git.cmd").write_text("@echo off\r\n", encoding="utf-8")
        (win_bin / "git.bat").write_text("@echo off\r\n", encoding="utf-8")
        with mock.patch.object(os, "name", "nt"), mock.patch.dict(os.environ, {"PATH": str(win_bin)}):
            self.assertIsNone(miner_db._resolve_git_executable())
        (win_bin / "git.exe").write_bytes(b"MZ")
        with mock.patch.object(os, "name", "nt"), mock.patch.dict(os.environ, {"PATH": str(win_bin)}):
            self.assertEqual(Path(miner_db._resolve_git_executable()).name, "git.exe")

        self.assertTrue(miner_db._json_obj_matches_sealed({"id": 8675309}, ["8675309"]))
        self.assertIn("PHONE", miner_db._scan_json_obj_leaks({"phone": 13800138000}))
        red_num_obj = miner_db._redact_json_obj({"phone": 13800138000, "count": 42}, r)
        self.assertEqual(red_num_obj["count"], 42)
        self.assertEqual(miner_db._scan_json_obj_leaks(red_num_obj), [])

        self.assertIsNone(miner_db.HUMAN_CORRECTION_RE.search("对不对？"))
        self.assertIsNone(miner_db.HUMAN_CORRECTION_RE.search("是不是这样"))
        self.assertIsNotNone(miner_db.HUMAN_CORRECTION_RE.search("不对，改错了"))
        self.assertEqual(miner_db.infer_severity("non-critical formatting issue", default="P1"), "P1")
        self.assertIsNone(miner_db.FALLBACK_REJECT_RE.search("复审无硬伤，没有阻断"))

        # 3a. pack_2d Blocker 1: seal change -> partial error -> revert STILL triggers rescan (via 'pending' sentinel)
        if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0:
            rev_dir = self.root / "r7_revert_rev"
            rev_dir.mkdir()
            f_ok = rev_dir / "r1-verdict.md"
            f_err = rev_dir / "r2-verdict.md"
            f_ok.write_text("VERDICT: BLOCK\nProject SEAL_TOKEN_R7 defect.\n", encoding="utf-8")
            f_err.write_text("VERDICT: BLOCK\nAnother defect.\n", encoding="utf-8")
            db_rev = self.root / "r7_revert.db"
            m_rev = self.root / "m_r7_rev.json"

            # Step 1: Ingest with ["SEAL_TOKEN_R7"] -> f_ok sealed, f_err ingested (digest A stored)
            m_rev.write_text(
                json.dumps({"sealed_patterns": ["SEAL_TOKEN_R7"], "sources": [{"name": "rev_r7", "kind": "review_doc", "path": str(rev_dir), "enabled": True}]}),
                encoding="utf-8",
            )
            res1 = miner_db.ingest_from_manifest(db_rev, m_rev)
            self.assertFalse(res1["had_errors"])
            self.assertEqual(res1["db_totals"]["total_events"], 1)

            # Step 2: Change to [] while f_err is unreadable -> f_ok ingested, error returned, digest MUST become 'pending'
            try:
                os.chmod(f_err, 0o000)
                m_rev.write_text(
                    json.dumps({"sealed_patterns": [], "sources": [{"name": "rev_r7", "kind": "review_doc", "path": str(rev_dir), "enabled": True}]}),
                    encoding="utf-8",
                )
                res2 = miner_db.ingest_from_manifest(db_rev, m_rev)
                self.assertTrue(res2["had_errors"])
                self.assertEqual(res2["db_totals"]["total_events"], 2)
            finally:
                os.chmod(f_err, 0o644)

            # Step 3: Revert to ["SEAL_TOKEN_R7"] -> MUST rescan f_ok (not skip!) and drop back to 1 event
            m_rev.write_text(
                json.dumps({"sealed_patterns": ["SEAL_TOKEN_R7"], "sources": [{"name": "rev_r7", "kind": "review_doc", "path": str(rev_dir), "enabled": True}]}),
                encoding="utf-8",
            )
            res3 = miner_db.ingest_from_manifest(db_rev, m_rev)
            self.assertFalse(res3["had_errors"])
            self.assertEqual(res3["db_totals"]["total_events"], 1)
            self.assertTrue(miner_db.verify_db(db_rev)["PASS"])

        # 3b. pack_2d Blocker 2: disabled source whose path matches sealed_patterns STILL purges old rows (never ingests)
        dis_rev = self.root / "secret_disabled_client" / "reviews"
        dis_rev.mkdir(parents=True)
        (dis_rev / "r1-verdict.md").write_text("VERDICT: BLOCK\nGeneric defect text.\n", encoding="utf-8")
        dis_notes = self.root / "secret_disabled_client" / "NOTES.md"
        dis_notes.write_text("- Generic recurring issue without client name in text\n", encoding="utf-8")
        other_rev = self.root / "other_client" / "reviews"
        other_rev.mkdir(parents=True)
        (other_rev / "r1-verdict.md").write_text("VERDICT: BLOCK\nUnrelated client issue.\n", encoding="utf-8")

        m_dis = self.root / "m_dis.json"
        m_dis.write_text(
            json.dumps({
                "sealed_patterns": [],
                "sources": [
                    {"name": "RevCase", "kind": "review_doc", "path": str(dis_rev), "enabled": True},
                    {"name": "revcase", "kind": "review_doc", "path": str(other_rev), "enabled": True},
                    {"name": "notes_dis", "kind": "notes", "path": str(dis_notes), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        db_dis = self.root / "r7_dis.db"
        self.assertFalse(miner_db.ingest_from_manifest(db_dis, m_dis)["had_errors"])
        conn = miner_db.connect_db(db_dis)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM issue_events").fetchone()[0], 3)
        finally:
            conn.close()

        # Now seal 'secret_disabled_client' AND set enabled: false in the SAME edit!
        # Must purge RevCase & notes_dis while leaving case-distinct 'revcase' intact!
        m_dis.write_text(
            json.dumps({
                "sealed_patterns": ["secret_disabled_client"],
                "sources": [
                    {"name": "RevCase", "kind": "review_doc", "path": str(dis_rev), "enabled": False},
                    {"name": "revcase", "kind": "review_doc", "path": str(other_rev), "enabled": True},
                    {"name": "notes_dis", "kind": "notes", "path": str(dis_notes), "enabled": False},
                ],
            }),
            encoding="utf-8",
        )
        res_dis2 = miner_db.ingest_from_manifest(db_dis, m_dis)
        self.assertFalse(res_dis2["had_errors"])
        self.assertEqual(res_dis2["db_totals"]["total_events"], 1)
        self.assertTrue(miner_db.verify_db(db_dis)["PASS"])

        # Minor 4: unsealing an empty review dir resets stale 'sealed_source' watermark cleanly
        (dis_rev / "r1-verdict.md").unlink()
        m_dis.write_text(
            json.dumps({
                "sealed_patterns": [],
                "sources": [
                    {"name": "RevCase", "kind": "review_doc", "path": str(dis_rev), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        self.assertFalse(miner_db.ingest_from_manifest(db_dis, m_dis)["had_errors"])
        conn = miner_db.connect_db(db_dis)
        try:
            wm = conn.execute("SELECT last_watermark, sealed_or_unreadable_count FROM scan_watermarks WHERE source_name = 'RevCase'").fetchone()
            self.assertNotEqual(wm["last_watermark"], "sealed_source")
            self.assertEqual(wm["sealed_or_unreadable_count"], 0)
        finally:
            conn.close()

    def test_r8_blind_review_hardening_all_blockers(self) -> None:
        """Verify all R8 blind-review blockers & key minors:
        1. redactor.py: wrapper calls with prefix & new/await (`SecretBytes(b"...")`, `new SecretKeySpec("...")`),
           JSON-escaped triple quotes (`\"\"\"...\"\"\"`), qualified/custom type annotations (`typing.Optional[str]`,
           `pydantic.SecretStr`, `MyType`), CLI bare values with backslashes (`p4\\$sW0rd123`, `hunter2\\!secret`),
           WSL/Git Bash spaced & backslash-escaped usernames (`/mnt/c/Users/Jane Doe/...`, `/c/Users/Jane\\ Doe/...`),
           multi-word unquoted passphrases & app_password, URL-encoded `%40` email, `HTTP_AUTHORIZATION`,
           `xoxc-` Slack token, text slash-normalized sealed patterns.
        2. miner_db.py pack_2c: `_ingest_git_source` purges offline symlinked repo, permission-denied repo,
           and relocated repo on seal via persisted `git_skeys:*`.
        3. miner_db.py pack_2d: duplicate-named sources where the second source is sealed MUST NOT purge
           the first live source's events or scanned_files (for both review_doc and notes).
        """
        r = EntityRedactor(secret_key=b"8" * 32, home_username="r8dev")

        r8_cases = [
            # Blocker 1: Wrapper calls with prefix & new/await
            ('api_secret = SecretBytes(b"wrapperByteSec99")', "wrapperByteSec99", "KV_SECRET"),
            ('secretKey = new SecretKeySpec("javaKeySec99".getBytes(), "AES")', "javaKeySec99", "KV_SECRET"),
            ('token = await loadSecret("awaitWrapSec99")', "awaitWrapSec99", "KV_SECRET"),
            # Blocker 2: JSON-escaped triple quotes
            (r'password = \"\"\"escTripleSec99\"\"\"', "escTripleSec99", "KV_SECRET"),
            (r"password = \'\'\'escSingleTriple99\'\'\'", "escSingleTriple99", "KV_SECRET"),
            # Blocker 3: Qualified / custom type annotations before quoted literal
            ('api_key: typing.Optional[str] = "qualOptSec99"', "qualOptSec99", "KV_SECRET"),
            ('password: pydantic.SecretStr = "pydSec99"', "pydSec99", "KV_SECRET"),
            ('password: MyType = "customTypeSec99"', "customTypeSec99", "KV_SECRET"),
            # Blocker 4: CLI bare values containing backslashes
            (r"cli --password p4\$sW0rd123 --ok", "sW0rd123", "KV_SECRET"),
            (r"cli --password hunter2\!secret --ok", "secret", "KV_SECRET"),
            # Blocker 5: Spaced & backslash-escaped WSL/Git Bash usernames + case-insensitive /users/
            ("/mnt/c/Users/Jane Doe/project/app.py", "Jane Doe", "HOME_PATH"),
            ("/mnt/c/Users/Jane Doe/project/app.py", "Doe", "HOME_PATH"),
            ("/c/Users/Jane Doe/project/app.py", "Doe", "HOME_PATH"),
            (r"/mnt/c/Users/Jane\ Doe/project/app.py", "Doe", "HOME_PATH"),
            ("/mnt/c/users/alice/project/app.py", "alice", "HOME_PATH"),
            # Blocker 6: Multi-word unquoted passphrases & app_password
            ("passphrase: correct horse battery staple", "staple", "KV_SECRET"),
            ("app_password: abcd efgh ijkl mnop", "mnop", "KV_SECRET"),
            # Minors: URL-encoded %40 email, HTTP_AUTHORIZATION, xoxc- Slack token
            ("GET /u?email=alice%40corp.com HTTP/1.1", "alice%40corp.com", "EMAIL"),
            ("HTTP_AUTHORIZATION=Basic YWRtaW46aHVudGVyMg==", "YWRtaW46aHVudGVyMg==", "AUTH_HEADER"),
            ("xox" + "c-123456789012-123456789012-abcdefghijklmnop", "123456789012", "SLACK_TOKEN"),
        ]
        for raw, secret_sub, expected_cat in r8_cases:
            leaks = scan_for_leaks(raw)
            self.assertIn(expected_cat, leaks, msg=f"R8 scan_for_leaks missed {expected_cat} in {raw!r} (got {leaks})")
            red = r.redact(raw)
            self.assertNotIn(secret_sub, red, msg=f"R8 redact left {secret_sub!r} in {red!r}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"R8 residual leak after redact({raw!r}) -> {red!r}")

        # Verify YAML secret with '=' is STILL fully redacted (Blocker 3 fix did not regress R7 Blocker 7)
        yaml_eq = r.redact("password: Passw0rd=Extra99")
        self.assertNotIn("Passw0rd", yaml_eq)
        self.assertNotIn("Extra99", yaml_eq)
        # Verify text-level slash normalization in matches_sealed
        self.assertTrue(matches_sealed(r"error in C:\clients\acme\app.py", "", ["clients/acme"]))

        # 2. pack_2c Blocker 1: Git repo offline-symlink seal & relocation seal purge all prior events
        if os.name == "posix":
            vol_a = self.root / "vol_a" / "proj_git"
            _init_git_repo(vol_a)
            _git_commit(vol_a, "app.py", "x = 1\n", "fix: initial bug")
            sym_parent = self.root / "sym_projects"
            os.symlink(self.root / "vol_a", sym_parent)
            sym_repo = sym_parent / "proj_git"

            db_git = self.root / "r8_git.db"
            m_git = self.root / "m_r8_git.json"
            m_git.write_text(
                json.dumps({"sealed_patterns": [], "sources": [{"name": "git_sym", "kind": "git_repo", "path": str(sym_repo), "enabled": True}]}),
                encoding="utf-8",
            )
            self.assertFalse(miner_db.ingest_from_manifest(db_git, m_git)["had_errors"])
            self.assertEqual(miner_db.run_stats(db_git)["total_events"], 1)

            # Unmount volume (remove vol_a target behind symlink) AND seal 'proj_git' -> MUST purge stored event!
            import shutil

            shutil.rmtree(self.root / "vol_a")
            m_git.write_text(
                json.dumps({"sealed_patterns": ["proj_git"], "sources": [{"name": "git_sym", "kind": "git_repo", "path": str(sym_repo), "enabled": True}]}),
                encoding="utf-8",
            )
            res_unmount_seal = miner_db.ingest_from_manifest(db_git, m_git)
            self.assertFalse(res_unmount_seal["had_errors"])
            self.assertEqual(res_unmount_seal["db_totals"]["total_events"], 0)
            self.assertTrue(miner_db.verify_db(db_git)["PASS"])

            # Relocation test: ingest at path A, relocate source 'git_reloc' to path B, then seal B -> A's rows purged too!
            repo_loc_a = self.root / "loc_a" / "reloc_app"
            repo_loc_b = self.root / "loc_b" / "reloc_app_secret"
            _init_git_repo(repo_loc_a)
            _git_commit(repo_loc_a, "a.py", "1\n", "fix: bug at loc a")
            _init_git_repo(repo_loc_b)
            _git_commit(repo_loc_b, "b.py", "2\n", "fix: bug at loc b")
            db_rel = self.root / "r8_reloc.db"
            m_rel = self.root / "m_r8_reloc.json"
            m_rel.write_text(
                json.dumps({"sealed_patterns": [], "sources": [{"name": "git_reloc", "kind": "git_repo", "path": str(repo_loc_a), "enabled": True}]}),
                encoding="utf-8",
            )
            self.assertFalse(miner_db.ingest_from_manifest(db_rel, m_rel)["had_errors"])
            self.assertEqual(miner_db.run_stats(db_rel)["total_events"], 1)
            # Relocate same source name to loc_b & seal loc_b -> BOTH loc_a and loc_b purged!
            m_rel.write_text(
                json.dumps({"sealed_patterns": ["reloc_app_secret"], "sources": [{"name": "git_reloc", "kind": "git_repo", "path": str(repo_loc_b), "enabled": True}]}),
                encoding="utf-8",
            )
            res_rel_seal = miner_db.ingest_from_manifest(db_rel, m_rel)
            self.assertFalse(res_rel_seal["had_errors"])
            self.assertEqual(res_rel_seal["db_totals"]["total_events"], 0)
            self.assertTrue(miner_db.verify_db(db_rel)["PASS"])

        # 3. pack_2d Blocker 1: duplicate source names (first public, second sealed) must NOT wipe first source
        dup_rev_pub = self.root / "dup_pub" / "reviews"
        dup_rev_sec = self.root / "dup_secret" / "reviews"
        dup_rev_pub.mkdir(parents=True)
        dup_rev_sec.mkdir(parents=True)
        (dup_rev_pub / "r1-verdict.md").write_text("VERDICT: BLOCK\nPublic review issue.\n", encoding="utf-8")
        (dup_rev_sec / "r1-verdict.md").write_text("VERDICT: BLOCK\nPrivate review issue.\n", encoding="utf-8")
        dup_note_pub = self.root / "dup_pub" / "NOTES.md"
        dup_note_sec = self.root / "dup_secret" / "NOTES.md"
        dup_note_pub.write_text("- Public recurring build issue to preserve\n", encoding="utf-8")
        dup_note_sec.write_text("- Secret recurring issue to exclude\n", encoding="utf-8")

        m_dup = self.root / "m_r8_dup.json"
        m_dup.write_text(
            json.dumps({
                "sealed_patterns": ["dup_secret"],
                "sources": [
                    {"name": "reviews", "kind": "review_doc", "path": str(dup_rev_pub), "enabled": True},
                    {"name": "reviews", "kind": "review_doc", "path": str(dup_rev_sec), "enabled": True},
                    {"name": "notes", "kind": "notes", "path": str(dup_note_pub), "enabled": True},
                    {"name": "notes", "kind": "notes", "path": str(dup_note_sec), "enabled": False},
                ],
            }),
            encoding="utf-8",
        )
        db_dup = self.root / "r8_dup.db"
        res_dup = miner_db.ingest_from_manifest(db_dup, m_dup)
        self.assertFalse(res_dup["had_errors"])
        self.assertEqual(res_dup["db_totals"]["total_events"], 2)
        self.assertTrue(miner_db.verify_db(db_dup)["PASS"])

    def test_r9_blind_review_hardening_all_blockers(self) -> None:
        """Regression tests for all Round 9 blind-review blockers (pack_1b_a, pack_1b_b, pack_2c, pack_2d)."""
        import time

        r = EntityRedactor(secret_key=b"9" * 32, home_username="r9dev")

        # 1. pack_1b_a & pack_1b_b blockers
        r9_cases = [
            # Fallback literals: empty default + or, PHP/Kotlin ?:, no-space ||, chained ||
            ('password = os.getenv("DB_PASSWORD", "") or "r9FallbackSec1"', "r9FallbackSec1", "KV_SECRET"),
            ("$password = getenv('DB_PASSWORD') ?: 'r9ElvisSec2'", "r9ElvisSec2", "KV_SECRET"),
            ('password = env.get("DB_PASSWORD")||"r9TightOrSec3"', "r9TightOrSec3", "KV_SECRET"),
            ('password = cfg.pw || "r9ChainFirst1" || "r9ChainSecond2"', "r9ChainSecond2", "KV_SECRET"),
            # Comma-delimited secret pairs
            ('["mysql", "--password", "r9ArgvSecret4"]', "r9ArgvSecret4", "KV_SECRET"),
            ('os.environ.setdefault("DB_PASSWORD", "r9SetDefSec5")', "r9SetDefSec5", "KV_SECRET"),
            ('password = SecretStr(os.getenv("DB_PASSWORD", "r9NestedWrap6"))', "r9NestedWrap6", "KV_SECRET"),
            # Authorization with => & RFC 6750 ~ in Bearer
            ("'Authorization' => 'Basic YWRtaW46aHVudGVyMg=='", "YWRtaW46aHVudGVyMg==", "AUTH_HEADER"),
            ("Authorization: Bearer tok~1234567890abcdef", "tok~1234567890abcdef", "AUTH_HEADER"),
            # Cookie subscript, setter call, mixed quotes, Node array form
            ('headers["Cookie"] = "sid=8f3ab2c1d4e5f607"', "8f3ab2c1d4e5f607", "COOKIE"),
            ('res.setHeader("Set-Cookie", "sid=8f3ab2c1d4e5f608")', "8f3ab2c1d4e5f608", "COOKIE"),
            ('{"Cookie": \'sid=8f3ab2c1d4e5f609\'}', "8f3ab2c1d4e5f609", "COOKIE"),
            ('{"set-cookie": ["connect.sid=s%3Ar9CookieArr1", "csrf=r9CookieArr2"]}', "r9CookieArr2", "COOKIE"),
            # Leading backslash bare secrets (KV & CLI)
            (r"PASSWORD=\$ecretPass123", "ecretPass123", "KV_SECRET"),
            (r"mysql --password \$ecretPass456", "ecretPass456", "KV_SECRET"),
            # Parenthesized-expression exemption tightened
            ('password = (b"r9ParenQuote7")', "r9ParenQuote7", "KV_SECRET"),
            ("password = (Kx9mQ2vL7pR", "Kx9mQ2vL7pR", "KV_SECRET"),
            # Bare passphrase starting with dummy word ('this')
            ("passphrase: this horse battery staple", "staple", "KV_SECRET"),
            # URI passwords in diff, attached flag, and string concatenation
            ("+postgres://admin:r9DiffUriPw@localhost:5432/app", "r9DiffUriPw", "URI_PASSWORD"),
            ("-dpostgres://admin:r9FlagUriPw@localhost:5432/app", "r9FlagUriPw", "URI_PASSWORD"),
            ('"mongodb://admin:r9ConcatUriPw@" + host', "r9ConcatUriPw", "URI_PASSWORD"),
            # Provider tokens after \uXXXX and %XX
            (r"\u003d" + "ghp" + "_1234567890abcdefghij1234", "ghp" + "_1234567890", "GH_TOKEN"),
            (r"\u003c" + "sk-" + "ant-api03-1234567890abcdefghij", "sk-" + "ant-api03", "API_KEY"),
            ("token%3D" + "ghp" + "_9876543210abcdefghij9876", "ghp" + "_9876543210", "GH_TOKEN"),
            # Orphaned PGP tail with 5-char checksum and 4-char PEM tail
            ("QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB\n=aB3d\n-----END PGP PRIVATE KEY BLOCK-----", "QUFBQUFBQUFB", "PEM_PRIVATE_KEY"),
            ("QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB\nabcd\n-----END PRIVATE KEY-----", "QUFBQUFBQUFB", "PEM_PRIVATE_KEY"),
            # Dash-encoded non-standard homes
            ("-var-home-alice-proj", "alice", "HOME_PATH"),
            ("-export-home-bob-proj", "bob", "HOME_PATH"),
            ("-System-Volumes-Data-Users-carol-proj", "carol", "HOME_PATH"),
            ("-Volumes-ExtDrive-Users-dave-proj", "dave", "HOME_PATH"),
        ]
        for raw, secret_sub, expected_cat in r9_cases:
            leaks = scan_for_leaks(raw)
            self.assertIn(expected_cat, leaks, msg=f"R9 scan_for_leaks missed {expected_cat} in {raw!r} (got {leaks})")
            red = r.redact(raw)
            self.assertNotIn(secret_sub, red, msg=f"R9 redact left {secret_sub!r} in {red!r}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"R9 residual leak after redact({raw!r}) -> {red!r}")

        # Verify column list & safe dotted paren expr are NOT over-redacted
        self.assertEqual(r.redact('cols = ["password", "username"]'), 'cols = ["password", "username"]')
        self.assertEqual(r.redact("password = (cfg.db_password)"), "password = (cfg.db_password)")
        # Verify chained fallback scrubs BOTH literals
        chained_red = r.redact('password = cfg.pw || "r9ChainFirst1" || "r9ChainSecond2"')
        self.assertNotIn("r9ChainFirst1", chained_red)
        self.assertNotIn("r9ChainSecond2", chained_red)

        # Verify PASSPHRASE_BARE_RE has no quadratic ReDoS on 100KB `"passphrase=" * N` (with and without space)
        for redos_payload in ("passphrase=" * 9000, ("passphrase=" * 9000) + " end"):
            t0 = time.monotonic()
            _ = scan_for_leaks(redos_payload)
            red_redos = r.redact(redos_payload)
            self.assertLess(time.monotonic() - t0, 0.5)
            self.assertEqual(scan_for_leaks(red_redos), [])

        # Verify matches_sealed handles JSON-escaped Windows backslashes and \uXXXX / surrogate escapes
        self.assertTrue(matches_sealed(r'{"p": "D:\\clients\\acme\\api"}', "", ["clients/acme"]))
        self.assertTrue(matches_sealed(r'{"p": "D:\\clients\\acme\\api"}', "", [r"clients\acme"]))
        self.assertTrue(matches_sealed(r'{"title": "\u9879\u76ee"}', "", ["项目"]))
        self.assertTrue(matches_sealed(r'{"title": "\\u9879\\u76ee"}', "", ["项目"]))
        self.assertTrue(matches_sealed(r'{"icon": "\ud83d\ude80secret"}', "", ["🚀secret"]))

        # 2. pack_2c Blocker 1: Git relocation A -> B (failed first scan) -> B succeeds; and A -> B -> A
        repo_a = self.root / "r9_reloc_a"
        repo_b = self.root / "r9_reloc_b"
        _init_git_repo(repo_a)
        _git_commit(repo_a, "a.py", "a = 1\n", "fix: bug in repo a")
        db_rel = self.root / "r9_reloc.db"
        m_rel = self.root / "m_r9_reloc.json"
        m_rel.write_text(
            json.dumps({"sealed_patterns": [], "sources": [{"name": "git_mv", "kind": "git_repo", "path": str(repo_a), "enabled": True}]}),
            encoding="utf-8",
        )
        self.assertFalse(miner_db.ingest_from_manifest(db_rel, m_rel)["had_errors"])
        self.assertEqual(miner_db.run_stats(db_rel)["total_events"], 1)

        # Move to B while B does not exist yet (failed first scan)
        m_rel.write_text(
            json.dumps({"sealed_patterns": [], "sources": [{"name": "git_mv", "kind": "git_repo", "path": str(repo_b), "enabled": True}]}),
            encoding="utf-8",
        )
        res_fail_b = miner_db.ingest_from_manifest(db_rel, m_rel)
        self.assertTrue(res_fail_b["had_errors"])
        self.assertEqual(res_fail_b["db_totals"]["total_events"], 1)

        # Now create B and re-run -> MUST still detect relocation, ingest B, and purge A's rows!
        _init_git_repo(repo_b)
        _git_commit(repo_b, "b.py", "b = 1\n", "fix: bug in repo b")
        res_ok_b = miner_db.ingest_from_manifest(db_rel, m_rel)
        self.assertFalse(res_ok_b["had_errors"])
        self.assertEqual(res_ok_b["db_totals"]["total_events"], 1)
        q_b = miner_db.run_query(db_rel, "bug in repo")
        self.assertEqual(len(q_b), 1)
        self.assertIn("repo b", q_b[0]["title"])

        # Move back B -> A -> MUST detect relocation, re-ingest A, and purge B's rows!
        m_rel.write_text(
            json.dumps({"sealed_patterns": [], "sources": [{"name": "git_mv", "kind": "git_repo", "path": str(repo_a), "enabled": True}]}),
            encoding="utf-8",
        )
        res_back_a = miner_db.ingest_from_manifest(db_rel, m_rel)
        self.assertFalse(res_back_a["had_errors"])
        self.assertEqual(res_back_a["db_totals"]["total_events"], 1)
        q_a = miner_db.run_query(db_rel, "bug in repo")
        self.assertEqual(len(q_a), 1)
        self.assertIn("repo a", q_a[0]["title"])

        # 3. pack_2d Blocker 1: duplicate source names Repro A (name sealed) & Repro B (first removed, second path sealed)
        n1 = self.root / "r9_dup_1" / "NOTES.md"
        n2 = self.root / "r9_dup_2_secret" / "NOTES.md"
        n1.parent.mkdir(parents=True)
        n2.parent.mkdir(parents=True)
        n1.write_text("- First notes recurring issue alpha\n", encoding="utf-8")
        n2.write_text("- Second notes recurring issue beta\n", encoding="utf-8")

        # Repro A: ingest two 'acme' notes sources, then seal 'acme' -> BOTH must be purged!
        db_dup_a = self.root / "r9_dup_a.db"
        m_dup_a = self.root / "m_r9_dup_a.json"
        m_dup_a.write_text(
            json.dumps({
                "sealed_patterns": [],
                "sources": [
                    {"name": "acme", "kind": "notes", "path": str(n1), "enabled": True},
                    {"name": "acme", "kind": "notes", "path": str(n2), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        self.assertFalse(miner_db.ingest_from_manifest(db_dup_a, m_dup_a)["had_errors"])
        self.assertEqual(miner_db.run_stats(db_dup_a)["total_events"], 2)
        m_dup_a.write_text(
            json.dumps({
                "sealed_patterns": ["acme"],
                "sources": [
                    {"name": "acme", "kind": "notes", "path": str(n1), "enabled": True},
                    {"name": "acme", "kind": "notes", "path": str(n2), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        res_dup_a = miner_db.ingest_from_manifest(db_dup_a, m_dup_a)
        self.assertFalse(res_dup_a["had_errors"])
        self.assertEqual(res_dup_a["db_totals"]["total_events"], 0)

        # Repro B: ingest two 'acme' notes sources, then remove first & seal second's path -> second's acme_<sfx> purged!
        db_dup_b = self.root / "r9_dup_b.db"
        m_dup_b = self.root / "m_r9_dup_b.json"
        m_dup_b.write_text(
            json.dumps({
                "sealed_patterns": [],
                "sources": [
                    {"name": "acme", "kind": "notes", "path": str(n1), "enabled": True},
                    {"name": "acme", "kind": "notes", "path": str(n2), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        self.assertFalse(miner_db.ingest_from_manifest(db_dup_b, m_dup_b)["had_errors"])
        self.assertEqual(miner_db.run_stats(db_dup_b)["total_events"], 2)
        m_dup_b.write_text(
            json.dumps({
                "sealed_patterns": ["r9_dup_2_secret"],
                "sources": [
                    {"name": "acme", "kind": "notes", "path": str(n2), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        res_dup_b = miner_db.ingest_from_manifest(db_dup_b, m_dup_b)
        self.assertFalse(res_dup_b["had_errors"])
        # Second (sealed) source's acme_<sfx2> row MUST be purged while first (unsealed) source's row stays intact
        self.assertEqual(res_dup_b["db_totals"]["total_events"], 1)
        self.assertEqual(len(miner_db.run_query(db_dup_b, "beta")), 0)
        self.assertEqual(len(miner_db.run_query(db_dup_b, "alpha")), 1)

        # 4. pack_2c Blocker 2 + pack_2d Minor 3 & 6: unexpandable ~user path still purges when sealed; invalid unreadable_boundaries rejected
        m_bad_b = self.root / "m_r9_bad_boundaries.json"
        m_bad_b.write_text(json.dumps({"sealed_patterns": [], "sources": [], "unreadable_boundaries": 123}), encoding="utf-8")
        with self.assertRaises(ValueError):
            miner_db.ingest_from_manifest(self.root / "r9_bad_b.db", m_bad_b)

        m_tilde = self.root / "m_r9_tilde.json"
        m_tilde.write_text(
            json.dumps({
                "sealed_patterns": ["ghost_sealed_proj"],
                "sources": [
                    {"name": "log_tilde", "kind": "claude_code", "path": "~nonexistent_user_xyz_99/ghost_sealed_proj", "enabled": True},
                    {"name": "git_tilde", "kind": "git_repo", "path": "~nonexistent_user_xyz_99/ghost_sealed_proj", "enabled": True},
                    {"name": "rev_tilde", "kind": "review_doc", "path": "~nonexistent_user_xyz_99/ghost_sealed_proj", "enabled": True},
                    {"name": "note_tilde", "kind": "notes", "path": "~nonexistent_user_xyz_99/ghost_sealed_proj/NOTES.md", "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        res_tilde = miner_db.ingest_from_manifest(self.root / "r9_tilde.db", m_tilde)
        self.assertFalse(res_tilde["had_errors"])
        self.assertTrue(miner_db.verify_db(self.root / "r9_tilde.db")["PASS"])

    def test_r10_blind_review_hardening_all_blockers(self) -> None:
        """Regression tests for all Round 10 blind-review blockers (pack_1b_a, pack_1b_b, pack_2c, pack_2d)."""
        import time

        r = EntityRedactor(secret_key=b"a" * 32, home_username="r10dev")

        # 1. pack_1b_a & pack_1b_b blockers
        long_b64_sec = "A" * 620
        r10_cases = [
            # ASCII-prefixed Chinese secret keys
            ("MySQL密码：r10MysqlSec1", "r10MysqlSec1", "KV_SECRET"),
            ("root密码: r10RootSec2", "r10RootSec2", "KV_SECRET"),
            ("API密钥：r10ApiKeySec3", "r10ApiKeySec3", "KV_SECRET"),
            # camelCase *Pass keys (and call args)
            ('dbPass = "r10DbPass4"', "r10DbPass4", "KV_SECRET"),
            ('smtpPass: "r10SmtpPass5"', "r10SmtpPass5", "KV_SECRET"),
            ('cfg.set("dbPass", "r10CallPass6")', "r10CallPass6", "KV_SECRET"),
            # URI password before lone @/
            ('"postgresql://app:r10LoneSlash7@/" + dbname', "r10LoneSlash7", "URI_PASSWORD"),
            ("postgresql://app:r10BareSlash8@/", "r10BareSlash8", "URI_PASSWORD"),
            # Phone & UNIX home path immediately after \uXXXX
            (r"\u624b\u673a\u53f713800138000", "13800138000", "PHONE"),
            (r"\u0022/Users/alice/x\u0022", "alice", "HOME_PATH"),
            # Indented / prefixed orphan PEM tails
            ("    QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB\n    -----END RSA PRIVATE KEY-----", "QUFBQUFBQUFB", "PEM_PRIVATE_KEY"),
            ("+QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB\n+-----END PRIVATE KEY-----", "QUFBQUFBQUFB", "PEM_PRIVATE_KEY"),
            ("42: QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB\n43: -----END PRIVATE KEY-----", "QUFBQUFBQUFB", "PEM_PRIVATE_KEY"),
            # Multi-line cookie array + empty element before real cookie
            ("'set-cookie': [\n  'connect.sid=s%3Ar10MultiCk1; Path=/',\n  'auth=r10MultiCk2; HttpOnly'\n]", "r10MultiCk2", "COOKIE"),
            ('{"set-cookie": ["", "sid=r10AfterEmptyCk3"]}', "r10AfterEmptyCk3", "COOKIE"),
            # Multi-line fallbacks + >512-char single-line fallback + \n inside quoted fallback
            ('const apiKey = process.env.API_KEY ||\n  "r10MultiLineFb1";', "r10MultiLineFb1", "KV_SECRET"),
            ('API_KEY = os.getenv(\n    "API_KEY",\n    "r10MultiLineCall2",\n)', "r10MultiLineCall2", "KV_SECRET"),
            (f'PRIVATE_KEY = os.getenv("PRIVATE_KEY") or "{long_b64_sec}"', long_b64_sec[:32], "KV_SECRET"),
            (r'API_KEY = os.getenv("API_KEY") or "r10Line1\nr10Line2Secret"', "r10Line2Secret", "KV_SECRET"),
            # Bare passphrase starting with "new" (non-code)
            ("passphrase = new york giants 2024", "giants", "KV_SECRET"),
        ]
        for raw, secret_sub, expected_cat in r10_cases:
            leaks = scan_for_leaks(raw)
            self.assertIn(expected_cat, leaks, msg=f"R10 scan_for_leaks missed {expected_cat} in {raw[:80]!r} (got {leaks})")
            red = r.redact(raw)
            self.assertNotIn(secret_sub, red, msg=f"R10 redact left {secret_sub!r} in {red[:120]!r}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"R10 residual leak after redact({raw[:80]!r}) -> {red[:120]!r}")

        # Verify bypass/compass are NOT falsely matched by camelCase *Pass
        self.assertEqual(r.redact('bypass = "allow_check"'), 'bypass = "allow_check"')
        self.assertEqual(r.redact('compass = "north_east"'), 'compass = "north_east"')

        # Verify adversarial cookie-array CPU DoS input runs in strict O(n) (<0.2s)
        adv_cookie = ("cookie:[" * 256) + ('\\"' * 1024)
        t0 = time.monotonic()
        _ = scan_for_leaks(adv_cookie)
        _ = r.redact(adv_cookie)
        self.assertLess(time.monotonic() - t0, 0.3)

        # Verify percent-encoded sealed patterns (ASCII & UTF-8)
        self.assertTrue(matches_sealed("file:///work/Secret%20Project/a.py", "", ["Secret Project"]))
        self.assertTrue(matches_sealed("file:///work/%E9%A1%B9%E7%9B%AE/a.py", "", ["项目"]))

        # 2. pack_2c Blocker 1: Git rename-and-reuse AND swap must preserve all rows & conservation
        r1 = self.root / "r10_repo1"
        r2 = self.root / "r10_repo2"
        _init_git_repo(r1)
        _git_commit(r1, "f1.py", "1\n", "fix: bug one in r1")
        _init_git_repo(r2)
        _git_commit(r2, "f2.py", "2\n", "fix: bug two in r2")

        # 2a. Rename-and-reuse: Run 1 app->r1; Run 2 app-old->r1, app->r2
        db_rr = self.root / "r10_rr.db"
        m_rr = self.root / "m_r10_rr.json"
        m_rr.write_text(
            json.dumps({"sealed_patterns": [], "sources": [{"name": "app", "kind": "git_repo", "path": str(r1), "enabled": True}]}),
            encoding="utf-8",
        )
        self.assertFalse(miner_db.ingest_from_manifest(db_rr, m_rr)["had_errors"])
        m_rr.write_text(
            json.dumps({
                "sealed_patterns": [],
                "sources": [
                    {"name": "app-old", "kind": "git_repo", "path": str(r1), "enabled": True},
                    {"name": "app", "kind": "git_repo", "path": str(r2), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        res_rr = miner_db.ingest_from_manifest(db_rr, m_rr)
        self.assertFalse(res_rr["had_errors"])
        self.assertEqual(res_rr["db_totals"]["total_events"], 2)
        self.assertTrue(miner_db.verify_db(db_rr)["PASS"])

        # 2b. Swap: A->r1, B->r2 then A->r2, B->r1
        db_sw = self.root / "r10_sw.db"
        m_sw = self.root / "m_r10_sw.json"
        m_sw.write_text(
            json.dumps({
                "sealed_patterns": [],
                "sources": [
                    {"name": "A", "kind": "git_repo", "path": str(r1), "enabled": True},
                    {"name": "B", "kind": "git_repo", "path": str(r2), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        self.assertFalse(miner_db.ingest_from_manifest(db_sw, m_sw)["had_errors"])
        self.assertEqual(miner_db.run_stats(db_sw)["total_events"], 2)
        m_sw.write_text(
            json.dumps({
                "sealed_patterns": [],
                "sources": [
                    {"name": "A", "kind": "git_repo", "path": str(r2), "enabled": True},
                    {"name": "B", "kind": "git_repo", "path": str(r1), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        res_sw = miner_db.ingest_from_manifest(db_sw, m_sw)
        self.assertFalse(res_sw["had_errors"])
        self.assertEqual(res_sw["db_totals"]["total_events"], 2)
        self.assertTrue(miner_db.verify_db(db_sw)["PASS"])

        # 3. pack_2d Blocker 1: Non-UTF-8 (cp1252, GBK, UTF-16) review & notes fail closed
        enc_rev = self.root / "r10_enc_rev"
        enc_rev.mkdir()
        (enc_rev / "r1-verdict.md").write_bytes("VERDICT: BLOCK\nProjet Émeraude leak test.\n".encode("cp1252"))
        (enc_rev / "r2-verdict.md").write_bytes("VERDICT: BLOCK\n保密项目测试。\n".encode("gbk"))
        enc_note = self.root / "r10_enc_notes.md"
        enc_note.write_text("- Valid UTF-8 recurring issue\n", encoding="utf-8")

        db_enc = self.root / "r10_enc.db"
        m_enc = self.root / "m_r10_enc.json"
        m_enc.write_text(
            json.dumps({
                "sealed_patterns": ["Projet Émeraude", "保密项目"],
                "sources": [
                    {"name": "enc_rev", "kind": "review_doc", "path": str(enc_rev), "enabled": True},
                    {"name": "enc_note", "kind": "notes", "path": str(enc_note), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        res_enc = miner_db.ingest_from_manifest(db_enc, m_enc)
        self.assertFalse(res_enc["had_errors"])
        # Non-UTF-8 review docs must NOT be ingested (only the 1 valid UTF-8 note row)
        self.assertEqual(res_enc["db_totals"]["total_events"], 1)

        # Re-saving notes as UTF-16 must report error and preserve the existing row (NOT silently purge!)
        enc_note.write_bytes("- UTF-16 recurring issue\n".encode("utf-16"))
        res_utf16 = miner_db.ingest_from_manifest(db_enc, m_enc)
        self.assertTrue(res_utf16["had_errors"])
        self.assertEqual(res_utf16["db_totals"]["total_events"], 1)

        # 4. pack_2d Blocker 2: Disabling or reordering colliding-name sources must NOT wipe or duplicate rows
        col_a = self.root / "r10_col_a"
        col_b = self.root / "r10_col_b"
        col_a.mkdir()
        col_b.mkdir()
        (col_a / "a-verdict.md").write_text("VERDICT: BLOCK\nIssue in A.\n", encoding="utf-8")
        (col_b / "b-verdict.md").write_text("VERDICT: BLOCK\nIssue in B.\n", encoding="utf-8")
        db_col = self.root / "r10_col.db"
        m_col = self.root / "m_r10_col.json"
        m_col.write_text(
            json.dumps({
                "sealed_patterns": [],
                "sources": [
                    {"name": "reviews", "kind": "review_doc", "path": str(col_a), "enabled": True},
                    {"name": "reviews", "kind": "review_doc", "path": str(col_b), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        self.assertFalse(miner_db.ingest_from_manifest(db_col, m_col)["had_errors"])
        self.assertEqual(miner_db.run_stats(db_col)["total_events"], 2)

        # Disable A -> B must keep its own suffixed name, A's row preserved, no duplication!
        m_col.write_text(
            json.dumps({
                "sealed_patterns": [],
                "sources": [
                    {"name": "reviews", "kind": "review_doc", "path": str(col_a), "enabled": False},
                    {"name": "reviews", "kind": "review_doc", "path": str(col_b), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        res_dis = miner_db.ingest_from_manifest(db_col, m_col)
        self.assertFalse(res_dis["had_errors"])
        self.assertEqual(res_dis["db_totals"]["total_events"], 2)

        # Reorder [B, A] both enabled -> still 2 events, 0 duplicates!
        m_col.write_text(
            json.dumps({
                "sealed_patterns": [],
                "sources": [
                    {"name": "reviews", "kind": "review_doc", "path": str(col_b), "enabled": True},
                    {"name": "reviews", "kind": "review_doc", "path": str(col_a), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        res_reord = miner_db.ingest_from_manifest(db_col, m_col)
        self.assertFalse(res_reord["had_errors"])
        self.assertEqual(res_reord["db_totals"]["total_events"], 2)
        self.assertTrue(miner_db.verify_db(db_col)["PASS"])

    def test_r11_blind_review_hardening_all_blockers(self) -> None:
        """Regression tests for all Round 11 blind-review blockers & minors (pack_1b_a, pack_1b_b, pack_2d)."""
        r = EntityRedactor(secret_key=b"b" * 32, home_username="r11dev")

        # 1. pack_1b_a blockers & minors
        long_pat_84 = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6A7b8C9d0E1f2G3h4I5j6K7l8M9n0P1q2"
        long_tdq = "S" * 5200
        r11_cases = [
            # B1: Home usernames in editor URIs, Vite /@fs, git diff --no-index, Docker Desktop WSL
            ("vscode://file/Users/alice/p/a.py:10", "alice", "HOME_PATH"),
            ("cursor://file/Users/alice/p/a.py", "alice", "HOME_PATH"),
            ("http://localhost:5173/@fs/Users/alice/p/x.ts", "alice", "HOME_PATH"),
            ("--- a/Users/alice/x\n+++ b/Users/alice/x", "alice", "HOME_PATH"),
            ("/run/desktop/mnt/host/c/Users/alice/proj", "alice", "HOME_PATH"),
            ("/mnt/host/c/Users/alice/proj", "alice", "HOME_PATH"),
            # B2: Percent-encoded phone, CN ID, KV secrets, and home paths
            ("%2213800138000%22", "13800138000", "PHONE"),
            ("id%3D110101199003071234", "110101199003071234", "CN_ID"),
            ("%22password%22%3A%22hunter22%22", "hunter22", "KV_SECRET"),
            ("password%3Dr11PctSec9&user=bob", "r11PctSec9", "KV_SECRET"),
            ("%2FUsers%2Falice%2Fproject", "alice", "HOME_PATH"),
            # B3: Numbered orphan PEM tails (cat -n tab, Read arrow, grep -C dash, JSON \\t)
            ("    12\tMIIEowIBAAKCAQEAn9r11CatTab01\n    13\t-----END PRIVATE KEY-----", "MIIEowIBAA", "PEM_PRIVATE_KEY"),
            ("    12→MIIEowIBAAKCAQEAn9r11Arrow02\n    13→-----END RSA PRIVATE KEY-----", "MIIEowIBAA", "PEM_PRIVATE_KEY"),
            ("    12-MIIEowIBAAKCAQEAn9r11Dash03\n    13------END PRIVATE KEY-----", "MIIEowIBAA", "PEM_PRIVATE_KEY"),
            (r"    12\tMIIEowIBAAKCAQEAn9r11EscTab04\n    13\t-----END PRIVATE KEY-----", "MIIEowIBAA", "PEM_PRIVATE_KEY"),
            # B4: YAML block scalars, unterminated & >4096-char triple-quoted strings
            ("password: |\n  r11YamlSecret1\n  r11YamlSecret2\nnext_key: safe_val", "r11YamlSecret1", "KV_SECRET"),
            ("private_key: >-\n  r11FoldedSec3", "r11FoldedSec3", "KV_SECRET"),
            ('password = """\nr11UntermTriple4\nline2', "r11UntermTriple4", "KV_SECRET"),
            (f'password = """\n{long_tdq}\n"""', long_tdq[:32], "KV_SECRET"),
            # B5: URI credentials (empty pw, x-oauth-basic, colonless 84-char PAT, raw @ and / in password)
            ("https://r11TokEmptyPass:@host.internal/api", "r11TokEmptyPass", "URI_PASSWORD"),
            ("https://r11TokOauthBasic:x-oauth-basic@github.com/org/repo", "r11TokOauthBasic", "URI_PASSWORD"),
            (f"https://{long_pat_84}@dev.azure.com/org/proj", long_pat_84[:24], "URI_PASSWORD"),
            ("postgres://app:p@ss/@db/x", "ss/", "URI_PASSWORD"),
            # B6 + M3: Space-separated "App password", 4x4 Google app passwords, apostrophe in passphrase
            ("App password: abcd efgh ijkl mnop", "mnop", "KV_SECRET"),
            ("password: abcd efgh ijkl mnop", "mnop", "KV_SECRET"),
            ("passphrase: don't stop believing now", "believing", "KV_SECRET"),
            # B7: Labelled account_number & 0086 China phone
            ('"account_number": "6222021234567890123"', "6222021234567890123", "BANK_CARD"),
            ("008613800138000", "13800138000", "PHONE"),
            # M2: Short CLI credential flags
            ("curl -u admin:r11CurlPass9 https://api.local/v1", "r11CurlPass9", "KV_SECRET"),
            ("sshpass -p r11SshPass8 ssh ops@host.local", "r11SshPass8", "KV_SECRET"),
            ("mysql -u root -pr11MysqlPass7 mydb", "r11MysqlPass7", "KV_SECRET"),
            ("redis-cli -a r11RedisPass6 ping", "r11RedisPass6", "KV_SECRET"),
            # pack_1b_b B1 + M4: JSON-escaped newlines & escaped quotes inside multi-line fallback
            (r'api_key = resolve(\n    env.KEY ||\n    \"Kx9mPq7vLw2z\"\n)', "Kx9mPq7vLw2z", "KV_SECRET"),
            # pack_1b_b B2: Apostrophe in comment inside multi-line parens
            ("api_key = resolve(  # don't commit\n    env.KEY or \"Kx9mPq7vLw2z\"\n)", "Kx9mPq7vLw2z", "KV_SECRET"),
            # pack_1b_b M1: JS/TS and Python ternaries
            ('token = isProd ? "Kx9mPq7vLw2z" : "r11TernaryAlt"', "r11TernaryAlt", "KV_SECRET"),
            ('token = "Kx9mPq7vLw2z" if is_prod else "r11PyElseAlt"', "r11PyElseAlt", "KV_SECRET"),
            # pack_1b_b M2: Nested cookie arrays
            ('"set-cookie": [["sid=r11NestA1"], ["sid=r11NestB2"]]', "r11NestB2", "COOKIE"),
            # pack_1b_b M3: >4096-char RHS fallback expression inside parens
            ('api_key = resolve("' + ("x" * 4500) + '", "r11Over4kFallback")', "r11Over4kFallback", "KV_SECRET"),
        ]
        for raw, secret_sub, expected_cat in r11_cases:
            leaks = scan_for_leaks(raw)
            self.assertIn(expected_cat, leaks, msg=f"R11 scan_for_leaks missed {expected_cat} in {raw[:90]!r} (got {leaks})")
            red = r.redact(raw)
            self.assertNotIn(secret_sub, red, msg=f"R11 redact left {secret_sub!r} in {red[:140]!r}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"R11 residual leak after redact({raw[:90]!r}) -> {red[:140]!r}")

        # Verify YAML block scrub preserves sibling key & JS ternary scrubs BOTH branches
        yaml_red = r.redact("password: |\n  r11YamlSecret1\nnext_key: safe_val")
        self.assertIn("next_key: safe_val", yaml_red)
        tern_red = r.redact('token = isProd ? "Kx9mPq7vLw2z" : "r11TernaryAlt"')
        self.assertNotIn("Kx9mPq7vLw2z", tern_red)
        self.assertNotIn("r11TernaryAlt", tern_red)

        # Verify URI host:port/path false positives are NOT mangled (pack_1b_a M1)
        self.assertEqual(
            r.redact("http://localhost:5173/node_modules/@vue/x.js"),
            "http://localhost:5173/node_modules/@vue/x.js",
        )
        self.assertEqual(
            r.redact("http://host:4873/pkg@1.0"),
            "http://host:4873/pkg@1.0",
        )

        # Verify sealed path pattern matches Claude Code dash-encoded directory (pack_1b_a M4)
        self.assertTrue(matches_sealed("-Users-me-work-acme", "", ["work/acme"]))

        # Verify >32 KiB Set-Cookie array scrubs the final element beyond 32 KiB (pack_1b_b B3)
        big_cookies = ", ".join([f'"c{i}=' + ("v" * 4200) + '"' for i in range(9)] + ['"last=r11Beyond32kCookie"'])
        big_cookie_hdr = f'"Set-Cookie": [{big_cookies}]'
        self.assertIn("COOKIE", scan_for_leaks(big_cookie_hdr))
        big_cookie_red = r.redact(big_cookie_hdr)
        self.assertNotIn("r11Beyond32kCookie", big_cookie_red)
        self.assertEqual(scan_for_leaks(big_cookie_red), [])

        # 2. pack_2d Blocker: single -> collision -> downgrade + seal after collision + offline sibling preservation
        dir_a = self.root / "r11_mig_a"
        dir_b = self.root / "r11_mig_b"
        dir_a.mkdir()
        dir_b.mkdir()
        (dir_a / "a-verdict.md").write_text("VERDICT: BLOCK\nR11 issue alpha.\n", encoding="utf-8")
        (dir_b / "b-verdict.md").write_text("VERDICT: BLOCK\nR11 issue beta.\n", encoding="utf-8")

        db_mig = self.root / "r11_mig.db"
        m_mig = self.root / "m_r11_mig.json"
        # Step 1: Single uncollided source 'reviews' -> stored under bare 'reviews'
        m_mig.write_text(
            json.dumps({"sealed_patterns": [], "sources": [{"name": "reviews", "kind": "review_doc", "path": str(dir_a), "enabled": True}]}),
            encoding="utf-8",
        )
        self.assertFalse(miner_db.ingest_from_manifest(db_mig, m_mig)["had_errors"])
        self.assertEqual(miner_db.run_stats(db_mig)["total_events"], 1)

        # Step 2: Add colliding 'reviews' source B -> bare 'reviews' MUST be retired (2 events, NOT 3!)
        m_mig.write_text(
            json.dumps({
                "sealed_patterns": [],
                "sources": [
                    {"name": "reviews", "kind": "review_doc", "path": str(dir_a), "enabled": True},
                    {"name": "reviews", "kind": "review_doc", "path": str(dir_b), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        res_up = miner_db.ingest_from_manifest(db_mig, m_mig)
        self.assertFalse(res_up["had_errors"])
        self.assertEqual(res_up["db_totals"]["total_events"], 2)
        wm_names_up = {w["source_name"] for w in miner_db.run_stats(db_mig)["watermarks"]}
        self.assertNotIn("reviews", wm_names_up)
        self.assertEqual(len(wm_names_up), 2)
        self.assertTrue(miner_db.verify_db(db_mig)["PASS"])

        # Step 3: Remove colliding source B -> A returns to bare 'reviews', A's old suffixed alias retired (no duplicate!)
        m_mig.write_text(
            json.dumps({"sealed_patterns": [], "sources": [{"name": "reviews", "kind": "review_doc", "path": str(dir_a), "enabled": True}]}),
            encoding="utf-8",
        )
        res_dn = miner_db.ingest_from_manifest(db_mig, m_mig)
        self.assertFalse(res_dn["had_errors"])
        # B's row stays intact (removed from manifest, not sealed), A has 1 row under 'reviews' -> total 2, NOT 3!
        self.assertEqual(res_dn["db_totals"]["total_events"], 2)
        wm_names_dn = {w["source_name"] for w in miner_db.run_stats(db_mig)["watermarks"]}
        self.assertIn("reviews", wm_names_dn)
        self.assertEqual(len(wm_names_dn), 2)
        self.assertTrue(miner_db.verify_db(db_mig)["PASS"])

        # Step 4: Single source ingested under bare 'acme', then colliding source added AND old source path sealed
        s_old_dir = self.root / "r11_secret_old_dir"
        s_pub_dir = self.root / "r11_pub_new_dir"
        s_old_dir.mkdir()
        s_pub_dir.mkdir()
        n_old = s_old_dir / "NOTES.md"
        n_pub = s_pub_dir / "NOTES.md"
        n_old.write_text("- R11 old sealed note issue\n", encoding="utf-8")
        n_pub.write_text("- R11 new public note issue\n", encoding="utf-8")

        db_sc = self.root / "r11_seal_col.db"
        m_sc = self.root / "m_r11_seal_col.json"
        m_sc.write_text(
            json.dumps({"sealed_patterns": [], "sources": [{"name": "acme", "kind": "notes", "path": str(n_old), "enabled": True}]}),
            encoding="utf-8",
        )
        self.assertFalse(miner_db.ingest_from_manifest(db_sc, m_sc)["had_errors"])
        self.assertEqual(miner_db.run_stats(db_sc)["total_events"], 1)

        m_sc.write_text(
            json.dumps({
                "sealed_patterns": ["r11_secret_old_dir"],
                "sources": [
                    {"name": "acme", "kind": "notes", "path": str(n_old), "enabled": True},
                    {"name": "acme", "kind": "notes", "path": str(n_pub), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        res_sc = miner_db.ingest_from_manifest(db_sc, m_sc)
        self.assertFalse(res_sc["had_errors"])
        self.assertEqual(res_sc["db_totals"]["total_events"], 1)
        self.assertEqual(len(miner_db.run_query(db_sc, "old sealed")), 0)
        self.assertEqual(len(miner_db.run_query(db_sc, "new public")), 1)
        self.assertNotIn("acme", {w["source_name"] for w in miner_db.run_stats(db_sc)["watermarks"]})
        self.assertTrue(miner_db.verify_db(db_sc)["PASS"])

        # Step 5: Single source A ingested under bare 'notes_grp', then A disabled & colliding B added -> A's row preserved!
        db_dis = self.root / "r11_dis_col.db"
        m_dis = self.root / "m_r11_dis_col.json"
        m_dis.write_text(
            json.dumps({"sealed_patterns": [], "sources": [{"name": "notes_grp", "kind": "notes", "path": str(n_old), "enabled": True}]}),
            encoding="utf-8",
        )
        self.assertFalse(miner_db.ingest_from_manifest(db_dis, m_dis)["had_errors"])
        m_dis.write_text(
            json.dumps({
                "sealed_patterns": [],
                "sources": [
                    {"name": "notes_grp", "kind": "notes", "path": str(n_old), "enabled": False},
                    {"name": "notes_grp", "kind": "notes", "path": str(n_pub), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        res_dis_col = miner_db.ingest_from_manifest(db_dis, m_dis)
        self.assertFalse(res_dis_col["had_errors"])
        self.assertEqual(res_dis_col["db_totals"]["total_events"], 2)

        # Step 6: pack_2d Minors 2 & 3 — NUL byte in notes/review path returns clean error; unnamed sources are order-invariant
        db_m23 = self.root / "r11_m23.db"
        m_m23 = self.root / "m_r11_m23.json"
        m_m23.write_text(
            json.dumps({
                "sealed_patterns": [],
                "sources": [
                    {"kind": "notes", "path": str(n_old), "enabled": True},
                    {"kind": "notes", "path": str(n_pub), "enabled": True},
                    {"name": "bad_nul_note", "kind": "notes", "path": "/tmp/bad\x00note.md", "enabled": True},
                    {"name": "bad_nul_rev", "kind": "review_doc", "path": "/tmp/bad\x00rev", "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        res_m23 = miner_db.ingest_from_manifest(db_m23, m_m23)
        self.assertTrue(res_m23["had_errors"])
        self.assertIn("error", res_m23["by_source"]["bad_nul_note"])
        self.assertIn("error", res_m23["by_source"]["bad_nul_rev"])
        self.assertEqual(res_m23["db_totals"]["total_events"], 2)

        # Reorder the two unnamed sources -> still 2 events (deterministic kind:path digest names!)
        m_m23.write_text(
            json.dumps({
                "sealed_patterns": [],
                "sources": [
                    {"kind": "notes", "path": str(n_pub), "enabled": True},
                    {"kind": "notes", "path": str(n_old), "enabled": True},
                ],
            }),
            encoding="utf-8",
        )
        res_m23_re = miner_db.ingest_from_manifest(db_m23, m_m23)
        self.assertFalse(res_m23_re["had_errors"])
        self.assertEqual(res_m23_re["db_totals"]["total_events"], 2)
        self.assertTrue(miner_db.verify_db(db_m23)["PASS"])

    def test_r12_blind_review_hardening_all_blockers(self) -> None:
        """Regression tests for all Round 12 blind-review blockers & minors (pack_1b_a, pack_1b_b)."""
        import time

        r = EntityRedactor(secret_key=b"c" * 32, home_username="john.smith")
        pat40 = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"
        r12_cases = [
            # 1b_a B1 + M3: URI credentials with later @version / host:port / dotted DB user
            (f"git+https://{pat40}@github.com/acme/repo.git@v1.0", pat40, "URI_PASSWORD"),
            (f"https://{pat40}:x-oauth-basic@github.com/o/r@v1", pat40, "URI_PASSWORD"),
            (f"https://{pat40}:@github.com/o/r@v1", pat40, "URI_PASSWORD"),
            (f"https://{pat40}@git.example.com:8443/r@v1", pat40, "URI_PASSWORD"),
            ("https://svc_deploy:@p@ss@host.example.com/db", "@p@ss", "URI_PASSWORD"),
            ("postgres://john.doe:1234/xyz@db.example.com/app", "1234/xyz", "URI_PASSWORD"),
            # 1b_a B4: Percent-encoded secret with %XX in first 4 chars
            ("?next=%2Flogin%3Fpassword%3DP%40ssw0rd1", "P%40ssw0rd1", "KV_SECRET"),
            # 1b_a B5: YAML block-scalar with trailing spaces and |2- indicator order
            ("password: |   \n  r12YamlTrailSp1\nnext_key: ok", "r12YamlTrailSp1", "KV_SECRET"),
            ("password: |2-\n  r12YamlIndOrd2\nnext_key: ok", "r12YamlIndOrd2", "KV_SECRET"),
            # 1b_a B6: curl -u with line continuation, >120 char gap, bundled -su, attached -uuser:pass
            ("curl -X POST \\\n  -u admin:r12CurlCont1 https://api.local", "r12CurlCont1", "KV_SECRET"),
            ("curl -H 'X-A: " + ("a" * 160) + "' -u admin:r12CurlLong2 https://api.local", "r12CurlLong2", "KV_SECRET"),
            ("curl -su admin:r12CurlBund3 https://api.local", "r12CurlBund3", "KV_SECRET"),
            ("curl -uadmin:r12CurlAtt4 https://api.local", "r12CurlAtt4", "KV_SECRET"),
            # 1b_a M4: UNIX_HOME_RE unlisted parents (/nfs/home, /mnt/backup/home)
            ("/nfs/home/alice/project", "alice", "HOME_PATH"),
            ("/mnt/backup/home/alice/project", "alice", "HOME_PATH"),
            # 1b_a M5: Single-line orphan PEM with inline base64 immediately before END
            ("QUFBQUFBQUFBQUFBQUFBQUFBQUFB-----END PRIVATE KEY-----", "QUFBQUFBQUFB", "PEM_PRIVATE_KEY"),
            # 1b_b B1: Escaped-quote close advance with physical newline
            ('API_KEY = \\"\\" ||\n  \\"Kx9mQ2vT7pLz\\"', "Kx9mQ2vT7pLz", "KV_SECRET"),
            # 1b_b M1: Multi-line template literal before fallback
            ('token = `line1\nline2` || "r12BacktickFb1"', "r12BacktickFb1", "KV_SECRET"),
        ]
        for raw, secret_sub, expected_cat in r12_cases:
            leaks = scan_for_leaks(raw)
            self.assertIn(expected_cat, leaks, msg=f"R12 scan_for_leaks missed {expected_cat} in {raw[:90]!r} (got {leaks})")
            red = r.redact(raw)
            self.assertNotIn(secret_sub, red, msg=f"R12 redact left {secret_sub!r} in {red[:140]!r}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"R12 residual leak after redact({raw[:90]!r}) -> {red[:140]!r}")

        # 1b_b B1 over-redaction check: token = f(\"X\") must NOT swallow subsequent lines
        no_over = 'token = f(\\"X\\")\nlabel = foo || \\"unrelated_text\\"'
        red_no_over = r.redact(no_over)
        self.assertIn("unrelated_text", red_no_over)

        # 1b_a B2 + M1 + M2: matches_sealed Claude Code dash paths, git octal, ANSI CSI
        self.assertTrue(matches_sealed("", "/tmp/projects/-Users-u-client-acme/x.jsonl", ["client_acme"]))
        self.assertTrue(matches_sealed("", "/tmp/projects/c--users-u-acme/x.jsonl", [r"C:\Users\u\acme"]))
        self.assertTrue(matches_sealed("", "/tmp/projects/-Users-u-acme/x.jsonl", ["/Users/u/acme/"]))
        self.assertTrue(matches_sealed(r'"\345\257\206\344\273\266"', "", ["密件"]))
        self.assertTrue(matches_sealed("client\x1b[0m-acme", "", ["client-acme"]))

        # 1b_b M2 + M3: Consistent USER tag for john.smith & -Users-john-smith + scan_for_leaks(home_username=...)
        t_norm = r.redact("/Users/john.smith/p")
        t_dash = r.redact("-Users-john-smith-p")
        self.assertIn(r.tag_value("USER", "john.smith"), t_norm)
        self.assertIn(r.tag_value("USER", "john.smith"), t_dash)
        self.assertIn("HOME_PATH", scan_for_leaks("-Users-john-smith-p", home_username="john.smith"))
        self.assertEqual(scan_for_leaks(t_dash, home_username="john.smith"), [])

        # 1b_a B3 + 1b_b B2: Strict O(n) latency on 100k backslashes and repeated ||\n + blank lines
        t0 = time.monotonic()
        self.assertFalse(matches_sealed(("\\" * 100000) + r"\u0041", "", ["sealed_token_xyz"]))
        self.assertLess(time.monotonic() - t0, 0.5)

        t1 = time.monotonic()
        adv_fb = "token = a " + ("||\n" * 4000) + ("\n" * 4000) + '|| "r12TailSecret99"'
        red_fb = r.redact(adv_fb)
        self.assertNotIn("r12TailSecret99", red_fb)
        self.assertLess(time.monotonic() - t1, 0.5)

    def test_r13_blind_review_hardening_all_blockers(self) -> None:
        """Regression tests for R12-2d-b and R13-1b-a/1b-b blockers & minors."""
        import time

        r = EntityRedactor(secret_key=b"d" * 32, home_username="john.smith")
        # R13 1b_a B1 + M2: short CLI flags (lazy, case-sensitive -p, multi-cmd, multi-flag, quoted values)
        cli_cases = [
            ("sshpass -p S3cretPw ssh -p 2222 root@host", ["S3cretPw"], ["2222"]),
            ("sshpass -p 'correct horse battery' ssh root@host", ["correct", "horse", "battery"], []),
            ("mysql -uroot -pS3cretPw -P3306 app", ["S3cretPw"], ["-P3306"]),
            ("mysql -P3306 -pS3cretPw app", ["S3cretPw"], ["-P3306"]),
            ("mysqldump -pSrcSecret src | mysql -pDstSecret dst", ["SrcSecret", "DstSecret"], []),
            ("curl -u a:Secret1 https://x && curl -u b:Secret2 https://y", ["Secret1", "Secret2"], []),
            ("curl -U proxy:pw1234 -u user:pw5678 https://x", ["pw1234", "pw5678"], []),
            ("curl https://x?a=1&b=2 -u admin:Secret99", ["Secret99"], []),
            ("sshpass -p S3cretPw mysql -pDbSecret db", ["S3cretPw", "DbSecret"], []),
            ("curl -u 'admin:my secret pass' https://api.local", ["my secret pass"], []),
        ]
        for raw, must_hide, must_keep in cli_cases:
            self.assertIn("KV_SECRET", scan_for_leaks(raw), msg=f"missed KV_SECRET in {raw!r}")
            red = r.redact(raw)
            for s in must_hide:
                self.assertNotIn(s, red, msg=f"leaked {s!r} in {red!r}")
            for k in must_keep:
                self.assertIn(k, red, msg=f"over-redacted {k!r} in {red!r}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"residual leak after redact({raw!r}) -> {red!r}")

        # R13 1b_a B2: DB URI passwords starting with '@' containing '#' or '/'
        for raw, secret_sub in [
            ("postgres://app:@Xy9#kL2m@localhost/prod", "Xy9#kL2m"),
            ("postgres://app:@Xy/9kL2m@localhost/prod", "Xy/9kL2m"),
        ]:
            self.assertIn("URI_PASSWORD", scan_for_leaks(raw))
            red = r.redact(raw)
            self.assertNotIn(secret_sub, red)
            self.assertEqual(scan_for_leaks(red), [], msg=f"residual leak in {red!r}")

        # R13 1b_a M1: dashed seal matching anchored to dash-encoded paths (no false seals on flags)
        self.assertFalse(matches_sealed("docker run --env FOO=bar", "", [".env"]))
        self.assertFalse(matches_sealed("git commit --all", "", ["客户A"]))
        self.assertTrue(matches_sealed("", "/tmp/projects/-Users-u-client-acme/x.jsonl", ["client_acme"]))

        # R13 1b_b B1/B2: fenced JS code blocks (literal \n and >512-char minified line) + O(n) single line
        for raw in [
            '```js\\nconst API_KEY = `${cfg.key}` || "Zx9Kq7Lm2Pw4";',
            '```js\n' + ("a=1;" * 200) + 'const API_KEY = `${cfg.key}` || "Zx9Kq7Lm2Pw4";',
        ]:
            self.assertIn("KV_SECRET", scan_for_leaks(raw))
            red = r.redact(raw)
            self.assertNotIn("Zx9Kq7Lm2Pw4", red)
            self.assertEqual(scan_for_leaks(red), [])

        t0 = time.monotonic()
        long_single = "(" + ("token=x; " * 20000)
        self.assertEqual(scan_for_leaks(long_single), [])
        self.assertLess(time.monotonic() - t0, 1.0)

        # R12 2d_b B2: notes/log/review rename (upgrade & downgrade) across empty mountpoint MUST preserve rows
        with tempfile.TemporaryDirectory() as td:
            base_d = Path(td) / "r13_mount_rename"
            mnt_a = base_d / "mnt_a"
            mnt_b = base_d / "mnt_b"
            mnt_a.mkdir(parents=True)
            mnt_b.mkdir(parents=True)
            note_a = mnt_a / "NOTES.md"
            note_b = mnt_b / "NOTES.md"
            note_a.write_text("- blocker: critical failure in pipeline A\n", encoding="utf-8")
            note_b.write_text("- blocker: critical failure in pipeline B\n", encoding="utf-8")
            db_n = base_d / "notes_guard.db"
            mf_n = base_d / "manifest.json"
            # Step 1: ingest colliding A and B (both suffixed)
            mf_n.write_text(
                json.dumps({
                    "manifest_version": 1,
                    "sealed_patterns": [],
                    "sources": [
                        {"name": "shared_notes", "kind": "notes", "path": str(note_a), "enabled": True},
                        {"name": "shared_notes", "kind": "notes", "path": str(note_b), "enabled": True},
                    ],
                }),
                encoding="utf-8",
            )
            res1 = miner_db.ingest_from_manifest(db_n, mf_n)
            self.assertFalse(res1["had_errors"])
            self.assertEqual(res1["db_totals"]["total_events"], 2)
            # Step 2: simulate unmounted volume (empty mountpoint dir) + remove B so A downgrades to bare `shared_notes`
            note_a.unlink()
            mf_n.write_text(
                json.dumps({
                    "manifest_version": 1,
                    "sealed_patterns": [],
                    "sources": [
                        {"name": "shared_notes", "kind": "notes", "path": str(note_a), "enabled": True},
                    ],
                }),
                encoding="utf-8",
            )
            res2 = miner_db.ingest_from_manifest(db_n, mf_n)
            self.assertTrue(res2["had_errors"])
            self.assertEqual(res2["db_totals"]["total_events"], 2)
            # Step 3: remount A, downgrade succeeds cleanly, then test upgrade (bare -> suffixed) with empty mount
            note_a.write_text("- blocker: critical failure in pipeline A\n", encoding="utf-8")
            res3 = miner_db.ingest_from_manifest(db_n, mf_n)
            self.assertFalse(res3["had_errors"])
            note_a.unlink()
            mf_n.write_text(
                json.dumps({
                    "manifest_version": 1,
                    "sealed_patterns": [],
                    "sources": [
                        {"name": "shared_notes", "kind": "notes", "path": str(note_a), "enabled": True},
                        {"name": "shared_notes", "kind": "notes", "path": str(note_b), "enabled": True},
                    ],
                }),
                encoding="utf-8",
            )
            res4 = miner_db.ingest_from_manifest(db_n, mf_n)
            self.assertTrue(res4["had_errors"])
            self.assertGreaterEqual(res4["db_totals"]["total_events"], 2)

            # Log rename + empty mount guard
            log_a = base_d / "log_a"
            log_b = base_d / "log_b"
            log_a.mkdir()
            log_b.mkdir()
            lf_a = log_a / "s1.jsonl"
            lf_b = log_b / "s2.jsonl"
            lf_a.write_text(
                "\n".join([
                    json.dumps({"type": "user", "timestamp": "2026-12-30T10:00:00Z", "message": {"role": "user", "content": "Run pipeline A."}}),
                    json.dumps({"type": "assistant", "timestamp": "2026-12-30T10:00:10Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "Done with pipeline A."}]}}),
                    json.dumps({"type": "user", "timestamp": "2026-12-30T10:01:00Z", "message": {"role": "user", "content": "That's wrong, pipeline A is still broken!"}}),
                ]),
                encoding="utf-8",
            )
            lf_b.write_text(
                "\n".join([
                    json.dumps({"type": "user", "timestamp": "2026-12-30T10:00:00Z", "message": {"role": "user", "content": "Run pipeline B."}}),
                    json.dumps({"type": "assistant", "timestamp": "2026-12-30T10:00:10Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "Done with pipeline B."}]}}),
                    json.dumps({"type": "user", "timestamp": "2026-12-30T10:01:00Z", "message": {"role": "user", "content": "That's wrong, pipeline B is still broken!"}}),
                ]),
                encoding="utf-8",
            )
            db_l = base_d / "log_guard.db"
            mf_l = base_d / "log_manifest.json"
            mf_l.write_text(
                json.dumps({
                    "manifest_version": 1,
                    "sealed_patterns": [],
                    "sources": [
                        {"name": "shared_logs", "kind": "claude_code", "path": str(log_a), "enabled": True},
                        {"name": "shared_logs", "kind": "claude_code", "path": str(log_b), "enabled": True},
                    ],
                }),
                encoding="utf-8",
            )
            rl1 = miner_db.ingest_from_manifest(db_l, mf_l)
            self.assertFalse(rl1["had_errors"])
            self.assertEqual(rl1["db_totals"]["total_events"], 2)
            lf_a.unlink()
            mf_l.write_text(
                json.dumps({
                    "manifest_version": 1,
                    "sealed_patterns": [],
                    "sources": [
                        {"name": "shared_logs", "kind": "claude_code", "path": str(log_a), "enabled": True},
                    ],
                }),
                encoding="utf-8",
            )
            rl2 = miner_db.ingest_from_manifest(db_l, mf_l)
            self.assertTrue(rl2["had_errors"])
            self.assertEqual(rl2["db_totals"]["total_events"], 2)

            # Review rename + empty mount guard
            rev_a = base_d / "rev_a"
            rev_b = base_d / "rev_b"
            rev_a.mkdir()
            rev_b.mkdir()
            rf_a = rev_a / "a-verdict.md"
            rf_b = rev_b / "b-verdict.md"
            rf_a.write_text("VERDICT: BLOCK\nBlocker: pipeline A review issue\n", encoding="utf-8")
            rf_b.write_text("VERDICT: BLOCK\nBlocker: pipeline B review issue\n", encoding="utf-8")
            db_r = base_d / "rev_guard.db"
            mf_r = base_d / "rev_manifest.json"
            mf_r.write_text(
                json.dumps({
                    "manifest_version": 1,
                    "sealed_patterns": [],
                    "sources": [
                        {"name": "shared_rev", "kind": "review_doc", "path": str(rev_a), "enabled": True},
                        {"name": "shared_rev", "kind": "review_doc", "path": str(rev_b), "enabled": True},
                    ],
                }),
                encoding="utf-8",
            )
            rr1 = miner_db.ingest_from_manifest(db_r, mf_r)
            self.assertFalse(rr1["had_errors"])
            self.assertEqual(rr1["db_totals"]["total_events"], 2)
            rf_a.unlink()
            mf_r.write_text(
                json.dumps({
                    "manifest_version": 1,
                    "sealed_patterns": [],
                    "sources": [
                        {"name": "shared_rev", "kind": "review_doc", "path": str(rev_a), "enabled": True},
                    ],
                }),
                encoding="utf-8",
            )
            rr2 = miner_db.ingest_from_manifest(db_r, mf_r)
            self.assertTrue(rr2["had_errors"])
            self.assertEqual(rr2["db_totals"]["total_events"], 2)

    def test_r14_blind_review_hardening_all_blockers(self) -> None:
        """Regression tests for R13-2d-b and R14-1b-a/1b-b blockers & minors."""
        r = EntityRedactor(secret_key=b"e" * 32, home_username="john.smith")
        # R14 1b_a N1 + M1/M3 & 1b_b N1/N2: JSON escapes, domain user, multi-line quotes, nested commands, HTTPie/mariadb
        cli_cases = [
            (r'cd /srv\ncurl -u admin:hunter2pass https://h', ["hunter2pass"], []),
            (r'sshpass -p \"MyPassw0rd\" ssh h', ["MyPassw0rd"], []),
            (r'mysql -p\"MyPassw0rd\" app', ["MyPassw0rd"], []),
            (r'curl -u \"admin:hunter2pass\" https://h', ["hunter2pass"], []),
            ("curl --ntlm -u 'CORP\\alice:P@ssw0rd'", ["P@ssw0rd"], []),
            ("http -a admin:hunter2pass https://api.local", ["hunter2pass"], []),
            ("mariadb -pDbPass123 app", ["DbPass123"], []),
            ("curl -X POST https://api.corp.io/x -d '{\n  \"name\": \"demo\"\n}' -u admin:S3cretPass1", ["S3cretPass1"], []),
            ('sshpass -e ssh prod "redis-cli -a S3cretPass ping"', ["S3cretPass"], []),
            ('curl -H "X-T: $(redis-cli -a S3cretPass get t)" https://x', ["S3cretPass"], []),
            ('curl -H "X-T: $(redis-cli -a S3cretPass get t)" -u admin:S3cretPass2 https://x', ["S3cretPass", "S3cretPass2"], []),
        ]
        for raw, must_hide, must_keep in cli_cases:
            self.assertIn("KV_SECRET", scan_for_leaks(raw), msg=f"missed KV_SECRET in {raw!r}")
            red = r.redact(raw)
            for s in must_hide:
                self.assertNotIn(s, red, msg=f"leaked {s!r} in {red!r}")
            for k in must_keep:
                self.assertIn(k, red, msg=f"over-redacted {k!r} in {red!r}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"residual leak after redact({raw!r}) -> {red!r}")

        # R14 1b_b Minor 2: literal \n ends curl command so next command is not over-redacted
        no_cross = r"curl https://x\ngit push -u origin:main"
        self.assertIn("origin:main", r.redact(no_cross))

        # R14 1b_a N2 + Minor 2: dash-encoded seal matching on path & anchored text tokens without flag false-positives
        self.assertTrue(matches_sealed("", "/home/u/.claude/projects/-data-acme-client/s.jsonl", ["/data/acme_client"]))
        self.assertTrue(matches_sealed("PROJECT=-Users-bob-acme-client", "", ["acme_client"]))
        self.assertTrue(matches_sealed("see .claude/projects/-workspaces-acme-client/s.jsonl", "", ["/workspaces/acme_client"]))
        self.assertFalse(matches_sealed("log -Users-bob-proj && docker run --env FOO=bar", "", [".env"]))

        # R13 2d_b B1: arbitrary source rename (`foo` -> `bar`) normal, empty-mount, path-seal + cross-kind takeover
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "r14_rename"
            dir_n = root / "sealed_client_dir"
            dir_n.mkdir(parents=True)
            nf = dir_n / "NOTES.md"
            nf.write_text("- blocker: renamed note issue alpha\n", encoding="utf-8")
            db_r = root / "rename.db"
            mf_r = root / "manifest.json"
            # 1) Ingest under "foo"
            mf_r.write_text(json.dumps({"sealed_patterns": [], "sources": [{"name": "foo", "kind": "notes", "path": str(nf), "enabled": True}]}), encoding="utf-8")
            r1 = miner_db.ingest_from_manifest(db_r, mf_r)
            self.assertFalse(r1["had_errors"])
            self.assertEqual(r1["db_totals"]["total_events"], 1)
            # 2) Rename "foo" -> "bar" while volume is empty -> MUST error & preserve "foo" row
            nf.unlink()
            mf_r.write_text(json.dumps({"sealed_patterns": [], "sources": [{"name": "bar", "kind": "notes", "path": str(nf), "enabled": True}]}), encoding="utf-8")
            r2 = miner_db.ingest_from_manifest(db_r, mf_r)
            self.assertTrue(r2["had_errors"])
            self.assertEqual(r2["db_totals"]["total_events"], 1)
            # 3) Restore file -> rename "foo" -> "bar" succeeds & retires "foo" (total 1, NOT 2)
            nf.write_text("- blocker: renamed note issue alpha\n", encoding="utf-8")
            r3 = miner_db.ingest_from_manifest(db_r, mf_r)
            self.assertFalse(r3["had_errors"])
            self.assertEqual(r3["db_totals"]["total_events"], 1)
            self.assertEqual({w["source_name"] for w in miner_db.run_stats(db_r)["watermarks"]}, {"bar"})
            # 4) Rename "bar" -> "baz" AND seal parent directory -> MUST purge "bar" row completely (0 events)
            mf_r.write_text(json.dumps({"sealed_patterns": ["sealed_client_dir"], "sources": [{"name": "baz", "kind": "notes", "path": str(nf), "enabled": True}]}), encoding="utf-8")
            r4 = miner_db.ingest_from_manifest(db_r, mf_r)
            self.assertFalse(r4["had_errors"])
            self.assertEqual(r4["db_totals"]["total_events"], 0)
            self.assertTrue(miner_db.verify_db(db_r)["PASS"])

            # 5) Cross-kind takeover on same name (claude_code -> notes) purges stale log rows
            log_d = root / "ck_logs"
            log_d.mkdir()
            (log_d / "s.jsonl").write_text(
                "\n".join([
                    json.dumps({"type": "user", "timestamp": "2026-12-30T10:00:00Z", "message": {"role": "user", "content": "Run job."}}),
                    json.dumps({"type": "assistant", "timestamp": "2026-12-30T10:00:10Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "Done."}]}}),
                    json.dumps({"type": "user", "timestamp": "2026-12-30T10:01:00Z", "message": {"role": "user", "content": "That's wrong, it is broken!"}}),
                ]),
                encoding="utf-8",
            )
            nf2 = root / "NOTES2.md"
            nf2.write_text("- blocker: cross-kind note takeover\n", encoding="utf-8")
            db_ck = root / "ck.db"
            mf_ck = root / "ck.json"
            mf_ck.write_text(json.dumps({"sealed_patterns": [], "sources": [{"name": "slot1", "kind": "claude_code", "path": str(log_d), "enabled": True}]}), encoding="utf-8")
            self.assertEqual(miner_db.ingest_from_manifest(db_ck, mf_ck)["db_totals"]["total_events"], 1)
            mf_ck.write_text(json.dumps({"sealed_patterns": [], "sources": [{"name": "slot1", "kind": "notes", "path": str(nf2), "enabled": True}]}), encoding="utf-8")
            r_ck = miner_db.ingest_from_manifest(db_ck, mf_ck)
            self.assertFalse(r_ck["had_errors"])
            self.assertEqual(r_ck["db_totals"]["total_events"], 1)

    def test_r15_blind_review_hardening_all_blockers(self) -> None:
        """Regression tests for R14-2d-b and R15-1b-a/1b-b blockers & minors."""
        r = EntityRedactor(secret_key=b"f" * 32, home_username="john.smith")

        # R15 1b_a B1/B2/B3 + 1b_b R15-B1/Minor1/Minor2
        cli_cases = [
            # B1: JSON-escaped continuations & tabs before short flags
            (r"curl https://api.local \\\n-u admin:S3cretCont1", ["S3cretCont1"], []),
            (r"curl https://api.local \\\r\n-u admin:S3cretCont2", ["S3cretCont2"], []),
            (r"curl https://api.local\t-u admin:S3cretTab1", ["S3cretTab1"], []),
            (r"sshpass \\\n-pS3cretSsh1 ssh prod", ["S3cretSsh1"], []),
            (r"mysql -u root \\\n-pS3cretSql1 app", ["S3cretSql1"], []),
            (r"redis-cli \\\n-a S3cretRed1 ping", ["S3cretRed1"], []),
            # B2: unquoted domain\user with \t/\n/\r + empty-username PAT across bare/quoted/escaped
            (r"curl -u CORP\tom:S3cretDom1 https://h", ["S3cretDom1"], [r"CORP\tom:"]),
            (r"curl -u CORP\nancy:S3cretDom2 https://h", ["S3cretDom2"], [r"CORP\nancy:"]),
            (r"curl -u CORP\root:S3cretDom3 https://h", ["S3cretDom3"], [r"CORP\root:"]),
            ("curl -u :S3cretPat01 https://h", ["S3cretPat01"], ["-u :"]),
            ('curl -u ":S3cretPat02" https://h', ["S3cretPat02"], ['":']),
            ("curl -u ':S3cretPat03' https://h", ["S3cretPat03"], ["':"]),
            (r'curl -u \":S3cretPat04\" https://h', ["S3cretPat04"], [r'\":']),
            (r"curl -u \':S3cretPat05\' https://h", ["S3cretPat05"], [r"\':"]),
            # B3: HTTPie `https` command
            ("https -a admin:S3cretHttpie1 api.local/items", ["S3cretHttpie1"], []),
            ("https --auth=admin:S3cretHttpie2 api.local/items", ["S3cretHttpie2"], []),
            # R15-B1: attached short-flag quotes containing ;, |, or newlines
            ("mysql -u root -p'Kx9;mQ2|vL7' db", ["Kx9;mQ2|vL7"], ["db"]),
            (r'mysql -u root -p\"Kx9;mQ2|vL7\" db', ["Kx9;mQ2|vL7"], ["db"]),
            ("curl -H'Accept: text/html; charset=utf-8' -u admin:S3cretPw9 https://h", ["S3cretPw9"], []),
            ("curl -d'{\n}\n' -u admin:S3cretPw8 https://h", ["S3cretPw8"], []),
            (r"curl -d'{\n}\n' -u admin:S3cretPw7 https://h", ["S3cretPw7"], []),
            ("curl -u'admin:Kx9;mQ2|vL7' https://h", ["Kx9;mQ2|vL7"], ["admin:"]),
            # 1b_b Minor 1: raw Windows drive path C:\reports\out.json does not truncate command
            (r"curl -o C:\reports\out.json -u admin:S3cretWin1 https://h", ["S3cretWin1"], []),
            (r"curl --output=C:\new\out.json -u admin:S3cretWin2 https://h", ["S3cretWin2"], []),
            # 1b_b Minor 2: nested subcommand inside user_pre is not swallowed by outer span
            ('curl -u "$(redis-cli -a S3cretRed2 get u):S3cretHttp3" https://h', ["S3cretRed2", "S3cretHttp3"], []),
            # Apostrophe safety: don't / it's must not mis-open quotes
            ("echo don't; curl -u admin:S3cretApos1 https://h", ["S3cretApos1"], ["don't"]),
        ]
        for raw, must_hide, must_keep in cli_cases:
            self.assertIn("KV_SECRET", scan_for_leaks(raw), msg=f"missed KV_SECRET in {raw!r}")
            red = r.redact(raw)
            for s in must_hide:
                self.assertNotIn(s, red, msg=f"leaked {s!r} in {red!r}")
            for k in must_keep:
                self.assertIn(k, red, msg=f"over-redacted {k!r} in {red!r}")
            self.assertEqual(scan_for_leaks(red), [], msg=f"residual leak after redact({raw!r}) -> {red!r}")

        # Negative cases: URLs, apostrophes, and JSON-escaped Windows path + \n must not over-redact
        for safe_raw, must_keep in [
            ('curl -u "http://example.com" https://h', "http://example.com"),
            ("curl -u http://example.com https://h", "http://example.com"),
            ('curl -u "://example.com" https://h', "://example.com"),
            ("https://example.com -a foo:bar1234", "foo:bar1234"),
            ("curl https://h -d it's; git push -u origin:main", "origin:main"),
            (r"curl -o C:\\reports\\out.json\ngit push -u origin:main", "origin:main"),
        ]:
            self.assertIn(must_keep, r.redact(safe_raw), msg=f"over-redacted {safe_raw!r}")

        # R15 1b_a B4: literal \n/\r/\t before dash-encoded path token + no cross-\n flag false positive
        self.assertTrue(matches_sealed(r"ls ~/.claude/projects\n-Users-alice-clients-acme", "", ["clients/acme"]))
        self.assertTrue(matches_sealed(r"ls ~/.claude/projects\r-Users-alice-clients-acme", "", ["clients/acme"]))
        self.assertTrue(matches_sealed(r"ls ~/.claude/projects\t-Users-alice-clients-acme", "", ["clients/acme"]))
        self.assertFalse(matches_sealed(r"log -Users-bob-proj\n--env FOO=bar", "", [".env"]))

        # R14 2d_b N1: _purge_cross_kind_rows must not use LIKE wildcards or case-folding (`my_app` vs `my-app` / `App` vs `app`)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "r15_ck_exact"
            root.mkdir()

            def _mk_log(dirname: str, tag: str) -> Path:
                d = root / dirname
                d.mkdir()
                (d / "s.jsonl").write_text(
                    "\n".join([
                        json.dumps({"type": "user", "timestamp": "2026-12-30T10:00:00Z", "message": {"role": "user", "content": f"Run {tag}."}}),
                        json.dumps({"type": "assistant", "timestamp": "2026-12-30T10:00:10Z", "message": {"role": "assistant", "content": [{"type": "text", "text": f"Done {tag}."}]}}),
                        json.dumps({"type": "user", "timestamp": "2026-12-30T10:01:00Z", "message": {"role": "user", "content": f"That's wrong, {tag} is broken!"}}),
                    ]),
                    encoding="utf-8",
                )
                return d

            def _mk_rev(dirname: str, tag: str) -> Path:
                d = root / dirname
                d.mkdir()
                (d / "a-verdict.md").write_text(f"VERDICT: BLOCK\nBlocker: review failure in {tag}\n", encoding="utf-8")
                return d

            d_under = _mk_log("d_under", "under_log")
            d_dash = _mk_log("d_dash", "dash_log")
            d_upper = _mk_rev("d_upper", "upper_rev")
            d_lower = _mk_rev("d_lower", "lower_rev")
            n_under = root / "under_notes.md"
            n_under.write_text("- blocker: switched my_app to notes\n", encoding="utf-8")
            n_upper = root / "upper_notes.md"
            n_upper.write_text("- blocker: switched App to notes\n", encoding="utf-8")

            db_ck = root / "exact_ck.db"
            mf_ck = root / "exact_ck.json"
            mf_ck.write_text(
                json.dumps({
                    "sealed_patterns": [],
                    "sources": [
                        {"name": "my_app", "kind": "claude_code", "path": str(d_under), "enabled": True},
                        {"name": "my-app", "kind": "claude_code", "path": str(d_dash), "enabled": True},
                        {"name": "App", "kind": "review_doc", "path": str(d_upper), "enabled": True},
                        {"name": "app", "kind": "review_doc", "path": str(d_lower), "enabled": True},
                    ],
                }),
                encoding="utf-8",
            )
            r1 = miner_db.ingest_from_manifest(db_ck, mf_ck)
            self.assertFalse(r1["had_errors"])
            self.assertEqual(r1["db_totals"]["total_events"], 4)

            # Switch `my_app` (log -> notes) and `App` (review -> notes); `my-app` and `app` MUST stay intact
            mf_ck.write_text(
                json.dumps({
                    "sealed_patterns": [],
                    "sources": [
                        {"name": "my_app", "kind": "notes", "path": str(n_under), "enabled": True},
                        {"name": "my-app", "kind": "claude_code", "path": str(d_dash), "enabled": True},
                        {"name": "App", "kind": "notes", "path": str(n_upper), "enabled": True},
                        {"name": "app", "kind": "review_doc", "path": str(d_lower), "enabled": True},
                    ],
                }),
                encoding="utf-8",
            )
            r2 = miner_db.ingest_from_manifest(db_ck, mf_ck)
            self.assertFalse(r2["had_errors"])
            self.assertEqual(r2["db_totals"]["total_events"], 4)
            conn = miner_db.connect_db(db_ck, must_exist=True)
            try:
                skeys = [row[0] for row in conn.execute("SELECT source_key FROM issue_events").fetchall()]
                self.assertTrue(any(sk.startswith("log:my-app:") for sk in skeys), msg=f"my-app deleted: {skeys}")
                self.assertTrue(any(sk.startswith("review:app:") for sk in skeys), msg=f"app deleted: {skeys}")
                self.assertFalse(any(sk.startswith("log:my_app:") for sk in skeys), msg=f"stale my_app kept: {skeys}")
                self.assertFalse(any(sk.startswith("review:App:") for sk in skeys), msg=f"stale App kept: {skeys}")
            finally:
                conn.close()
            self.assertTrue(miner_db.verify_db(db_ck)["PASS"])


if __name__ == "__main__":
    unittest.main()
