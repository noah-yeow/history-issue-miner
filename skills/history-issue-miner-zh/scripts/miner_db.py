#!/usr/bin/env python3
"""Zero-dependency local history issue miner & SQLite database CLI.

Portable across macOS, Linux, and Windows (pure Python 3 stdlib).
Never hardcodes personal paths: Step 0 `discover` probes the user's machine
and writes a human-reviewable `sources.json` manifest before `ingest` reads
any files.

Commands:
    discover     Step 0 read-only probe of local AI logs & Git repos -> sources.json
    init         Initialize SQLite database from templates/schema.sql
    ingest       Incrementally ingest enabled sources from sources.json
    query        Search & filter issue events
    stats        Print DB overview, top recurring root issues, and watermarks
    export-eval  Export spoiler-free honest-eval micro-benchmark pack (<= 30 cases)
    verify       Strict integrity, 100% conservation, seal, and leak verification
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import os
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
SKILL_DIR = SCRIPT_DIR.parent
DEFAULT_SCHEMA_PATH = SKILL_DIR / "templates" / "schema.sql"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from redactor import EntityRedactor, matches_sealed, sanitize_utf8, scan_for_leaks  # noqa: E402

UTC = dt.timezone.utc
SCHEMA_VERSION = 2
MAX_TEXT_LEN = 3000
MAX_EVAL_EXPORT = 30
MAX_QUERY_LIMIT = 200
CUTOFF_MTIME_SENTINEL = -1
FTS5_SPLIT_MARKER = "-- FTS5_SECTION_BEGIN"

ERROR_CATEGORY_META: dict[str, tuple[str, str, str]] = {
    "network_eof_timeout": ("Network disconnect / EOF / proxy / timeout", "workflow_tool", "harden_guardrails"),
    "rate_limit_429_quota": ("Rate limit / 429 / quota exhaustion", "workflow_tool", "harden_guardrails"),
    "lock_or_deadlock": ("Concurrency lock conflict or deadlock", "workflow_tool", "harden_guardrails"),
    "hook_block_or_false_positive": ("Guardrail / hook / permission wall block", "workflow_tool", "harden_guardrails"),
    "mcp_call_failure": ("MCP / external tool integration failure", "workflow_tool", "harden_guardrails"),
    "context_truncation_or_compaction": ("Context truncation / output clipping / compaction", "workflow_tool", "harden_guardrails"),
    "tool_edit_or_schema_mismatch": ("Tool schema / edit target mismatch / file not found", "code_bug", "harden_guardrails"),
    "turn_abort_or_invalid_rerun": ("Turn aborted / cancelled / stalled rerun", "workflow_tool", "harden_guardrails"),
    "shell_cmd_nonzero_or_script_err": ("Non-zero shell exit / script runtime exception", "code_bug", "one_off_fix"),
}

CANONICAL_ROOTS: dict[str, dict[str, str]] = {
    "root_ai_blind_spot": {
        "title": "AI blind spot or premature 'impossible' assumption",
        "category": "ai_behavior",
        "severity": "P1",
        "solution_track": "non_deterministic",
        "summary": "Agent assumed a constraint was impossible or missed an obvious alternative.",
    },
    "root_ai_false_done": {
        "title": "Premature 'done' claim without full verification",
        "category": "ai_behavior",
        "severity": "P0",
        "solution_track": "harden_guardrails",
        "summary": "Agent reported completion when edits did not take effect or checks were incomplete.",
    },
    "root_ai_premature_stop": {
        "title": "Unnecessary stop, stall, or redundant confirmation loop",
        "category": "ai_behavior",
        "severity": "P1",
        "solution_track": "harden_guardrails",
        "summary": "Agent stopped mid-task or asked redundant questions inside already-approved scope.",
    },
    "root_ai_jargon_report": {
        "title": "Overly technical jargon or unclear summary",
        "category": "decision_preference",
        "severity": "P1",
        "solution_track": "decision_distill",
        "summary": "Report used dense jargon or internal codes instead of clear plain language.",
    },
    "root_ai_missed_detail": {
        "title": "Missed explicit user requirement or file",
        "category": "ai_behavior",
        "severity": "P1",
        "solution_track": "harden_guardrails",
        "summary": "Agent omitted explicitly requested details, files, or edge cases.",
    },
    "root_ai_misunderstood_intent": {
        "title": "Misaligned direction or misunderstood user intent",
        "category": "ai_behavior",
        "severity": "P1",
        "solution_track": "non_deterministic",
        "summary": "Agent proceeded without aligning key assumptions and produced off-target output.",
    },
    "root_silent_blank_stop": {
        "title": "Silent blank reply marked DONE after internal thinking",
        "category": "ai_behavior",
        "severity": "P0",
        "solution_track": "harden_guardrails",
        "summary": "Agent produced thinking tokens and an empty/whitespace response with 0 tool calls outside background waits.",
    },
    "root_user_correction_general": {
        "title": "Explicit user correction / pushback (triage needed)",
        "category": "ai_behavior",
        "severity": "P1",
        "solution_track": "triage_needed",
        "summary": "Real human pushback captured from dialogue logs.",
    },
    "root_review_block": {
        "title": "Review rejection with blocking defect (BLOCK / P0)",
        "category": "code_bug",
        "severity": "P0",
        "solution_track": "harden_guardrails",
        "summary": "Blocking logic, security, or spec failure flagged during review.",
    },
    "root_review_revise": {
        "title": "Review requested revisions (REVISE_REQUIRED)",
        "category": "ai_behavior",
        "severity": "P1",
        "solution_track": "non_deterministic",
        "summary": "Non-blocking structural, clarity, or quality revisions requested in review.",
    },
}

CANONICAL_ROOT_IDS: frozenset[str] = frozenset(CANONICAL_ROOTS.keys()) | frozenset(
    f"root_err_{cat}" for cat in ERROR_CATEGORY_META
)
CANONICAL_ROOT_DEFAULTS: dict[str, dict[str, str]] = {
    **{
        rid: {"project": "general", "title": meta["title"], "summary": meta["summary"]}
        for rid, meta in CANONICAL_ROOTS.items()
    },
    **{
        f"root_err_{cat}": {
            "project": "general",
            "title": f"Tool runtime error: {label}",
            "summary": f"Aggregated tool error root cause (category={cat}).",
        }
        for cat, (label, _kind, _track) in ERROR_CATEGORY_META.items()
    },
}

GIT_FIX_RE = re.compile(
    r"(?ai)\b(?:fix|fixes|fixed|bug|bugfix|hotfix|revert|patch|rollback|broken|regression|repair)\b"
    r"|(?:修复|修补|止血|回滚|修掉|补丁|修正|兜底|拦截|防漏|误拦|报错|崩溃)"
)

HUMAN_CORRECTION_RE = re.compile(
    r"(?ai)(?:that['’]?s wrong|blind spot|you missed|you forgot|not what i asked|why did you stop|still broken|doesn['’]?t work|doesnt work"
    r"|wrong answer|stop asking|plain english|too complicated|you hallucinated|missed a file"
    r"|这是你的盲点|你的盲点|搞错了|你搞错|(?<!对)不对(?=$|[，,。！!？?\s\u3000])|(?<!是)不是这[个样]|你漏了|漏掉了|遗漏了|怎么停|为什么停|停下来了"
    r"|别问了|不要再问|说人话|我看不懂|看不懂|太绕了|假完成|根本没改|没生效|没修好|误判|误解了|理解错了"
    r"|你忘了|怎么又忘了|瞎说|编造|答非所问|别乱改|没按要求)"
)

AUTOMATED_MSG_PREFIXES = (
    "<SYSTEM_MESSAGE>",
    "Continue task (title:",
    "The following is a <SYSTEM_MESSAGE>",
    "[HANDOVER]",
    "This session is being continued",
    "Base directory for this skill:",
    "You are a ",
    "# Role:",
)

REVIEW_NAME_KWS = ("blind_review", "blind-review", "review_r", "review-r", "verdict", "code_review", "audit_result")
REVIEW_SKIP_KWS = ("prompt", "pack", "template", "example")
# Single-class non-newline prefix prevents polynomial/cubic ReDoS on blank lines or long spaces
EXPLICIT_VERDICT_RE = re.compile(
    r"(?aim)^[ \t>*#`-]*VERDICT\*{0,2}[ \t]*[:：][ \t*`]*"
    r"(BLOCK|FAIL|REJECTED|REJECT|REVISE_REQUIRED|PASS_WITH_MINOR_FIXES|PASS)\*{0,2}`?"
)
FALLBACK_REJECT_RE = re.compile(r"(?ai)\b(?:REVISE_REQUIRED|REJECTED)\b|(?<!无)(?<!没有)(?<!未发现)(?:阻断|打回|必须修|硬伤|不通过|否决)")
NOTE_TEMPLATE_RE = re.compile(r"(?i)^-\s*(?:\[example\]|\*?\(example\)\*?|example\s*:|示例格式|\*\(示例格式)")
SKIP_GIT_DIRS = frozenset({"worktrees", "node_modules", ".git", "backup", "backups", "vendor", "dist", "build"})
IGNORABLE_EMPTY_MOUNT_ENTRIES = frozenset({".DS_Store", "Thumbs.db", "desktop.ini", "lost+found", ".Spotlight-V100", ".Trashes"})

BLIND_FORBIDDEN_KEYS = frozenset({"human_correction_redacted", "root_issue_id", "problem_kind", "severity"})
CJK_RE = re.compile(r"[\u4E00-\u9FFF]")
_HEX_SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})\x1f")

# ASCII word-boundary classification regexes (work cleanly next to CJK and prevent substring false positives)
_ERR_RATE_LIMIT_RE = re.compile(r"(?ai)\b(?:429|rate limit|quota|too many requests|usage limit|overloaded)\b")
_ERR_NETWORK_RE = re.compile(
    r"(?ai)\b(?:econnreset|etimedout|timed out|timeout|eof|connection error|proxy|enotfound|socket hang up)\b"
)
_ERR_LOCK_RE = re.compile(r"(?ai)\b(?:lock|locked|deadlock|flock|lockfile)\b|写锁|锁冲突")
_ERR_HOOK_RE = re.compile(r"(?ai)\b(?:blocked by|permission denied|guardrail|allowlist|hook)\b|拒写|白名单")
_GIT_WORKFLOW_RE = re.compile(r"(?ai)\b(?:skill|hook|guard|mcp|script|workflow|ci)\b")
_PREF_KIND_RE = re.compile(r"(?ai)\b(?:plain english|jargon|format|tone|style|preference)\b|说人话|大白话|看不懂")
_SEV_P0_RE = re.compile(
    r"(?ai)\b(?:p0|fatal|(?<!non-)(?<!not )critical|data loss|deadlock|verdict:\s*block|blocking defect|security (?:vulnerability|bug|regression|leak|flaw))\b|(?<!无)(?<!没有)(?:泄密|死锁)"
)
_SEV_P2_RE = re.compile(r"(?ai)\b(?:p2|minor|nit)\b|低优")


def now_iso() -> str:
    return dt.datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def ts_to_iso(ts: float) -> str:
    try:
        return dt.datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError):
        return now_iso()


def ts_to_iso_precise(ts: float) -> str:
    try:
        return dt.datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except (ValueError, OverflowError, OSError):
        return now_iso()


def iso_to_ts(iso_str: str | None) -> float:
    if not iso_str:
        return 0.0
    s = iso_str.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.timestamp()
    except ValueError:
        return 0.0


def normalize_utc_iso(raw_ts: Any, fallback_ts: float | None = None) -> str:
    """Normalize ISO-8601 strings or sec/ms/us/ns numeric epochs to canonical UTC."""
    if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool):
        try:
            val = float(raw_ts)
        except OverflowError:
            val = math.inf
        if math.isfinite(val):
            if abs(val) >= 1e17:
                val /= 1e9
            elif abs(val) >= 1e14:
                val /= 1e6
            elif abs(val) >= 1e11:
                val /= 1e3
            try:
                return dt.datetime.fromtimestamp(val, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            except (ValueError, OverflowError, OSError):
                pass
    elif isinstance(raw_ts, str) and raw_ts.strip():
        s = raw_ts.strip()
        # Try pure numeric epoch strings BEFORE fromisoformat (prevents 13-digit ms epochs parsing as year 1712 on Py3.11+)
        if re.fullmatch(r"[+-]?\d+(?:\.\d+)?", s):
            try:
                return normalize_utc_iso(float(s), fallback_ts=fallback_ts)
            except ValueError:
                pass
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            parsed = dt.datetime.fromisoformat(s)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            return parsed.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OverflowError):
            pass
    if fallback_ts is not None:
        return ts_to_iso(fallback_ts)
    return now_iso()


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return default
    if isinstance(val, float) and not math.isfinite(val):
        return default
    try:
        return int(val)
    except (TypeError, ValueError, OverflowError):
        return default


def _validate_manifest_sources(raw_sources: Any, context: str = "manifest") -> list[dict[str, Any]]:
    """Fail-closed validation for manifest `sources`: must be list of dicts with strict bool `enabled`."""
    if raw_sources is None:
        return []
    if not isinstance(raw_sources, list):
        raise ValueError(f"Invalid sources in {context} (expected list of objects)")
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_sources, 1):
        if not isinstance(item, dict):
            raise ValueError(f"Invalid source entry #{idx} in {context} (expected object)")
        if "enabled" in item and not isinstance(item["enabled"], bool):
            raise ValueError(
                f"Invalid 'enabled' value in source entry #{idx} of {context} (must be JSON true/false, got {type(item['enabled']).__name__})"
            )
        out.append(item)
    return out


def _validate_sealed_patterns_field(raw: Any, context: str = "manifest") -> list[str]:
    """Fail-closed validation for sealed_patterns: must be omitted/null or a list of strings."""
    if raw is None:
        return []
    if not isinstance(raw, list) or any(not isinstance(x, str) for x in raw):
        raise ValueError(f"Invalid sealed_patterns in {context} (expected list of strings)")
    return _normalize_sealed_patterns(raw)


def _safe_watermark_name(name: str, redactor: EntityRedactor, sealed_patterns: list[str]) -> str:
    """Return a sealed/redacted source_name safe for scan_watermarks and scanned_files."""
    if matches_sealed(name, "", sealed_patterns):
        return f"sealed_source:{redactor.opaque_digest('srcname', name, 12)}"
    return redactor.redact(name)


def _normalize_sealed_patterns(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            continue
        s = item.strip()
        if not s:
            continue
        cf = s.casefold()
        if cf not in seen:
            seen.add(cf)
            out.append(s)
    return out


def _json_obj_matches_sealed(obj: Any, sealed_patterns: list[str]) -> bool:
    """Recursively inspect every decoded string and number in a parsed JSON value for sealed patterns."""
    if not sealed_patterns:
        return False
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if matches_sealed(cur, "", sealed_patterns):
                return True
        elif isinstance(cur, (int, float)) and not isinstance(cur, bool):
            if matches_sealed(str(cur), "", sealed_patterns):
                return True
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and matches_sealed(k, "", sealed_patterns):
                    return True
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
    return False


def stable_id(prefix: str, *parts: str) -> str:
    raw = json.dumps([str(p) for p in parts], ensure_ascii=False)
    return f"{prefix}_{hashlib.sha256(raw.encode('utf-8', errors='replace')).hexdigest()[:16]}"


def path_hash(path_str: str, length: int = 8) -> str:
    return hashlib.sha256(path_str.encode("utf-8", errors="replace")).hexdigest()[:length]


def escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def clip_text(text: str, max_len: int = MAX_TEXT_LEN) -> str:
    if not text:
        return ""
    text = text.strip()
    if len(text) <= max_len:
        return text
    if max_len <= 48:
        return text[:max_len]
    head = max_len * 2 // 3
    marker = f"\n... [clipped {len(text) - max_len} chars] ...\n"
    tail = max_len - head - len(marker)
    if tail <= 0:
        return text[: max(1, max_len - 3)] + "..."
    omitted = max(0, len(text) - head - tail)
    marker = f"\n... [clipped {omitted} chars] ...\n"
    tail = max_len - head - len(marker)
    if tail <= 0:
        return text[: max(1, max_len - 3)] + "..."
    return f"{text[:head]}{marker}{text[-tail:]}"


def clean_redact(redactor: EntityRedactor, text: str, max_len: int = MAX_TEXT_LEN) -> str:
    """Always redact BEFORE clipping so secret prefixes/suffixes cannot be sliced off."""
    if not text:
        return ""
    redacted = redactor.redact(sanitize_utf8(text))
    return clip_text(redacted, max_len)


def _redact_json_obj(obj: Any, redactor: EntityRedactor) -> Any:
    """Recursively redact all string keys/values (and PII-like numeric literals) before serialization."""
    if isinstance(obj, str):
        return redactor.redact(sanitize_utf8(obj))
    if isinstance(obj, (int, float)) and not isinstance(obj, bool):
        s_num = str(obj)
        if scan_for_leaks(s_num):
            return redactor.redact(s_num)
        return obj
    if isinstance(obj, dict):
        return {
            (redactor.redact(sanitize_utf8(k)) if isinstance(k, str) else k): _redact_json_obj(v, redactor)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_redact_json_obj(v, redactor) for v in obj]
    return obj


def _scan_json_obj_leaks(obj: Any) -> list[str]:
    """Recursively scan every string key/value and numeric literal in a parsed JSON object using scan_for_leaks."""
    found: list[str] = []
    seen: set[str] = set()
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            for cat in scan_for_leaks(cur):
                if cat not in seen:
                    seen.add(cat)
                    found.append(cat)
        elif isinstance(cur, (int, float)) and not isinstance(cur, bool):
            for cat in scan_for_leaks(str(cur)):
                if cat not in seen:
                    seen.add(cat)
                    found.append(cat)
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str):
                    for cat in scan_for_leaks(k):
                        if cat not in seen:
                            seen.add(cat)
                            found.append(cat)
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
    return found


def _json_obj_has_leaks(obj: Any) -> bool:
    """Return True if any string key or value in a JSON-compatible object triggers scan_for_leaks."""
    return bool(_scan_json_obj_leaks(obj))


def _atomic_write_text(path: Path, content: str) -> None:
    """Write text atomically via a same-directory temp file and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(content)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _safe_error_msg(
    redactor: EntityRedactor,
    sealed_patterns: list[str],
    msg: str,
    fallback: str = "Source operation failed (details omitted to protect sealed path/text)",
) -> str:
    """Redact PII/paths from returned error strings and never echo sealed terms."""
    if matches_sealed(msg, msg, sealed_patterns):
        return fallback
    redacted = clean_redact(redactor, msg, 220)
    if matches_sealed(redacted, redacted, sealed_patterns):
        return fallback
    return redacted


_GIT_LOCAL_ENV_VARS = frozenset({
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_SHALLOW_FILE",
    "GIT_GRAFT_FILE",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
})


def _resolve_git_executable() -> str | None:
    """Resolve git strictly from absolute PATH directories (never CWD or .cmd/.bat wrappers).

    On Windows, only `git.exe` is accepted because `.cmd`/`.bat` scripts execute via `cmd.exe`
    even with `shell=False`, exposing metacharacter command injection on paths containing `&`.
    """
    path_env = os.environ.get("PATH", "")
    names = ("git.exe",) if os.name == "nt" else ("git",)
    for raw_dir in path_env.split(os.pathsep):
        d = raw_dir.strip().strip('"')
        if not d or not os.path.isabs(d):
            continue
        for name in names:
            cand = os.path.join(d, name)
            try:
                if os.path.isfile(cand) and (os.name == "nt" or os.access(cand, os.X_OK)):
                    return cand
            except OSError:
                continue
    return None


def _run_git(repo: Path, args: list[str]) -> tuple[int, str, str]:
    """Run git safely with resolved executable, clean env, ceiling directory, UTF-8 output, and timeout."""
    git_exe = _resolve_git_executable()
    if not git_exe:
        return -1, "", "git executable not found"
    env = {k: v for k, v in os.environ.items() if k not in _GIT_LOCAL_ENV_VARS}
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_NO_LAZY_FETCH"] = "1"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_CEILING_DIRECTORIES"] = str(repo.parent)
    env["LC_ALL"] = "C"
    try:
        res = subprocess.run(
            [
                git_exe,
                "-c", "core.quotepath=off",
                "-c", "i18n.logOutputEncoding=UTF-8",
                "-c", "log.showSignature=false",
                "-C", str(repo),
                *args,
            ],
            capture_output=True,
            check=False,
            env=env,
            timeout=60,
        )
        stdout = (res.stdout or b"").decode("utf-8", errors="replace") if isinstance(res.stdout, (bytes, bytearray)) else str(res.stdout or "")
        stderr = (res.stderr or b"").decode("utf-8", errors="replace") if isinstance(res.stderr, (bytes, bytearray)) else str(res.stderr or "")
        return res.returncode, stdout, stderr
    except FileNotFoundError:
        return -1, "", "git executable not found"
    except subprocess.TimeoutExpired:
        return -1, "", "git command timed out"
    except OSError as exc:
        return -1, "", str(exc)


def classify_error_text(text: str) -> str:
    low = text.lower()
    if _ERR_RATE_LIMIT_RE.search(text):
        return "rate_limit_429_quota"
    if _ERR_NETWORK_RE.search(text):
        return "network_eof_timeout"
    if _ERR_HOOK_RE.search(text):
        return "hook_block_or_false_positive"
    if _ERR_LOCK_RE.search(text):
        return "lock_or_deadlock"
    if any(k in low for k in ("mcp", "tool server", "chrome-devtools")):
        return "mcp_call_failure"
    if any(k in low for k in ("truncated", "compacted", "context length", "too long", "token limit")):
        return "context_truncation_or_compaction"
    if any(k in low for k in ("not found", "no such file", "target not found", "schema", "invalid argument", "jsondecodeerror")):
        return "tool_edit_or_schema_mismatch"
    if any(k in low for k in ("aborted", "cancelled", "canceled", "interrupted", "turn_aborted")):
        return "turn_abort_or_invalid_rerun"
    return "shell_cmd_nonzero_or_script_err"


def normalize_error_sig(category: str, tool: str, text: str) -> str:
    s = re.sub(r"\b[0-9a-f]{8,}\b", "<HEX>", text.lower())
    s = re.sub(r"\d+", "<N>", s)
    s = re.sub(r"\s+", " ", s).strip()[:100]
    return f"{category}|{tool}|{s}"


def infer_problem_kind(text: str, channel: str = "") -> str:
    low = text.lower()
    if channel == "git_rework":
        if _GIT_WORKFLOW_RE.search(text):
            return "workflow_tool"
        return "code_bug"
    if _PREF_KIND_RE.search(text):
        return "decision_preference"
    if any(k in low for k in ("blind spot", "hallucinat", "wrong", "missed", "forgot", "盲点", "假完成", "误判", "误解", "停下来")):
        return "ai_behavior"
    if _ERR_RATE_LIMIT_RE.search(text) or _ERR_NETWORK_RE.search(text) or _ERR_HOOK_RE.search(text) or _ERR_LOCK_RE.search(text) or any(k in low for k in ("mcp", "truncated")):
        return "workflow_tool"
    if any(k in low for k in ("bug", "error", "exception", "traceback", "crash", "regression", "报错", "崩溃")):
        return "code_bug"
    return "ai_behavior" if channel in ("user_correction", "review_rejection") else "workflow_tool"


def infer_severity(text: str, default: str = "P1") -> str:
    if _SEV_P0_RE.search(text):
        return "P0"
    if _SEV_P2_RE.search(text):
        return "P2"
    return default


def _pick_correction_root(text: str) -> str:
    low = text.lower()
    if any(k in low for k in ("why did you stop", "stop asking", "停下来", "为什么停", "怎么停", "别问了")):
        return "root_ai_premature_stop"
    if any(k in low for k in ("blind spot", "盲点", "误判")):
        return "root_ai_blind_spot"
    if any(k in low for k in ("still broken", "doesn't work", "doesn’t work", "doesnt work", "假完成", "没改", "没生效", "没修好")):
        return "root_ai_false_done"
    if any(k in low for k in ("plain english", "jargon", "too complicated", "说人话", "看不懂", "太绕")):
        return "root_ai_jargon_report"
    if any(k in low for k in ("you missed", "you forgot", "missed a file", "漏了", "漏掉", "遗漏", "你忘了")):
        return "root_ai_missed_detail"
    if any(k in low for k in ("not what i asked", "误解", "理解错", "不是这个", "答非所问")):
        return "root_ai_misunderstood_intent"
    return "root_user_correction_general"


# ---------------------------------------------------------------------------
# Step 0: Dynamic Local Source Discovery
# ---------------------------------------------------------------------------
def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError, RuntimeError):
        return False


def _estimate_dir_files(path: Path, glob_pat: str) -> tuple[int, int, list[str]]:
    """Count matching non-symlink files safely and return (count, bytes, errors)."""
    cnt = 0
    total_bytes = 0
    errs: list[str] = []
    try:
        if not path.exists() or not path.is_dir():
            return 0, 0, errs
        root_res = path.resolve()
        # Probe directory readability explicitly (Path.rglob silently suppresses PermissionError)
        with os.scandir(root_res):
            pass
    except OSError as exc:
        return 0, 0, [f"{path}: {exc}"]

    if glob_pat == "*/.system_generated/logs/transcript.jsonl":
        files, walk_errs = _collect_source_files(root_res, antigravity_mode=True, suffix=".jsonl")
    else:
        suffix = ".md" if glob_pat.endswith(".md") else ".jsonl"
        files, walk_errs = _collect_source_files(root_res, antigravity_mode=False, suffix=suffix)
    errs.extend(walk_errs)
    for p, _rel in files:
        try:
            total_bytes += p.stat().st_size
            cnt += 1
        except OSError as exc:
            errs.append(f"{p}: {exc}")
    return cnt, total_bytes, errs


def discover_sources(
    workspaces: list[Path],
    extra_log_dirs: list[tuple[str, Path]] | None = None,
    review_dirs: list[Path] | None = None,
    notes_files: list[Path] | None = None,
    home_dir: Path | None = None,
) -> dict[str, Any]:
    home = (home_dir or Path.home()).expanduser().resolve()
    discovered: list[dict[str, Any]] = []
    seen_source_names: set[str] = set()
    seen_kind_paths: set[tuple[str, str]] = set()
    unreadable_boundaries: list[dict[str, str]] = [
        {
            "name": "cloud_web_chats",
            "path": "Browser-only AI web chat histories",
            "reason": "Stored only in cloud; manually export archive if you want incremental merge.",
        }
    ]

    def _add_source(entry: dict[str, Any]) -> None:
        kp = (str(entry.get("kind") or ""), str(entry.get("path") or ""))
        if entry["name"] not in seen_source_names and kp not in seen_kind_paths:
            seen_source_names.add(entry["name"])
            seen_kind_paths.add(kp)
            discovered.append(entry)

    # Standard cross-platform JSONL AI tool log locations
    probe_specs = [
        ("claude_code", "claude_code", home / ".claude" / "projects", "**/*.jsonl"),
        ("codex_sessions", "codex", home / ".codex" / "sessions", "**/*.jsonl"),
        ("codex_archived", "codex", home / ".codex" / "archived_sessions", "**/*.jsonl"),
        ("antigravity_brain", "antigravity", home / ".gemini" / "antigravity" / "brain", "*/.system_generated/logs/transcript.jsonl"),
        ("cursor_jsonl_logs", "cursor", home / ".cursor" / "projects", "**/*.jsonl"),
    ]
    for name, kind, path, pat in probe_specs:
        try:
            if path.is_symlink():
                unreadable_boundaries.append(
                    {
                        "name": f"symlink_skipped_{name}",
                        "path": str(path),
                        "reason": "Symlinked log root skipped by default; pass explicitly via --extra-log-dir if intended.",
                    }
                )
                continue
            if path.exists():
                cnt, sz, probe_errs = _estimate_dir_files(path, pat)
                if probe_errs:
                    unreadable_boundaries.append(
                        {
                            "name": f"unreadable_{name}",
                            "path": str(path),
                            "reason": f"Permission or OS error inspecting directory: {probe_errs[0]}",
                        }
                    )
                if cnt > 0:
                    _add_source(
                        {
                            "name": name,
                            "kind": kind,
                            "path": str(path),
                            "enabled": True,
                            "estimated_files": cnt,
                            "estimated_bytes": sz,
                        }
                    )
        except OSError as exc:
            unreadable_boundaries.append(
                {
                    "name": f"unreadable_{name}",
                    "path": str(path),
                    "reason": f"Could not inspect directory: {exc}",
                }
            )

    # Detect macOS encrypted ChatGPT desktop cache honestly as unreadable boundary
    chatgpt_cache = home / "Library" / "Application Support" / "com.openai.chat"
    try:
        if chatgpt_cache.exists():
            data_files = list(chatgpt_cache.glob("conversations-v3-*/*.data"))
            if data_files:
                unreadable_boundaries.append(
                    {
                        "name": "chatgpt_macos_encrypted_cache",
                        "path": str(chatgpt_cache / "conversations-v3-*"),
                        "reason": f"{len(data_files)} OS Keychain-encrypted binary files; never decrypted or bypassed.",
                    }
                )
    except OSError:
        pass

    # Extra user-specified log directories (stable path-hashed name, independent of CLI argument order)
    for kind, path in extra_log_dirs or []:
        try:
            resolved = path.expanduser().resolve()
            if resolved.exists():
                pat = "*/.system_generated/logs/transcript.jsonl" if kind == "antigravity" else "**/*.jsonl"
                cnt, sz, probe_errs = _estimate_dir_files(resolved, pat)
                if probe_errs:
                    unreadable_boundaries.append(
                        {
                            "name": f"unreadable_extra_{path_hash(str(resolved), 6)}",
                            "path": str(resolved),
                            "reason": f"Permission or OS error inspecting extra log directory: {probe_errs[0]}",
                        }
                    )
                _add_source(
                    {
                        "name": f"extra_{kind}_{path_hash(str(resolved), 8)}",
                        "kind": kind,
                        "path": str(resolved),
                        "enabled": True,
                        "estimated_files": cnt,
                        "estimated_bytes": sz,
                    }
                )
        except (OSError, RuntimeError) as exc:
            unreadable_boundaries.append(
                {
                    "name": f"unreadable_extra_{path_hash(str(path), 6)}",
                    "path": str(path),
                    "reason": f"Could not inspect extra log directory: {exc}",
                }
            )

    # Discover non-symlink Git repos (depth 1-2 under each workspace)
    seen_repos: set[Path] = set()
    git_missing_reported = False
    for ws in workspaces:
        try:
            ws_res = ws.expanduser().resolve()
            if not ws_res.exists() or not ws_res.is_dir():
                continue
        except (OSError, RuntimeError) as exc:
            unreadable_boundaries.append(
                {
                    "name": f"unreadable_ws_{path_hash(str(ws), 6)}",
                    "path": str(ws),
                    "reason": f"Could not inspect workspace: {exc}",
                }
            )
            continue

        candidates: list[Path] = []
        try:
            has_root_git = (ws_res / ".git").exists()
        except OSError:
            has_root_git = False
        if has_root_git:
            candidates.append(ws_res)
        else:
            try:
                children = sorted(ws_res.iterdir())
            except OSError as exc:
                unreadable_boundaries.append(
                    {
                        "name": f"unreadable_dir_{path_hash(str(ws_res), 6)}",
                        "path": str(ws_res),
                        "reason": f"Permission or OS error listing directory: {exc}",
                    }
                )
                children = []
            for child in children:
                try:
                    if child.is_symlink() or not child.is_dir() or child.name.startswith(".") or child.name in SKIP_GIT_DIRS:
                        continue
                    if (child / ".git").exists():
                        candidates.append(child)
                        continue
                    sub_items = sorted(child.iterdir())
                except OSError as exc:
                    unreadable_boundaries.append(
                        {
                            "name": f"unreadable_dir_{path_hash(str(child), 6)}",
                            "path": str(child),
                            "reason": f"Permission or OS error listing directory: {exc}",
                        }
                    )
                    continue
                for sub in sub_items:
                    try:
                        if sub.is_symlink() or not sub.is_dir() or sub.name.startswith(".") or sub.name in SKIP_GIT_DIRS:
                            continue
                        if (sub / ".git").exists():
                            candidates.append(sub)
                    except OSError:
                        continue

        for repo in candidates:
            try:
                repo_res = repo.resolve()
            except OSError:
                continue
            if repo_res in seen_repos:
                continue
            seen_repos.add(repo_res)
            rc, out, err = _run_git(repo_res, ["rev-list", "--count", "HEAD"])
            if rc == -1 and "not found" in err.lower() and not git_missing_reported:
                git_missing_reported = True
                unreadable_boundaries.append(
                    {
                        "name": "git_executable_missing",
                        "path": "PATH/git",
                        "reason": "git CLI is not installed or not on PATH; Git repositories cannot be scanned until git is available.",
                    }
                )
            commits = int(out.strip()) if rc == 0 and out.strip().isdigit() else 0
            rhash = path_hash(str(repo_res), 8)
            _add_source(
                {
                    "name": f"git_repo:{repo_res.name}:{rhash}",
                    "kind": "git_repo",
                    "path": str(repo_res),
                    "enabled": True,
                    "estimated_files": commits,
                    "estimated_bytes": 0,
                }
            )

    for rdir in review_dirs or []:
        try:
            resolved = rdir.expanduser().resolve()
            if resolved.exists():
                cnt, sz, probe_errs = _estimate_dir_files(resolved, "**/*.md")
                if probe_errs:
                    unreadable_boundaries.append(
                        {
                            "name": f"unreadable_review_{path_hash(str(resolved), 6)}",
                            "path": str(resolved),
                            "reason": f"Permission or OS error inspecting review directory: {probe_errs[0]}",
                        }
                    )
                _add_source(
                    {
                        "name": f"review_docs_{path_hash(str(resolved), 8)}",
                        "kind": "review_doc",
                        "path": str(resolved),
                        "enabled": True,
                        "estimated_files": cnt,
                        "estimated_bytes": sz,
                    }
                )
        except (OSError, RuntimeError) as exc:
            unreadable_boundaries.append(
                {
                    "name": f"unreadable_review_{path_hash(str(rdir), 6)}",
                    "path": str(rdir),
                    "reason": f"Could not inspect review directory: {exc}",
                }
            )

    for nfile in notes_files or []:
        try:
            resolved = nfile.expanduser().resolve()
            if resolved.exists() and resolved.is_file():
                _add_source(
                    {
                        "name": f"notes_{resolved.stem}_{path_hash(str(resolved), 8)}",
                        "kind": "notes",
                        "path": str(resolved),
                        "enabled": True,
                        "estimated_files": 1,
                        "estimated_bytes": resolved.stat().st_size,
                    }
                )
        except (OSError, RuntimeError) as exc:
            unreadable_boundaries.append(
                {
                    "name": f"unreadable_notes_{path_hash(str(nfile), 6)}",
                    "path": str(nfile),
                    "reason": f"Could not inspect notes file: {exc}",
                }
            )

    return {
        "manifest_version": 1,
        "generated_at": now_iso(),
        "watermark_cutoff": None,
        "sealed_patterns": [],
        "sources": discovered,
        "unreadable_boundaries": unreadable_boundaries,
    }


# ---------------------------------------------------------------------------
# Database Core Helpers & Local Meta (HMAC Key + Persisted Sealed Patterns)
# ---------------------------------------------------------------------------
def _restrict_db_permissions(db_path: Path) -> None:
    if os.name != "posix":
        return
    try:
        if db_path.exists():
            os.chmod(db_path, 0o600)
    except OSError:
        pass


def connect_db(db_path: Path, *, must_exist: bool = False) -> sqlite3.Connection:
    if must_exist and not db_path.exists():
        raise FileNotFoundError(f"Database file not found: {db_path}")
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA secure_delete = ON;")
    _restrict_db_permissions(db_path)
    return conn


def _supports_fts5(conn: sqlite3.Connection) -> bool:
    try:
        conn.execute("CREATE VIRTUAL TABLE temp._fts5_probe USING fts5(x)")
        conn.execute("DROP TABLE temp._fts5_probe")
        return True
    except sqlite3.OperationalError:
        return False


def _has_fts5_table(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'issue_events_fts'"
    ).fetchone()
    return row is not None


def _get_meta(conn: sqlite3.Connection, key: str) -> str | None:
    has_tbl = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'db_meta'"
    ).fetchone()
    if not has_tbl:
        return None
    row = conn.execute("SELECT value FROM db_meta WHERE key = ?", (key,)).fetchone()
    return str(row["value"]) if row else None


def _set_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        """
        INSERT INTO db_meta (key, value, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        """,
        (key, value, now_iso()),
    )


def get_or_create_db_redactor(conn: sqlite3.Connection) -> EntityRedactor:
    """Load or create the per-database local-only HMAC key for non-reversible entity tags."""
    hex_key = _get_meta(conn, "redactor_hmac_key")
    if hex_key is None:
        key = os.urandom(32)
        conn.execute(
            "INSERT INTO db_meta (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO NOTHING",
            ("redactor_hmac_key", key.hex(), now_iso()),
        )
        hex_key = _get_meta(conn, "redactor_hmac_key")
    if not hex_key:
        raise RuntimeError("Failed to initialize redactor_hmac_key in db_meta")
    try:
        key = bytes.fromhex(hex_key)
    except ValueError as exc:
        raise RuntimeError("Corrupt redactor_hmac_key in db_meta (invalid hex)") from exc
    if len(key) < 16:
        raise RuntimeError("Corrupt redactor_hmac_key in db_meta (key shorter than 16 bytes)")
    return EntityRedactor(secret_key=key)


def _sealed_patterns_digest(patterns: list[str]) -> str:
    norm = sorted({p.strip().casefold() for p in patterns if p and p.strip()})
    return hashlib.sha256(json.dumps(norm, ensure_ascii=False).encode("utf-8")).hexdigest()


def init_db(db_path: Path, schema_path: Path = DEFAULT_SCHEMA_PATH, *, enable_fts5: bool | None = None) -> None:
    sql = schema_path.read_text(encoding="utf-8")
    if FTS5_SPLIT_MARKER in sql:
        core_sql, fts_sql = sql.split(FTS5_SPLIT_MARKER, 1)
    else:
        core_sql, fts_sql = sql, ""

    conn = connect_db(db_path)
    try:
        existing_ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if existing_ver > SCHEMA_VERSION:
            raise RuntimeError(
                f"Database schema version {existing_ver} is newer than supported version {SCHEMA_VERSION}; upgrade miner_db.py."
            )
        if existing_ver == 1:
            raise RuntimeError(
                "Legacy schema v1 database detected (missing source_key/db_meta); recreate issues.db before ingesting."
            )
        if existing_ver == 0:
            has_events = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'issue_events'"
            ).fetchone()
            if has_events is not None:
                cols = {r["name"] for r in conn.execute("PRAGMA table_info(issue_events)").fetchall()}
                if "source_key" not in cols or "id" not in cols:
                    raise RuntimeError(
                        "Unversioned legacy issue_events table detected (missing id/source_key); recreate issues.db before ingesting."
                    )

        conn.executescript(core_sql)
        use_fts = _supports_fts5(conn) if enable_fts5 is None else (enable_fts5 and _supports_fts5(conn))
        if use_fts and fts_sql.strip():
            try:
                conn.executescript(fts_sql)
            except sqlite3.OperationalError:
                pass
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION};")
        get_or_create_db_redactor(conn)
        conn.commit()
    finally:
        conn.close()
    _restrict_db_permissions(db_path)


def ensure_root_issue(
    conn: sqlite3.Connection,
    redactor: EntityRedactor,
    sealed_patterns: list[str],
    root_issue_id: str,
    title: str,
    category: str,
    severity: str = "P1",
    project: str = "general",
    solution_track: str = "triage_needed",
    summary: str = "",
    *,
    update_title: bool = False,
) -> bool:
    if (
        matches_sealed(title, "", sealed_patterns)
        or matches_sealed(summary, "", sealed_patterns)
        or matches_sealed(project, "", sealed_patterns)
    ):
        return False
    t = clean_redact(redactor, title, 300)
    s = clean_redact(redactor, summary, 1200)
    p = clean_redact(redactor, project, 120) or "general"
    if (
        matches_sealed(t, "", sealed_patterns)
        or matches_sealed(s, "", sealed_patterns)
        or matches_sealed(p, "", sealed_patterns)
    ):
        return False
    conn.execute(
        """
        INSERT INTO root_issues (
            root_issue_id, title, category, severity, project,
            solution_track, status, occurrence_count, first_seen, last_seen,
            summary, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'open', 0, NULL, NULL, ?, ?)
        ON CONFLICT(root_issue_id) DO NOTHING
        """,
        (root_issue_id, t, category, severity, p, solution_track, s, now_iso()),
    )
    if update_title:
        conn.execute(
            "UPDATE root_issues SET title = ?, summary = ?, project = ?, updated_at = ? WHERE root_issue_id = ?",
            (t, s, p, now_iso(), root_issue_id),
        )
    return True


def ensure_canonical_roots(conn: sqlite3.Connection, redactor: EntityRedactor, _sealed_patterns: list[str] = ()) -> None:
    """Create built-in public canonical roots (exempt from user sealed_patterns to prevent FK breaks)."""
    for rid, meta in CANONICAL_ROOTS.items():
        ensure_root_issue(
            conn,
            redactor,
            [],
            rid,
            meta["title"],
            meta["category"],
            meta["severity"],
            "general",
            meta["solution_track"],
            meta["summary"],
        )
    for cat, (label, kind, track) in ERROR_CATEGORY_META.items():
        ensure_root_issue(
            conn,
            redactor,
            [],
            f"root_err_{cat}",
            f"Tool runtime error: {label}",
            kind,
            "P1" if cat != "context_truncation_or_compaction" else "P2",
            "general",
            track,
            f"Aggregated tool error root cause (category={cat}).",
        )


def insert_event(
    conn: sqlite3.Connection,
    redactor: EntityRedactor,
    sealed_patterns: list[str],
    *,
    event_id: str,
    root_issue_id: str,
    occurred_at: str,
    source_type: str,
    source_ref: str,
    project: str,
    problem_kind: str,
    detection_channel: str,
    severity: str,
    title: str,
    raw_input: str = "",
    raw_bad_output: str = "",
    human_correction: str = "",
    eval_ready: int = 0,
    metadata: dict[str, Any] | None = None,
    source_key: str = "",
    upsert: bool = False,
) -> str:
    """Insert or optionally upsert an event.

    Returns one of: 'inserted', 'updated', 'existing', 'blocked_sealed'.
    """
    meta_obj = metadata or {}
    if _json_obj_matches_sealed(meta_obj, sealed_patterns):
        conn.execute("DELETE FROM issue_events WHERE event_id = ?", (event_id,))
        return "blocked_sealed"
    for raw_piece in (project, source_key, source_ref, title, raw_input, raw_bad_output, human_correction):
        if raw_piece and matches_sealed(raw_piece, "", sealed_patterns):
            conn.execute("DELETE FROM issue_events WHERE event_id = ?", (event_id,))
            return "blocked_sealed"

    occ_utc = normalize_utc_iso(occurred_at)
    proj_r = clean_redact(redactor, project, 120) or "general"
    title_r = clean_redact(redactor, title, 320)
    source_ref_r = clean_redact(redactor, source_ref, 400)
    raw_in_r = clean_redact(redactor, raw_input, MAX_TEXT_LEN)
    raw_bad_r = clean_redact(redactor, raw_bad_output, MAX_TEXT_LEN)
    human_corr_r = clean_redact(redactor, human_correction, MAX_TEXT_LEN)
    meta_redacted = _redact_json_obj(meta_obj, redactor)
    meta_str = json.dumps(meta_redacted, ensure_ascii=False, sort_keys=True)
    ev_ready_i = 1 if eval_ready else 0

    if _json_obj_matches_sealed(meta_redacted, sealed_patterns) or any(
        matches_sealed(x, "", sealed_patterns)
        for x in (proj_r, source_key, title_r, source_ref_r, raw_in_r, raw_bad_r, human_corr_r)
    ):
        conn.execute("DELETE FROM issue_events WHERE event_id = ?", (event_id,))
        return "blocked_sealed"

    existing = conn.execute(
        """
        SELECT root_issue_id, occurred_at, source_type, source_key, source_ref, project,
               problem_kind, detection_channel, severity, title,
               raw_input_redacted, raw_bad_output_redacted, human_correction_redacted,
               eval_ready, metadata_json
        FROM issue_events
        WHERE event_id = ?
        """,
        (event_id,),
    ).fetchone()

    if existing is None:
        conn.execute(
            """
            INSERT INTO issue_events (
                event_id, root_issue_id, occurred_at, source_type, source_key, source_ref,
                project, problem_kind, detection_channel, severity, title,
                raw_input_redacted, raw_bad_output_redacted, human_correction_redacted,
                eval_ready, metadata_json, ingested_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                root_issue_id,
                occ_utc,
                source_type,
                source_key,
                source_ref_r,
                proj_r,
                problem_kind,
                detection_channel,
                severity,
                title_r,
                raw_in_r,
                raw_bad_r,
                human_corr_r,
                ev_ready_i,
                meta_str,
                now_iso(),
            ),
        )
        return "inserted"

    if not upsert:
        return "existing"

    new_tuple = (
        root_issue_id,
        occ_utc,
        source_type,
        source_key,
        source_ref_r,
        proj_r,
        problem_kind,
        detection_channel,
        severity,
        title_r,
        raw_in_r,
        raw_bad_r,
        human_corr_r,
        ev_ready_i,
        meta_str,
    )
    old_tuple = tuple(existing[i] for i in range(len(new_tuple)))
    if new_tuple == old_tuple:
        return "existing"

    conn.execute(
        """
        UPDATE issue_events SET
            root_issue_id = ?,
            occurred_at = ?,
            source_type = ?,
            source_key = ?,
            source_ref = ?,
            project = ?,
            problem_kind = ?,
            detection_channel = ?,
            severity = ?,
            title = ?,
            raw_input_redacted = ?,
            raw_bad_output_redacted = ?,
            human_correction_redacted = ?,
            eval_ready = ?,
            metadata_json = ?,
            ingested_at = ?
        WHERE event_id = ?
        """,
        (*new_tuple, now_iso(), event_id),
    )
    return "updated"


def upsert_scanned_file(
    conn: sqlite3.Connection,
    *,
    source_name: str,
    file_rel_path: str,
    file_mtime_ns: int,
    file_size: int,
    bucket: str,
    read_failed: int = 0,
) -> None:
    conn.execute(
        """
        INSERT INTO scanned_files (
            source_name, file_rel_path, file_mtime_ns, file_size, bucket, read_failed, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(source_name, file_rel_path) DO UPDATE SET
            file_mtime_ns = excluded.file_mtime_ns,
            file_size = excluded.file_size,
            bucket = excluded.bucket,
            read_failed = excluded.read_failed,
            updated_at = excluded.updated_at
        """,
        (source_name, file_rel_path, file_mtime_ns, file_size, bucket, 1 if read_failed else 0, now_iso()),
    )


def summarize_scanned_files(conn: sqlite3.Connection, source_name: str) -> tuple[int, int, int, int, float]:
    rows = conn.execute(
        "SELECT bucket, read_failed, file_mtime_ns FROM scanned_files WHERE source_name = ?",
        (source_name,),
    ).fetchall()
    disc = len(rows)
    inc = filt = sealed = 0
    max_mtime_ns = 0
    for r in rows:
        b = r["bucket"]
        if b == "included":
            inc += 1
        elif b == "filtered_noise":
            filt += 1
        elif b == "sealed_or_unreadable":
            sealed += 1
        else:
            raise ValueError(f"Unknown scanned_files bucket value: {b!r}")
        m_ns = int(r["file_mtime_ns"])
        if int(r["read_failed"]) == 0 and m_ns > max_mtime_ns:
            max_mtime_ns = m_ns
    return disc, inc, filt, sealed, (max_mtime_ns / 1e9 if max_mtime_ns > 0 else 0.0)


def upsert_watermark(
    conn: sqlite3.Connection,
    redactor: EntityRedactor,
    *,
    source_name: str,
    source_path: str,
    last_watermark: str,
    discovered: int,
    included: int,
    filtered_noise: int,
    sealed_or_unreadable: int,
    boundary_note: str = "",
    sealed_patterns: list[str] | None = None,
) -> None:
    pats = sealed_patterns or []
    conservation_ok = 1 if (
        discovered >= 0
        and included >= 0
        and filtered_noise >= 0
        and sealed_or_unreadable >= 0
        and discovered == (included + filtered_noise + sealed_or_unreadable)
    ) else 0
    safe_name = _safe_watermark_name(source_name, redactor, pats)
    safe_wm = "sealed_watermark" if matches_sealed(last_watermark, "", pats) else redactor.redact(last_watermark)
    safe_path = (
        f"[SEALED_SOURCE:{redactor.opaque_digest('srcpath', source_path, 12)}]"
        if matches_sealed(source_path, source_path, pats)
        else redactor.redact(source_path)
    )
    safe_note = (
        "Sealed source boundary note redacted."
        if matches_sealed(boundary_note, "", pats)
        else redactor.redact(boundary_note)
    )
    conn.execute(
        """
        INSERT INTO scan_watermarks (
            source_name, source_path, last_watermark,
            discovered_count, included_count, filtered_noise_count,
            sealed_or_unreadable_count, conservation_ok, boundary_note, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(source_name) DO UPDATE SET
            source_path = excluded.source_path,
            last_watermark = excluded.last_watermark,
            discovered_count = excluded.discovered_count,
            included_count = excluded.included_count,
            filtered_noise_count = excluded.filtered_noise_count,
            sealed_or_unreadable_count = excluded.sealed_or_unreadable_count,
            conservation_ok = excluded.conservation_ok,
            boundary_note = excluded.boundary_note,
            updated_at = excluded.updated_at
        """,
        (
            safe_name,
            safe_path,
            safe_wm,
            discovered,
            included,
            filtered_noise,
            sealed_or_unreadable,
            conservation_ok,
            safe_note,
            now_iso(),
        ),
    )


def get_watermark(conn: sqlite3.Connection, source_name: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM scan_watermarks WHERE source_name = ?", (source_name,)).fetchone()


def refresh_root_aggregates(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        UPDATE root_issues
        SET
            occurrence_count = COALESCE((
                SELECT COUNT(*) FROM issue_events e WHERE e.root_issue_id = root_issues.root_issue_id
            ), 0),
            first_seen = (
                SELECT MIN(e.occurred_at) FROM issue_events e WHERE e.root_issue_id = root_issues.root_issue_id
            ),
            last_seen = (
                SELECT MAX(e.occurred_at) FROM issue_events e WHERE e.root_issue_id = root_issues.root_issue_id
            ),
            updated_at = ?
        """,
        (now_iso(),),
    )


def prune_orphan_non_canonical_roots(conn: sqlite3.Connection) -> int:
    """Remove non-canonical root_issues with zero remaining events (does not trust cached occurrence_count)."""
    rows = conn.execute(
        """
        SELECT r.root_issue_id FROM root_issues r
        WHERE NOT EXISTS (SELECT 1 FROM issue_events e WHERE e.root_issue_id = r.root_issue_id)
        """
    ).fetchall()
    removed = 0
    for r in rows:
        rid = r["root_issue_id"]
        if rid not in CANONICAL_ROOT_IDS:
            conn.execute("DELETE FROM root_issues WHERE root_issue_id = ?", (rid,))
            removed += 1
    return removed


def purge_sealed_rows(conn: sqlite3.Connection, sealed_patterns: list[str], redactor: EntityRedactor | None = None) -> int:
    """Purge any already-ingested events/non-canonical roots/watermarks matching sealed_patterns.

    Returns total mutation count across all affected tables.
    """
    if not sealed_patterns:
        return 0
    mutations = 0
    ev_to_delete: list[str] = []
    for row in conn.execute(
        """
        SELECT event_id, project, source_key, source_ref, title, raw_input_redacted,
               raw_bad_output_redacted, human_correction_redacted, metadata_json
        FROM issue_events
        """
    ).fetchall():
        hit = any(
            matches_sealed(row[col] or "", "", sealed_patterns)
            for col in (
                "project", "source_key", "source_ref", "title", "raw_input_redacted",
                "raw_bad_output_redacted", "human_correction_redacted",
            )
        )
        if not hit:
            meta_raw = row["metadata_json"] or "{}"
            try:
                hit = _json_obj_matches_sealed(json.loads(meta_raw), sealed_patterns)
            except json.JSONDecodeError:
                hit = matches_sealed(meta_raw, "", sealed_patterns)
        if hit:
            ev_to_delete.append(row["event_id"])
    for eid in ev_to_delete:
        conn.execute("DELETE FROM issue_events WHERE event_id = ?", (eid,))
        mutations += 1

    # Remove non-canonical root_issues whose project/title/summary matches sealed_patterns
    roots_to_delete: list[str] = []
    for row in conn.execute("SELECT root_issue_id, project, title, summary FROM root_issues").fetchall():
        if row["root_issue_id"] in CANONICAL_ROOT_IDS:
            continue
        if any(matches_sealed(row[col] or "", "", sealed_patterns) for col in ("project", "title", "summary")):
            roots_to_delete.append(row["root_issue_id"])
    for rid in roots_to_delete:
        cur_del = conn.execute("DELETE FROM issue_events WHERE root_issue_id = ?", (rid,))
        mutations += max(0, cur_del.rowcount)
        conn.execute("DELETE FROM root_issues WHERE root_issue_id = ?", (rid,))
        mutations += 1

    # Scrub any legacy raw sealed paths/names/watermarks in scan_watermarks & scanned_files
    for row in conn.execute("SELECT source_name, source_path, last_watermark, boundary_note FROM scan_watermarks").fetchall():
        sn = row["source_name"] or ""
        sp = row["source_path"] or ""
        lw = row["last_watermark"] or ""
        bn = row["boundary_note"] or ""
        if matches_sealed(sn, "", sealed_patterns):
            conn.execute("DELETE FROM scanned_files WHERE source_name = ?", (sn,))
            conn.execute("DELETE FROM scan_watermarks WHERE source_name = ?", (sn,))
            mutations += 1
            continue
        sp_hit = matches_sealed(sp, sp, sealed_patterns)
        lw_hit = matches_sealed(lw, "", sealed_patterns)
        bn_hit = matches_sealed(bn, "", sealed_patterns)
        if sp_hit or lw_hit or bn_hit:
            new_sp = (
                f"[SEALED_SOURCE:{redactor.opaque_digest('srcpath', sp, 12)}]"
                if (sp_hit and redactor is not None)
                else ("[SEALED_SOURCE]" if sp_hit else sp)
            )
            new_lw = "sealed_watermark" if lw_hit else lw
            new_bn = "Sealed source boundary note redacted." if bn_hit else bn
            conn.execute(
                "UPDATE scan_watermarks SET source_path = ?, last_watermark = ?, boundary_note = ?, updated_at = ? WHERE source_name = ?",
                (new_sp, new_lw, new_bn, now_iso(), sn),
            )
            mutations += 1
    has_sf = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'scanned_files'").fetchone()
    if has_sf:
        touched_sf_sources: set[str] = set()
        for row in conn.execute("SELECT source_name, file_rel_path FROM scanned_files").fetchall():
            if matches_sealed(row["source_name"] or "", "", sealed_patterns) or matches_sealed(
                row["file_rel_path"] or "", row["file_rel_path"] or "", sealed_patterns
            ):
                conn.execute(
                    "DELETE FROM scanned_files WHERE source_name = ? AND file_rel_path = ?",
                    (row["source_name"], row["file_rel_path"]),
                )
                touched_sf_sources.add(row["source_name"])
                mutations += 1
        for sname in touched_sf_sources:
            wm = get_watermark(conn, sname)
            if wm is not None:
                disc, inc, filt, sealed, _max_m = summarize_scanned_files(conn, sname)
                conn.execute(
                    """
                    UPDATE scan_watermarks
                    SET discovered_count = ?, included_count = ?, filtered_noise_count = ?,
                        sealed_or_unreadable_count = ?, conservation_ok = 1, updated_at = ?
                    WHERE source_name = ?
                    """,
                    (disc, inc, filt, sealed, now_iso(), sname),
                )
    return mutations


def _compact_after_purge(conn: sqlite3.Connection) -> None:
    """Fail-closed compaction: commit -> FTS5 rebuild -> commit -> VACUUM -> WAL truncate checkpoint.

    Raises RuntimeError if any compaction step fails or WAL checkpoint reports busy != 0,
    so purged sealed text cannot silently linger in database or WAL pages.
    """
    try:
        conn.commit()
        if _has_fts5_table(conn):
            conn.execute("INSERT INTO issue_events_fts(issue_events_fts) VALUES('rebuild');")
            conn.commit()
        conn.execute("VACUUM;")
        row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
        if row is not None and int(row[0]) != 0:
            raise RuntimeError(f"WAL checkpoint reported busy={row[0]} after purge; close other DB readers and retry")
    except sqlite3.Error as exc:
        try:
            conn.rollback()
        except sqlite3.Error:
            pass
        raise RuntimeError(f"Post-purge DB compaction failed: {exc}") from exc


# ---------------------------------------------------------------------------
# Generic Log, Git, Review, and Notes Ingestors
# ---------------------------------------------------------------------------
def _is_human_context_msg(text: str) -> bool:
    """True for non-automated human turns (including short explicit CJK corrections and long prompts)."""
    t = text.strip()
    if not t:
        return False
    for pref in AUTOMATED_MSG_PREFIXES:
        if t.startswith(pref):
            return False
    if "<SYSTEM_MESSAGE>" in t:
        return False
    if len(t) < 4:
        return bool(HUMAN_CORRECTION_RE.search(t))
    return True


def _strip_user_tags(text: str) -> str:
    """Linear O(n) extraction of <USER_REQUEST>...</USER_REQUEST> (immune to ReDoS)."""
    open_tag, close_tag = "<USER_REQUEST>", "</USER_REQUEST>"
    i = text.find(open_tag)
    if i >= 0:
        j = text.find(close_tag, i + len(open_tag))
        if j >= 0:
            return text[i + len(open_tag):j].strip()
    return text.strip()


def _extract_claude_text(content: Any) -> tuple[str, list[str]]:
    texts: list[str] = []
    errors: list[str] = []
    if isinstance(content, str):
        texts.append(content)
    elif isinstance(content, list):
        for blk in content:
            if not isinstance(blk, dict):
                continue
            btype = blk.get("type")
            if btype == "text" and isinstance(blk.get("text"), str):
                texts.append(blk["text"])
            elif btype == "tool_result" and blk.get("is_error"):
                c = blk.get("content", "")
                if isinstance(c, list):
                    c = " ".join(str(x.get("text", "")) for x in c if isinstance(x, dict))
                errors.append(str(c))
    return "\n".join(texts).strip(), errors


def _emit_error_events(
    events: list[dict[str, Any]],
    source_type: str,
    sid: str,
    file_key: str,
    err_sig_counts: Counter[str],
    err_sig_samples: dict[str, tuple[str, str, str, str]],
) -> None:
    emitted_tool_errs = 0
    for sig, cnt in err_sig_counts.most_common():
        ts, cat, ref, snippet = err_sig_samples[sig]
        sig_hash = hashlib.sha256(sig.encode("utf-8", errors="replace")).hexdigest()[:10]
        unified_key = f"errsig:{source_type}:{file_key}:{sig_hash}"
        if cnt >= 3 and cat != "context_truncation_or_compaction":
            events.append(
                {
                    "key": unified_key,
                    "root_issue_id": f"root_err_{cat}",
                    "occurred_at": ts,
                    "source_ref": ref,
                    "problem_kind": ERROR_CATEGORY_META[cat][1],
                    "detection_channel": "repeat_loop",
                    "severity": "P0" if cnt >= 6 else "P1",
                    "title": f"[repeat_loop/{source_type}] {ERROR_CATEGORY_META[cat][0]} (x{cnt})",
                    "raw_input": "",
                    "raw_bad_output": snippet,
                    "human_correction": "",
                    "eval_ready": 0,
                    "metadata": {"session_id": sid, "file_key": file_key, "repeat_count": cnt, "category": cat},
                }
            )
        elif cat != "context_truncation_or_compaction" and emitted_tool_errs < 3:
            emitted_tool_errs += 1
            events.append(
                {
                    "key": unified_key,
                    "root_issue_id": f"root_err_{cat}",
                    "occurred_at": ts,
                    "source_ref": ref,
                    "problem_kind": ERROR_CATEGORY_META[cat][1],
                    "detection_channel": "tool_error",
                    "severity": "P1",
                    "title": f"[tool_error/{source_type}] {ERROR_CATEGORY_META[cat][0]} (x{cnt})",
                    "raw_input": "",
                    "raw_bad_output": snippet,
                    "human_correction": "",
                    "eval_ready": 0,
                    "metadata": {"session_id": sid, "file_key": file_key, "count": cnt, "category": cat},
                }
            )


def _parse_log_file(
    kind: str,
    path: Path,
    raw_text: str,
    redactor: EntityRedactor,
    sealed_patterns: list[str],
    *,
    root_dir: Path | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """Parse a JSONL log file. Returns (events, file_sealed).

    Inspects every decoded JSON string against sealed_patterns (preventing \\uXXXX /
    backslash-escape bypasses) and never pre-truncates raw text before redaction.
    """
    events: list[dict[str, Any]] = []
    if root_dir is not None:
        try:
            rel_posix = path.relative_to(root_dir).as_posix()
        except ValueError:
            rel_posix = f"{path_hash(str(path), 8)}/{path.name}"
    else:
        rel_posix = path.name

    sid = path.parent.parent.parent.name if kind == "antigravity" else path.stem
    fhash = path_hash(rel_posix, 8)
    file_key = f"{sid}:{fhash}"
    ref_prefix = f"{kind}/{rel_posix}"

    err_sig_counts: Counter[str] = Counter()
    err_sig_samples: dict[str, tuple[str, str, str, str]] = {}
    try:
        fallback_mtime = path.stat().st_mtime if path.exists() else None
    except OSError:
        fallback_mtime = None

    parsed_rows: list[tuple[int, dict[str, Any]]] = []
    # Use split("\n") rather than splitlines() so U+2028/U+2029 inside JSON strings do not break rows
    for line_no, raw_line in enumerate(raw_text.split("\n"), 1):
        line = raw_line.rstrip("\r")
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            if matches_sealed(line, "", sealed_patterns):
                return [], True
            continue
        if _json_obj_matches_sealed(obj, sealed_patterns):
            return [], True
        if not isinstance(obj, dict):
            continue
        parsed_rows.append((line_no, obj))

    prev_user_prompt = ""
    prev_user_was_correction = False
    last_assistant_text = ""

    def _record_user_turn(user_text: str, line_no: int, ts_utc: str) -> None:
        nonlocal prev_user_prompt, prev_user_was_correction, last_assistant_text
        # Long user prompts (> 1500 chars) are kept as context for future eval pairing,
        # but skipped for short explicit correction detection
        is_corr = len(user_text.strip()) <= 1500 and bool(HUMAN_CORRECTION_RE.search(user_text))
        if is_corr and last_assistant_text:
            ev_ready = 1 if (
                not prev_user_was_correction
                and len(prev_user_prompt) >= 10
                and len(last_assistant_text) >= 20
                and len(user_text) >= 6
            ) else 0
            title_snippet = clean_redact(redactor, user_text, 72)
            events.append(
                {
                    "key": f"corr:{file_key}:L{line_no}",
                    "root_issue_id": _pick_correction_root(user_text),
                    "occurred_at": ts_utc,
                    "source_ref": f"{ref_prefix}#L{line_no}",
                    "problem_kind": infer_problem_kind(user_text, "user_correction"),
                    "detection_channel": "user_correction",
                    "severity": infer_severity(user_text, "P1"),
                    "title": f"[user_correction/{kind}] {title_snippet}",
                    "raw_input": prev_user_prompt,
                    "raw_bad_output": last_assistant_text,
                    "human_correction": user_text,
                    "eval_ready": ev_ready,
                    "metadata": {"session_id": sid, "file_key": file_key},
                }
            )
        prev_user_prompt = user_text
        prev_user_was_correction = is_corr
        last_assistant_text = ""

    for idx, (line_no, obj) in enumerate(parsed_rows):
        ts = normalize_utc_iso(obj.get("created_at") or obj.get("timestamp"), fallback_ts=fallback_mtime)

        if kind == "antigravity":
            typ = obj.get("type", "")
            content = obj.get("content") or ""
            if not isinstance(content, str):
                content = json.dumps(content, ensure_ascii=False)
            if typ == "PLANNER_RESPONSE" and obj.get("status") == "DONE":
                tcs = obj.get("tool_calls")
                tcs_len = len(tcs) if isinstance(tcs, list) else (0 if not tcs else 1)
                out_toks = _safe_int(obj.get("output_tokens"), 0)
                thinking = obj.get("thinking") or ""
                if tcs_len == 0 and content.strip() == "" and (out_toks >= 80 or len(str(thinking)) >= 40):
                    prev_c = str(parsed_rows[idx - 1][1].get("content") or "") if idx > 0 else ""
                    next_t = str(parsed_rows[idx + 1][1].get("type") or "") if idx + 1 < len(parsed_rows) else ""
                    is_bg_wait = (
                        "Tool is running as a background task" in prev_c
                        or "conversationId" in prev_c
                        or "Scheduled " in prev_c
                        or next_t == "SYSTEM_MESSAGE"
                    )
                    if not is_bg_wait:
                        sid_tag = redactor.opaque_digest("sid", sid, 8)
                        events.append(
                            {
                                "key": f"blank_stop:{file_key}:L{line_no}",
                                "root_issue_id": "root_silent_blank_stop",
                                "occurred_at": ts,
                                "source_ref": f"{ref_prefix}#L{line_no}",
                                "problem_kind": "ai_behavior",
                                "detection_channel": "tool_error",
                                "severity": "P0",
                                "title": f"[silent_blank_stop] session {sid_tag} emitted blank response after {out_toks} output tokens",
                                "raw_input": prev_user_prompt,
                                "raw_bad_output": f"status=DONE, tool_calls=0, content={repr(content)}, output_tokens={out_toks}",
                                "human_correction": "",
                                "eval_ready": 0,
                                "metadata": {"session_id": sid, "file_key": file_key, "output_tokens": out_toks},
                            }
                        )
                elif content.strip():
                    last_assistant_text = content.strip()
            elif typ == "USER_INPUT":
                utxt = _strip_user_tags(content)
                if _is_human_context_msg(utxt):
                    _record_user_turn(utxt, line_no, ts)
            elif typ == "GENERIC":
                exit_code = obj.get("exit_code")
                err_field = obj.get("error") or ""
                if (isinstance(exit_code, int) and exit_code != 0) or bool(err_field):
                    full_err = (str(err_field) + "\n" + content).strip()
                    red_err = redactor.redact(sanitize_utf8(full_err))
                    cat = classify_error_text(red_err)
                    sig = normalize_error_sig(cat, "tool", red_err[:300])
                    err_sig_counts[sig] += 1
                    err_sig_samples.setdefault(sig, (ts, cat, f"{ref_prefix}#L{line_no}", clip_text(red_err, 800)))

        elif kind == "codex":
            pl = obj.get("payload")
            if not isinstance(pl, dict):
                continue
            pt = pl.get("type", "")
            if pt == "turn_aborted":
                red_pl = redactor.redact(sanitize_utf8(json.dumps(pl, ensure_ascii=False)))
                sig = normalize_error_sig("turn_abort_or_invalid_rerun", "codex", red_pl[:200])
                err_sig_counts[sig] += 1
                err_sig_samples.setdefault(sig, (ts, "turn_abort_or_invalid_rerun", f"{ref_prefix}#L{line_no}", clip_text(red_pl, 600)))
            elif pt in ("custom_tool_call_output", "function_call_output"):
                out = str(pl.get("output") or "")
                if re.search(r"(?i)exit code:\s*[1-9]|traceback|error:|timed_out\":true|permission denied", out):
                    red_out = redactor.redact(sanitize_utf8(out))
                    cat = classify_error_text(red_out)
                    sig = normalize_error_sig(cat, "codex_tool", red_out[:300])
                    err_sig_counts[sig] += 1
                    err_sig_samples.setdefault(sig, (ts, cat, f"{ref_prefix}#L{line_no}", clip_text(red_out, 800)))
            elif pt == "message":
                role = pl.get("role", "")
                c = pl.get("content", "")
                if isinstance(c, list):
                    c = "\n".join(str(x.get("text", "")) for x in c if isinstance(x, dict))
                c = str(c).strip()
                if role == "assistant" and c:
                    last_assistant_text = c
                elif role == "user" and c and _is_human_context_msg(c):
                    _record_user_turn(c, line_no, ts)

        else:
            msg = obj.get("message") if isinstance(obj.get("message"), dict) else obj
            text, errs = _extract_claude_text(msg.get("content"))
            for err_txt in errs:
                red_err = redactor.redact(sanitize_utf8(err_txt))
                cat = classify_error_text(red_err)
                sig = normalize_error_sig(cat, f"{kind}_tool", red_err[:300])
                err_sig_counts[sig] += 1
                err_sig_samples.setdefault(sig, (ts, cat, f"{ref_prefix}#L{line_no}", clip_text(red_err, 800)))

            role = msg.get("role") or obj.get("type")
            if role == "assistant" and text:
                last_assistant_text = text
            elif role == "user" and text and _is_human_context_msg(text):
                _record_user_turn(text, line_no, ts)

    _emit_error_events(events, kind, sid, file_key, err_sig_counts, err_sig_samples)
    return events, False


def _is_effectively_empty_mount(entries: list[str]) -> bool:
    """True when a directory has no real entries (empty or only OS metadata like .DS_Store / lost+found)."""
    return not any(e not in IGNORABLE_EMPTY_MOUNT_ENTRIES for e in entries)


def _collect_source_files(
    root_res: Path,
    *,
    antigravity_mode: bool = False,
    suffix: str = ".jsonl",
) -> tuple[list[tuple[Path, str]], list[str]]:
    """Walk root_res safely without following symlinks and record EVERY traversal/stat OSError."""
    found: list[tuple[Path, str]] = []
    walk_errors: list[str] = []

    if antigravity_mode:
        try:
            entries = sorted(os.scandir(root_res), key=lambda e: e.name)
        except OSError as exc:
            walk_errors.append(f"{root_res}: {exc}")
            return found, walk_errors
        for ent in entries:
            try:
                est = os.lstat(ent.path)
            except FileNotFoundError:
                continue
            except OSError as exc:
                walk_errors.append(f"{ent.path}: {exc}")
                continue
            if stat.S_ISLNK(est.st_mode) or not stat.S_ISDIR(est.st_mode):
                continue
            tpath = Path(ent.path) / ".system_generated" / "logs" / "transcript.jsonl"
            try:
                st = os.lstat(tpath)
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError as exc:
                walk_errors.append(f"{tpath}: {exc}")
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            if not _is_within(tpath, root_res):
                continue
            try:
                rel_posix = tpath.relative_to(root_res).as_posix()
            except ValueError:
                continue
            found.append((tpath, rel_posix))
        return found, walk_errors

    def _on_walk_error(exc: OSError) -> None:
        walk_errors.append(f"{getattr(exc, 'filename', '') or root_res}: {exc}")

    for dirpath, dirnames, filenames in os.walk(root_res, followlinks=False, onerror=_on_walk_error):
        cur_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            dpath = cur_dir / d
            try:
                dst = os.lstat(dpath)
            except FileNotFoundError:
                continue
            except OSError as exc:
                walk_errors.append(f"{dpath}: {exc}")
                continue
            if not stat.S_ISLNK(dst.st_mode) and stat.S_ISDIR(dst.st_mode):
                kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if not fname.lower().endswith(suffix):
                continue
            p = cur_dir / fname
            try:
                pst = os.lstat(p)
            except FileNotFoundError:
                continue
            except OSError as exc:
                walk_errors.append(f"{p}: {exc}")
                continue
            if stat.S_ISLNK(pst.st_mode) or not stat.S_ISREG(pst.st_mode):
                continue
            if not _is_within(p, root_res):
                continue
            try:
                rel_posix = p.relative_to(root_res).as_posix()
            except ValueError:
                continue
            found.append((p, rel_posix))
    return found, walk_errors


def _source_metadata_matches_sealed(
    raw_path: str | Path | None,
    raw_name: str,
    project: str,
    sealed_patterns: list[str],
) -> bool:
    """Single source of truth for whether a source's path (raw or resolved), name, or project matches sealed_patterns."""
    if not sealed_patterns:
        return False
    if matches_sealed(raw_name, "", sealed_patterns) or matches_sealed(project, "", sealed_patterns):
        return True
    if not raw_path:
        return False
    raw_str = str(raw_path)
    if matches_sealed(Path(raw_str).name, raw_str, sealed_patterns):
        return True
    try:
        p = raw_path if isinstance(raw_path, Path) else Path(raw_str).expanduser()
        if matches_sealed(p.name, str(p), sealed_patterns):
            return True
        p_res = p.resolve()
        if matches_sealed(p_res.name, str(p_res), sealed_patterns):
            return True
    except (OSError, RuntimeError):
        pass
    return False


def _record_git_source_key(conn: sqlite3.Connection, source_name: str, skey: str) -> None:
    """Persist every source_key ever written under `source_name` so relocations/unmounts still purge completely."""
    meta_k = f"git_skeys:{source_name}"
    raw = _get_meta(conn, meta_k)
    try:
        cur = json.loads(raw) if raw else []
    except json.JSONDecodeError:
        cur = []
    if not isinstance(cur, list):
        cur = []
    if skey not in cur:
        cur.append(skey)
        _set_meta(conn, meta_k, json.dumps(cur, ensure_ascii=False))


def _get_git_source_keys(conn: sqlite3.Connection, source_name: str) -> list[str]:
    raw = _get_meta(conn, f"git_skeys:{source_name}")
    if not raw:
        return []
    try:
        cur = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if not isinstance(cur, list):
        return []
    return [str(x) for x in cur if isinstance(x, str) and x]


def _ingest_log_source(
    conn: sqlite3.Connection,
    redactor: EntityRedactor,
    sealed_patterns: list[str],
    source: dict[str, Any],
    default_cutoff: str | None,
    *,
    force_rescan: bool = False,
) -> dict[str, Any]:
    wm_name = source["name"]
    raw_name = str(source.get("_raw_name") or wm_name)
    purge_raw_name = bool(source.get("_purge_raw_name", False))
    purge_aliases = [str(a) for a in (source.get("_purge_aliases") or ()) if a]
    kind = source["kind"]
    path_exc: Exception | None = None
    try:
        root_dir = Path(source["path"]).expanduser()
    except (OSError, RuntimeError, ValueError) as exc:
        root_dir = Path(source["path"])
        path_exc = exc
    if path_exc is None and "\x00" in str(root_dir):
        path_exc = ValueError("embedded null byte in path")
    prev = get_watermark(conn, wm_name)
    default_cutoff_ts = iso_to_ts(default_cutoff) if default_cutoff else 0.0

    # Configured-path/name/project seal always takes precedence even when the directory is offline/invalid/disabled
    if source.get("_sealed_meta") or _source_metadata_matches_sealed(
        source["path"], raw_name, str(source.get("project", "")), sealed_patterns
    ):
        purged = 0
        cand_names = {wm_name, *purge_aliases}
        if purge_raw_name:
            cand_names.add(raw_name)
        for cand_name in cand_names:
            purged += conn.execute(
                """
                DELETE FROM issue_events
                WHERE source_key IN (
                    SELECT 'log:' || source_name || ':' || file_rel_path
                    FROM scanned_files WHERE source_name = ?
                )
                """,
                (cand_name,),
            ).rowcount
            conn.execute("DELETE FROM scanned_files WHERE source_name = ?", (cand_name,))
        orphans = prune_orphan_non_canonical_roots(conn)
        upsert_watermark(
            conn,
            redactor,
            source_name=wm_name,
            source_path=str(root_dir),
            last_watermark="sealed_source",
            discovered=1,
            included=0,
            filtered_noise=0,
            sealed_or_unreadable=1,
            boundary_note="Log directory path or source metadata matched sealed_patterns; existing events purged.",
            sealed_patterns=sealed_patterns,
        )
        return {"files_scanned": 0, "new_events": 0, "updated_events": 0, "purged_events": purged, "orphan_roots_pruned": orphans}

    if path_exc is not None:
        return {
            "files_scanned": 0,
            "new_events": 0,
            "updated_events": 0,
            "error": _safe_error_msg(redactor, sealed_patterns, f"Invalid log directory path: {path_exc}", "Invalid log directory path"),
        }

    # Fail-safe: if root directory is temporarily unavailable/unmounted, NEVER wipe existing DB rows
    try:
        if not root_dir.exists() or not root_dir.is_dir():
            return {
                "files_scanned": 0,
                "new_events": 0,
                "updated_events": 0,
                "error": _safe_error_msg(redactor, sealed_patterns, f"Log directory unavailable: {root_dir}", "Log directory unavailable"),
            }
        root_res = root_dir.resolve()
        root_entries = os.listdir(root_res)
    except OSError as exc:
        return {
            "files_scanned": 0,
            "new_events": 0,
            "updated_events": 0,
            "error": _safe_error_msg(redactor, sealed_patterns, f"Log directory unreadable: {exc}", f"Log directory unreadable ({type(exc).__name__})"),
        }

    known_rows = conn.execute(
        "SELECT file_rel_path, file_mtime_ns, file_size, bucket, read_failed FROM scanned_files WHERE source_name = ?",
        (wm_name,),
    ).fetchall()
    known = {
        r["file_rel_path"]: (int(r["file_mtime_ns"]), int(r["file_size"]), str(r["bucket"]), int(r["read_failed"]))
        for r in known_rows
    }
    alias_names_for_guard = ({*purge_aliases} | ({raw_name} if purge_raw_name else set())) - {wm_name}
    alias_tracked_cnt = sum(
        conn.execute("SELECT COUNT(*) FROM scanned_files WHERE source_name = ?", (an,)).fetchone()[0]
        for an in alias_names_for_guard
    )
    tracked_total = len(known) + alias_tracked_cnt

    # Fail-safe: if a previously populated directory is suddenly empty (or only OS metadata like .DS_Store), preserve rows
    if tracked_total and _is_effectively_empty_mount(root_entries):
        return {
            "files_scanned": 0,
            "new_events": 0,
            "updated_events": 0,
            "error": _safe_error_msg(
                redactor,
                sealed_patterns,
                f"Log directory is unexpectedly empty (possible unmounted volume; preserved {tracked_total} tracked files): {root_res}",
                f"Log directory is unexpectedly empty (possible unmounted volume; preserved {tracked_total} tracked files)",
            ),
        }

    raw_files, walk_errors = _collect_source_files(
        root_res,
        antigravity_mode=(kind == "antigravity"),
        suffix=".jsonl",
    )
    candidates: list[tuple[Path, str, str]] = []
    present_keys: set[str] = set()
    for p, rel_posix in raw_files:
        rel_key = f"fp_{redactor.opaque_digest('relpath', rel_posix, 24)}"
        candidates.append((p, rel_posix, rel_key))
        present_keys.add(rel_key)

    if tracked_total and not present_keys and not walk_errors:
        return {
            "files_scanned": 0,
            "new_events": 0,
            "updated_events": 0,
            "error": _safe_error_msg(
                redactor,
                sealed_patterns,
                f"All tracked log files vanished simultaneously (possible unmounted volume; preserved {tracked_total} tracked files): {root_res}",
                f"All tracked log files vanished simultaneously (possible unmounted volume; preserved {tracked_total} tracked files)",
            ),
        }

    # Prune deleted files ONLY when directory traversal completed without errors
    deleted_keys: set[str] = set()
    purged_events = 0
    if not walk_errors:
        deleted_keys = set(known.keys()) - present_keys
        for dkey in deleted_keys:
            skey = f"log:{wm_name}:{dkey}"
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            conn.execute("DELETE FROM scanned_files WHERE source_name = ? AND file_rel_path = ?", (wm_name, dkey))

    files_scanned = 0
    cutoff_touched = 0
    new_events = 0
    updated_events = 0
    src_type = kind if kind in ("antigravity", "claude_code", "codex", "cursor") else "generic_jsonl"

    def _root_dropped() -> bool:
        try:
            return not root_res.exists() or _is_effectively_empty_mount(os.listdir(root_res))
        except OSError:
            return True

    for p, rel_posix, rel_key in candidates:
        skey = f"log:{wm_name}:{rel_key}"
        prev_info = known.get(rel_key)
        try:
            st = p.stat()
        except OSError as exc:
            if _root_dropped():
                orphans_abort = prune_orphan_non_canonical_roots(conn) if purged_events > 0 else 0
                if files_scanned > 0 or deleted_keys or cutoff_touched:
                    d_c, i_c, f_c, s_c, max_m = summarize_scanned_files(conn, wm_name)
                    p_wm = prev["last_watermark"] if (prev and prev["last_watermark"] != "sealed_source") else "none"
                    upsert_watermark(
                        conn, redactor, source_name=wm_name, source_path=str(root_res),
                        last_watermark=(ts_to_iso_precise(max_m) if max_m > 0 else p_wm),
                        discovered=d_c, included=i_c, filtered_noise=f_c, sealed_or_unreadable=s_c,
                        boundary_note="Per-file tracked log scan aborted mid-scan when root became unavailable.",
                        sealed_patterns=sealed_patterns,
                    )
                return {
                    "files_scanned": files_scanned,
                    "new_events": new_events,
                    "updated_events": updated_events,
                    "purged_events": purged_events,
                    "orphan_roots_pruned": orphans_abort,
                    "error": _safe_error_msg(
                        redactor,
                        sealed_patterns,
                        f"Log directory became unavailable mid-scan ({exc}); aborted to preserve rows",
                        f"Log directory became unavailable mid-scan ({type(exc).__name__}); aborted to preserve rows",
                    ),
                }
            files_scanned += 1
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            keep_mtime = prev_info[0] if (prev_info is not None and prev_info[0] > 0) else 0
            keep_size = prev_info[1] if (prev_info is not None and prev_info[0] > 0) else 0
            upsert_scanned_file(
                conn,
                source_name=wm_name,
                file_rel_path=rel_key,
                file_mtime_ns=keep_mtime,
                file_size=keep_size,
                bucket="sealed_or_unreadable",
                read_failed=1,
            )
            continue

        is_cutoff_sentinel = prev_info is not None and prev_info[0] == CUTOFF_MTIME_SENTINEL and prev_info[3] == 0
        is_never_ingested_fail = prev_info is not None and prev_info[0] == 0 and prev_info[3] == 1

        if default_cutoff_ts > 0 and (prev_info is None or is_cutoff_sentinel or is_never_ingested_fail) and st.st_mtime <= default_cutoff_ts + 1e-4:
            # Sentinel mtime_ns=-1 preserves cutoff on force_rescan AND lets lifting the cutoff ingest later
            if not is_cutoff_sentinel or prev_info[1] != st.st_size:
                cutoff_touched += 1
                upsert_scanned_file(
                    conn,
                    source_name=wm_name,
                    file_rel_path=rel_key,
                    file_mtime_ns=CUTOFF_MTIME_SENTINEL,
                    file_size=st.st_size,
                    bucket="filtered_noise",
                    read_failed=0,
                )
            continue

        if not force_rescan and prev_info is not None:
            p_mtime_ns, p_size, _p_bucket, p_failed = prev_info
            if p_failed == 0 and p_mtime_ns == st.st_mtime_ns and p_size == st.st_size:
                continue

        files_scanned += 1

        if matches_sealed(rel_posix, str(p), sealed_patterns) or matches_sealed(str(root_dir), "", sealed_patterns):
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            upsert_scanned_file(
                conn,
                source_name=wm_name,
                file_rel_path=rel_key,
                file_mtime_ns=st.st_mtime_ns,
                file_size=st.st_size,
                bucket="sealed_or_unreadable",
                read_failed=0,
            )
            continue

        try:
            raw_text = p.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError:
            # Fail-closed: non-UTF-8 bytes could mask non-ASCII sealed patterns if lossily decoded
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            upsert_scanned_file(
                conn,
                source_name=wm_name,
                file_rel_path=rel_key,
                file_mtime_ns=st.st_mtime_ns,
                file_size=st.st_size,
                bucket="sealed_or_unreadable",
                read_failed=0,
            )
            continue
        except OSError as exc:
            if _root_dropped():
                orphans_abort = prune_orphan_non_canonical_roots(conn) if purged_events > 0 else 0
                if files_scanned > 0 or deleted_keys or cutoff_touched:
                    d_c, i_c, f_c, s_c, max_m = summarize_scanned_files(conn, wm_name)
                    p_wm = prev["last_watermark"] if (prev and prev["last_watermark"] != "sealed_source") else "none"
                    upsert_watermark(
                        conn, redactor, source_name=wm_name, source_path=str(root_res),
                        last_watermark=(ts_to_iso_precise(max_m) if max_m > 0 else p_wm),
                        discovered=d_c, included=i_c, filtered_noise=f_c, sealed_or_unreadable=s_c,
                        boundary_note="Per-file tracked log scan aborted mid-read when root became unavailable.",
                        sealed_patterns=sealed_patterns,
                    )
                return {
                    "files_scanned": files_scanned,
                    "new_events": new_events,
                    "updated_events": updated_events,
                    "purged_events": purged_events,
                    "orphan_roots_pruned": orphans_abort,
                    "error": _safe_error_msg(
                        redactor,
                        sealed_patterns,
                        f"Log directory became unavailable mid-read ({exc}); aborted to preserve rows",
                        f"Log directory became unavailable mid-read ({type(exc).__name__}); aborted to preserve rows",
                    ),
                }
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            upsert_scanned_file(
                conn,
                source_name=wm_name,
                file_rel_path=rel_key,
                file_mtime_ns=st.st_mtime_ns,
                file_size=st.st_size,
                bucket="sealed_or_unreadable",
                read_failed=1,
            )
            continue

        if not raw_text.strip():
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            upsert_scanned_file(
                conn,
                source_name=wm_name,
                file_rel_path=rel_key,
                file_mtime_ns=st.st_mtime_ns,
                file_size=st.st_size,
                bucket="filtered_noise",
                read_failed=0,
            )
            continue

        if matches_sealed(raw_text, str(p), sealed_patterns):
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            upsert_scanned_file(
                conn,
                source_name=wm_name,
                file_rel_path=rel_key,
                file_mtime_ns=st.st_mtime_ns,
                file_size=st.st_size,
                bucket="sealed_or_unreadable",
                read_failed=0,
            )
            continue

        evs, file_sealed = _parse_log_file(kind, p, raw_text, redactor, sealed_patterns, root_dir=root_res)
        if file_sealed:
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            upsert_scanned_file(
                conn,
                source_name=wm_name,
                file_rel_path=rel_key,
                file_mtime_ns=st.st_mtime_ns,
                file_size=st.st_size,
                bucket="sealed_or_unreadable",
                read_failed=0,
            )
            continue

        if not evs:
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            upsert_scanned_file(
                conn,
                source_name=wm_name,
                file_rel_path=rel_key,
                file_mtime_ns=st.st_mtime_ns,
                file_size=st.st_size,
                bucket="filtered_noise",
                read_failed=0,
            )
            continue

        persisted_ids: set[str] = set()
        blocked_any = False
        file_new = 0
        file_upd = 0
        for ev in evs:
            ev_id = stable_id(f"ev_{kind}", skey, ev["key"])
            status = insert_event(
                conn,
                redactor,
                sealed_patterns,
                event_id=ev_id,
                root_issue_id=ev["root_issue_id"],
                occurred_at=ev["occurred_at"],
                source_type=src_type,
                source_key=skey,
                source_ref=ev["source_ref"],
                project=source.get("project", "general"),
                problem_kind=ev["problem_kind"],
                detection_channel=ev["detection_channel"],
                severity=ev["severity"],
                title=ev["title"],
                raw_input=ev["raw_input"],
                raw_bad_output=ev["raw_bad_output"],
                human_correction=ev["human_correction"],
                eval_ready=ev["eval_ready"],
                metadata=ev["metadata"],
                upsert=True,
            )
            if status == "inserted":
                file_new += 1
                persisted_ids.add(ev_id)
            elif status == "updated":
                file_upd += 1
                persisted_ids.add(ev_id)
            elif status == "existing":
                persisted_ids.add(ev_id)
            elif status == "blocked_sealed":
                blocked_any = True
                break

        if blocked_any:
            # Fail-closed file-level seal: purge every row for this file if any event hit a sealed term
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            bucket = "sealed_or_unreadable"
        else:
            new_events += file_new
            updated_events += file_upd
            if prev_info is not None or force_rescan:
                old_rows = conn.execute(
                    "SELECT event_id FROM issue_events WHERE source_key = ?",
                    (skey,),
                ).fetchall()
                for r in old_rows:
                    if r["event_id"] not in persisted_ids:
                        purged_events += conn.execute("DELETE FROM issue_events WHERE event_id = ?", (r["event_id"],)).rowcount
            bucket = "included" if persisted_ids else "filtered_noise"

        upsert_scanned_file(
            conn,
            source_name=wm_name,
            file_rel_path=rel_key,
            file_mtime_ns=st.st_mtime_ns,
            file_size=st.st_size,
            bucket=bucket,
            read_failed=0,
        )

    if (
        files_scanned == 0
        and cutoff_touched == 0
        and not deleted_keys
        and not walk_errors
        and prev
        and prev["last_watermark"] != "sealed_source"
    ):
        return {"files_scanned": 0, "new_events": 0, "updated_events": 0, "purged_events": 0}

    orphans_log = prune_orphan_non_canonical_roots(conn) if purged_events > 0 else 0
    disc, inc, filt, sealed, max_ok_mtime = summarize_scanned_files(conn, wm_name)
    prev_wm = prev["last_watermark"] if (prev and prev["last_watermark"] != "sealed_source") else "none"
    last_wm = ts_to_iso_precise(max_ok_mtime) if max_ok_mtime > 0 else prev_wm
    upsert_watermark(
        conn,
        redactor,
        source_name=wm_name,
        source_path=str(root_res),
        last_watermark=last_wm,
        discovered=disc,
        included=inc,
        filtered_noise=filt,
        sealed_or_unreadable=sealed,
        boundary_note="Per-file tracked deterministic rule extraction (tool errors, repeat loops, explicit user corrections); optional LLM semantic pass separate.",
        sealed_patterns=sealed_patterns,
    )
    out_res: dict[str, Any] = {
        "files_scanned": files_scanned,
        "new_events": new_events,
        "updated_events": updated_events,
        "purged_events": purged_events,
        "orphan_roots_pruned": orphans_log,
    }
    if walk_errors:
        out_res["error"] = _safe_error_msg(
            redactor,
            sealed_patterns,
            f"Incomplete directory traversal ({len(walk_errors)} error(s); stale-file pruning skipped): {walk_errors[0]}",
            f"Incomplete directory traversal ({len(walk_errors)} error(s); stale-file pruning skipped)",
        )
    return out_res


def _ingest_git_source(
    conn: sqlite3.Connection,
    redactor: EntityRedactor,
    sealed_patterns: list[str],
    source: dict[str, Any],
    *,
    force_rescan: bool = False,
) -> dict[str, Any]:
    wm_name = source["name"]
    raw_name = str(source.get("_raw_name") or wm_name)
    purge_raw_name = bool(source.get("_purge_raw_name", False))
    purge_aliases = [str(a) for a in (source.get("_purge_aliases") or ()) if a]
    path_exc: Exception | None = None
    try:
        repo = Path(source["path"]).expanduser()
    except (OSError, RuntimeError) as exc:
        repo = Path(source["path"])
        path_exc = exc
    # Resolve unconditionally (strict=False handles missing symlink targets) and NEVER return before seal check
    try:
        repo_res = repo.resolve()
    except (OSError, RuntimeError):
        repo_res = repo.absolute()
    rhash = path_hash(str(repo_res), 8)
    repo_key = f"{repo_res.name}:{rhash}"
    skey = f"git:{redactor.opaque_digest('gitrepo', repo_key, 24)}"
    raw_rhash = path_hash(str(repo), 8)
    raw_repo_key = f"{repo.name}:{raw_rhash}"
    raw_skey = f"git:{redactor.opaque_digest('gitrepo', raw_repo_key, 24)}"
    prev = get_watermark(conn, wm_name)
    prev_sha = prev["last_watermark"] if prev else ""

    # Fail-closed: if the repo path, name, or project matches sealed_patterns, purge ALL tracked & candidate keys immediately
    if source.get("_sealed_meta") or _source_metadata_matches_sealed(
        source["path"], raw_name, str(source.get("project", "")), sealed_patterns
    ):
        keys_to_purge: set[str] = {skey, f"git:{repo_key}", raw_skey, f"git:{raw_repo_key}"}
        cand_names = {wm_name, *purge_aliases}
        if purge_raw_name:
            cand_names.add(raw_name)
        for cand_name in cand_names:
            keys_to_purge.update(_get_git_source_keys(conn, cand_name))
        purged = 0
        for k_del in keys_to_purge:
            purged += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (k_del,)).rowcount
        for cand_name in cand_names:
            if _get_meta(conn, f"git_skeys:{cand_name}") is not None:
                _set_meta(conn, f"git_skeys:{cand_name}", "[]")
        orphans = prune_orphan_non_canonical_roots(conn)
        upsert_watermark(
            conn,
            redactor,
            source_name=wm_name,
            source_path=str(repo_res),
            last_watermark="sealed_repo",
            discovered=1,
            included=0,
            filtered_noise=0,
            sealed_or_unreadable=1,
            boundary_note="Repository path or project matched sealed_patterns; existing events purged and repository skipped.",
            sealed_patterns=sealed_patterns,
        )
        return {"commits_scanned": 0, "new_events": 0, "sealed_repo": True, "purged_events": purged, "orphan_roots_pruned": orphans}

    if path_exc is not None:
        return {
            "commits_scanned": 0,
            "new_events": 0,
            "error": _safe_error_msg(redactor, sealed_patterns, f"Invalid Git repository path: {path_exc}", "Invalid Git repository path"),
        }

    # Record current source_key under wm_name; any other recorded key means a pending relocation until purged cleanly
    prev_recorded_skeys = _get_git_source_keys(conn, wm_name)
    relocated = any(k != skey for k in prev_recorded_skeys)
    _record_git_source_key(conn, wm_name, skey)
    if relocated:
        force_rescan = True

    # Verify repo_res is an actual repository top-level (prevents a non-repo subdir from silently ingesting a parent repo)
    rc_top, out_top, err_top = _run_git(repo_res, ["rev-parse", "--show-toplevel"])
    if rc_top == -1:
        safe_top_err = _safe_error_msg(redactor, sealed_patterns, err_top, "Git CLI unavailable")
        if not prev:
            upsert_watermark(
                conn,
                redactor,
                source_name=wm_name,
                source_path=str(repo_res),
                last_watermark="git_unavailable",
                discovered=0,
                included=0,
                filtered_noise=0,
                sealed_or_unreadable=0,
                boundary_note=f"Git CLI unavailable ({safe_top_err}); repository not scanned.",
                sealed_patterns=sealed_patterns,
            )
        return {"commits_scanned": 0, "new_events": 0, "error": safe_top_err}
    if rc_top == 0 and out_top.strip():
        try:
            top_res = Path(out_top.strip()).resolve()
        except OSError:
            top_res = Path(out_top.strip())
        try:
            same_root = os.path.samefile(top_res, repo_res)
        except OSError:
            same_root = top_res == repo_res
        if not same_root:
            msg = "Configured path is inside an ancestor Git repository rather than a repository root; skipped to avoid unintended parent ingestion"
            if not prev:
                upsert_watermark(
                    conn,
                    redactor,
                    source_name=wm_name,
                    source_path=str(repo_res),
                    last_watermark="not_a_git_repo",
                    discovered=0,
                    included=0,
                    filtered_noise=0,
                    sealed_or_unreadable=0,
                    boundary_note=msg,
                    sealed_patterns=sealed_patterns,
                )
            return {"commits_scanned": 0, "new_events": 0, "error": msg}

    rc_head, out_head, err_head = _run_git(repo_res, ["rev-parse", "HEAD"])
    if rc_head == -1:
        safe_head_err = _safe_error_msg(redactor, sealed_patterns, err_head, "Git CLI unavailable")
        if not prev:
            upsert_watermark(
                conn,
                redactor,
                source_name=wm_name,
                source_path=str(repo_res),
                last_watermark="git_unavailable",
                discovered=0,
                included=0,
                filtered_noise=0,
                sealed_or_unreadable=0,
                boundary_note=f"Git CLI unavailable ({safe_head_err}); repository not scanned.",
                sealed_patterns=sealed_patterns,
            )
        return {"commits_scanned": 0, "new_events": 0, "error": safe_head_err}

    if rc_head != 0 or not out_head.strip():
        err_low = err_head.lower()
        is_empty_repo = any(
            k in err_low for k in ("ambiguous argument 'head'", "unknown revision", "needed a single revision", "does not have any commits")
        )
        if is_empty_repo:
            if not prev or prev_sha in ("", "empty_repo", "git_unavailable", "not_a_git_repo", "git_error", "sealed_repo"):
                upsert_watermark(
                    conn,
                    redactor,
                    source_name=wm_name,
                    source_path=str(repo_res),
                    last_watermark="empty_repo",
                    discovered=0,
                    included=0,
                    filtered_noise=0,
                    sealed_or_unreadable=0,
                    boundary_note="Empty Git repository (no commits yet).",
                    sealed_patterns=sealed_patterns,
                )
                return {"commits_scanned": 0, "new_events": 0}
            return {
                "commits_scanned": 0,
                "new_events": 0,
                "error": _safe_error_msg(
                    redactor,
                    sealed_patterns,
                    f"Previously populated Git repository now has no resolvable HEAD (preserved prior rows): {err_head.strip()}",
                    "Previously populated Git repository now has no resolvable HEAD (preserved prior rows)",
                ),
            }

        is_not_repo = "not a git repository" in err_low
        status_label = "not_a_git_repo" if is_not_repo else "git_error"
        err_msg = _safe_error_msg(redactor, sealed_patterns, err_head.strip() or "git rev-parse HEAD failed", "git rev-parse HEAD failed")
        if not prev:
            upsert_watermark(
                conn,
                redactor,
                source_name=wm_name,
                source_path=str(repo_res),
                last_watermark=status_label,
                discovered=0,
                included=0,
                filtered_noise=0,
                sealed_or_unreadable=0,
                boundary_note=f"Git rev-parse failed: {err_msg}",
                sealed_patterns=sealed_patterns,
            )
        return {"commits_scanned": 0, "new_events": 0, "error": err_msg}

    head_sha = out_head.strip()
    if not force_rescan and prev and prev_sha == head_sha:
        return {"commits_scanned": 0, "new_events": 0}

    used_full_scan = force_rescan
    non_sha_markers = ("", "empty_repo", "git_unavailable", "not_a_git_repo", "git_error", "sealed_repo")
    is_incremental = not force_rescan and bool(prev_sha and prev_sha not in non_sha_markers)

    # Detect rewritten history (rebase/amend/reset): if prev_sha is not an ancestor of HEAD, do a full scan & reconcile
    if is_incremental:
        rc_anc, _o_anc, _e_anc = _run_git(repo_res, ["merge-base", "--is-ancestor", prev_sha, head_sha])
        if rc_anc != 0:
            is_incremental = False
            used_full_scan = True

    # Use NUL (%x00) as record delimiter because Git commit messages & paths can NEVER contain NUL bytes
    git_log_flags = [
        "--no-renames",
        "--diff-merges=first-parent",
        "--no-show-signature",
        "--format=%x00%H%x1f%aI%x1f%s%x1f%b%x1f",
        "--name-only",
    ]
    rev_range = f"{prev_sha}..{head_sha}" if is_incremental else head_sha
    rc_log, out_log, err_log = _run_git(repo_res, ["log", rev_range, *git_log_flags])
    if rc_log != 0 and is_incremental:
        is_incremental = False
        used_full_scan = True
        rc_log, out_log, err_log = _run_git(repo_res, ["log", head_sha, *git_log_flags])

    if rc_log != 0:
        safe_err = _safe_error_msg(redactor, sealed_patterns, err_log.strip() or "git log failed", "git log failed")
        if not prev:
            upsert_watermark(
                conn,
                redactor,
                source_name=wm_name,
                source_path=str(repo_res),
                last_watermark="git_error",
                discovered=0,
                included=0,
                filtered_noise=0,
                sealed_or_unreadable=0,
                boundary_note=f"git log failed on initial scan: {safe_err[:160]}",
                sealed_patterns=sealed_patterns,
            )
        return {"commits_scanned": 0, "new_events": 0, "error": safe_err}

    # Split strictly on NUL byte (impossible inside Git commits) and validate 40/64-hex SHA
    raw_chunks = [c for c in out_log.split("\x00") if c.strip()]
    records = [c for c in raw_chunks if _HEX_SHA_RE.match(c)]
    if raw_chunks and not records:
        return {"commits_scanned": 0, "new_events": 0, "error": "git log produced non-empty output with zero valid commit records"}
    fix_commits: list[tuple[str, str, str, str, list[str], int]] = []
    disc = inc = filt = sealed = new_events = 0
    purged_git = 0

    for rec in records:
        parts = rec.split("\x1f", 3)
        if len(parts) < 4:
            continue
        sha, iso_date, subject, rest = parts[0].strip(), parts[1].strip(), parts[2].strip(), parts[3]
        if "\x1f" in rest:
            body_raw, files_raw = rest.rsplit("\x1f", 1)
        else:
            body_raw, files_raw = rest, ""
        body = body_raw.strip()
        all_touched = sorted({f.strip() for f in files_raw.splitlines() if f.strip()})
        disc += 1
        combined = f"{subject}\n{body}"
        ev_id = stable_id("ev_git", repo_key, sha)
        if (
            matches_sealed(f"{subject}\n{rest}", str(repo_res), sealed_patterns)
            or any(matches_sealed(tf, tf, sealed_patterns) for tf in all_touched)
        ):
            purged_git += conn.execute("DELETE FROM issue_events WHERE event_id = ?", (ev_id,)).rowcount
            sealed += 1
            continue
        if subject.startswith("Merge ") and not GIT_FIX_RE.search(subject):
            filt += 1
            continue
        if not GIT_FIX_RE.search(combined):
            filt += 1
            continue
        fix_commits.append((sha, iso_date, subject, body, all_touched[:50], len(all_touched)))

    # On full scan (force_rescan or rewritten history), compute counts cleanly from current reachable fix_commits;
    # on incremental scan, combine existing DB events for this repo + new batch
    file_fix_counts: Counter[str] = Counter()
    existing_repo_events: list[tuple[str, str, list[str]]] = []
    seen_shas: set[str] = set()
    if not used_full_scan:
        for row in conn.execute(
            "SELECT event_id, root_issue_id, metadata_json FROM issue_events WHERE source_key = ?",
            (skey,),
        ).fetchall():
            try:
                meta = json.loads(row["metadata_json"] or "{}")
            except json.JSONDecodeError:
                continue
            csha = str(meta.get("commit") or "")
            tfiles = [str(x) for x in (meta.get("touched_files") or []) if not matches_sealed(str(x), str(x), sealed_patterns)]
            if csha:
                seen_shas.add(csha)
            for tf in tfiles:
                file_fix_counts[tf] += 1
            existing_repo_events.append((row["event_id"], row["root_issue_id"], tfiles))

    for sha, _iso_date, _subject, _body, touched, _total_files_cnt in fix_commits:
        if sha not in seen_shas:
            seen_shas.add(sha)
            for tf in touched:
                file_fix_counts[tf] += 1

    proj = source.get("project") or repo_res.name
    default_repo_rid = stable_id("root_git_repo", repo_key)
    default_repo_ok: bool | None = None

    def _ensure_default_repo_root() -> bool:
        nonlocal default_repo_ok
        if default_repo_ok is None:
            default_repo_ok = ensure_root_issue(
                conn,
                redactor,
                sealed_patterns,
                default_repo_rid,
                f"Git rework summary: {repo_res.name}",
                "code_bug",
                "P1",
                proj,
                "one_off_fix",
                f"Fix / revert / hotfix commits in local Git repository {repo_res.name}.",
            )
        return default_repo_ok

    hotspots_created: set[str] = set()
    for hf in sorted(f for f, c in file_fix_counts.items() if c >= 4):
        h_rid = stable_id("root_git_hotspot", repo_key, hf)
        if ensure_root_issue(
            conn,
            redactor,
            sealed_patterns,
            h_rid,
            f"High-rework hotspot file: {repo_res.name}/{hf} ({file_fix_counts[hf]} fix commits)",
            "code_bug",
            "P1",
            proj,
            "harden_guardrails",
            f"File {hf} in {repo_res.name} accumulated {file_fix_counts[hf]} fix/revert commits; consider adding targeted regression tests.",
            update_title=True,
        ):
            hotspots_created.add(hf)

    # Re-link earlier batch events deterministically (sorted hotspot filename)
    if hotspots_created and existing_repo_events:
        for ev_id_old, old_rid, old_tfiles in existing_repo_events:
            if old_rid == default_repo_rid:
                matched_hot = next((f for f in sorted(old_tfiles) if f in hotspots_created), None)
                if matched_hot:
                    conn.execute(
                        "UPDATE issue_events SET root_issue_id = ? WHERE event_id = ?",
                        (stable_id("root_git_hotspot", repo_key, matched_hot), ev_id_old),
                    )

    active_git_ids: set[str] = set()
    for sha, iso_date, subject, body, touched, total_files_cnt in fix_commits:
        ev_id = stable_id("ev_git", repo_key, sha)
        matched_hot = next((f for f in touched if f in hotspots_created), None)
        if matched_hot:
            rid = stable_id("root_git_hotspot", repo_key, matched_hot)
        elif _ensure_default_repo_root():
            rid = default_repo_rid
        else:
            purged_git += conn.execute("DELETE FROM issue_events WHERE event_id = ?", (ev_id,)).rowcount
            sealed += 1
            continue

        sev = "P0" if re.search(r"(?i)(?<![A-Za-z0-9_])(?:revert|hotfix|rollback|security|p0)(?![A-Za-z0-9_])|回滚|止血", subject) else "P1"
        status = insert_event(
            conn,
            redactor,
            sealed_patterns,
            event_id=ev_id,
            root_issue_id=rid,
            occurred_at=normalize_utc_iso(iso_date),
            source_type="git_repo",
            source_key=skey,
            source_ref=f"{repo_res.name}({rhash[:6]})@{sha[:10]}",
            project=proj,
            problem_kind=infer_problem_kind(f"{repo_res.name} {subject} {body}", "git_rework"),
            detection_channel="git_rework",
            severity=sev,
            title=f"[{repo_res.name}] {subject}",
            raw_bad_output=body if body else f"Changed files: {', '.join(touched[:12])}",
            eval_ready=0,
            metadata={
                "repo": repo_res.name,
                "repo_key": repo_key,
                "commit": sha,
                "files_count": total_files_cnt,
                "touched_files": touched,
            },
            upsert=True,
        )
        if status == "blocked_sealed":
            purged_git += conn.execute("DELETE FROM issue_events WHERE event_id = ?", (ev_id,)).rowcount
            sealed += 1
        else:
            active_git_ids.add(ev_id)
            if status == "inserted":
                new_events += 1
            inc += 1

    # Reconcile unreachable/removed commits on full scan (force_rescan, relocation, or rewritten history)
    orphans_git = 0
    if used_full_scan:
        old_git_rows = conn.execute(
            "SELECT event_id FROM issue_events WHERE source_key = ?",
            (skey,),
        ).fetchall()
        for r in old_git_rows:
            if r["event_id"] not in active_git_ids:
                purged_git += conn.execute("DELETE FROM issue_events WHERE event_id = ?", (r["event_id"],)).rowcount
        if relocated:
            own_meta = f"git_skeys:{wm_name}"
            claimed: set[str] = set()
            for row in conn.execute(
                "SELECT key FROM db_meta WHERE substr(key, 1, 10) = 'git_skeys:' AND key != ?",
                (own_meta,),
            ).fetchall():
                claimed.update(_get_git_source_keys(conn, row["key"][10:]))
            for old_sk in prev_recorded_skeys:
                if old_sk != skey and old_sk not in claimed:
                    purged_git += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (old_sk,)).rowcount
            _set_meta(conn, own_meta, json.dumps([skey], ensure_ascii=False))
    if used_full_scan or purged_git > 0:
        orphans_git = prune_orphan_non_canonical_roots(conn)

    if prev and is_incremental and not used_full_scan:
        total_disc = int(prev["discovered_count"]) + disc
        total_inc = int(prev["included_count"]) + inc
        total_filt = int(prev["filtered_noise_count"]) + filt
        total_seal = int(prev["sealed_or_unreadable_count"]) + sealed
    else:
        total_disc, total_inc, total_filt, total_seal = disc, inc, filt, sealed

    upsert_watermark(
        conn,
        redactor,
        source_name=wm_name,
        source_path=str(repo_res),
        last_watermark=head_sha,
        discovered=total_disc,
        included=total_inc,
        filtered_noise=total_filt,
        sealed_or_unreadable=total_seal,
        boundary_note=f"Local Git repository incremental scan (repo_key={repo_key}, hotspot files: {len(hotspots_created)}).",
        sealed_patterns=sealed_patterns,
    )
    return {
        "commits_scanned": disc,
        "new_events": new_events,
        "purged_events": purged_git,
        "orphan_roots_pruned": orphans_git,
    }


def _parse_review_verdict(content: str) -> str | None:
    """Parse explicit VERDICT lines (using the LAST verdict in multi-round docs).

    Returns 'BLOCK', 'REVISE_REQUIRED', or None (clean PASS / no rejection).
    Never escalates based on generic headings like 'BLOCKERS: none'.
    """
    matches = EXPLICIT_VERDICT_RE.findall(content)
    if matches:
        last_v = matches[-1].upper()
        if last_v in ("BLOCK", "FAIL", "REJECT", "REJECTED"):
            return "BLOCK"
        if last_v == "REVISE_REQUIRED":
            return "REVISE_REQUIRED"
        return None  # PASS or PASS_WITH_MINOR_FIXES
    if FALLBACK_REJECT_RE.search(content):
        return "REVISE_REQUIRED"
    return None


def _ingest_review_source(
    conn: sqlite3.Connection,
    redactor: EntityRedactor,
    sealed_patterns: list[str],
    source: dict[str, Any],
    *,
    force_rescan: bool = False,
) -> dict[str, Any]:
    wm_name = source["name"]
    raw_name = str(source.get("_raw_name") or wm_name)
    purge_raw_name = bool(source.get("_purge_raw_name", False))
    purge_aliases = [str(a) for a in (source.get("_purge_aliases") or ()) if a]
    path_exc: Exception | None = None
    try:
        root_dir = Path(source["path"]).expanduser()
    except (OSError, RuntimeError, ValueError) as exc:
        root_dir = Path(source["path"])
        path_exc = exc
    if path_exc is None and "\x00" in str(root_dir):
        path_exc = ValueError("embedded null byte in path")
    prev = get_watermark(conn, wm_name)

    # Configured-path/name/project seal always takes precedence even when the directory is offline/invalid/disabled
    if source.get("_sealed_meta") or _source_metadata_matches_sealed(
        source["path"], raw_name, str(source.get("project", "")), sealed_patterns
    ):
        purged = 0
        cand_names = {wm_name, *purge_aliases}
        if purge_raw_name:
            cand_names.add(raw_name)
        for cand_name in cand_names:
            purged += conn.execute(
                """
                DELETE FROM issue_events
                WHERE source_key IN (
                    SELECT 'review:' || source_name || ':' || file_rel_path
                    FROM scanned_files WHERE source_name = ?
                )
                """,
                (cand_name,),
            ).rowcount
            conn.execute("DELETE FROM scanned_files WHERE source_name = ?", (cand_name,))
        orphans = prune_orphan_non_canonical_roots(conn)
        upsert_watermark(
            conn,
            redactor,
            source_name=wm_name,
            source_path=str(root_dir),
            last_watermark="sealed_source",
            discovered=1,
            included=0,
            filtered_noise=0,
            sealed_or_unreadable=1,
            boundary_note="Review directory path or source metadata matched sealed_patterns; existing events purged.",
            sealed_patterns=sealed_patterns,
        )
        return {"files_scanned": 0, "new_events": 0, "updated_events": 0, "purged_events": purged, "orphan_roots_pruned": orphans}

    if path_exc is not None:
        return {
            "files_scanned": 0,
            "new_events": 0,
            "updated_events": 0,
            "error": _safe_error_msg(redactor, sealed_patterns, f"Invalid review directory path: {path_exc}", "Invalid review directory path"),
        }

    try:
        if not root_dir.exists() or not root_dir.is_dir():
            return {
                "files_scanned": 0,
                "new_events": 0,
                "updated_events": 0,
                "error": _safe_error_msg(redactor, sealed_patterns, f"Review directory unavailable: {root_dir}", "Review directory unavailable"),
            }
        root_res = root_dir.resolve()
        root_entries = os.listdir(root_res)
    except OSError as exc:
        return {
            "files_scanned": 0,
            "new_events": 0,
            "updated_events": 0,
            "error": _safe_error_msg(redactor, sealed_patterns, f"Review directory unreadable: {exc}", f"Review directory unreadable ({type(exc).__name__})"),
        }

    known_rows = conn.execute(
        "SELECT file_rel_path, file_mtime_ns, file_size, bucket, read_failed FROM scanned_files WHERE source_name = ?",
        (wm_name,),
    ).fetchall()
    known = {
        r["file_rel_path"]: (int(r["file_mtime_ns"]), int(r["file_size"]), str(r["bucket"]), int(r["read_failed"]))
        for r in known_rows
    }
    alias_names_for_guard = ({*purge_aliases} | ({raw_name} if purge_raw_name else set())) - {wm_name}
    alias_tracked_cnt = sum(
        conn.execute("SELECT COUNT(*) FROM scanned_files WHERE source_name = ?", (an,)).fetchone()[0]
        for an in alias_names_for_guard
    )
    tracked_total = len(known) + alias_tracked_cnt

    if tracked_total and _is_effectively_empty_mount(root_entries):
        return {
            "files_scanned": 0,
            "new_events": 0,
            "updated_events": 0,
            "error": _safe_error_msg(
                redactor,
                sealed_patterns,
                f"Review directory is unexpectedly empty (possible unmounted volume; preserved {tracked_total} tracked files): {root_res}",
                f"Review directory is unexpectedly empty (possible unmounted volume; preserved {tracked_total} tracked files)",
            ),
        }

    raw_files, walk_errors = _collect_source_files(root_res, antigravity_mode=False, suffix=".md")
    candidates: list[tuple[Path, str, str]] = []
    present_keys: set[str] = set()
    for p, rel_posix in raw_files:
        if any(k in p.name.lower() for k in REVIEW_NAME_KWS):
            rel_key = f"fp_{redactor.opaque_digest('relpath', rel_posix, 24)}"
            candidates.append((p, rel_posix, rel_key))
            present_keys.add(rel_key)

    if tracked_total and not present_keys and not walk_errors:
        return {
            "files_scanned": 0,
            "new_events": 0,
            "updated_events": 0,
            "error": _safe_error_msg(
                redactor,
                sealed_patterns,
                f"All tracked review files vanished simultaneously (possible unmounted volume; preserved {tracked_total} tracked files): {root_res}",
                f"All tracked review files vanished simultaneously (possible unmounted volume; preserved {tracked_total} tracked files)",
            ),
        }

    deleted_keys: set[str] = set()
    purged_events = 0
    if not walk_errors:
        deleted_keys = set(known.keys()) - present_keys
        for dkey in deleted_keys:
            skey = f"review:{wm_name}:{dkey}"
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            conn.execute("DELETE FROM scanned_files WHERE source_name = ? AND file_rel_path = ?", (wm_name, dkey))

    files_scanned = 0
    new_events = 0
    updated_events = 0
    read_errors = 0

    for p, rel_posix, rel_key in candidates:
        skey = f"review:{wm_name}:{rel_key}"
        ev_id = stable_id("ev_review", skey)
        prev_info = known.get(rel_key)
        # Path-level seal takes precedence over stat/permission errors
        if matches_sealed(rel_posix, str(p), sealed_patterns) or matches_sealed(str(root_dir), "", sealed_patterns):
            files_scanned += 1
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            try:
                st_s = p.stat()
                s_mtime, s_size = st_s.st_mtime_ns, st_s.st_size
            except OSError:
                s_mtime = prev_info[0] if prev_info is not None else 0
                s_size = prev_info[1] if prev_info is not None else 0
            upsert_scanned_file(
                conn,
                source_name=wm_name,
                file_rel_path=rel_key,
                file_mtime_ns=s_mtime,
                file_size=s_size,
                bucket="sealed_or_unreadable",
                read_failed=0,
            )
            continue
        try:
            st = p.stat()
        except FileNotFoundError:
            # Preserve rows if symlink target is unmounted or root mount dropped mid-scan
            try:
                is_link = p.is_symlink()
            except OSError:
                is_link = True
            try:
                mount_ok = (not is_link) and root_res.is_dir() and not _is_effectively_empty_mount(os.listdir(root_res))
            except OSError:
                mount_ok = False
            files_scanned += 1
            if not mount_ok:
                read_errors += 1
                keep_mtime = prev_info[0] if prev_info is not None else 0
                keep_size = prev_info[1] if prev_info is not None else 0
                keep_bucket = prev_info[2] if prev_info is not None else "sealed_or_unreadable"
                upsert_scanned_file(
                    conn,
                    source_name=wm_name,
                    file_rel_path=rel_key,
                    file_mtime_ns=keep_mtime,
                    file_size=keep_size,
                    bucket=keep_bucket,
                    read_failed=1,
                )
                continue
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            conn.execute("DELETE FROM scanned_files WHERE source_name = ? AND file_rel_path = ?", (wm_name, rel_key))
            continue
        except OSError:
            # Preserve existing review rows on transient stat/permission errors and flag for retry
            files_scanned += 1
            read_errors += 1
            keep_mtime = prev_info[0] if prev_info is not None else 0
            keep_size = prev_info[1] if prev_info is not None else 0
            keep_bucket = prev_info[2] if prev_info is not None else "sealed_or_unreadable"
            upsert_scanned_file(
                conn,
                source_name=wm_name,
                file_rel_path=rel_key,
                file_mtime_ns=keep_mtime,
                file_size=keep_size,
                bucket=keep_bucket,
                read_failed=1,
            )
            continue

        if not force_rescan and prev_info is not None:
            p_mtime_ns, p_size, _p_bucket, p_failed = prev_info
            if p_failed == 0 and p_mtime_ns == st.st_mtime_ns and p_size == st.st_size:
                continue

        files_scanned += 1

        if any(k in p.name.lower() for k in REVIEW_SKIP_KWS):
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            upsert_scanned_file(
                conn,
                source_name=wm_name,
                file_rel_path=rel_key,
                file_mtime_ns=st.st_mtime_ns,
                file_size=st.st_size,
                bucket="filtered_noise",
                read_failed=0,
            )
            continue

        try:
            content = p.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError:
            # Fail-closed: non-UTF-8 bytes could mask non-ASCII sealed patterns if lossily decoded
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            upsert_scanned_file(
                conn,
                source_name=wm_name,
                file_rel_path=rel_key,
                file_mtime_ns=st.st_mtime_ns,
                file_size=st.st_size,
                bucket="sealed_or_unreadable",
                read_failed=0,
            )
            continue
        except FileNotFoundError:
            try:
                is_link = p.is_symlink()
            except OSError:
                is_link = True
            try:
                mount_ok = (not is_link) and root_res.is_dir() and not _is_effectively_empty_mount(os.listdir(root_res))
            except OSError:
                mount_ok = False
            if not mount_ok:
                read_errors += 1
                keep_bucket = prev_info[2] if prev_info is not None else "sealed_or_unreadable"
                upsert_scanned_file(
                    conn,
                    source_name=wm_name,
                    file_rel_path=rel_key,
                    file_mtime_ns=st.st_mtime_ns,
                    file_size=st.st_size,
                    bucket=keep_bucket,
                    read_failed=1,
                )
                continue
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            conn.execute("DELETE FROM scanned_files WHERE source_name = ? AND file_rel_path = ?", (wm_name, rel_key))
            continue
        except OSError:
            # Preserve existing review rows on transient read/permission errors and flag for retry
            read_errors += 1
            keep_bucket = prev_info[2] if prev_info is not None else "sealed_or_unreadable"
            upsert_scanned_file(
                conn,
                source_name=wm_name,
                file_rel_path=rel_key,
                file_mtime_ns=st.st_mtime_ns,
                file_size=st.st_size,
                bucket=keep_bucket,
                read_failed=1,
            )
            continue

        if matches_sealed(content, str(p), sealed_patterns):
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            upsert_scanned_file(
                conn,
                source_name=wm_name,
                file_rel_path=rel_key,
                file_mtime_ns=st.st_mtime_ns,
                file_size=st.st_size,
                bucket="sealed_or_unreadable",
                read_failed=0,
            )
            continue

        verdict = _parse_review_verdict(content)
        if verdict is None:
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            upsert_scanned_file(
                conn,
                source_name=wm_name,
                file_rel_path=rel_key,
                file_mtime_ns=st.st_mtime_ns,
                file_size=st.st_size,
                bucket="filtered_noise",
                read_failed=0,
            )
            continue

        rid = "root_review_block" if verdict == "BLOCK" else "root_review_revise"
        status = insert_event(
            conn,
            redactor,
            sealed_patterns,
            event_id=ev_id,
            root_issue_id=rid,
            occurred_at=ts_to_iso(st.st_mtime),
            source_type="review_doc",
            source_key=skey,
            source_ref=rel_posix,
            project=source.get("project", "general"),
            problem_kind=infer_problem_kind(content[:1000], "review_rejection"),
            detection_channel="review_rejection",
            severity="P0" if verdict == "BLOCK" else "P1",
            title=f"[review/{verdict}] {rel_posix}",
            human_correction=content,
            eval_ready=0,
            metadata={"verdict": verdict, "file_key": rel_key},
            upsert=True,
        )
        if status == "blocked_sealed":
            purged_events += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
            bucket = "sealed_or_unreadable"
        else:
            bucket = "included"
            if status == "inserted":
                new_events += 1
            elif status == "updated":
                updated_events += 1

        upsert_scanned_file(
            conn,
            source_name=wm_name,
            file_rel_path=rel_key,
            file_mtime_ns=st.st_mtime_ns,
            file_size=st.st_size,
            bucket=bucket,
            read_failed=0,
        )

    if (
        files_scanned == 0
        and not deleted_keys
        and not walk_errors
        and read_errors == 0
        and prev
        and prev["last_watermark"] != "sealed_source"
    ):
        return {"files_scanned": 0, "new_events": 0, "updated_events": 0, "purged_events": 0}

    disc, inc, filt, sealed, max_ok_mtime = summarize_scanned_files(conn, wm_name)
    prev_wm = prev["last_watermark"] if (prev and prev["last_watermark"] != "sealed_source") else "none"
    last_wm = ts_to_iso_precise(max_ok_mtime) if max_ok_mtime > 0 else prev_wm
    upsert_watermark(
        conn,
        redactor,
        source_name=wm_name,
        source_path=str(root_res),
        last_watermark=last_wm,
        discovered=disc,
        included=inc,
        filtered_noise=filt,
        sealed_or_unreadable=sealed,
        boundary_note="Per-file tracked markdown review verdict files (explicit VERDICT line parsed; verdicts UPSERT on edit).",
        sealed_patterns=sealed_patterns,
    )
    out_res: dict[str, Any] = {
        "files_scanned": files_scanned,
        "new_events": new_events,
        "updated_events": updated_events,
        "purged_events": purged_events,
    }
    err_parts: list[str] = []
    if walk_errors:
        err_parts.append(
            _safe_error_msg(
                redactor,
                sealed_patterns,
                f"Incomplete directory traversal ({len(walk_errors)} error(s); stale-file pruning skipped): {walk_errors[0]}",
                f"Incomplete directory traversal ({len(walk_errors)} error(s); stale-file pruning skipped)",
            )
        )
    if read_errors > 0:
        err_parts.append(f"{read_errors} review file(s) unreadable; existing rows preserved")
    if err_parts:
        out_res["error"] = "; ".join(err_parts)
    return out_res


def _ingest_notes_source(
    conn: sqlite3.Connection,
    redactor: EntityRedactor,
    sealed_patterns: list[str],
    source: dict[str, Any],
) -> dict[str, Any]:
    wm_name = source["name"]
    raw_name = str(source.get("_raw_name") or wm_name)
    purge_raw_name = bool(source.get("_purge_raw_name", False))
    purge_aliases = [str(a) for a in (source.get("_purge_aliases") or ()) if a]
    skey = f"notes:{redactor.opaque_digest('notes', wm_name, 24)}"
    cand_names = {wm_name, *purge_aliases}
    if purge_raw_name:
        cand_names.add(raw_name)
    cand_skeys = {f"notes:{redactor.opaque_digest('notes', cn, 24)}" for cn in cand_names}
    path_exc: Exception | None = None
    try:
        nfile = Path(source["path"]).expanduser()
    except (OSError, RuntimeError, ValueError) as exc:
        nfile = Path(source["path"])
        path_exc = exc
    if path_exc is None and "\x00" in str(nfile):
        path_exc = ValueError("embedded null byte in path")
    existing_note_cnt = sum(
        conn.execute("SELECT COUNT(*) FROM issue_events WHERE source_key = ?", (sk,)).fetchone()[0]
        for sk in cand_skeys
    )

    # Configured-path/name/project seal always takes precedence even when the file or volume is offline/invalid/disabled
    if source.get("_sealed_meta") or _source_metadata_matches_sealed(
        source["path"], raw_name, str(source.get("project", "")), sealed_patterns
    ):
        purged = 0
        for del_sk in cand_skeys:
            purged += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (del_sk,)).rowcount
        orphans = prune_orphan_non_canonical_roots(conn)
        upsert_watermark(
            conn,
            redactor,
            source_name=wm_name,
            source_path=str(nfile),
            last_watermark="sealed_file",
            discovered=1,
            included=0,
            filtered_noise=0,
            sealed_or_unreadable=1,
            boundary_note="Notes file path or source metadata matched sealed_patterns; events purged.",
            sealed_patterns=sealed_patterns,
        )
        return {"lines_scanned": 0, "new_events": 0, "updated_events": 0, "purged_events": purged, "orphan_roots_pruned": orphans}

    if path_exc is not None:
        return {
            "lines_scanned": 0,
            "new_events": 0,
            "updated_events": 0,
            "error": _safe_error_msg(redactor, sealed_patterns, f"Invalid notes path: {path_exc}", "Invalid notes path"),
        }

    # Explicit stat() instead of exists(): catches dangling symlinks (unmounted targets) & Python 3.14 OSError semantics
    try:
        nfile.stat()
        file_exists = True
    except FileNotFoundError:
        try:
            is_link = nfile.is_symlink()
        except OSError as exc:
            return {
                "lines_scanned": 0,
                "new_events": 0,
                "updated_events": 0,
                "error": f"Notes path inaccessible (existing rows preserved): {type(exc).__name__}",
            }
        if is_link:
            return {
                "lines_scanned": 0,
                "new_events": 0,
                "updated_events": 0,
                "error": "Notes symlink target unavailable (existing rows preserved)",
            }
        file_exists = False
    except OSError as exc:
        return {
            "lines_scanned": 0,
            "new_events": 0,
            "updated_events": 0,
            "error": f"Notes path inaccessible (existing rows preserved): {type(exc).__name__}",
        }

    if not file_exists:
        try:
            nfile.parent.stat()
            parent_entries = os.listdir(nfile.parent)
            parent_exists = True
        except FileNotFoundError:
            parent_exists = False
            parent_entries = []
        except OSError as exc:
            return {
                "lines_scanned": 0,
                "new_events": 0,
                "updated_events": 0,
                "error": f"Notes directory unreadable (existing rows preserved): {type(exc).__name__}",
            }
        # If parent vanished or is an empty mountpoint while DB has existing note rows, preserve rows and report error
        if not parent_exists or (existing_note_cnt > 0 and _is_effectively_empty_mount(parent_entries)):
            return {
                "lines_scanned": 0,
                "new_events": 0,
                "updated_events": 0,
                "error": f"Notes directory unavailable or unexpectedly empty (possible unmounted volume; preserved {existing_note_cnt} events)",
            }
        purged = conn.execute("DELETE FROM issue_events WHERE source_key = ?", (skey,)).rowcount
        orphans = prune_orphan_non_canonical_roots(conn)
        upsert_watermark(
            conn,
            redactor,
            source_name=wm_name,
            source_path=str(nfile),
            last_watermark="missing",
            discovered=0,
            included=0,
            filtered_noise=0,
            sealed_or_unreadable=0,
            boundary_note="Notes file not found.",
            sealed_patterns=sealed_patterns,
        )
        return {"lines_scanned": 0, "new_events": 0, "updated_events": 0, "purged_events": purged, "orphan_roots_pruned": orphans}

    try:
        nfile_res = nfile.resolve()
    except OSError as exc:
        return {
            "lines_scanned": 0,
            "new_events": 0,
            "updated_events": 0,
            "error": f"Notes path could not be resolved (existing rows preserved): {type(exc).__name__}",
        }

    if (
        matches_sealed(nfile_res.name, str(nfile_res), sealed_patterns)
        or matches_sealed(nfile.name, str(nfile), sealed_patterns)
    ):
        purged = 0
        for del_sk in cand_skeys:
            purged += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (del_sk,)).rowcount
        orphans = prune_orphan_non_canonical_roots(conn)
        upsert_watermark(
            conn,
            redactor,
            source_name=wm_name,
            source_path=str(nfile_res),
            last_watermark="sealed_file",
            discovered=1,
            included=0,
            filtered_noise=0,
            sealed_or_unreadable=1,
            boundary_note="Notes file path matched sealed_patterns; events purged.",
            sealed_patterns=sealed_patterns,
        )
        return {"lines_scanned": 0, "new_events": 0, "updated_events": 0, "purged_events": purged, "orphan_roots_pruned": orphans}

    note_key = redactor.opaque_digest("note_path", str(nfile_res), 16)
    try:
        st = nfile_res.stat()
        lines = nfile_res.read_text(encoding="utf-8-sig").split("\n")
    except UnicodeDecodeError as exc:
        # Fail-closed: refuse lossy decode that could hide non-ASCII sealed patterns or silently wipe UTF-16 notes
        return {
            "lines_scanned": 0,
            "new_events": 0,
            "updated_events": 0,
            "error": f"Notes file is not valid UTF-8 (existing rows preserved): {type(exc).__name__}",
        }
    except OSError as exc:
        # Preserve existing rows on transient OS/permission read error
        return {
            "lines_scanned": 0,
            "new_events": 0,
            "updated_events": 0,
            "error": f"Notes file unreadable (existing rows preserved): {type(exc).__name__}",
        }

    disc = inc = filt = sealed = new_events = updated_events = 0
    seen_fps: set[str] = set()
    active_ids: set[str] = set()

    for line_no, raw_line in enumerate(lines, 1):
        st_line = raw_line.rstrip("\r").strip()
        if not st_line.startswith("- "):
            continue
        disc += 1
        if NOTE_TEMPLATE_RE.match(st_line):
            filt += 1
            continue
        if matches_sealed(st_line, str(nfile_res), sealed_patterns):
            sealed += 1
            continue
        body = st_line[2:].strip()
        if len(body) < 8:
            filt += 1
            continue
        norm_body = re.sub(r"\s+", " ", body)
        # Fingerprint redacted text with DB-keyed HMAC and deduplicate by fingerprint so counts match stored rows
        content_fp = redactor.opaque_digest("note_fp", redactor.redact(norm_body), 16)
        if content_fp in seen_fps:
            filt += 1
            continue
        seen_fps.add(content_fp)
        rid = stable_id("root_note", nfile_res.stem, note_key, content_fp)
        kind = infer_problem_kind(body, "notes_entry")
        sev = infer_severity(body, "P1")
        root_title = clean_redact(redactor, body, 90)
        root_summary = clean_redact(redactor, body, 500)
        root_ok = ensure_root_issue(
            conn,
            redactor,
            sealed_patterns,
            rid,
            root_title,
            kind,
            sev,
            source.get("project", "general"),
            "triage_needed",
            root_summary,
        )
        if not root_ok:
            sealed += 1
            continue
        ev_id = stable_id("ev_note", skey, content_fp)
        status = insert_event(
            conn,
            redactor,
            sealed_patterns,
            event_id=ev_id,
            root_issue_id=rid,
            occurred_at=ts_to_iso(st.st_mtime),
            source_type="notes",
            source_key=skey,
            source_ref=f"{nfile_res.name}#L{line_no}",
            project=source.get("project", "general"),
            problem_kind=kind,
            detection_channel="notes_entry",
            severity=sev,
            title=clean_redact(redactor, body, 100),
            human_correction=body,
            eval_ready=0,
            metadata={"line": line_no, "note_file_key": note_key, "content_fp": content_fp},
            upsert=True,
        )
        if status == "blocked_sealed":
            sealed += 1
        else:
            active_ids.add(ev_id)
            if status == "inserted":
                new_events += 1
            elif status == "updated":
                updated_events += 1
            inc += 1

    purged = 0
    old_note_rows = conn.execute(
        "SELECT event_id FROM issue_events WHERE source_key = ?",
        (skey,),
    ).fetchall()
    for r in old_note_rows:
        if r["event_id"] not in active_ids:
            purged += conn.execute("DELETE FROM issue_events WHERE event_id = ?", (r["event_id"],)).rowcount
    orphans = prune_orphan_non_canonical_roots(conn)

    upsert_watermark(
        conn,
        redactor,
        source_name=wm_name,
        source_path=str(nfile_res),
        last_watermark=ts_to_iso_precise(st.st_mtime),
        discovered=disc,
        included=inc,
        filtered_noise=filt,
        sealed_or_unreadable=sealed,
        boundary_note="Bullet-list issue notes file (content-fingerprinted deduplication).",
        sealed_patterns=sealed_patterns,
    )
    return {
        "lines_scanned": disc,
        "new_events": new_events,
        "updated_events": updated_events,
        "purged_events": purged,
        "orphan_roots_pruned": orphans,
    }


def _delete_prefixed_source_events(conn: sqlite3.Connection, sk_prefix: str, source_name: str) -> int:
    """Delete log/review issue_events for source_name via exact scanned_files join plus safe prefix fallback."""
    purged = conn.execute(
        """
        DELETE FROM issue_events
        WHERE source_key IN (
            SELECT ? || source_name || ':' || file_rel_path
            FROM scanned_files WHERE source_name = ?
        )
        """,
        (f"{sk_prefix}:", source_name),
    ).rowcount
    full_prefix = f"{sk_prefix}:{source_name}:"
    purged += conn.execute(
        "DELETE FROM issue_events WHERE substr(source_key, 1, ?) = ? AND instr(substr(source_key, ?), ':') = 0",
        (len(full_prefix), full_prefix, len(full_prefix) + 1),
    ).rowcount
    return purged


def _retire_source_alias(
    conn: sqlite3.Connection,
    redactor: EntityRedactor,
    alias_name: str,
) -> tuple[int, bool]:
    """Remove stale events, tracked files, watermark, and metadata for a retired source alias."""
    purged = 0
    for sk_prefix in ("log", "review"):
        purged += _delete_prefixed_source_events(conn, sk_prefix, alias_name)

    note_skey = f"notes:{redactor.opaque_digest('notes', alias_name, 24)}"
    purged += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (note_skey,)).rowcount

    old_git_keys = _get_git_source_keys(conn, alias_name)
    meta_del = conn.execute(
        "DELETE FROM db_meta WHERE key IN (?, ?, ?, ?)",
        (
            f"git_skeys:{alias_name}",
            f"seal_sha:{alias_name}",
            f"src_proj:{alias_name}",
            f"src_id:{alias_name}",
        ),
    ).rowcount
    if old_git_keys:
        claimed: set[str] = set()
        for row in conn.execute(
            "SELECT key FROM db_meta WHERE substr(key, 1, 10) = 'git_skeys:'"
        ).fetchall():
            claimed.update(_get_git_source_keys(conn, row["key"][10:]))
        for old_sk in old_git_keys:
            if old_sk not in claimed:
                purged += conn.execute("DELETE FROM issue_events WHERE source_key = ?", (old_sk,)).rowcount

    sf_del = conn.execute("DELETE FROM scanned_files WHERE source_name = ?", (alias_name,)).rowcount
    wm_del = conn.execute("DELETE FROM scan_watermarks WHERE source_name = ?", (alias_name,)).rowcount
    return purged, (purged > 0 or sf_del > 0 or wm_del > 0 or meta_del > 0)


def _purge_cross_kind_rows(conn: sqlite3.Connection, redactor: EntityRedactor, source_name: str, new_kind: str) -> tuple[int, bool]:
    """Purge stale rows left under source_name by a previous source of a different kind."""
    purged = 0
    removed = False
    is_log = new_kind in ("antigravity", "claude_code", "codex", "cursor", "generic_jsonl")
    if not is_log:
        rc = _delete_prefixed_source_events(conn, "log", source_name)
        purged += rc
        if rc > 0:
            removed = True
    if new_kind != "review_doc":
        rc = _delete_prefixed_source_events(conn, "review", source_name)
        purged += rc
        if rc > 0:
            removed = True
    if not is_log and new_kind != "review_doc":
        if conn.execute("DELETE FROM scanned_files WHERE source_name = ?", (source_name,)).rowcount > 0:
            removed = True
    if new_kind != "notes":
        note_skey = f"notes:{redactor.opaque_digest('notes', source_name, 24)}"
        rc = conn.execute("DELETE FROM issue_events WHERE source_key = ?", (note_skey,)).rowcount
        purged += rc
        if rc > 0:
            removed = True
    if new_kind != "git_repo":
        old_git_skeys = _get_git_source_keys(conn, source_name)
        if old_git_skeys:
            other_claimed: set[str] = set()
            for row in conn.execute(
                "SELECT key, value FROM db_meta WHERE substr(key, 1, 10) = 'git_skeys:'"
            ).fetchall():
                if row["key"] == f"git_skeys:{source_name}":
                    continue
                try:
                    arr = json.loads(row["value"])
                except json.JSONDecodeError:
                    arr = []
                if isinstance(arr, list):
                    other_claimed.update(str(x) for x in arr if isinstance(x, str) and x)
            for sk in old_git_skeys:
                if sk not in other_claimed:
                    rc = conn.execute("DELETE FROM issue_events WHERE source_key = ?", (sk,)).rowcount
                    purged += rc
                    if rc > 0:
                        removed = True
            conn.execute("DELETE FROM db_meta WHERE key = ?", (f"git_skeys:{source_name}",))
            removed = True
    if purged > 0:
        prune_orphan_non_canonical_roots(conn)
    return purged, removed


def ingest_from_manifest(db_path: Path, manifest_path: Path, schema_path: Path = DEFAULT_SCHEMA_PATH) -> dict[str, Any]:
    if not manifest_path.exists():
        raise FileNotFoundError(f"Manifest file not found: {manifest_path}")
    init_db(db_path, schema_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    if not isinstance(manifest, dict):
        raise ValueError("Manifest JSON must be an object")

    # Treat both omitted key and explicit JSON null as missing (clearing seals requires an explicit empty list [])
    has_sealed_key = manifest.get("sealed_patterns") is not None
    sealed_patterns = _validate_sealed_patterns_field(manifest.get("sealed_patterns"), str(manifest_path))
    validated_sources = _validate_manifest_sources(manifest.get("sources"), str(manifest_path))
    default_cutoff = manifest.get("watermark_cutoff")

    conn = connect_db(db_path)
    by_source: dict[str, Any] = {}
    new_total = 0
    purged_sealed = 0
    orphan_roots_pruned = 0
    try:
        need_compact = _get_meta(conn, "compact_pending") == "1"
        redactor = get_or_create_db_redactor(conn)

        # Fail-closed: if manifest omits `sealed_patterns` entirely while DB already stores non-empty seals, refuse to clear them
        prev_stored_raw = _get_meta(conn, "sealed_patterns_json")
        if prev_stored_raw:
            prev_stored_pats = _normalize_sealed_patterns(json.loads(prev_stored_raw))
            if prev_stored_pats and not has_sealed_key:
                raise ValueError(
                    f"Manifest {manifest_path} omits 'sealed_patterns' while database has {len(prev_stored_pats)} active sealed pattern(s); "
                    "add 'sealed_patterns' (or explicit [] to clear) before ingesting"
                )

        # Global sealed_patterns persistence (for verify_db) + immediate text purge when patterns change
        new_seal_sha = _sealed_patterns_digest(sealed_patterns)
        prev_global_sha = _get_meta(conn, "sealed_patterns_sha256")
        global_seal_changed = prev_global_sha is not None and prev_global_sha != new_seal_sha
        if global_seal_changed:
            purged_sealed = purge_sealed_rows(conn, sealed_patterns, redactor)
            # Invalidate every stored per-source seal digest so disabled/re-enabled sources after a seal revert always rescan
            conn.execute("UPDATE db_meta SET value = 'pending', updated_at = ? WHERE substr(key, 1, 9) = 'seal_sha:'", (now_iso(),))
            need_compact = True
        _set_meta(conn, "sealed_patterns_json", json.dumps(sealed_patterns, ensure_ascii=False))
        _set_meta(conn, "sealed_patterns_sha256", new_seal_sha)

        ensure_canonical_roots(conn, redactor)

        raw_boundaries = manifest.get("unreadable_boundaries")
        if raw_boundaries is not None and not isinstance(raw_boundaries, list):
            raise ValueError(f"Manifest {manifest_path} field 'unreadable_boundaries' must be a list")
        for boundary in raw_boundaries or []:
            if not isinstance(boundary, dict) or not boundary.get("name"):
                continue
            bname = _safe_watermark_name(f"boundary:{boundary['name']}", redactor, sealed_patterns)
            upsert_watermark(
                conn,
                redactor,
                source_name=bname,
                source_path=str(boundary.get("path", "")),
                last_watermark="unreadable_boundary",
                discovered=0,
                included=0,
                filtered_noise=0,
                sealed_or_unreadable=0,
                boundary_note=str(boundary.get("reason", "Explicit unreadable boundary")),
                sealed_patterns=sealed_patterns,
            )

        # Pre-pass over ALL sources (enabled AND disabled) to assign order- and enable-invariant names.
        # Colliding safe_names have EVERY member suffixed with its own deterministic kind:path digest,
        # so disabling or reordering sources never renames another source or wipes/duplicates its rows.
        prepped_sources: list[dict[str, Any]] = []
        safe_name_counts: Counter[str] = Counter()
        for raw_src in validated_sources:
            kind_path_sig = f"{raw_src.get('kind', '')}:{raw_src.get('path', '')}"
            own_sfx = redactor.opaque_digest("srcdup", kind_path_sig, 6)
            src_ident = redactor.opaque_digest("srcid", kind_path_sig, 16)
            raw_src_name = str(raw_src.get("name") or f"source_{own_sfx}")
            safe_name = _safe_watermark_name(raw_src_name, redactor, sealed_patterns)
            src_meta_sealed = _source_metadata_matches_sealed(
                raw_src.get("path"),
                raw_src_name,
                str(raw_src.get("project") or ""),
                sealed_patterns,
            )
            safe_name_counts[safe_name] += 1
            prepped_sources.append({
                "raw": raw_src,
                "raw_name": raw_src_name,
                "safe_name": safe_name,
                "own_sfx": own_sfx,
                "src_ident": src_ident,
                "sealed_meta": src_meta_sealed,
            })

        assigned_names: set[str] = set()
        unsealed_idents_by_safe: dict[str, set[str]] = {}
        for item in prepped_sources:
            base = item["safe_name"]
            sfx = item["own_sfx"]
            if safe_name_counts[base] > 1 or base in assigned_names:
                cand = f"{base}_{sfx}"
                n = 2
                while cand in assigned_names:
                    cand = f"{base}_{sfx}_{n}"
                    n += 1
                item["assigned_name"] = cand
            else:
                item["assigned_name"] = base
            assigned_names.add(item["assigned_name"])
            if not item["sealed_meta"]:
                unsealed_idents_by_safe.setdefault(base, set()).add(item["src_ident"])

        safe_name_incomplete: set[str] = set()
        for item in prepped_sources:
            raw_src = item["raw"]
            is_enabled = raw_src.get("enabled", True)
            raw_src_name = item["raw_name"]
            safe_name = item["safe_name"]
            own_sfx = item["own_sfx"]
            src_ident = item["src_ident"]
            src_meta_sealed = item["sealed_meta"]
            src_name = item["assigned_name"]
            # Disabled sources are skipped EXCEPT when their path/name/project matches sealed_patterns,
            # in which case they still run the handler's configured-path purge branch (never ingesting new rows).
            if not is_enabled and not src_meta_sealed:
                safe_name_incomplete.add(safe_name)
                continue

            src = dict(raw_src)
            src["_raw_name"] = raw_src_name
            src["_sealed_meta"] = src_meta_sealed
            src["name"] = src_name
            own_suffixed_aliases = {f"{raw_src_name}_{own_sfx}", f"{safe_name}_{own_sfx}"} - assigned_names
            bare_candidates = ({raw_src_name, safe_name} - assigned_names)
            bare_purge: set[str] = set()
            unsealed_siblings = unsealed_idents_by_safe.get(safe_name, set())
            for cand_alias in bare_candidates:
                owner_id = _get_meta(conn, f"src_id:{cand_alias}")
                if owner_id == src_ident or owner_id is None or owner_id not in unsealed_siblings:
                    bare_purge.add(cand_alias)
            prior_owned_aliases = {
                row["key"][len("src_id:") :]
                for row in conn.execute(
                    "SELECT key FROM db_meta WHERE substr(key, 1, 7) = 'src_id:' AND value = ?",
                    (src_ident,),
                ).fetchall()
                if row["key"][len("src_id:") :] not in assigned_names
            }
            src["_purge_raw_name"] = raw_src_name != src_name and raw_src_name in bare_purge
            src["_purge_aliases"] = sorted((own_suffixed_aliases | bare_purge | prior_owned_aliases) - {src_name})

            kind = src.get("kind")
            if not src.get("path"):
                safe_name_incomplete.add(safe_name)
                if is_enabled:
                    by_source[src_name] = {"error": "missing source path", "new_events": 0}
                continue

            # Per-source seal & project digest: force rescan if seal digest or configured project changed,
            # or if the source has prior rows without a recorded digest. Invalidate to "pending" BEFORE
            # dispatching so a partial error followed by a revert can never skip the required rescan.
            src_seal_key = f"seal_sha:{src_name}"
            src_proj_key = f"src_proj:{src_name}"
            cur_proj = str(src.get("project") or "")
            prev_src_sha = _get_meta(conn, src_seal_key)
            prev_src_proj = _get_meta(conn, src_proj_key)
            prev_src_id = _get_meta(conn, f"src_id:{src_name}")
            has_prior_rows = (
                get_watermark(conn, src_name) is not None
                or conn.execute("SELECT 1 FROM scanned_files WHERE source_name = ? LIMIT 1", (src_name,)).fetchone() is not None
            )
            proj_changed = prev_src_proj is not None and prev_src_proj != cur_proj
            ident_changed = prev_src_id is not None and prev_src_id != src_ident
            src_force_rescan = (
                (prev_src_sha is not None and prev_src_sha != new_seal_sha)
                or (prev_src_sha is None and (global_seal_changed or has_prior_rows))
                or proj_changed
                or ident_changed
            )
            if src_force_rescan:
                _set_meta(conn, src_seal_key, "pending")

            if kind in ("antigravity", "claude_code", "codex", "cursor", "generic_jsonl"):
                res = _ingest_log_source(conn, redactor, sealed_patterns, src, default_cutoff, force_rescan=src_force_rescan)
            elif kind == "git_repo":
                res = _ingest_git_source(conn, redactor, sealed_patterns, src, force_rescan=src_force_rescan)
            elif kind == "review_doc":
                res = _ingest_review_source(conn, redactor, sealed_patterns, src, force_rescan=src_force_rescan)
            elif kind == "notes":
                res = _ingest_notes_source(conn, redactor, sealed_patterns, src)
            else:
                res = {"error": f"Unknown source kind: {kind!r}", "new_events": 0}

            if "error" not in res:
                _set_meta(conn, src_seal_key, new_seal_sha)
                _set_meta(conn, src_proj_key, cur_proj)
                _set_meta(conn, f"src_id:{src_name}", src_ident)
                if src_force_rescan:
                    need_compact = True
                if ident_changed:
                    ck_purged, ck_removed = _purge_cross_kind_rows(conn, redactor, src_name, str(kind))
                    if ck_purged > 0:
                        res["purged_events"] = int(res.get("purged_events", 0)) + ck_purged
                    if ck_removed:
                        need_compact = True
                # Retire stale rows/watermarks left under previous aliases of this source (collision upgrade/downgrade or rename)
                retired_now: set[str] = set(own_suffixed_aliases) | prior_owned_aliases
                for cand_alias in bare_candidates:
                    owner_id = _get_meta(conn, f"src_id:{cand_alias}")
                    if owner_id == src_ident or (src_meta_sealed and cand_alias in bare_purge):
                        retired_now.add(cand_alias)
                for old_alias in sorted(retired_now):
                    ret_purged, ret_removed = _retire_source_alias(conn, redactor, old_alias)
                    if ret_purged > 0:
                        res["purged_events"] = int(res.get("purged_events", 0)) + ret_purged
                    if ret_removed:
                        need_compact = True
            else:
                safe_name_incomplete.add(safe_name)
            if int(res.get("purged_events", 0)) > 0:
                need_compact = True
            src_orphans = int(res.get("orphan_roots_pruned", 0))
            if src_orphans > 0:
                orphan_roots_pruned += src_orphans
                need_compact = True

            by_source[src_name] = res
            new_total += int(res.get("new_events", 0))

        # Legacy DB fallback: retire unowned (pre-src_id) bare aliases only when every colliding sibling succeeded
        legacy_retired: set[str] = set()
        for item in prepped_sources:
            if item["safe_name"] in safe_name_incomplete:
                continue
            for cand_alias in ({item["raw_name"], item["safe_name"]} - assigned_names):
                if cand_alias in legacy_retired:
                    continue
                if _get_meta(conn, f"src_id:{cand_alias}") is None:
                    legacy_retired.add(cand_alias)
                    _ret_purged, ret_removed = _retire_source_alias(conn, redactor, cand_alias)
                    if ret_removed:
                        need_compact = True

        # Final post-ingest seal sweep + orphan root cleanup in same transaction
        if sealed_patterns:
            extra_purged = purge_sealed_rows(conn, sealed_patterns, redactor)
            if extra_purged > 0:
                purged_sealed += extra_purged
                need_compact = True
        extra_orphans = prune_orphan_non_canonical_roots(conn)
        if extra_orphans > 0:
            orphan_roots_pruned += extra_orphans
            need_compact = True
        refresh_root_aggregates(conn)
        if need_compact:
            _set_meta(conn, "compact_pending", "1")
        conn.commit()
        if need_compact:
            _compact_after_purge(conn)
            _set_meta(conn, "compact_pending", "0")
            conn.commit()
        totals = {
            "total_events": conn.execute("SELECT COUNT(*) FROM issue_events").fetchone()[0],
            "active_root_issues": conn.execute("SELECT COUNT(*) FROM root_issues WHERE occurrence_count > 0").fetchone()[0],
            "eval_ready_events": conn.execute("SELECT COUNT(*) FROM issue_events WHERE eval_ready = 1").fetchone()[0],
        }
    finally:
        conn.close()

    had_errors = any(isinstance(r, dict) and "error" in r for r in by_source.values())
    return {
        "had_errors": had_errors,
        "new_events_total": new_total,
        "purged_sealed_events": purged_sealed,
        "orphan_roots_pruned": orphan_roots_pruned,
        "by_source": by_source,
        "db_totals": totals,
    }


# ---------------------------------------------------------------------------
# Query, Stats, Export-Eval, Verify
# ---------------------------------------------------------------------------
def run_query(
    db_path: Path,
    q: str = "",
    kind: str = "",
    source: str = "",
    project: str = "",
    eval_ready: bool = False,
    limit: int = 20,
) -> list[dict[str, Any]]:
    safe_limit = max(1, min(int(limit), MAX_QUERY_LIMIT))
    conn = connect_db(db_path, must_exist=True)
    try:
        where: list[str] = []
        params: list[Any] = []
        if kind:
            where.append("e.problem_kind = ?")
            params.append(kind)
        if source:
            where.append("e.source_type = ?")
            params.append(source)
        if project:
            where.append("e.project = ?")
            params.append(project)
        if eval_ready:
            where.append("e.eval_ready = 1")

        if q:
            merged: dict[str, dict[str, Any]] = {}
            # Union FTS5 token matches with LIKE substring matches so CJK and partial tokens are never missed
            if _has_fts5_table(conn) and not CJK_RE.search(q):
                fts_q = '"' + q.replace('"', '""') + '"'
                sql = """
                    SELECT e.event_id, e.occurred_at, e.source_type, e.project,
                           e.problem_kind, e.detection_channel, e.severity, e.title,
                           e.eval_ready, e.root_issue_id, e.source_ref
                    FROM issue_events_fts f
                    JOIN issue_events e ON e.id = f.rowid
                    WHERE issue_events_fts MATCH ?
                """
                if where:
                    sql += " AND " + " AND ".join(where)
                sql += " ORDER BY e.occurred_at DESC, e.event_id DESC LIMIT ?"
                try:
                    for r in conn.execute(sql, [fts_q, *params, safe_limit]).fetchall():
                        merged[r["event_id"]] = dict(r)
                except sqlite3.OperationalError:
                    pass

            pat = f"%{escape_like(q)}%"
            sql2 = """
                SELECT e.event_id, e.occurred_at, e.source_type, e.project,
                       e.problem_kind, e.detection_channel, e.severity, e.title,
                       e.eval_ready, e.root_issue_id, e.source_ref
                FROM issue_events e
                WHERE (e.title LIKE ? ESCAPE '\\' OR e.project LIKE ? ESCAPE '\\'
                       OR e.source_ref LIKE ? ESCAPE '\\'
                       OR e.raw_input_redacted LIKE ? ESCAPE '\\'
                       OR e.raw_bad_output_redacted LIKE ? ESCAPE '\\'
                       OR e.human_correction_redacted LIKE ? ESCAPE '\\')
            """
            if where:
                sql2 += " AND " + " AND ".join(where)
            sql2 += " ORDER BY e.occurred_at DESC, e.event_id DESC LIMIT ?"
            for r in conn.execute(sql2, [pat, pat, pat, pat, pat, pat, *params, safe_limit]).fetchall():
                merged.setdefault(r["event_id"], dict(r))

            out = sorted(
                merged.values(),
                key=lambda r: (r["occurred_at"], r["event_id"]),
                reverse=True,
            )
            return out[:safe_limit]
        else:
            sql = """
                SELECT e.event_id, e.occurred_at, e.source_type, e.project,
                       e.problem_kind, e.detection_channel, e.severity, e.title,
                       e.eval_ready, e.root_issue_id, e.source_ref
                FROM issue_events e
            """
            if where:
                sql += " WHERE " + " AND ".join(where)
            sql += " ORDER BY e.occurred_at DESC, e.event_id DESC LIMIT ?"
            rows = conn.execute(sql, [*params, safe_limit]).fetchall()
            return [dict(r) for r in rows]
    finally:
        conn.close()


def run_stats(db_path: Path) -> dict[str, Any]:
    conn = connect_db(db_path, must_exist=True)
    try:
        return {
            "total_events": conn.execute("SELECT COUNT(*) FROM issue_events").fetchone()[0],
            "active_root_issues": conn.execute("SELECT COUNT(*) FROM root_issues WHERE occurrence_count > 0").fetchone()[0],
            "eval_ready_events": conn.execute("SELECT COUNT(*) FROM issue_events WHERE eval_ready = 1").fetchone()[0],
            "by_source": {r[0]: r[1] for r in conn.execute("SELECT source_type, COUNT(*) FROM issue_events GROUP BY source_type ORDER BY COUNT(*) DESC")},
            "by_kind": {r[0]: r[1] for r in conn.execute("SELECT problem_kind, COUNT(*) FROM issue_events GROUP BY problem_kind ORDER BY COUNT(*) DESC")},
            "by_channel": {r[0]: r[1] for r in conn.execute("SELECT detection_channel, COUNT(*) FROM issue_events GROUP BY detection_channel ORDER BY COUNT(*) DESC")},
            "top_roots": [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT root_issue_id, title, category, severity, solution_track, occurrence_count
                    FROM root_issues
                    WHERE occurrence_count > 0
                    ORDER BY occurrence_count DESC, severity ASC
                    LIMIT 15
                    """
                )
            ],
            "watermarks": [dict(r) for r in conn.execute("SELECT * FROM scan_watermarks ORDER BY source_name")],
        }
    finally:
        conn.close()


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _corr_is_short(corr: str) -> bool:
    c = _norm_ws(corr)
    if not c:
        return True
    min_len = 8 if CJK_RE.search(c) else 16
    return len(c) < min_len


def _corr_leaks_into_case(corr: str, blind_fields: tuple[str, ...]) -> bool:
    c = _norm_ws(corr)
    if not c:
        return False
    c_low = c.casefold()
    if _corr_is_short(c):
        # For short corrections, still block exact full-string or case-insensitive phrase overlap >= 6 chars
        if len(c) >= 6:
            return any(c_low in _norm_ws(field).casefold() for field in blind_fields)
        return False
    return any(c_low in _norm_ws(field).casefold() for field in blind_fields)


def export_eval_pack(
    db_path: Path,
    out_dir: Path,
    limit: int = 20,
    kind: str = "",
    project: str = "",
    *,
    anonymize_project: bool = True,
    sealed_patterns: list[str] | None = None,
) -> dict[str, Any]:
    capped_limit = max(1, min(int(limit), MAX_EVAL_EXPORT))
    conn = connect_db(db_path, must_exist=True)
    clean_blind: list[dict[str, Any]] = []
    clean_key: list[dict[str, Any]] = []
    seen_sessions: set[str] = set()
    skipped_spoiler_overlap = 0
    skipped_safety_filter = 0
    unchecked_short_corrections = 0
    stored_sealed: list[str] = []
    try:
        redactor = get_or_create_db_redactor(conn)
        stored_raw = _get_meta(conn, "sealed_patterns_json")
        stored_pats = _normalize_sealed_patterns(json.loads(stored_raw)) if stored_raw else []
        extra_pats = _normalize_sealed_patterns(sealed_patterns) if sealed_patterns is not None else []
        stored_sealed = _normalize_sealed_patterns([*stored_pats, *extra_pats])

        where = [
            "eval_ready = 1",
            "raw_input_redacted != ''",
            "raw_bad_output_redacted != ''",
            "human_correction_redacted != ''",
        ]
        params: list[Any] = []
        if kind:
            where.append("problem_kind = ?")
            params.append(kind)
        if project:
            where.append("project = ?")
            params.append(project)
        sql = f"""
            SELECT event_id, root_issue_id, occurred_at, source_type, source_ref,
                   project, problem_kind, severity, title,
                   raw_input_redacted, raw_bad_output_redacted, human_correction_redacted
            FROM issue_events
            WHERE {' AND '.join(where)}
            ORDER BY occurred_at DESC, event_id DESC
        """
        cur = conn.execute(sql, params)
        for r in cur:
            if len(clean_blind) >= capped_limit:
                break
            session_key = (r["source_ref"] or "").split("#", 1)[0]
            if session_key and session_key in seen_sessions:
                continue

            raw_in = r["raw_input_redacted"]
            raw_bad = r["raw_bad_output_redacted"]
            corr = r["human_correction_redacted"]

            # Self-case spoiler check (whitespace-normalized, CJK-aware)
            if _corr_leaks_into_case(corr, (raw_in, raw_bad)):
                skipped_spoiler_overlap += 1
                continue

            # Cross-case spoiler check BEFORE committing toward capped_limit (only against selected cases)
            cross_hit = any(
                _corr_leaks_into_case(corr, (bc["raw_input_redacted"], bc["raw_bad_output_redacted"]))
                or _corr_leaks_into_case(ak["human_correction_redacted"], (raw_in, raw_bad))
                for bc, ak in zip(clean_blind, clean_key)
            )
            if cross_hit:
                skipped_spoiler_overlap += 1
                continue

            # Final fail-closed leak & sealed safety check covering EVERY exported field on both sides
            safety_fields = (
                r["event_id"] or "",
                r["occurred_at"] or "",
                raw_in,
                raw_bad,
                corr,
                r["title"] or "",
                r["source_ref"] or "",
                r["project"] or "",
                r["root_issue_id"] or "",
                r["problem_kind"] or "",
                r["source_type"] or "",
                r["severity"] or "",
            )
            if (
                any(matches_sealed(x, "", stored_sealed) for x in safety_fields)
                or any(scan_for_leaks(x) for x in safety_fields)
            ):
                skipped_safety_filter += 1
                continue

            if len(_norm_ws(corr)) < 6:
                unchecked_short_corrections += 1

            if session_key:
                seen_sessions.add(session_key)

            opaque_id = redactor.tag_value("CASE", r["event_id"]).strip("[]").lower()
            proj_blind = redactor.tag_value("PROJECT", r["project"]) if (anonymize_project and r["project"] != "general") else r["project"]

            bc_item = {
                "case_id": opaque_id,
                "project": proj_blind,
                "occurred_at": r["occurred_at"],
                "raw_input_redacted": raw_in,
                "raw_bad_output_redacted": raw_bad,
            }
            leaked_keys = BLIND_FORBIDDEN_KEYS.intersection(bc_item.keys())
            if leaked_keys:
                raise RuntimeError(f"Post-hoc label(s) {sorted(leaked_keys)} leaked into blind_cases.json")

            clean_blind.append(bc_item)
            clean_key.append(
                {
                    "case_id": opaque_id,
                    "event_id": r["event_id"],
                    "project": r["project"],
                    "root_issue_id": r["root_issue_id"],
                    "problem_kind": r["problem_kind"],
                    "severity": r["severity"],
                    "source_type": r["source_type"],
                    "source_ref": r["source_ref"],
                    "title": r["title"],
                    "human_correction_redacted": corr,
                }
            )
    finally:
        conn.close()

    if (
        _json_obj_has_leaks(clean_blind)
        or _json_obj_matches_sealed(clean_blind, stored_sealed)
        or _json_obj_has_leaks(clean_key)
        or _json_obj_matches_sealed(clean_key, stored_sealed)
    ):
        raise RuntimeError("Export aborted: built-in leak or sealed pattern detected in export payload")

    blind_json = json.dumps(clean_blind, ensure_ascii=False, indent=2)
    key_json = json.dumps(clean_key, ensure_ascii=False, indent=2)

    out_dir.mkdir(parents=True, exist_ok=True)
    blind_path = out_dir / "blind_cases.json"
    key_path = out_dir / "answer_key.json"
    manifest_path = out_dir / "manifest.json"
    _atomic_write_text(blind_path, blind_json + "\n")
    _atomic_write_text(key_path, key_json + "\n")

    spoiler_msg = (
        "PASS (post-hoc labels & human corrections stripped; substring overlap checked; copy only blind_cases.json to a clean isolated dir before replay)"
        if unchecked_short_corrections == 0
        else f"PASS_WITH_SHORT_CORRECTIONS ({unchecked_short_corrections} very short <6-char corrections unchecked for substring overlap; copy only blind_cases.json to a clean isolated dir before replay)"
    )
    # Note: post-hoc export filters (--kind / --project) are intentionally omitted from manifest.json
    # so they cannot spoil blind replay if manifest.json sits beside blind_cases.json.
    manifest = {
        "exported_at": now_iso(),
        "case_count": len(clean_blind),
        "limit_cap": MAX_EVAL_EXPORT,
        "anonymize_project": anonymize_project,
        "skipped_spoiler_overlap": skipped_spoiler_overlap,
        "skipped_safety_filter": skipped_safety_filter,
        "unchecked_short_corrections": unchecked_short_corrections,
        "spoiler_check": spoiler_msg,
        "blind_cases_sha256": hashlib.sha256(blind_path.read_bytes()).hexdigest(),
        "answer_key_sha256": hashlib.sha256(key_path.read_bytes()).hexdigest(),
    }
    _atomic_write_text(manifest_path, json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    return manifest


def verify_db(db_path: Path, sealed_patterns: list[str] | None = None) -> dict[str, Any]:
    conn = connect_db(db_path, must_exist=True)
    failures: list[str] = []
    try:
        # Union persisted sealed_patterns with any caller-supplied manifest patterns so an empty manifest never weakens verify
        stored_raw = _get_meta(conn, "sealed_patterns_json")
        stored_pats = _normalize_sealed_patterns(json.loads(stored_raw)) if stored_raw else []
        extra_pats = _normalize_sealed_patterns(sealed_patterns) if sealed_patterns is not None else []
        pats = _normalize_sealed_patterns([*stored_pats, *extra_pats])

        ic = conn.execute("PRAGMA integrity_check;").fetchone()[0]
        if ic != "ok":
            failures.append(f"integrity_check failed: {ic}")
        fk_rows = conn.execute("PRAGMA foreign_key_check;").fetchall()
        if fk_rows:
            failures.append(f"foreign_key_check failed: {len(fk_rows)} violations")

        wm_rows = conn.execute("SELECT * FROM scan_watermarks").fetchall()
        has_scanned_files = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'scanned_files'"
        ).fetchone() is not None

        sealed_hits = 0
        leak_hits: list[str] = []

        wm_names: set[str] = set()
        for w in wm_rows:
            wm_names.add(w["source_name"])
            wm_ref = f"wm_{path_hash(str(w['source_name']), 8)}"
            total = int(w["discovered_count"])
            inc_c = int(w["included_count"])
            filt_c = int(w["filtered_noise_count"])
            seal_c = int(w["sealed_or_unreadable_count"])
            parts = inc_c + filt_c + seal_c
            if total < 0 or inc_c < 0 or filt_c < 0 or seal_c < 0 or total != parts or int(w["conservation_ok"]) != 1:
                failures.append(f"watermark conservation failed for {wm_ref}: {total} != {parts}")
            for col in ("source_name", "source_path", "last_watermark", "boundary_note"):
                val = w[col] or ""
                if matches_sealed(val, "", pats):
                    sealed_hits += 1
                leaks = scan_for_leaks(val)
                if leaks:
                    leak_hits.append(f"scan_watermarks.{wm_ref}.{col}:{leaks}")

            is_file_tracked = "Per-file tracked" in (w["boundary_note"] or "")
            if is_file_tracked and not has_scanned_files:
                failures.append(f"missing scanned_files table for per-file tracked watermark {wm_ref}")
            elif has_scanned_files:
                sf_rows = conn.execute(
                    "SELECT file_rel_path, bucket FROM scanned_files WHERE source_name = ?",
                    (w["source_name"],),
                ).fetchall()
                if sf_rows or (is_file_tracked and total > 0):
                    sf_inc = sum(1 for r in sf_rows if r["bucket"] == "included")
                    sf_filt = sum(1 for r in sf_rows if r["bucket"] == "filtered_noise")
                    sf_seal = sum(1 for r in sf_rows if r["bucket"] == "sealed_or_unreadable")
                    if (len(sf_rows), sf_inc, sf_filt, sf_seal) != (total, inc_c, filt_c, seal_c):
                        failures.append(
                            f"watermark/scanned_files mismatch for {wm_ref}: "
                            f"wm={(total, inc_c, filt_c, seal_c)} != sf={(len(sf_rows), sf_inc, sf_filt, sf_seal)}"
                        )

        if has_scanned_files:
            orphan_sf_refs: set[str] = set()
            for r in conn.execute("SELECT source_name, file_rel_path FROM scanned_files"):
                sname = r["source_name"] or ""
                sref = f"sf_{path_hash(sname, 8)}"
                frel = r["file_rel_path"] or ""
                if sname not in wm_names:
                    orphan_sf_refs.add(sref)
                if matches_sealed(sname, "", pats) or matches_sealed(frel, frel, pats):
                    sealed_hits += 1
                s_leaks = scan_for_leaks(sname)
                f_leaks = scan_for_leaks(frel)
                if s_leaks:
                    leak_hits.append(f"scanned_files.{sref}.source_name:{s_leaks}")
                if f_leaks:
                    leak_hits.append(f"scanned_files.{sref}.file_rel_path:{f_leaks}")
            if orphan_sf_refs:
                failures.append(f"orphan scanned_files rows without scan_watermarks entry ({len(orphan_sf_refs)} source(s)): {sorted(orphan_sf_refs)[:5]}")

        for row in conn.execute("SELECT root_issue_id, project, title, summary FROM root_issues"):
            canon_defaults = CANONICAL_ROOT_DEFAULTS.get(row["root_issue_id"])
            for col in ("project", "title", "summary"):
                val = row[col] or ""
                is_builtin_default = canon_defaults is not None and val == canon_defaults.get(col)
                if not is_builtin_default and matches_sealed(val, "", pats):
                    sealed_hits += 1
                leaks = scan_for_leaks(val)
                if leaks:
                    leak_hits.append(f"root_issues.{row['root_issue_id']}.{col}:{leaks}")

        for row in conn.execute(
            """
            SELECT event_id, root_issue_id, problem_kind, source_type, severity,
                   project, source_key, source_ref, title, raw_input_redacted,
                   raw_bad_output_redacted, human_correction_redacted, metadata_json
            FROM issue_events
            """
        ):
            for col in (
                "root_issue_id", "problem_kind", "source_type", "severity",
                "project", "source_key", "source_ref", "title", "raw_input_redacted",
                "raw_bad_output_redacted", "human_correction_redacted",
            ):
                val = row[col] or ""
                if matches_sealed(val, "", pats):
                    sealed_hits += 1
                leaks = scan_for_leaks(val)
                if leaks:
                    leak_hits.append(f"issue_events.{row['event_id']}.{col}:{leaks}")
            meta_raw = row["metadata_json"] or "{}"
            try:
                meta_parsed = json.loads(meta_raw)
            except json.JSONDecodeError:
                if matches_sealed(meta_raw, "", pats):
                    sealed_hits += 1
                mleaks = scan_for_leaks(meta_raw)
                if mleaks:
                    leak_hits.append(f"issue_events.{row['event_id']}.metadata_json:{mleaks}")
            else:
                if _json_obj_matches_sealed(meta_parsed, pats):
                    sealed_hits += 1
                mleaks = _scan_json_obj_leaks(meta_parsed)
                if mleaks:
                    leak_hits.append(f"issue_events.{row['event_id']}.metadata_json:{mleaks}")

        if sealed_hits > 0:
            failures.append(f"Sealed pattern hits detected in DB: {sealed_hits}")
        if leak_hits:
            failures.append(f"Built-in pattern PII/secret leaks detected ({len(leak_hits)}): {leak_hits[:5]}")

        drift = conn.execute(
            """
            SELECT r.root_issue_id, r.occurrence_count, COUNT(e.event_id) AS actual
            FROM root_issues r
            LEFT JOIN issue_events e ON e.root_issue_id = r.root_issue_id
            GROUP BY r.root_issue_id
            HAVING r.occurrence_count != actual
            """
        ).fetchall()
        if drift:
            failures.append(f"root_issues.occurrence_count drift on {len(drift)} rows")

        ev_cnt = conn.execute("SELECT COUNT(*) FROM issue_events").fetchone()[0]
        fts_available = _has_fts5_table(conn)
        fts_integrity = "unavailable"
        if fts_available:
            try:
                conn.execute("INSERT INTO issue_events_fts(issue_events_fts, rank) VALUES('integrity-check', 1)")
                fts_integrity = "ok"
            except sqlite3.OperationalError as exc:
                if "readonly" in str(exc).lower():
                    fts_integrity = "skipped_readonly"
                else:
                    fts_integrity = f"error: {exc}"
                    failures.append(f"FTS5 integrity-check failed: {exc}")
            except sqlite3.DatabaseError as exc:
                fts_integrity = f"error: {exc}"
                failures.append(f"FTS5 integrity-check failed: {exc}")

        return {
            "PASS": len(failures) == 0,
            "integrity_check": ic,
            "watermarks_checked": len(wm_rows),
            "events_checked": ev_cnt,
            "fts_available": fts_available,
            "fts_integrity": fts_integrity,
            "sealed_patterns_checked": len(pats),
            "sealed_hits": sealed_hits,
            "leak_hits_count": len(leak_hits),
            "failures": failures,
        }
    finally:
        conn.close()


def _merge_existing_manifest(manifest: dict[str, Any], existing_path: Path) -> dict[str, Any]:
    """Fail-closed merge of sealed_patterns, watermark_cutoff, and ALL per-source overrides from an existing manifest.

    Matches sources by normalized path first (fallback to name) and preserves unmatched old entries
    so re-running `discover` without an optional flag or while a volume is unmounted never drops opt-outs.
    """
    try:
        raw = existing_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise RuntimeError(
            f"Refusing to overwrite unreadable existing manifest {existing_path} ({exc}); fix permissions or pass --reset-manifest"
        ) from exc
    try:
        old_m = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Refusing to overwrite corrupt JSON manifest {existing_path} ({exc}); fix the file or pass --reset-manifest"
        ) from exc
    if not isinstance(old_m, dict):
        raise ValueError(
            f"Refusing to overwrite non-object manifest {existing_path}; fix the file or pass --reset-manifest"
        )
    if "sealed_patterns" in old_m and old_m["sealed_patterns"] is not None:
        old_sealed = _validate_sealed_patterns_field(old_m["sealed_patterns"], str(existing_path))
        if old_sealed:
            manifest["sealed_patterns"] = old_sealed
    if old_m.get("watermark_cutoff") is not None:
        manifest["watermark_cutoff"] = old_m["watermark_cutoff"]

    old_sources = _validate_manifest_sources(old_m.get("sources"), str(existing_path))
    if old_sources:
        def _norm_source_path(raw_path: Any) -> str:
            if not isinstance(raw_path, str) or not raw_path:
                return ""
            try:
                return str(Path(raw_path).expanduser().resolve())
            except (OSError, RuntimeError):
                return raw_path

        by_name: dict[str, list[dict[str, Any]]] = {}
        by_path: dict[str, list[dict[str, Any]]] = {}
        for item in old_sources:
            if isinstance(item.get("name"), str) and item["name"]:
                by_name.setdefault(item["name"], []).append(item)
            norm_p = _norm_source_path(item.get("path"))
            if norm_p:
                by_path.setdefault(norm_p, []).append(item)

        matched_ids: set[int] = set()
        new_sources = manifest.setdefault("sources", [])
        for src in new_sources:
            if not isinstance(src, dict):
                continue
            prev_src: dict[str, Any] | None = None
            norm_p = _norm_source_path(src.get("path"))
            path_cands = by_path.get(norm_p, []) if norm_p else []
            src_name = str(src.get("name") or "")
            if path_cands:
                # Prefer exact (path + name) match first, then (path + kind), then unique path match;
                # fail closed (enabled=False) on ambiguous multi-entry path collisions if any candidate is disabled.
                prev_src = next((c for c in path_cands if c.get("name") == src_name), None)
                if prev_src is None and src.get("kind"):
                    kind_cands = [c for c in path_cands if c.get("kind") == src.get("kind")]
                    if len(kind_cands) == 1:
                        prev_src = kind_cands[0]
                if prev_src is None and len(path_cands) == 1:
                    prev_src = path_cands[0]
                if prev_src is None and len(path_cands) > 1:
                    if any(c.get("enabled") is False for c in path_cands):
                        src["enabled"] = False
            if prev_src is None and not path_cands and src_name:
                name_cands = by_name.get(src_name, [])
                if len(name_cands) == 1:
                    cand = name_cands[0]
                    cand_p = _norm_source_path(cand.get("path"))
                    if not cand_p or cand_p == norm_p:
                        prev_src = cand
                    elif cand.get("enabled") is False:
                        # Different path with same name: inherit opt-out fail-closed WITHOUT discarding old entry
                        src["enabled"] = False
                elif len(name_cands) > 1 and any(c.get("enabled") is False for c in name_cands):
                    src["enabled"] = False

            if prev_src is not None:
                matched_ids.add(id(prev_src))
                if "enabled" in prev_src:
                    src["enabled"] = prev_src["enabled"]
                if isinstance(prev_src.get("project"), str) and prev_src["project"].strip():
                    src["project"] = prev_src["project"].strip()

        # Carry over unmatched previous entries so unmounted volumes or omitted flags never lose opt-outs
        for item in old_sources:
            if id(item) not in matched_ids:
                new_sources.append(dict(item))
    return manifest


def _parse_extra_log_arg(spec: str) -> tuple[str, Path]:
    if ":" in spec:
        kind, raw_path = spec.split(":", 1)
        if kind in ("antigravity", "claude_code", "codex", "cursor", "generic_jsonl"):
            return kind, Path(raw_path)
    return "generic_jsonl", Path(spec)


def _configure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def main(argv: list[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Local history issue miner CLI (zero dependencies)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_disc = sub.add_parser("discover", help="Step 0: dynamically discover local AI logs & Git repos")
    p_disc.add_argument("--workspace", type=Path, action="append", default=[], help="Workspace directory to scan for Git repos")
    p_disc.add_argument("--extra-log-dir", action="append", default=[], help="Optional extra log dir as KIND:PATH or PATH (default kind=generic_jsonl)")
    p_disc.add_argument("--review-dir", type=Path, action="append", default=[], help="Optional directory containing markdown review verdicts")
    p_disc.add_argument("--notes-file", type=Path, action="append", default=[], help="Optional markdown bullet-list issue notes file")
    p_disc.add_argument("--out", type=Path, default=Path("sources.json"), help="Output manifest JSON path")
    p_disc.add_argument(
        "--reset-manifest",
        action="store_true",
        help="Discard existing --out manifest overrides (resets sealed_patterns, watermark_cutoff, all enabled/project overrides, and carried-over sources)",
    )

    p_init = sub.add_parser("init", help="Initialize SQLite database")
    p_init.add_argument("--db", type=Path, default=Path("issues.db"))

    p_ing = sub.add_parser("ingest", help="Incrementally ingest enabled sources from manifest")
    p_ing.add_argument("--manifest", type=Path, required=True)
    p_ing.add_argument("--db", type=Path, default=Path("issues.db"))

    p_q = sub.add_parser("query", help="Search issue events")
    p_q.add_argument("--db", type=Path, default=Path("issues.db"))
    p_q.add_argument("--q", default="")
    p_q.add_argument("--kind", default="")
    p_q.add_argument("--source", default="")
    p_q.add_argument("--project", default="")
    p_q.add_argument("--eval-ready", action="store_true")
    p_q.add_argument("--limit", type=int, default=20)
    p_q.add_argument("--json", action="store_true")

    p_s = sub.add_parser("stats", help="Show DB overview")
    p_s.add_argument("--db", type=Path, default=Path("issues.db"))
    p_s.add_argument("--json", action="store_true")

    p_e = sub.add_parser("export-eval", help="Export spoiler-free honest-eval pack (clamped to <= 30 cases)")
    p_e.add_argument("--db", type=Path, default=Path("issues.db"))
    p_e.add_argument("--out", type=Path, required=True)
    p_e.add_argument("--limit", type=int, default=20, help="Max cases to export (automatically clamped to 1..30)")
    p_e.add_argument("--kind", default="")
    p_e.add_argument("--project", default="")
    p_e.add_argument("--manifest", type=Path, default=None, help="Optional manifest whose sealed_patterns are unioned with DB-stored patterns")
    p_e.add_argument("--no-anonymize-project", action="store_true", help="Keep raw project names in blind_cases.json instead of keyed [PROJECT_xxx] tags")

    p_v = sub.add_parser("verify", help="Verify DB integrity, conservation, seal & leak checks")
    p_v.add_argument("--db", type=Path, default=Path("issues.db"))
    p_v.add_argument("--manifest", type=Path, default=None, help="Optional manifest whose sealed_patterns are unioned with DB-stored patterns")

    args = parser.parse_args(argv)

    try:
        if args.cmd == "discover":
            manifest = discover_sources(
                workspaces=args.workspace or [Path.cwd()],
                extra_log_dirs=[_parse_extra_log_arg(x) for x in args.extra_log_dir],
                review_dirs=args.review_dir,
                notes_files=args.notes_file,
            )
            # Fail-closed preserve sealed_patterns, watermark_cutoff, and source enabled/project overrides
            # Use os.path.lexists so a dangling symlink manifest is NOT silently overwritten without its seals
            if os.path.lexists(args.out) and not args.reset_manifest:
                manifest = _merge_existing_manifest(manifest, args.out)
            _atomic_write_text(args.out, json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
            stdout_manifest = dict(manifest)
            sealed_cnt = len(manifest.get("sealed_patterns") or [])
            if sealed_cnt > 0:
                stdout_manifest["sealed_patterns"] = f"<{sealed_cnt} pattern(s) preserved in {args.out}; omitted from stdout>"
            print(json.dumps(stdout_manifest, ensure_ascii=False, indent=2))
            return 0

        if args.cmd == "init":
            init_db(args.db)
            print(json.dumps({"ok": True, "db": str(args.db)}, ensure_ascii=False))
            return 0

        if args.cmd == "ingest":
            res = ingest_from_manifest(args.db, args.manifest)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 1 if res.get("had_errors") else 0

        if args.cmd == "query":
            rows = run_query(args.db, q=args.q, kind=args.kind, source=args.source, project=args.project, eval_ready=args.eval_ready, limit=args.limit)
            if args.json:
                print(json.dumps(rows, ensure_ascii=False, indent=2))
            else:
                print(f"Found {len(rows)} events:")
                for r in rows:
                    flag = " [EVAL]" if r["eval_ready"] else ""
                    print(f"- [{r['severity']}][{r['source_type']}][{r['problem_kind']}]{flag} {r['title']} ({r['occurred_at'][:10]})")
            return 0

        if args.cmd == "stats":
            st = run_stats(args.db)
            print(json.dumps(st, ensure_ascii=False, indent=2))
            return 0

        if args.cmd == "export-eval":
            extra_sealed: list[str] | None = None
            if args.manifest is not None:
                if not args.manifest.exists():
                    raise FileNotFoundError(f"Manifest file not found: {args.manifest}")
                m_obj = json.loads(args.manifest.read_text(encoding="utf-8-sig"))
                if not isinstance(m_obj, dict):
                    raise ValueError("Manifest JSON must be an object")
                extra_sealed = _validate_sealed_patterns_field(m_obj.get("sealed_patterns"), str(args.manifest))
            manifest = export_eval_pack(
                args.db,
                args.out,
                limit=args.limit,
                kind=args.kind,
                project=args.project,
                anonymize_project=not args.no_anonymize_project,
                sealed_patterns=extra_sealed,
            )
            print(json.dumps(manifest, ensure_ascii=False, indent=2))
            return 0

        if args.cmd == "verify":
            sealed_pats: list[str] | None = None
            if args.manifest is not None:
                if not args.manifest.exists():
                    print(json.dumps({"PASS": False, "error": f"Manifest file not found: {args.manifest}"}, ensure_ascii=False))
                    return 1
                m_obj = json.loads(args.manifest.read_text(encoding="utf-8-sig"))
                if not isinstance(m_obj, dict):
                    print(json.dumps({"PASS": False, "error": "Manifest JSON must be an object"}, ensure_ascii=False))
                    return 1
                sealed_pats = _validate_sealed_patterns_field(m_obj.get("sealed_patterns"), str(args.manifest))
            rep = verify_db(args.db, sealed_patterns=sealed_pats)
            print(json.dumps(rep, ensure_ascii=False, indent=2))
            return 0 if rep["PASS"] else 1
    except (FileNotFoundError, ValueError, TypeError, OSError, RuntimeError, json.JSONDecodeError, sqlite3.Error) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
