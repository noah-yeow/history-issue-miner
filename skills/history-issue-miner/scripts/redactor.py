#!/usr/bin/env python3
"""Entity-preserving PII/secret redactor and user-configurable sealed-pattern guard.

Zero external dependencies (Python 3 stdlib only).
Guarantees:
1. Hard-blocks any path or text matching user-configured `sealed_patterns` (fail-closed,
   Unicode Cf-stripped, NFKC-normalized, case-insensitive literal substring match).
2. Preserves entity distinction using keyed HMAC-SHA256 tags (`[EMAIL_A1B2C3D4E5]`)
   with collision detection, preventing dictionary/brute-force reversal of exported tags
   while keeping the same entity consistent within a database.
3. Scrubs home-directory usernames across macOS (including /System/Volumes/Data and
   /Volumes/*), Linux (/home, /var/home, /export/home), WSL (/mnt/c/Users and
   \\\\wsl$\\<distro>\\home), Git Bash, Windows (including escaped backslashes and
   spaces), and Claude Code dash-encoded project paths.
4. Provides a post-redaction leak verifier (`scan_for_leaks`) covering all built-in
   secret & PII patterns for `miner_db.py verify`.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Iterable

MIN_SECRET_KEY_BYTES = 16

PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    r"(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|[\s\S]*)"
)
# Only executed when "-----END " is present in text; bounded non-backtracking scan supporting both
# real newlines (\r?\n) and JSON-escaped literal \n / \\n sequences.
_PEM_END_MARKER_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]{1,1024}[ \t]{0,4}$")
_PEM_INLINE_B64_RE = re.compile(r"[A-Za-z0-9+/=]{16,1024}[ \t]{0,4}$")
_PEM_LINE_PREFIX_RE = re.compile(
    r"^(?:[ \t]{0,16}(?:\d{1,6}[ \t]*(?:[:|\t→\-]|\\t)[ \t]{0,4}|[+\->|]{1,4}[ \t]{0,8})|[ \t]{1,24})"
)
_PGP_CHECKSUM_RE = re.compile(r"^=[A-Za-z0-9+/]{4}$")
# Linear O(n) URI userinfo password scanner (no regex backtracking on repeated scheme tokens).
# Supports raw '/' and '@' inside passwords and arbitrarily long passwords without ReDoS.
_URI_SCHEME_CHAR_RE = re.compile(r"[A-Za-z0-9+.\-]")
_URI_STOP_CHARS = frozenset(" \t\r\n`\"'<>⏎")
# Raw and JSON-escaped ANSI CSI escape sequences (e.g. \x1b[32m, \u001b[0m, \x1b[1;31m)
_ANSI_CSI_RE = re.compile(r"(?:\x1b|\\u001[bB]|\\x1[bB]|\\033)\[[0-?]*[ -/]*[@-~]")
# Shared ASCII left-boundary allowing JSON-escaped \n/\r/\t, \uXXXX, and URL %XX escapes before a secret/path
_LB = r"(?:(?<![A-Za-z0-9_])|(?<=\\[nrt])|(?<=\\u[0-9A-Fa-f]{4})|(?<=%[0-9A-Fa-f]{2}))"
_LB_DASH = r"(?:(?<![A-Za-z0-9_\-])|(?<=\\[nrt])|(?<=\\u[0-9A-Fa-f]{4})|(?<=%[0-9A-Fa-f]{2}))"

JWT_RE = re.compile(
    _LB_DASH + r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}(?![A-Za-z0-9_\-])"
)
# Use explicit ASCII word boundaries (+ JSON \n/\r/\t escapes) instead of \b
# so secrets adjacent to CJK characters or escaped newlines are always redacted and caught by verify.
PROVIDER_SECRET_RES: list[tuple[str, re.Pattern[str], str]] = [
    ("API_KEY", re.compile(_LB_DASH + r"sk-(?:proj-|ant-[A-Za-z0-9\-]+-|live-|test-)?[A-Za-z0-9_\-]{16,}(?![A-Za-z0-9_\-])"), "[SCRUBBED_API_KEY]"),
    ("STRIPE_KEY", re.compile(_LB + r"(?:(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,})(?![A-Za-z0-9_])"), "[SCRUBBED_STRIPE_KEY]"),
    ("GH_TOKEN", re.compile(_LB + r"(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_])"), "[SCRUBBED_GH_TOKEN]"),
    ("GITLAB_TOKEN", re.compile(_LB + r"glpat-[A-Za-z0-9_\-]{20,}(?![A-Za-z0-9_\-])"), "[SCRUBBED_GITLAB_TOKEN]"),
    ("HF_TOKEN", re.compile(_LB + r"hf_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])"), "[SCRUBBED_HF_TOKEN]"),
    ("NPM_TOKEN", re.compile(_LB + r"npm_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])"), "[SCRUBBED_NPM_TOKEN]"),
    ("PYPI_TOKEN", re.compile(_LB + r"pypi-[A-Za-z0-9_\-]{20,}(?![A-Za-z0-9_\-])"), "[SCRUBBED_PYPI_TOKEN]"),
    ("CLOUD_KEY", re.compile(_LB + r"LTAI[A-Za-z0-9]{12,24}(?![A-Za-z0-9_])"), "[SCRUBBED_CLOUD_KEY]"),
    ("SLACK_TOKEN", re.compile(_LB + r"(?:xox[baprsdce]-[A-Za-z0-9_\-]{16,}|xapp-\d-[A-Za-z0-9_\-]{16,})(?![A-Za-z0-9_\-])"), "[SCRUBBED_SLACK_TOKEN]"),
    ("SENDGRID_KEY", re.compile(_LB + r"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{20,}(?![A-Za-z0-9_\-])"), "[SCRUBBED_SENDGRID_KEY]"),
    ("GOOGLE_KEY", re.compile(_LB + r"(?:AIza[0-9A-Za-z_\-]{30,}|ya29\.[0-9A-Za-z_\-]{20,}|GOCSPX-[0-9A-Za-z_\-]{20,})(?![A-Za-z0-9_\-])"), "[SCRUBBED_GOOGLE_KEY]"),
    ("AWS_KEY", re.compile(_LB + r"(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9_])"), "[SCRUBBED_AWS_ACCESS_KEY]"),
]

# Authorization header: supports HTTP headers, JSON/dict subscripts (headers["Authorization"] = ...),
# PHP/Ruby fat-arrows (`=>`), function calls (setRequestHeader("Authorization", ...)), string prefixes (f"..."),
# backticks, parameterized schemes (Token, OAuth, Digest, AWS4-HMAC-SHA256), single-token schemes, and raw tokens.
_AUTH_PREFIX_PAT = (
    r"(" + _LB
    + r"""(?:HTTP_)?Authorization(?:\\{0,4}["'`](?:[ \t]{0,2}\])?)?[ \t]{0,16}(?:=>|[:=,])[ \t]{0,16}"""
    + r"""(?:[A-Za-z]{1,2}(?=["'`]))?(?:\\{0,4}["'`])?)"""
)
AUTH_MULTI_HEADER_RE = re.compile(
    r"(?i)" + _AUTH_PREFIX_PAT
    + r"""([A-Za-z][A-Za-z0-9_\-]{1,24}[ \t]{1,4})"""
    + r"""([A-Za-z0-9_.\-]+=(?:\\{1,4}"(?:\\[^"\r\n]|[^"\\\r\n])*\\{1,4}"|"(?:\\.|[^"\\\r\n])*"|'[^'\r\n]*'|[^\s,"'`\\]+)"""
    + r"""(?:[ \t]{0,4},[ \t]{0,4}[A-Za-z0-9_.\-]+=(?:\\{1,4}"(?:\\[^"\r\n]|[^"\\\r\n])*\\{1,4}"|"(?:\\.|[^"\\\r\n])*"|'[^'\r\n]*'|[^\s,"'`\\]+))*)"""
)
AUTH_HEADER_RE = re.compile(
    r"(?i)" + _AUTH_PREFIX_PAT
    + r"""([A-Za-z][A-Za-z0-9_\-]{1,24}[ \t]{1,4})?"""
    + r"""([^\s"'`\\,;]{6,})"""
)
# Cookie / Set-Cookie header: linear scan (no ReDoS). Supports HTTP headers, JSON/dict subscripts
# (headers["Cookie"] = ...), setter calls (setHeader("Set-Cookie", ...)), PHP/Ruby `=>`, mixed quotes,
# JSON-escaped strings, unterminated truncated quotes, and Node/HTTP header arrays (`"set-cookie": [...]`).
_COOKIE_PREFIX_PAT = (
    r"(" + _LB
    + r"""(?:HTTP_)?(?:Set-)?Cookie(?:\\{0,4}["'`](?:[ \t]{0,2}\])?)?[ \t]{0,16}(?:=>|[:=,])[ \t]{0,16})"""
)
_COOKIE_ARRAY_START_RE = re.compile(r"(?i)" + _COOKIE_PREFIX_PAT + r"\[")
COOKIE_QUOTED_RE = re.compile(
    r"(?i)" + _COOKIE_PREFIX_PAT
    + r"""(?P<prefix>[A-Za-z]{1,2}(?=["'`]))?"""
    + r"""(?:"""
    + r"""(?P<edq_esc>\\{1,4})"(?P<edq>(?:(?!(?<!\\)(?P=edq_esc)")[^\r\n])+)(?<!\\)(?P=edq_esc)" """
    + r"""|"(?P<dq>(?:\\.|[^"\\\r\n])+)" """
    + r"""|(?P<esq_esc>\\{1,4})'(?P<esq>(?:(?!(?<!\\)(?P=esq_esc)')[^\r\n])+)(?<!\\)(?P=esq_esc)' """
    + r"""|'(?P<sq>(?:\\.|[^'\\\r\n])+)' """
    + r"""|`(?P<bt>[^`\r\n]+)` """
    + r"""|(?P<unterm_q>\\{0,4}["'`])(?P<unterm>[^\r\n]+)"""
    + r""")""",
    re.VERBOSE,
)
COOKIE_RAW_HEADER_RE = re.compile(
    r"(?i)(" + _LB + r"""(?:HTTP_)?(?:Set-)?Cookie[ \t]{0,4}:[ \t]{0,4})(?![\"'`\\\[])([^\r\n]+)"""
)
BEARER_RE = re.compile(r"(?i)(" + _LB + r"Bearer[ \t]{1,4})([A-Za-z0-9\._\-+/=~]{16,})")

# Strict explicit type grammar for typed assignments across Python/TS/Swift/Kotlin/Rust
# (supports Optional/Union/Final/Annotated, nullable T?, known scalar types, Rust references,
# and arbitrary qualified/custom types ONLY when followed by `=` and a quoted/wrapped literal).
# Never allows arbitrary unknown identifiers before bare `=` so YAML values containing `=`
# cannot be misread as a type annotation.
_QUOTED_RHS_LA = (
    r"(?=(?:(?:new|await)[ \t]+)?(?:[A-Za-z]{1,2}(?=[\"'])"
    r"|[A-Za-z_][A-Za-z0-9_.]{0,48}\([ \t]{0,4}(?:[A-Za-z]{1,2}(?=[\"']))?\\{0,4}[\"'`]"
    r"|\\{0,4}[\"'`]))"
)
_TYPE_ANNOT_PAT = (
    r":[ \t]{0,16}"
    r"(?:"
    r"(?:"
    r"&(?:'[A-Za-z_][A-Za-z0-9_]{0,16}[ \t]+)?"
    r"(?:mut[ \t]+)?(?:str|String|\[u8\]|[A-Za-z_][A-Za-z0-9_<>:]{1,32})"
    r"|(?:Optional|Union|Final|Annotated|ClassVar|Sequence|Mapping|List|Dict|Tuple|Set|Option|Result|Box|Arc|Cow)\[[A-Za-z0-9_.,| \"'\t\[\]]{1,48}\]"
    r"|(?:str|string|String|bytes|Bytes|SecretStr|SecretBytes|Secret|Password|Token|Any|object|Object|NSString|CharSequence|Buffer|unknown)(?:\?|[ \t]{0,2}\|[ \t]{0,2}(?:None|null|undefined))?"
    r"|[A-Za-z_][A-Za-z0-9_.]{1,32}(?:\?|[ \t]{0,2}\|[ \t]{0,2}(?:None|null|undefined))"
    r")"
    r"(?:[ \t]{1,64}=|=[ \t]{0,64}" + _QUOTED_RHS_LA + r")"
    + r"|[A-Za-z_][A-Za-z0-9_.]{1,48}(?:\[[A-Za-z0-9_.,| \"'\t\[\]]{1,48}\])?[ \t]{0,64}=[ \t]{0,64}" + _QUOTED_RHS_LA
    + r")"
)

_SECRET_KEY_IDENT_PAT = (
    r"""[A-Za-z0-9_\-]{0,64}(?:password|passwd|passphrase|credentials|pwd|secret|token|api[_-]?key|apikey|secret[_-]?key|access[_-]?key|private[_-]?key|account[_-]?key)(?:[0-9]{0,2}(?:[_-][A-Za-z0-9]{1,24}){0,3})"""
    r"""|(?-i:[A-Za-z0-9_\-]{0,48}[a-z0-9]Pass)(?:[0-9]{0,2}(?:[_-][A-Za-z0-9]{1,24}){0,2})"""
    r"""|(?:[A-Za-z0-9_\-]{0,48}[_-])?(?:session[_-]?(?:id|token|key)?|pass)(?:[0-9]{0,2}(?:[_-][A-Za-z0-9]{1,24}){0,2})"""
    r"""|[A-Za-z0-9_\-]{0,48}(?:密码|口令|密钥|令牌)"""
)

_KV_KEY_CORE = (
    r"""(?:--?[A-Za-z0-9_\-]{0,32})?(?:""" + _SECRET_KEY_IDENT_PAT + r""")"""
    r"""(?:\\{0,4}["'](?:[ \t]{0,2}\])?)?"""
)

# Multi-word unquoted passphrases / app passwords extending to EOL or literal \n (bounded lazy run prevents ReDoS).
# Allows interior apostrophes (e.g. "don't stop believing") when the value does not start with a quote.
PASSPHRASE_BARE_RE = re.compile(
    r"(?i)" + _LB_DASH + r"""(?!(?<=\\)[nrt])"""
    r"""(?P<key>(?:--?[A-Za-z0-9_\-]{0,32})?[A-Za-z0-9_\-]{0,64}(?:passphrase|app[ _-]?password)(?:[0-9]{0,2}(?:[_-][A-Za-z0-9]{1,24}){0,2})(?:\\{0,4}["'](?:[ \t]{0,2}\])?)?)"""
    r"""(?P<op>[ \t]{0,64}(?:""" + _TYPE_ANNOT_PAT + r"""|:=|=|:|：)[ \t]{0,64})"""
    r"""(?![\"'`\\\[\({])(?P<val>[^\r\n\"`\\]{1,256}?[ \t]+(?:(?!\\[nrt])[^\r\n\"`\\])+)"""
)
# Google-style 4x4 app passwords after any password/secret key (four 4-letter groups)
APP_PASSWORD_4X4_RE = re.compile(
    r"(?i)" + _LB_DASH + r"""(?!(?<=\\)[nrt])"""
    r"""(?P<key>""" + _KV_KEY_CORE + r""")"""
    r"""(?P<op>[ \t]{0,64}(?:""" + _TYPE_ANNOT_PAT + r"""|:=|=|:|：)[ \t]{0,64})"""
    r"""(?P<val>[A-Za-z]{4}(?:[ \t]+[A-Za-z]{4}){3})(?![A-Za-z0-9_])"""
)

# Key-value secrets: NO leading optional backslash/quote group (eliminates O(n^2) ReDoS on long backslash runs).
# Supports JSON \n/\r/\t left boundaries, subscript assignments (env["DB_PASSWORD"] = ...),
# column-aligned assignments (up to 64 spaces around operators), arbitrary-length and unterminated
# triple-quoted & JSON-escaped triple-quoted strings in strict O(n) time,
# Python/JS string prefixes (b"...", r"...", f"...") and wrapper calls (`SecretBytes(b"...")`, `new SecretKeySpec("...")`),
# typed assignments (including qualified/custom types before quoted literals), CLI flags, suffixed keys,
# camelCase passphrase/pwd, Chinese keys + full-width colon, nested JSON-escaped quotes, short complete quotes
# (0-3 chars preserved without over-redacting), unterminated quotes, and bare values with leading/interior escapes.
KV_SECRET_RE = re.compile(
    r"(?i)" + _LB_DASH + r"""(?!(?<=\\)[nrt])"""
    r"""(?P<key>""" + _KV_KEY_CORE + r""")"""
    r"""(?P<op>[ \t]{0,64}(?:""" + _TYPE_ANNOT_PAT + r"""|===|==|:=|=>|=|:|：)[ \t]{0,64})"""
    r"""(?P<prefix>(?:(?:new|await)[ \t]+)?(?:[A-Za-z]{1,2}(?=["'])|[A-Za-z_][A-Za-z0-9_.]{0,48}\([ \t]{0,4}(?:[A-Za-z]{1,2}(?=["']))?(?=\\{0,4}["'`])))?"""
    r"""(?:"""
    r"""(?P<etdq_esc>\\{1,4})"(?P=etdq_esc)"(?P=etdq_esc)"(?P<etdq>[\s\S]*?(?:(?P=etdq_esc)"(?P=etdq_esc)"(?P=etdq_esc)"|\Z))"""
    r"""|(?P<etsq_esc>\\{1,4})'(?P=etsq_esc)'(?P=etsq_esc)'(?P<etsq>[\s\S]*?(?:(?P=etsq_esc)'(?P=etsq_esc)'(?P=etsq_esc)'|\Z))"""
    r"""|\"\"\"(?P<tdq>[\s\S]*?(?:\"\"\"|\Z))"""
    r"""|'''(?P<tsq>[\s\S]*?(?:'''|\Z))"""
    r"""|(?P<edq_esc>\\{1,4})"(?!(?P=edq_esc)"(?P=edq_esc)")(?P<edq>(?:(?!(?<!\\)(?P=edq_esc)")[^\r\n]){0,})(?<!\\)(?P=edq_esc)" """
    r"""|(?!\"\"\")"(?P<dq>(?:\\.|[^"\\\r\n]){0,})" """
    r"""|(?P<esq_esc>\\{1,4})'(?!(?P=esq_esc)'(?P=esq_esc)')(?P<esq>(?:(?!(?<!\\)(?P=esq_esc)')[^\r\n]){0,})(?<!\\)(?P=esq_esc)' """
    r"""|(?!''')'(?P<sq>(?:\\.|[^'\\\r\n]){0,})' """
    r"""|`(?P<bt>[^`\r\n]{0,})` """
    r"""|(?P<unterm_q>\\{0,4}["'`])(?P<unterm>[^\r\n]{4,})"""
    r"""|(?P<bare>(?:\\(?![nrt"'`\\])|[^\s"'`\\])(?:\\(?![nrt"'])|[^\s\\]){3,})"""
    r""")""",
    re.VERBOSE,
)

# YAML block scalar secret header (folded/literal block scalars scanned linearly by indentation)
_YAML_BLOCK_SECRET_HEAD_RE = re.compile(
    r"(?im)^(?P<indent>[ \t]{0,32})(?P<dash>-[ \t]+)?(?P<key>" + _KV_KEY_CORE + r")"
    r"[ \t]{0,16}[:：][ \t]{0,8}(?P<style>[|>](?:[+-]?\d?|\d[+-])(?:[ \t]+#[^\r\n]*)?)[ \t]*(?P<nl>\r?\n)"
)

# Percent-encoded KV secrets (URL-encoded key/operator/value payloads)
_PCT_WS = r"(?:[ \t]|%20|%09){0,16}"
PCT_KV_SECRET_RE = re.compile(
    r"(?i)" + _LB_DASH + r"""(?!(?<=\\)[nrt])"""
    r"""(?P<key>""" + _KV_KEY_CORE + r""")"""
    r"""(?P<op>(?:%22|%27)?""" + _PCT_WS + r"""(?:%3A|%3D|=|:)""" + _PCT_WS + r""")"""
    r"""(?:"""
    r"""(?P<pq>%22|%27)(?P<pval>(?:(?!(?P=pq))[^\s"'`&]){4,})(?P=pq)"""
    r"""|(?P<pbare>(?:[^\s"'`&%;,)\]}<>]|%(?!22|27|26|3B|2C|20|0A|0D|09|7D|5D|29)[0-9A-Fa-f]{2}){4,})"""
    r""")""",
    re.VERBOSE,
)

# Shared named-group quoted literal pattern (>=4 chars) for fallback expressions, short CLI flags, and comma pairs.
_QUOTED_SECRET_VAL_PAT = (
    r"""(?:"""
    r"""(?P<edq_esc>\\{1,4})"(?P<edq>(?:(?!(?<!\\)(?P=edq_esc)")[^\r\n]){4,})(?<!\\)(?P=edq_esc)" """
    r"""|"(?P<dq>(?:\\.|[^"\\\r\n]){4,})" """
    r"""|(?P<esq_esc>\\{1,4})'(?P<esq>(?:(?!(?<!\\)(?P=esq_esc)')[^\r\n]){4,})(?<!\\)(?P=esq_esc)' """
    r"""|'(?P<sq>(?:\\.|[^'\\\r\n]){4,})' """
    r"""|`(?P<bt>[^`\r\n]{4,})` """
    r""")"""
)

# Short credential flags in common CLI commands (scanned per logical command in strict O(n) time;
# supports multi-line `\` continuations, multi-line quotes, JSON-escaped quotes/newlines,
# domain users (`CORP\user:pass`), bundled `-su`, attached `-uuser:pass`, HTTPie `-a`/`--auth`,
# multiple credential flags, and case-sensitive `-p` for sshpass/mysql/mariadb so `-P3306` is ignored).
_SHORT_CLI_CMD_RE = re.compile(
    r"(?i)" + _LB_DASH + r"""(?!(?<=\\)[nrt])(?P<cmd>curl|wget|https?(?!://)|sshpass|mysqldump|mysqladmin|mysql|mariadb-dump|mariadb|redis-cli)\b"""
)
_SHORT_CLI_VAL_PAT = (
    _QUOTED_SECRET_VAL_PAT[:-1]
    + r"""|(?P<bare>(?:\\(?![\"'nrt])|[^\s"'`\\]){4,})"""
    + r""")"""
)
_SHORT_CLI_USERPASS_PAT = (
    r"""(?:"""
    r"""(?P<epq_esc>\\{1,4})"(?P<epq_u>[^:"\r\n/]{0,64}:(?!//))(?P<epq_v>(?:(?!(?<!\\)(?P=epq_esc)")[^\r\n]){4,})(?<!\\)(?P=epq_esc)" """
    r"""|"(?P<q1>[^:"\r\n/]{0,64}:(?!//))(?P<qv1>(?:\\.|[^"\\\r\n]){4,})" """
    r"""|(?P<eps_esc>\\{1,4})'(?P<eps_u>[^:'\r\n/]{0,64}:(?!//))(?P<eps_v>(?:(?!(?<!\\)(?P=eps_esc)')[^\r\n]){4,})(?<!\\)(?P=eps_esc)' """
    r"""|'(?P<q2>[^:'\r\n/]{0,64}:(?!//))(?P<qv2>(?:\\.|[^'\\\r\n]){4,})' """
    r"""|(?P<bu>[^:\s"'`/]{0,64}:(?!//))""" + _SHORT_CLI_VAL_PAT
    + r""")"""
)
_SHORT_CLI_CURL_FLAG_RE = re.compile(
    _LB_DASH + r"""(?P<lead>(?:-[A-Za-z]{0,6}[uU][ \t]*|--(?:proxy-)?user(?:[ \t]+|=)))"""
    + _SHORT_CLI_USERPASS_PAT,
    re.VERBOSE,
)
_SHORT_CLI_HTTP_FLAG_RE = re.compile(
    _LB_DASH + r"""(?P<lead>(?:-[A-Za-z]{0,6}[aAuU][ \t]*|--(?:auth|proxy-user|user)(?:[ \t]+|=)))"""
    + _SHORT_CLI_USERPASS_PAT,
    re.VERBOSE,
)
_SHORT_CLI_SSHPASS_FLAG_RE = re.compile(
    _LB_DASH + r"""(?P<lead>-p[ \t]*)""" + _SHORT_CLI_VAL_PAT,
    re.VERBOSE,
)
_SHORT_CLI_MYSQL_FLAG_RE = re.compile(
    _LB_DASH + r"""(?P<lead>-p)""" + _SHORT_CLI_VAL_PAT,
    re.VERBOSE,
)
_SHORT_CLI_REDIS_FLAG_RE = re.compile(
    _LB_DASH + r"""(?P<lead>-a[ \t]+)""" + _SHORT_CLI_VAL_PAT,
    re.VERBOSE,
)

# Secret assignment header + per-RHS linear fallback patterns (handles env lookup defaults,
# `||` / `??` / `?:` / `or` / ternaries with real or JSON-escaped newlines, and arbitrarily chained fallbacks).
_FB_WS = r"(?:[ \t\r\n]|\\[nrt])"
_KV_FALLBACK_HEAD_RE = re.compile(
    r"(?i)" + _LB_DASH + r"""(?!(?<=\\)[nrt])""" + _KV_KEY_CORE
    + r"""[ \t]{0,64}(?:""" + _TYPE_ANNOT_PAT + r"""|:=|(?<![=!<>])=(?!=)|:|：)[ \t]{0,64}"""
)
_FALLBACK_CALL_ARG_RE = re.compile(
    r"""(?i)(?P<lead>[A-Za-z_][A-Za-z0-9_.]{0,48}\([^()]{1,65536},""" + _FB_WS + r"""{0,32}(?:(?:default|value)[ \t]{0,4}=[ \t]{0,4})?(?:[A-Za-z]{1,2}(?=["']))?)"""
    + _QUOTED_SECRET_VAL_PAT,
    re.VERBOSE,
)
_FALLBACK_OP_VAL_RE = re.compile(
    r"""(?i)(?P<lead>(?:(?:\|\||\?\?|\?:)""" + _FB_WS + r"""{0,32}|(?<![A-Za-z0-9_])(?:or|else)""" + _FB_WS + r"""{1,32}|(?<![A-Za-z0-9_\?])\?""" + _FB_WS + r"""{1,32})(?:(?:new|await)[ \t]+)?(?:[A-Za-z_][A-Za-z0-9_.]{0,48}\([ \t]{0,4})?(?:[A-Za-z]{1,2}(?=["']))?)"""
    + _QUOTED_SECRET_VAL_PAT,
    re.VERBOSE,
)
_FALLBACK_TERNARY_COLON_RE = re.compile(
    r"""(?i)(?P<lead>\?[^?:\r\n{}]{1,256}:""" + _FB_WS + r"""{0,32}(?:(?:new|await)[ \t]+)?(?:[A-Za-z_][A-Za-z0-9_.]{0,48}\([ \t]{0,4})?(?:[A-Za-z]{1,2}(?=["']))?)"""
    + _QUOTED_SECRET_VAL_PAT,
    re.VERBOSE,
)
_FALLBACK_LINE_CONT_END_RE = re.compile(r"(?i)(?:\|\||\?\?|\?:|(?<![A-Za-z0-9_\?])\?|(?<![A-Za-z0-9_])(?:or|else))[ \t]*$")
_FALLBACK_LINE_CONT_START_RE = re.compile(r"(?i)(?:\|\||\?\?|\?:|\?(?=[ \t\r\n\"'`(]|\\[nrt])|(?:or|else)(?=[ \t\r\n\"'`(]|\\[nrt]))")

# Comma-delimited secret pairs: restricted to quoted CLI `--flag` array items
# (e.g. argv list with quoted flag and literal) and first arguments of function calls
# (e.g. env/config setter calls) so plain column lists are not redacted.
_CLI_FLAG_NAME_PAT = (
    r"""--(?:[A-Za-z0-9]{1,24}[_-]){0,3}(?:password|passwd|passphrase|secret|token|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|private[_-]?key|db[_-]?pass|db[_-]?pwd|pwd|pass)"""
)
CLI_COMMA_FLAG_SECRET_RE = re.compile(
    r"""(?i)(?P<lead>(?:\\{0,4}["'`])""" + _CLI_FLAG_NAME_PAT
    + r"""(?:\\{0,4}["'`])[ \t]{0,8},[ \t]{0,8}(?:[A-Za-z]{1,2}(?=["']))?)"""
    + _QUOTED_SECRET_VAL_PAT,
    re.VERBOSE,
)
CALL_ARG_SECRET_RE = re.compile(
    r"""(?i)(?P<lead>(?<![A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_.]{0,48}\([ \t]{0,8}(?:\\{0,4}["'`])(?:""" + _SECRET_KEY_IDENT_PAT
    + r""")(?:\\{0,4}["'`])[ \t]{0,8},[ \t]{0,16}(?:(?:default|value)[ \t]{0,4}=[ \t]{0,4})?(?:[A-Za-z]{1,2}(?=["']))?)"""
    + _QUOTED_SECRET_VAL_PAT,
    re.VERBOSE,
)

# CLI space-separated flag secrets (supports prefixed flags, JSON-escaped quotes, unterminated quotes,
# and shell-escaped bare passwords containing leading/interior backslashes like `\$` or `\!`)
CLI_SPACE_SECRET_RE = re.compile(
    r"(?i)" + _LB_DASH + r"(" + _CLI_FLAG_NAME_PAT + r"[ \t]{1,4})"
    r"""(?:"""
    r"""(\\{1,4})"((?:(?!(?<!\\)\2")[^\r\n]){4,})(?<!\\)\2" """
    r"""|"((?:\\.|[^"\\\r\n]){4,})" """
    r"""|(\\{1,4})'((?:(?!(?<!\\)\5')[^\r\n]){4,})(?<!\\)\5' """
    r"""|'((?:\\.|[^'\\\r\n]){4,})' """
    r"""|`([^`\r\n]{4,})` """
    r"""|(\\{0,4}["'`])([^\r\n]{4,})"""
    r"""|((?:\\(?![nrt"'`\\])|[^\s"'`\\])(?:\\(?![nrt"'])|[^\s\\]){3,})"""
    r""")""",
    re.VERBOSE,
)

_DUMMY_VALS = frozenset({
    "null", "none", "true", "false", "empty", "undefined", "placeholder", "example",
    "changeme", "redacted", "scrubbed", "your_api_key", "your-api-key", "your_password",
    "unknown", "missing", "default", "optional", "required", "string", "number", "object",
    "bytes", "str", "int", "bool", "boolean", "dict", "list", "float", "any", "void",
    "new", "continue", "auto", "local", "test", "demo", "pass", "passed", "fail", "failed",
    "await", "return", "yield", "typeof", "async", "function", "class", "import",
    "from", "export", "const", "let", "var", "def", "lambda", "raise",
    "throw", "delete", "this", "self", "super", "process", "env", "getenv",
})
_SCRUBBED_TAG_FULL_RE = re.compile(
    r"^\[(?:SCRUBBED_[A-Z0-9_]+|(?:EMAIL|USER|PHONE|ID_NUM|BANK_ACCT|PROJECT|CASE)_[A-F0-9]+(?:_\d+)?)\]?$"
)
_KNOWN_TYPE_NAMES = frozenset({
    "SecretStr", "SecretBytes", "Optional", "Union", "Any", "String", "Bytes", "Integer",
    "Float", "Boolean", "Object", "Dict", "List", "Tuple", "Set", "FrozenSet",
    "Sequence", "Mapping", "Iterable", "Callable", "NoneType", "Null", "Undefined",
    "Session", "Token", "Secret", "Password", "Credentials", "Auth", "Config",
    "Client", "Context", "Request", "Response", "Headers", "Record", "Promise",
})
_GENERIC_TYPE_ANNOT_RE = re.compile(
    r"(?i)^(?:list|dict|tuple|set|frozenset|sequence|mapping|iterable|callable|optional|union|literal|final|classvar|annotated)\["
)
_FUNC_CALL_EXPR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*\([A-Za-z0-9_., \[\]]*\)$")
_ENV_LOOKUP_WRAPPER_RE = re.compile(r"(?i)^(?:os\.)?(?:getenv|environ\.get|env\.get)\($")
_ENV_VAR_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,64}$")
_KNOWN_AUTH_SCHEMES = frozenset({
    "bearer", "basic", "token", "apikey", "digest", "negotiate", "bot",
    "aws4-hmac-sha256", "ntlm", "hoba", "mutual", "oauth",
})

# Home directory paths across editor/WSL URIs (file://, vscode://, cursor://, vscode-remote://,
# //wsl.localhost, forward-slash drive paths with spaces), macOS (/Users, /System/Volumes/Data/Users,
# /Volumes/<vol>/Users), Linux (/home, /var/home, /export/home, /usr/home, /host_mnt/Users),
# Docker Desktop WSL (/run/desktop/mnt/host/c/Users, /mnt/host/c/Users), Vite (/@fs/Users),
# git diff --no-index (a/Users, b/Users), percent-encoded (%2FUsers%2F), WSL, Git Bash, Windows, and dash paths.
URI_HOME_RE = re.compile(
    r"(?i)("
    r"(?:(?:file|vscode-remote|vscode|cursor|windsurf|zed|subl|idea)://[^\s/\"'`,;)\]}<>]{0,128}(?:/[A-Za-z](?:%3A|:))?"
    r"|//wsl(?:\$|\.localhost)/[^\s/\\:\"'`,;)\]}<>]{1,64}"
    r"|" + _LB + r"(?!(?<=\\)[nrt])[A-Za-z](?:%3A|:)"
    r")/(?:Users|home)/)"
    r"([^\s/\\:\"'`,;)\]}<>]{1,32}(?: [^\s/\\:\"'`,;)\]}<>]{1,32}){0,2}(?=/|$|[\r\n\"'`,;)\]}<>:])"
    r"|[^\s/\\:\"'`,;)\]}<>]{1,64})"
    r"(?=/|\\|:|$|[\s\"'`,;)\]}<>])"
)
UNIX_HOME_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9_])|(?<=\\[nrt])|(?<=\\u[0-9A-Fa-f]{4})|(?<=%[0-9A-Fa-f]{2})|(?<=-[A-Za-z])|(?<=://file)|(?<=/@fs)|(?<=[\s\"'`][ab]))"
    r"((?:/System/Volumes/Data|/Volumes/[^/\r\n\\:\"'`<>]{1,64}|/run/desktop/mnt/host/[A-Za-z]|/mnt/host/[A-Za-z]|/mnt/[A-Za-z0-9_\-]{1,32}|/host_mnt|/cygdrive/[A-Za-z]|/nfs|/srv|/opt|/var|/export|/usr|/data|/[A-Za-z])?/(?:Users|home)/)"
    r"([^\s/\\:\"'`,;)\]}<>]{1,32}(?:\\ [^\s/\\:\"'`,;)\]}<>]{1,32}){1,2}(?=/|\\|:|$|[\s\"'`,;)\]}<>])"
    r"|[^\s/\\:\"'`,;)\]}<>]{1,32}(?: [^\s/\\:\"'`,;)\]}<>]{1,32}){1,2}(?=/|\\|[\"'`,;)\]}<>])"
    r"|[^\s/\\:\"'`,;)\]}<>]{1,64})"
    r"(?=/|\\|:|$|[\s\"'`,;)\]}<>])"
)
PCT_HOME_RE = re.compile(
    r"(?i)((?:%2F|%5C)(?:Users|home)(?:%2F|%5C))"
    r"([^\s/\\:\"'`,;)\]}<>%]{1,64}(?:%20[^\s/\\:\"'`,;)\]}<>%]{1,32}){0,2})"
    r"(?=%2F|%5C|%22|%27|%20|%3A|%26|%3B|%2C|$|[\s/\\:\"'`,;)\]}<>])"
)
WIN_HOME_RE = re.compile(
    r"(?i)([A-Za-z]:\\{1,4}Users(?:\\{1,4}|/)|\\{2,8}wsl(?:\$|\.localhost)\\{1,4}[^\\/\r\n\"'`,;<>\]\}]{1,48}\\{1,4}home(?:\\{1,4}|/))"
    r"([^\s\\/\r\n\"'`,;<>\]\}:]{1,32}(?: [^\s\\/\r\n\"'`,;<>\]\}:]{1,32}){0,2}(?=[\\/]+|$|[\r\n\"'`,;<>\]\}:])"
    r"|[^\s\\/\r\n\"'`,;<>\]\}:]{1,64})"
    r"(?=[\\/]+|$|[\s\"'`,;)\]}<>:])"
)
_DASH_HOME_PREFIX = (
    r"(?:-mnt-[A-Za-z]|-cygdrive-[A-Za-z]|-var|-export|-usr|-data"
    r"|-host[_-]mnt|-System-Volumes-Data|-Volumes-[^\s/\\:\"'`,;)\]}<>-]{1,64})?"
)
DASH_HOME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(" + _DASH_HOME_PREFIX + r"-(?:Users|home)-)"
    r"([^\s/\\:\"'`,;)\]}<>-]{1,64})(?=-|/|\\|$|[\s\"'`,;)\]}<>])"
)
_SAFE_HOME_NAMES = frozenset({"user", "runner", "root", "admin", "ubuntu", "vscode", "codespace", "default", "public"})

EMAIL_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9._%+\-])|(?<=\\[nrt]))(?!(?<=\\)[nrt])([A-Za-z0-9._%+\-]{1,64}(?:@|%40)[A-Za-z0-9.\-]{1,128}\.[A-Za-z]{2,16})(?![A-Za-z0-9]|\.[A-Za-z0-9])"
)
_SAFE_EMAIL_DOMAINS = ("example.com", "example.org", "example.net", "localhost")
_ASSET_EXTS = frozenset({"png", "jpg", "jpeg", "webp", "svg", "gif", "ico", "pdf", "json", "md", "txt", "py", "js", "ts", "css", "html"})

# Phone / ID / Bank card patterns (CN phone & ID avoid hex hashes via context check rather than blocking preceding letters;
# also allow JSON \uXXXX and URL %XX escapes immediately before a digit sequence).
_DIG_LB = r"(?:(?<!\d)|(?<=\\u[0-9A-Fa-f]{4})|(?<=%[0-9A-Fa-f]{2}))"
CN_PHONE_RE = re.compile(_DIG_LB + r"(?:(?:\+|00)?86[\-\s]?)?(1[3-9]\d(?:[\-\s]?\d{4}){2})(?!\d)")
UK_PHONE_RE = re.compile(_DIG_LB + r"(?:\+44[\-\s]?0?7\d{3}[\-\s]?\d{6})(?!\d)")
US_PHONE_RE = re.compile(_DIG_LB + r"(?:\+1[\-\s]?\(?\d{3}\)?[\-\s]?\d{3}[\-\s]?\d{4})(?!\d)")
CN_ID_RE = re.compile(_DIG_LB + r"([1-68]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?![0-9])")
BANK_CARD_RE = re.compile(
    r"(?i)((?:卡号|银行卡|(?:card|acct|account)(?:[ \t_\-]{0,4}(?:number|num|no))?)"
    r"(?:\\{0,4}[\"'])?[ \t]{0,16}[:：#=]?[ \t]{0,16}(?:\\{0,4}[\"'])?)"
    r"(\d{4}(?:[\-\s]?\d{4}){3}(?:[\-\s]?\d{1,4})?|\d{16,19})(?!\d)"
)
UNIONPAY_SPACED_RE = re.compile(_DIG_LB + r"(62\d{2}(?:[ \t]\d{4}){3}(?:[ \t]\d{1,4})?)(?!\d)")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def sanitize_utf8(text: str) -> str:
    """Replace lone UTF-16 surrogates so SQLite / UTF-8 encoding never crashes."""
    if not text:
        return ""
    return text.encode("utf-8", errors="replace").decode("utf-8")


_SLASH_COLLAPSE_RE = re.compile(r"[\\/]+")
_UNICODE_ESC_RE = re.compile(
    r"(?<!\\)\\+u([0-9A-Fa-f]{4})(?:(?<!\\)\\+u([dD][c-fC-F][0-9A-Fa-f]{2}))?|(?<!\\)\\+U([0-9A-Fa-f]{8})"
)
_GIT_OCTAL_RUN_RE = re.compile(r"(?<!\\)(?:\\+[0-3][0-7]{2})+")
_GIT_OCTAL_BYTE_RE = re.compile(r"\\+([0-3][0-7]{2})")


def _decode_git_octal_escapes(s: str) -> str:
    """Decode git core.quotepath octal byte runs (e.g. `\\345\\257\\206`) as UTF-8 for seal checks."""
    if "\\" not in s:
        return s

    def _repl(m: re.Match[str]) -> str:
        raw_bytes = bytes(int(b, 8) for b in _GIT_OCTAL_BYTE_RE.findall(m.group(0)))
        return raw_bytes.decode("utf-8", errors="replace")

    return _GIT_OCTAL_RUN_RE.sub(_repl, s)


def _decode_unicode_escapes(s: str) -> str:
    """Decode JSON/Python \\uXXXX (including surrogate pairs) and \\UXXXXXXXX escapes for seal checks."""
    if "\\u" not in s and "\\U" not in s:
        return s

    def _repl(m: re.Match[str]) -> str:
        u8 = m.group(3)
        if u8 is not None:
            cp = int(u8, 16)
            return chr(cp) if 0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF) else "\ufffd"
        hi = int(m.group(1), 16)
        lo_s = m.group(2)
        if lo_s is not None and 0xD800 <= hi <= 0xDBFF:
            lo = int(lo_s, 16)
            return chr(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))
        if 0xD800 <= hi <= 0xDFFF:
            return "\ufffd"
        return chr(hi)

    return _UNICODE_ESC_RE.sub(_repl, s)


def _norm_seal(s: str) -> str:
    """Strip all Unicode format-control (Cf) chars before NFKC -> casefold -> NFKC."""
    no_cf = "".join(ch for ch in s if unicodedata.category(ch) != "Cf")
    return unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", no_cf).casefold())


_DASH_ENCODED_PATH_TOKEN_RE = re.compile(
    r"(?:^|\\[nrt]|\\(?![nrt]--)|[/\s\"'`,;(\[{=:<>])(\.claude[/\\]{1,2}projects[/\\]{1,2}(?:-|[a-z]--)[^\s\"'`,;)\]}>\\]*|(?:-(?:users|home|private|var|opt|mnt|tmp|volumes|srv|nfs|root|workspace|workspaces|data|usr|export|system-volumes-data)-|[a-z]--)[^\s\"'`,;)\]}>\\]*)"
)


def matches_sealed(text: str, path: str = "", sealed_patterns: Iterable[str] = ()) -> bool:
    """Return True if path or text hits any user-configured sealed pattern.

    Patterns are literal substrings (not regexes or globs), compared after Unicode Cf
    stripping, NFKC normalization, and casefolding. Path and text comparisons also
    collapse repeated path separators (handling JSON-escaped Windows `\\\\`) and decode
    `\\uXXXX` escapes so nested JSON payloads cannot bypass non-ASCII sealed patterns.
    """
    pats: list[tuple[str, str, str]] = []
    for p in sealed_patterns:
        if not p or not p.strip():
            continue
        normed = _norm_seal(p).strip()
        if not normed:
            raise ValueError(f"Sealed pattern {p!r} normalizes to empty string after removing control characters")
        slashed = _SLASH_COLLAPSE_RE.sub("/", normed).rstrip("/") or "/"
        alnum_count = sum(1 for ch in slashed if ch.isascii() and ch.isalnum())
        dashed = re.sub(r"[^a-z0-9]", "-", slashed) if alnum_count >= 3 else ""
        if dashed and dashed == slashed:
            dashed = ""
        pats.append((normed, slashed, dashed))
    if not pats:
        return False

    views: list[tuple[str, bool, bool]] = []

    def _add_view(s: str, is_path: bool) -> None:
        normed = _norm_seal(s)
        views.append((normed, is_path, False))
        views.append((_SLASH_COLLAPSE_RE.sub("/", normed), is_path, True))

    for raw, is_path in ((path, True), (text, False)):
        if not raw:
            continue
        cleaned = _ANSI_CSI_RE.sub("", raw) if ("\x1b" in raw or "\\u001" in raw or "\\x1" in raw or "\\033" in raw) else raw
        _add_view(cleaned, is_path)
        if "\\" in cleaned and _GIT_OCTAL_RUN_RE.search(cleaned):
            _add_view(_decode_git_octal_escapes(cleaned), is_path)
        has_u = "\\u" in cleaned or "\\U" in cleaned
        has_pct = "%" in cleaned
        if has_u:
            dec = _decode_unicode_escapes(cleaned)
            _add_view(dec, is_path)
            if "%" in dec:
                _add_view(urllib.parse.unquote(dec), is_path)
        if has_pct:
            unq = urllib.parse.unquote(cleaned)
            _add_view(unq, is_path)
            if "\\u" in unq or "\\U" in unq:
                _add_view(_decode_unicode_escapes(unq), is_path)
    dash_tokens_per_view: list[list[str] | None] = [
        None if (is_path or is_slashed) else [m.group(1) for m in _DASH_ENCODED_PATH_TOKEN_RE.finditer(v)]
        for v, is_path, is_slashed in views
    ]
    for pat, pat_slash, pat_dash in pats:
        for (v, is_path, _is_slashed), dtokens in zip(views, dash_tokens_per_view):
            if pat in v or pat_slash in v:
                return True
            if pat_dash:
                if is_path:
                    if pat_dash in v:
                        return True
                elif dtokens and any(pat_dash in tok for tok in dtokens):
                    return True
    return False


def _is_dummy_or_scrubbed(val: str) -> bool:
    v = val.strip()
    if not v:
        return True
    low = v.lower()
    if low in _DUMMY_VALS:
        return True
    if _SCRUBBED_TAG_FULL_RE.match(v):
        return True
    if v.startswith("<") and v.endswith(">") and len(v) <= 48 and " " not in v:
        return True
    return False


def _scrub_pem_end_fragments(text: str) -> str:
    """Scrub orphaned PEM/PGP END markers plus up to 256 preceding base64/checksum lines in strict O(n) time."""
    if "-----END " not in text:
        return text
    matches = list(_PEM_END_MARKER_RE.finditer(text))
    if not matches:
        return text
    spans: list[tuple[int, int]] = []
    prev_end = 0
    for m in matches:
        cur = m.start()
        # Allow bounded inline base64 or indentation/diff/quote/line-number prefix immediately before the END marker
        pfx_floor = max(prev_end, cur - 1100)
        end_line_start = cur
        while end_line_start > pfx_floor:
            ch = text[end_line_start - 1]
            if ch == "\n":
                break
            if end_line_start >= 6 and text[end_line_start - 6 : end_line_start] == "\\\\r\\\\n":
                break
            if end_line_start >= 4 and text[end_line_start - 4 : end_line_start] == "\\r\\n":
                break
            if end_line_start >= 3 and text[end_line_start - 3 : end_line_start] == "\\\\n":
                break
            if end_line_start >= 2 and text[end_line_start - 2 : end_line_start] == "\\n":
                break
            end_line_start -= 1
        end_pfx = text[end_line_start:cur]
        if end_pfx:
            if _PEM_LINE_PREFIX_RE.fullmatch(end_pfx):
                cur = end_line_start
            else:
                inline_m = _PEM_INLINE_B64_RE.search(end_pfx)
                if inline_m:
                    cur = end_line_start + inline_m.start()
                    rem_pfx = end_pfx[: inline_m.start()]
                    if rem_pfx and _PEM_LINE_PREFIX_RE.fullmatch(rem_pfx):
                        cur = end_line_start
        lines_taken = 0
        # Walk backward over up to 256 preceding base64/PGP-checksum lines separated by real or JSON-escaped newlines
        while cur > prev_end and lines_taken < 256:
            if cur >= 6 and text[cur - 6 : cur] == "\\\\r\\\\n":
                line_end = cur - 6
            elif cur >= 4 and text[cur - 4 : cur] == "\\r\\n":
                line_end = cur - 4
            elif cur >= 3 and text[cur - 3 : cur] == "\\\\n":
                line_end = cur - 3
            elif cur >= 2 and text[cur - 2 : cur] == "\r\n":
                line_end = cur - 2
            elif cur >= 2 and text[cur - 2 : cur] == "\\n":
                line_end = cur - 2
            elif cur >= 1 and text[cur - 1] == "\n":
                line_end = cur - 1
            else:
                break
            # Find start of this line (bounded at 1100 chars to accommodate long b64 lines + prefixes in O(1) per line)
            scan_floor = max(prev_end, line_end - 1100)
            line_start = line_end
            while line_start > scan_floor:
                ch = text[line_start - 1]
                if ch == "\n":
                    break
                if line_start >= 6 and text[line_start - 6 : line_start] == "\\\\r\\\\n":
                    break
                if line_start >= 4 and text[line_start - 4 : line_start] == "\\r\\n":
                    break
                if line_start >= 3 and text[line_start - 3 : line_start] == "\\\\n":
                    break
                if line_start >= 2 and text[line_start - 2 : line_start] == "\\n":
                    break
                line_start -= 1
            cand = text[line_start:line_end]
            cand_stripped = _PEM_LINE_PREFIX_RE.sub("", cand, count=1)
            cand_s = cand_stripped.rstrip(" \t")
            is_valid_b64 = bool(
                cand_s
                and (
                    (lines_taken == 0 and _PGP_CHECKSUM_RE.match(cand_s))
                    or (
                        _PEM_B64_LINE_RE.match(cand_stripped)
                        and (len(cand_s) >= 16 or (lines_taken < 2 and len(cand_s) >= 4))
                    )
                )
            )
            if not is_valid_b64:
                break
            cur = line_start
            lines_taken += 1
        spans.append((cur, m.end()))
        prev_end = m.end()
    parts: list[str] = []
    pos = 0
    for s, e in spans:
        parts.append(text[pos:s])
        parts.append("[SCRUBBED_PRIVATE_KEY]")
        pos = e
    parts.append(text[pos:])
    return "".join(parts)


def _is_uri_stop(ch: str) -> bool:
    return ch in _URI_STOP_CHARS or ("\u4e00" <= ch <= "\u9fff")


_URI_SENTINEL_PASSWORDS = frozenset({
    "x-oauth-basic", "x-auth-token", "oauth2", "token", "blank", "api_token", "api-token",
})


def _looks_like_uri_host_prefix(s: str) -> bool:
    """Return True if the substring before a '/@' looks like a hostname (FQDN, localhost, or host:port)."""
    first = s.split("/", 1)[0]
    if not first:
        return False
    low = first.lower()
    return low == "localhost" or "." in first or ":" in first or first.startswith("[")


def _find_uri_password_spans(text: str) -> list[tuple[int, int]]:
    """Find (start, end) spans for URI userinfo credentials in strict O(n) time."""
    if "://" not in text or "@" not in text:
        return []
    n = len(text)
    spans: list[tuple[int, int]] = []
    pos = 0
    while True:
        idx = text.find("://", pos)
        if idx < 0:
            break
        # Validate scheme immediately before "://" (1..32 chars; advance past diff `+`/`-` or flag prefixes)
        s_start = idx
        min_start = max(0, idx - 32)
        while s_start > min_start and _URI_SCHEME_CHAR_RE.match(text[s_start - 1]):
            s_start -= 1
        while s_start < idx and not (text[s_start].isascii() and text[s_start].isalpha()):
            s_start += 1
        scheme_ok = s_start < idx and text[s_start].isascii() and text[s_start].isalpha()
        auth_start = idx + 3
        if not scheme_ok:
            pos = auth_start
            continue
        scheme_low = text[s_start:idx].lower()

        # Advance to end of this URI token (stop at whitespace/quotes/CJK or before next scheme://)
        tok_end = auth_start
        next_scheme = text.find("://", auth_start)
        limit = n
        if next_scheme >= 0:
            ns = next_scheme
            ns_min = max(auth_start, next_scheme - 32)
            while ns > ns_min and _URI_SCHEME_CHAR_RE.match(text[ns - 1]):
                ns -= 1
            if ns > auth_start:
                limit = ns
        while tok_end < limit and not _is_uri_stop(text[tok_end]):
            tok_end += 1

        segment = text[auth_start:tok_end]
        # Advance cursor past segment regardless of match -> guarantees strict O(n) total work
        pos = tok_end if tok_end > auth_start else auth_start

        # First inspect up to the FIRST '@' when it is the authority delimiter (no later '@'
        # or HTTP/VCS token scheme with a real host+path prefix before the next '@'), so colonless
        # PATs, `<token>:@host/.../@v1`, and `<token>:x-oauth-basic@host/.../@v1` are scrubbed
        # without misclassifying DB passwords starting with '@' like `postgres://user:<@pass>@host/db`.
        first_at = segment.find("@")
        if first_at > 0:
            first_u = segment[:first_at]
            if "/" not in first_u:
                rest_after_first = segment[first_at + 1 :]
                next_at = rest_after_first.find("@")
                if next_at < 0:
                    first_at_is_auth = True
                else:
                    between_first = rest_after_first[:next_at]
                    first_at_is_auth = (
                        scheme_low in ("http", "https", "git+http", "git+https", "ws", "wss")
                        and "/" in between_first
                        and _looks_like_uri_host_prefix(between_first)
                    )
                if first_at_is_auth:
                    c0 = first_u.find(":")
                    if c0 < 0:
                        if len(first_u) >= 16 and not _is_dummy_or_scrubbed(first_u):
                            spans.append((auth_start, auth_start + first_at))
                            continue
                    else:
                        u0 = first_u[:c0]
                        p0 = first_u[c0 + 1 :]
                        if not p0:
                            if u0 and not _is_dummy_or_scrubbed(u0):
                                spans.append((auth_start, auth_start + c0))
                            continue
                        if p0.lower() in _URI_SENTINEL_PASSWORDS:
                            if u0 and not _is_dummy_or_scrubbed(u0):
                                spans.append((auth_start, auth_start + first_at))
                            continue

        # Scan backward for the authority '@' delimiter.
        # Keep an earlier '@' when followed by a real host+path before '/@handle',
        # otherwise use the last '@' so passwords containing both '@' and '/' are fully scrubbed.
        orig_at = segment.rfind("@")
        at_rel = orig_at
        while at_rel > 0 and segment[at_rel - 1] == "/":
            at_rel = segment.rfind("@", 0, at_rel)
        if orig_at > 0 and at_rel != orig_at:
            if at_rel > 0:
                between = segment[at_rel + 1 : orig_at]
                if not _looks_like_uri_host_prefix(between):
                    at_rel = orig_at
            else:
                at_rel = orig_at
        if at_rel <= 0:
            continue
        # Allow empty host_part (e.g. concatenated URIs) and Unix-socket / Cloud SQL `@/` URIs, rejecting `@@`.
        host_part = segment[at_rel + 1 :]
        if host_part and host_part[0] == "@":
            continue
        userinfo = segment[:at_rel]
        colon_rel = userinfo.find(":")
        if colon_rel < 0:
            continue
        username = userinfo[:colon_rel]
        if "/" in username:
            continue
        pw_part = userinfo[colon_rel + 1 :]
        # Exempt HTTP(S)/WS(S) host:port/path URLs containing '@scope' or '@version' (never DB URIs)
        if scheme_low in ("http", "https", "ws", "wss") and re.match(r"^\d{1,5}/", pw_part) and (
            username.lower() in ("localhost", "host")
            or "." in username
            or username.startswith("[")
            or re.fullmatch(r"\d+(?:\.\d+)*", host_part)
        ):
            continue
        if not pw_part or _is_dummy_or_scrubbed(pw_part):
            continue
        spans.append((auth_start + colon_rel + 1, auth_start + at_rel))
    return spans


def _scrub_uri_userinfo(text: str) -> str:
    spans = _find_uri_password_spans(text)
    if not spans:
        return text
    parts: list[str] = []
    cur = 0
    for s, e in spans:
        parts.append(text[cur:s])
        parts.append("[SCRUBBED_URI_PASS]")
        cur = e
    parts.append(text[cur:])
    return "".join(parts)


def _is_embedded_in_hex_hash(text: str, start: int, end: int) -> bool:
    """Return True if digits at text[start:end] are embedded inside a >=16-char contiguous hex hash/SHA.

    Walks at most 128 chars per side so adversarial repeated-digit inputs stay linear O(n).
    """
    if "-" in text[start:end] or " " in text[start:end]:
        return False
    max_walk = 128
    left_limit = max(0, start - max_walk)
    right_limit = min(len(text), end + max_walk)
    l = start
    while l > left_limit and text[l - 1] in _HEX_CHARS:
        l -= 1
    # A preceding URL percent-escape (`%3D`, `%22`) is NOT part of a hex hash
    if l == start - 2 and l > 0 and text[l - 1] == "%":
        l = start
    r = end
    while r < right_limit and text[r] in _HEX_CHARS:
        r += 1
    if l == start and r == end:
        return False
    # If preceded/followed by a non-hex word letter within window, it is a label prefix, NOT a hex hash
    if l > left_limit and l > 0 and text[l - 1].isalpha():
        return False
    if r < right_limit and r < len(text) and text[r].isalpha():
        return False
    return (r - l) >= 16


def _is_real_auth_val(scheme: str | None, val: str) -> bool:
    if _is_dummy_or_scrubbed(val):
        return False
    if scheme:
        s_low = scheme.strip().lower()
        if s_low in _KNOWN_AUTH_SCHEMES:
            return True
        return len(val) >= 12 or any(ch.isdigit() or ch in "-_=+./" for ch in val)
    if len(val) >= 12:
        return True
    return any(ch.isdigit() or ch in "-_=+./" for ch in val)


def _split_bare_trailing(raw_bare: str) -> tuple[str, str]:
    """Strip unmatched trailing delimiters (`,`, `;`, `)`, `]`, `}`) in O(n) time while preserving interior chars."""
    end = len(raw_bare)
    if end == 0:
        return "", ""
    paren_bal = raw_bare.count("(") - raw_bare.count(")")
    brack_bal = raw_bare.count("[") - raw_bare.count("]")
    brace_bal = raw_bare.count("{") - raw_bare.count("}")
    while end > 0:
        ch = raw_bare[end - 1]
        if ch in (",", ";"):
            end -= 1
        elif ch == ")" and paren_bal < 0:
            paren_bal += 1
            end -= 1
        elif ch == "]" and brack_bal < 0:
            brack_bal += 1
            end -= 1
        elif ch == "}" and brace_bal < 0:
            brace_bal += 1
            end -= 1
        else:
            break
    return raw_bare[:end], raw_bare[end:]


def _extract_kv_groups(m: re.Match[str]) -> tuple[str, str, str, str, str, str]:
    """Return (quote_kind, esc_or_q, val, trail, op_chunk, prefix_chunk) from KV_SECRET_RE match."""
    op_chunk = m.group("op")
    prefix_chunk = m.group("prefix") or ""
    if m.group("etdq") is not None:
        esc = m.group("etdq_esc") or "\\"
        q3 = f'{esc}"{esc}"{esc}"'
        raw = m.group("etdq")
        if raw.endswith(q3):
            return ("etdq", esc, raw[: -len(q3)], "", op_chunk, prefix_chunk)
        return ("unterm", q3, raw, "", op_chunk, prefix_chunk)
    if m.group("etsq") is not None:
        esc = m.group("etsq_esc") or "\\"
        q3 = f"{esc}'{esc}'{esc}'"
        raw = m.group("etsq")
        if raw.endswith(q3):
            return ("etsq", esc, raw[: -len(q3)], "", op_chunk, prefix_chunk)
        return ("unterm", q3, raw, "", op_chunk, prefix_chunk)
    if m.group("tdq") is not None:
        raw = m.group("tdq")
        if raw.endswith('"""'):
            return ("tdq", "", raw[:-3], "", op_chunk, prefix_chunk)
        return ("unterm", '"""', raw, "", op_chunk, prefix_chunk)
    if m.group("tsq") is not None:
        raw = m.group("tsq")
        if raw.endswith("'''"):
            return ("tsq", "", raw[:-3], "", op_chunk, prefix_chunk)
        return ("unterm", "'''", raw, "", op_chunk, prefix_chunk)
    if m.group("edq") is not None:
        return ("edq", m.group("edq_esc") or "\\", m.group("edq"), "", op_chunk, prefix_chunk)
    if m.group("dq") is not None:
        return ("dq", "", m.group("dq"), "", op_chunk, prefix_chunk)
    if m.group("esq") is not None:
        return ("esq", m.group("esq_esc") or "\\", m.group("esq"), "", op_chunk, prefix_chunk)
    if m.group("sq") is not None:
        return ("sq", "", m.group("sq"), "", op_chunk, prefix_chunk)
    if m.group("bt") is not None:
        return ("bt", "", m.group("bt"), "", op_chunk, prefix_chunk)
    if m.group("unterm") is not None:
        return ("unterm", m.group("unterm_q") or '"', m.group("unterm"), "", op_chunk, prefix_chunk)
    bare_val, trail = _split_bare_trailing(m.group("bare") or "")
    return ("bare", "", bare_val, trail, op_chunk, prefix_chunk)


def _scrub_yaml_block_secrets(text: str) -> tuple[str, bool]:
    """Scrub indented YAML block scalar secret values in strict O(n) time."""
    if not ((":" in text or "：" in text) and ("|" in text or ">" in text) and "\n" in text):
        return text, False
    out_parts: list[str] = []
    pos = 0
    scanned_to = 0
    hit = False
    n = len(text)
    for m in _YAML_BLOCK_SECRET_HEAD_RE.finditer(text):
        body_start = m.end()
        if body_start < scanned_to:
            continue
        key_indent = len(m.group("indent"))
        i = body_start
        body_end = body_start
        has_content = False
        while i < n:
            nl_idx = text.find("\n", i)
            line_end = nl_idx if nl_idx >= 0 else n
            line = text[i:line_end].rstrip("\r")
            stripped = line.lstrip(" \t")
            if not stripped:
                i = (nl_idx + 1) if nl_idx >= 0 else n
                continue
            line_indent = len(line) - len(stripped)
            if line_indent <= key_indent:
                break
            has_content = True
            body_end = line_end
            i = (nl_idx + 1) if nl_idx >= 0 else n
        scanned_to = max(scanned_to, body_end)
        if not has_content:
            continue
        body_text = text[body_start:body_end].strip()
        if len(body_text) < 4 or _is_dummy_or_scrubbed(body_text):
            continue
        hit = True
        out_parts.append(text[pos:body_start])
        out_parts.append(f"{' ' * (key_indent + 2)}[SCRUBBED_SECRET]")
        pos = body_end
    if not hit:
        return text, False
    out_parts.append(text[pos:])
    return "".join(out_parts), True


def _extract_quoted_secret_groups(m: re.Match[str]) -> tuple[str, str, str]:
    """Return (quote_kind, esc, val) from any regex using _QUOTED_SECRET_VAL_PAT."""
    if m.group("edq") is not None:
        return ("edq", m.group("edq_esc") or "\\", m.group("edq"))
    if m.group("dq") is not None:
        return ("dq", "", m.group("dq"))
    if m.group("esq") is not None:
        return ("esq", m.group("esq_esc") or "\\", m.group("esq"))
    if m.group("sq") is not None:
        return ("sq", "", m.group("sq"))
    return ("bt", "", m.group("bt") or "")


def _format_scrubbed_quoted(lead: str, qkind: str, esc: str, tag: str = "[SCRUBBED_SECRET]") -> str:
    if qkind == "edq":
        return f'{lead}{esc}"{tag}{esc}"'
    if qkind == "dq":
        return f'{lead}"{tag}"'
    if qkind == "esq":
        return f"{lead}{esc}'{tag}{esc}'"
    if qkind == "sq":
        return f"{lead}'{tag}'"
    return f"{lead}`{tag}`"


def _scrub_cookie_arrays(text: str) -> tuple[str, bool]:
    """Scrub quoted elements inside single-line, multi-line, nested, or large Cookie/Set-Cookie array headers in strict O(n) time."""
    if "[" not in text or "cookie" not in text.lower():
        return text, False
    out_parts: list[str] = []
    pos = 0
    scanned_to = 0
    hit = False
    n = len(text)
    for m in _COOKIE_ARRAY_START_RE.finditer(text):
        arr_start = m.end() - 1
        if arr_start < scanned_to:
            continue
        i = arr_start + 1
        bracket_depth = 1
        spans: list[tuple[int, int]] = []
        while i < n:
            ch = text[i]
            if ch == "[":
                bracket_depth += 1
                i += 1
                continue
            if ch == "]":
                bracket_depth -= 1
                i += 1
                if bracket_depth == 0:
                    break
                continue
            # Detect JSON-escaped quote (\\{1,4}" or \\{1,4}')
            if ch == "\\":
                j = i
                while j < n and text[j] == "\\" and (j - i) < 4:
                    j += 1
                if j < n and text[j] in ("'", '"'):
                    esc_len = j - i
                    qch = text[j]
                    val_start = j + 1
                    k = val_start
                    found_end = -1
                    while k < n and text[k] not in "\r\n":
                        if text[k] == "\\" and text[k : k + esc_len] == "\\" * esc_len and k + esc_len < n and text[k + esc_len] == qch:
                            if k == val_start or text[k - 1] != "\\":
                                found_end = k
                                break
                        k += 1
                    if found_end >= val_start:
                        val = text[val_start:found_end]
                        if found_end > val_start and not _is_dummy_or_scrubbed(val):
                            spans.append((val_start, found_end))
                        i = found_end + esc_len + 1
                        continue
                    # Unterminated escaped element: fail-closed scrub to EOL and advance past it
                    if k > val_start and not _is_dummy_or_scrubbed(text[val_start:k]):
                        spans.append((val_start, k))
                    i = k
                    continue
            if ch in ('"', "'", "`"):
                qch = ch
                val_start = i + 1
                k = val_start
                found_end = -1
                while k < n and text[k] not in "\r\n":
                    if qch != "`" and text[k] == "\\" and k + 1 < n:
                        k += 2
                        continue
                    if text[k] == qch:
                        found_end = k
                        break
                    k += 1
                if found_end >= val_start:
                    val = text[val_start:found_end]
                    if found_end > val_start and not _is_dummy_or_scrubbed(val):
                        spans.append((val_start, found_end))
                    i = found_end + 1
                    continue
                if k > val_start and not _is_dummy_or_scrubbed(text[val_start:k]):
                    spans.append((val_start, k))
                i = k
                continue
            i += 1
        scanned_to = max(scanned_to, i)
        if spans:
            hit = True
            for s, e in spans:
                out_parts.append(text[pos:s])
                out_parts.append("[SCRUBBED_COOKIE]")
                pos = e
    if not hit:
        return text, False
    out_parts.append(text[pos:])
    return "".join(out_parts), True


def _can_open_cli_quote(text: str, start: int, idx: int) -> bool:
    """Return True if a quote (or JSON-escaped quote) at idx starts a shell token or attaches to a short flag (e.g. -p'...')."""
    if idx == start or text[idx - 1] in " \t=$,([{:":
        return True
    k = idx - 1
    while k >= start and (idx - 1 - k) < 8 and text[k].isascii() and text[k].isalpha():
        k -= 1
    if k < idx - 1 and k >= start and text[k] == "-":
        if k == start or text[k - 1] in " \t\r\n":
            return True
        if k - 2 >= start and text[k - 2] == "\\" and text[k - 1] in ("n", "r", "t"):
            return True
    return False


def _is_raw_win_backslash_token(text: str, start: int, idx: int) -> bool:
    """Return True if backslash at idx is part of an unescaped Windows drive path (C:\\reports) or DOMAIN\\user:pass token."""
    tok = idx
    while tok > start and text[tok - 1] not in " \t\r\n;|&\"'=":
        tok -= 1
    if (
        tok + 3 < len(text)
        and text[tok].isascii()
        and text[tok].isalpha()
        and text[tok + 1] == ":"
        and text[tok + 2] == "\\"
        and text[tok + 3] != "\\"
    ):
        return True
    dom = text[tok:idx]
    if dom and all(c.isascii() and (c.isalnum() or c in "._-") for c in dom):
        k = idx + 1
        lim = min(len(text), idx + 66)
        while k < lim and text[k] not in " \t\r\n;|&\"':/\\":
            k += 1
        if k > idx + 1 and k < lim and text[k] == ":" and text[k + 1 : k + 3] != "//":
            return True
    return False


def _find_cli_cmd_end(text: str, start: int, n: int) -> int:
    """Scan to the end of a single logical shell command (capped at 1024 chars + up to 256 chars for the trailing token), honoring multi-line quotes, attached short-flag quotes, JSON escapes, Windows drive paths, and `\\` continuations."""
    limit = min(n, start + 1024)
    i = start
    in_q: str | None = None
    in_q_esc = 0
    while i < limit:
        ch = text[i]
        if in_q is not None:
            if in_q_esc > 0:
                if (
                    ch == "\\"
                    and i + in_q_esc < limit
                    and text[i : i + in_q_esc] == "\\" * in_q_esc
                    and text[i + in_q_esc] == in_q
                    and (i == start or text[i - 1] != "\\")
                ):
                    i += in_q_esc + 1
                    in_q = None
                    in_q_esc = 0
                    continue
                if ch in "\r\n":
                    if text.find(in_q, i + 1, limit) >= 0:
                        i += 1
                        continue
                    return i
                i += 1
                continue
            if ch in "\r\n":
                if text.find(in_q, i + 1, limit) >= 0:
                    i += 1
                    continue
                return i
            if in_q != "'" and ch == "\\" and i + 1 < limit:
                i += 2
                continue
            if ch == in_q:
                in_q = None
            i += 1
            continue
        if ch == "\\" and i + 1 < limit:
            if text[i + 1] == "\n":
                i += 2
                continue
            if text[i + 1] == "\r" and i + 2 < limit and text[i + 2] == "\n":
                i += 3
                continue
            if i + 3 < limit and text[i : i + 4] == r"\\\n":
                i += 4
                continue
            if i + 5 < limit and text[i : i + 6] == r"\\\r\n":
                i += 6
                continue
            if text[i + 1] in ("n", "r") and not _is_raw_win_backslash_token(text, start, i):
                return i
            j = i
            while j < limit and text[j] == "\\" and (j - i) < 4:
                j += 1
            if j < limit and text[j] in ('"', "'") and _can_open_cli_quote(text, start, i):
                in_q = text[j]
                in_q_esc = j - i
                i = j + 1
                continue
            i += 2
            continue
        if ch in "\r\n;|" or (ch == "&" and (i + 1 >= limit or text[i + 1] in "& \t\r\n")):
            return i
        if ch in ('"', "'") and _can_open_cli_quote(text, start, i):
            in_q = ch
            in_q_esc = 0
            i += 1
            continue
        i += 1
    if i == limit and limit < n:
        ext_limit = min(n, limit + 256)
        while i < ext_limit and text[i] not in " \t\r\n;|&\"'":
            i += 1
    return i


def _format_short_cli_match(fm: re.Match[str], has_userpass: bool) -> tuple[int, int, str] | None:
    """Validate a short CLI credential flag match and return (val_start, val_end, replacement) covering only the secret value."""
    if has_userpass:
        for grp in ("epq_v", "qv1", "eps_v", "qv2"):
            val = fm.group(grp)
            if val is not None:
                if len(val) < 4 or _is_dummy_or_scrubbed(val):
                    return None
                return (fm.start(grp), fm.end(grp), "[SCRUBBED_SECRET]")
    if fm.group("bare") is not None:
        raw_bare = fm.group("bare")
        val, trail = _split_bare_trailing(raw_bare)
        if len(val) < 4 or val.startswith("-") or _is_dummy_or_scrubbed(val):
            return None
        return (fm.start("bare"), fm.end("bare") - len(trail), "[SCRUBBED_SECRET]")
    for grp in ("edq", "dq", "esq", "sq", "bt"):
        val = fm.group(grp)
        if val is not None:
            if len(val) < 4 or _is_dummy_or_scrubbed(val):
                return None
            return (fm.start(grp), fm.end(grp), "[SCRUBBED_SECRET]")
    return None


def _scrub_short_cli_secrets(text: str) -> tuple[str, bool]:
    """Scrub short credential flags on curl/wget/http/https/sshpass/mysql/mariadb/redis-cli in strict O(n) time (bounded to 1024 chars + trailing token per command)."""
    if "-" not in text:
        return text, False
    n = len(text)
    spans: list[tuple[int, int, str]] = []
    for m in _SHORT_CLI_CMD_RE.finditer(text):
        cmd = m.group("cmd").lower()
        seg_start = m.end()
        seg_end = _find_cli_cmd_end(text, seg_start, n)
        if seg_end <= seg_start:
            continue
        seg = text[seg_start:seg_end]
        if cmd in ("curl", "wget"):
            flag_re, has_userpass, single_flag = _SHORT_CLI_CURL_FLAG_RE, True, False
        elif cmd in ("http", "https"):
            flag_re, has_userpass, single_flag = _SHORT_CLI_HTTP_FLAG_RE, True, False
        elif cmd == "sshpass":
            flag_re, has_userpass, single_flag = _SHORT_CLI_SSHPASS_FLAG_RE, False, True
        elif cmd in ("mysql", "mysqldump", "mysqladmin", "mariadb", "mariadb-dump"):
            flag_re, has_userpass, single_flag = _SHORT_CLI_MYSQL_FLAG_RE, False, True
        else:
            flag_re, has_userpass, single_flag = _SHORT_CLI_REDIS_FLAG_RE, False, True

        for fm in flag_re.finditer(seg):
            span = _format_short_cli_match(fm, has_userpass)
            if span is not None:
                vs, ve, repl = span
                spans.append((seg_start + vs, seg_start + ve, repl))
            if single_flag:
                break
    if not spans:
        return text, False
    spans.sort(key=lambda item: (item[0], -item[1]))
    out_parts: list[str] = []
    pos = 0
    for abs_s, abs_e, repl in spans:
        if abs_s < pos:
            continue
        out_parts.append(text[pos:abs_s])
        out_parts.append(repl)
        pos = abs_e
    out_parts.append(text[pos:])
    return "".join(out_parts), True


def _skip_fb_ws(text: str, idx: int, n: int) -> int:
    """Advance past real and JSON-escaped whitespace/newlines in a single linear pass."""
    while idx < n:
        if text[idx] in " \t\r\n":
            idx += 1
        elif text[idx] == "\\" and idx + 1 < n and text[idx + 1] in ("n", "r", "t"):
            idx += 2
        else:
            break
    return idx


def _scrub_kv_fallbacks(text: str) -> tuple[str, bool]:
    """Scrub hardcoded fallback/ternary secret literals on secret-key RHS expressions in strict O(n) time."""
    if not ("=" in text or ":" in text or "：" in text):
        return text, False
    low = text.lower()
    if not (
        "(" in text
        or "||" in text
        or "??" in text
        or "?:" in text
        or "?" in text
        or " or" in low
        or "\tor" in low
        or "\nor" in low
        or "\\nor" in low
        or " else" in low
        or "\telse" in low
        or "\nelse" in low
        or "\\nelse" in low
    ):
        return text, False
    hit = False
    out_parts: list[str] = []
    pos = 0
    scanned_to = 0
    tick_cur = 0
    ticks = 0
    n = len(text)

    def _sub_quoted(m: re.Match[str]) -> str:
        nonlocal hit
        qkind, esc, val = _extract_quoted_secret_groups(m)
        if len(val) < 4 or _is_dummy_or_scrubbed(val):
            return m.group(0)
        hit = True
        return _format_scrubbed_quoted(m.group("lead"), qkind, esc)

    for m in _KV_FALLBACK_HEAD_RE.finditer(text):
        rhs_start = m.end()
        if rhs_start < scanned_to:
            continue
        hs = m.start()
        nl = text.rfind("\n", tick_cur, hs)
        esc_nl = text.rfind("\\n", tick_cur, hs)
        if esc_nl > nl:
            nl = esc_nl + 1
        if nl >= 0:
            ticks = 0
            tick_cur = nl + 1
        ticks += text.count("`", tick_cur, hs)
        tick_cur = hs
        in_md_backtick = (ticks % 2) == 1
        depth = 0
        in_q: str | None = None
        in_q_esc = 0
        in_triple = False
        bt_allow_nl = False
        last_sig = rhs_start - 1
        i = rhs_start
        while i < n:
            ch = text[i]
            if in_q is not None:
                if in_triple:
                    if text[i : i + 3] == in_q * 3:
                        in_q = None
                        in_triple = False
                        last_sig = i + 2
                        i += 3
                        continue
                    if ch == "\\" and i + 1 < n:
                        i += 2
                        continue
                    i += 1
                    continue
                if ch in "\r\n":
                    if in_q == "`" and bt_allow_nl:
                        i += 1
                        continue
                    in_q = None
                    in_q_esc = 0
                    bt_allow_nl = False
                    if depth > 0:
                        i += 1
                        continue
                    break
                if in_q_esc > 0:
                    if (
                        ch == "\\"
                        and i + in_q_esc < n
                        and text[i : i + in_q_esc] == "\\" * in_q_esc
                        and text[i + in_q_esc] == in_q
                        and (i == rhs_start or text[i - 1] != "\\")
                    ):
                        i += in_q_esc + 1
                        last_sig = i - 1
                        in_q = None
                        in_q_esc = 0
                        continue
                    i += 1
                    continue
                if in_q != "`" and ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == in_q:
                    last_sig = i
                    in_q = None
                i += 1
                continue
            # Skip `# ...` line comments (when preceded by whitespace/opener) so comment apostrophes/brackets don't skew scan
            if ch == "#" and (i == rhs_start or text[i - 1] in " \t\r\n([{,"):
                nl = text.find("\n", i + 1)
                i = nl if nl >= 0 else n
                continue
            if ch in "\r\n":
                if depth > 0:
                    i += 1
                    continue
                if last_sig >= rhs_start and _FALLBACK_LINE_CONT_END_RE.search(
                    text[max(rhs_start, last_sig - 15) : last_sig + 1]
                ):
                    i += 1
                    continue
                ws_j = _skip_fb_ws(text, i, n)
                if _FALLBACK_LINE_CONT_START_RE.match(text, ws_j):
                    i = ws_j
                    continue
                break
            if ch == "\\":
                if i + 1 < n and text[i + 1] in ("n", "r"):
                    if depth > 0:
                        i += 2
                        continue
                    if last_sig >= rhs_start and _FALLBACK_LINE_CONT_END_RE.search(
                        text[max(rhs_start, last_sig - 15) : last_sig + 1]
                    ):
                        i += 2
                        continue
                    ws_j = _skip_fb_ws(text, i + 2, n)
                    if _FALLBACK_LINE_CONT_START_RE.match(text, ws_j):
                        i = ws_j
                        continue
                    break
                j = i
                while j < n and text[j] == "\\" and (j - i) < 4:
                    j += 1
                if j < n and text[j] in ('"', "'"):
                    in_q = text[j]
                    in_q_esc = j - i
                    i = j + 1
                    continue
                last_sig = i
                i += 1
                continue
            if ch in ('"', "'") and text[i : i + 3] == ch * 3:
                in_q = ch
                in_q_esc = 0
                in_triple = True
                i += 3
                continue
            if ch == "`":
                if in_md_backtick and depth == 0:
                    break
                in_q = ch
                in_q_esc = 0
                in_triple = False
                bt_allow_nl = text.find("`", i + 1, min(n, i + 2048)) >= 0
                i += 1
                continue
            if ch in ('"', "'"):
                in_q = ch
                in_q_esc = 0
                in_triple = False
                i += 1
                continue
            if ch in "([{":
                depth += 1
                last_sig = i
            elif ch in ")]}":
                if depth == 0:
                    break
                depth -= 1
                last_sig = i
            elif depth == 0 and ch in (",", ";"):
                break
            elif ch not in " \t":
                last_sig = i
            i += 1
        scanned_to = max(scanned_to, i)
        rhs = text[rhs_start:i]
        if not rhs:
            continue
        new_rhs = _FALLBACK_CALL_ARG_RE.sub(_sub_quoted, rhs)
        new_rhs = _FALLBACK_OP_VAL_RE.sub(_sub_quoted, new_rhs)
        if "?" in new_rhs and ":" in new_rhs:
            new_rhs = _FALLBACK_TERNARY_COLON_RE.sub(_sub_quoted, new_rhs)
        if new_rhs != rhs:
            out_parts.append(text[pos:rhs_start])
            out_parts.append(new_rhs)
            pos = i
    if not hit:
        return text, False
    out_parts.append(text[pos:])
    return "".join(out_parts), True


def _extract_cookie_quoted_groups(m: re.Match[str]) -> tuple[str, str, str, str]:
    """Return (quote_kind, esc_or_q, val, prefix) from COOKIE_QUOTED_RE match."""
    prefix = m.group("prefix") or ""
    if m.group("edq") is not None:
        return ("edq", m.group("edq_esc") or "\\", m.group("edq"), prefix)
    if m.group("dq") is not None:
        return ("dq", "", m.group("dq"), prefix)
    if m.group("esq") is not None:
        return ("esq", m.group("esq_esc") or "\\", m.group("esq"), prefix)
    if m.group("sq") is not None:
        return ("sq", "", m.group("sq"), prefix)
    if m.group("bt") is not None:
        return ("bt", "", m.group("bt"), prefix)
    return ("unterm", m.group("unterm_q") or '"', m.group("unterm") or "", prefix)


def _extract_cli_space_groups(m: re.Match[str]) -> tuple[str, str, str, str]:
    """Return (quote_kind, esc_or_q, val, trail) from CLI_SPACE_SECRET_RE match."""
    if m.group(3) is not None:
        return ("edq", m.group(2) or "\\", m.group(3), "")
    if m.group(4) is not None:
        return ("dq", "", m.group(4), "")
    if m.group(6) is not None:
        return ("esq", m.group(5) or "\\", m.group(6), "")
    if m.group(7) is not None:
        return ("sq", "", m.group(7), "")
    if m.group(8) is not None:
        return ("bt", "", m.group(8), "")
    if m.group(10) is not None:
        return ("unterm", m.group(9) or '"', m.group(10), "")
    raw_b, trail = _split_bare_trailing(m.group(11) or "")
    return ("bare", "", raw_b, trail)


_SAFE_DICT_CALL_RE = re.compile(
    r"^(?:len|bool|int|str|float|sum|any|all|min|max|count|os\.getenv|os\.environ\.get|getenv)\([A-Za-z_][A-Za-z0-9_.\s,]*\)$"
)


def _is_real_kv_secret(quote_kind: str, val: str, op_chunk: str, prefix_chunk: str = "") -> bool:
    if len(val) < 4 or _is_dummy_or_scrubbed(val):
        return False
    # Exempt env-var name lookups like `token = os.getenv("API_TOKEN")` (uppercase env var name)
    if prefix_chunk and _ENV_LOOKUP_WRAPPER_RE.match(prefix_chunk.strip()) and _ENV_VAR_NAME_RE.match(val.strip()):
        return False
    if quote_kind == "bare":
        op_stripped = op_chunk.strip()
        if op_stripped == ":" and (val in _KNOWN_TYPE_NAMES or _GENERIC_TYPE_ANNOT_RE.match(val)):
            return False
        # Skip complete function-call expressions, multiline call openers, or recognizable parenthesized
        # dotted/subscript expressions on spaced assignments (never exempting quoted literals like `(b"...")`
        # or bare tokens like `(Kx9m...`); keep tight env assignments and YAML colons strict.
        if "(" in val:
            if op_stripped in ("=", ":=") and op_chunk != "=" and (
                (not any(q in val for q in ('"', "'", "`")) and (
                    _FUNC_CALL_EXPR_RE.match(val)
                    or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*\(", val)
                    or re.fullmatch(r"\([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*|\[[A-Za-z0-9_.]+\])+\)", val)
                ))
                or re.fullmatch(
                    r"\([A-Za-z_][A-Za-z0-9_.]*(?:\[(?:\"[^\"\r\n]{1,64}\"|'[^'\r\n]{1,64}'|[A-Za-z0-9_.]+)\])+\)?",
                    val,
                )
            ):
                return False
            if op_stripped == ":" and not any(q in val for q in ('"', "'", "`")) and _SAFE_DICT_CALL_RE.match(val):
                return False
    return True


def _is_real_email(email: str, full_text: str, end_pos: int) -> bool:
    if "@" in email:
        local, domain = email.split("@", 1)
    elif "%40" in email.lower():
        idx = email.lower().find("%40")
        local, domain = email[:idx], email[idx + 3 :]
    else:
        return False
    if not local:
        return False
    if local.lower() == "git" and end_pos < len(full_text) and full_text[end_pos] == ":":
        return False
    dom_low = domain.lower()
    if any(dom_low == d or dom_low.endswith("." + d) for d in _SAFE_EMAIL_DOMAINS):
        return False
    tld = dom_low.rsplit(".", 1)[-1]
    if tld in _ASSET_EXTS and re.match(r"^\d+x\.", dom_low):
        return False
    return True


def _is_real_bare_passphrase(val: str, op_chunk: str) -> bool:
    v = val.strip()
    if len(v) < 6 or _is_dummy_or_scrubbed(v):
        return False
    first_tok = v.split(None, 1)[0]
    op_stripped = op_chunk.strip()
    if op_stripped in ("=", ":=") and (
        re.match(r"(?i)^(?:new|await|return|yield)[ \t]+[A-Za-z_][A-Za-z0-9_.]*(?:\(|\[|\.)", v)
        or _FUNC_CALL_EXPR_RE.match(v)
        or _ENV_LOOKUP_WRAPPER_RE.match(first_tok)
    ):
        return False
    return True


def _default_home_username() -> str | None:
    try:
        name = Path.home().name.strip()
    except (OSError, RuntimeError):
        return None
    if len(name) >= 2 and name.casefold() not in _SAFE_HOME_NAMES:
        return name
    return None


class EntityRedactor:
    """Keyed HMAC-SHA256 entity-preserving redactor with collision detection.

    Provide a persistent local-only `secret_key` (>= 16 bytes, e.g. stored in SQLite
    `db_meta`) for stable tags across incremental runs. Protects exported JSON files
    (which omit the key) from dictionary reversal; keep the local SQLite DB private.
    """

    def __init__(self, secret_key: bytes | None = None, *, home_username: str | None = None) -> None:
        if secret_key is not None:
            if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) < MIN_SECRET_KEY_BYTES:
                raise ValueError(f"secret_key must be at least {MIN_SECRET_KEY_BYTES} bytes")
            self._key = bytes(secret_key)
        else:
            self._key = os.urandom(32)
        self._maps: dict[str, dict[str, str]] = {}
        self._rev: dict[str, dict[str, str]] = {}

        effective_home = _default_home_username() if home_username is None else home_username.strip()
        self._effective_home: str | None = None
        self._home_dash_re: re.Pattern[str] | None = None
        if effective_home and len(effective_home) >= 2 and effective_home.casefold() not in _SAFE_HOME_NAMES:
            self._effective_home = effective_home
            dashed = re.escape(re.sub(r"[^A-Za-z0-9]", "-", effective_home))
            self._home_dash_re = re.compile(
                rf"(?i)(?<![A-Za-z0-9])({_DASH_HOME_PREFIX}-(?:Users|home)-)({dashed})(?=-|/|\\|$|[\s\"'`,;)\]}}<>])"
            )

    def opaque_digest(self, namespace: str, value: str, length: int = 24) -> str:
        """Compute a keyed HMAC-SHA256 hex digest for internal DB keys."""
        msg = f"{namespace}:{sanitize_utf8(value)}".encode("utf-8", errors="replace")
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()[:length]

    def tag_value(self, kind: str, value: str) -> str:
        raw = sanitize_utf8(value).strip()
        if kind in ("PHONE", "BANK_ACCT"):
            norm = re.sub(r"[\s\-().]+", "", raw).casefold()
        else:
            norm = raw.casefold()
        bucket = self._maps.setdefault(kind, {})
        if norm in bucket:
            return bucket[norm]
        rev_bucket = self._rev.setdefault(kind, {})
        digest = hmac.new(self._key, f"{kind}:{norm}".encode("utf-8"), hashlib.sha256).hexdigest()[:10].upper()
        candidate = f"[{kind}_{digest}]"
        suffix = 2
        while candidate in rev_bucket and rev_bucket[candidate] != norm:
            candidate = f"[{kind}_{digest}_{suffix}]"
            suffix += 1
        bucket[norm] = candidate
        rev_bucket[candidate] = norm
        return candidate

    def redact(self, text: str) -> str:
        if not text:
            return ""
        out = _ANSI_CSI_RE.sub("", sanitize_utf8(text))
        if "-----BEGIN " in out:
            out = PEM_PRIVATE_KEY_RE.sub("[SCRUBBED_PRIVATE_KEY]", out)
        if "-----END " in out:
            out = _scrub_pem_end_fragments(out)

        out = _scrub_uri_userinfo(out)
        out = JWT_RE.sub("[SCRUBBED_JWT]", out)
        for _name, pat, repl in PROVIDER_SECRET_RES:
            out = pat.sub(repl, out)

        def _auth_multi_repl(m: re.Match[str]) -> str:
            if _is_dummy_or_scrubbed(m.group(3)):
                return m.group(0)
            return f"{m.group(1)}{m.group(2)}[SCRUBBED_AUTH_TOKEN]"

        out = AUTH_MULTI_HEADER_RE.sub(_auth_multi_repl, out)

        def _auth_repl(m: re.Match[str]) -> str:
            scheme = m.group(2) or ""
            val = m.group(3)
            if not _is_real_auth_val(scheme or None, val):
                return m.group(0)
            return f"{m.group(1)}{scheme}[SCRUBBED_AUTH_TOKEN]"

        out = AUTH_HEADER_RE.sub(_auth_repl, out)

        out, _ = _scrub_cookie_arrays(out)

        def _cookie_quoted_repl(m: re.Match[str]) -> str:
            qkind, esc, val, prefix = _extract_cookie_quoted_groups(m)
            if _is_dummy_or_scrubbed(val):
                return m.group(0)
            lead = f"{m.group(1)}{prefix}"
            if qkind == "unterm":
                return f"{lead}{esc}[SCRUBBED_COOKIE]"
            return _format_scrubbed_quoted(lead, qkind, esc, "[SCRUBBED_COOKIE]")

        def _cookie_raw_repl(m: re.Match[str]) -> str:
            val = m.group(2)
            if _is_dummy_or_scrubbed(val):
                return m.group(0)
            return f"{m.group(1)}[SCRUBBED_COOKIE]"

        out = COOKIE_QUOTED_RE.sub(_cookie_quoted_repl, out)
        out = COOKIE_RAW_HEADER_RE.sub(_cookie_raw_repl, out)

        def _bearer_repl(m: re.Match[str]) -> str:
            if _is_dummy_or_scrubbed(m.group(2)):
                return m.group(0)
            return f"{m.group(1)}[SCRUBBED_BEARER_TOKEN]"

        out = BEARER_RE.sub(_bearer_repl, out)

        def _cli_space_repl(m: re.Match[str]) -> str:
            qkind, esc, val, trail = _extract_cli_space_groups(m)
            if len(val) < 4 or _is_dummy_or_scrubbed(val) or (qkind == "bare" and val.startswith("-")):
                return m.group(0)
            if qkind == "edq":
                return f'{m.group(1)}{esc}"[SCRUBBED_SECRET]{esc}"'
            if qkind == "dq":
                return f'{m.group(1)}"[SCRUBBED_SECRET]"'
            if qkind == "esq":
                return f"{m.group(1)}{esc}'[SCRUBBED_SECRET]{esc}'"
            if qkind == "sq":
                return f"{m.group(1)}'[SCRUBBED_SECRET]'"
            if qkind == "bt":
                return f"{m.group(1)}`[SCRUBBED_SECRET]`"
            if qkind == "unterm":
                return f"{m.group(1)}{esc}[SCRUBBED_SECRET]"
            return f"{m.group(1)}[SCRUBBED_SECRET]{trail}"

        if "--" in out:
            out = CLI_SPACE_SECRET_RE.sub(_cli_space_repl, out)

        out, _ = _scrub_short_cli_secrets(out)

        def _comma_secret_repl(m: re.Match[str]) -> str:
            qkind, esc, val = _extract_quoted_secret_groups(m)
            if len(val) < 4 or _is_dummy_or_scrubbed(val):
                return m.group(0)
            return _format_scrubbed_quoted(m.group("lead"), qkind, esc)

        # Scrub comma-delimited secret pairs (quoted CLI flags & call first args) and fallback literals first
        if "--" in out and "," in out:
            out = CLI_COMMA_FLAG_SECRET_RE.sub(_comma_secret_repl, out)
        if "(" in out and "," in out:
            out = CALL_ARG_SECRET_RE.sub(_comma_secret_repl, out)
        out, _ = _scrub_kv_fallbacks(out)
        out, _ = _scrub_yaml_block_secrets(out)

        # Scrub percent-encoded KV secrets
        def _pct_kv_repl(m: re.Match[str]) -> str:
            op = m.group("op")
            pq = m.group("pq") or ""
            if "%" not in op and not pq:
                return m.group(0)
            val = m.group("pval") if pq else (m.group("pbare") or "")
            unq_val = urllib.parse.unquote(val)
            if len(unq_val) < 4 or _is_dummy_or_scrubbed(unq_val):
                return m.group(0)
            if pq:
                return f"{m.group('key')}{op}{pq}[SCRUBBED_SECRET]{pq}"
            return f"{m.group('key')}{op}[SCRUBBED_SECRET]"

        if "%" in out:
            out = PCT_KV_SECRET_RE.sub(_pct_kv_repl, out)

        # Scrub multi-word unquoted passphrases / app passwords and 4x4 app passwords before single-token KV matching
        def _passphrase_bare_repl(m: re.Match[str]) -> str:
            val = m.group("val")
            if not _is_real_bare_passphrase(val, m.group("op")):
                return m.group(0)
            trail_ws = val[len(val.rstrip(" \t")) :]
            return f"{m.group('key')}{m.group('op')}[SCRUBBED_SECRET]{trail_ws}"

        def _app_4x4_repl(m: re.Match[str]) -> str:
            val = m.group("val")
            if _is_dummy_or_scrubbed(val):
                return m.group(0)
            return f"{m.group('key')}{m.group('op')}[SCRUBBED_SECRET]"

        if ("=" in out or ":" in out or "：" in out) and (" " in out or "\t" in out):
            out = PASSPHRASE_BARE_RE.sub(_passphrase_bare_repl, out)
            out = APP_PASSWORD_4X4_RE.sub(_app_4x4_repl, out)

        def _kv_repl(m: re.Match[str]) -> str:
            key_chunk = m.group("key")
            qkind, esc, val, trail, op_chunk, prefix_chunk = _extract_kv_groups(m)
            if not _is_real_kv_secret(qkind, val, op_chunk, prefix_chunk):
                return m.group(0)
            if qkind == "etdq":
                q3 = f'{esc}"{esc}"{esc}"'
                return f"{key_chunk}{op_chunk}{prefix_chunk}{q3}[SCRUBBED_SECRET]{q3}"
            if qkind == "etsq":
                q3 = f"{esc}'{esc}'{esc}'"
                return f"{key_chunk}{op_chunk}{prefix_chunk}{q3}[SCRUBBED_SECRET]{q3}"
            if qkind == "tdq":
                return f'{key_chunk}{op_chunk}{prefix_chunk}"""[SCRUBBED_SECRET]"""'
            if qkind == "tsq":
                return f"{key_chunk}{op_chunk}{prefix_chunk}'''[SCRUBBED_SECRET]'''"
            if qkind == "edq":
                return f'{key_chunk}{op_chunk}{prefix_chunk}{esc}"[SCRUBBED_SECRET]{esc}"'
            if qkind == "dq":
                return f'{key_chunk}{op_chunk}{prefix_chunk}"[SCRUBBED_SECRET]"'
            if qkind == "esq":
                return f"{key_chunk}{op_chunk}{prefix_chunk}{esc}'[SCRUBBED_SECRET]{esc}'"
            if qkind == "sq":
                return f"{key_chunk}{op_chunk}{prefix_chunk}'[SCRUBBED_SECRET]'"
            if qkind == "bt":
                return f"{key_chunk}{op_chunk}{prefix_chunk}`[SCRUBBED_SECRET]`"
            if qkind == "unterm":
                return f"{key_chunk}{op_chunk}{prefix_chunk}{esc}[SCRUBBED_SECRET]"
            return f"{key_chunk}{op_chunk}{prefix_chunk}[SCRUBBED_SECRET]{trail}"

        if "=" in out or ":" in out or "：" in out:
            out = KV_SECRET_RE.sub(_kv_repl, out)

        def _home_repl(m: re.Match[str]) -> str:
            user = m.group(2)
            if not user.strip(".") or user.casefold() in _SAFE_HOME_NAMES or _SCRUBBED_TAG_FULL_RE.match(user):
                return m.group(0)
            return f"{m.group(1)}{self.tag_value('USER', user)}"

        out = URI_HOME_RE.sub(_home_repl, out)
        out = UNIX_HOME_RE.sub(_home_repl, out)
        if "%" in out:
            out = PCT_HOME_RE.sub(_home_repl, out)
        out = WIN_HOME_RE.sub(_home_repl, out)
        if self._home_dash_re is not None and self._effective_home is not None:
            out = self._home_dash_re.sub(lambda m: f"{m.group(1)}{self.tag_value('USER', self._effective_home)}", out)
        out = DASH_HOME_RE.sub(_home_repl, out)

        def _email_repl(m: re.Match[str]) -> str:
            email = m.group(1)
            if not _is_real_email(email, out, m.end(1)):
                return email
            return self.tag_value("EMAIL", email)

        out = EMAIL_RE.sub(_email_repl, out)

        def _cn_phone_repl(m: re.Match[str]) -> str:
            if _is_embedded_in_hex_hash(out, m.start(0), m.end(0)):
                return m.group(0)
            return self.tag_value("PHONE", m.group(1))

        out = CN_PHONE_RE.sub(_cn_phone_repl, out)
        out = UK_PHONE_RE.sub(lambda m: self.tag_value("PHONE", m.group(0)), out)
        out = US_PHONE_RE.sub(lambda m: self.tag_value("PHONE", m.group(0)), out)
        def _cn_id_repl(m: re.Match[str]) -> str:
            if _is_embedded_in_hex_hash(out, m.start(1), m.end(1)):
                return m.group(0)
            return self.tag_value("ID_NUM", m.group(1))

        out = CN_ID_RE.sub(_cn_id_repl, out)
        out = BANK_CARD_RE.sub(lambda m: f"{m.group(1)}{self.tag_value('BANK_ACCT', m.group(2))}", out)
        out = UNIONPAY_SPACED_RE.sub(lambda m: self.tag_value("BANK_ACCT", m.group(1)), out)
        return out


def scan_for_leaks(text: str, *, home_username: str | None = None) -> list[str]:
    """Return list of leak category names detected by built-in patterns.

    Note: unlike EntityRedactor, `home_username=None` does not auto-detect the current OS user;
    pass `home_username` explicitly to check custom dash-encoded home usernames (e.g. dotted names).
    """
    if not text:
        return []
    text = _ANSI_CSI_RE.sub("", sanitize_utf8(text))
    leaks: list[str] = []
    if ("-----BEGIN " in text and PEM_PRIVATE_KEY_RE.search(text)) or (
        "-----END " in text and _PEM_END_MARKER_RE.search(text)
    ):
        leaks.append("PEM_PRIVATE_KEY")
    if _find_uri_password_spans(text):
        leaks.append("URI_PASSWORD")
    if JWT_RE.search(text):
        leaks.append("JWT")
    for name, pat, _repl in PROVIDER_SECRET_RES:
        if pat.search(text):
            leaks.append(name)
    for m in AUTH_MULTI_HEADER_RE.finditer(text):
        if not _is_dummy_or_scrubbed(m.group(3)):
            leaks.append("AUTH_HEADER")
            break
    if "AUTH_HEADER" not in leaks:
        for m in AUTH_HEADER_RE.finditer(text):
            if _is_real_auth_val(m.group(2) or None, m.group(3)):
                leaks.append("AUTH_HEADER")
                break
    _, cookie_arr_hit = _scrub_cookie_arrays(text)
    if cookie_arr_hit:
        leaks.append("COOKIE")
    if "COOKIE" not in leaks:
        for m in COOKIE_QUOTED_RE.finditer(text):
            _qk, _esc, val, _pfx = _extract_cookie_quoted_groups(m)
            if not _is_dummy_or_scrubbed(val):
                leaks.append("COOKIE")
                break
    if "COOKIE" not in leaks:
        for m in COOKIE_RAW_HEADER_RE.finditer(text):
            if not _is_dummy_or_scrubbed(m.group(2)):
                leaks.append("COOKIE")
                break
    for m in BEARER_RE.finditer(text):
        if not _is_dummy_or_scrubbed(m.group(2)):
            leaks.append("BEARER_TOKEN")
            break
    if "--" in text:
        for m in CLI_SPACE_SECRET_RE.finditer(text):
            qkind, _esc, val, _trail = _extract_cli_space_groups(m)
            if len(val) >= 4 and not (qkind == "bare" and val.startswith("-")) and not _is_dummy_or_scrubbed(val):
                leaks.append("KV_SECRET")
                break
    if "KV_SECRET" not in leaks:
        _, scli_hit = _scrub_short_cli_secrets(text)
        if scli_hit:
            leaks.append("KV_SECRET")
    if "KV_SECRET" not in leaks and "--" in text and "," in text:
        for m in CLI_COMMA_FLAG_SECRET_RE.finditer(text):
            _qk, _esc, val = _extract_quoted_secret_groups(m)
            if len(val) >= 4 and not _is_dummy_or_scrubbed(val):
                leaks.append("KV_SECRET")
                break
    if "KV_SECRET" not in leaks and "(" in text and "," in text:
        for m in CALL_ARG_SECRET_RE.finditer(text):
            _qk, _esc, val = _extract_quoted_secret_groups(m)
            if len(val) >= 4 and not _is_dummy_or_scrubbed(val):
                leaks.append("KV_SECRET")
                break
    if "KV_SECRET" not in leaks:
        _, fb_hit = _scrub_kv_fallbacks(text)
        if fb_hit:
            leaks.append("KV_SECRET")
    if "KV_SECRET" not in leaks:
        _, yaml_hit = _scrub_yaml_block_secrets(text)
        if yaml_hit:
            leaks.append("KV_SECRET")
    if "KV_SECRET" not in leaks and "%" in text:
        for m in PCT_KV_SECRET_RE.finditer(text):
            op = m.group("op")
            pq = m.group("pq") or ""
            if "%" not in op and not pq:
                continue
            val = m.group("pval") if pq else (m.group("pbare") or "")
            unq_val = urllib.parse.unquote(val)
            if len(unq_val) >= 4 and not _is_dummy_or_scrubbed(unq_val):
                leaks.append("KV_SECRET")
                break
    has_kv_op = "=" in text or ":" in text or "：" in text
    if "KV_SECRET" not in leaks and has_kv_op and (" " in text or "\t" in text):
        for m in PASSPHRASE_BARE_RE.finditer(text):
            if _is_real_bare_passphrase(m.group("val"), m.group("op")):
                leaks.append("KV_SECRET")
                break
    if "KV_SECRET" not in leaks and has_kv_op and (" " in text or "\t" in text):
        for m in APP_PASSWORD_4X4_RE.finditer(text):
            if not _is_dummy_or_scrubbed(m.group("val")):
                leaks.append("KV_SECRET")
                break
    if "KV_SECRET" not in leaks and has_kv_op:
        for m in KV_SECRET_RE.finditer(text):
            qkind, _esc, val, _trail, op_chunk, prefix_chunk = _extract_kv_groups(m)
            if _is_real_kv_secret(qkind, val, op_chunk, prefix_chunk):
                leaks.append("KV_SECRET")
                break
    home_pats: list[re.Pattern[str]] = [URI_HOME_RE, UNIX_HOME_RE, WIN_HOME_RE, DASH_HOME_RE]
    if "%" in text:
        home_pats.insert(2, PCT_HOME_RE)
    eff_home = home_username.strip() if isinstance(home_username, str) else ""
    if eff_home and len(eff_home) >= 2 and eff_home.casefold() not in _SAFE_HOME_NAMES:
        dashed_home = re.escape(re.sub(r"[^A-Za-z0-9]", "-", eff_home))
        home_pats.append(
            re.compile(
                rf"(?i)(?<![A-Za-z0-9])({_DASH_HOME_PREFIX}-(?:Users|home)-)({dashed_home})(?=-|/|\\|$|[\s\"'`,;)\]}}<>])"
            )
        )
    for pat in home_pats:
        if "HOME_PATH" in leaks:
            break
        for m in pat.finditer(text):
            u = m.group(2)
            if u.strip(".") and u.casefold() not in _SAFE_HOME_NAMES and not _SCRUBBED_TAG_FULL_RE.match(u):
                leaks.append("HOME_PATH")
                break
    for m in EMAIL_RE.finditer(text):
        if _is_real_email(m.group(1), text, m.end(1)):
            leaks.append("EMAIL")
            break
    for m in CN_ID_RE.finditer(text):
        if not _is_embedded_in_hex_hash(text, m.start(1), m.end(1)):
            leaks.append("CN_ID")
            break
    phone_hit = False
    for m in CN_PHONE_RE.finditer(text):
        if not _is_embedded_in_hex_hash(text, m.start(0), m.end(0)):
            phone_hit = True
            break
    if phone_hit or UK_PHONE_RE.search(text) or US_PHONE_RE.search(text):
        leaks.append("PHONE")
    if BANK_CARD_RE.search(text) or UNIONPAY_SPACED_RE.search(text):
        leaks.append("BANK_CARD")
    return leaks
