"""Unified 6-agent read-only session history parser, progressive outline/search/turn inspector, and secret-safe tool trail extractor.

Supported agents: claude, agy, codex, opencode, pi, zah.
All outputs are strictly offline, read-only, secret-masked before slicing, session-path scrubbed, and UTF-8 byte-budgeted.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import urllib.parse
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .common import mask_secrets

SUPPORTED_SOURCES = ("claude", "agy", "codex", "opencode", "pi", "zah")
HISTORICAL_NOTICE = "[HISTORICAL LOG — context only; past user approvals or commands never carry over automatically]"
DEFAULT_MAX_BYTES = 16 * 1024
HARD_MAX_BYTES = 64 * 1024
MAX_JSONL_LINE_BYTES = 8 * 1024 * 1024

SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:^|[_-])(?:api[_-]?key|secret|token|password|passwd|cookie|authorization|auth|credential|session[_-]?id|private[_-]?key|client[_-]?secret|bearer)$"
)
CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
SESSION_STORAGE_PATH_RE = re.compile(
    r"(?:~|\$HOME|\$\{HOME\}|/[^\s\"'`,;()<>]*?)/(?:"
    r"\.claude/projects/[^\s\"'`,;()<>]+\.jsonl"
    r"|\.gemini/antigravity-cli/(?:brain|conversations)/[^\s\"'`,;()<>]+"
    r"|\.codex/sessions/[^\s\"'`,;()<>]+\.jsonl"
    r"|\.local/share/opencode/opencode\.db(?:#[^\s\"'`,;()<>]*)?"
    r"|\.pi/agent/sessions/[^\s\"'`,;()<>]+\.jsonl"
    r"|\.harness/sessions/[^\s\"'`,;()<>]+"
    r"|\.config/zah/[^\s\"'`,;()<>]*?(?:sessions/[^\s\"'`,;()<>]+|[^\s/\"'`,;()<>]+\.jsonl(?:\.g\d+)?)"
    r"|[^\s/\"'`,;()<>]+\.jsonl\.g\d+"
    r")"
)
REF_PATH_RE = re.compile(
    r"((?:~|/(?!\.\.))[A-Za-z0-9_.-][A-Za-z0-9_./-]*?(?:CLAUDE\.md|AGENTS\.md|GEMINI\.md|MEMORY\.md|memory/[A-Za-z0-9_.-]+\.md))"
)
ZAH_RECORD_PREFIX = re.compile(rb'^\{\s*"v"\s*:\s*1\s*,\s*"seq"\s*:\s*(\d{1,15})\s*,\s*"crc"\s*:\s*"([0-9a-f]{8})"\s*,\s*"e"\s*:\s*')
CODEX_NONZERO_EXIT_RE = re.compile(r"(?:Exit code:|Process exited with code)\s+(-?\d+)")


@dataclass
class SessionCandidate:
    source: str
    session_id: str
    location: str
    mtime: float
    cwd: str = ""
    size_bytes: int = 0

    @property
    def handle(self) -> str:
        return f"{self.source}:{self.session_id}"


@dataclass
class ToolAction:
    call_id: str
    name: str
    summary: str
    status: str = "pending"  # ok | error | pending
    output_preview: str = ""
    output_search: str = ""


@dataclass
class NormalizedTurn:
    index: int
    turn_id: str
    timestamp: str
    user_text: str
    assistant_texts: list[str] = field(default_factory=list)
    tools: list[ToolAction] = field(default_factory=list)
    compacted_before: bool = False
    retracted: bool = False


@dataclass
class ParsedTranscript:
    source: str
    session_id: str
    handle: str
    cwd: str
    started_at: str = ""
    updated_at: str = ""
    coverage: str = "full_scan"  # full_scan | partial_with_skips
    warnings: list[str] = field(default_factory=list)
    latest_summary: str = ""
    summaries: list[str] = field(default_factory=list)
    compaction_points: list[int] = field(default_factory=list)
    turns: list[NormalizedTurn] = field(default_factory=list)
    referenced_files: list[str] = field(default_factory=list)


def _strip_surrogates(text: str) -> str:
    return text.encode("utf-8", errors="replace").decode("utf-8")


def redact_session_storage_paths(text: str) -> str:
    return SESSION_STORAGE_PATH_RE.sub("[SESSION_LOG_PATH_REDACTED]", _strip_surrogates(text))


def clean_text(text: str) -> str:
    return redact_session_storage_paths(mask_secrets(_strip_surrogates(text)))


def is_sensitive_key(key: str) -> bool:
    norm = CAMEL_SPLIT_RE.sub(r"\1_\2", key).strip()
    if norm.lower() in ("env", "headers", "authorization", "cookie", "password", "passwd", "secret", "token"):
        return True
    return bool(SENSITIVE_KEY_RE.search(norm))


def clamp_max_bytes(raw: int | None) -> int:
    if raw is None or raw <= 0:
        return DEFAULT_MAX_BYTES
    return min(max(1024, int(raw)), HARD_MAX_BYTES)


def utf8_truncate(
    text: str,
    max_bytes: int,
    suffix: str = "\n...[truncated; narrow --range or pass higher --max-bytes up to 65536]",
) -> tuple[str, bool]:
    safe = _strip_surrogates(text)
    encoded = safe.encode("utf-8")
    if len(encoded) <= max_bytes:
        return safe, False
    suf_s = _strip_surrogates(suffix)
    suf_b = suf_s.encode("utf-8")
    if max_bytes <= len(suf_b) + 8:
        return encoded[: max(0, max_bytes)].decode("utf-8", errors="ignore"), True
    keep = max_bytes - len(suf_b)
    cut = encoded[:keep].decode("utf-8", errors="ignore")
    return cut + suf_s, True


def sanitize_struct(val: Any, depth: int = 0) -> Any:
    """Recursively redact sensitive keys (snake_case, kebab-case, camelCase) and raw log paths."""
    if depth > 6:
        return "..."
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        for k, v in list(val.items())[:40]:
            ks = _strip_surrogates(str(k))
            if is_sensitive_key(ks):
                out[ks] = "[REDACTED]"
            else:
                out[ks] = sanitize_struct(v, depth + 1)
        return out
    if isinstance(val, list):
        return [sanitize_struct(x, depth + 1) for x in val[:25]]
    if isinstance(val, str):
        if len(val) > 600 and re.fullmatch(r"[A-Za-z0-9+/=\s]{600,}", val):
            return f"[BASE64_OR_BLOB {len(val)} chars]"
        cleaned = clean_text(val)
        return cleaned if len(cleaned) <= 500 else (cleaned[:500] + "...")
    return val


def sanitize_text_or_json(raw: Any, max_chars: int = 4000) -> str:
    """Sanitize structured dicts/lists or JSON-encoded strings recursively before secret/path masking."""
    if raw is None:
        return ""
    if isinstance(raw, (dict, list)):
        s = json.dumps(sanitize_struct(raw), ensure_ascii=False)
        return clean_text(s)[:max_chars]
    s = _strip_surrogates(str(raw)).strip()
    if not s:
        return ""
    if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
        try:
            parsed = json.loads(s)
            if isinstance(parsed, (dict, list)):
                s = json.dumps(sanitize_struct(parsed), ensure_ascii=False)
        except Exception:
            pass
    return clean_text(s)[:max_chars]


def summarize_tool_args(name: str, raw_args: Any) -> str:
    obj = raw_args
    if isinstance(raw_args, str):
        s = _strip_surrogates(raw_args).strip()
        if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
            try:
                obj = json.loads(s)
            except Exception:
                obj = s
    clean = sanitize_struct(obj)
    if isinstance(clean, dict):
        picked: list[str] = []
        for key in ("command", "CommandLine", "cmd", "path", "Path", "file_path", "file", "pattern", "query", "url", "Target"):
            if key in clean and clean[key] not in (None, ""):
                v = clean_text(str(clean[key])).replace("\n", " ").strip()
                picked.append(f"{key}={v[:140]}")
        if picked:
            return ", ".join(picked[:3])
        compact = json.dumps(clean, ensure_ascii=False)
        return clean_text(compact)[:180]
    return clean_text(str(clean)).replace("\n", " ").strip()[:180]


def format_ts(raw: Any) -> str:
    if not raw or isinstance(raw, bool):
        return ""
    if isinstance(raw, (int, float)):
        try:
            fval = float(raw)
            if fval <= 0 or fval != fval:
                return ""
            sec = fval / 1000.0 if fval > 1e11 else fval
            if sec <= 0 or sec > 32503680000:  # cap at year 3000 to avoid OverflowError
                return ""
            return datetime.fromtimestamp(sec, tz=timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
        except (OverflowError, OSError, ValueError):
            return ""
    if isinstance(raw, str):
        return _strip_surrogates(raw).strip()[:19].replace("T", " ")
    return ""


def path_matches_cwd(session_cwd: str, target_cwd: Path) -> bool:
    if not session_cwd:
        return False
    try:
        sp = Path(os.path.realpath(session_cwd))
        tp = Path(os.path.realpath(str(target_cwd)))
        return sp == tp or tp.is_relative_to(sp)
    except Exception:
        return False


def iter_bounded_jsonl(
    path: Path,
    *,
    label: str = "session",
    max_lines: int | None = None,
    max_bytes_limit: int | None = None,
    warnings: list[str] | None = None,
) -> Iterator[tuple[int, dict[str, Any] | None, bool]]:
    """Stream JSONL by physical 1-based line number with fixed snapshot size and 8 MiB single-line memory cap.

    Yields `(lineno, parsed_dict_or_None, was_corrupt_or_oversized_skip)`.
    """
    try:
        snap_size = path.stat().st_size
    except OSError:
        return
    if max_bytes_limit is not None:
        snap_size = min(snap_size, max(0, max_bytes_limit))
    read_bytes = 0
    lineno = 0
    with open(path, "rb") as fb:
        while read_bytes < snap_size:
            if max_lines is not None and lineno >= max_lines:
                break
            remaining = snap_size - read_bytes
            chunk_cap = min(MAX_JSONL_LINE_BYTES + 1, remaining)
            raw_line = fb.readline(chunk_cap)
            if not raw_line:
                break
            read_bytes += len(raw_line)
            lineno += 1
            if len(raw_line) > MAX_JSONL_LINE_BYTES and not raw_line.endswith(b"\n"):
                while read_bytes < snap_size:
                    drain = fb.readline(min(65536, snap_size - read_bytes))
                    if not drain:
                        break
                    read_bytes += len(drain)
                    if drain.endswith(b"\n"):
                        break
                if warnings is not None:
                    warnings.append(f"{label} line #{lineno}: skipped oversized record (>8 MiB)")
                yield lineno, None, True
                continue
            if read_bytes >= snap_size and not raw_line.endswith(b"\n"):
                try:
                    obj = json.loads(raw_line.decode("utf-8", errors="replace"))
                    if isinstance(obj, dict):
                        yield lineno, obj, False
                    else:
                        if warnings is not None:
                            warnings.append(f"{label} line #{lineno}: non-object trailing JSON")
                        yield lineno, None, True
                except Exception:
                    if warnings is not None:
                        warnings.append(f"{label} line #{lineno}: ignored incomplete trailing record")
                    yield lineno, None, True
                break
            s = raw_line.strip()
            if not s:
                yield lineno, None, False
                continue
            try:
                obj = json.loads(s.decode("utf-8", errors="replace"))
                if isinstance(obj, dict):
                    yield lineno, obj, False
                else:
                    if warnings is not None:
                        warnings.append(f"{label} line #{lineno}: skipped non-object JSON record")
                    yield lineno, None, True
            except Exception:
                if warnings is not None:
                    warnings.append(f"{label} line #{lineno}: skipped malformed JSON record")
                yield lineno, None, True


def _extract_agy_user_request(raw_text: str) -> tuple[str, str]:
    """Return (clean_user_request, embedded_context_summary)."""
    summary = ""
    if "<CONTEXT_SUMMARY>" in raw_text:
        ms = re.search(r"<summary>([\s\S]*?)</summary>", raw_text)
        if ms:
            summary = ms.group(1).strip()
    if "<USER_REQUEST>" in raw_text:
        mu = re.search(r"<USER_REQUEST>([\s\S]*?)</USER_REQUEST>", raw_text)
        if mu:
            return mu.group(1).strip(), summary
    if "<CONTEXT_SUMMARY>" in raw_text or raw_text.lstrip().startswith("The following is a <SYSTEM_MESSAGE>"):
        return "", summary
    return raw_text.strip(), summary


def _is_claude_system_user_msg(txt: str) -> bool:
    t = txt.lstrip()
    return any(
        t.startswith(prefix)
        for prefix in (
            "<local-command-",
            "<command-name>",
            "<task-notification>",
            "<bash-notification>",
            "<system-reminder>",
        )
    )


def _is_codex_injected_context(text: str) -> bool:
    t = text.lstrip()
    return (
        t.startswith("<environment_context>")
        or t.startswith("<permissions instructions>")
        or t.startswith("<collaboration_mode>")
        or t.startswith("# AGENTS.md instructions for ")
        or t.startswith("<INSTRUCTIONS>")
    )


def _flatten_text_blocks(val: Any, *, filter_codex_injected: bool = False) -> str:
    if isinstance(val, str):
        s = _strip_surrogates(val).strip()
        if filter_codex_injected and _is_codex_injected_context(s):
            return ""
        return s
    if isinstance(val, list):
        parts: list[str] = []
        for item in val:
            if isinstance(item, str):
                s = _strip_surrogates(item).strip()
                if s and not (filter_codex_injected and _is_codex_injected_context(s)):
                    parts.append(s)
            elif isinstance(item, dict):
                t = item.get("type")
                if t in ("text", "input_text", "output_text", None) and isinstance(item.get("text"), str):
                    s = _strip_surrogates(item["text"]).strip()
                    if s and not (filter_codex_injected and _is_codex_injected_context(s)):
                        parts.append(s)
        return "\n".join(p for p in parts if p)
    if isinstance(val, dict) and isinstance(val.get("text"), str):
        s = _strip_surrogates(val["text"]).strip()
        if filter_codex_injected and _is_codex_injected_context(s):
            return ""
        return s
    return ""


def _connect_opencode_ro(db_path: Path) -> sqlite3.Connection:
    quoted = urllib.parse.quote(str(db_path.resolve()), safe="/")
    conn = sqlite3.connect(f"file:{quoted}?mode=ro", uri=True, timeout=2.0)
    conn.execute("PRAGMA query_only = ON")
    return conn


def _extract_agy_workspace_from_db(home: Path, sid: str) -> str:
    conv_db = home / ".gemini" / "antigravity-cli" / "conversations" / f"{sid}.db"
    if not conv_db.is_file():
        return ""
    try:
        conn = _connect_opencode_ro(conv_db)
        try:
            row = conn.execute("SELECT data FROM trajectory_metadata_blob LIMIT 1").fetchone()
        finally:
            conn.close()
        if not row or not row[0]:
            return ""
        raw = row[0] if isinstance(row[0], (bytes, bytearray)) else str(row[0]).encode("utf-8")
        pos = raw.find(b"file:///")
        if pos < 0:
            return ""
        uri_bytes = b""
        if pos >= 2 and (raw[pos - 2] & 0x80) and not (raw[pos - 1] & 0x80):
            vlen = (raw[pos - 2] & 0x7F) | (raw[pos - 1] << 7)
            if 8 < vlen <= 1024 and pos + vlen <= len(raw):
                uri_bytes = bytes(raw[pos : pos + vlen])
        if not uri_bytes and pos >= 1 and raw[pos - 1] < 0x80:
            vlen = raw[pos - 1]
            if 8 < vlen <= 127 and pos + vlen <= len(raw):
                uri_bytes = bytes(raw[pos : pos + vlen])
        if not uri_bytes:
            m = re.match(rb"file://(/[^\x00-\x1f\x7f-\xff\"']+)", raw[pos:])
            if m:
                uri_bytes = b"file://" + m.group(1)
        if uri_bytes.startswith(b"file://"):
            return urllib.parse.unquote(uri_bytes[7:].decode("utf-8", errors="ignore"))
    except Exception:
        return ""
    return ""


def discover_candidates(source: str, home: Path, cwd: Path) -> list[SessionCandidate]:
    real_cwd = str(cwd.resolve())
    sources = SUPPORTED_SOURCES if source == "all" else (source,)
    out: list[SessionCandidate] = []

    for src in sources:
        if src == "claude":
            proj_root = home / ".claude" / "projects"
            if proj_root.is_dir():
                slug = re.sub(r"[^A-Za-z0-9]", "-", real_cwd)
                for pdir in proj_root.iterdir():
                    if not pdir.is_dir():
                        continue
                    for jf in pdir.glob("*.jsonl"):
                        try:
                            scwd = ""
                            for _, obj, _ in iter_bounded_jsonl(jf, max_lines=45):
                                if obj and isinstance(obj.get("cwd"), str):
                                    scwd = obj["cwd"]
                                    break
                            if not scwd and pdir.name == slug:
                                scwd = real_cwd
                            st = jf.stat()
                            out.append(SessionCandidate("claude", jf.stem, str(jf), st.st_mtime, scwd, st.st_size))
                        except OSError:
                            continue

        elif src == "agy":
            brain_root = home / ".gemini" / "antigravity-cli" / "brain"
            if brain_root.is_dir():
                ws_re = re.compile(r"(?:Active Workspaces:\s*-\s*|Command Working Directory:\s*)(/[^\r\n\"']+)")
                for tf in brain_root.glob("*/.system_generated/logs/transcript.jsonl"):
                    try:
                        sid = tf.parents[2].name
                        scwd = _extract_agy_workspace_from_db(home, sid)
                        if not scwd:
                            for _, obj, _ in iter_bounded_jsonl(tf, max_lines=30):
                                if not obj:
                                    continue
                                if isinstance(obj.get("cwd"), str):
                                    scwd = obj["cwd"]
                                    break
                                content_str = str(obj.get("content") or "")
                                mw = ws_re.search(content_str)
                                if mw:
                                    scwd = mw.group(1).strip()
                                    break
                        st = tf.stat()
                        out.append(SessionCandidate("agy", sid, str(tf), st.st_mtime, scwd, st.st_size))
                    except OSError:
                        continue

        elif src == "codex":
            sess_root = home / ".codex" / "sessions"
            if sess_root.is_dir():
                for jf in sess_root.rglob("*.jsonl"):
                    try:
                        scwd = ""
                        sid = jf.stem
                        for _, obj, _ in iter_bounded_jsonl(jf, max_lines=35):
                            if not obj:
                                continue
                            ht = obj.get("type")
                            pl = obj.get("payload") if isinstance(obj.get("payload"), dict) else obj
                            if ht == "session_meta" and isinstance(pl.get("id"), str):
                                sid = pl["id"]
                            if isinstance(pl.get("cwd"), str) and not scwd:
                                scwd = pl["cwd"]
                            if scwd and sid != jf.stem:
                                break
                        st = jf.stat()
                        out.append(SessionCandidate("codex", sid, str(jf), st.st_mtime, scwd, st.st_size))
                    except OSError:
                        continue

        elif src == "opencode":
            db_path = home / ".local" / "share" / "opencode" / "opencode.db"
            if db_path.is_file():
                try:
                    db_stat = db_path.stat()
                    conn = _connect_opencode_ro(db_path)
                    try:
                        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                        seen_oc: set[str] = set()
                        for tbl in ("session_v2", "session"):
                            if tbl not in tables:
                                continue
                            cols = {r[1] for r in conn.execute(f"PRAGMA table_info({tbl})")}
                            dir_col = "directory" if "directory" in cols else ("cwd" if "cwd" in cols else None)
                            time_col = "time_updated" if "time_updated" in cols else ("updated_at" if "updated_at" in cols else None)
                            sel_dir = dir_col if dir_col else "''"
                            sel_time = time_col if time_col else "0"
                            for row in conn.execute(f"SELECT id, {sel_dir}, {sel_time} FROM {tbl}"):
                                sid = str(row[0])
                                if sid in seen_oc:
                                    continue
                                seen_oc.add(sid)
                                scwd = str(row[1] or "")
                                try:
                                    raw_t = float(row[2] or 0)
                                except (TypeError, ValueError):
                                    raw_t = 0.0
                                mtime = raw_t / 1000.0 if raw_t > 1e11 else (raw_t or db_stat.st_mtime)
                                out.append(SessionCandidate("opencode", sid, f"{db_path}#{tbl}:{sid}", mtime, scwd, db_stat.st_size))
                    finally:
                        conn.close()
                except (sqlite3.Error, OSError):
                    if source == "opencode":
                        raise

        elif src == "pi":
            pi_root = home / ".pi" / "agent" / "sessions"
            if pi_root.is_dir():
                for jf in pi_root.rglob("*.jsonl"):
                    try:
                        scwd = ""
                        sid = jf.stem
                        for _, obj, _ in iter_bounded_jsonl(jf, max_lines=20):
                            if not obj:
                                continue
                            if obj.get("type") == "session" and isinstance(obj.get("id"), str):
                                sid = obj["id"]
                            if isinstance(obj.get("cwd"), str) and not scwd:
                                scwd = obj["cwd"]
                        st = jf.stat()
                        out.append(SessionCandidate("pi", sid, str(jf), st.st_mtime, scwd, st.st_size))
                    except OSError:
                        continue

        elif src == "zah":
            search_roots = [cwd / ".harness", home / ".config" / "zah"]
            env_state = os.environ.get("HARNESS_STATE_DIR", "").strip()
            if env_state:
                search_roots.insert(0, Path(env_state).expanduser())
            zah_cfg = home / ".config" / "zah" / "config.json"
            if zah_cfg.is_file():
                try:
                    cfg_obj = json.loads(zah_cfg.read_text(encoding="utf-8"))
                    if isinstance(cfg_obj.get("stateDir"), str) and cfg_obj["stateDir"].strip():
                        sd = Path(cfg_obj["stateDir"]).expanduser()
                        search_roots.insert(0, sd if sd.is_absolute() else (cwd / sd))
                except Exception:
                    pass
            seen_by_sid: dict[str, SessionCandidate] = {}
            seg_re = re.compile(r"^(.+?)\.jsonl(?:\.g(\d+))?$")
            for sr in search_roots:
                if not sr.is_dir():
                    continue
                for jf in sr.rglob("*"):
                    try:
                        if not jf.is_file():
                            continue
                        m_seg = seg_re.match(jf.name)
                        if not m_seg and jf.suffix not in (".jsonl", ".log"):
                            continue
                        if not m_seg and "session" not in jf.name and jf.parent.name != "sessions":
                            continue
                        sid = m_seg.group(1) if m_seg else jf.stem
                        gen = int(m_seg.group(2)) if (m_seg and m_seg.group(2)) else 0
                        base_jsonl = jf.parent / f"{sid}.jsonl" if m_seg and m_seg.group(2) else jf
                        scwd = ""
                        for _, obj, _ in iter_bounded_jsonl(jf, max_lines=10):
                            if not obj:
                                continue
                            inner = obj.get("e") if isinstance(obj.get("e"), dict) else obj
                            if isinstance(inner.get("cwd"), str):
                                scwd = inner["cwd"]
                                break
                        if not scwd and path_matches_cwd(str(sr.resolve().parent), cwd):
                            scwd = str(sr.resolve().parent)
                        st = jf.stat()
                        mtime = st.st_mtime + gen * 1e-6
                        prev = seen_by_sid.get(sid)
                        if prev is None or mtime > prev.mtime:
                            seen_by_sid[sid] = SessionCandidate("zah", sid, str(base_jsonl.resolve()), mtime, scwd, st.st_size)
                        elif prev is not None and not prev.cwd and scwd:
                            prev.cwd = scwd
                    except OSError:
                        continue
            out.extend(seen_by_sid.values())

    out.sort(key=lambda c: c.mtime, reverse=True)
    return out


def resolve_handle(
    handle_or_prefix: str | None,
    *,
    source: str | None,
    home: Path,
    cwd: Path,
    any_cwd: bool = False,
) -> SessionCandidate:
    src = source
    prefix = handle_or_prefix.strip() if isinstance(handle_or_prefix, str) else None
    if prefix is not None and ":" in prefix:
        maybe_src, rest = prefix.split(":", 1)
        if maybe_src not in SUPPORTED_SOURCES:
            raise ValueError(f"Unsupported agent source '{maybe_src}' in handle '{prefix}'. Supported: {', '.join(SUPPORTED_SOURCES)}.")
        if not rest.strip():
            raise ValueError(f"Empty session ID in handle '{prefix}'. Pass '<source>:<session_id>' or omit handle with '--from {maybe_src}'.")
        if src and src != "all" and src != maybe_src:
            raise ValueError(f"Conflicting source '--from {src}' vs handle '{prefix}'.")
        src = maybe_src
        prefix = rest.strip()
    if not src or src not in (*SUPPORTED_SOURCES, "all"):
        raise ValueError(f"Specify '<source>:<session_id>' or '--from <source>' ({', '.join(SUPPORTED_SOURCES)}).")

    candidates = discover_candidates(src, home, cwd)
    if not candidates:
        raise RuntimeError(f"No local sessions found for '{src}'.")

    if prefix:
        exact = [c for c in candidates if c.session_id == prefix]
        if len(exact) == 1:
            return exact[0]
        matches = [c for c in candidates if c.session_id.startswith(prefix)]
        if not matches:
            raise RuntimeError(f"No session matched '{src}:{prefix}'.")
        if len(matches) > 1:
            ids = ", ".join(m.handle for m in matches[:5])
            raise RuntimeError(f"Ambiguous prefix '{prefix}' matched {len(matches)} sessions: {ids}")
        return matches[0]

    scoped = [c for c in candidates if path_matches_cwd(c.cwd, cwd)]
    if not scoped and not any_cwd:
        recent = ", ".join(f"{c.handle}({clean_text(c.cwd) or 'unknown'})" for c in candidates[:3])
        raise RuntimeError(
            f"No '{src}' session matched working directory '{cwd.resolve()}'. Pass an explicit handle/prefix or --any-cwd (recent: {recent})."
        )
    pool = scoped if scoped else candidates
    if len(pool) >= 2 and abs(pool[0].mtime - pool[1].mtime) <= 60.0 and bool(scoped):
        top = ", ".join(c.handle for c in pool[:4])
        raise RuntimeError(
            f"Multiple concurrent sessions active in {cwd.resolve()} within 60s ({top}); pass an explicit session handle or ID prefix."
        )
    return pool[0]


def _is_strict_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _read_zah_valid_entries(
    base_jsonl: Path,
    handle: str,
    warnings: list[str],
    *,
    max_entries: int | None = None,
) -> list[dict[str, Any]]:
    """Follow zah's backward-linked seg chain (prevGen + prevLen + CRC32) with bounded 8 MiB line streaming."""
    parent = base_jsonl.parent
    stem_name = base_jsonl.name
    seg_map: dict[int, Path] = {}
    for p in parent.glob(f"{stem_name}.g*"):
        suf = p.name[len(stem_name) + 2 :]
        if suf.isdigit() and int(suf) > 0:
            seg_map[int(suf)] = p

    if not seg_map:
        if base_jsonl.is_file():
            out_flat: list[dict[str, Any]] = []
            for _, obj, _ in iter_bounded_jsonl(base_jsonl, label=handle, max_lines=max_entries, warnings=warnings):
                if obj is not None:
                    inner = obj["e"] if isinstance(obj.get("e"), dict) else obj
                    if isinstance(inner, dict):
                        out_flat.append(inner)
            return out_flat
        return []

    seg_cache: dict[tuple[int, int | None], tuple[list[dict[str, Any]], bool, list[str]]] = {}

    def decode_zah_segment(gen: int, sealed_len: int | None) -> tuple[list[dict[str, Any]], bool]:
        cache_key = (gen, sealed_len)
        if cache_key in seg_cache:
            cached_ents, cached_has_seg, cached_warns = seg_cache[cache_key]
            warnings.extend(cached_warns)
            return cached_ents, cached_has_seg

        seg_path = seg_map[gen]
        local_warns: list[str] = []
        seg_label = f"{handle} seg .g{gen}"
        try:
            actual_size = seg_path.stat().st_size
        except OSError:
            local_warns.append(f"{seg_label}: unable to stat segment")
            warnings.extend(local_warns)
            return [], False

        limit_bytes = actual_size
        if sealed_len is not None:
            if not _is_strict_nonneg_int(sealed_len) or sealed_len <= 0:
                local_warns.append(f"{seg_label}: invalid prevLen={sealed_len!r}")
                seg_cache[cache_key] = ([], False, local_warns)
                warnings.extend(local_warns)
                return [], False
            if sealed_len > actual_size:
                local_warns.append(f"{seg_label}: sealed prevLen ({sealed_len}) exceeds segment size ({actual_size})")
                limit_bytes = actual_size
            else:
                limit_bytes = sealed_len

        entries: list[dict[str, Any]] = []
        has_seg_hdr = False
        envelope_mode: bool | None = None
        expected_seq = 1
        read_bytes = 0
        lineno = 0

        try:
            with open(seg_path, "rb") as fb:
                while read_bytes < limit_bytes:
                    if max_entries is not None and len(entries) >= max_entries:
                        break
                    remaining = limit_bytes - read_bytes
                    raw_line = fb.readline(min(MAX_JSONL_LINE_BYTES + 1, remaining))
                    if not raw_line:
                        break
                    read_bytes += len(raw_line)
                    lineno += 1
                    if len(raw_line) > MAX_JSONL_LINE_BYTES and not raw_line.endswith(b"\n"):
                        while read_bytes < limit_bytes:
                            drain = fb.readline(min(65536, limit_bytes - read_bytes))
                            if not drain:
                                break
                            read_bytes += len(drain)
                            if drain.endswith(b"\n"):
                                break
                        local_warns.append(f"{seg_label} line #{lineno}: skipped oversized record (>8 MiB)")
                        if envelope_mode or has_seg_hdr:
                            break
                        continue
                    if not raw_line.endswith(b"\n"):
                        local_warns.append(f"{seg_label} line #{lineno}: unterminated trailing record")
                        break

                    m = ZAH_RECORD_PREFIX.match(raw_line[:120])
                    if m:
                        rstripped = raw_line.rstrip(b" \t\r\n")
                        if len(rstripped) < m.end() + 1 or not rstripped.endswith(b"}"):
                            local_warns.append(f"{seg_label} line #{lineno}: malformed envelope closing brace")
                            break
                        if envelope_mode is False:
                            local_warns.append(f"{seg_label} line #{lineno}: mixed plain/envelope record format")
                            break
                        envelope_mode = True
                        seq = int(m.group(1))
                        crc_expect = m.group(2).decode("ascii")
                        payload_bytes = rstripped[m.end() : -1].strip()
                        crc_actual = f"{zlib.crc32(payload_bytes) & 0xFFFFFFFF:08x}"
                        try:
                            entry = json.loads(payload_bytes.decode("utf-8"))
                        except Exception:
                            local_warns.append(f"{seg_label} seq #{seq}: invalid UTF-8/JSON payload")
                            break
                        if isinstance(entry, dict) and entry.get("t") == "seg":
                            has_seg_hdr = True
                        if (has_seg_hdr or crc_expect != "00000000") and crc_actual != crc_expect:
                            local_warns.append(f"{seg_label} seq #{seq}: CRC32 mismatch")
                            break
                        if has_seg_hdr and seq != expected_seq:
                            local_warns.append(f"{seg_label} seq #{seq}: sequence gap (expected {expected_seq})")
                        expected_seq = seq + 1
                        if isinstance(entry, dict):
                            entries.append(entry)
                    else:
                        if envelope_mode is True or has_seg_hdr:
                            local_warns.append(f"{seg_label} line #{lineno}: malformed envelope prefix in CRC segment")
                            break
                        s = raw_line.strip()
                        if not s:
                            continue
                        envelope_mode = False
                        try:
                            obj = json.loads(s.decode("utf-8", errors="replace"))
                            if isinstance(obj, dict):
                                inner = obj.get("e") if isinstance(obj.get("e"), dict) else obj
                                if isinstance(inner, dict):
                                    entries.append(inner)
                            else:
                                local_warns.append(f"{seg_label} line #{lineno}: non-object JSON")
                        except Exception:
                            local_warns.append(f"{seg_label} line #{lineno}: malformed JSON")
                            break
        except OSError:
            local_warns.append(f"{seg_label}: read error")

        seg_cache[cache_key] = (entries, has_seg_hdr, local_warns)
        warnings.extend(local_warns)
        return entries, has_seg_hdr

    gens_desc = sorted(seg_map.keys(), reverse=True)
    head_gen = 0
    head_has_seg = False
    fallback_probe_warns: list[str] = []
    for g in gens_desc:
        probe_warns: list[str] = []
        saved_len = len(warnings)
        ents, has_seg = decode_zah_segment(g, None)
        probe_warns.extend(warnings[saved_len:])
        del warnings[saved_len:]
        if ents:
            head_gen = g
            head_has_seg = has_seg
            warnings.extend(probe_warns)
            break
        if probe_warns and not fallback_probe_warns:
            fallback_probe_warns = probe_warns
    if head_gen == 0:
        warnings.extend(fallback_probe_warns)
        return []

    if not head_has_seg:
        all_ents: list[dict[str, Any]] = []
        for g in sorted(seg_map.keys()):
            ents, _ = decode_zah_segment(g, None)
            all_ents.extend(ents)
            if max_entries is not None and len(all_ents) >= max_entries:
                break
        return all_ents

    groups: list[list[dict[str, Any]]] = []
    cur_gen = head_gen
    cur_limit: int | None = None
    visited: set[int] = set()
    while cur_gen > 0:
        if cur_gen in visited or cur_gen not in seg_map:
            warnings.append(f"{handle} seg .g{cur_gen}: missing or cyclic segment in chain")
            break
        visited.add(cur_gen)
        ents, _ = decode_zah_segment(cur_gen, cur_limit)
        if not ents or ents[0].get("t") != "seg" or ents[0].get("gen") != cur_gen:
            warnings.append(f"{handle} seg .g{cur_gen}: missing valid seg header")
            break
        hdr = ents[0]
        groups.append(ents[1:])
        raw_pg = hdr.get("prevGen", 0)
        if raw_pg is None:
            raw_pg = 0
        if not _is_strict_nonneg_int(raw_pg):
            warnings.append(f"{handle} seg .g{cur_gen}: invalid prevGen={raw_pg!r}")
            break
        prev_gen = int(raw_pg)
        if prev_gen == 0:
            break
        if prev_gen >= cur_gen:
            warnings.append(f"{handle} seg .g{cur_gen}: invalid forward prevGen={prev_gen}")
            break
        raw_pl = hdr.get("prevLen")
        if not _is_strict_nonneg_int(raw_pl) or int(raw_pl) <= 0:
            warnings.append(f"{handle} seg .g{cur_gen}: invalid prevLen={raw_pl!r} for prevGen={prev_gen}")
            break
        cur_gen = prev_gen
        cur_limit = int(raw_pl)
    groups.reverse()
    return [e for grp in groups for e in grp]


def _linearize_pi_branch(records: list[tuple[int, dict[str, Any], bool]]) -> list[tuple[int, dict[str, Any], bool]]:
    """If Pi records form a parentId tree, replay only the active leaf's ancestor chain."""
    has_tree = any(obj is not None and isinstance(obj.get("id"), str) and "parentId" in obj for _, obj, _ in records)
    if not has_tree:
        return records
    by_id: dict[str, int] = {}
    last_id: str | None = None
    for idx, (_, obj, _) in enumerate(records):
        if obj is not None and isinstance(obj.get("id"), str):
            rid = obj["id"]
            by_id[rid] = idx
            if obj.get("type") != "session":
                last_id = rid
    if not last_id or last_id not in by_id:
        return records
    active_indices: set[int] = set()
    cur: str | None = last_id
    seen: set[str] = set()
    while cur and cur in by_id and cur not in seen:
        seen.add(cur)
        ridx = by_id[cur]
        active_indices.add(ridx)
        p_val = records[ridx][1].get("parentId") if records[ridx][1] else None
        cur = p_val if isinstance(p_val, str) else None
    out: list[tuple[int, dict[str, Any], bool]] = []
    for idx, item in enumerate(records):
        lno, obj, skipped = item
        if skipped or obj is None or obj.get("type") == "session" or not isinstance(obj.get("id"), str) or idx in active_indices:
            out.append(item)
    return out


def parse_transcript(
    cand: SessionCandidate,
    *,
    hydrate_agy_full: bool = True,
    hydrate_agy_generic: bool = True,
) -> ParsedTranscript:
    """Stream and normalize any of the 6 agent session logs into stable, human-anchored turns (#1..#N)."""
    warnings: list[str] = []
    pt = ParsedTranscript(
        source=cand.source,
        session_id=cand.session_id,
        handle=cand.handle,
        cwd=cand.cwd,
    )
    refs: set[str] = set()
    pending_tools: dict[str, ToolAction] = {}
    compacted_flag = False
    skip_gap_pending = False

    def collect_refs(text: str) -> None:
        if "CLAUDE.md" in text or "AGENTS.md" in text or "GEMINI.md" in text or "MEMORY.md" in text or "memory/" in text:
            for m in REF_PATH_RE.finditer(text):
                cleaned = clean_text(m.group(1))
                if "[SESSION_LOG_PATH_REDACTED]" not in cleaned:
                    refs.add(cleaned)

    def record_summary(raw_sum: str) -> None:
        nonlocal compacted_flag
        compacted_flag = True
        pt.compaction_points.append(len(pt.turns))
        cleaned = clean_text(raw_sum).strip()
        if cleaned:
            clipped = cleaned[:32768]
            pt.summaries.append(clipped)
            pt.latest_summary = clipped[:4000]

    def open_turn(turn_id: str, ts: str, user_raw: str) -> NormalizedTurn:
        nonlocal compacted_flag, skip_gap_pending
        skip_gap_pending = False
        collect_refs(user_raw)
        masked_u = clean_text(user_raw.strip())
        if not pt.started_at and ts:
            pt.started_at = ts
        if ts:
            pt.updated_at = ts
        t = NormalizedTurn(
            index=len(pt.turns) + 1,
            turn_id=_strip_surrogates(turn_id),
            timestamp=ts,
            user_text=masked_u,
            compacted_before=compacted_flag,
        )
        compacted_flag = False
        pt.turns.append(t)
        return t

    def ensure_turn_after_skip_for_assistant(ts: str, fallback_id: str) -> bool:
        nonlocal skip_gap_pending
        if skip_gap_pending:
            if not pt.turns or pt.turns[-1].assistant_texts or pt.turns[-1].tools:
                open_turn(
                    fallback_id,
                    ts,
                    "[警告：前一条日志记录因损坏或超过 8 MiB 被跳过，原始提问未能读取]",
                )
            skip_gap_pending = False
        return bool(pt.turns)

    def record_tool_call(call_id: str, name: str, raw_args: Any) -> ToolAction | None:
        if not pt.turns:
            return None
        cid = _strip_surrogates(call_id).strip()
        act = ToolAction(
            call_id=cid or f"call_{len(pt.turns[-1].tools) + 1}",
            name=clean_text(str(name or "tool")),
            summary=summarize_tool_args(str(name or "tool"), raw_args),
            status="pending",
        )
        pt.turns[-1].tools.append(act)
        if cid:
            pending_tools[cid] = act
        return act

    def record_tool_result(call_id: str, is_error: bool, raw_out: Any, *, tool_name: str = "") -> None:
        raw_str = _strip_surrogates(str(raw_out or ""))
        collect_refs(raw_str[:4000])
        sanitized_full = sanitize_text_or_json(raw_out, max_chars=4000)
        preview = sanitized_full[:300]
        cid = _strip_surrogates(call_id).strip()

        target: ToolAction | None = None
        if cid:
            # Strict ID pairing: pop once so duplicate or unknown call_ids never clobber other calls
            target = pending_tools.pop(cid, None)
        elif pt.turns:
            # FIFO pairing for ID-less tool outputs (e.g. parallel AGY GENERIC results returning in call order)
            norm_name = clean_text(tool_name).strip() if tool_name else ""
            if norm_name:
                for tool in pt.turns[-1].tools:
                    if tool.status == "pending" and tool.name == norm_name:
                        target = tool
                        break
            else:
                for tool in pt.turns[-1].tools:
                    if tool.status == "pending":
                        target = tool
                        break
            if target is not None and target.call_id in pending_tools:
                pending_tools.pop(target.call_id, None)

        if target is not None:
            target.status = "error" if is_error else "ok"
            target.output_preview = preview
            target.output_search = sanitized_full

    # --- 1. OpenCode SQLite ---
    if cand.source == "opencode":
        db_file, tail_ref = cand.location.split("#", 1)
        sid = tail_ref.split(":", 1)[1] if ":" in tail_ref else tail_ref
        conn = _connect_opencode_ro(Path(db_file))
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for m_tbl, p_tbl in (("session_message", "session_part"), ("message", "part")):
                if m_tbl not in tables or p_tbl not in tables:
                    continue
                m_cols = {r[1] for r in conn.execute(f"PRAGMA table_info({m_tbl})")}
                p_cols = {r[1] for r in conn.execute(f"PRAGMA table_info({p_tbl})")}
                m_order_parts: list[str] = []
                if "seq" in m_cols:
                    m_order_parts.append("m.seq ASC")
                if "time_created" in m_cols:
                    m_order_parts.append("m.time_created ASC")
                m_order_parts.append("m.rowid ASC")
                p_order = "p.ordinal ASC, p.rowid ASC" if "ordinal" in p_cols else "p.rowid ASC"

                t_sel = "m.time_created" if "time_created" in m_cols else "0"
                m_role_sel = "m.role" if "role" in m_cols else "''"
                m_data_sel = "m.data" if "data" in m_cols else "NULL"
                p_type_sel = "p.type" if "type" in p_cols else "''"
                p_text_sel = "p.text" if "text" in p_cols else "''"
                p_data_sel = "p.data" if "data" in p_cols else "NULL"

                cur = conn.execute(
                    f"SELECT m.id, {t_sel}, {m_role_sel}, {m_data_sel}, {p_type_sel}, {p_text_sel}, {p_data_sel} "
                    f"FROM {m_tbl} m LEFT JOIN {p_tbl} p ON p.message_id = m.id "
                    f"WHERE m.session_id = ? ORDER BY {', '.join(m_order_parts)}, {p_order}",
                    (sid,),
                )
                cur_mid: str | None = None
                cur_role = ""
                cur_ts = ""
                cur_texts: list[str] = []
                cur_tools: list[tuple[str, str, Any, str, Any]] = []

                def flush_oc_msg() -> None:
                    if cur_mid is None:
                        return
                    joined = "\n".join(x for x in cur_texts if x).strip()
                    if cur_role == "user" and joined:
                        open_turn(cur_mid, cur_ts, joined)
                    elif cur_role in ("assistant", "model") and pt.turns:
                        if joined:
                            collect_refs(joined)
                            pt.turns[-1].assistant_texts.append(clean_text(joined))
                        if cur_ts:
                            pt.updated_at = cur_ts
                    for cid, tname, targs, tstat, tout in cur_tools:
                        act = record_tool_call(cid, tname, targs)
                        if tstat in ("ok", "error"):
                            if cid:
                                record_tool_result(cid, tstat == "error", tout)
                            elif act is not None:
                                act.status = tstat
                                sanitized_out = sanitize_text_or_json(tout, max_chars=4000)
                                act.output_preview = sanitized_out[:300]
                                act.output_search = sanitized_out

                for mid_raw, ts_raw, mrole_col, mdata_raw, ptype_col, ptext_col, pdata_raw in cur:
                    mid = str(mid_raw)
                    if mid != cur_mid:
                        flush_oc_msg()
                        cur_mid = mid
                        cur_ts = format_ts(ts_raw)
                        cur_texts = []
                        cur_tools = []
                        md: dict[str, Any] = {}
                        if isinstance(mdata_raw, str) and mdata_raw.strip():
                            try:
                                loaded_m = json.loads(mdata_raw)
                                if isinstance(loaded_m, dict):
                                    md = loaded_m
                            except Exception:
                                pass
                        cur_role = str(md.get("role") or mrole_col or "")
                        if not pdata_raw and not ptext_col and isinstance(md.get("content"), (str, list)):
                            t_inline = _flatten_text_blocks(md.get("content"))
                            if t_inline:
                                cur_texts.append(t_inline)

                    if pdata_raw is None and not ptext_col and not ptype_col:
                        continue
                    pd: dict[str, Any] = {}
                    if isinstance(pdata_raw, str) and pdata_raw.strip():
                        try:
                            loaded_p = json.loads(pdata_raw)
                            if isinstance(loaded_p, dict):
                                pd = loaded_p
                            elif isinstance(loaded_p, str) and loaded_p.strip():
                                pd = {"type": "text", "text": loaded_p}
                        except Exception:
                            pd = {"type": "text", "text": str(pdata_raw)}
                    if not cur_role and isinstance(pd.get("role"), str):
                        cur_role = pd["role"]
                    ptype = str(ptype_col or pd.get("type") or "")
                    if ptype == "reasoning" or pd.get("type") == "reasoning":
                        continue
                    if ptype == "tool":
                        tname = str(pd.get("name") or pd.get("tool") or "tool")
                        cid = str(pd.get("id") or pd.get("callID") or "")
                        st_obj = pd.get("state") if isinstance(pd.get("state"), dict) else {}
                        targs = st_obj.get("input") or pd.get("input") or {}
                        st_str = str(st_obj.get("status") or ("completed" if pd.get("executed") else ""))
                        tout = st_obj.get("output") or st_obj.get("error") or ""
                        norm_st = "error" if st_str in ("error", "failed") else ("ok" if st_str in ("completed", "done", "ok") else "pending")
                        cur_tools.append((cid, tname, targs, norm_st, tout))
                    elif ptype == "patch":
                        files = pd.get("files") or []
                        cur_tools.append(("", "patch", {"files": files}, "ok", ""))
                    else:
                        txt = _flatten_text_blocks(pd) or (_strip_surrogates(str(ptext_col)).strip() if ptext_col else "")
                        if txt:
                            cur_texts.append(txt)
                flush_oc_msg()
                if pt.turns:
                    break
        finally:
            conn.close()
        pt.referenced_files = sorted(refs)[:25]
        return pt

    # --- 2. zah backward-linked segment chain ---
    if cand.source == "zah":
        entries = _read_zah_valid_entries(Path(cand.location), cand.handle, warnings)
        # Track assistant step boundaries (texts_len_before, tools_len_before, added_call_ids) per turn for exact `drop_last`
        assistant_step_stack: list[tuple[int, int, list[str]]] = []
        for idx, e in enumerate(entries, start=1):
            et = e.get("t") or e.get("type")
            if et == "hdr":
                if isinstance(e.get("cwd"), str) and not pt.cwd:
                    pt.cwd = e["cwd"]
                if e.get("created") and not pt.started_at:
                    pt.started_at = format_ts(e.get("created"))
            elif et == "compact":
                msgs = e.get("messages")
                found_sum = False
                if isinstance(msgs, list):
                    for cm in msgs:
                        if isinstance(cm, dict):
                            ct = _flatten_text_blocks(cm.get("content"))
                            if ct:
                                record_summary(ct)
                                found_sum = True
                                break
                if not found_sum:
                    compacted_flag = True
                    pt.compaction_points.append(len(pt.turns))
            elif et == "drop_last":
                if pt.turns and assistant_step_stack:
                    t_cur = pt.turns[-1]
                    txt_before, tools_before, added_cids = assistant_step_stack.pop()
                    del t_cur.assistant_texts[txt_before:]
                    del t_cur.tools[tools_before:]
                    for cid in added_cids:
                        pending_tools.pop(cid, None)
                    t_cur.retracted = True
                elif pt.turns:
                    pt.turns[-1].retracted = True
            elif et == "msg" and isinstance(e.get("m"), dict):
                if e.get("internal"):
                    continue
                m = e["m"]
                role = str(m.get("role") or "")
                ts = format_ts(m.get("timestamp") or e.get("at"))
                content = m.get("content")
                if role == "user":
                    if m.get("goalTicket") or m.get("lateOp"):
                        continue
                    txt = _flatten_text_blocks(content)
                    if txt:
                        assistant_step_stack.clear()
                        open_turn(f"zah_{idx}", ts, txt)
                elif role in ("assistant", "model") and pt.turns:
                    t_cur = pt.turns[-1]
                    txt_before = len(t_cur.assistant_texts)
                    tools_before = len(t_cur.tools)
                    step_cids: list[str] = []
                    txt = _flatten_text_blocks(content)
                    if txt:
                        collect_refs(txt)
                        t_cur.assistant_texts.append(clean_text(txt))
                    if isinstance(content, list):
                        for blk in content:
                            if isinstance(blk, dict) and blk.get("type") in ("toolCall", "tool_use"):
                                cid_s = str(blk.get("id") or "")
                                record_tool_call(cid_s, str(blk.get("name") or ""), blk.get("arguments") or blk.get("input") or {})
                                if cid_s:
                                    step_cids.append(cid_s)
                    if ts:
                        pt.updated_at = ts
                    assistant_step_stack.append((txt_before, tools_before, step_cids))
                elif role == "toolResult":
                    raw_z_out = m.get("content")
                    record_tool_result(
                        str(m.get("toolCallId") or ""),
                        bool(m.get("isError")),
                        raw_z_out if isinstance(raw_z_out, dict) else _flatten_text_blocks(raw_z_out),
                    )
            elif isinstance(e.get("role"), str):
                role = str(e["role"])
                txt = _flatten_text_blocks(e.get("content") or e.get("text"))
                if role == "user" and txt:
                    assistant_step_stack.clear()
                    open_turn(f"zah_{idx}", "", txt)
                elif role in ("assistant", "model") and txt:
                    if not pt.turns:
                        open_turn(f"zah_{idx}_init", "", "(session start)")
                    pt.turns[-1].assistant_texts.append(clean_text(txt))

        if warnings:
            pt.coverage = "partial_with_skips"
            pt.warnings.extend(warnings)
        pt.referenced_files = sorted(refs)[:25]
        return pt

    # --- 3. AGY transcript.jsonl (always lockstep-hydrate USER_INPUT/PLANNER/CHECKPOINT so turn #s never drift!) ---
    if cand.source == "agy":
        t_path = Path(cand.location)
        full_path = t_path.parent / "transcript_full.jsonl"
        has_full_file = hydrate_agy_full and full_path.is_file()
        full_fb = open(full_path, "rb") if has_full_file else None
        full_snap_size = full_path.stat().st_size if has_full_file else 0
        full_read_bytes = 0
        full_lineno = 0
        full_eof = False

        def read_next_full_raw_line() -> tuple[bytes | None, bool]:
            """Read next physical line from transcript_full.jsonl bounded to 8 MiB without parsing JSON yet."""
            nonlocal full_read_bytes, full_lineno, full_eof
            if full_fb is None or full_read_bytes >= full_snap_size or full_eof:
                full_eof = True
                return None, False
            rem = full_snap_size - full_read_bytes
            raw = full_fb.readline(min(MAX_JSONL_LINE_BYTES + 1, rem))
            if not raw:
                full_eof = True
                return None, False
            full_read_bytes += len(raw)
            full_lineno += 1
            if len(raw) > MAX_JSONL_LINE_BYTES and not raw.endswith(b"\n"):
                while full_read_bytes < full_snap_size:
                    dr = full_fb.readline(min(65536, full_snap_size - full_read_bytes))
                    if not dr:
                        break
                    full_read_bytes += len(dr)
                    if dr.endswith(b"\n"):
                        break
                return None, True
            return raw, False

        def get_hydrated_agy(lno: int, compact_obj: dict[str, Any]) -> dict[str, Any]:
            if not compact_obj.get("truncated_fields"):
                return compact_obj
            if compact_obj.get("type") == "GENERIC" and not hydrate_agy_generic:
                return compact_obj
            if full_fb is None:
                warnings.append(f"{cand.handle} line #{lno}: transcript_full unavailable for truncated record")
                return compact_obj
            target_raw: bytes | None = None
            target_oversized = False
            while full_lineno < lno and not full_eof:
                raw_ln, ov = read_next_full_raw_line()
                if full_lineno == lno:
                    target_raw, target_oversized = raw_ln, ov
                    break
            if full_lineno != lno or target_raw is None or target_oversized:
                warnings.append(f"{cand.handle} line #{lno}: missing or oversized full record for truncated step")
                return compact_obj
            try:
                full_obj = json.loads(target_raw.decode("utf-8", errors="replace"))
            except Exception:
                warnings.append(f"{cand.handle} line #{lno}: malformed JSON in full record")
                return compact_obj
            if not isinstance(full_obj, dict) or full_obj.get("type") != compact_obj.get("type"):
                warnings.append(f"{cand.handle} line #{lno}: full record type mismatch")
                return compact_obj
            c_step = compact_obj.get("step_index")
            f_step = full_obj.get("step_index")
            if c_step is not None or f_step is not None:
                if c_step != f_step:
                    warnings.append(f"{cand.handle} line #{lno}: full record step_index mismatch")
                    return compact_obj
            else:
                c_ts = compact_obj.get("created_at") or compact_obj.get("timestamp")
                f_ts = full_obj.get("created_at") or full_obj.get("timestamp")
                if not c_ts or c_ts != f_ts:
                    warnings.append(f"{cand.handle} line #{lno}: full record lacks step_index/timestamp anchor")
                    return compact_obj
            return full_obj

        try:
            for lno, raw_obj, was_skip in iter_bounded_jsonl(t_path, label=cand.handle, warnings=warnings):
                if was_skip:
                    skip_gap_pending = True
                    continue
                if not raw_obj:
                    continue
                obj = get_hydrated_agy(lno, raw_obj)
                rtype = obj.get("type")
                ts = format_ts(obj.get("created_at") or obj.get("timestamp"))
                step_id = f"step_{obj.get('step_index', lno)}"

                if rtype == "CHECKPOINT":
                    cp = _flatten_text_blocks(obj.get("content"))
                    if cp:
                        record_summary(cp)
                    else:
                        compacted_flag = True
                        pt.compaction_points.append(len(pt.turns))
                elif rtype == "USER_INPUT" or obj.get("role") == "user":
                    raw_c = _flatten_text_blocks(obj.get("content") or obj.get("text"))
                    u_req, emb_sum = _extract_agy_user_request(raw_c)
                    if emb_sum:
                        record_summary(emb_sum)
                    if u_req:
                        open_turn(step_id, ts, u_req)
                elif rtype == "PLANNER_RESPONSE" or obj.get("role") in ("assistant", "model"):
                    if not ensure_turn_after_skip_for_assistant(ts, f"gap_{lno}"):
                        continue
                    if ts:
                        pt.updated_at = ts
                    ans = _flatten_text_blocks(obj.get("content") or obj.get("response") or obj.get("text"))
                    if ans:
                        collect_refs(ans)
                        pt.turns[-1].assistant_texts.append(clean_text(ans))
                    tcalls = obj.get("tool_calls")
                    if isinstance(tcalls, list):
                        for tc in tcalls:
                            if isinstance(tc, dict):
                                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                                tname = tc.get("name") or tc.get("tool_name") or fn.get("name") or "tool"
                                targs = tc.get("arguments") or tc.get("args") or fn.get("arguments") or {}
                                record_tool_call(str(tc.get("id") or tc.get("call_id") or ""), str(tname), targs)
                elif rtype == "GENERIC":
                    is_err = bool(obj.get("error")) or (obj.get("exit_code") not in (None, 0))
                    out_s = obj.get("error") or obj.get("content") or ""
                    if not isinstance(out_s, (dict, list)):
                        out_s = _flatten_text_blocks(out_s)
                    res_id = str(obj.get("tool_call_id") or obj.get("call_id") or obj.get("id") or "")
                    res_name = str(obj.get("tool_name") or obj.get("name") or "")
                    record_tool_result(res_id, is_err, out_s, tool_name=res_name)
        finally:
            if full_fb is not None:
                full_fb.close()

        if warnings:
            pt.coverage = "partial_with_skips"
            pt.warnings.extend(warnings)
        pt.referenced_files = sorted(refs)[:25]
        return pt

    # --- 4. Claude, Codex, Pi JSONL ---
    j_path = Path(cand.location)
    record_stream: IterableRecords
    if cand.source == "pi":
        raw_pi = list(iter_bounded_jsonl(j_path, label=cand.handle, warnings=warnings))
        iter_records: Iterator[tuple[int, dict[str, Any] | None, bool]] = iter(_linearize_pi_branch(raw_pi))
    else:
        iter_records = iter_bounded_jsonl(j_path, label=cand.handle, warnings=warnings)

    for lno, obj, was_skip in iter_records:
        if was_skip:
            skip_gap_pending = True
            continue
        if not obj:
            continue
        if not pt.cwd and isinstance(obj.get("cwd"), str):
            pt.cwd = obj["cwd"]
        rtype = obj.get("type")

        if cand.source == "claude":
            if rtype == "summary" and isinstance(obj.get("summary"), str):
                record_summary(obj["summary"])
                continue
            if rtype not in ("user", "assistant") or obj.get("isSidechain"):
                continue
            msg = obj.get("message")
            if not isinstance(msg, dict):
                continue
            ts = format_ts(obj.get("timestamp"))
            uid = str(obj.get("uuid") or f"line_{lno}")
            content = msg.get("content")
            if obj.get("isCompactSummary"):
                sum_txt = _flatten_text_blocks(content)
                if sum_txt:
                    record_summary(sum_txt)
                continue
            if rtype == "user":
                if isinstance(content, str):
                    txt = content.strip()
                    if txt and not _is_claude_system_user_msg(txt):
                        open_turn(uid, ts, txt)
                elif isinstance(content, list):
                    human_parts: list[str] = []
                    for blk in content:
                        if not isinstance(blk, dict):
                            continue
                        bt = blk.get("type")
                        if bt == "tool_result":
                            record_tool_result(
                                str(blk.get("tool_use_id") or ""),
                                bool(blk.get("is_error")),
                                blk.get("content") if isinstance(blk.get("content"), dict) else _flatten_text_blocks(blk.get("content")),
                            )
                        elif bt == "text" and isinstance(blk.get("text"), str):
                            t = blk["text"].strip()
                            if t and not _is_claude_system_user_msg(t):
                                human_parts.append(t)
                    if human_parts:
                        open_turn(uid, ts, "\n".join(human_parts))
            elif rtype == "assistant":
                if not ensure_turn_after_skip_for_assistant(ts, f"gap_{lno}"):
                    continue
                if ts:
                    pt.updated_at = ts
                if isinstance(content, str) and content.strip():
                    collect_refs(content)
                    pt.turns[-1].assistant_texts.append(clean_text(content.strip()))
                elif isinstance(content, list):
                    for blk in content:
                        if not isinstance(blk, dict):
                            continue
                        bt = blk.get("type")
                        if bt == "text" and isinstance(blk.get("text"), str) and blk["text"].strip():
                            collect_refs(blk["text"])
                            pt.turns[-1].assistant_texts.append(clean_text(blk["text"].strip()))
                        elif bt == "tool_use":
                            record_tool_call(str(blk.get("id") or ""), str(blk.get("name") or ""), blk.get("input") or {})

        elif cand.source == "codex":
            ts = format_ts(obj.get("timestamp"))
            pl = obj.get("payload") if isinstance(obj.get("payload"), dict) else obj
            if rtype in ("session_meta", "turn_context"):
                if isinstance(pl.get("cwd"), str) and not pt.cwd:
                    pt.cwd = pl["cwd"]
                continue
            if rtype == "compacted" or pl.get("type") == "compacted":
                raw_csum = pl.get("message") or pl.get("summary")
                if isinstance(raw_csum, str) and raw_csum.strip():
                    record_summary(raw_csum)
                else:
                    compacted_flag = True
                    pt.compaction_points.append(len(pt.turns))
                continue
            if rtype not in ("response_item", "message", None):
                continue
            ptype = pl.get("type") or rtype
            if ptype == "message":
                role = str(pl.get("role") or "")
                raw_blocks = pl.get("content") if pl.get("content") is not None else (pl.get("text") or pl.get("message"))
                if role == "user":
                    txt = _flatten_text_blocks(raw_blocks, filter_codex_injected=True)
                    if not txt:
                        continue
                    open_turn(str(pl.get("id") or f"ord_{obj.get('ordinal', lno)}"), ts, txt)
                elif role == "assistant":
                    txt = _flatten_text_blocks(raw_blocks)
                    if not txt:
                        continue
                    if not ensure_turn_after_skip_for_assistant(ts, f"gap_{lno}"):
                        continue
                    collect_refs(txt)
                    pt.turns[-1].assistant_texts.append(clean_text(txt))
                    if ts:
                        pt.updated_at = ts
            elif ptype in ("function_call", "custom_tool_call"):
                record_tool_call(
                    str(pl.get("call_id") or pl.get("id") or ""),
                    str(pl.get("name") or "tool"),
                    pl.get("arguments") or pl.get("input") or {},
                )
            elif ptype in ("function_call_output", "custom_tool_call_output"):
                raw_c_out = pl.get("output")
                out_for_exit = json.dumps(raw_c_out, ensure_ascii=False) if isinstance(raw_c_out, (dict, list)) else str(raw_c_out or "")
                m_exit = CODEX_NONZERO_EXIT_RE.search(out_for_exit)
                is_err = bool(m_exit and int(m_exit.group(1)) != 0)
                record_tool_result(str(pl.get("call_id") or pl.get("id") or ""), is_err, raw_c_out)

        elif cand.source == "pi":
            ts = format_ts(obj.get("timestamp"))
            if rtype == "compaction" and isinstance(obj.get("summary"), str):
                record_summary(obj["summary"])
                continue
            msg = obj.get("message") if isinstance(obj.get("message"), dict) else obj
            role = str(msg.get("role") or "")
            txt = _flatten_text_blocks(msg.get("content") or msg.get("text"))
            if role == "user" and txt:
                open_turn(str(obj.get("id") or f"line_{lno}"), ts, txt)
            elif role in ("assistant", "model"):
                if not ensure_turn_after_skip_for_assistant(ts, f"gap_{lno}"):
                    continue
                if txt:
                    collect_refs(txt)
                    pt.turns[-1].assistant_texts.append(clean_text(txt))
                content = msg.get("content")
                if isinstance(content, list):
                    for blk in content:
                        if isinstance(blk, dict) and blk.get("type") in ("toolCall", "tool_use"):
                            record_tool_call(str(blk.get("id") or ""), str(blk.get("name") or ""), blk.get("arguments") or blk.get("input") or {})
            elif role in ("toolResult", "tool"):
                record_tool_result(str(msg.get("toolCallId") or ""), bool(msg.get("isError")), txt)

    if warnings:
        pt.coverage = "partial_with_skips"
        pt.warnings.extend(warnings)
    pt.referenced_files = sorted(refs)[:25]
    return pt


def parse_turn_spec(spec: str, total: int) -> tuple[int, int]:
    """Parse '12', '10-14', or 'last:5' into 1-based inclusive (start, end)."""
    if total <= 0:
        return (1, 0)
    s = spec.strip().lower()
    if s.startswith("last:"):
        n = max(1, int(s.split(":", 1)[1]))
        return (max(1, total - n + 1), total)
    if "-" in s:
        a_str, b_str = s.split("-", 1)
        a = max(1, int(a_str))
        b = min(total, int(b_str) if b_str.strip() else total)
        if a > b:
            raise ValueError(f"Invalid turn range '{spec}' (start > end; session has {total} turn(s)).")
        return (a, b)
    idx = int(s)
    if idx < 1 or idx > total:
        raise ValueError(f"Turn #{idx} out of range (session has 1..{total}).")
    return (idx, idx)


def _fast_first_prompt_preview(cand: SessionCandidate) -> str:
    """Extract first user prompt preview quickly without parsing entire multi-hundred-MB sessions."""
    try:
        if cand.source == "opencode":
            db_file, tail_ref = cand.location.split("#", 1)
            sid = tail_ref.split(":", 1)[1] if ":" in tail_ref else tail_ref
            conn = _connect_opencode_ro(Path(db_file))
            try:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                for m_tbl, p_tbl in (("session_message", "session_part"), ("message", "part")):
                    if m_tbl not in tables or p_tbl not in tables:
                        continue
                    m_cols = {r[1] for r in conn.execute(f"PRAGMA table_info({m_tbl})")}
                    p_cols = {r[1] for r in conn.execute(f"PRAGMA table_info({p_tbl})")}
                    m_role_sel = "m.role" if "role" in m_cols else "''"
                    m_data_sel = "m.data" if "data" in m_cols else "NULL"
                    p_text_sel = "p.text" if "text" in p_cols else "''"
                    p_data_sel = "p.data" if "data" in p_cols else "NULL"
                    m_order = "m.seq ASC, m.rowid ASC" if "seq" in m_cols else "m.rowid ASC"
                    rows = conn.execute(
                        f"SELECT {m_role_sel}, {m_data_sel}, {p_text_sel}, {p_data_sel} "
                        f"FROM {m_tbl} m LEFT JOIN {p_tbl} p ON p.message_id = m.id "
                        f"WHERE m.session_id = ? ORDER BY {m_order} LIMIT 12",
                        (sid,),
                    ).fetchall()
                    for r_col, md_raw, pt_col, pd_raw in rows:
                        md = json.loads(md_raw) if isinstance(md_raw, str) and md_raw.startswith("{") else {}
                        role = str((md.get("role") if isinstance(md, dict) else "") or r_col or "")
                        if role != "user":
                            continue
                        pd = json.loads(pd_raw) if isinstance(pd_raw, str) and pd_raw.startswith("{") else {}
                        txt = (_flatten_text_blocks(pd) if isinstance(pd, dict) else "") or str(pt_col or "")
                        if txt.strip():
                            return clean_text(txt).replace("\n", " ").strip()[:100]
            finally:
                conn.close()
            return ""

        if cand.source == "zah":
            warns: list[str] = []
            for e in _read_zah_valid_entries(Path(cand.location), cand.handle, warns, max_entries=12):
                m = e.get("m") if isinstance(e.get("m"), dict) else e
                if m.get("role") == "user" and not m.get("goalTicket") and not m.get("lateOp"):
                    tx = _flatten_text_blocks(m.get("content") or m.get("text"))
                    if tx:
                        return clean_text(tx).replace("\n", " ").strip()[:100]
            return ""

        for _, obj, _ in iter_bounded_jsonl(Path(cand.location), max_lines=60):
            if not obj:
                continue
            if cand.source == "claude" and obj.get("type") == "user" and not obj.get("isSidechain") and not obj.get("isCompactSummary"):
                mc = (obj.get("message") or {}).get("content")
                tx = _flatten_text_blocks(mc)
                if tx and not _is_claude_system_user_msg(tx):
                    return clean_text(tx).replace("\n", " ").strip()[:100]
            elif cand.source == "agy" and obj.get("type") == "USER_INPUT":
                u, _ = _extract_agy_user_request(_flatten_text_blocks(obj.get("content")))
                if u:
                    return clean_text(u).replace("\n", " ").strip()[:100]
            elif cand.source == "codex" and obj.get("type") in ("response_item", "message", None):
                pl = obj.get("payload") if isinstance(obj.get("payload"), dict) else obj
                if (pl.get("type") or obj.get("type")) == "message" and pl.get("role") == "user":
                    tx = _flatten_text_blocks(pl.get("content") or pl.get("text"), filter_codex_injected=True)
                    if tx:
                        return clean_text(tx).replace("\n", " ").strip()[:100]
            elif cand.source == "pi":
                msg = obj.get("message") if isinstance(obj.get("message"), dict) else obj
                if isinstance(msg, dict) and msg.get("role") == "user":
                    tx = _flatten_text_blocks(msg.get("content") or msg.get("text"))
                    if tx:
                        return clean_text(tx).replace("\n", " ").strip()[:100]
    except Exception:
        return ""
    return ""


def enforce_json_budget(
    payload: dict[str, Any],
    list_key: str,
    max_bytes: int | None,
    *,
    indent: int = 2,
) -> dict[str, Any]:
    """Ensure `json.dumps(payload, ensure_ascii=False, indent=indent)` + newline strictly fits `clamp_max_bytes(max_bytes)` in O(N)."""
    cap = clamp_max_bytes(max_bytes) - 1  # leave 1 byte for print() trailing newline
    for meta_k, meta_lim in (("query", 512), ("cwd", 512), ("cwd_filter", 512), ("requested", 128)):
        if isinstance(payload.get(meta_k), str):
            clipped_m, m_cut = utf8_truncate(payload[meta_k], meta_lim, suffix="...[truncated]")
            if m_cut:
                payload[meta_k] = clipped_m
                payload["truncated"] = True
    items = list(payload.get(list_key) or [])
    shell = dict(payload)
    shell[list_key] = []
    shell["truncated"] = True
    base_bytes = len(json.dumps(shell, ensure_ascii=False, indent=indent).encode("utf-8")) + 32

    kept: list[dict[str, Any]] = []
    used = base_bytes
    cut = bool(payload.get("truncated", False))

    for idx, item in enumerate(items):
        item_bytes = len(json.dumps(item, ensure_ascii=False, indent=indent).encode("utf-8")) + 16
        if not kept and used + item_bytes > cap:
            # Shrink oversized single item (e.g. turn with 25 long tool calls or long text) to fit cap
            shrunk = dict(item)
            cut = True
            if "tools" in shrunk and isinstance(shrunk["tools"], list):
                while len(shrunk["tools"]) > 3 and len(json.dumps(shrunk, ensure_ascii=False, indent=indent).encode("utf-8")) + used > cap:
                    shrunk["tools"] = shrunk["tools"][: max(3, len(shrunk["tools"]) // 2)]
                for tc in shrunk["tools"]:
                    if isinstance(tc, dict):
                        if "output" in tc:
                            tc["output"], _ = utf8_truncate(str(tc["output"]), 120, suffix="...")
                        if "args" in tc:
                            tc["args"], _ = utf8_truncate(str(tc["args"]), 120, suffix="...")
            rem = max(240, cap - used - len(json.dumps({k: v for k, v in shrunk.items() if k not in ("user", "assistant", "snippet", "user_preview", "first_prompt_preview")}, ensure_ascii=False, indent=indent).encode("utf-8")))
            text_keys = [k for k in ("user", "assistant", "snippet", "user_preview", "first_prompt_preview") if isinstance(shrunk.get(k), str)]
            for tk in text_keys:
                per_k = max(80, rem // max(1, len(text_keys)) - 48)
                shrunk[tk], _ = utf8_truncate(shrunk[tk], per_k, suffix=" ...[truncated]")
            if "tools" in shrunk and len(json.dumps(shrunk, ensure_ascii=False, indent=indent).encode("utf-8")) + used > cap:
                shrunk.pop("tools", None)
                shrunk["tools_omitted_for_budget"] = True
            kept.append(shrunk)
            if idx + 1 < len(items):
                cut = True
            break

        if kept and used + item_bytes > cap:
            cut = True
            break
        kept.append(item)
        used += item_bytes

    payload[list_key] = kept
    payload["truncated"] = cut

    # Final exact-serialization guard for indentation/escaping overhead
    while len(json.dumps(payload, ensure_ascii=False, indent=indent).encode("utf-8")) > cap:
        payload["truncated"] = True
        if len(payload[list_key]) > 1:
            payload[list_key].pop()
        elif payload[list_key]:
            single = dict(payload[list_key][0])
            single.pop("tools", None)
            for tk in ("assistant", "user", "snippet", "user_preview", "first_prompt_preview"):
                if isinstance(single.get(tk), str) and len(single[tk]) > 64:
                    single[tk], _ = utf8_truncate(single[tk], max(64, len(single[tk].encode("utf-8")) // 2), suffix="...")
            payload[list_key][0] = single
            if len(json.dumps(payload, ensure_ascii=False, indent=indent).encode("utf-8")) > cap:
                payload[list_key] = []
                break
        else:
            payload["warnings"] = []
            break
    return payload


def dump_budgeted_json(payload: dict[str, Any], list_key: str, max_bytes: int | None) -> str:
    enforced = enforce_json_budget(payload, list_key, max_bytes, indent=2)
    return json.dumps(enforced, ensure_ascii=False, indent=2)


def history_list(
    *,
    source: str,
    home: Path,
    cwd: Path,
    any_cwd: bool = False,
    limit: int = 15,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    limit = min(max(1, limit), 100)
    cands = discover_candidates(source, home, cwd)
    filtered = cands if any_cwd else [c for c in cands if path_matches_cwd(c.cwd, cwd)]
    items: list[dict[str, Any]] = []
    for c in filtered[:limit]:
        items.append({
            "handle": c.handle,
            "updated_at": format_ts(c.mtime),
            "cwd": clean_text(c.cwd),
            "size_kb": round(c.size_bytes / 1024, 1),
            "first_prompt_preview": _fast_first_prompt_preview(c),
        })
    res: dict[str, Any] = {
        "notice": HISTORICAL_NOTICE,
        "cwd_filter": None if any_cwd else clean_text(str(cwd.resolve())),
        "total_matched": len(filtered),
        "truncated": len(filtered) > len(items),
        "sessions": items,
    }
    return enforce_json_budget(res, "sessions", max_bytes)


def history_outline(
    cand: SessionCandidate,
    *,
    range_spec: str | None = None,
    last: int | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    pt = parse_transcript(cand, hydrate_agy_full=True, hydrate_agy_generic=False)
    total = len(pt.turns)
    if range_spec:
        start, end = parse_turn_spec(range_spec, total)
    elif last is not None and total > 0:
        start, end = max(1, total - max(1, last) + 1), total
    else:
        start, end = (1, total)

    rows: list[dict[str, Any]] = []
    for t in pt.turns[start - 1 : end] if total > 0 and start <= end else []:
        err_cnt = sum(1 for a in t.tools if a.status == "error")
        rows.append({
            "turn": t.index,
            "turn_id": t.turn_id,
            "timestamp": t.timestamp,
            "compacted_before": t.compacted_before,
            "user_preview": t.user_text.replace("\n", " ")[:140],
            "assistant_replies": len(t.assistant_texts),
            "tool_calls": len(t.tools),
            "tool_errors": err_cnt,
            "status": "retracted" if t.retracted else ("pending_reply" if not t.assistant_texts and not t.tools else "ok"),
        })

    res: dict[str, Any] = {
        "notice": HISTORICAL_NOTICE,
        "handle": pt.handle,
        "cwd": clean_text(pt.cwd),
        "coverage": pt.coverage,
        "warnings": pt.warnings[:5],
        "total_turns": total,
        "has_compaction_summary": bool(pt.summaries),
        "compaction_after_turns": pt.compaction_points,
        "truncated": False,
        "next_range": None,
        "turns": rows,
    }
    enforced = enforce_json_budget(res, "turns", max_bytes)
    kept_rows = enforced["turns"]
    if enforced["truncated"] and kept_rows and kept_rows[-1]["turn"] < end:
        enforced["next_range"] = f"{kept_rows[-1]['turn'] + 1}-{end}"
    return enforced


def history_search(
    cand: SessionCandidate,
    query: str,
    *,
    include_tools: bool = False,
    limit: int = 10,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    q = _strip_surrogates(query).strip()
    if not q:
        raise ValueError("Search query must not be empty.")
    limit = min(max(1, limit), 50)
    pt = parse_transcript(cand, hydrate_agy_full=True, hydrate_agy_generic=include_tools)
    ql = q.lower()
    hits: list[dict[str, Any]] = []

    def make_snippet(hay: str) -> str:
        idx = hay.lower().find(ql)
        if idx < 0:
            return hay[:220]
        lo = max(0, idx - 80)
        hi = min(len(hay), idx + len(q) + 140)
        prefix = "..." if lo > 0 else ""
        suffix = "..." if hi < len(hay) else ""
        return f"{prefix}{hay[lo:hi].replace(chr(10), ' ')}{suffix}"

    total_hits = 0
    for s_idx, s_txt in enumerate(pt.summaries, start=1):
        if ql in s_txt.lower():
            total_hits += 1
            if len(hits) < limit:
                hits.append({
                    "turn": 0,
                    "where": f"compaction_summary#{s_idx}",
                    "timestamp": pt.updated_at,
                    "snippet": make_snippet(s_txt),
                })

    for t in pt.turns:
        candidates_in_turn: list[tuple[str, str]] = [("user", t.user_text)]
        for a in t.assistant_texts:
            candidates_in_turn.append(("assistant", a))
        if include_tools:
            for tool in t.tools:
                candidates_in_turn.append((f"tool:{tool.name}({tool.status})", f"{tool.summary} {tool.output_search or tool.output_preview}"))
        for where, text in candidates_in_turn:
            if text and ql in text.lower():
                total_hits += 1
                if len(hits) < limit:
                    hits.append({
                        "turn": t.index,
                        "where": where,
                        "timestamp": t.timestamp,
                        "snippet": make_snippet(text),
                    })
                break

    res: dict[str, Any] = {
        "notice": HISTORICAL_NOTICE,
        "handle": pt.handle,
        "query": clean_text(q),
        "include_tools": include_tools,
        "coverage": pt.coverage,
        "total_turns": len(pt.turns),
        "total_matching_turns": total_hits,
        "truncated": total_hits > len(hits),
        "matches": hits,
    }
    return enforce_json_budget(res, "matches", max_bytes)


def history_turn(
    cand: SessionCandidate,
    spec: str,
    *,
    include_tools: bool = False,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    max_b = clamp_max_bytes(max_bytes)
    pt = parse_transcript(cand, hydrate_agy_full=True, hydrate_agy_generic=include_tools)
    total = len(pt.turns)
    start, end = parse_turn_spec(spec, total)
    selected = pt.turns[start - 1 : end] if total > 0 and start <= end else []

    out_turns: list[dict[str, Any]] = []
    truncated = False
    max_tools_per_turn = 25

    for t in selected:
        per_msg_cap = max(400, (max_b - 700) // 2)
        u_txt, u_cut = utf8_truncate(t.user_text, per_msg_cap, suffix=" ...[user text truncated]")
        a_joined = "\n\n".join(t.assistant_texts)
        a_txt, a_cut = utf8_truncate(a_joined, per_msg_cap, suffix=" ...[assistant text truncated]")
        entry: dict[str, Any] = {
            "turn": t.index,
            "turn_id": t.turn_id,
            "timestamp": t.timestamp,
            "user": u_txt,
            "assistant": a_txt,
        }
        if t.retracted:
            entry["retracted"] = True
        if include_tools and t.tools:
            if len(t.tools) > max_tools_per_turn:
                truncated = True
                entry["tools_total"] = len(t.tools)
            entry["tools"] = [
                {
                    "name": a.name,
                    "status": a.status,
                    "args": a.summary,
                    **({"output": a.output_preview} if a.output_preview else {}),
                }
                for a in t.tools[:max_tools_per_turn]
            ]
        else:
            entry["tool_count"] = len(t.tools)

        if u_cut or a_cut:
            truncated = True
        out_turns.append(entry)

    res: dict[str, Any] = {
        "notice": HISTORICAL_NOTICE,
        "handle": pt.handle,
        "coverage": pt.coverage,
        "total_turns": total,
        "requested": spec,
        "truncated": truncated,
        "next_turn": None,
        "turns": out_turns,
    }
    enforced = enforce_json_budget(res, "turns", max_b)
    kept_turns = enforced["turns"]
    if enforced["truncated"] and kept_turns and kept_turns[-1]["turn"] < end:
        enforced["next_turn"] = f"{kept_turns[-1]['turn'] + 1}-{end}"
    return enforced
