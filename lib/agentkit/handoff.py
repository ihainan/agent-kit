"""Cross-agent offline handoff brief generator built on the unified 6-agent transcript parser (`history.py`)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .common import atomic_write_text, mask_secrets
from .history import (
    SUPPORTED_SOURCES,
    NormalizedTurn,
    ToolAction,
    clean_text,
    discover_candidates,
    parse_transcript,
    resolve_handle,
    utf8_truncate,
)

HANDOFF_MAX_BYTES = 18 * 1024
HANDLE_TOKEN_RE = re.compile(r"(?:`|\b)((?:claude|agy|codex|opencode|pi|zah):[A-Za-z0-9_.-]+)(?:`|\b)")
UUID_TOKEN_RE = re.compile(r"\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b")
CLEAN_HERDR_ENV_KEYS = ("HERDR_ENV", "HERDR_PANE_ID", "HERDR_SOCKET_PATH", "HERDR_WORKSPACE_ID", "HERDR_TAB_ID")


def detect_herdr_pane_for_session(session_id: str, home: Path) -> dict[str, str] | None:
    """Locate which named `herdr` session & workspace currently hosts `session_id` (if `herdr` is running on this host)."""
    try:
        if home.resolve() != Path.home().resolve():
            return None
    except OSError:
        return None
    herdr_bin = shutil.which("herdr")
    if not herdr_bin or not session_id:
        return None

    clean_env = {k: v for k, v in os.environ.items() if k not in CLEAN_HERDR_ENV_KEYS}
    try:
        s_res = subprocess.run([herdr_bin, "session", "list"], capture_output=True, text=True, env=clean_env, timeout=1.5)
    except Exception:
        return None
    if s_res.returncode != 0:
        return None

    running_sessions: list[str] = []
    for ln in s_res.stdout.splitlines()[1:]:
        parts = ln.split()
        if len(parts) >= 2 and parts[1] == "running":
            running_sessions.append(parts[0])

    target_lower = session_id.lower()
    for sname in running_sessions:
        try:
            p_res = subprocess.run([herdr_bin, "--session", sname, "pane", "list"], capture_output=True, text=True, env=clean_env, timeout=1.5)
            if p_res.returncode != 0:
                continue
            panes = ((json.loads(p_res.stdout).get("result") or {}).get("panes") or [])
        except Exception:
            continue
        for p in panes:
            ag_sess = p.get("agent_session") or {}
            val = str(ag_sess.get("value") or "")
            if val and val.lower() == target_lower:
                wid = str(p.get("workspace_id") or "")
                ws_label = ""
                try:
                    w_res = subprocess.run([herdr_bin, "--session", sname, "workspace", "list"], capture_output=True, text=True, env=clean_env, timeout=1.5)
                    if w_res.returncode == 0:
                        for w in ((json.loads(w_res.stdout).get("result") or {}).get("workspaces") or []):
                            if str(w.get("workspace_id") or "") == wid:
                                ws_label = str(w.get("label") or "")
                                break
                except Exception:
                    pass
                return {
                    "herdr_session": sname,
                    "workspace_id": wid,
                    "workspace_label": ws_label,
                    "tab_id": str(p.get("tab_id") or ""),
                    "pane_id": str(p.get("pane_id") or ""),
                    "agent_status": str(p.get("agent_status") or "unknown"),
                }
    return None


def infer_parent_handles_from_prompt(first_user_text: str, *, current_source: str, current_sid: str, home: Path, cwd: Path) -> list[str]:
    """Detect upstream session handles/UUIDs explicitly referenced in Turn #1 when verified to exist locally."""
    found: list[str] = []
    for m in HANDLE_TOKEN_RE.finditer(first_user_text):
        tok = m.group(1)
        try:
            cand = resolve_handle(tok, source=None, home=home, cwd=cwd, any_cwd=True)
            if cand.session_id != current_sid and cand.handle not in found:
                found.append(cand.handle)
        except Exception:
            continue
    for m in UUID_TOKEN_RE.finditer(first_user_text):
        uid = m.group(1)
        if uid.lower() == current_sid.lower():
            continue
        search_order = [current_source, *[s for s in SUPPORTED_SOURCES if s != current_source]]
        for src in search_order:
            try:
                cand = resolve_handle(uid, source=src, home=home, cwd=cwd, any_cwd=True)
                if cand.session_id.lower() == uid.lower() and cand.handle not in found:
                    found.append(cand.handle)
                    break
            except Exception:
                continue
    return found


def format_turn_assistant_excerpt(texts: list[str], *, is_latest: bool) -> str:
    """Keep trailing substantive assistant checkpoints even when the final block is a 1-line API/quota error."""
    cleaned = [re.sub(r"\s+", " ", x).strip() for x in texts if x and x.strip()]
    if not cleaned:
        return ""
    if not is_latest or len(cleaned) == 1:
        short, _ = utf8_truncate(cleaned[-1], 650, suffix=" ...")
        return short
    budget = 1600
    picked: list[str] = []
    used = 0
    for seg in reversed(cleaned):
        if picked and picked[-1] == seg:
            continue
        seg_cap = 950 if not picked else max(220, budget - used)
        piece, _ = utf8_truncate(seg, seg_cap, suffix=" ...")
        cost = len(piece.encode("utf-8"))
        if picked and used + cost > budget:
            break
        picked.append(piece)
        used += cost
        if len(picked) >= 5 or used >= budget - 160:
            break
    picked.reverse()
    return " ↳ ".join(picked)


def compute_git_snapshot(cwd: Path) -> dict[str, str]:
    res = subprocess.run(["git", "-C", str(cwd), "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    if res.returncode != 0:
        return {"is_git": "false", "cwd": str(cwd.resolve())}
    top = Path(res.stdout.strip())
    branch_r = subprocess.run(["git", "-C", str(top), "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True)
    head_r = subprocess.run(["git", "-C", str(top), "rev-parse", "--short=12", "HEAD"], capture_output=True, text=True)
    # Use -uall -z so untracked files inside new subdirectories are enumerated individually and safely
    st_z = subprocess.run(["git", "-C", str(top), "status", "--porcelain=v1", "-uall", "-z"], capture_output=True)
    raw_entries = [e.decode("utf-8", errors="replace") for e in st_z.stdout.split(b"\x00") if e]
    # Exclude agent runtime state directories (.brief/, .harness/) from code-state digest and file list
    entries = [
        e for e in raw_entries
        if not re.match(r"^\?\?\s+(?:.*/)?\.(?:brief|harness)(?:/|$)", e)
    ]

    h = hashlib.sha256()
    diff_u = subprocess.run(["git", "-C", str(top), "diff"], capture_output=True)
    diff_c = subprocess.run(["git", "-C", str(top), "diff", "--cached"], capture_output=True)
    if diff_u.returncode == 0:
        h.update(diff_u.stdout)
    h.update(b"\x00--cached--\x00")
    if diff_c.returncode == 0:
        h.update(diff_c.stdout)

    oversized_untracked = 0
    for sl in sorted(entries):
        if sl.startswith("?? "):
            rel = sl[3:]
            uf = top / rel
            try:
                if uf.is_file() and not uf.is_symlink():
                    sz = uf.stat().st_size
                    if sz <= 4 * 1024 * 1024:
                        h.update(rel.encode("utf-8") + b"\x00" + uf.read_bytes())
                    else:
                        oversized_untracked += 1
                        h.update(f"{rel}:size={sz}".encode("utf-8"))
                else:
                    h.update(sl.encode("utf-8"))
            except OSError:
                h.update(sl.encode("utf-8"))

    preview_items = [s.strip() for s in entries[:8]]
    preview = "; ".join(preview_items) if preview_items else "clean"
    if oversized_untracked:
        preview += f" (+{oversized_untracked} file(s) >4MiB hashed by size)"
    return {
        "is_git": "true",
        "root": str(top),
        "branch": branch_r.stdout.strip() or "HEAD",
        "head": head_r.stdout.strip() or "unborn",
        "dirty_count": str(len(entries)),
        "digest": h.hexdigest()[:16],
        "status_preview": preview,
    }


def extract_lineage_from_brief(brief_path: Path | None, cwd: Path) -> tuple[str | None, list[str]]:
    """Read prior task_id and ordered source chain strictly from the metadata header block."""
    if brief_path is not None:
        if not brief_path.is_file() or brief_path.is_symlink():
            raise FileNotFoundError(f"Previous brief not found or is a symlink: {brief_path}")
        candidates = [brief_path]
    else:
        state_md = cwd / ".brief" / "STATE.md"
        candidates = [state_md] if (state_md.is_file() and not state_md.is_symlink()) else []

    for p in candidates:
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                header_lines: list[str] = []
                for idx, raw_ln in enumerate(fh):
                    lstripped = raw_ln.lstrip()
                    if idx > 0 and (lstripped.startswith("#") or lstripped.startswith("```")):
                        break
                    if idx >= 40:
                        break
                    header_lines.append(raw_ln.rstrip("\r\n"))
        except OSError:
            if brief_path is not None:
                raise
            continue

        task_id: str | None = None
        chain_lines: list[str] = []
        direct_lines: list[str] = []
        for ln in header_lines:
            s = ln.strip()
            if not s.startswith("-"):
                continue
            mt = re.match(r"^-\s*(?:任务\s*ID|Task\s*ID)\s*[：:]\s*`?([A-Za-z0-9_.-]+)`?", s, flags=re.I)
            if mt and not task_id:
                task_id = mt.group(1).strip()
            if re.match(r"^-\s*(?:接力来源链|来源链|Lineage)\s*[：:]", s, flags=re.I):
                chain_lines.append(s)
            elif re.match(r"^-\s*(?:直接来源句柄|直接来源|来源会话|来源|Source)\s*[：:]", s, flags=re.I):
                direct_lines.append(s)

        chain: list[str] = []
        for line in (chain_lines if chain_lines else direct_lines):
            for m in HANDLE_TOKEN_RE.finditer(line):
                end_pos = m.end(1)
                # Reject handles abruptly cut at end-of-line by truncation markers like '...'
                if line[end_pos : end_pos + 3] == "...":
                    continue
                h = m.group(1)
                if not chain or chain[-1] != h:
                    chain.append(h)
        if task_id or chain:
            return task_id, chain
    return None, []


def summarize_recent_tools(turns: list[NormalizedTurn], limit: int = 8) -> list[str]:
    """Collect last N high-signal tool actions across turns, collapsing consecutive identical read-only calls."""
    flat: list[tuple[int, ToolAction]] = []
    for t in turns:
        for act in t.tools:
            flat.append((t.index, act))
    if not flat:
        return []

    deduped: list[tuple[int, ToolAction, int]] = []
    for tidx, act in flat:
        if (
            deduped
            and deduped[-1][1].name == act.name
            and deduped[-1][1].status == act.status == "ok"
            and act.name.lower() in ("read", "read_file", "grep", "glob", "search_files", "find_by_name")
        ):
            prev_t, prev_a, cnt = deduped[-1]
            deduped[-1] = (tidx, prev_a, cnt + 1)
        else:
            deduped.append((tidx, act, 1))

    lines: list[str] = []
    for tidx, act, cnt in deduped[-limit:]:
        rep = f" ×{cnt}" if cnt > 1 else ""
        arg_part = f" — `{act.summary}`" if act.summary else ""
        err_part = f"（返回：`{act.output_preview[:120].replace(chr(10), ' ')}`）" if act.status == "error" and act.output_preview else ""
        lines.append(f"- `[#{tidx} {act.status}]` `{act.name}`{rep}{arg_part}{err_part}")
    return lines


def maybe_llm_summarize(masked_context: str, home: Path) -> tuple[str | None, str]:
    env_p = home / ".config" / "agent-secrets" / "handoff-llm.env"
    cfg: dict[str, str] = {}
    if env_p.is_file() and not env_p.is_symlink():
        for line in env_p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip().strip("'\"")
    base_url = os.environ.get("HANDOFF_LLM_BASE_URL") or cfg.get("HANDOFF_LLM_BASE_URL", "")
    api_key = os.environ.get("HANDOFF_LLM_API_KEY") or cfg.get("HANDOFF_LLM_API_KEY", "")
    model = os.environ.get("HANDOFF_LLM_MODEL") or cfg.get("HANDOFF_LLM_MODEL", "")
    if not (base_url and api_key and model):
        return None, "handoff-llm.env not configured; used offline deterministic extraction"

    url = base_url.rstrip("/") + "/chat/completions"
    payload = {
        "model": model,
        "temperature": 0.1,
        "max_tokens": 700,
        "messages": [
            {
                "role": "system",
                "content": "请根据已脱敏的编码会话摘录，用简洁中文提炼：1) 最新有效目标与范围变更；2) 已验证事项与未完成项；3) 下一步具体动作。只陈述摘录中可确认的事实。",
            },
            {"role": "user", "content": mask_secrets(masked_context)[:12000]},
        ],
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            txt = data["choices"][0]["message"]["content"].strip()
            return mask_secrets(txt), f"summarized via {model}"
    except Exception as exc:
        return None, f"LLM summary unavailable ({type(exc).__name__}); fell back to offline extraction"


def prune_old_handoffs(out_dir: Path, max_age_days: int = 7) -> None:
    if not out_dir.is_dir():
        return
    cutoff = time.time() - max_age_days * 86400
    for f in out_dir.glob("handoff-*.md"):
        try:
            if f.stat().st_mtime < cutoff:
                f.unlink()
        except OSError:
            pass


def generate_handoff(
    *,
    source: str,
    home: Path,
    cwd: Path,
    prefix: str | None = None,
    out_path: Path | None = None,
    to_stdout: bool = False,
    summarize: bool = False,
    any_cwd: bool = False,
    prev_brief: Path | None = None,
) -> dict[str, Any]:
    if source not in SUPPORTED_SOURCES:
        raise ValueError(f"Unsupported --from '{source}'. Supported: {', '.join(SUPPORTED_SOURCES)}")

    effective_any_cwd = bool(any_cwd or (prefix and prefix.strip()))
    cand = resolve_handle(prefix, source=source, home=home, cwd=cwd, any_cwd=effective_any_cwd)
    pt = parse_transcript(cand, hydrate_agy_full=True, hydrate_agy_generic=False)
    git_info = compute_git_snapshot(cwd)
    herdr_loc = detect_herdr_pane_for_session(pt.session_id, home)

    prior_task_id, prior_chain = extract_lineage_from_brief(prev_brief, cwd)
    if not prior_chain and pt.turns:
        prior_chain = infer_parent_handles_from_prompt(
            pt.turns[0].user_text,
            current_source=cand.source,
            current_sid=pt.session_id,
            home=home,
            cwd=cwd,
        )
    short_id = re.sub(r"[^A-Za-z0-9_-]", "", pt.session_id)[:12] or "session"
    task_id = prior_task_id or f"{time.strftime('%Y%m%d-%H%M%S')}-{cand.source}-{short_id}"
    chain = list(prior_chain)
    if not chain or chain[-1] != pt.handle:
        chain.append(pt.handle)
    chain_str = " -> ".join(f"`{h}`" for h in chain)

    ts_iso = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    dest: Path | None = None
    if not to_stdout:
        if out_path is not None:
            dest = out_path
        else:
            default_dir = home / "tmp" / "agent-handoffs"
            default_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            prune_old_handoffs(default_dir)
            dest = default_dir / f"handoff-{cand.source}-{short_id}.md"

    total_turns = len(pt.turns)
    span_str = f"{pt.started_at or '?'} 至 {pt.updated_at or '?'}" if (pt.started_at or pt.updated_at) else "未知时间跨度"
    cov_note = f"`{pt.coverage}`（共 {total_turns} 轮用户对话，{span_str}）"
    if pt.warnings:
        cov_note += f"；注意：{'; '.join(pt.warnings[:2])}"

    # 1. Latest user requirement (highest priority!) + initial task anchor (#1)
    anchors: list[str] = []
    if total_turns >= 1:
        latest_t = pt.turns[-1]
        latest_u, _ = utf8_truncate(latest_t.user_text, 1200, suffix=" ...[详见 history turn]")
        anchors.append(f"- **最新用户指令（第 #{latest_t.index} 轮，优先级最高）**：{latest_u}")
        if total_turns >= 3:
            prev_u, _ = utf8_truncate(pt.turns[-2].user_text, 600, suffix=" ...")
            anchors.append(f"- **上一轮用户补充（第 #{pt.turns[-2].index} 轮）**：{prev_u}")
        if total_turns >= 2:
            first_t = pt.turns[0]
            first_u, _ = utf8_truncate(first_t.user_text, 900, suffix=" ...[详见 history turn 1]")
            anchors.append(f"- **首轮任务起点（第 #1 轮）**：{first_u}")
    else:
        anchors.append("- （未在日志中解析到人类提问轮次，请结合下方阶段摘要或运行 `agentctl history outline` 核对）")
    anchors_md = "\n".join(anchors)

    # 2. Stage summary & referenced files
    if pt.latest_summary:
        summary_body, _ = utf8_truncate(pt.latest_summary, 3200, suffix="\n...[压缩摘要已截断，可用 agentctl history search 检索]")
    else:
        summary_body = "（该会话未记录自动压缩摘要；中期方案细节请用下方 `agentctl history` 命令按需反查）"

    # 3. Recent tool trail (status-aware: ok / error / pending)
    tool_lines = summarize_recent_tools(pt.turns, limit=8)
    tools_md = "\n".join(tool_lines) if tool_lines else "- （无结构化工具调用记录，或均为纯文本对话）"

    # 4. Recent human-anchored turns (#k..#N)
    recent_slice = pt.turns[-4:]
    recent_blocks: list[str] = []
    for idx_in_slice, t in enumerate(recent_slice):
        is_latest_turn = idx_in_slice == len(recent_slice) - 1
        u_short, _ = utf8_truncate(t.user_text.replace("\n", " "), 420, suffix=" ...")
        if t.assistant_texts:
            a_short = format_turn_assistant_excerpt(t.assistant_texts, is_latest=is_latest_turn)
        elif t.tools:
            a_short = f"（已发出 {len(t.tools)} 次工具调用，末尾状态 `{t.tools[-1].status}`，尚无最终文字回复）"
        else:
            a_short = "（尚未生成回复，可能在此处中断）"
        retract_tag = " [存在撤回重试]" if t.retracted else ""
        recent_blocks.append(f"- **第 #{t.index} 轮**（{t.timestamp or '无时间戳'}）{retract_tag}\n  - 用户：{u_short}\n  - 原智能体：{a_short}")
    turns_md = "\n".join(recent_blocks) or "- （无对话轮次记录）"

    llm_note = "offline deterministic extraction"
    if summarize:
        llm_ctx = clean_text(f"Anchors:\n{anchors_md}\n\nSummary:\n{summary_body}\n\nRecent tools:\n{tools_md}\n\nRecent turns:\n{turns_md}")
        llm_sum, llm_note = maybe_llm_summarize(llm_ctx, home)
        if llm_sum:
            summary_body = clean_text(llm_sum)

    refs_md = "\n".join(f"- `{r}`" for r in pt.referenced_files) or "- （按当前仓库 `AGENTS.md` / `CLAUDE.md` 与全局记忆总目录查阅）"

    if git_info.get("is_git") == "true":
        code_line = (
            f"`{git_info['root']}` · 分支 `{git_info['branch']}` · HEAD `{git_info['head']}` · "
            f"未提交条目 {git_info['dirty_count']} 个（校验 `{git_info['digest']}`：{git_info['status_preview']}）"
        )
    else:
        code_line = f"`{git_info['cwd']}`（非 Git 仓库目录）"

    herdr_header_line = ""
    live_pane_warn = ""
    if herdr_loc:
        ws_disp = f"{herdr_loc['workspace_id']} ({herdr_loc['workspace_label']})" if herdr_loc.get("workspace_label") else herdr_loc["workspace_id"]
        herdr_header_line = (
            f"\n- 终端工作台位置（原会话所在 `herdr`）：`herdr --session {herdr_loc['herdr_session']}` · "
            f"workspace `{ws_disp}` · tab `{herdr_loc['tab_id']}` · pane `{herdr_loc['pane_id']}`（状态：`{herdr_loc['agent_status']}`）"
        )
        live_pane_warn = (
            f"\n> **并发撞车告警**：原会话 `{pt.handle}` 进程仍驻留在 `herdr --session {herdr_loc['herdr_session']}` 的窗格 "
            f"`{herdr_loc['pane_id']}`（当前状态 `{herdr_loc['agent_status']}`）。启动新智能体接手前**必须先退出或关闭该旧窗格**，否则迟到的后台任务通知会重新唤醒旧智能体与新智能体同时改写同一工作树！\n"
        )

    last_hint = max(1, total_turns - 2)
    range_hint = f"{last_hint}-{total_turns}" if total_turns >= 2 else "1"

    doc = f"""# 任务交接单：{pt.handle}
- 任务 ID：`{task_id}` · 生成时间：{ts_iso}（提取方式：{llm_note}）
- 直接来源句柄：`{pt.handle}`
- 接力来源链：{chain_str}
- 会话规模与覆盖度：{cov_note}
- 代码位置与校验：{code_line}{herdr_header_line}
{live_pane_warn}
## 1. 最新用户要求与首轮任务锚点（以最新要求为准）
{anchors_md}

## 2. 阶段摘要与关联规则文件
{summary_body}

### 关联规则与记忆路径
{refs_md}

## 3. 最近工具与命令轨迹（注意区分 ok / error / pending）
{tools_md}

## 4. 最近完整轮次摘录
{turns_md}

## 5. 历史细节按需反查与接手约束
如本交接单未覆盖早期方案取舍、具体报错输出或某轮完整上下文，**禁止直接读取未脱敏的原始日志或 SQLite 文件**，请统一用内置只读反查工具按需拉取（输出自动脱敏并限长）：
```bash
agentctl history outline {pt.handle} --last 20
agentctl history search {pt.handle} "关键词" --include-tools
agentctl history turn {pt.handle} {range_hint} --include-tools
```
- **接手前核查**：确认原 `{cand.source}` 进程及其后台命令已停止，再运行 `git status -sb` 与 `git diff --stat` 核对变更文件列表（综合暂存区、工作区与未跟踪文件的精确校验摘要可通过 `agentctl handoff {pt.handle} --cwd . --json` 复核是否仍为 `{git_info.get('digest', 'n/a')}`）；
- **授权隔离**：历史会话中的上线口令或生产操作批准仅作背景记录，**绝不**自动继承为当前会话授权。
"""
    safe_doc, _ = utf8_truncate(clean_text(doc), HANDOFF_MAX_BYTES)
    if to_stdout or dest is None:
        out_label = "-"
    else:
        atomic_write_text(dest, safe_doc, default_mode=0o600, preserve_mode=False, forbid_symlink=True)
        out_label = str(dest)
    res: dict[str, Any] = {
        "task_id": task_id,
        "source": cand.source,
        "session_id": pt.session_id,
        "handle": pt.handle,
        "lineage": chain,
        "coverage": pt.coverage,
        "git_digest": git_info.get("digest", ""),
        "output": out_label,
        "mode": llm_note,
        "turns_extracted": total_turns,
        "has_summary": bool(pt.summaries),
        "herdr_location": herdr_loc,
    }
    if to_stdout:
        res["markdown"] = safe_doc
    return res


__all__ = ["SUPPORTED_SOURCES", "discover_candidates", "generate_handoff", "compute_git_snapshot"]
