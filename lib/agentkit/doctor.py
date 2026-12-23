"""Six role-aware environment doctor checks and repository privacy leak audit."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tomllib
from pathlib import Path
from typing import Any

from .agy_auto import _validate_hook_event_registration
from .common import (
    SECRET_PATTERNS,
    compute_no_proxy,
    compute_preferred_path,
    load_host_profile,
    mask_secrets,
    strip_jsonc_comments,
)
from .sync_mcp import (
    RULE_TARGETS,
    compile_global_rule,
    compute_rule_drift_diff,
    load_full_managed_state,
    load_mcp_catalog,
)


def expand_agy_includes(text: str, base_dir: Path, _seen: set[str] | None = None) -> str:
    seen = set(_seen or ())

    def repl(m: re.Match[str]) -> str:
        raw_p = m.group(2).strip()
        p = Path(raw_p) if os.path.isabs(raw_p) else (base_dir / raw_p)
        if p.is_file():
            rp = str(p.resolve())
            if rp in seen:
                return ""
            sub_txt = p.read_text(encoding="utf-8", errors="replace")
            return expand_agy_includes(sub_txt, p.parent, seen | {rp})
        return m.group(0)

    return re.sub(r"@\[([^\]]+)\]\(([^)]+)\)", repl, text)


def run_doctor(kit_root: Path, *, home: Path, local_dir: Path, role: str | None = None) -> dict[str, Any]:
    profile = load_host_profile(kit_root, home, role, local_dir)
    effective_role = profile["role"]
    checks: list[dict[str, Any]] = []

    def record(name: str, status: str, detail: str) -> None:
        checks.append({"name": name, "status": status, "detail": detail})

    # 1. Rule & skill size budgets + compiled global rule drift check
    rule_errors: list[str] = []
    rule_warns: list[str] = []
    total_rule_bytes = 0
    _, compiled_rules_state = load_full_managed_state(home / ".config" / "agent-kit" / "managed-state.json")
    for agent in profile.get("agents", list(RULE_TARGETS.keys())):
        rel = RULE_TARGETS.get(agent)
        if not rel:
            continue
        p = home / rel
        if not p.is_file():
            rule_warns.append(f"Missing {p} (run agentctl sync)")
            continue
        raw_rule = p.read_text(encoding="utf-8", errors="replace")
        prev_entry = compiled_rules_state.get(agent)
        if prev_entry:
            disk_sha = hashlib.sha256(raw_rule.encode("utf-8")).hexdigest()
            exp_sha = hashlib.sha256(compile_global_rule(kit_root, local_dir, agent).encode("utf-8")).hexdigest()
            if disk_sha != prev_entry.get("sha256") and disk_sha != exp_sha:
                rule_warns.append(f"{p} has unmerged direct local edits (run 'agentctl audit')")
        txt = expand_agy_includes(raw_rule, p.parent)
        sz = len(txt.encode("utf-8"))
        if sz >= 23500:
            rule_errors.append(f"{p} is {sz} B (>= 23,500 B single-file limit)")
    agy_mem = home / ".gemini" / "AGENTS.md"
    if agy_mem.is_file():
        expanded = expand_agy_includes(agy_mem.read_text(encoding="utf-8"), agy_mem.parent)
        msz = len(expanded.encode("utf-8"))
        total_rule_bytes += msz
        if msz >= 23500:
            rule_errors.append(f"{agy_mem} expanded size {msz} B >= 23,500 B cap")
        elif msz > 18000:
            rule_warns.append(f"MEMORY.md expanded size {msz} B > 18,000 B warning threshold")
    agy_gem = home / ".gemini" / "GEMINI.md"
    if agy_gem.is_file():
        total_rule_bytes += len(expand_agy_includes(agy_gem.read_text(encoding="utf-8"), agy_gem.parent).encode("utf-8"))
    # Approx 3 bytes per token heuristic for CJK+ASCII mixed Markdown; 20,000 tokens ~ 60,000 B
    if total_rule_bytes > 56000:
        rule_errors.append(f"Combined AGY standing rules {total_rule_bytes} B risks exceeding 20,000-token budget")

    skill_chars = 0
    skills_dir = home / ".agents" / "skills"
    if skills_dir.is_dir():
        for sk in sorted(skills_dir.iterdir()):
            sk_md = sk / "SKILL.md"
            if sk_md.is_file():
                head = sk_md.read_text(encoding="utf-8", errors="ignore")[:2500]
                m = re.match(r"^---\n([\s\S]*?)\n---", head)
                skill_chars += len(m.group(1)) if m else min(len(head), 500)
    if skill_chars > 45000:
        rule_errors.append(f"Serialized global skill descriptions {skill_chars} chars > 45,000 budget")

    if rule_errors:
        record("rule_and_skill_budget", "fail", "; ".join(rule_errors))
    elif rule_warns:
        record("rule_and_skill_budget", "warn", "; ".join(rule_warns))
    else:
        record("rule_and_skill_budget", "ok", f"All rule files < 23.5 KB; skill index {skill_chars} chars")

    # 2. Repo dual-rule symlink & redundant GEMINI.md consistency
    ws_dirs = [Path(d) for d in (profile.get("workspace_dirs") or []) if Path(d).is_dir()]
    dual_issues: list[str] = []
    checked_repos = 0
    for ws in ws_dirs:
        candidates = [
            ws,
            *[
                c for c in sorted(ws.iterdir())
                if c.is_dir()
                and not c.is_symlink()
                and c.name not in ("Archived", "References")
                and ".bk." not in c.name
                and (c / ".git").is_dir()
            ],
        ]
        for repo in candidates:
            cm = repo / "CLAUDE.md"
            am = repo / "AGENTS.md"
            gm = repo / "GEMINI.md"
            if (am.is_symlink() and not am.exists()) or (cm.is_symlink() and not cm.exists()):
                dual_issues.append(f"{repo.name}: broken rule symlink")
            elif cm.is_file() and am.is_file() and not am.is_symlink() and not cm.is_symlink():
                checked_repos += 1
                if cm.read_bytes() != am.read_bytes():
                    dual_issues.append(f"{repo.name}: distinct non-symlink AGENTS.md & CLAUDE.md")
                else:
                    dual_issues.append(f"{repo.name}: duplicate non-symlink AGENTS.md & CLAUDE.md")
            elif am.is_symlink() and cm.is_file() and not cm.is_symlink():
                checked_repos += 1
                dual_issues.append(f"{repo.name}: legacy symlink direction AGENTS.md -> CLAUDE.md (prefer AGENTS.md canonical)")
            elif cm.exists() and not am.exists():
                checked_repos += 1
                dual_issues.append(f"{repo.name}: legacy CLAUDE.md only (migrate to AGENTS.md + CLAUDE.md->AGENTS.md)")
            elif am.exists() and not cm.exists():
                checked_repos += 1
                dual_issues.append(f"{repo.name}: missing CLAUDE.md -> AGENTS.md compatibility symlink")
            elif cm.exists() or am.exists():
                checked_repos += 1
            if gm.is_file() and not gm.is_symlink() and (cm.exists() or am.exists()):
                dual_issues.append(f"{repo.name}: extra non-symlink GEMINI.md (double-loaded by AGY)")
    if dual_issues:
        record(
            "repo_rule_consistency",
            "warn",
            f"{len(dual_issues)} rule issue(s) (first 3: {', '.join(dual_issues[:3])}) — run 'agentctl audit' for full fix list",
        )
    else:
        record("repo_rule_consistency", "ok", f"Checked {checked_repos} workspace/repo root(s), 0 rule issues")

    # 3. Non-interactive shell PATH & Node version
    env_sh = home / ".config" / "agent-kit" / "env.sh"
    req_bins: list[str] = profile.get("required_bins", ["git", "python3"])
    missing_bins: list[str] = []
    clean_env = {"HOME": str(home), "PATH": "/usr/local/bin:/usr/bin:/bin"}
    for b in req_bins:
        if not re.match(r"^[A-Za-z0-9_.-]+$", b):
            missing_bins.append(b)
            continue
        script = '[ -f "$1" ] && . "$1" >/dev/null 2>&1; command -v "$2"'
        res = subprocess.run(["sh", "-c", script, "sh", str(env_sh), b], capture_output=True, text=True, env=clean_env, timeout=5)
        if res.returncode != 0:
            missing_bins.append(b)
    min_node = int(profile.get("min_node_major") or 0)
    node_detail = ""
    if min_node > 0 and "node" not in missing_bins:
        nres = subprocess.run(
            ["sh", "-c", '[ -f "$1" ] && . "$1" >/dev/null 2>&1; node -v', "sh", str(env_sh)],
            capture_output=True,
            text=True,
            env=clean_env,
            timeout=5,
        )
        m = re.search(r"v(\d+)", nres.stdout)
        major = int(m.group(1)) if m else 0
        node_detail = f", node={nres.stdout.strip()}"
        if major < min_node:
            missing_bins.append(f"node>={min_node} (got {nres.stdout.strip()})")
    if missing_bins:
        record("noninteractive_path", "fail", f"Missing in non-interactive sh: {', '.join(missing_bins)}")
    else:
        record("noninteractive_path", "ok", f"Resolved {', '.join(req_bins)} in non-interactive sh{node_detail}")

    # 4. NO_PROXY verification
    expected_np = [x for x in compute_no_proxy(profile).split(",") if x]
    proxy_active = bool(os.environ.get("HTTP_PROXY") or os.environ.get("HTTPS_PROXY") or os.environ.get("http_proxy") or os.environ.get("https_proxy"))
    if profile.get("require_no_proxy") or proxy_active:
        np_probe = subprocess.run(
            ["sh", "-c", '[ -f "$1" ] && . "$1" >/dev/null 2>&1; printf "%s,%s" "${NO_PROXY:-}" "${no_proxy:-}"', "sh", str(env_sh)],
            capture_output=True,
            text=True,
            timeout=5,
        )
        active_segs = {s.strip() for s in np_probe.stdout.split(",") if s.strip()}
        missing_np = [seg for seg in expected_np if seg not in active_segs]
        if missing_np:
            record("no_proxy_bypass", "fail", f"Missing NO_PROXY entries: {', '.join(missing_np)}")
        else:
            record("no_proxy_bypass", "ok", f"Verified {len(expected_np)} NO_PROXY segments in env/env.sh")
    else:
        record("no_proxy_bypass", "ok", "Proxy inactive and not required by role")

    # 5. /tmp capacity & Go cache paths
    tmp_free_gb = shutil.disk_usage("/tmp").free / (1024**3)
    cache_issues: list[str] = []
    if tmp_free_gb < 1.0:
        cache_issues.append(f"/tmp free space low: {tmp_free_gb:.2f} GiB < 1.0 GiB")
    if profile.get("check_go_cache"):
        croot = profile.get("cache_root")
        if not croot:
            cache_issues.append("check_go_cache enabled but cache_root is unset (configure in local/host.json)")
        else:
            env_txt = env_sh.read_text(encoding="utf-8") if env_sh.is_file() else ""
            if f'GOTMPDIR="{croot}/gotmp"' not in env_txt:
                cache_issues.append("GOTMPDIR not configured to cache_root in env.sh")
            if f'GOCACHE="{croot}/go-build"' not in env_txt:
                cache_issues.append("GOCACHE not configured to cache_root in env.sh")
    if cache_issues:
        record("tmp_and_build_cache", "warn", "; ".join(cache_issues))
    else:
        record("tmp_and_build_cache", "ok", f"/tmp free={tmp_free_gb:.1f} GiB; cache configuration ok")

    # 6. Credential permissions & O_NOFOLLOW check
    perm_issues: list[str] = []
    uid = os.getuid()
    sec_dir = home / ".config" / "agent-secrets"
    if not sec_dir.exists() and not sec_dir.is_symlink():
        perm_issues.append(f"Missing {sec_dir} (run agentctl sync)")
    for dpath in (sec_dir, home / "tmp" / "agent-handoffs"):
        if not dpath.exists() and not dpath.is_symlink():
            continue
        if dpath.is_symlink():
            perm_issues.append(f"{dpath} must not be a symlink")
            continue
        st = dpath.lstat()
        if st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o700:
            perm_issues.append(f"{dpath} mode {oct(stat.S_IMODE(st.st_mode))} must be 0700 owned by current user")
        for sf in dpath.iterdir():
            if sf.is_symlink():
                perm_issues.append(f"Protected file {sf} must not be a symlink")
            elif sf.is_file():
                fst = sf.lstat()
                if fst.st_uid != uid or stat.S_IMODE(fst.st_mode) != 0o600:
                    perm_issues.append(f"Protected file {sf} mode {oct(stat.S_IMODE(fst.st_mode))} must be 0600")
    for cf_name in ("agy-classifier.json", "agy-openrouter-fallback.json"):
        cf = local_dir / cf_name
        if not cf.exists() and not cf.is_symlink():
            continue
        if cf.is_symlink():
            perm_issues.append(f"Protected file {cf} must not be a symlink")
        elif cf.is_file():
            fst = cf.lstat()
            if fst.st_uid != uid or stat.S_IMODE(fst.st_mode) != 0o600:
                perm_issues.append(f"Protected file {cf} mode {oct(stat.S_IMODE(fst.st_mode))} must be 0600")
    if perm_issues:
        record("credential_permissions", "fail", "; ".join(perm_issues))
    else:
        record("credential_permissions", "ok", f"{sec_dir} satisfies 0700/0600 ownership & no-symlink policy")

    ok = all(c["status"] != "fail" for c in checks)
    return {"ok": ok, "role": effective_role, "checks": checks}


SKIP_SCAN_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".cache",
    ".harness",
    ".brief",
    ".worktrees",
    "worktrees",
    "Archived",
    "References",
    "agent-templates",
}


def _non_heading_set(path: Path, *, expand_agy: bool = False) -> tuple[list[str], set[str]]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    if expand_agy:
        raw = expand_agy_includes(raw, path.parent)
    lines = [
        ln.strip()
        for ln in raw.splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]
    return lines, set(lines)


def _is_secondary_git_worktree(repo_dir: Path) -> bool:
    dot_git = repo_dir / ".git"
    try:
        if dot_git.is_file() and not dot_git.is_symlink():
            head = dot_git.read_text(encoding="utf-8", errors="replace")[:256]
            return "/.git/worktrees/" in head
    except OSError:
        return False
    return False


def _compile_expected_global_rule(kit_root: Path, local_dir: Path, agent: str) -> str:
    return compile_global_rule(kit_root, local_dir, agent, include_banner=True)


def _safe_exists(p: Path) -> bool:
    try:
        return p.exists()
    except OSError:
        return False


def _safe_is_symlink(p: Path) -> bool:
    try:
        return p.is_symlink()
    except OSError:
        return False


def _scan_rule_dirs_in_repo(repo_root: Path, max_depth: int = 3) -> list[Path]:
    """Return directories inside repo_root (including repo_root itself) that contain CLAUDE.md, AGENTS.md, or GEMINI.md."""
    hits: list[Path] = []

    def walk(cur: Path, depth: int) -> None:
        is_persona_template = depth > 0 and _safe_exists(cur / "SOUL.md") and _safe_exists(cur / "IDENTITY.md")
        has_rule = (not is_persona_template) and any(_safe_exists(cur / fn) or _safe_is_symlink(cur / fn) for fn in ("CLAUDE.md", "AGENTS.md", "GEMINI.md"))
        if has_rule:
            hits.append(cur)
        if depth >= max_depth:
            return
        try:
            entries = sorted(cur.iterdir())
        except OSError:
            return
        for child in entries:
            try:
                if not child.is_dir() or child.is_symlink():
                    continue
                if child.name in SKIP_SCAN_DIRS or child.name.startswith("."):
                    continue
                if _safe_exists(child / ".git"):
                    continue
            except OSError:
                continue
            walk(child, depth + 1)

    walk(repo_root, 0)
    return hits


def run_config_audit(
    kit_root: Path,
    *,
    home: Path,
    local_dir: Path,
    role: str | None = None,
    extra_cwd: Path | None = None,
    include_worktrees: bool = False,
) -> dict[str, Any]:
    """Read-only deep audit of global & project/subdirectory agent configs with exact remediation commands."""
    profile = load_host_profile(kit_root, home, role, local_dir)
    effective_role = profile["role"]
    active_agents: list[str] = profile.get("agents", list(RULE_TARGETS.keys()))
    preferred_path = compute_preferred_path(home)
    findings: list[dict[str, str]] = []

    def add(severity: str, category: str, code: str, scope: str, issue: str, fix: str) -> None:
        findings.append({
            "severity": severity,
            "category": category,
            "code": code,
            "scope": mask_secrets(scope),
            "issue": mask_secrets(issue),
            "fix": mask_secrets(fix),
        })

    # --- G1. Global compiled rule drift ---
    global_sizes: dict[str, int] = {}
    _, compiled_rules_state = load_full_managed_state(home / ".config" / "agent-kit" / "managed-state.json")
    for ag in active_agents:
        rel = RULE_TARGETS.get(ag)
        if not rel:
            continue
        p = home / rel
        expected = _compile_expected_global_rule(kit_root, local_dir, ag)
        if not p.is_file():
            add("warn", "global", "missing_global_rule", str(p), f"{ag} 全局规则文件缺失", "agentctl sync")
            continue
        actual = p.read_text(encoding="utf-8", errors="replace")
        global_sizes[ag] = len(expand_agy_includes(actual, p.parent).encode("utf-8"))
        if actual != expected:
            actual_sha = hashlib.sha256(actual.encode("utf-8")).hexdigest()
            prev_entry = compiled_rules_state.get(ag)
            if prev_entry and actual_sha != prev_entry.get("sha256"):
                diff_snip = compute_rule_drift_diff(prev_entry.get("content", expected), actual, str(p), max_lines=16)
                add(
                    "error",
                    "global",
                    "compiled_rule_drifted",
                    str(p),
                    f"{ag} 全局规则存在未收编的外部直接修改（agentctl sync 已暂停覆盖该文件）：\n{diff_snip}",
                    f"将需保留的新增条款移入 {kit_root / 'rules/GLOBAL.md'}（跨机零隐私）或 {local_dir / 'rules/GLOBAL.local.md'}（本机私有），然后执行: agentctl sync --force-rules",
                )
            else:
                add(
                    "warn",
                    "global",
                    "global_rule_drift",
                    str(p),
                    f"{ag} 全局规则尚未同步最新源码模板",
                    "agentctl sync",
                )

    # --- G2. Global & project-scoped MCP hygiene across all 6 CLIs ---
    catalog = load_mcp_catalog(kit_root, home, local_dir)
    retired_names = set(profile.get("retired_mcp_servers") or ["bitwarden", "bitwarden-mcp"])
    url_secret_re = re.compile(r"(?i)([?&](?:api[_-]?key|token|key|secret|access_token)=)([^&#\s]+)")

    def check_mcp_cmd_and_url(cli_label: str, scope_label: str, srv_name: str, entry: dict[str, Any], is_enabled: bool) -> None:
        url = str(entry.get("url") or "")
        if url and url_secret_re.search(url):
            add(
                "error",
                "global",
                "mcp_url_plaintext_secret",
                f"{cli_label}:{scope_label}:{srv_name}",
                f"MCP URL 中含有明文查询密钥参数（{url_secret_re.sub(r'\\1***', url)}）",
                "改用 ~/.config/agent-secrets/<name>.env (0600) 环境变量注入或按需 Skill，并从配置文件移除明文 URL",
            )
        if not is_enabled:
            return
        cmd_val = entry.get("command")
        bin_name = ""
        if isinstance(cmd_val, str):
            bin_name = cmd_val
        elif isinstance(cmd_val, list) and cmd_val:
            bin_name = str(cmd_val[0])
        if bin_name:
            env_map = entry.get("env") or entry.get("environment") or {}
            search_p = env_map.get("PATH") if isinstance(env_map, dict) and env_map.get("PATH") else preferred_path
            resolved = bin_name if (os.path.isabs(bin_name) and os.access(bin_name, os.X_OK)) else shutil.which(bin_name, path=search_p)
            if not resolved:
                add(
                    "warn",
                    "global",
                    "mcp_missing_binary",
                    f"{cli_label}:{scope_label}:{srv_name}",
                    f"已启用的 MCP 服务命令 '{bin_name}' 在非交互 PATH 中找不到可执行文件",
                    f"确认 '{bin_name}' 已安装，或运行 'agentctl sync' 注入完整 PATH，或停用该 MCP",
                )

    cl_json = home / ".claude.json"
    if cl_json.is_file():
        try:
            cl_obj = json.loads(cl_json.read_text(encoding="utf-8"))
            top_ms = cl_obj.get("mcpServers") if isinstance(cl_obj.get("mcpServers"), dict) else {}
            stale_top: list[str] = []
            for sname, sentry in top_ms.items():
                if isinstance(sentry, dict):
                    check_mcp_cmd_and_url("claude", "top-level", sname, sentry, True)
                if sname in retired_names or (sname in catalog and effective_role not in (catalog[sname].get("enabled_roles") or [])):
                    stale_top.append(sname)
            if stale_top:
                add(
                    "warn",
                    "global",
                    "claude_stale_mcp",
                    str(cl_json),
                    f"~/.claude.json 顶层仍残留已停用/已转 Skill 的 MCP 服务: {', '.join(sorted(stale_top))}（因有运行中的 claude 进程被保护跳过）",
                    "在无活跃 Claude 会话时执行 'agentctl sync'（或执行 'agentctl sync --force-claude' / 'claude mcp remove <name>'）",
                )
            proj_stale: list[str] = []
            projs = cl_obj.get("projects") if isinstance(cl_obj.get("projects"), dict) else {}
            for pkey, pval in projs.items():
                pms = pval.get("mcpServers") if isinstance(pval, dict) and isinstance(pval.get("mcpServers"), dict) else {}
                for sname, sentry in pms.items():
                    if isinstance(sentry, dict):
                        check_mcp_cmd_and_url("claude", f"project:{pkey}", sname, sentry, True)
                    if sname in retired_names or (sname in catalog and effective_role not in (catalog[sname].get("enabled_roles") or [])):
                        proj_stale.append(f"{Path(pkey).name or pkey}({sname})")
            if proj_stale:
                add(
                    "warn",
                    "global",
                    "claude_project_stale_mcp",
                    f"{cl_json}#projects",
                    f"~/.claude.json 的 {len(proj_stale)} 个项目级配置中仍残留旧 MCP: {', '.join(proj_stale[:5])}",
                    "在无活跃 Claude 会话时执行 'agentctl sync'（或 'agentctl sync --force-claude'）自动清理项目级残留项",
                )
        except Exception as exc:
            add("error", "global", "claude_json_invalid", str(cl_json), f"解析 ~/.claude.json 失败: {exc}", "检查 JSON 语法或从 ~/.config/agent-kit/backups 恢复")

    for cli_lbl, rel_p in (("agy", ".gemini/config/mcp_config.json"), ("pi", ".pi/agent/mcp.json"), ("zah", ".config/zah/mcp.json")):
        mp = home / rel_p
        if mp.is_file():
            try:
                mobj = json.loads(mp.read_text(encoding="utf-8"))
                for sname, sentry in (mobj.get("mcpServers") or {}).items():
                    if isinstance(sentry, dict):
                        check_mcp_cmd_and_url(cli_lbl, rel_p, sname, sentry, not bool(sentry.get("disabled", False)))
            except Exception as exc:
                add("error", "global", "mcp_json_invalid", str(mp), f"解析 {mp} 失败: {exc}", "运行 'agentctl sync' 修复")

    cx_toml = home / ".codex" / "config.toml"
    if cx_toml.is_file():
        try:
            raw_cx = cx_toml.read_text(encoding="utf-8")
            cx_obj = tomllib.loads(raw_cx)
            for sname, sentry in (cx_obj.get("mcp_servers") or {}).items():
                if isinstance(sentry, dict):
                    check_mcp_cmd_and_url("codex", ".codex/config.toml", sname, sentry, bool(sentry.get("enabled", True)))
            if 'project_doc_fallback_filenames' not in raw_cx:
                add(
                    "warn",
                    "global",
                    "codex_missing_fallback_cfg",
                    str(cx_toml),
                    "~/.codex/config.toml 未配置 project_doc_fallback_filenames = [\"CLAUDE.md\"]，遇到仅有 CLAUDE.md 的旧子目录时 Codex 无法自动回退",
                    "在 ~/.codex/config.toml 顶层加入: project_doc_fallback_filenames = [\"CLAUDE.md\"]（或对所有项目执行 agentctl align-repo）",
                )
        except Exception as exc:
            add("error", "global", "codex_toml_invalid", str(cx_toml), f"解析 ~/.codex/config.toml 失败: {exc}", "检查 TOML 语法")

    oc_json = home / ".config" / "opencode" / "opencode.json"
    if not oc_json.is_file() and (home / ".config" / "opencode" / "opencode.jsonc").is_file():
        oc_json = home / ".config" / "opencode" / "opencode.jsonc"
    if oc_json.is_file():
        try:
            oc_obj = json.loads(strip_jsonc_comments(oc_json.read_text(encoding="utf-8")))
            mcp_r = oc_obj.get("mcp") or {}
            sm = mcp_r.get("servers") if isinstance(mcp_r.get("servers"), dict) else mcp_r
            for sname, sentry in sm.items():
                if isinstance(sentry, dict):
                    en = (not bool(sentry.get("disabled", False))) if "disabled" in sentry else bool(sentry.get("enabled", True))
                    check_mcp_cmd_and_url("opencode", oc_json.name, sname, sentry, en)
        except Exception as exc:
            add("error", "global", "opencode_json_invalid", str(oc_json), f"解析 {oc_json} 失败: {exc}", "检查 JSON/JSONC 语法")

    # --- G3. Global skill directories hygiene ---
    shared_skills = home / ".agents" / "skills"
    cli_skill_roots: tuple[tuple[str, Path], ...] = (
        ("claude", home / ".claude" / "skills"),
        ("agy", home / ".gemini" / "config" / "skills"),
        ("codex", home / ".codex" / "skills"),
    )
    cli_root_prefixes = tuple(str(p) + os.sep for _, p in cli_skill_roots)

    for sk_label, sk_root in (("shared", shared_skills), *cli_skill_roots):
        if not sk_root.is_dir():
            continue
        for entry in sorted(sk_root.iterdir()):
            if entry.name.startswith("."):
                continue
            if entry.is_symlink() and not entry.exists():
                add(
                    "warn",
                    "global",
                    "broken_skill_symlink",
                    str(entry),
                    f"失效的技能软链接（目标 {os.readlink(entry)} 不存在）",
                    f"rm \"{entry}\" && agentctl sync",
                )
                continue

            if sk_label == "shared":
                if entry.is_symlink():
                    raw_target = os.readlink(entry)
                    abs_target = str((entry.parent / raw_target).resolve()) if not os.path.isabs(raw_target) else raw_target
                    if any(abs_target.startswith(pref) or raw_target.startswith(pref) for pref in cli_root_prefixes):
                        add(
                            "warn",
                            "global",
                            "reverse_skill_symlink",
                            str(entry),
                            f"公共技能目录反向软链到了单一 CLI 目录 ({raw_target})，违背 ~/.agents/skills 单真源方向",
                            f"rm \"{entry}\" && mv \"{abs_target.rstrip('/')}\" \"{entry}\" && ln -s \"{entry}\" \"{abs_target.rstrip('/')}\"",
                        )
            else:
                peer = shared_skills / entry.name
                if entry.is_dir() and not entry.is_symlink():
                    if not peer.exists() and not peer.is_symlink():
                        code_name = "claude_only_isolated_skill" if sk_label == "claude" else "cli_only_isolated_skill"
                        add(
                            "warn",
                            "global",
                            code_name,
                            str(entry),
                            f"技能 '{entry.name}' 仅存放在 {sk_root} 实体目录，其他智能体 CLI 无法读取",
                            f"mv \"{entry}\" \"{peer}\" && ln -s \"{peer}\" \"{entry}\"",
                        )
                    else:
                        add(
                            "warn",
                            "global",
                            "duplicate_skill_real_dirs",
                            str(entry),
                            f"技能 '{entry.name}' 在 {sk_root} 与 {shared_skills} 各存一份独立实体目录（未建软链），升级任一侧会导致多智能体版本分叉",
                            f"diff -rq \"{peer}\" \"{entry}\" 核对保留最新版至 \"{peer}\"，备份并移除 \"{entry}\" 后执行: ln -s \"{peer}\" \"{entry}\"",
                        )
                elif entry.is_symlink() and peer.exists():
                    raw_target = os.readlink(entry)
                    if os.path.realpath(entry) != os.path.realpath(peer):
                        add(
                            "warn",
                            "global",
                            "diverged_skill_symlink",
                            str(entry),
                            f"技能软链 '{entry}' 指向 {raw_target}，与公共技能目录 '{peer}' 真源不一致",
                            f"ln -sfn \"{peer}\" \"{entry}\"",
                        )
                    elif any(raw_target.startswith(pref) for pref in cli_root_prefixes):
                        add(
                            "warn",
                            "global",
                            "indirect_cli_skill_symlink",
                            str(entry),
                            f"技能软链 '{entry}' 绕行指向另一 CLI 目录 ({raw_target})，应直指公共目录 '{peer}'",
                            f"ln -sfn \"{peer}\" \"{entry}\"",
                        )

    # --- G4. Antigravity Auto Mode hook & settings consistency ---
    if "agy" in active_agents:
        agy_hooks_p = home / ".gemini" / "config" / "hooks.json"
        if agy_hooks_p.is_file():
            try:
                agy_hooks_obj = json.loads(agy_hooks_p.read_text(encoding="utf-8"))
            except Exception as exc:
                add(
                    "error",
                    "global",
                    "agy_hooks_json_invalid",
                    str(agy_hooks_p),
                    f"解析 {agy_hooks_p} 失败: {exc}",
                    "检查 JSON 语法或运行 'agentctl agy-auto apply' 修复",
                )
                agy_hooks_obj = None
            clf_entry = agy_hooks_obj.get("agy-3layer-classifier") if isinstance(agy_hooks_obj, dict) else None
            if isinstance(clf_entry, dict) and clf_entry.get("enabled") is True:
                agy_settings_p = home / ".gemini" / "antigravity-cli" / "settings.json"
                if agy_settings_p.is_file():
                    try:
                        agy_settings_obj = json.loads(agy_settings_p.read_text(encoding="utf-8"))
                        perms = agy_settings_obj.get("permissions") if isinstance(agy_settings_obj, dict) else None
                        ask_rules = perms.get("ask") if isinstance(perms, dict) else None
                        if isinstance(ask_rules, list) and len(ask_rules) > 0:
                            add(
                                "warn",
                                "global",
                                "agy_auto_ask_nonempty",
                                str(agy_settings_p),
                                f"已启用 agy-3layer-classifier，但 settings.json 仍存在 {len(ask_rules)} 条静态 permissions.ask 规则（Ask 优先级高于 Hook 会导致重复弹窗）",
                                "agentctl agy-auto apply",
                            )
                    except Exception as exc:
                        add(
                            "error",
                            "global",
                            "agy_settings_json_invalid",
                            str(agy_settings_p),
                            f"解析 {agy_settings_p} 失败: {exc}",
                            "检查 JSON 语法或从 ~/.config/agent-kit/backups/agy-auto 恢复",
                        )
                hook_bin_p = home / ".gemini" / "config" / "hooks" / "classifier_hook.py"
                missing_parts: list[str] = []
                if not hook_bin_p.is_file():
                    missing_parts.append(f"缺少钩子脚本 {hook_bin_p}")
                for ev in ("PreToolUse", "PostToolUse"):
                    ev_ok, ev_err = _validate_hook_event_registration(clf_entry, ev, hook_bin_p)
                    if not ev_ok:
                        missing_parts.append(ev_err or f"hooks.json 缺少 {ev} 事件注册")
                if missing_parts:
                    add(
                        "warn",
                        "global",
                        "agy_auto_hook_incomplete",
                        str(agy_hooks_p),
                        f"agy-3layer-classifier 配置不完整：{'；'.join(missing_parts)}",
                        "agentctl agy-auto apply",
                    )

    # --- P1..P3. Workspace, Repo & Subdirectory Rule Hierarchy Audit ---
    ws_roots: list[Path] = [Path(d).resolve() for d in (profile.get("workspace_dirs") or []) if Path(d).is_dir()]
    if extra_cwd is not None and extra_cwd.is_dir():
        rcwd = extra_cwd.resolve()
        if all(rcwd != w and not rcwd.is_relative_to(w) for w in ws_roots):
            ws_roots.append(rcwd)

    auto_alignable_dirs: list[str] = []
    manual_merge_dirs: list[str] = []
    skipped_worktrees = 0

    for ws in ws_roots:
        ws_has_git = _safe_exists(ws / ".git")
        all_child_git = [
            c for c in sorted(ws.iterdir())
            if c.is_dir()
            and not c.is_symlink()
            and c.name not in SKIP_SCAN_DIRS
            and ".bk." not in c.name
            and _safe_exists(c / ".git")
        ] if not ws_has_git else []
        child_git_repos: list[Path] = []
        for c in all_child_git:
            if not include_worktrees and _is_secondary_git_worktree(c):
                skipped_worktrees += 1
                continue
            child_git_repos.append(c)
        ws_rule_bytes = 0
        for fn in ("CLAUDE.md", "AGENTS.md"):
            fp = ws / fn
            if fp.is_file():
                ws_rule_bytes = len(fp.read_bytes())
                break

        if not ws_has_git and ws_rule_bytes > 1024 and child_git_repos:
            add(
                "warn",
                "project",
                "parent_workspace_git_boundary_split",
                str(ws),
                f"母目录 {ws} 无 .git 但有 {ws_rule_bytes} B 规则文件，下含 {len(child_git_repos)} 个独立 Git 子仓库：在子仓库启动时 Claude/OpenCode/Pi 会叠加读取母目录规则，而 Codex / AGY / ZGCAI Agent Harness 停在子仓库 .git 根读不到母目录规则",
                f"将跨项目通用机器规范（如构建机/跳板说明）精炼迁入 {local_dir / 'rules/GLOBAL.local.md'} 并执行 'agentctl sync'，具体服务规范下沉至各子仓库",
            )

        targets_to_scan = [ws, *child_git_repos] if not ws_has_git else [ws]
        for target_root in targets_to_scan:
            rule_dirs = [ws] if (target_root == ws and not ws_has_git) else _scan_rule_dirs_in_repo(target_root, max_depth=3)
            for rdir in rule_dirs:
                cm = rdir / "CLAUDE.md"
                am = rdir / "AGENTS.md"
                gm = rdir / "GEMINI.md"

                # Check circular / broken symlinks first
                cm_broken = _safe_is_symlink(cm) and not _safe_exists(cm)
                am_broken = _safe_is_symlink(am) and not _safe_exists(am)
                if cm_broken and am_broken:
                    add(
                        "error",
                        "project",
                        "circular_or_double_broken_symlink",
                        str(rdir),
                        f"CLAUDE.md ({os.readlink(cm)}) 与 AGENTS.md ({os.readlink(am)}) 同时为失效/互指软链接，无实体规则文件",
                        f"执行 git -C \"{rdir}\" checkout -- CLAUDE.md AGENTS.md（或从 ~/.config/agent-kit/backups 恢复实体文件）后再运行 agentctl align-repo \"{rdir}\"",
                    )
                else:
                    for f_chk in (cm, am, gm):
                        if _safe_is_symlink(f_chk) and not _safe_exists(f_chk):
                            add(
                                "error",
                                "project",
                                "broken_rule_symlink",
                                str(f_chk),
                                f"断裂的规则软链接: {f_chk.name} -> {os.readlink(f_chk)}",
                                f"agentctl align-repo --clean-gemini \"{rdir}\"",
                            )

                cm_valid = cm.exists()
                am_valid = am.exists()
                canon_file: Path | None = None

                if cm_valid and am_valid:
                    if os.path.realpath(cm) == os.path.realpath(am):
                        canon_file = am if not am.is_symlink() else cm
                        if am.is_symlink():
                            auto_alignable_dirs.append(str(rdir))
                            add(
                                "warn",
                                "project",
                                "legacy_symlink_direction",
                                str(rdir),
                                f"当前为旧向软链接 AGENTS.md -> {os.readlink(am)}（最佳实践统一以 AGENTS.md 为实体文件、CLAUDE.md -> AGENTS.md 为兼容软链）",
                                f"agentctl align-repo \"{rdir}\"",
                            )
                        elif cm.is_symlink() and os.readlink(cm) != "AGENTS.md":
                            auto_alignable_dirs.append(str(rdir))
                            add(
                                "warn",
                                "project",
                                "non_relative_rule_symlink",
                                str(rdir),
                                f"CLAUDE.md 软链接使用了非同目录相对路径 ({os.readlink(cm)})，跨机器克隆后易断裂",
                                f"agentctl align-repo \"{rdir}\"",
                            )
                    else:
                        c_list, c_set = _non_heading_set(cm)
                        a_list, a_set = _non_heading_set(am)
                        a_only = [ln for ln in a_list if ln not in c_set]
                        c_only = [ln for ln in c_list if ln not in a_set]
                        canon_file = cm if len(cm.read_bytes()) >= len(am.read_bytes()) else am
                        if not a_only or not c_only:
                            auto_alignable_dirs.append(str(rdir))
                            superset = "CLAUDE.md" if not a_only else "AGENTS.md"
                            add(
                                "warn",
                                "project",
                                "subset_dual_rules",
                                str(rdir),
                                f"同时存在两份普通文件 CLAUDE.md ({cm.stat().st_size} B) 与 AGENTS.md ({am.stat().st_size} B)，其中 {superset} 已完整包含另一方内容（可一键无损转软链）",
                                f"agentctl align-repo \"{rdir}\"",
                            )
                        else:
                            manual_merge_dirs.append(str(rdir))
                            sample_a = a_only[0][:70]
                            add(
                                "warn",
                                "project",
                                "diverged_dual_rules",
                                str(rdir),
                                f"CLAUDE.md ({cm.stat().st_size} B，独有 {len(c_only)} 行) 与 AGENTS.md ({am.stat().st_size} B，独有 {len(a_only)} 行，首条: {sample_a!r}) 内容分叉，切换智能体时会漏规矩",
                                f"先执行 diff -u \"{cm}\" \"{am}\" 将独有条款合并进同一份文件，再执行: agentctl align-repo \"{rdir}\"",
                            )
                elif cm_valid and not am_valid:
                    canon_file = cm
                    auto_alignable_dirs.append(str(rdir))
                    add(
                        "warn",
                        "project",
                        "missing_agents_md",
                        str(rdir),
                        f"仅有旧版 CLAUDE.md ({cm.stat().st_size} B)，需迁移为实体 AGENTS.md + 兼容软链 CLAUDE.md -> AGENTS.md",
                        f"agentctl align-repo \"{rdir}\"",
                    )
                elif am_valid and not cm_valid:
                    canon_file = am
                    auto_alignable_dirs.append(str(rdir))
                    has_parent_claude = ws_rule_bytes > 0 or any((p / "CLAUDE.md").exists() for p in rdir.parents)
                    extra_risk = "（因上层父目录存在 CLAUDE.md，Claude Code 会完全跳过此 AGENTS.md！）" if has_parent_claude else ""
                    add(
                        "error" if has_parent_claude else "warn",
                        "project",
                        "missing_claude_md",
                        str(rdir),
                        f"仅有 AGENTS.md ({am.stat().st_size} B)，缺少同目录 CLAUDE.md 软链接{extra_risk}",
                        f"agentctl align-repo \"{rdir}\"",
                    )

                # Redundant GEMINI.md check (expands @[label](path) includes so wrapper files are caught as redundant!)
                if _safe_exists(gm) and canon_file is not None and os.path.realpath(gm) != os.path.realpath(canon_file):
                    _, canon_set = _non_heading_set(canon_file, expand_agy=True)
                    g_list, _ = _non_heading_set(gm, expand_agy=True)
                    g_only = [ln for ln in g_list if ln not in canon_set]
                    expanded_g_bytes = len(expand_agy_includes(gm.read_text(encoding="utf-8", errors="replace"), gm.parent).encode("utf-8"))
                    if not g_only:
                        auto_alignable_dirs.append(str(rdir))
                        add(
                            "warn",
                            "project",
                            "redundant_gemini_md",
                            str(rdir),
                            f"存在与 {canon_file.name} 内容重复的独立 GEMINI.md（展开后 {expanded_g_bytes} B），AGY 会同时加载 AGENTS.md 与 GEMINI.md 造成双倍上下文浪费",
                            f"agentctl align-repo --clean-gemini \"{rdir}\"",
                        )
                    else:
                        add(
                            "warn",
                            "project",
                            "diverged_gemini_md",
                            str(rdir),
                            f"存在独立 GEMINI.md ({gm.stat().st_size} B，含 {len(g_only)} 行未入 {canon_file.name} 的独有内容)，AGY 会叠加加载且其他 5 款工具看不到独有项",
                            f"先执行 diff -u \"{canon_file}\" \"{gm}\" 合并独有条款，再执行: agentctl align-repo --clean-gemini \"{rdir}\"",
                        )

                # Single-file & cumulative ancestor-chain budget check
                if canon_file is not None and canon_file.is_file():
                    f_bytes = canon_file.stat().st_size
                    if f_bytes >= 23500:
                        add(
                            "error",
                            "project",
                            "single_rule_over_24kb",
                            str(canon_file),
                            f"单个规则文件体积 {f_bytes} B >= 23,500 B（触发 AGY 与 ZGCAI Agent Harness 的 24 KB 单文件截断，且易导致长会话频繁压缩）",
                            f"将详细接口表、历史变更日志或低频排障手册从 {canon_file.name} 拆到 docs/ 或 .agents/skills/ 按需读取，正文压回 18 KB 以内",
                        )
                    elif f_bytes > 18000:
                        add(
                            "warn",
                            "project",
                            "single_rule_large",
                            str(canon_file),
                            f"规则文件体积较大 ({f_bytes} B > 18 KB)，叠加父层与全局规则后占常驻上下文偏高",
                            f"建议将低频参考段落从 {canon_file.name} 拆为 docs/ 文档并在规则中保留单行索引链接",
                        )

                    # Compute cumulative chain from target_root .. rdir (+ parent ws for Claude/OpenCode)
                    repo_chain_bytes = 0
                    cur_p = rdir
                    while True:
                        for fn in ("AGENTS.md", "CLAUDE.md"):
                            fp = cur_p / fn
                            if fp.is_file():
                                repo_chain_bytes += fp.stat().st_size
                                break
                        if cur_p == target_root or cur_p.parent == cur_p:
                            break
                        cur_p = cur_p.parent

                    if repo_chain_bytes > 32768:
                        add(
                            "warn",
                            "project",
                            "codex_chain_over_32k",
                            str(rdir),
                            f"仓库内祖先链规则累计 {repo_chain_bytes} B > 32,768 B（超过 Codex CLI 默认 project_doc_max_bytes 上限会被截断）",
                            "精简仓库根或子目录规则体积，或在 ~/.codex/config.toml 中调高 project_doc_max_bytes",
                        )

                    claude_total = global_sizes.get("claude", 0) + (ws_rule_bytes if target_root != ws else 0) + repo_chain_bytes
                    if claude_total > 48000:
                        add(
                            "warn",
                            "project",
                            "ancestor_chain_heavy",
                            str(rdir),
                            f"在 {rdir.name} 启动 Claude / OpenCode 时，「全局 + 母工作区 + 仓库链」常驻规则累计达 {claude_total} B (> 48 KB)",
                            "按需精简母工作区或该仓库 CLAUDE.md 中的大段静态参考内容",
                        )

    # Collapse high-fanout sibling subdirectories (>= 5 siblings under the same parent with same finding code, e.g. worklogs/*)
    sibling_groups: dict[tuple[str, str], list[int]] = {}
    ws_str_set = {str(w) for w in ws_roots}
    for idx, f in enumerate(findings):
        if f["category"] == "project" and f["code"] in ("missing_claude_md", "missing_agents_md"):
            parent_s = str(Path(f["scope"]).parent)
            if parent_s not in ws_str_set:
                sibling_groups.setdefault((parent_s, f["code"]), []).append(idx)

    collapsed_indices: set[int] = set()
    grouped_replacements: dict[int, dict[str, str]] = {}
    for (parent_s, code), idxs in sibling_groups.items():
        if len(idxs) >= 5:
            first_i = idxs[0]
            for i in idxs[1:]:
                collapsed_indices.add(i)
            sample_names = ", ".join(Path(findings[i]["scope"]).name for i in idxs[:3])
            base_f = dict(findings[first_i])
            miss_fn = "CLAUDE.md" if code == "missing_claude_md" else "AGENTS.md"
            keep_fn = "AGENTS.md" if code == "missing_claude_md" else "CLAUDE.md"
            base_f["scope"] = f"{parent_s}/* ({len(idxs)} 个子目录)"
            base_f["issue"] = f"该目录下有 {len(idxs)} 个同级子目录（如 {sample_names} 等）仅有 {keep_fn}、缺少 {miss_fn} 软链接"
            base_f["fix"] = f"若为业务代码子目录可批量执行: for d in \"{parent_s}\"/*/; do [ -f \"$d/{keep_fn}\" ] && agentctl align-repo \"$d\"; done（若为历史归档日志目录可忽略）"
            grouped_replacements[first_i] = base_f

    final_findings: list[dict[str, str]] = []
    for idx, f in enumerate(findings):
        if idx in collapsed_indices:
            continue
        final_findings.append(grouped_replacements.get(idx, f))

    counts = {
        "error": sum(1 for f in final_findings if f["severity"] == "error"),
        "warn": sum(1 for f in final_findings if f["category"] in ("global", "project") and f["severity"] == "warn"),
        "global": sum(1 for f in final_findings if f["category"] == "global"),
        "project": sum(1 for f in final_findings if f["category"] == "project"),
        "auto_alignable_dirs": len(dict.fromkeys(auto_alignable_dirs)),
        "manual_merge_dirs": len(dict.fromkeys(manual_merge_dirs)),
        "skipped_worktrees": skipped_worktrees,
    }
    return {
        "role": effective_role,
        "counts": counts,
        "auto_alignable_dirs": list(dict.fromkeys(auto_alignable_dirs)),
        "manual_merge_dirs": list(dict.fromkeys(manual_merge_dirs)),
        "findings": final_findings,
    }


def run_privacy_check(repo_dir: Path, local_dir: Path) -> list[str]:
    """Scan all git-tracked files (and fallback walk) in repo_dir for secrets, private IPs, user home paths, and local deny terms."""
    deny_terms: list[str] = []
    deny_file = local_dir / "privacy-deny.txt"
    if deny_file.is_file():
        deny_terms = [l.strip() for l in deny_file.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]

    files: list[Path] = []
    if (repo_dir / ".git").exists():
        res = subprocess.run(["git", "-C", str(repo_dir), "ls-files", "-z"], capture_output=True)
        if res.returncode == 0:
            files = [repo_dir / f.decode("utf-8", errors="surrogateescape") for f in res.stdout.split(b"\x00") if f]
    if not files:
        for root, dirs, fns in os.walk(repo_dir):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "local", ".state")]
            for fn in fns:
                files.append(Path(root) / fn)

    # Strict RFC1918 IP & CIDR check (no private 10.x, 172.16-31.x, or 192.168.x literals in public repo)
    priv_ip_re = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?:/\d{1,2})?\b")
    hardcoded_home_re = re.compile(r"/(?:home|Users)/(?!<|user\b|username\b|\$)[A-Za-z0-9_.-]+")

    findings: list[str] = []
    for fp in files:
        if not fp.is_file():
            continue
        rel = str(fp.relative_to(repo_dir))
        lines = fp.read_text(encoding="utf-8", errors="ignore").splitlines()
        for lineno, line in enumerate(lines, start=1):
            if rel != "lib/agentkit/common.py" and rel != "tests/test_agentctl.py":
                for pat, label in SECRET_PATTERNS:
                    m = pat.search(line)
                    if m and not any(tok in m.group(0) for tok in ("{", "}", "<", ">", "...", "***", "(")):
                        findings.append(f"{rel}:{lineno}: matched secret pattern {label}")
            for m in priv_ip_re.finditer(line):
                findings.append(f"{rel}:{lineno}: private IP/subnet literal '{m.group(0)}'")
            for m in hardcoded_home_re.finditer(line):
                findings.append(f"{rel}:{lineno}: hardcoded user home path '{m.group(0)}'")
            for idx, term in enumerate(deny_terms, start=1):
                if term.lower() in line.lower():
                    findings.append(f"{rel}:{lineno}: matched local privacy-deny rule #{idx}")
    return findings
