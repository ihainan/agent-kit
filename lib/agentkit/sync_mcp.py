"""Config synchronization, 6-agent MCP compilation, MCP toggling, repo rule symlink alignment, memory index linking, and auth purge."""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import stat
import tomllib
from pathlib import Path
from typing import Any

from .autosync import install_git_hooks
from .common import (
    atomic_write_text,
    compute_no_proxy,
    compute_preferred_path,
    detect_opencode_major,
    detect_running_claude_pids,
    expand_home_vars,
    file_lock,
    load_host_profile,
    mask_secrets,
    strip_jsonc_comments,
)

CODEX_BEGIN = "# BEGIN AGENTCTL MCP"
CODEX_END = "# END AGENTCTL MCP"

RULE_TARGETS: dict[str, str] = {
    "claude": ".claude/CLAUDE.md",
    "agy": ".gemini/GEMINI.md",
    "codex": ".codex/AGENTS.md",
    "opencode": ".config/opencode/AGENTS.md",
    "pi": ".pi/agent/AGENTS.md",
    "zah": ".config/zah/AGENTS.md",
}


def load_mcp_catalog(kit_root: Path, home: Path, local_dir: Path) -> dict[str, dict[str, Any]]:
    base_file = kit_root / "mcp" / "servers.json"
    servers: dict[str, dict[str, Any]] = {}
    if base_file.is_file():
        raw = json.loads(base_file.read_text(encoding="utf-8"))
        servers.update(raw.get("servers", {}))
    local_mcp = local_dir / "mcp" / "servers.json"
    if local_mcp.is_file():
        lraw = json.loads(local_mcp.read_text(encoding="utf-8"))
        for k, v in (lraw.get("servers") or {}).items():
            if v is None:
                servers.pop(k, None)
            else:
                servers[k] = v
    return expand_home_vars(servers, home)


def build_rule_managed_banner(agent: str) -> str:
    return (
        "<!-- MANAGED BY AGENTCTL — DO NOT EDIT THIS GENERATED FILE DIRECTLY.\n"
        "Route global rule & memory updates to the canonical sources below, then run `~/.agent-kit/bin/agentctl sync`:\n"
        "1. Cross-host zero-secret engineering rules -> ~/.agent-kit/rules/GLOBAL.md\n"
        "2. Machine-private rules (internal hosts/IPs/paths) -> ~/.config/agent-kit/local/rules/GLOBAL.local.md\n"
        f"3. Agent-specific delta for {agent} -> ~/.agent-kit/rules/overlays/{agent}.md\n"
        "4. Project-specific operational memory -> ~/.agents/memory/ (via `agentctl memory link`)\n"
        "Direct edits to this file block automatic overwrite on the next `agentctl sync` until reconciled. -->"
    )


def compile_global_rule(kit_root: Path, local_dir: Path, agent: str, *, include_banner: bool = True) -> str:
    global_base = (kit_root / "rules" / "GLOBAL.md").read_text(encoding="utf-8").strip()
    local_global_path = local_dir / "rules" / "GLOBAL.local.md"
    local_global = local_global_path.read_text(encoding="utf-8").strip() if local_global_path.is_file() else ""
    parts: list[str] = [build_rule_managed_banner(agent)] if include_banner else []
    parts.append(global_base)
    if local_global:
        parts.append(local_global)
    ov = kit_root / "rules" / "overlays" / f"{agent}.md"
    if ov.is_file():
        parts.append(ov.read_text(encoding="utf-8").strip())
    lov = local_dir / "rules" / "overlays" / f"{agent}.md"
    if lov.is_file():
        parts.append(lov.read_text(encoding="utf-8").strip())
    return "\n\n".join(p for p in parts if p) + "\n"


def compute_rule_drift_diff(baseline: str, actual: str, label: str, max_lines: int = 22) -> str:
    diff_lines = list(
        difflib.unified_diff(
            baseline.splitlines(),
            actual.splitlines(),
            fromfile="last-synced-baseline",
            tofile=label,
            lineterm="",
            n=1,
        )
    )
    if not diff_lines:
        return "(whitespace or encoding difference)"
    shown = diff_lines[:max_lines]
    if len(diff_lines) > max_lines:
        shown.append(f"... ({len(diff_lines) - max_lines} more diff lines omitted)")
    return mask_secrets("\n".join(shown))


def load_full_managed_state(state_file: Path) -> tuple[dict[str, set[str]], dict[str, dict[str, str]]]:
    if not state_file.is_file():
        return {}, {}
    raw = json.loads(state_file.read_text(encoding="utf-8"))
    by_ag = raw.get("managed_by_agent")
    if isinstance(by_ag, dict):
        mcp_map = {str(k): set(v or []) for k, v in by_ag.items()}
    else:
        legacy = set(raw.get("managed_servers") or [])
        mcp_map = {ag: set(legacy) for ag in RULE_TARGETS} if legacy else {}
    raw_rules = raw.get("compiled_rules")
    compiled_rules: dict[str, dict[str, str]] = {}
    if isinstance(raw_rules, dict):
        for k, v in raw_rules.items():
            if isinstance(v, dict) and isinstance(v.get("sha256"), str):
                compiled_rules[str(k)] = {
                    "path": str(v.get("path") or ""),
                    "sha256": str(v["sha256"]),
                    "content": str(v.get("content") or ""),
                }
    return mcp_map, compiled_rules


def load_managed_state_by_agent(state_file: Path) -> dict[str, set[str]]:
    mcp_map, _ = load_full_managed_state(state_file)
    return mcp_map


def save_managed_state_by_agent(state_file: Path, by_agent: dict[str, set[str]], dry_run: bool) -> None:
    _, existing_rules = load_full_managed_state(state_file)
    save_full_managed_state(state_file, by_agent, existing_rules, dry_run=dry_run)


def save_full_managed_state(
    state_file: Path,
    by_agent: dict[str, set[str]],
    compiled_rules: dict[str, dict[str, str]],
    dry_run: bool,
) -> None:
    all_union = sorted({s for v in by_agent.values() for s in v})
    payload = json.dumps(
        {
            "managed_servers": all_union,
            "managed_by_agent": {k: sorted(v) for k, v in sorted(by_agent.items())},
            "compiled_rules": {k: compiled_rules[k] for k in sorted(compiled_rules)},
        },
        ensure_ascii=False,
        indent=2,
    ) + "\n"
    atomic_write_text(state_file, payload, default_mode=0o600, preserve_mode=False, forbid_symlink=True, dry_run=dry_run)


def build_stdio_env(spec: dict[str, Any], preferred_path: str, no_proxy: str) -> dict[str, str]:
    env = dict(spec.get("env") or {})
    env.setdefault("PATH", preferred_path)
    if no_proxy:
        env.setdefault("NO_PROXY", no_proxy)
        env.setdefault("no_proxy", no_proxy)
    return env


def toml_quote(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def render_codex_mcp_block(servers: dict[str, dict[str, Any]], enabled_map: dict[str, bool], preferred_path: str, no_proxy: str) -> str:
    lines = [CODEX_BEGIN]
    for name in sorted(servers):
        if not enabled_map.get(name, False):
            continue
        spec = servers[name]
        lines.append(f"[mcp_servers.{name}]")
        if spec.get("transport", "stdio") == "http":
            lines.append(f"url = {toml_quote(spec['url'])}")
        else:
            lines.append(f"command = {toml_quote(spec['command'])}")
            args_str = ", ".join(toml_quote(str(a)) for a in (spec.get("args") or []))
            lines.append(f"args = [{args_str}]")
            env = build_stdio_env(spec, preferred_path, no_proxy)
            if env:
                lines.append(f"[mcp_servers.{name}.env]")
                for ek, ev in sorted(env.items()):
                    key_lit = ek if re.match(r"^[A-Za-z0-9_-]+$", ek) else toml_quote(ek)
                    lines.append(f"{key_lit} = {toml_quote(str(ev))}")
        lines.append("")
    if lines[-1] == "":
        lines.pop()
    lines.append(CODEX_END)
    return "\n".join(lines) + "\n"


def strip_codex_managed_and_adopted(raw_toml: str, adopt_names: set[str]) -> tuple[str, str]:
    """Return (outside_toml, existing_managed_toml)."""
    managed_chunk = ""
    if CODEX_BEGIN in raw_toml and CODEX_END in raw_toml:
        b = raw_toml.index(CODEX_BEGIN)
        e = raw_toml.index(CODEX_END) + len(CODEX_END)
        managed_chunk = raw_toml[b:e]
        outside = raw_toml[:b].rstrip() + "\n\n" + raw_toml[e:].lstrip()
    else:
        outside = raw_toml

    if adopt_names:
        out_lines: list[str] = []
        skipping = False
        hdr_re = re.compile(r"^\s*(\[\[?)([^\]]+)(\]\]?)(?:\s*#.*)?$")
        for line in outside.splitlines():
            m = hdr_re.match(line)
            if m:
                tbl = m.group(2).strip()
                is_arr = m.group(1) == "[["
                skipping = (not is_arr) and any(tbl == f"mcp_servers.{n}" or tbl.startswith(f"mcp_servers.{n}.") for n in adopt_names)
            if not skipping:
                out_lines.append(line)
        outside = "\n".join(out_lines)
    return outside.strip(), managed_chunk


def merge_std_mcp_entry(
    existing: dict[str, Any] | None,
    spec: dict[str, Any],
    preferred_path: str,
    no_proxy: str,
    *,
    include_disabled_flag: bool = False,
    enabled: bool = True,
    claude_http: bool = False,
) -> dict[str, Any]:
    prev = dict(existing) if isinstance(existing, dict) else {}
    if spec.get("transport", "stdio") == "http":
        prev.pop("command", None)
        prev.pop("args", None)
        prev.pop("env", None)
        if claude_http:
            prev["type"] = "http"
        prev["url"] = spec["url"]
    else:
        prev.pop("url", None)
        prev.pop("type", None)
        merged_env = dict(prev.get("env") or {}) if isinstance(prev.get("env"), dict) else {}
        merged_env.update(build_stdio_env(spec, preferred_path, no_proxy))
        prev["command"] = spec["command"]
        prev["args"] = list(spec.get("args") or [])
        prev["env"] = merged_env
    if include_disabled_flag:
        prev["disabled"] = not enabled
    else:
        prev.pop("disabled", None)
    return prev


def merge_opencode_entry(
    existing: dict[str, Any] | None,
    spec: dict[str, Any],
    preferred_path: str,
    no_proxy: str,
    *,
    major: int,
    enabled: bool,
) -> dict[str, Any]:
    prev = dict(existing) if isinstance(existing, dict) else {}
    prev.pop("enabled", None)
    prev.pop("disabled", None)
    if spec.get("transport", "stdio") == "http":
        prev.pop("command", None)
        prev.pop("environment", None)
        prev["type"] = "remote"
        prev["url"] = spec["url"]
    else:
        prev.pop("url", None)
        merged_env = dict(prev.get("environment") or {}) if isinstance(prev.get("environment"), dict) else {}
        merged_env.update(build_stdio_env(spec, preferred_path, no_proxy))
        prev["type"] = "local"
        prev["command"] = [spec["command"], *(spec.get("args") or [])]
        prev["environment"] = merged_env
    if major >= 2:
        prev["disabled"] = not enabled
    else:
        prev["enabled"] = enabled
    return prev


def sync_all(
    kit_root: Path,
    *,
    home: Path,
    local_dir: Path,
    role: str | None = None,
    reset_mcp: bool = False,
    adopt: bool = False,
    force_claude: bool = False,
    force_rules: bool = False,
    install_hooks: bool | None = None,
    opencode_major: int | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    state_dir = home / ".config" / "agent-kit"
    backup_dir = state_dir / "backups"
    lock_path = state_dir / "sync.lock"
    state_file = state_dir / "managed-state.json"
    drift_alert_file = state_dir / "drift-alert.txt"

    profile = load_host_profile(kit_root, home, role, local_dir)
    effective_role = profile["role"]
    active_agents: list[str] = profile.get("agents", list(RULE_TARGETS.keys()))
    preferred_path = compute_preferred_path(home)
    no_proxy = compute_no_proxy(profile)
    report: dict[str, Any] = {
        "role": effective_role,
        "target": str(home),
        "updated": [],
        "warnings": [],
        "drifted_rules": [],
        "hooks_installed": [],
    }

    with file_lock(lock_path):
        managed_by_agent, compiled_rules = load_full_managed_state(state_file)

        # 1. Global rules compilation with SHA-256 baseline drift protection
        for agent in active_agents:
            rel_target = RULE_TARGETS.get(agent)
            if not rel_target:
                continue
            compiled = compile_global_rule(kit_root, local_dir, agent, include_banner=True)
            if len(compiled.encode("utf-8")) >= 23500:
                raise RuntimeError(f"Compiled rule for {agent} exceeds 23,500-byte safety limit ({len(compiled.encode('utf-8'))} B)")
            new_sha = hashlib.sha256(compiled.encode("utf-8")).hexdigest()
            out_path = home / rel_target
            prev_entry = compiled_rules.get(agent)

            if out_path.is_file() and prev_entry and not force_rules:
                disk_txt = out_path.read_text(encoding="utf-8", errors="replace")
                disk_sha = hashlib.sha256(disk_txt.encode("utf-8")).hexdigest()
                prev_sha = prev_entry.get("sha256", "")
                if disk_sha != new_sha and disk_sha != prev_sha:
                    diff_preview = compute_rule_drift_diff(prev_entry.get("content", ""), disk_txt, str(out_path))
                    report["drifted_rules"].append({"agent": agent, "path": str(out_path), "diff": diff_preview})
                    report["warnings"].append(
                        f"Skipped overwriting {out_path}: direct local edits detected since last sync. "
                        f"Move kept rules into ~/.agent-kit/rules/GLOBAL.md or {local_dir / 'rules/GLOBAL.local.md'}, "
                        f"then run 'agentctl sync --force-rules' (run 'agentctl audit' to inspect diff)."
                    )
                    continue

            if atomic_write_text(out_path, compiled, backup_dir=backup_dir, dry_run=dry_run):
                report["updated"].append(str(out_path))
            if not dry_run:
                compiled_rules[agent] = {"path": str(out_path), "sha256": new_sha, "content": compiled}

        if not dry_run:
            if report["drifted_rules"]:
                drifted_paths = ", ".join(d["path"] for d in report["drifted_rules"])
                alert_msg = (
                    f"[agent-kit] Unmerged direct edits detected in compiled global rule file(s): {drifted_paths}. "
                    "Run 'agentctl audit' to inspect diff and reconcile.\n"
                )
                atomic_write_text(drift_alert_file, alert_msg, default_mode=0o600, preserve_mode=False, forbid_symlink=True)
            elif drift_alert_file.exists():
                drift_alert_file.unlink()

        # Mount AGY memory index if configured and file exists
        mem_idx = profile.get("memory_index")
        if mem_idx and "agy" in active_agents and Path(mem_idx).is_file():
            agy_agents_md = home / ".gemini" / "AGENTS.md"
            mount_txt = f"@[MEMORY.md]({mem_idx})\n"
            if atomic_write_text(agy_agents_md, mount_txt, backup_dir=backup_dir, dry_run=dry_run):
                report["updated"].append(str(agy_agents_md))

        # 2. Skills directory consolidation (~/.agents/skills + ~/.claude/skills symlinks)
        shared_skills = home / ".agents" / "skills"
        if not dry_run:
            shared_skills.mkdir(parents=True, exist_ok=True)
        for skill_src_root in (kit_root / "skills", local_dir / "skills"):
            if not skill_src_root.is_dir():
                continue
            for item in sorted(skill_src_root.iterdir()):
                if not item.is_dir() or not (item / "SKILL.md").is_file():
                    continue
                dest = shared_skills / item.name
                if dest.is_symlink() or not dest.exists():
                    target_real = str(item.resolve())
                    cur_link = os.readlink(dest) if dest.is_symlink() else None
                    if cur_link != target_real:
                        if not dry_run:
                            if dest.is_symlink():
                                dest.unlink()
                            os.symlink(target_real, dest)
                        report["updated"].append(str(dest))

        if "claude" in active_agents:
            claude_skills = home / ".claude" / "skills"
            if not dry_run:
                claude_skills.mkdir(parents=True, exist_ok=True)
            if shared_skills.is_dir():
                for sk in sorted(shared_skills.iterdir()):
                    if not (sk.is_dir() and (sk / "SKILL.md").is_file()):
                        continue
                    cdest = claude_skills / sk.name
                    if not cdest.exists() and not cdest.is_symlink():
                        if not dry_run:
                            os.symlink(str(sk), cdest)
                        report["updated"].append(str(cdest))

        # Also link AGY config/skills for parity
        if "agy" in active_agents:
            agy_skills = home / ".gemini" / "config" / "skills"
            if not dry_run:
                agy_skills.mkdir(parents=True, exist_ok=True)
            if shared_skills.is_dir():
                for sk in sorted((kit_root / "skills").iterdir()):
                    if sk.is_dir() and (sk / "SKILL.md").is_file():
                        adest = agy_skills / sk.name
                        if not adest.exists() and not adest.is_symlink():
                            if not dry_run:
                                os.symlink(str(shared_skills / sk.name), adest)
                            report["updated"].append(str(adest))

        # 3. Global gitignore (.brief/)
        git_ignore = home / ".config" / "git" / "ignore"
        existing_gi = git_ignore.read_text(encoding="utf-8") if git_ignore.is_file() else ""
        gi_lines = [l.rstrip() for l in existing_gi.splitlines()]
        if "**/.brief/" not in gi_lines and ".brief/" not in gi_lines:
            gi_lines.append("**/.brief/")
            new_gi = "\n".join(l for l in gi_lines if l != "" or gi_lines.index(l) > 0).strip() + "\n"
            if atomic_write_text(git_ignore, new_gi, backup_dir=backup_dir, dry_run=dry_run):
                report["updated"].append(str(git_ignore))

        # 4. Shared non-interactive env.sh + ~/.local/bin/agentctl symlink
        env_lines = [
            "# Generated by agentctl sync — safe to source from .zshenv / .bashrc / .profile",
            f'export PATH="{preferred_path}"',
        ]
        if no_proxy and profile.get("require_no_proxy"):
            env_lines.append(f'export NO_PROXY="{no_proxy}"')
            env_lines.append(f'export no_proxy="{no_proxy}"')
        cache_root = profile.get("cache_root")
        if cache_root:
            env_lines.append(f'export GOTMPDIR="{cache_root}/gotmp"')
            env_lines.append(f'export GOCACHE="{cache_root}/go-build"')
        env_lines.append('case "$-" in *i*) [ -s "$HOME/.config/agent-kit/drift-alert.txt" ] && cat "$HOME/.config/agent-kit/drift-alert.txt" >&2 ;; esac')
        env_sh = state_dir / "env.sh"
        if atomic_write_text(env_sh, "\n".join(env_lines) + "\n", backup_dir=backup_dir, dry_run=dry_run):
            report["updated"].append(str(env_sh))

        bin_dir = home / ".local" / "bin"
        if not dry_run:
            bin_dir.mkdir(parents=True, exist_ok=True)
        bin_link = bin_dir / "agentctl"
        src_bin = str((kit_root / "bin" / "agentctl").resolve())
        if bin_link.is_symlink() or not bin_link.exists():
            if not (bin_link.is_symlink() and os.readlink(bin_link) == src_bin):
                if not dry_run:
                    if bin_link.is_symlink():
                        bin_link.unlink()
                    os.symlink(src_bin, bin_link)
                report["updated"].append(str(bin_link))

        # 5. Secret directory setup (0700)
        secrets_dir = home / ".config" / "agent-secrets"
        if not dry_run:
            secrets_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chmod(secrets_dir, 0o700)

        # 6. MCP compilation across all 6 target agents
        catalog = load_mcp_catalog(kit_root, home, local_dir)
        cat_keys = set(catalog.keys())

        def role_default_enabled(srv_name: str) -> bool:
            return effective_role in (catalog[srv_name].get("enabled_roles") or [])

        # 6a. AGY (~/.gemini/config/mcp_config.json)
        if "agy" in active_agents:
            prev_ag = managed_by_agent.get("agy", set())
            retired_ag = prev_ag - cat_keys
            agy_mcp_path = home / ".gemini" / "config" / "mcp_config.json"
            agy_obj = json.loads(agy_mcp_path.read_text(encoding="utf-8")) if agy_mcp_path.is_file() else {}
            mcp_s = dict(agy_obj.get("mcpServers") or {})
            for r in retired_ag:
                mcp_s.pop(r, None)
            for name, spec in catalog.items():
                old_e = mcp_s.get(name) if isinstance(mcp_s.get(name), dict) else None
                if not reset_mcp and old_e is not None:
                    en = not bool(old_e.get("disabled", False))
                else:
                    en = role_default_enabled(name)
                mcp_s[name] = merge_std_mcp_entry(old_e, spec, preferred_path, no_proxy, include_disabled_flag=True, enabled=en)
            agy_obj["mcpServers"] = mcp_s
            if atomic_write_text(agy_mcp_path, json.dumps(agy_obj, indent=2) + "\n", default_mode=0o600, backup_dir=backup_dir, dry_run=dry_run):
                report["updated"].append(str(agy_mcp_path))
            managed_by_agent["agy"] = set(cat_keys)

        # 6b. Claude Code (~/.claude.json)
        if "claude" in active_agents:
            prev_cl = managed_by_agent.get("claude", set())
            retired_cl = prev_cl - cat_keys
            claude_path = home / ".claude.json"
            claude_obj = json.loads(claude_path.read_text(encoding="utf-8")) if claude_path.is_file() else {}
            top_mcp = dict(claude_obj.get("mcpServers") or {})
            new_top = dict(top_mcp)
            for r in retired_cl:
                new_top.pop(r, None)
            for name, spec in catalog.items():
                old_e = top_mcp.get(name) if isinstance(top_mcp.get(name), dict) else None
                if not reset_mcp and (name in prev_cl or old_e is not None):
                    en = name in top_mcp
                else:
                    en = role_default_enabled(name)
                if en:
                    new_top[name] = merge_std_mcp_entry(old_e, spec, preferred_path, no_proxy, claude_http=True)
                else:
                    new_top.pop(name, None)

            new_claude = dict(claude_obj)
            new_claude["mcpServers"] = new_top
            if isinstance(new_claude.get("projects"), dict):
                projs = json.loads(json.dumps(new_claude["projects"]))
                for pcfg in projs.values():
                    if isinstance(pcfg, dict) and isinstance(pcfg.get("mcpServers"), dict):
                        for r in retired_cl:
                            pcfg["mcpServers"].pop(r, None)
                        for name in catalog:
                            if name not in new_top:
                                pcfg["mcpServers"].pop(name, None)
                new_claude["projects"] = projs

            new_claude_txt = json.dumps(new_claude, indent=2, ensure_ascii=False) + "\n"
            old_claude_txt = claude_path.read_text(encoding="utf-8") if claude_path.is_file() else ""
            claude_synced = True
            if new_claude_txt != old_claude_txt:
                running_pids = detect_running_claude_pids() if home == Path.home() else []
                if running_pids and not force_claude:
                    claude_synced = False
                    report["warnings"].append(
                        f"Skipped mutating {claude_path} because active claude process(es) {running_pids} are running; re-run when idle or pass --force-claude."
                    )
                else:
                    if atomic_write_text(claude_path, new_claude_txt, default_mode=0o600, backup_dir=backup_dir, dry_run=dry_run):
                        report["updated"].append(str(claude_path))
            if claude_synced:
                managed_by_agent["claude"] = set(cat_keys)

        # 6c. Codex CLI (~/.codex/config.toml)
        if "codex" in active_agents:
            prev_cx = managed_by_agent.get("codex", set())
            retired_cx = prev_cx - cat_keys
            codex_path = home / ".codex" / "config.toml"
            raw_toml = codex_path.read_text(encoding="utf-8") if codex_path.is_file() else ""
            raw_parsed = tomllib.loads(raw_toml) if raw_toml.strip() else {}
            adopt_set = (cat_keys | retired_cx) if adopt else set()
            outside, prev_block = strip_codex_managed_and_adopted(raw_toml, adopt_set)
            outside_parsed = tomllib.loads(outside) if outside else {}
            outside_mcp = outside_parsed.get("mcp_servers") or {}
            collisions = [n for n in catalog if n in outside_mcp]
            if collisions:
                raise RuntimeError(
                    f"{codex_path} already defines unmanaged [mcp_servers.{collisions[0]}] outside agentctl block; pass --adopt to migrate it cleanly."
                )
            prev_block_parsed = tomllib.loads(prev_block) if prev_block.strip() else {}
            prev_codex_mcp = prev_block_parsed.get("mcp_servers") or {}
            adopted_mcp = (raw_parsed.get("mcp_servers") or {}) if adopt else {}
            codex_enabled: dict[str, bool] = {}
            for name in catalog:
                if not reset_mcp and name in prev_codex_mcp:
                    codex_enabled[name] = bool(prev_codex_mcp[name].get("enabled", True))
                elif not reset_mcp and name in prev_cx:
                    codex_enabled[name] = False
                elif not reset_mcp and name in adopted_mcp and isinstance(adopted_mcp[name], dict):
                    codex_enabled[name] = bool(adopted_mcp[name].get("enabled", True))
                else:
                    codex_enabled[name] = role_default_enabled(name)
            block = render_codex_mcp_block(catalog, codex_enabled, preferred_path, no_proxy)
            final_toml = (outside + "\n\n" + block) if outside else block
            tomllib.loads(final_toml)  # post-merge validation!
            if atomic_write_text(codex_path, final_toml, default_mode=0o600, backup_dir=backup_dir, dry_run=dry_run):
                report["updated"].append(str(codex_path))
            managed_by_agent["codex"] = set(cat_keys)

        # 6d. OpenCode (~/.config/opencode/opencode.json, supporting lossless 1.x <-> 2.x migration)
        if "opencode" in active_agents:
            prev_oc = managed_by_agent.get("opencode", set())
            retired_oc = prev_oc - cat_keys
            oc_dir = home / ".config" / "opencode"
            oc_json = oc_dir / "opencode.json"
            oc_jsonc = oc_dir / "opencode.jsonc"
            src_oc = oc_json if oc_json.is_file() else (oc_jsonc if oc_jsonc.is_file() else oc_json)
            if src_oc.is_file():
                oc_obj = json.loads(strip_jsonc_comments(src_oc.read_text(encoding="utf-8")))
            else:
                oc_obj = {"$schema": "https://opencode.ai/config.json"}

            mcp_root = dict(oc_obj.get("mcp") or {})
            old_servers_sub = dict(mcp_root.get("servers") or {}) if isinstance(mcp_root.get("servers"), dict) else {}
            if opencode_major in (1, 2):
                oc_major = opencode_major
            elif "servers" in mcp_root and isinstance(mcp_root["servers"], dict):
                oc_major = detect_opencode_major(None) if shutil.which("opencode") else 2
            else:
                oc_major = detect_opencode_major(None)

            # Collect prior entries & toggle states across BOTH 1.x flat and 2.x nested layouts
            prior_entries: dict[str, dict[str, Any]] = {}
            prior_enabled: dict[str, bool] = {}
            for k, v in list(mcp_root.items()):
                if k == "servers" or not isinstance(v, dict):
                    continue
                prior_entries[k] = dict(v)
                prior_enabled[k] = bool(v.get("enabled", not bool(v.get("disabled", False))))
            for k, v in old_servers_sub.items():
                if isinstance(v, dict):
                    prior_entries[k] = dict(v)
                    prior_enabled[k] = not bool(v.get("disabled", not bool(v.get("enabled", True))))

            for r in retired_oc:
                prior_entries.pop(r, None)
                prior_enabled.pop(r, None)

            unmanaged_keys = [k for k in prior_entries if k not in catalog and k not in retired_oc]
            if oc_major >= 2:
                new_srv_map: dict[str, Any] = {}
                for uk in unmanaged_keys:
                    ue = dict(prior_entries[uk])
                    if "enabled" in ue and "disabled" not in ue:
                        ue["disabled"] = not bool(ue.pop("enabled"))
                    new_srv_map[uk] = ue
                for name, spec in catalog.items():
                    en = prior_enabled[name] if (not reset_mcp and name in prior_enabled) else role_default_enabled(name)
                    new_srv_map[name] = merge_opencode_entry(prior_entries.get(name), spec, preferred_path, no_proxy, major=2, enabled=en)
                new_mcp_root: dict[str, Any] = {k: v for k, v in mcp_root.items() if k != "servers" and not isinstance(v, dict)}
                new_mcp_root["servers"] = new_srv_map
            else:
                new_mcp_root = {k: v for k, v in mcp_root.items() if k != "servers" and not isinstance(v, dict)}
                for uk in unmanaged_keys:
                    ue = dict(prior_entries[uk])
                    if "disabled" in ue and "enabled" not in ue:
                        ue["enabled"] = not bool(ue.pop("disabled"))
                    new_mcp_root[uk] = ue
                for name, spec in catalog.items():
                    en = prior_enabled[name] if (not reset_mcp and name in prior_enabled) else role_default_enabled(name)
                    new_mcp_root[name] = merge_opencode_entry(prior_entries.get(name), spec, preferred_path, no_proxy, major=1, enabled=en)

            oc_obj["mcp"] = new_mcp_root
            if atomic_write_text(src_oc, json.dumps(oc_obj, indent=2) + "\n", default_mode=0o600, backup_dir=backup_dir, dry_run=dry_run):
                report["updated"].append(str(src_oc))
            managed_by_agent["opencode"] = set(cat_keys)

        # 6e. Pi (~/.pi/agent/mcp.json) & zah (~/.config/zah/mcp.json — only enabled entries emitted)
        for agent_key, rel_mcp in (("pi", ".pi/agent/mcp.json"), ("zah", ".config/zah/mcp.json")):
            if agent_key not in active_agents:
                continue
            prev_ag = managed_by_agent.get(agent_key, set())
            retired_ag = prev_ag - cat_keys
            mpath = home / rel_mcp
            mobj = json.loads(mpath.read_text(encoding="utf-8")) if mpath.is_file() else {}
            ms = dict(mobj.get("mcpServers") or {})
            for r in retired_ag:
                ms.pop(r, None)
            for name, spec in catalog.items():
                old_e = ms.get(name) if isinstance(ms.get(name), dict) else None
                if not reset_mcp and (name in prev_ag or old_e is not None):
                    en = old_e is not None and not bool(old_e.get("disabled", False))
                else:
                    en = role_default_enabled(name)
                if en:
                    ms[name] = merge_std_mcp_entry(old_e, spec, preferred_path, no_proxy)
                else:
                    ms.pop(name, None)
            mobj["mcpServers"] = ms
            if atomic_write_text(mpath, json.dumps(mobj, indent=2) + "\n", default_mode=0o600, backup_dir=backup_dir, dry_run=dry_run):
                report["updated"].append(str(mpath))
            managed_by_agent[agent_key] = set(cat_keys)

        save_full_managed_state(state_file, managed_by_agent, compiled_rules, dry_run=dry_run)

        should_install_hooks = (home.resolve() == Path.home().resolve()) if install_hooks is None else bool(install_hooks)
        if not dry_run and should_install_hooks and (kit_root / ".git" / "hooks").is_dir():
            hook_rep = install_git_hooks(kit_root)
            report["hooks_installed"] = hook_rep["installed"]
    return report


def mcp_status(kit_root: Path, home: Path, local_dir: Path, opencode_major: int | None = None) -> dict[str, dict[str, bool]]:
    catalog = load_mcp_catalog(kit_root, home, local_dir)
    status: dict[str, dict[str, bool]] = {name: {} for name in catalog}

    agy_p = home / ".gemini" / "config" / "mcp_config.json"
    if agy_p.is_file():
        ms = (json.loads(agy_p.read_text(encoding="utf-8")).get("mcpServers") or {})
        for n in catalog:
            status[n]["agy"] = n in ms and not bool(ms[n].get("disabled", False))

    cl_p = home / ".claude.json"
    if cl_p.is_file():
        ms = (json.loads(cl_p.read_text(encoding="utf-8")).get("mcpServers") or {})
        for n in catalog:
            status[n]["claude"] = n in ms

    cx_p = home / ".codex" / "config.toml"
    if cx_p.is_file():
        ms = (tomllib.loads(cx_p.read_text(encoding="utf-8")).get("mcp_servers") or {})
        for n in catalog:
            status[n]["codex"] = n in ms and bool(ms[n].get("enabled", True))

    oc_p = home / ".config" / "opencode" / "opencode.json"
    if not oc_p.is_file():
        oc_p = home / ".config" / "opencode" / "opencode.jsonc"
    if oc_p.is_file():
        mcp_r = (json.loads(strip_jsonc_comments(oc_p.read_text(encoding="utf-8"))).get("mcp") or {})
        sm = mcp_r.get("servers") if isinstance(mcp_r.get("servers"), dict) else None
        for n in catalog:
            if sm is not None and (opencode_major is None or opencode_major >= 2):
                status[n]["opencode"] = n in sm and not bool(sm[n].get("disabled", False))
            else:
                status[n]["opencode"] = n in mcp_r and isinstance(mcp_r[n], dict) and bool(mcp_r[n].get("enabled", True))

    for k, rel in (("pi", ".pi/agent/mcp.json"), ("zah", ".config/zah/mcp.json")):
        p = home / rel
        if p.is_file():
            ms = (json.loads(p.read_text(encoding="utf-8")).get("mcpServers") or {})
            for n in catalog:
                status[n][k] = n in ms and not bool(ms[n].get("disabled", False))
    return status


def mcp_toggle(
    kit_root: Path,
    home: Path,
    local_dir: Path,
    server_name: str,
    enable: bool,
    target_agent: str = "all",
    force_claude: bool = False,
    opencode_major: int | None = None,
) -> list[str]:
    catalog = load_mcp_catalog(kit_root, home, local_dir)
    if server_name not in catalog:
        raise ValueError(f"Unknown MCP server '{server_name}'. Known: {sorted(catalog.keys())}")
    profile = load_host_profile(kit_root, home, None, local_dir)
    preferred_path = compute_preferred_path(home)
    no_proxy = compute_no_proxy(profile)
    spec = catalog[server_name]
    agents = ["agy", "claude", "codex", "opencode", "pi", "zah"] if target_agent == "all" else [target_agent]
    backup_dir = home / ".config" / "agent-kit" / "backups"
    changed: list[str] = []

    state_file = home / ".config" / "agent-kit" / "managed-state.json"
    with file_lock(home / ".config" / "agent-kit" / "sync.lock"):
        managed_by_agent = load_managed_state_by_agent(state_file)
        for ag in agents:
            if ag == "agy":
                p = home / ".gemini" / "config" / "mcp_config.json"
                obj = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
                ms = dict(obj.get("mcpServers") or {})
                old_e = ms.get(server_name) if isinstance(ms.get(server_name), dict) else None
                ms[server_name] = merge_std_mcp_entry(old_e, spec, preferred_path, no_proxy, include_disabled_flag=True, enabled=enable)
                obj["mcpServers"] = ms
                if atomic_write_text(p, json.dumps(obj, indent=2) + "\n", default_mode=0o600, backup_dir=backup_dir):
                    changed.append("agy")
                managed_by_agent.setdefault("agy", set()).add(server_name)
            elif ag == "claude":
                p = home / ".claude.json"
                pids = detect_running_claude_pids() if home == Path.home() else []
                if pids and not force_claude:
                    continue
                obj = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
                ms = dict(obj.get("mcpServers") or {})
                old_e = ms.get(server_name) if isinstance(ms.get(server_name), dict) else None
                if enable:
                    ms[server_name] = merge_std_mcp_entry(old_e, spec, preferred_path, no_proxy, claude_http=True)
                else:
                    ms.pop(server_name, None)
                obj["mcpServers"] = ms
                if atomic_write_text(p, json.dumps(obj, indent=2, ensure_ascii=False) + "\n", default_mode=0o600, backup_dir=backup_dir):
                    changed.append("claude")
                managed_by_agent.setdefault("claude", set()).add(server_name)
            elif ag == "codex":
                p = home / ".codex" / "config.toml"
                raw = p.read_text(encoding="utf-8") if p.is_file() else ""
                outside, prev_block = strip_codex_managed_and_adopted(raw, set())
                outside_mcp = (tomllib.loads(outside).get("mcp_servers") or {}) if outside else {}
                if server_name in outside_mcp:
                    raise RuntimeError(f"{p} defines unmanaged [mcp_servers.{server_name}] outside agentctl block; run 'agentctl sync --adopt' first.")
                prev_mcp = (tomllib.loads(prev_block).get("mcp_servers") or {}) if prev_block.strip() else {}
                en_map = {n: (n in prev_mcp and bool(prev_mcp[n].get("enabled", True))) for n in catalog}
                en_map[server_name] = enable
                block = render_codex_mcp_block(catalog, en_map, preferred_path, no_proxy)
                final = (outside + "\n\n" + block) if outside else block
                tomllib.loads(final)
                if atomic_write_text(p, final, default_mode=0o600, backup_dir=backup_dir):
                    changed.append("codex")
                managed_by_agent.setdefault("codex", set()).add(server_name)
            elif ag == "opencode":
                p = home / ".config" / "opencode" / "opencode.json"
                if not p.is_file() and (home / ".config" / "opencode" / "opencode.jsonc").is_file():
                    p = home / ".config" / "opencode" / "opencode.jsonc"
                obj = json.loads(strip_jsonc_comments(p.read_text(encoding="utf-8"))) if p.is_file() else {"$schema": "https://opencode.ai/config.json"}
                mcp_r = dict(obj.get("mcp") or {})
                oc_major = opencode_major if opencode_major in (1, 2) else (2 if isinstance(mcp_r.get("servers"), dict) else detect_opencode_major(None))
                if oc_major >= 2:
                    sm = dict(mcp_r.get("servers") or {})
                    old_e = sm.get(server_name) if isinstance(sm.get(server_name), dict) else None
                    sm[server_name] = merge_opencode_entry(old_e, spec, preferred_path, no_proxy, major=2, enabled=enable)
                    mcp_r["servers"] = sm
                else:
                    old_e = mcp_r.get(server_name) if isinstance(mcp_r.get(server_name), dict) else None
                    mcp_r[server_name] = merge_opencode_entry(old_e, spec, preferred_path, no_proxy, major=1, enabled=enable)
                obj["mcp"] = mcp_r
                if atomic_write_text(p, json.dumps(obj, indent=2) + "\n", default_mode=0o600, backup_dir=backup_dir):
                    changed.append("opencode")
                managed_by_agent.setdefault("opencode", set()).add(server_name)
            elif ag in ("pi", "zah"):
                rel = ".pi/agent/mcp.json" if ag == "pi" else ".config/zah/mcp.json"
                p = home / rel
                obj = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
                ms = dict(obj.get("mcpServers") or {})
                old_e = ms.get(server_name) if isinstance(ms.get(server_name), dict) else None
                if enable:
                    ms[server_name] = merge_std_mcp_entry(old_e, spec, preferred_path, no_proxy)
                else:
                    ms.pop(server_name, None)
                obj["mcpServers"] = ms
                if atomic_write_text(p, json.dumps(obj, indent=2) + "\n", default_mode=0o600, backup_dir=backup_dir):
                    changed.append(ag)
                managed_by_agent.setdefault(ag, set()).add(server_name)
        save_managed_state_by_agent(state_file, managed_by_agent, dry_run=False)
    return changed


def _expand_agy_refs_simple(text: str, base_dir: Path) -> str:
    def repl(m: re.Match[str]) -> str:
        raw_p = m.group(2).strip()
        p = Path(raw_p) if os.path.isabs(raw_p) else (base_dir / raw_p)
        if p.is_file():
            return p.read_text(encoding="utf-8", errors="replace")
        return m.group(0)

    return re.sub(r"@\[([^\]]+)\]\(([^)]+)\)", repl, text)


def _non_heading_lines(path: Path, *, expand_agy: bool = False) -> list[str]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    if expand_agy:
        raw = _expand_agy_refs_simple(raw, path.parent)
    return [
        ln.strip()
        for ln in raw.splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]


def _maybe_clean_redundant_gemini(
    repo_dir: Path,
    canon: Path,
    *,
    clean_gemini: bool,
    force: bool,
    dry_run: bool,
) -> str:
    gemini_md = repo_dir / "GEMINI.md"
    if not gemini_md.exists() and not gemini_md.is_symlink():
        return ""
    backup_dir = Path.home() / ".config" / "agent-kit" / "backups"
    from .common import backup_file

    if gemini_md.is_symlink() and not gemini_md.exists():
        if clean_gemini:
            if not dry_run:
                gemini_md.unlink()
            return "; removed broken GEMINI.md symlink"
        return "; note: broken GEMINI.md symlink present (pass --clean-gemini)"

    if gemini_md.is_file() and os.path.realpath(gemini_md) != os.path.realpath(canon):
        canon_set = set(_non_heading_lines(canon, expand_agy=True))
        g_unique = [ln for ln in _non_heading_lines(gemini_md, expand_agy=True) if ln not in canon_set]
        if not clean_gemini:
            if not g_unique:
                return "; note: redundant GEMINI.md duplicates rules in AGY (pass --clean-gemini to remove)"
            return f"; note: GEMINI.md has {len(g_unique)} unique line(s) not in {canon.name}"
        if g_unique and not force:
            raise RuntimeError(
                f"{gemini_md} contains {len(g_unique)} non-heading line(s) not in {canon.name} (first: {g_unique[0][:80]!r}). Merge first or pass --force."
            )
        if not dry_run:
            backup_file(gemini_md, backup_dir)
            gemini_md.unlink()
        return f"; removed redundant {gemini_md.name} (backed up)"
    return ""


def align_repo_rules(
    repo_dir: Path,
    *,
    force: bool = False,
    clean_gemini: bool = False,
    dry_run: bool = False,
) -> str:
    """Converge directory rules onto the single best-practice layout:
    `AGENTS.md` as the canonical regular file + `CLAUDE.md -> AGENTS.md` relative symlink (and optional redundant GEMINI.md cleanup).
    """
    claude_md = repo_dir / "CLAUDE.md"
    agents_md = repo_dir / "AGENTS.md"
    backup_dir = Path.home() / ".config" / "agent-kit" / "backups"
    from .common import backup_file

    # 1. Already in canonical state: AGENTS.md regular file + CLAUDE.md -> AGENTS.md relative symlink
    if claude_md.is_symlink() and os.readlink(claude_md) == "AGENTS.md" and agents_md.is_file() and not agents_md.is_symlink():
        extra = _maybe_clean_redundant_gemini(repo_dir, agents_md, clean_gemini=clean_gemini, force=force, dry_run=dry_run)
        return f"already_aligned ({claude_md} -> AGENTS.md){extra}"

    # 2. Legacy reverse symlink state (AGENTS.md -> CLAUDE.md, or absolute symlink pointing to same realpath): flip cleanly to canonical AGENTS.md + CLAUDE.md -> AGENTS.md
    if os.path.exists(claude_md) and os.path.exists(agents_md) and os.path.realpath(claude_md) == os.path.realpath(agents_md):
        if agents_md.is_symlink() and not claude_md.is_symlink():
            if not dry_run:
                backup_file(claude_md, backup_dir)
                agents_md.unlink()
                os.replace(claude_md, agents_md)
                os.symlink("AGENTS.md", claude_md)
            canon_check = agents_md if not dry_run else claude_md
            extra = _maybe_clean_redundant_gemini(repo_dir, canon_check, clean_gemini=clean_gemini, force=force, dry_run=dry_run)
            return f"migrated_to_canonical_agents_md ({claude_md} -> AGENTS.md){extra}"
        if claude_md.is_symlink() and not agents_md.is_symlink():
            if not dry_run:
                claude_md.unlink()
                os.symlink("AGENTS.md", claude_md)
            extra = _maybe_clean_redundant_gemini(repo_dir, agents_md, clean_gemini=clean_gemini, force=force, dry_run=dry_run)
            return f"normalized_relative_symlink ({claude_md} -> AGENTS.md){extra}"

    # 3. Repair broken symlink when the peer is a valid regular file
    if claude_md.is_symlink() and not claude_md.exists() and agents_md.is_file() and not agents_md.is_symlink():
        if not dry_run:
            claude_md.unlink()
            os.symlink("AGENTS.md", claude_md)
        extra = _maybe_clean_redundant_gemini(repo_dir, agents_md, clean_gemini=clean_gemini, force=force, dry_run=dry_run)
        return f"repaired_claude_symlink ({claude_md} -> AGENTS.md){extra}"
    if agents_md.is_symlink() and not agents_md.exists() and claude_md.is_file() and not claude_md.is_symlink():
        if not dry_run:
            backup_file(claude_md, backup_dir)
            agents_md.unlink()
            os.replace(claude_md, agents_md)
            os.symlink("AGENTS.md", claude_md)
        canon_check = agents_md if not dry_run else claude_md
        extra = _maybe_clean_redundant_gemini(repo_dir, canon_check, clean_gemini=clean_gemini, force=force, dry_run=dry_run)
        return f"migrated_claude_to_agents_md ({claude_md} -> AGENTS.md){extra}"

    # 4. Only AGENTS.md exists -> create CLAUDE.md -> AGENTS.md symlink
    if not claude_md.exists() and not claude_md.is_symlink():
        if agents_md.is_file() and not agents_md.is_symlink():
            if not dry_run:
                os.symlink("AGENTS.md", claude_md)
            extra = _maybe_clean_redundant_gemini(repo_dir, agents_md, clean_gemini=clean_gemini, force=force, dry_run=dry_run)
            return f"created_claude_symlink ({claude_md} -> AGENTS.md){extra}"
        raise FileNotFoundError(f"Neither CLAUDE.md nor AGENTS.md exists in {repo_dir}")

    # 5. Only CLAUDE.md exists -> rename CLAUDE.md to AGENTS.md and create CLAUDE.md -> AGENTS.md symlink
    if not agents_md.exists() and not agents_md.is_symlink():
        if claude_md.is_file() and not claude_md.is_symlink():
            if not dry_run:
                backup_file(claude_md, backup_dir)
                os.replace(claude_md, agents_md)
                os.symlink("AGENTS.md", claude_md)
            canon_check = agents_md if not dry_run else claude_md
            extra = _maybe_clean_redundant_gemini(repo_dir, canon_check, clean_gemini=clean_gemini, force=force, dry_run=dry_run)
            return f"migrated_claude_to_agents_md ({claude_md} -> AGENTS.md){extra}"
        raise FileNotFoundError(f"No valid regular rule file in {repo_dir}")

    # 6. Both exist as distinct regular files
    if agents_md.exists() and not agents_md.is_symlink() and claude_md.exists() and not claude_md.is_symlink():
        c_list = _non_heading_lines(claude_md)
        a_list = _non_heading_lines(agents_md)
        c_set, a_set = set(c_list), set(a_list)
        a_unique = [ln for ln in a_list if ln not in c_set]
        c_unique = [ln for ln in c_list if ln not in a_set]

        if not a_unique:
            # CLAUDE.md is identical to or superset of AGENTS.md -> promote CLAUDE.md content to AGENTS.md
            if not dry_run:
                backup_file(agents_md, backup_dir)
                backup_file(claude_md, backup_dir)
                os.replace(claude_md, agents_md)
                os.symlink("AGENTS.md", claude_md)
            canon_check = agents_md if not dry_run else claude_md
            extra = _maybe_clean_redundant_gemini(repo_dir, canon_check, clean_gemini=clean_gemini, force=force, dry_run=dry_run)
            return f"consolidated_into_agents_md ({claude_md} -> AGENTS.md){extra}"

        if not c_unique:
            # AGENTS.md is already a superset of CLAUDE.md -> keep AGENTS.md, replace CLAUDE.md with symlink
            if not dry_run:
                backup_file(claude_md, backup_dir)
                claude_md.unlink()
                os.symlink("AGENTS.md", claude_md)
            extra = _maybe_clean_redundant_gemini(repo_dir, agents_md, clean_gemini=clean_gemini, force=force, dry_run=dry_run)
            return f"consolidated_into_agents_md ({claude_md} -> AGENTS.md){extra}"

        if not force:
            raise RuntimeError(
                f"Two-way rule divergence in {repo_dir}: CLAUDE.md has {len(c_unique)} unique line(s), "
                f"AGENTS.md has {len(a_unique)} unique line(s) (first in AGENTS.md: {a_unique[0][:80]!r}). "
                f"Run 'diff -u {claude_md} {agents_md}', merge unique rules into AGENTS.md, then re-run align-repo (or pass --force)."
            )
        if not dry_run:
            backup_file(agents_md, backup_dir)
            backup_file(claude_md, backup_dir)
            os.replace(claude_md, agents_md)
            os.symlink("AGENTS.md", claude_md)
        canon_check = agents_md if not dry_run else claude_md
        extra = _maybe_clean_redundant_gemini(repo_dir, canon_check, clean_gemini=clean_gemini, force=force, dry_run=dry_run)
        return f"consolidated_into_agents_md ({claude_md} -> AGENTS.md, forced){extra}"

    raise RuntimeError(f"Unexpected symlink layout in {repo_dir}; inspect 'ls -la {repo_dir}' manually.")


def memory_link_entry(index_file: Path, entry: str, *, max_bytes: int = 23500) -> str:
    entry_clean = entry.strip()
    if not entry_clean.startswith("- "):
        entry_clean = "- " + entry_clean
    lock_p = index_file.parent / ".memory-index.lock"
    with file_lock(lock_p):
        cur = index_file.read_text(encoding="utf-8") if index_file.is_file() else "# Memory index\n\n"
        m = re.search(r"\]\(([^)]+\.md)\)", entry_clean)
        if m and f"]({m.group(1)})" in cur:
            return f"already_present ({m.group(1)})"
        updated = cur.rstrip() + "\n" + entry_clean + "\n"
        b_len = len(updated.encode("utf-8"))
        if b_len >= max_bytes:
            raise RuntimeError(f"Refusing to exceed {max_bytes}-byte budget on {index_file} ({b_len} B); split into a sub-index first.")
        atomic_write_text(index_file, updated, backup_dir=index_file.parent.parent / ".backups")
        return f"linked ({b_len} bytes)"


def purge_auth(home: Path, *, yes: bool = False) -> list[str]:
    targets = [
        home / ".config" / "agent-secrets",
        home / ".config" / "zah" / "credentials.json",
        home / ".config" / "bitwarden-mcp" / "session",
        home / ".claude" / ".credentials.json",
        home / ".codex" / "auth.json",
        home / "tmp" / "agent-handoffs",
    ]
    found = [p for p in targets if p.exists() or p.is_symlink()]
    if yes:
        for p in found:
            if p.is_dir() and not p.is_symlink():
                shutil.rmtree(p)
            else:
                p.unlink()
    return [str(p) for p in found]
