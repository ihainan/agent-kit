"""Atomic backup, apply, status inspection, and rollback manager for Antigravity Auto Mode (v2.2)."""

from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any

from .common import mask_secrets

# 100% Go RE2-compatible git force-push deny rules (NO lookahead/lookbehind!)
RE2_GIT_FORCE_PUSH_DENY_RULES: tuple[str, ...] = (
    "command(regex:git push (-f|--force|--force-with-lease)$)",
    "command(regex:git push (origin|gitee|gitea|upstream)( .*)? (-f|--force|--force-with-lease)( .*)?)",
    "command(regex:git push (-f|--force|--force-with-lease) (origin|gitee|gitea|upstream)( .*)?)",
    "command(regex:git -C .+ push (-f|--force|--force-with-lease)$)",
    "command(regex:git -C .+ push (origin|gitee|gitea|upstream)( .*)? (-f|--force|--force-with-lease)( .*)?)",
    "command(regex:git -C .+ push (-f|--force|--force-with-lease) (origin|gitee|gitea|upstream)( .*)?)",
)

MANDATORY_MANIFEST_KEYS: tuple[str, ...] = ("settings_json", "hooks_json", "hook_bin")

_RE2_FORBIDDEN_RE = re.compile(r"\(\?[=!<]|\\[1-9]")
_GIT_FORCE_FLAG_TOKEN_RE = re.compile(
    r"(?:^|[\s(|])(?:-f(?:$|\b|\*|\)|\|)|--force(?:-[a-z-]+)?(?:$|\b|\*|\)|\|))",
    re.IGNORECASE,
)
_PATH_SECRET_SEG_RE = re.compile(
    r"^(?:sk-[A-Za-z0-9_-]{6,}|(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{20,}|[0-9a-fA-F]{24,})$"
)
_URL_IN_RULE_RE = re.compile(r"https?://[^\s'\")]+")


def make_provider_id(base_url: str, model: str) -> str:
    """Opaque SHA-256 prefix matching `agy_auto_hook.make_provider_id`."""
    b = str(base_url or "").strip().rstrip("/")
    m = str(model or "deepseek-flash").strip() or "deepseek-flash"
    return hashlib.sha256(f"{b}|{m}".encode("utf-8")).hexdigest()[:24]


def _is_venv_python_path(path_str: str) -> bool:
    norm = os.path.normpath(path_str).replace("\\", "/")
    return any(seg in norm for seg in ("/.venv/", "/venv/", "/virtualenv/"))


def _select_stable_python(preferred: str | None = None) -> str:
    """Choose a stable non-venv Python 3 executable across PATH and standard system paths."""
    if preferred:
        return preferred
    candidates: list[str] = []
    for dir_s in os.environ.get("PATH", "").split(os.pathsep):
        if not dir_s:
            continue
        cand = os.path.join(dir_s, "python3")
        if cand not in candidates:
            candidates.append(cand)
    for sys_cand in ("/usr/bin/python3", "/opt/homebrew/bin/python3", "/usr/local/bin/python3"):
        if sys_cand not in candidates:
            candidates.append(sys_cand)

    for cand in candidates:
        if not (os.path.isfile(cand) and os.access(cand, os.X_OK)):
            continue
        if _is_venv_python_path(cand):
            continue
        return cand

    in_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix)
    if not in_venv and sys.executable and not _is_venv_python_path(sys.executable):
        return sys.executable
    return shutil.which("python3") or sys.executable or "python3"


def default_hook_src_path() -> Path:
    return Path(__file__).resolve().with_name("agy_auto_hook.py")


def default_paths_for_home(
    home: Path, local_dir: Path | None = None
) -> dict[str, Path]:
    resolved_home = home.expanduser().resolve()
    resolved_local = (
        local_dir.expanduser().resolve()
        if local_dir is not None
        else resolved_home / ".config" / "agent-kit" / "local"
    )
    return {
        "home": resolved_home,
        "local_dir": resolved_local,
        "settings_path": resolved_home / ".gemini" / "antigravity-cli" / "settings.json",
        "hooks_json_path": resolved_home / ".gemini" / "config" / "hooks.json",
        "hook_bin_path": resolved_home / ".gemini" / "config" / "hooks" / "classifier_hook.py",
        "hook_src_path": default_hook_src_path(),
        "classifier_config_path": resolved_local / "agy-classifier.json",
        "openrouter_fallback_path": resolved_local / "agy-openrouter-fallback.json",
        "state_path": resolved_home / "tmp" / "agy-hook-state" / "classifier_state.json",
        "backup_root": resolved_home / ".config" / "agent-kit" / "backups" / "agy-auto",
    }


def _dedup_preserve_order(items: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def build_required_allow_rules(
    home: Path, extra_allow_rules: list[str] | None = None
) -> tuple[str, ...]:
    home_s = os.path.normpath(str(home))
    rules: list[str] = [
        "command(*)",
        "read_file(*)",
    ]
    if (home / "shared").exists():
        rules.append(f"write_file({home_s}/shared/)")
    rules.extend(
        [
            f"write_file({home_s}/tmp/)",
            f"write_file({home_s}/.agent-kit/)",
            f"write_file({home_s}/.agents/)",
            "write_file(/tmp/)",
            "read_url(*)",
            "execute_url(*)",
        ]
    )
    if isinstance(extra_allow_rules, list):
        for r in extra_allow_rules:
            if isinstance(r, str) and r.strip():
                rules.append(r.strip())
    return tuple(_dedup_preserve_order(rules))


def build_self_protect_deny_rules(
    home: Path, local_dir: Path | None = None
) -> tuple[str, ...]:
    home_s = os.path.normpath(str(home))
    local_p = local_dir if local_dir is not None else home / ".config" / "agent-kit" / "local"
    local_s = os.path.normpath(str(local_p))
    return (
        f"read_file({local_s}/agy-classifier.json)",
        f"write_file({local_s}/agy-classifier.json)",
        f"read_file({local_s}/agy-openrouter-fallback.json)",
        f"write_file({local_s}/agy-openrouter-fallback.json)",
        f"read_file({home_s}/.gemini/config/hooks/)",
        f"write_file({home_s}/.gemini/config/hooks/)",
        f"read_file({home_s}/.gemini/config/hooks.json)",
        f"write_file({home_s}/.gemini/config/hooks.json)",
        f"read_file({home_s}/tmp/agy-hook-state/)",
        f"write_file({home_s}/tmp/agy-hook-state/)",
    )


class InstallerLock:
    """Exclusive fcntl.flock on backup_root and target settings dir locks (deadlock-safe sorted order)."""

    def __init__(self, backup_root: Path, settings_path: Path | None = None) -> None:
        raw_paths = [backup_root / ".installer.lock"]
        if settings_path is not None:
            raw_paths.append(settings_path.parent / ".agy-auto-installer.lock")
        dedup: dict[str, Path] = {}
        for p in raw_paths:
            key = os.path.abspath(str(p))
            dedup[key] = p
        self.lock_paths = [dedup[k] for k in sorted(dedup.keys())]
        self._fds: list[int] = []

    def __enter__(self) -> InstallerLock:
        try:
            for lp in self.lock_paths:
                lp.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                fd = os.open(str(lp), os.O_CREAT | os.O_RDWR, 0o600)
                self._fds.append(fd)
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
                fcntl.flock(fd, fcntl.LOCK_EX)
            return self
        except Exception:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        while self._fds:
            fd = self._fds.pop()
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_re2_regex(pattern: str) -> None:
    """Validate that `pattern` is valid Go RE2 syntax (no lookarounds/backrefs)."""
    if _RE2_FORBIDDEN_RE.search(pattern):
        raise ValueError(f"Unsupported non-RE2 regex construct in pattern: {pattern!r}")
    re.compile(pattern)


def validate_deny_rules_re2(deny_rules: list[str]) -> None:
    prefix = "command(regex:"
    for rule in deny_rules:
        if isinstance(rule, str) and rule.startswith(prefix) and rule.endswith(")"):
            pat = rule[len(prefix) : -1]
            validate_re2_regex(pat)


def _is_git_force_push_deny_rule(rule: str) -> bool:
    """Detect ONLY genuine git push force-flag rules (never `--follow-tags`!)."""
    if not isinstance(rule, str) or not rule.startswith("command("):
        return False
    low = rule.lower()
    if "git" not in low or "push" not in low:
        return False
    inner = rule[len("command(") : -1] if rule.endswith(")") else rule
    if inner.startswith("regex:"):
        inner = inner[len("regex:") :]
    return bool(_GIT_FORCE_FLAG_TOKEN_RE.search(inner))


def _extract_extra_allow_rules(cfg_data: Any) -> list[str]:
    if not isinstance(cfg_data, dict):
        return []
    topo = cfg_data.get("topology")
    if not isinstance(topo, dict):
        return []
    raw = topo.get("extra_allow_rules")
    if not isinstance(raw, list):
        return []
    return [r.strip() for r in raw if isinstance(r, str) and r.strip()]


def build_updated_settings(
    settings_data: dict[str, Any],
    *,
    home: Path | None = None,
    local_dir: Path | None = None,
    extra_allow_rules: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (new_settings_dict, net_change_summary) without mutating caller's dict."""
    resolved_home = home if home is not None else Path.home()
    resolved_local = (
        local_dir if local_dir is not None else resolved_home / ".config" / "agent-kit" / "local"
    )

    new_settings = json.loads(json.dumps(settings_data))
    perms = new_settings.setdefault("permissions", {})
    if not isinstance(perms, dict):
        perms = {}
        new_settings["permissions"] = perms

    old_ask = list(perms.get("ask", [])) if isinstance(perms.get("ask"), list) else []
    old_allow = _dedup_preserve_order(
        [r for r in perms.get("allow", []) if isinstance(r, str)]
        if isinstance(perms.get("allow"), list)
        else []
    )
    old_deny = _dedup_preserve_order(
        [r for r in perms.get("deny", []) if isinstance(r, str)]
        if isinstance(perms.get("deny"), list)
        else []
    )

    required_allow = build_required_allow_rules(resolved_home, extra_allow_rules)
    self_protect_deny = build_self_protect_deny_rules(resolved_home, resolved_local)

    # 1. Empty static `ask` rules so PreToolUse hook owns intent decisions
    perms["ask"] = []

    # 2. Deduplicated allow list with all required rules
    new_allow = _dedup_preserve_order(old_allow + list(required_allow))
    perms["allow"] = new_allow

    # 3. Preserve non-force-push deny rules, replace legacy git force-push rules with RE2-safe set
    new_deny_base = [r for r in old_deny if not _is_git_force_push_deny_rule(r)]
    new_deny = _dedup_preserve_order(
        new_deny_base + list(self_protect_deny) + list(RE2_GIT_FORCE_PUSH_DENY_RULES)
    )
    validate_deny_rules_re2(new_deny)
    perms["deny"] = new_deny

    old_allow_set = set(old_allow)
    new_allow_set = set(new_allow)
    old_deny_set = set(old_deny)
    new_deny_set = set(new_deny)

    added_allow = [r for r in new_allow if r not in old_allow_set]
    removed_allow = [r for r in old_allow if r not in new_allow_set]
    added_deny = [r for r in new_deny if r not in old_deny_set]
    removed_deny = [r for r in old_deny if r not in new_deny_set]

    summary = {
        "ask_count_before": len(old_ask),
        "ask_count_after": 0,
        "allow_count_before": len(old_allow),
        "allow_count_after": len(new_allow),
        "added_allow": [_sanitize_rule_str(r) for r in added_allow],
        "added_allow_count": len(added_allow),
        "removed_allow_count": len(removed_allow),
        "deny_count_before": len(old_deny),
        "deny_count_after": len(new_deny),
        "added_deny_count": len(added_deny),
        "removed_deny_count": len(removed_deny),
    }
    return new_settings, summary


def build_updated_hooks(
    hooks_data: dict[str, Any],
    hook_bin_path: Path,
    *,
    python_bin: str | None = None,
    home: Path | None = None,
    local_dir: Path | None = None,
    state_path: Path | None = None,
) -> dict[str, Any]:
    """Preserve existing hooks, remove legacy command-guard, register PreToolUse(10s) + PostToolUse(3s)."""
    new_hooks = json.loads(json.dumps(hooks_data))
    new_hooks.pop("command-guard", None)
    py_exe = _select_stable_python(python_bin)
    base_cmd = f"{shlex.quote(py_exe)} -B {shlex.quote(str(hook_bin_path))}"

    default_home = Path.home().resolve()
    resolved_home = home.expanduser().resolve() if home is not None else default_home
    default_local = (resolved_home / ".config" / "agent-kit" / "local").resolve()
    resolved_local = local_dir.expanduser().resolve() if local_dir is not None else default_local
    default_state = (resolved_home / "tmp" / "agy-hook-state" / "classifier_state.json").resolve()
    resolved_state = state_path.expanduser().resolve() if state_path is not None else default_state

    if (
        resolved_home != default_home
        or resolved_local != default_local
        or resolved_state != default_state
    ):
        cfg_p = resolved_local / "agy-classifier.json"
        hook_cmd = (
            f"env AGY_CLASSIFIER_HOME={shlex.quote(str(resolved_home))} "
            f"AGY_CLASSIFIER_CONFIG={shlex.quote(str(cfg_p))} "
            f"AGY_CLASSIFIER_STATE={shlex.quote(str(resolved_state))} "
            f"{base_cmd}"
        )
    else:
        hook_cmd = base_cmd

    new_hooks["agy-3layer-classifier"] = {
        "enabled": True,
        "PreToolUse": [
            {
                "matcher": "run_command",
                "hooks": [
                    {
                        "type": "command",
                        "command": hook_cmd,
                        "timeout": 10,
                    }
                ],
            }
        ],
        "PostToolUse": [
            {
                "matcher": "run_command",
                "hooks": [
                    {
                        "type": "command",
                        "command": hook_cmd,
                        "timeout": 3,
                    }
                ],
            }
        ],
    }
    return new_hooks


def _sanitize_url_for_summary(raw_url: str) -> str:
    """Strip userinfo, query, fragment, and redact secret-like path segments."""
    parts = urllib.parse.urlsplit(str(raw_url or "").strip())
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port else host
    redacted_segs: list[str] = []
    for seg in parts.path.split("/"):
        if not seg:
            redacted_segs.append(seg)
            continue
        masked_seg = mask_secrets(seg)
        if masked_seg != seg or _PATH_SECRET_SEG_RE.match(seg):
            redacted_segs.append("***")
        else:
            redacted_segs.append(seg)
    clean_path = "/".join(redacted_segs)
    return mask_secrets(urllib.parse.urlunsplit((parts.scheme, netloc, clean_path, "", "")))


def _sanitize_rule_str(rule: str) -> str:
    """Sanitize URLs (userinfo/query/path tokens) and secrets inside permission rule strings."""
    cleaned = _URL_IN_RULE_RE.sub(lambda m: _sanitize_url_for_summary(m.group(0)), rule)
    return mask_secrets(cleaned)


def _upsert_provider_list(
    entries: list[Any],
    fb_entry: dict[str, Any],
    fb_name: str,
    base_url: str,
    model: str,
    *,
    explicit_enabled: bool | None = None,
    protect_primary: bool = False,
) -> tuple[list[dict[str, Any]], bool]:
    updated: list[dict[str, Any]] = []
    replaced = False
    effective_enabled = fb_entry.get("enabled", True) is not False
    for idx, item in enumerate(entries):
        if not isinstance(item, dict):
            continue
        item_name = str(item.get("name", "")).strip()
        if protect_primary and idx == 0 and item_name not in ("", fb_name):
            updated.append(item)
            continue
        same_target = item_name == fb_name or (
            str(item.get("base_url", "")).strip().rstrip("/") == base_url.rstrip("/")
            and str(item.get("model", "")).strip() == model
        )
        if same_target:
            if not replaced:
                merged_entry = dict(fb_entry)
                if explicit_enabled is None:
                    merged_entry["enabled"] = item.get("enabled", True) is not False
                effective_enabled = merged_entry["enabled"]
                updated.append(merged_entry)
                replaced = True
        else:
            updated.append(item)
    if not replaced:
        updated.append(dict(fb_entry))
    return updated, effective_enabled


def build_updated_classifier_config(
    cfg_data: dict[str, Any], fb_data: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Upsert fallback provider into classifier config without exposing api_key."""
    base_url = str(fb_data.get("base_url", "") or "").strip()
    model = str(fb_data.get("model", "") or "").strip()
    api_key = str(fb_data.get("api_key", "") or "")
    if not base_url or not model:
        raise ValueError("Fallback provider config missing required base_url or model")

    new_cfg = json.loads(json.dumps(cfg_data))
    new_cfg["timeout_seconds"] = 2.8
    new_cfg["total_timeout_seconds"] = 7.5
    new_cfg["max_tokens"] = 192
    new_cfg["cache_ttl_seconds"] = 2700

    fb_name = str(fb_data.get("name", "") or "openrouter-fallback").strip() or "openrouter-fallback"
    explicit_enabled: bool | None = (
        fb_data["enabled"] is not False if "enabled" in fb_data else None
    )
    fb_enabled = True if explicit_enabled is None else explicit_enabled
    fb_extra = fb_data.get("extra_body")
    fb_entry: dict[str, Any] = {
        "enabled": fb_enabled,
        "name": fb_name,
        "base_url": base_url,
        "api_key": api_key,
        "model": model,
        "timeout_seconds": 4.0,
        "max_tokens": 192,
        "temperature": 0,
        "response_json_mode": True,
        "bypass_env_proxy": True,
        "extra_body": dict(fb_extra)
        if isinstance(fb_extra, dict)
        else {"reasoning": {"enabled": False}},
    }

    existing_fbs = new_cfg.get("fallback_providers")
    if not isinstance(existing_fbs, list):
        existing_fbs = []
    existing_provs = new_cfg.get("providers") if isinstance(new_cfg.get("providers"), list) else []

    # If a named fallback entry was disabled on an OLD endpoint and is being moved to a NEW endpoint,
    # ensure any matching OLD endpoint entry in `providers` also stays `enabled: False` (never resurrected).
    new_endpoint = (base_url.rstrip("/"), model)
    for item in existing_fbs:
        if not isinstance(item, dict):
            continue
        if str(item.get("name", "")).strip() == fb_name and item.get("enabled") is False:
            old_ep = (
                str(item.get("base_url", "")).strip().rstrip("/"),
                str(item.get("model", "")).strip(),
            )
            if old_ep[0] and old_ep != new_endpoint:
                for p_item in existing_provs:
                    if not isinstance(p_item, dict):
                        continue
                    p_ep = (
                        str(p_item.get("base_url", "")).strip().rstrip("/"),
                        str(p_item.get("model", "")).strip(),
                    )
                    if p_ep == old_ep:
                        p_item["enabled"] = False

    # Preserve `enabled: False` if the same provider was disabled in EITHER `providers` or `fallback_providers`
    effective_explicit = explicit_enabled
    if effective_explicit is None:
        for lst in (existing_fbs, existing_provs):
            for item in lst:
                if not isinstance(item, dict):
                    continue
                same_target = str(item.get("name", "")).strip() == fb_name or (
                    str(item.get("base_url", "")).strip().rstrip("/") == base_url.rstrip("/")
                    and str(item.get("model", "")).strip() == model
                )
                if same_target and item.get("enabled") is False:
                    effective_explicit = False
                    fb_entry["enabled"] = False
                    break
            if effective_explicit is False:
                break

    updated_fbs, eff_fb_enabled = _upsert_provider_list(
        existing_fbs,
        fb_entry,
        fb_name,
        base_url,
        model,
        explicit_enabled=effective_explicit,
        protect_primary=False,
    )
    new_cfg["fallback_providers"] = updated_fbs

    if isinstance(new_cfg.get("providers"), list) and len(new_cfg["providers"]) > 0:
        new_cfg["providers"], _ = _upsert_provider_list(
            new_cfg["providers"],
            fb_entry,
            fb_name,
            base_url,
            model,
            explicit_enabled=effective_explicit,
            protect_primary=True,
        )

    safe_summary = {
        "merged": True,
        "fallback_name": fb_name,
        "fallback_enabled": eff_fb_enabled,
        "fallback_base_url": _sanitize_url_for_summary(base_url),
        "fallback_model": model,
        "fallback_count": len(updated_fbs),
        "has_api_key": bool(api_key),
    }
    return new_cfg, safe_summary


def atomic_write_bytes(target: Path, content: bytes, mode: int) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    tmp_p = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_p, mode)
        os.replace(tmp_p, target)
    except Exception:
        tmp_p.unlink(missing_ok=True)
        raise


def atomic_write_json(target: Path, obj: dict[str, Any], mode: int) -> None:
    rendered = (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    json.loads(rendered.decode("utf-8"))
    atomic_write_bytes(target, rendered, mode)


def _create_exclusive_backup_dir(backup_root: Path) -> Path:
    backup_root.mkdir(parents=True, mode=0o700, exist_ok=True)
    ts = dt.datetime.now().strftime("%Y%m%d-%H%M%S-claude-auto")
    bak_dir = backup_root / ts
    try:
        bak_dir.mkdir(parents=False, mode=0o700, exist_ok=False)
    except FileExistsError:
        ts_us = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f-claude-auto")
        bak_dir = backup_root / ts_us
        bak_dir.mkdir(parents=False, mode=0o700, exist_ok=False)
    os.chmod(bak_dir, 0o700)
    return bak_dir


def _restore_from_manifest_unlocked(
    *,
    backup_dir: Path,
    target_map: dict[str, Path],
    only_keys: list[str] | None = None,
    allow_target_mismatch: bool = False,
) -> list[str]:
    manifest_path = backup_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Backup manifest missing: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    targets_meta = manifest.get("targets")
    if not isinstance(targets_meta, dict):
        raise ValueError("Invalid manifest.json: missing 'targets' object")

    if only_keys is None:
        for req_key in MANDATORY_MANIFEST_KEYS:
            if req_key not in targets_meta:
                raise ValueError(f"Invalid manifest.json: missing mandatory target {req_key!r}")
        keys_to_restore = [k for k in MANDATORY_MANIFEST_KEYS if k in target_map]
        if "classifier_config" in targets_meta and "classifier_config" in target_map:
            keys_to_restore.append("classifier_config")
    else:
        keys_to_restore = [k for k in only_keys if k in target_map]

    # Verify mandatory target-bound paths before mutating any destination file
    if only_keys is None and not allow_target_mismatch:
        manifest_target_paths = manifest.get("target_paths")
        if not isinstance(manifest_target_paths, dict):
            raise ValueError("Invalid manifest.json: missing 'target_paths' object")
        for key in keys_to_restore:
            recorded_path = manifest_target_paths.get(key)
            if not isinstance(recorded_path, str) or not recorded_path.strip():
                raise ValueError(f"Invalid manifest.json: missing target_paths entry for {key!r}")
            actual_path = os.path.abspath(str(target_map[key]))
            if actual_path != os.path.abspath(recorded_path):
                raise ValueError(
                    f"Manifest target path mismatch for {key}: "
                    f"backup recorded {recorded_path!r}, refusing to overwrite {actual_path!r}"
                )

    # Pre-validate ALL backup files, boolean `existed`, SHA-256 digests, and JSON syntax BEFORE mutating any target
    staged_bytes: dict[str, tuple[bool, bytes | None, int | None]] = {}
    for key in keys_to_restore:
        meta = targets_meta.get(key)
        if not isinstance(meta, dict):
            raise ValueError(f"Manifest missing entry for {key}")
        existed_val = meta.get("existed")
        if not isinstance(existed_val, bool):
            raise ValueError(f"Manifest entry for {key} missing boolean 'existed'")
        if not existed_val:
            staged_bytes[key] = (False, None, None)
            continue
        bname = meta.get("backup_file")
        expected_sha = meta.get("sha256")
        recorded_mode = meta.get("mode")
        if (
            not isinstance(bname, str)
            or not isinstance(expected_sha, str)
            or not isinstance(recorded_mode, int)
            or isinstance(recorded_mode, bool)
        ):
            raise ValueError(f"Corrupt manifest metadata for {key}")
        bpath = backup_dir / bname
        if not bpath.is_file():
            raise FileNotFoundError(f"Backup file missing for {key}: {bpath}")
        raw = bpath.read_bytes()
        if _sha256_bytes(raw) != expected_sha:
            raise ValueError(f"SHA-256 mismatch for backup file {bname}")
        if bname.endswith(".json"):
            json.loads(raw.decode("utf-8"))
        staged_bytes[key] = (True, raw, recorded_mode)

    # Snapshot every destination's current pre-rollback state in memory for compensating rollback on OSError
    pre_rollback_snapshot: dict[str, tuple[bool, bytes | None, int | None]] = {}
    for key in keys_to_restore:
        dst = target_map[key]
        if dst.is_file():
            pre_rollback_snapshot[key] = (
                True,
                dst.read_bytes(),
                stat.S_IMODE(dst.stat().st_mode),
            )
        else:
            pre_rollback_snapshot[key] = (False, None, None)

    restored: list[str] = []
    mutated_keys: list[str] = []
    try:
        for key in keys_to_restore:
            dst = target_map[key]
            existed, raw, recorded_mode = staged_bytes[key]
            if not existed:
                if dst.exists():
                    dst.unlink()
                    mutated_keys.append(key)
                restored.append(f"removed:{dst}")
            else:
                assert raw is not None and recorded_mode is not None
                atomic_write_bytes(dst, raw, recorded_mode)
                mutated_keys.append(key)
                restored.append(str(dst))
    except Exception as orig_exc:
        comp_errors: list[str] = []
        for prev_key in reversed(mutated_keys):
            dst = target_map[prev_key]
            prev_existed, prev_raw, prev_mode = pre_rollback_snapshot[prev_key]
            try:
                if not prev_existed:
                    dst.unlink(missing_ok=True)
                else:
                    assert prev_raw is not None and prev_mode is not None
                    atomic_write_bytes(dst, prev_raw, prev_mode)
            except Exception as comp_exc:
                comp_errors.append(f"{prev_key}: {comp_exc}")
        if comp_errors:
            raise RuntimeError(
                f"Rollback failed ({orig_exc}); compensating restore errors: {'; '.join(comp_errors)}"
            ) from orig_exc
        raise
    return restored


def _infer_home_and_local(
    home: Path | None,
    local_dir: Path | None,
    settings_path: Path,
    classifier_config_path: Path | None,
) -> tuple[Path, Path]:
    if home is not None:
        resolved_home = home.expanduser().resolve()
    else:
        parts = settings_path.parts
        if (
            len(parts) >= 4
            and parts[-1] == "settings.json"
            and parts[-2] == "antigravity-cli"
            and parts[-3] == ".gemini"
        ):
            resolved_home = settings_path.parent.parent.parent
        else:
            resolved_home = Path.home()

    if local_dir is not None:
        resolved_local = local_dir.expanduser().resolve()
    elif classifier_config_path is not None:
        resolved_local = classifier_config_path.parent
    else:
        resolved_local = resolved_home / ".config" / "agent-kit" / "local"
    return resolved_home, resolved_local


def apply_install(
    *,
    settings_path: Path,
    hooks_json_path: Path,
    hook_bin_path: Path,
    hook_src_path: Path | None = None,
    backup_root: Path,
    classifier_config_path: Path | None = None,
    openrouter_fallback_path: Path | None = None,
    explicit_fallback: bool = False,
    home: Path | None = None,
    local_dir: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    effective_src = hook_src_path if hook_src_path is not None else default_hook_src_path()
    if not effective_src.is_file():
        raise FileNotFoundError(f"Hook source missing: {effective_src}")
    if not settings_path.is_file():
        raise FileNotFoundError(f"settings.json missing: {settings_path}")

    resolved_home, resolved_local = _infer_home_and_local(
        home, local_dir, settings_path, classifier_config_path
    )
    resolved_state = resolved_home / "tmp" / "agy-hook-state" / "classifier_state.json"

    if explicit_fallback:
        if openrouter_fallback_path is None or not openrouter_fallback_path.is_file():
            raise FileNotFoundError(f"Fallback provider file missing: {openrouter_fallback_path}")
        if classifier_config_path is None or not classifier_config_path.is_file():
            raise FileNotFoundError(
                f"Classifier config missing (required to merge --fallback-file): {classifier_config_path}"
            )

    should_merge_fallback = bool(
        classifier_config_path is not None
        and openrouter_fallback_path is not None
        and classifier_config_path.is_file()
        and openrouter_fallback_path.is_file()
    )

    def _read_classifier_cfg() -> dict[str, Any] | None:
        if classifier_config_path is None or not classifier_config_path.is_file():
            return None
        try:
            loaded = json.loads(classifier_config_path.read_text(encoding="utf-8"))
            return loaded if isinstance(loaded, dict) else None
        except Exception:
            if should_merge_fallback:
                raise
            return None

    if dry_run:
        settings_data = json.loads(settings_path.read_text(encoding="utf-8"))
        hooks_data = (
            json.loads(hooks_json_path.read_text(encoding="utf-8"))
            if hooks_json_path.is_file()
            else {}
        )
        cfg_data = _read_classifier_cfg()
        extra_allow = _extract_extra_allow_rules(cfg_data)
        _, settings_summary = build_updated_settings(
            settings_data,
            home=resolved_home,
            local_dir=resolved_local,
            extra_allow_rules=extra_allow,
        )
        new_hooks = build_updated_hooks(
            hooks_data,
            hook_bin_path,
            home=resolved_home,
            local_dir=resolved_local,
            state_path=resolved_state,
        )
        fallback_summary: dict[str, Any] = {"merged": False}
        if should_merge_fallback and cfg_data is not None and openrouter_fallback_path is not None:
            fb_data = json.loads(openrouter_fallback_path.read_text(encoding="utf-8"))
            _, fallback_summary = build_updated_classifier_config(cfg_data, fb_data)
        return {
            "mode": "dry_run",
            "settings_path": str(settings_path),
            "hooks_json_path": str(hooks_json_path),
            "hook_bin_path": str(hook_bin_path),
            "hook_src_path": str(effective_src),
            "settings_summary": settings_summary,
            "fallback_summary": fallback_summary,
            "active_hooks": list(new_hooks.keys()),
            "registered_events": ["PreToolUse", "PostToolUse"],
        }

    with InstallerLock(backup_root, settings_path):
        settings_data = json.loads(settings_path.read_text(encoding="utf-8"))
        hooks_data = (
            json.loads(hooks_json_path.read_text(encoding="utf-8"))
            if hooks_json_path.is_file()
            else {}
        )
        cfg_data = _read_classifier_cfg()
        extra_allow = _extract_extra_allow_rules(cfg_data)
        new_settings, settings_summary = build_updated_settings(
            settings_data,
            home=resolved_home,
            local_dir=resolved_local,
            extra_allow_rules=extra_allow,
        )
        new_hooks = build_updated_hooks(
            hooks_data,
            hook_bin_path,
            home=resolved_home,
            local_dir=resolved_local,
            state_path=resolved_state,
        )
        hook_bytes = effective_src.read_bytes()

        new_cfg: dict[str, Any] | None = None
        fallback_summary = {"merged": False}
        if should_merge_fallback and cfg_data is not None and openrouter_fallback_path is not None:
            fb_data = json.loads(openrouter_fallback_path.read_text(encoding="utf-8"))
            new_cfg, fallback_summary = build_updated_classifier_config(cfg_data, fb_data)

        # 1. Create exclusive 0700 backup dir and write 0600 copies + manifest.json
        bak_dir = _create_exclusive_backup_dir(backup_root)

        target_map: dict[str, Path] = {
            "hook_bin": hook_bin_path,
            "hooks_json": hooks_json_path,
            "settings_json": settings_path,
        }
        backup_names: dict[str, str] = {
            "hook_bin": "classifier_hook.py.prev",
            "hooks_json": "hooks.json",
            "settings_json": "settings.json",
        }
        if should_merge_fallback and classifier_config_path is not None:
            target_map["classifier_config"] = classifier_config_path
            backup_names["classifier_config"] = "agy-classifier.json"

        targets_meta: dict[str, Any] = {}
        for key, src_path in target_map.items():
            if src_path.is_file():
                bname = backup_names[key]
                dst = bak_dir / bname
                shutil.copy2(src_path, dst)
                os.chmod(dst, 0o600)
                raw = dst.read_bytes()
                targets_meta[key] = {
                    "existed": True,
                    "mode": stat.S_IMODE(src_path.stat().st_mode),
                    "sha256": _sha256_bytes(raw),
                    "backup_file": bname,
                }
            else:
                targets_meta[key] = {
                    "existed": False,
                    "mode": None,
                    "sha256": None,
                    "backup_file": None,
                }

        manifest = {
            "version": 1,
            "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "target_paths": {k: os.path.abspath(str(p)) for k, p in target_map.items()},
            "targets": targets_meta,
        }
        atomic_write_json(bak_dir / "manifest.json", manifest, 0o600)

        # 2. Safe write order: agy-classifier.json -> classifier_hook.py -> hooks.json -> settings.json LAST
        #    Auto-rollback already-written targets if any later step raises!
        written_keys: list[str] = []
        try:
            if new_cfg is not None and classifier_config_path is not None:
                atomic_write_json(classifier_config_path, new_cfg, 0o600)
                written_keys.append("classifier_config")

            atomic_write_bytes(hook_bin_path, hook_bytes, 0o700)
            written_keys.append("hook_bin")

            hooks_mode = (
                stat.S_IMODE(hooks_json_path.stat().st_mode)
                if hooks_json_path.is_file()
                else 0o600
            )
            atomic_write_json(hooks_json_path, new_hooks, hooks_mode)
            written_keys.append("hooks_json")

            settings_mode = stat.S_IMODE(settings_path.stat().st_mode)
            atomic_write_json(settings_path, new_settings, settings_mode)
            written_keys.append("settings_json")
        except Exception:
            if written_keys:
                _restore_from_manifest_unlocked(
                    backup_dir=bak_dir,
                    target_map=target_map,
                    only_keys=list(reversed(written_keys)),
                )
            raise

        return {
            "mode": "apply",
            "backup_dir": str(bak_dir),
            "backed_up_prev_hook": targets_meta["hook_bin"]["existed"],
            "hook_bin": str(hook_bin_path),
            "hook_bin_mode": oct(stat.S_IMODE(hook_bin_path.stat().st_mode)),
            "active_hooks": list(new_hooks.keys()),
            "registered_events": ["PreToolUse", "PostToolUse"],
            "settings_summary": settings_summary,
            "fallback_summary": fallback_summary,
        }


def rollback_install(
    *,
    backup_dir: Path,
    settings_path: Path,
    hooks_json_path: Path,
    hook_bin_path: Path,
    classifier_config_path: Path | None = None,
    backup_root: Path | None = None,
    allow_target_mismatch: bool = False,
) -> dict[str, Any]:
    if not backup_dir.is_dir():
        raise FileNotFoundError(f"Backup directory not found: {backup_dir}")

    lock_root = backup_root if backup_root is not None else backup_dir.parent
    target_map: dict[str, Path] = {
        "settings_json": settings_path,
        "hooks_json": hooks_json_path,
        "hook_bin": hook_bin_path,
    }
    if classifier_config_path is not None:
        target_map["classifier_config"] = classifier_config_path

    with InstallerLock(lock_root, settings_path):
        restored = _restore_from_manifest_unlocked(
            backup_dir=backup_dir,
            target_map=target_map,
            allow_target_mismatch=allow_target_mismatch,
        )

    return {
        "mode": "rollback",
        "restored_from": str(backup_dir),
        "restored_files": restored,
    }


def _collect_status_providers(
    cfg_data: dict[str, Any], breakers: dict[str, Any], state_corrupt: bool
) -> list[dict[str, Any]]:
    raw_entries: list[tuple[dict[str, Any], str, float]] = []
    disabled_ids: set[str] = set()

    if isinstance(cfg_data.get("providers"), list) and len(cfg_data["providers"]) > 0:
        for idx, item in enumerate(cfg_data["providers"]):
            if isinstance(item, dict):
                raw_entries.append((item, f"provider-{idx}", 2.8 if idx == 0 else 4.0))
    else:
        if str(cfg_data.get("base_url", "") or "").strip():
            raw_entries.append((cfg_data, "primary", 2.8))

    if isinstance(cfg_data.get("fallback_providers"), list):
        for idx, item in enumerate(cfg_data["fallback_providers"]):
            if isinstance(item, dict):
                raw_entries.append((item, f"fallback-{idx}", 4.0))

    # Collect disabled provider IDs across ALL lists so status matches runtime `normalize_providers`
    all_for_disabled: list[dict[str, Any]] = [e for e, _, _ in raw_entries]
    if str(cfg_data.get("base_url", "") or "").strip():
        all_for_disabled.append(cfg_data)
    for entry in all_for_disabled:
        base_url = str(entry.get("base_url", "") or "").strip()
        if base_url and entry.get("enabled") is False:
            model = str(entry.get("model", "") or "deepseek-flash").strip() or "deepseek-flash"
            disabled_ids.add(make_provider_id(base_url, model))

    seen_ids: set[str] = set()
    out: list[dict[str, Any]] = []
    for entry, default_name, default_timeout in raw_entries:
        base_url = str(entry.get("base_url", "") or "").strip()
        if not base_url:
            continue
        model = str(entry.get("model", "") or "deepseek-flash").strip() or "deepseek-flash"
        pid = make_provider_id(base_url, model)
        if pid in seen_ids:
            continue
        seen_ids.add(pid)
        raw_t = entry.get("timeout_seconds", default_timeout)
        timeout_val = (
            float(raw_t)
            if isinstance(raw_t, (int, float)) and not isinstance(raw_t, bool)
            else default_timeout
        )
        if state_corrupt:
            breaker_state = "UNKNOWN"
        else:
            b_entry = breakers.get(pid)
            breaker_state = (
                str(b_entry.get("state", "CLOSED"))
                if isinstance(b_entry, dict)
                else "CLOSED"
            )
        out.append(
            {
                "name": str(entry.get("name", "") or default_name).strip() or default_name,
                "model": model,
                "base_url": _sanitize_url_for_summary(base_url),
                "timeout_seconds": timeout_val,
                "enabled": False if pid in disabled_ids else (entry.get("enabled", True) is not False),
                "has_api_key": bool(str(entry.get("api_key", "") or "").strip()),
                "breaker_state": breaker_state,
            }
        )
    return out


def _is_executable_token(tok: str) -> bool:
    if not tok:
        return False
    if os.path.isabs(tok) or "/" in tok:
        return os.path.isfile(tok) and os.access(tok, os.X_OK)
    return bool(shutil.which(tok))


def _validate_hook_event_registration(
    entry: dict[str, Any], event_name: str, hook_bin_path: Path
) -> tuple[bool, str | None]:
    """Validate that `event_name` matches `run_command`, references `hook_bin_path`, and has a valid interpreter."""
    groups = entry.get(event_name)
    if not isinstance(groups, list) or len(groups) == 0:
        return False, None

    expected_bin = os.path.abspath(str(hook_bin_path))
    saw_matching_group = False
    last_error: str | None = None

    for grp in groups:
        if not isinstance(grp, dict):
            continue
        matcher = grp.get("matcher", "")
        matcher_s = str(matcher).strip() if matcher is not None else ""
        if matcher_s not in ("", "*", "run_command") and "run_command" not in matcher_s:
            continue
        saw_matching_group = True
        hooks_list = grp.get("hooks")
        if not isinstance(hooks_list, list):
            continue
        for h in hooks_list:
            if not isinstance(h, dict):
                continue
            cmd = h.get("command")
            if not isinstance(cmd, str) or not cmd.strip():
                continue
            try:
                toks = shlex.split(cmd)
            except ValueError as exc:
                last_error = f"{event_name} hook command failed to parse: {exc}"
                continue
            idx = 0
            if idx < len(toks) and os.path.basename(toks[idx]) == "env":
                idx += 1
                while idx < len(toks) and ("=" in toks[idx] or toks[idx].startswith("-")):
                    idx += 1
            if idx >= len(toks):
                last_error = f"{event_name} hook command missing executable"
                continue
            py_tok = toks[idx]
            rest_toks = toks[idx + 1 :]
            refs_hook = any(
                os.path.abspath(os.path.expanduser(t)) == expected_bin
                for t in rest_toks
                if not t.startswith("-")
            )
            if not refs_hook:
                last_error = f"{event_name} hook command does not reference {hook_bin_path}"
                continue
            if not _is_executable_token(py_tok):
                last_error = f"{event_name} hook interpreter not executable: {py_tok}"
                continue
            return True, None

    if not saw_matching_group:
        return False, f"{event_name} has no matcher covering run_command"
    return False, last_error or f"{event_name} missing valid command hook for {hook_bin_path}"


def agy_auto_status(
    *,
    home: Path,
    local_dir: Path,
    hook_src_path: Path | None = None,
) -> dict[str, Any]:
    """Read-only status inspection for Antigravity Auto Mode without leaking any secrets."""
    paths = default_paths_for_home(home, local_dir)
    effective_src = hook_src_path if hook_src_path is not None else paths["hook_src_path"]
    settings_path = paths["settings_path"]
    hooks_json_path = paths["hooks_json_path"]
    hook_bin_path = paths["hook_bin_path"]
    cfg_path = paths["classifier_config_path"]
    state_path = paths["state_path"]

    issues: list[str] = []

    source_sha = ""
    if effective_src.is_file():
        source_sha = _sha256_bytes(effective_src.read_bytes())
    else:
        issues.append(f"Hook source missing: {effective_src}")

    hook_sha = ""
    if hook_bin_path.is_file():
        hook_sha = _sha256_bytes(hook_bin_path.read_bytes())
    else:
        issues.append(f"Installed hook missing: {hook_bin_path}")

    hook_up_to_date = bool(source_sha and hook_sha and source_sha == hook_sha)
    if hook_sha and source_sha and not hook_up_to_date:
        issues.append("Installed classifier_hook.py differs from source (run 'agentctl agy-auto apply')")

    registered_events: list[str] = []
    hook_enabled = False
    if hooks_json_path.is_file():
        try:
            hooks_obj = json.loads(hooks_json_path.read_text(encoding="utf-8"))
            entry = hooks_obj.get("agy-3layer-classifier") if isinstance(hooks_obj, dict) else None
            if isinstance(entry, dict):
                hook_enabled = entry.get("enabled") is True
                for ev in ("PreToolUse", "PostToolUse"):
                    ev_ok, ev_err = _validate_hook_event_registration(entry, ev, hook_bin_path)
                    if ev_ok:
                        registered_events.append(ev)
                    elif ev_err:
                        issues.append(ev_err)
        except Exception as exc:
            issues.append(f"Failed to parse {hooks_json_path}: {exc}")
    else:
        issues.append(f"Missing {hooks_json_path}")

    settings_ask_count = -1
    if settings_path.is_file():
        try:
            settings_obj = json.loads(settings_path.read_text(encoding="utf-8"))
            perms = settings_obj.get("permissions") if isinstance(settings_obj, dict) else None
            ask_list = perms.get("ask") if isinstance(perms, dict) else []
            settings_ask_count = len(ask_list) if isinstance(ask_list, list) else 0
            if settings_ask_count > 0:
                issues.append(
                    f"settings.json has {settings_ask_count} static permissions.ask rule(s) (run 'agentctl agy-auto apply')"
                )
        except Exception as exc:
            issues.append(f"Failed to parse {settings_path}: {exc}")
    else:
        issues.append(f"Missing {settings_path}")

    breakers: dict[str, Any] = {}
    state_corrupt = False
    if state_path.is_file():
        try:
            raw_st = state_path.read_text(encoding="utf-8")
            if raw_st.strip():
                st_obj = json.loads(raw_st)
                if isinstance(st_obj, dict) and isinstance(st_obj.get("breakers"), dict):
                    breakers = st_obj["breakers"]
                else:
                    state_corrupt = True
                    issues.append(f"Invalid classifier state structure: {state_path}")
        except Exception:
            state_corrupt = True
            issues.append(f"Corrupt classifier state file: {state_path}")

    providers: list[dict[str, Any]] = []
    config_exists = cfg_path.is_file()
    config_enabled = False
    if config_exists:
        try:
            cfg_obj = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(cfg_obj, dict):
                config_enabled = cfg_obj.get("enabled", True) is not False
                providers = _collect_status_providers(cfg_obj, breakers, state_corrupt)
            else:
                issues.append(f"Invalid classifier config JSON root: {cfg_path}")
        except Exception as exc:
            issues.append(f"Failed to parse {cfg_path}: {exc}")

    installed = bool(hook_bin_path.is_file() and hook_enabled and "PreToolUse" in registered_events)
    if installed and "PostToolUse" not in registered_events:
        issues.append("hooks.json missing valid PostToolUse registration (run 'agentctl agy-auto apply')")

    ok = bool(
        installed
        and hook_up_to_date
        and settings_ask_count == 0
        and "PreToolUse" in registered_events
        and "PostToolUse" in registered_events
        and not state_corrupt
        and len(issues) == 0
    )

    return {
        "ok": ok,
        "installed": installed,
        "hook_up_to_date": hook_up_to_date,
        "hook_sha256_short": hook_sha[:12],
        "source_sha256_short": source_sha[:12],
        "settings_ask_count": settings_ask_count,
        "registered_events": registered_events,
        "config_exists": config_exists,
        "config_enabled": config_enabled,
        "providers": providers,
        "issues": issues,
    }
