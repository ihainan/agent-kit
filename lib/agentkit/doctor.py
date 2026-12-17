"""Six role-aware environment doctor checks and repository privacy leak audit."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

from .common import compute_no_proxy, load_host_profile, SECRET_PATTERNS
from .sync_mcp import RULE_TARGETS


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

    # 1. Rule & skill size budgets
    rule_errors: list[str] = []
    rule_warns: list[str] = []
    total_rule_bytes = 0
    for agent in profile.get("agents", list(RULE_TARGETS.keys())):
        rel = RULE_TARGETS.get(agent)
        if not rel:
            continue
        p = home / rel
        if not p.is_file():
            rule_warns.append(f"Missing {p} (run agentctl sync)")
            continue
        txt = expand_agy_includes(p.read_text(encoding="utf-8"), p.parent)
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

    # 2. Repo dual-rule symlink consistency
    ws_dirs = [Path(d) for d in (profile.get("workspace_dirs") or []) if Path(d).is_dir()]
    dual_issues: list[str] = []
    checked_repos = 0
    for ws in ws_dirs:
        candidates = [ws, *[c for c in sorted(ws.iterdir()) if c.is_dir() and (c / ".git").exists()]]
        for repo in candidates:
            cm = repo / "CLAUDE.md"
            am = repo / "AGENTS.md"
            if am.is_symlink() and not am.exists():
                dual_issues.append(f"Broken symlink: {am}")
            elif cm.is_file() and am.is_file() and not am.is_symlink() and not cm.is_symlink():
                checked_repos += 1
                if cm.read_bytes() != am.read_bytes():
                    dual_issues.append(f"{repo.name}: distinct non-symlink AGENTS.md & CLAUDE.md")
            elif cm.exists() or am.exists():
                checked_repos += 1
    if dual_issues:
        record("repo_rule_consistency", "warn", f"{len(dual_issues)} repo(s) have diverged rules (first 3: {', '.join(dual_issues[:3])})")
    else:
        record("repo_rule_consistency", "ok", f"Checked {checked_repos} workspace/repo root(s), 0 broken rule symlinks")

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
    if perm_issues:
        record("credential_permissions", "fail", "; ".join(perm_issues))
    else:
        record("credential_permissions", "ok", f"{sec_dir} satisfies 0700/0600 ownership & no-symlink policy")

    ok = all(c["status"] != "fail" for c in checks)
    return {"ok": ok, "role": effective_role, "checks": checks}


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
