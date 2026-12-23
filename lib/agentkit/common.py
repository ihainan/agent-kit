"""Shared utilities: atomic writes, file locks, secret masking, JSONC parsing, and host config loading."""

from __future__ import annotations

import contextlib
import fcntl
import glob
import hashlib
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Iterator

_CN_CRED_METRIC_SUFFIX = (
    r"(?:数|数量|桶|限额|消耗|上限|预算|配额|额度|总额|余量|余额|阈值|计数|统计|单价|价格|倍率|权重|"
    r"路径|文件|目录|模块|策略|校验|管理|类型|格式|长度|规则|要求|强度|过期|有效期|超时|次数|窗口|"
    r"列表|名称|字段|参数|说明|配置|状态|版本|编号|端口|为空|不为空)"
)
_CN_CRED_VAL_CHAR = r"[^\s,，。;；'\"`)\]\u4e00-\u9fff\u3000-\u303f\uff00-\uffef]"
_CN_CRED_SEP_VAL_CHAR = r"[^\s,，。;；'\"`)\]]"

SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?<![A-Za-z0-9])(sk-ant-[A-Za-z0-9_-]{8})[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])"), r"\1***"),
    (re.compile(r"(?<![A-Za-z0-9])(sk-[A-Za-z0-9_-]{6})[A-Za-z0-9_-]{12,}(?![A-Za-z0-9_-])"), r"\1***"),
    (re.compile(r"(?<![A-Za-z0-9])(tvly-[A-Za-z0-9_-]{5})[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"), r"\1***"),
    (re.compile(r"(?<![A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{5})[A-Za-z0-9]{12,}(?![A-Za-z0-9_-])"), r"\1***"),
    (re.compile(r"(?<![A-Za-z0-9])(github_pat_[A-Za-z0-9_]{6})[A-Za-z0-9_]{14,}(?![A-Za-z0-9_-])"), r"\1***"),
    (re.compile(r"(?<![A-Za-z0-9])(ntn_[A-Za-z0-9]{5})[A-Za-z0-9]{10,}(?![A-Za-z0-9_-])"), r"\1***"),
    (re.compile(r"(?<![A-Za-z0-9])(secret_[A-Za-z0-9]{5})[A-Za-z0-9]{10,}(?![A-Za-z0-9_-])"), r"\1***"),
    (re.compile(r"(?<![A-Za-z0-9])(zgp_[A-Za-z0-9_-]{5})[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"), r"\1***"),
    (re.compile(r"(?<![A-Za-z0-9])(LTAI[A-Za-z0-9]{4})[A-Za-z0-9]{8,}(?![A-Za-z0-9_-])"), r"\1***"),
    (re.compile(r"(?<![A-Za-z0-9])(AKID[A-Za-z0-9]{4})[A-Za-z0-9]{10,}(?![A-Za-z0-9_-])"), r"\1***"),
    (re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}(?![A-Za-z0-9_-])"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/-]{12,}"), r"\1***"),
    (re.compile(r'(?i)("(?:[A-Za-z0-9_-]{0,48}?(?:api[_-]?key|token|secret|password|passwd|cookie|authorization|credential|private[_-]?key))"\s*:\s*")([^"\r\n]{6,})(")'), r"\1***\3"),
    (re.compile(r"(?i)(?<![A-Za-z0-9_-])((?:[A-Za-z0-9_-]{0,48}?(?:api[_-]?key|token|secret|password|passwd|cookie|credential|private[_-]?key))\s*[:=]\s*['\"]?)([^\s'\"&;,]{8,})"), r"\1***"),
    (
        re.compile(
            r"((?:密码|口令|令牌|密钥|秘钥)(?!\s*"
            + _CN_CRED_METRIC_SUFFIX
            + r")(?:(?!"
            + _CN_CRED_METRIC_SUFFIX
            + r")[\u4e00-\u9fff \t]){0,8}?(?:[:：=]|是|为)\s*)"
            r"(?!(?i:true|false|null|none)\b)(?!(?:~|\.\.?)/|/)(?![(\[])(?!(?i:https?|ftp|ssh|file)://)(?!--[a-z])"
            r"(?=" + _CN_CRED_SEP_VAL_CHAR + r"*[A-Za-z0-9])"
            + _CN_CRED_SEP_VAL_CHAR
            + r"{3,512}"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"((?:密码|口令|令牌|密钥|秘钥)[ \t]+)"
            r"(?!(?i:true|false|null|none|is|are|and|or|for|in|on|to|of|with|by)\b)"
            r"(?!(?:~|\.\.?)/|/)(?![(\[])(?!(?i:https?|ftp|ssh|file)://)(?!--[a-z])"
            r"(?=" + _CN_CRED_VAL_CHAR + r"*[A-Za-z0-9])"
            + _CN_CRED_VAL_CHAR
            + r"{4,512}"
        ),
        r"\1***",
    ),
    (re.compile(r"((?:认证|登录)[^。\r\n]{0,16}?[,，:：]\s*[A-Za-z0-9_.@-]{3,32}\s*[,，/]\s*)(?=[A-Za-z0-9!@#$%^&*_+=.-]*[A-Za-z])(?=[A-Za-z0-9!@#$%^&*_+=.-]*\d)[A-Za-z0-9!@#$%^&*_+=.-]{8,48}"), r"\1***"),
]


def mask_secrets(text: str) -> str:
    out = text
    for pat, repl in SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def strip_jsonc_comments(raw: str) -> str:
    """Strip // and /* */ comments and trailing commas outside string literals."""
    no_comments: list[str] = []
    i, n = 0, len(raw)
    in_str = False
    esc = False
    while i < n:
        ch = raw[i]
        if in_str:
            no_comments.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
        else:
            if ch == '"':
                in_str = True
                no_comments.append(ch)
                i += 1
            elif ch == "/" and i + 1 < n and raw[i + 1] == "/":
                i += 2
                while i < n and raw[i] not in "\r\n":
                    i += 1
            elif ch == "/" and i + 1 < n and raw[i + 1] == "*":
                i += 2
                while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                    i += 1
                i += 2
            else:
                no_comments.append(ch)
                i += 1

    s = "".join(no_comments)
    out: list[str] = []
    i, m = 0, len(s)
    in_str = False
    esc = False
    while i < m:
        ch = s[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
        else:
            if ch == '"':
                in_str = True
                out.append(ch)
                i += 1
            elif ch == ",":
                j = i + 1
                while j < m and s[j] in " \t\r\n":
                    j += 1
                if j < m and s[j] in "}]":
                    i += 1  # skip trailing comma outside string
                else:
                    out.append(ch)
                    i += 1
            else:
                out.append(ch)
                i += 1
    return "".join(out)


@contextlib.contextmanager
def file_lock(lock_path: Path) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def backup_file(src: Path, backup_dir: Path | None) -> Path | None:
    if backup_dir is None or not src.exists() or src.is_symlink():
        return None
    backup_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    safe_name = src.name.lstrip(".") or "file"
    digest = hashlib.sha1(str(src).encode("utf-8")).hexdigest()[:6]
    dst = backup_dir / f"{safe_name}.{digest}.{ts}.bak"
    shutil.copy2(src, dst)
    os.chmod(dst, 0o600)
    return dst


def _write_all(fd: int, data: bytes) -> None:
    mv = memoryview(data)
    written = 0
    while written < len(mv):
        n = os.write(fd, mv[written:])
        if n <= 0:
            raise OSError("Short write returned 0 bytes")
        written += n


def atomic_write_text(
    target: Path,
    content: str,
    *,
    default_mode: int = 0o644,
    preserve_mode: bool = True,
    forbid_symlink: bool = False,
    backup_dir: Path | None = None,
    dry_run: bool = False,
) -> bool:
    """Atomically write UTF-8 text if content changed. Returns True if modified."""
    mode = default_mode
    if target.is_symlink():
        if forbid_symlink:
            raise RuntimeError(f"Refusing to write through symlink: {target}")
        if not dry_run:
            target.unlink()
    elif target.exists():
        cur_mode = stat.S_IMODE(target.lstat().st_mode)
        if preserve_mode:
            mode = cur_mode
        try:
            existing = target.read_text(encoding="utf-8")
            if existing == content:
                if not preserve_mode and cur_mode != default_mode and not dry_run:
                    os.chmod(target, default_mode)
                    return True
                return False
        except UnicodeDecodeError:
            pass

    if dry_run:
        return True

    backup_file(target, backup_dir)
    target.parent.mkdir(parents=True, exist_ok=True)
    data = content.encode("utf-8")

    if forbid_symlink:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        tmp_path = target.parent / f".{target.name}.tmp-{os.getpid()}-{time.time_ns()}"
        fd = os.open(str(tmp_path), flags, mode)
        try:
            os.fchmod(fd, mode)
            _write_all(fd, data)
            os.fsync(fd)
        except Exception:
            os.close(fd)
            with contextlib.suppress(OSError):
                tmp_path.unlink()
            raise
        os.close(fd)
        os.replace(tmp_path, target)
    else:
        fd, tmp_str = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
        try:
            os.fchmod(fd, mode)
            _write_all(fd, data)
            os.fsync(fd)
        except Exception:
            os.close(fd)
            with contextlib.suppress(OSError):
                os.unlink(tmp_str)
            raise
        os.close(fd)
        os.replace(tmp_str, target)
    return True


def expand_home_vars(val: Any, home: Path) -> Any:
    if isinstance(val, str):
        out = val.replace("$HOME", str(home)).replace("${HOME}", str(home))
        if out == "~":
            return str(home)
        if out.startswith("~/"):
            return str(home / out[2:])
        return out
    if isinstance(val, list):
        return [expand_home_vars(x, home) for x in val]
    if isinstance(val, dict):
        return {k: expand_home_vars(v, home) for k, v in val.items()}
    return val


def load_host_profile(kit_root: Path, home: Path, role: str | None, local_dir: Path) -> dict[str, Any]:
    cfg: dict[str, Any] = {}
    defaults_file = kit_root / "hosts" / "defaults.json"
    if defaults_file.is_file():
        cfg.update(json.loads(defaults_file.read_text(encoding="utf-8")))

    local_host_file = local_dir / "host.json"
    local_override: dict[str, Any] = {}
    if local_host_file.is_file():
        local_override = json.loads(local_host_file.read_text(encoding="utf-8"))

    effective_role = role or local_override.get("role")
    if not effective_role:
        effective_role = "macos" if os.uname().sysname.lower() == "darwin" else cfg.get("role", "dev-primary")

    role_file = kit_root / "hosts" / "roles" / f"{effective_role}.json"
    if not role_file.is_file():
        raise ValueError(f"Unknown host role '{effective_role}' (missing {role_file})")
    cfg.update(json.loads(role_file.read_text(encoding="utf-8")))

    hostname = socket.gethostname().split(".")[0]
    node_file = kit_root / "hosts" / "nodes" / f"{hostname}.json"
    if node_file.is_file():
        cfg.update(json.loads(node_file.read_text(encoding="utf-8")))

    if local_override:
        extra_bins = local_override.get("extra_required_bins", [])
        merged = dict(cfg)
        merged.update(local_override)
        if extra_bins:
            bins = list(dict.fromkeys([*cfg.get("required_bins", []), *extra_bins]))
            merged["required_bins"] = bins
        cfg = merged

    cfg["role"] = effective_role
    return expand_home_vars(cfg, home)


def compute_preferred_path(home: Path) -> str:
    """Build deterministic non-interactive PATH independent of caller's transient shell/.venv PATH."""
    candidates: list[str] = [str(home / ".local" / "bin")]
    nvm_glob = sorted(glob.glob(str(home / ".nvm" / "versions" / "node" / "v*" / "bin")))
    if nvm_glob:
        def ver_key(p: str) -> tuple[int, ...]:
            v = Path(p).parent.name.lstrip("v")
            return tuple(int(x) if x.isdigit() else 0 for x in v.split("."))
        nvm_sorted = sorted(nvm_glob, key=ver_key, reverse=True)
        candidates.append(nvm_sorted[0])
    extra_dirs = (
        str(home / ".cargo" / "bin"),
        str(home / "go" / "bin"),
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/go/bin",
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    )
    for std_p in extra_dirs:
        if os.path.isdir(std_p):
            candidates.append(std_p)
    seen: list[str] = []
    for p in candidates:
        if p not in seen:
            seen.append(p)
    return ":".join(seen)


def compute_no_proxy(profile: dict[str, Any]) -> str:
    parts = [x.strip() for x in (profile.get("no_proxy_base", "") + "," + profile.get("no_proxy_extra", "")).split(",") if x.strip()]
    return ",".join(dict.fromkeys(parts))


def detect_running_claude_pids() -> list[int]:
    """Return PIDs of active 'claude' CLI processes owned by current UID."""
    uid = os.getuid()
    my_pid = os.getpid()
    pids: list[int] = []
    if os.path.isdir("/proc"):
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid == my_pid:
                continue
            try:
                st = os.stat(f"/proc/{pid}")
                if st.st_uid != uid:
                    continue
                comm = Path(f"/proc/{pid}/comm").read_text(encoding="utf-8", errors="ignore").strip()
                if comm == "claude":
                    pids.append(pid)
            except OSError:
                continue
        return pids
    try:
        res = subprocess.run(["ps", "-u", str(uid), "-o", "pid=,comm="], capture_output=True, text=True, timeout=3)
        for line in res.stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2 and parts[0].isdigit():
                pid = int(parts[0])
                name = os.path.basename(parts[1].strip())
                if pid != my_pid and name == "claude":
                    pids.append(pid)
    except Exception:
        pass
    return pids


def detect_opencode_major(override: int | None = None) -> int:
    if override in (1, 2):
        return override
    oc = shutil.which("opencode")
    if not oc:
        nvm_hits = sorted(glob.glob(os.path.expanduser("~/.nvm/versions/node/v*/bin/opencode")), reverse=True)
        if nvm_hits:
            oc = nvm_hits[0]
    if oc:
        try:
            res = subprocess.run([oc, "--version"], capture_output=True, text=True, timeout=3)
            m = re.search(r"\b(\d+)\.\d+", res.stdout + " " + res.stderr)
            if m:
                return 2 if int(m.group(1)) >= 2 else 1
        except Exception:
            pass
    return 1
