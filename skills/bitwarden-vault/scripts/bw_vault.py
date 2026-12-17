#!/usr/bin/env python3
"""Safe Bitwarden CLI wrapper for coding agents (replaces 59-tool Bitwarden MCP)."""

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time


def find_bw() -> str:
    local_bw = os.path.expanduser("~/.local/bin/bw")
    if os.path.isfile(local_bw) and os.access(local_bw, os.X_OK):
        return local_bw
    found = shutil.which("bw")
    if found:
        return found
    sys.exit("[bw_vault] Error: 'bw' CLI not found in ~/.local/bin/bw or PATH.")


def load_session() -> str | None:
    if os.environ.get("BW_SESSION"):
        return os.environ["BW_SESSION"].strip()
    uid = os.getuid()
    for p in ("~/.config/agent-secrets/bw.session", "~/.config/bitwarden-mcp/session"):
        ep = os.path.expanduser(p)
        if os.path.isfile(ep) and not os.path.islink(ep):
            st = os.lstat(ep)
            if st.st_uid != uid or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
                sys.exit(f"[bw_vault] Refusing session file {ep} with unsafe permissions {oct(stat.S_IMODE(st.st_mode))}; chmod 600 first.")
            with open(ep, "r", encoding="utf-8") as f:
                val = f.read().strip()
            if val:
                return val
    return None


def mask_value(val: str) -> str:
    if not val:
        return ""
    if len(val) <= 8:
        return "***"
    return f"{val[:3]}***({len(val)} chars)***{val[-2:]}"


def run_bw(args: list[str]) -> str:
    bw = find_bw()
    env = dict(os.environ)
    sess = load_session()
    if sess:
        env["BW_SESSION"] = sess
    try:
        res = subprocess.run([bw, *args, "--nointeraction"], capture_output=True, text=True, env=env, timeout=20)
    except subprocess.TimeoutExpired:
        sys.exit(f"[bw_vault] bw {' '.join(args[:2])} timed out after 20s.")
    if res.returncode != 0:
        err_line = (res.stderr or res.stdout).strip().splitlines()[0] if (res.stderr or res.stdout).strip() else "unknown error"
        if sess and sess in err_line:
            err_line = err_line.replace(sess, "***")
        sys.exit(f"[bw_vault] bw {' '.join(args[:2])} failed (rc={res.returncode}): {err_line[:200]}")
    return res.stdout


def write_secret_0600(target: str, content: str) -> None:
    expanded = os.path.expanduser(target)
    if os.path.islink(expanded):
        sys.exit(f"[bw_vault] Refusing to write secret through symlink: {expanded}")
    abs_target = os.path.abspath(expanded)
    if os.path.islink(abs_target):
        sys.exit(f"[bw_vault] Refusing to write secret through symlink: {abs_target}")
    parent = os.path.dirname(abs_target)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp_path = os.path.join(parent, f".{os.path.basename(abs_target)}.tmp-{os.getpid()}-{time.time_ns()}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp_path, flags, 0o600)
    data = content.encode("utf-8")
    try:
        os.fchmod(fd, 0o600)
        mv = memoryview(data)
        written = 0
        while written < len(mv):
            n = os.write(fd, mv[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp_path, abs_target)


def main() -> None:
    ap = argparse.ArgumentParser(description="Safe Bitwarden CLI helper for agents")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Check Bitwarden vault status")

    p_search = sub.add_parser("search", help="Search items without exposing passwords")
    p_search.add_argument("query")
    p_search.add_argument("--limit", type=int, default=20)

    p_get = sub.add_parser("get", help="Get a field from an item by ID")
    p_get.add_argument("item_id")
    p_get.add_argument("--field", choices=["username", "password", "uri", "notes", "totp"], default="username")
    p_get.add_argument("--write-file", help="Write secret directly to a 0600 file instead of stdout")
    p_get.add_argument("--env-var", help="Format written file as KEY=VALUE")
    p_get.add_argument("--raw", action="store_true", help="Print unmasked value to stdout (use only when explicitly needed)")

    args = ap.parse_args()

    if args.cmd == "status":
        raw = json.loads(run_bw(["status"]))
        print(json.dumps({"status": raw.get("status"), "serverUrl": raw.get("serverUrl"), "lastSync": raw.get("lastSync")}, indent=2))
        return

    if args.cmd == "search":
        if args.limit < 1 or args.limit > 200:
            sys.exit("[bw_vault] --limit must be between 1 and 200.")
        items = json.loads(run_bw(["list", "items", "--search", args.query]))
        out = []
        for it in items[: args.limit]:
            login = it.get("login") or {}
            uris = [u.get("uri") for u in (login.get("uris") or []) if u.get("uri")]
            out.append({
                "id": it.get("id"),
                "name": it.get("name"),
                "username": login.get("username"),
                "uris": uris[:3],
                "hasPassword": bool(login.get("password")),
            })
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return

    if args.cmd == "get":
        if args.field == "totp":
            val = run_bw(["get", "totp", args.item_id]).strip()
        else:
            item = json.loads(run_bw(["get", "item", args.item_id]))
            login = item.get("login") or {}
            if args.field == "username":
                val = login.get("username") or ""
            elif args.field == "password":
                val = login.get("password") or ""
            elif args.field == "uri":
                uris = login.get("uris") or []
                val = uris[0].get("uri", "") if uris else ""
            else:
                val = item.get("notes") or ""

        if args.write_file:
            if not val:
                sys.exit(f"[bw_vault] Field '{args.field}' is empty; refusing to overwrite {args.write_file}.")
            if args.env_var:
                if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", args.env_var):
                    sys.exit(f"[bw_vault] Invalid environment variable name: {args.env_var}")
                if "\n" in val or "\r" in val:
                    sys.exit("[bw_vault] Multiline value cannot be formatted as single-line KEY=VALUE.")
            payload = f"{args.env_var}={val}\n" if args.env_var else f"{val}\n"
            write_secret_0600(args.write_file, payload)
            print(f"[bw_vault] Wrote {args.field} ({len(val)} chars) to {args.write_file} with mode 0600.")
            return

        if args.field in ("password", "notes", "totp") and not args.raw:
            print(mask_value(val))
        else:
            print(val)


if __name__ == "__main__":
    main()
