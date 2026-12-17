#!/usr/bin/env python3
"""On-demand Notion REST & mcporter bridge skill (avoids permanent 62-tool Notion MCP overhead)."""

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

NOTION_API = "https://api.notion.com/v1"
NOTION_VERSION = "2022-06-28"
NOTION_MCP_URL = "https://mcp.notion.com/mcp"


def load_notion_token() -> str | None:
    if os.environ.get("NOTION_TOKEN"):
        return os.environ["NOTION_TOKEN"].strip()
    env_file = os.path.expanduser("~/.config/agent-secrets/notion.env")
    if os.path.isfile(env_file) and not os.path.islink(env_file):
        with open(env_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line.startswith("NOTION_TOKEN="):
                    return line.split("=", 1)[1].strip().strip("'\"")
    return None


def notion_req(method: str, path: str, body: dict | None = None) -> dict:
    tok = load_notion_token()
    if not tok:
        sys.exit("[notion_cli] NOTION_TOKEN not set in ~/.config/agent-secrets/notion.env; use 'mcp-call' via mcporter or configure NOTION_TOKEN.")
    req = urllib.request.Request(
        f"{NOTION_API}{path}",
        data=json.dumps(body).encode("utf-8") if body is not None else None,
        headers={
            "Authorization": f"Bearer {tok}",
            "Notion-Version": NOTION_VERSION,
            "Content-Type": "application/json",
        },
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        sys.exit(f"[notion_cli] HTTP {e.code} on {path}")
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        sys.exit(f"[notion_cli] Request failed on {path}: {type(e).__name__}")


def run_mcporter(tool_name: str, kv: list[str]) -> int:
    nvm_bins = sorted(
        glob.glob(os.path.expanduser("~/.nvm/versions/node/v*/bin")),
        key=lambda p: tuple(int(x) if x.isdigit() else 0 for x in os.path.basename(os.path.dirname(p)).lstrip("v").split(".")),
        reverse=True,
    )
    env = dict(os.environ)
    if nvm_bins:
        env["PATH"] = nvm_bins[0] + ":" + env.get("PATH", "")
    mcporter = shutil.which("mcporter", path=env.get("PATH"))
    if not mcporter:
        sys.exit("[notion_cli] mcporter not found in PATH or ~/.nvm.")
    return subprocess.run([mcporter, "call", f"{NOTION_MCP_URL}.{tool_name}", *kv], env=env, text=True).returncode


def main() -> None:
    ap = argparse.ArgumentParser(description="On-demand Notion CLI & mcporter bridge")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_s = sub.add_parser("search", help="Search Notion via REST API")
    p_s.add_argument("query")
    p_s.add_argument("--limit", type=int, default=10)

    p_p = sub.add_parser("page", help="Fetch Notion page metadata and top-level blocks via REST API")
    p_p.add_argument("page_id")

    p_m = sub.add_parser("mcp-call", help="Invoke Notion hosted MCP one-shot via mcporter")
    p_m.add_argument("tool_name", help="Tool name such as notion-search or notion-fetch")
    p_m.add_argument("kv", nargs="*", help="key=value tool arguments")

    args = ap.parse_args()

    if args.cmd == "search":
        if not (1 <= args.limit <= 100):
            sys.exit("[notion_cli] --limit must be between 1 and 100.")
        res = notion_req("POST", "/search", {"query": args.query, "page_size": args.limit})
        print(json.dumps(res, ensure_ascii=False, indent=2))
    elif args.cmd == "page":
        import re
        pid = args.page_id.replace("-", "").strip()
        if not re.match(r"^[0-9a-fA-F]{32}$", pid):
            sys.exit("[notion_cli] Invalid Notion page_id (expected 32-hex UUID).")
        meta = notion_req("GET", f"/pages/{pid}")
        all_blocks = []
        cursor = None
        for _ in range(10):
            q = f"/blocks/{pid}/children?page_size=100" + (f"&start_cursor={cursor}" if cursor else "")
            page_b = notion_req("GET", q)
            all_blocks.extend(page_b.get("results", []))
            if not page_b.get("has_more") or not page_b.get("next_cursor"):
                break
            cursor = page_b["next_cursor"]
        print(json.dumps({"page": meta, "blocks": all_blocks}, ensure_ascii=False, indent=2))
    else:
        sys.exit(run_mcporter(args.tool_name, args.kv))


if __name__ == "__main__":
    main()
