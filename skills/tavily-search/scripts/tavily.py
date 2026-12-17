#!/usr/bin/env python3
"""Stateless Tavily REST CLI skill (replaces Tavily HTTP MCP and removes API keys from MCP config URLs)."""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

API_BASE = "https://api.tavily.com"


def load_api_key() -> str | None:
    if os.environ.get("TAVILY_API_KEY"):
        return os.environ["TAVILY_API_KEY"].strip()
    env_file = os.path.expanduser("~/.config/agent-secrets/tavily.env")
    if os.path.isfile(env_file) and not os.path.islink(env_file):
        with open(env_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("TAVILY_API_KEY="):
                    return line.split("=", 1)[1].strip().strip("'\"")
    return None


def post_json(endpoint: str, payload: dict) -> dict:
    key = load_api_key()
    if not key:
        sys.exit("[tavily] TAVILY_API_KEY not found in ~/.config/agent-secrets/tavily.env; set it or use `mcp-call` via mcporter.")
    req = urllib.request.Request(
        f"{API_BASE}{endpoint}",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {key}",
            "User-Agent": "agent-kit-tavily/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        sys.exit(f"[tavily] HTTP {e.code} on {endpoint}")
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        sys.exit(f"[tavily] Request failed on {endpoint}: {type(e).__name__}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Tavily REST CLI for coding agents")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_s = sub.add_parser("search", help="Run Tavily web search")
    p_s.add_argument("query")
    p_s.add_argument("--max-results", type=int, default=5)
    p_s.add_argument("--depth", choices=["basic", "advanced"], default="basic")
    p_s.add_argument("--topic", choices=["general", "news"], default="general")
    p_s.add_argument("--include-answer", action=argparse.BooleanOptionalAction, default=True)
    p_s.add_argument("--raw-content", action="store_true")

    p_e = sub.add_parser("extract", help="Extract content from URLs")
    p_e.add_argument("urls", nargs="+")

    p_m = sub.add_parser("map", help="Discover URLs under a base URL")
    p_m.add_argument("url")
    p_m.add_argument("--max-depth", type=int, default=1)
    p_m.add_argument("--limit", type=int, default=30)

    p_mcp = sub.add_parser("mcp-call", help="Invoke hosted Tavily OAuth MCP one-shot via mcporter")
    p_mcp.add_argument("tool_name", help="Tool such as tavily_search or tavily_extract")
    p_mcp.add_argument("kv", nargs="*", help="key=value arguments")

    args = ap.parse_args()

    if args.cmd == "mcp-call":
        import glob, shutil, subprocess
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
            sys.exit("[tavily] mcporter not found in PATH or ~/.nvm.")
        sys.exit(subprocess.run([mcporter, "call", f"https://mcp.tavily.com/mcp.{args.tool_name}", *args.kv], env=env, text=True).returncode)

    if args.cmd == "search":
        if not (1 <= args.max_results <= 20):
            sys.exit("[tavily] --max-results must be between 1 and 20.")
        res = post_json("/search", {
            "query": args.query,
            "max_results": args.max_results,
            "search_depth": args.depth,
            "topic": args.topic,
            "include_answer": args.include_answer,
            "include_raw_content": args.raw_content,
        })
    elif args.cmd == "extract":
        res = post_json("/extract", {"urls": args.urls})
    else:
        res = post_json("/map", {"url": args.url, "max_depth": args.max_depth, "limit": args.limit})

    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
