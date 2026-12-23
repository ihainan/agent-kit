"""Unit and integration tests for agent-kit (sync, MCP multi-format & toggle isolation, doctor, 6-agent handoff, align-repo, memory link, privacy-check)."""

from __future__ import annotations

import json
import os
import plistlib
import sqlite3
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
import urllib.parse
import zlib
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KIT_ROOT / "lib"))

from agentkit.autosync import (  # noqa: E402
    LAUNCHD_LABEL,
    auto_sync_status,
    disable_auto_sync,
    enable_auto_sync,
    git_hooks_status,
    install_git_hooks,
    remove_git_hooks,
)
from agentkit.common import mask_secrets, strip_jsonc_comments  # noqa: E402
from agentkit.doctor import run_config_audit, run_doctor, run_privacy_check  # noqa: E402
from agentkit.handoff import generate_handoff  # noqa: E402
from agentkit.history import history_list, history_outline, history_search, history_turn, resolve_handle  # noqa: E402
from agentkit.sync_mcp import align_repo_rules, mcp_status, mcp_toggle, memory_link_entry, purge_auth, sync_all  # noqa: E402


def _zah_rec(seq: int, entry: dict) -> bytes:
    payload = json.dumps(entry, ensure_ascii=False).encode("utf-8")
    crc = f"{zlib.crc32(payload) & 0xFFFFFFFF:08x}".encode("ascii")
    return b'{"v":1,"seq":' + str(seq).encode("ascii") + b',"crc":"' + crc + b'","e":' + payload + b"}\n"


class AgentKitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        self.home.mkdir(parents=True)
        self.local_dir = self.home / ".config" / "agent-kit" / "local"
        self.local_dir.mkdir(parents=True, mode=0o700)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_strip_jsonc_preserves_urls_and_commas_in_strings(self) -> None:
        raw = """{
          // Leading comment
          "url": "https://mcp.notion.com/mcp", /* block */
          "tricky": "keep ,} and ,] inside string",
          "list": [1, 2,],
        }"""
        parsed = json.loads(strip_jsonc_comments(raw))
        self.assertEqual(parsed["url"], "https://mcp.notion.com/mcp")
        self.assertEqual(parsed["tricky"], "keep ,} and ,] inside string")
        self.assertEqual(parsed["list"], [1, 2])

    def test_sync_compiles_all_six_agents_and_preserves_single_cli_toggle(self) -> None:
        # Pre-populate ~/.claude.json with unrelated auth key and retired MCP server
        (self.home / ".claude.json").write_text(
            json.dumps({
                "oauthAccount": {"email": "dev@example.com"},
                "mcpServers": {"retired_old": {"command": "echo"}},
                "projects": {"/work/a": {"mcpServers": {"notion": {"url": "https://mcp.notion.com/mcp"}}}},
            }),
            encoding="utf-8",
        )
        os.chmod(self.home / ".claude.json", 0o600)
        # Pre-seed managed-state with retired_old to test retirement cleanup
        state_dir = self.home / ".config" / "agent-kit"
        state_dir.mkdir(parents=True, exist_ok=True)
        (state_dir / "managed-state.json").write_text(json.dumps({"managed_servers": ["retired_old"]}), encoding="utf-8")

        rep = sync_all(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="dev-primary", opencode_major=1)
        self.assertEqual(rep["role"], "dev-primary")

        # 1. Global rules generated for all 6 agents
        for rel in (".claude/CLAUDE.md", ".gemini/GEMINI.md", ".codex/AGENTS.md", ".config/opencode/AGENTS.md", ".pi/agent/AGENTS.md", ".config/zah/AGENTS.md"):
            self.assertTrue((self.home / rel).is_file(), f"Missing {rel}")

        # 2. Global gitignore has **/.brief/
        gi = (self.home / ".config" / "git" / "ignore").read_text(encoding="utf-8")
        self.assertIn("**/.brief/", gi)

        # 3. Claude preserved oauthAccount, dropped retired_old & disabled project-level notion, enabled playwright
        cl = json.loads((self.home / ".claude.json").read_text(encoding="utf-8"))
        self.assertEqual(cl["oauthAccount"]["email"], "dev@example.com")
        self.assertIn("playwright", cl["mcpServers"])
        self.assertNotIn("retired_old", cl["mcpServers"])
        self.assertNotIn("notion", cl["mcpServers"])
        self.assertNotIn("notion", cl["projects"]["/work/a"]["mcpServers"])

        # 4. Codex TOML valid & contains playwright only
        cx = tomllib.loads((self.home / ".codex" / "config.toml").read_text(encoding="utf-8"))
        self.assertIn("playwright", cx["mcp_servers"])
        self.assertNotIn("notion", cx["mcp_servers"])

        # 5. OpenCode lossless 1.x <-> 2.x migration preserving toggles, extra fields, and unmanaged servers
        oc1 = json.loads((self.home / ".config" / "opencode" / "opencode.json").read_text(encoding="utf-8"))
        self.assertTrue(oc1["mcp"]["playwright"]["enabled"])
        self.assertFalse(oc1["mcp"]["notion"]["enabled"])
        # Inject user custom server + manual toggle + custom field on 1.x, then upgrade to 2.x WITHOUT reset_mcp
        oc1["mcp"]["notion"]["enabled"] = True
        oc1["mcp"]["notion"]["timeout"] = 45000
        oc1["mcp"]["custom_local"] = {"type": "remote", "url": "https://example.com/mcp", "enabled": True}
        (self.home / ".config" / "opencode" / "opencode.json").write_text(json.dumps(oc1), encoding="utf-8")

        sync_all(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="dev-primary", opencode_major=2)
        oc2 = json.loads((self.home / ".config" / "opencode" / "opencode.json").read_text(encoding="utf-8"))
        self.assertFalse(oc2["mcp"]["servers"]["playwright"]["disabled"])
        self.assertFalse(oc2["mcp"]["servers"]["notion"]["disabled"])
        self.assertEqual(oc2["mcp"]["servers"]["notion"]["timeout"], 45000)
        self.assertIn("custom_local", oc2["mcp"]["servers"])
        self.assertFalse(oc2["mcp"]["servers"]["custom_local"]["disabled"])

        # Downgrade back to 1.x and verify custom_local & toggle survive, then reset_mcp back to role defaults on 2.x
        sync_all(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="dev-primary", opencode_major=1)
        oc1_back = json.loads((self.home / ".config" / "opencode" / "opencode.json").read_text(encoding="utf-8"))
        self.assertIn("custom_local", oc1_back["mcp"])
        self.assertTrue(oc1_back["mcp"]["notion"]["enabled"])
        sync_all(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="dev-primary", opencode_major=2, reset_mcp=True)

        # 6. zah only receives enabled servers (no disabled entries!)
        zah_mcp = json.loads((self.home / ".config" / "zah" / "mcp.json").read_text(encoding="utf-8"))
        self.assertIn("playwright", zah_mcp["mcpServers"])
        self.assertNotIn("notion", zah_mcp["mcpServers"])

        # 7. Enabling notion ONLY in AGY does NOT affect other CLIs, and survives subsequent sync!
        mcp_toggle(KIT_ROOT, self.home, self.local_dir, "notion", enable=True, target_agent="agy", opencode_major=2)
        st = mcp_status(KIT_ROOT, self.home, self.local_dir, opencode_major=2)
        self.assertTrue(st["notion"]["agy"])
        self.assertFalse(st["notion"]["claude"])
        self.assertFalse(st["notion"]["codex"])
        self.assertFalse(st["notion"]["zah"])

        sync_all(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="dev-primary", opencode_major=2)
        st_after = mcp_status(KIT_ROOT, self.home, self.local_dir, opencode_major=2)
        self.assertTrue(st_after["notion"]["agy"])
        self.assertFalse(st_after["notion"]["claude"])

    def test_codex_collision_detection_and_adopt(self) -> None:
        cx_dir = self.home / ".codex"
        cx_dir.mkdir(parents=True)
        (cx_dir / "config.toml").write_text(
            'model = "gpt-5"\n\n[mcp_servers.playwright] # inline comment\ncommand = "old"\n\n[[notify.hooks]] # array table\ncmd = "keep-me"\n',
            encoding="utf-8",
        )
        with self.assertRaises(RuntimeError):
            sync_all(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="macos")
        sync_all(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="macos", adopt=True)
        parsed = tomllib.loads((cx_dir / "config.toml").read_text(encoding="utf-8"))
        self.assertEqual(parsed["model"], "gpt-5")
        self.assertEqual(parsed["mcp_servers"]["playwright"]["command"], "npx")
        self.assertEqual(parsed["notify"]["hooks"][0]["cmd"], "keep-me")

    def test_six_agent_handoff_and_secret_masking(self) -> None:
        work = Path(self.tmp.name) / "proj"
        work.mkdir()
        subprocess.run(["git", "init", "-b", "main"], cwd=work, check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=work, check=True)
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=work, check=True)
        (work / "app.py").write_text("print('v1')\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=work, check=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=work, check=True, stdout=subprocess.DEVNULL)
        (work / "app.py").write_text("print('v2')\n", encoding="utf-8")

        fake_tok = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2"

        # 1. Claude real 2.1 JSONL (with api-request-blob noise, tool_use, tool_result, and 2 human turns)
        c_dir = self.home / ".claude" / "projects" / "proj"
        c_dir.mkdir(parents=True)
        (c_dir / "11112222-3333.jsonl").write_text(
            json.dumps({"type": "api-request-blob", "message": {"role": "user", "content": [{"type": "text", "text": "CACHED-SYSTEM-BLOB-IGNORE"}]}}) + "\n"
            + json.dumps({"type": "user", "cwd": str(work), "isSidechain": False, "message": {"role": "user", "content": "INITIAL-GOAL: build billing API"}}) + "\n"
            + json.dumps({"type": "assistant", "isSidechain": False, "message": {"role": "assistant", "content": [
                {"type": "text", "text": "Checking schema"},
                {"type": "tool_use", "id": "tu_1", "name": "Bash", "input": {"command": "pytest", "api_key": fake_tok}},
            ]}}) + "\n"
            + json.dumps({"type": "user", "isSidechain": False, "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "tu_1", "is_error": True, "content": f"FAILED port 5432 with {fake_tok}"},
            ]}}) + "\n"
            + json.dumps({"type": "summary", "summary": f"Implemented billing with key {fake_tok}"}) + "\n"
            + json.dumps({"type": "user", "isSidechain": False, "message": {"role": "user", "content": "LATEST-DIRECTIVE: pause DB migration, run unit tests only"}}) + "\n"
            + json.dumps({"type": "assistant", "isSidechain": False, "message": {"role": "assistant", "content": "Understood, paused migration."}}) + "\n",
            encoding="utf-8",
        )
        # 2. AGY real transcript.jsonl + transcript_full.jsonl (CJK-adjacent token at truncation boundary + hydrated full log!)
        a_dir = self.home / ".gemini" / "antigravity-cli" / "brain" / "agy-9988" / ".system_generated" / "logs"
        a_dir.mkdir(parents=True)
        cjk_boundary_prompt = ("汉" * 395) + f"密钥是{fake_tok}"
        (a_dir / "transcript.jsonl").write_text(
            json.dumps({"type": "USER_INPUT", "step_index": 1, "content": f"Active Workspaces:\n- {work}\n<USER_REQUEST>\nCheck AGY {cjk_boundary_prompt}\n</USER_REQUEST>"}) + "\n"
            + json.dumps({"type": "PLANNER_RESPONSE", "step_index": 2, "truncated_fields": ["content"], "content": "Short preview..."}) + "\n",
            encoding="utf-8",
        )
        (a_dir / "transcript_full.jsonl").write_text(
            json.dumps({"type": "USER_INPUT", "step_index": 1, "content": f"Active Workspaces:\n- {work}\n<USER_REQUEST>\nCheck AGY {cjk_boundary_prompt}\n</USER_REQUEST>"}) + "\n"
            + json.dumps({"type": "PLANNER_RESPONSE", "step_index": 2, "content": f" Short preview with DEEP-HYDRATED-DECISION and 令牌{fake_tok}"}) + "\n",
            encoding="utf-8",
        )
        # 3. Codex real 0.177 JSONL (turn_context cwd, injected <environment_context> skipped, response_item + custom_tool_call)
        x_dir = self.home / ".codex" / "sessions" / "2026"
        x_dir.mkdir(parents=True)
        (x_dir / "rollout-codex77.jsonl").write_text(
            json.dumps({"type": "session_meta", "payload": {"id": "codex77"}}) + "\n"
            + json.dumps({"type": "turn_context", "payload": {"cwd": str(work)}}) + "\n"
            + json.dumps({"type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "<environment_context>skip</environment_context>"}]}}) + "\n"
            + json.dumps({"type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Fix race in worker"}]}}) + "\n"
            + json.dumps({"type": "response_item", "payload": {"type": "custom_tool_call", "call_id": "c1", "name": "exec", "input": {"cmd": "go test", "token": fake_tok}}}) + "\n"
            + json.dumps({"type": "response_item", "payload": {"type": "custom_tool_call_output", "call_id": "c1", "output": "Exit code: 0\nPASS"}}) + "\n"
            + json.dumps({"type": "response_item", "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": f"Fixed race with {fake_tok}"}]}}) + "\n",
            encoding="utf-8",
        )
        # 4. OpenCode SQLite (multi-part message ordering + reasoning excluded + tool part + secret masking)
        oc_dir = self.home / ".local" / "share" / "opencode"
        oc_dir.mkdir(parents=True)
        conn = sqlite3.connect(oc_dir / "opencode.db")
        conn.execute("CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, time_updated INTEGER)")
        conn.execute("CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT, seq INTEGER, time_created INTEGER, time_updated INTEGER, data TEXT)")
        conn.execute("CREATE TABLE session_part (message_id TEXT, session_id TEXT, ordinal INTEGER, type TEXT, call_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT)")
        conn.execute("INSERT INTO session_v2 VALUES ('oc-sess1', ?, 1760000000000)", (str(work),))
        conn.execute("INSERT INTO session_message VALUES ('m1', 'oc-sess1', 'user', 1, 1760000000000, 1760000000000, ?)", (json.dumps({"role": "user"}),))
        conn.execute("INSERT INTO session_part VALUES ('m1', 'oc-sess1', 0, 'text', '', 1760000000000, 1760000000000, ?)", (json.dumps({"type": "text", "text": "PART-ONE"}),))
        conn.execute("INSERT INTO session_part VALUES ('m1', 'oc-sess1', 1, 'text', '', 1760000000000, 1760000000000, ?)", (json.dumps({"type": "text", "text": f"PART-TWO {fake_tok}"}),))
        conn.execute("INSERT INTO session_message VALUES ('m2', 'oc-sess1', 'assistant', 2, 1760000001000, 1760000001000, ?)", (json.dumps({"role": "assistant"}),))
        conn.execute("INSERT INTO session_part VALUES ('m2', 'oc-sess1', 0, 'reasoning', '', 1760000001000, 1760000001000, ?)", (json.dumps({"type": "reasoning", "text": "HIDDEN-THOUGHT-DO-NOT-EMIT"}),))
        conn.execute("INSERT INTO session_part VALUES ('m2', 'oc-sess1', 1, 'text', '', 1760000001000, 1760000001000, ?)", (json.dumps({"type": "text", "text": "OpenCode answer ready"}),))
        conn.commit()
        conn.close()
        # 5. Pi JSONL
        p_dir = self.home / ".pi" / "agent" / "sessions"
        p_dir.mkdir(parents=True)
        (p_dir / "pi-55.jsonl").write_text(json.dumps({"cwd": str(work), "role": "user", "text": f"Pi task {fake_tok}"}) + "\n", encoding="utf-8")
        # 6. zah real backward-linked seg chain (.g1 sealed at prevLen excluding late stale write; orphan .g2 skipped by .g3!)
        z_dir = work / ".harness" / "sessions"
        z_dir.mkdir(parents=True)
        g1_valid = (
            _zah_rec(1, {"t": "seg", "gen": 1, "prevGen": 0, "prevLen": 0, "dropped": 0, "at": 1760000000000})
            + _zah_rec(2, {"t": "hdr", "id": "zah-real-42", "cwd": str(work), "created": 1760000000000})
            + _zah_rec(3, {"t": "msg", "m": {"role": "user", "content": [{"type": "text", "text": "SEG-ONE-MSG"}]}})
        )
        g1_unsealed_late = _zah_rec(4, {"t": "msg", "m": {"role": "assistant", "content": [{"type": "text", "text": "STALE-FENCED-WRITE-MUST-IGNORE"}]}})
        (z_dir / "zah-real-42.jsonl.g1").write_bytes(g1_valid + g1_unsealed_late)
        # Orphan .g2 from a fenced writer that .g3 skips via prevGen=1
        (z_dir / "zah-real-42.jsonl.g2").write_bytes(
            _zah_rec(1, {"t": "seg", "gen": 2, "prevGen": 1, "prevLen": len(g1_valid), "dropped": 0, "at": 1760000001000})
            + _zah_rec(2, {"t": "msg", "m": {"role": "assistant", "content": [{"type": "text", "text": "ORPHAN-G2-MUST-IGNORE"}]}})
        )
        (z_dir / "zah-real-42.jsonl.g3").write_bytes(
            _zah_rec(1, {"t": "seg", "gen": 3, "prevGen": 1, "prevLen": len(g1_valid), "dropped": 0, "at": 1760000002000})
            + _zah_rec(2, {"t": "msg", "m": {"role": "assistant", "content": [{"type": "text", "text": "BAD-ANSWER-TO-RETRACT"}]}})
            + _zah_rec(3, {"t": "drop_last", "reason": "transient"})
            + _zah_rec(4, {"t": "msg", "m": {"role": "assistant", "content": [{"type": "text", "text": f"SEG-THREE-MSG {fake_tok}"}]}})
        )

        brief_paths: dict[str, Path] = {}
        for src in ("claude", "agy", "codex", "opencode", "pi", "zah"):
            res = generate_handoff(source=src, home=self.home, cwd=work)
            out_file = Path(res["output"])
            brief_paths[src] = out_file
            self.assertTrue(out_file.is_file())
            self.assertEqual(stat.S_IMODE(out_file.lstat().st_mode), 0o600)
            self.assertGreaterEqual(res["turns_extracted"], 1, f"Zero turns extracted for {src}")
            body = out_file.read_text(encoding="utf-8")
            self.assertNotIn(fake_tok, body, f"Token leaked in {src}")
            # Raw session file paths must NOT be exposed in HANDOFF.md
            self.assertNotIn(".jsonl", body, f"Raw log path leaked in {src} brief")
            self.assertNotIn("opencode.db", body, f"Raw sqlite path leaked in {src} brief")
            if src == "claude":
                self.assertEqual(res["turns_extracted"], 2, "api-request-blob and tool_result must not add turns")
                self.assertNotIn("CACHED-SYSTEM-BLOB-IGNORE", body)
                self.assertLess(body.index("LATEST-DIRECTIVE"), body.index("INITIAL-GOAL"), "Latest directive must precede initial goal")
            if src == "opencode":
                self.assertLess(body.index("PART-ONE"), body.index("PART-TWO"))
                self.assertNotIn("HIDDEN-THOUGHT-DO-NOT-EMIT", body)
            if src == "zah":
                self.assertIn("SEG-ONE-MSG", body)
                self.assertIn("SEG-THREE-MSG", body)
                self.assertNotIn("STALE-FENCED-WRITE-MUST-IGNORE", body)
                self.assertNotIn("ORPHAN-G2-MUST-IGNORE", body)
                self.assertNotIn("BAD-ANSWER-TO-RETRACT", body)

        # Multi-hop lineage A -> B -> C preserves original task_id and ordered chain!
        hop1 = generate_handoff(source="claude", home=self.home, cwd=work)
        hop2 = generate_handoff(source="agy", home=self.home, cwd=work, prev_brief=Path(hop1["output"]))
        hop3 = generate_handoff(source="codex", home=self.home, cwd=work, prev_brief=Path(hop2["output"]))
        self.assertEqual(hop3["task_id"], hop1["task_id"])
        self.assertEqual(hop3["lineage"], ["claude:11112222-3333", "agy:agy-9988", "codex:codex77"])

        # Verify unified Pull layer: history list / outline / search / turn
        hl = history_list(source="all", home=self.home, cwd=work)
        self.assertEqual(hl["total_matched"], 6)

        agy_cand = resolve_handle("agy:agy-9988", source=None, home=self.home, cwd=work)
        hs_agy = history_search(agy_cand, "deep-hydrated-decision")
        self.assertEqual(hs_agy["total_matching_turns"], 1, "Must find keyword hydrated from transcript_full.jsonl")
        self.assertNotIn(fake_tok, json.dumps(hs_agy))

        cl_cand = resolve_handle("claude:1111", source=None, home=self.home, cwd=work)
        outline_cl = history_outline(cl_cand)
        self.assertEqual([t["turn"] for t in outline_cl["turns"]], [1, 2])
        hs_cl_tool = history_search(cl_cand, "port 5432", include_tools=True)
        self.assertEqual(hs_cl_tool["matches"][0]["turn"], 1)
        ht_cl = history_turn(cl_cand, "1-2", include_tools=True, max_bytes=4096)
        self.assertEqual(len(ht_cl["turns"]), 2)
        self.assertNotIn(fake_tok, json.dumps(ht_cl))

        # Unrelated directory must NOT silently pick another project's session unless any_cwd=True or explicit prefix is given
        unrelated = Path(self.tmp.name) / "other-project"
        unrelated.mkdir()
        with self.assertRaises(RuntimeError):
            generate_handoff(source="claude", home=self.home, cwd=unrelated)
        res_any = generate_handoff(source="claude", home=self.home, cwd=unrelated, any_cwd=True)
        self.assertEqual(res_any["session_id"], "11112222-3333")
        res_by_id = generate_handoff(source="claude", prefix="11112222", home=self.home, cwd=unrelated)
        self.assertEqual(res_by_id["session_id"], "11112222-3333")

        # Long autonomous turn interrupted by 403 error retains preceding checkpoint summary + auto-links parent UUID
        parent_uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        child_uuid = "ffffffff-1111-4222-8333-444444444444"
        cl_proj = self.home / ".claude" / "projects" / "-work"
        cl_proj.mkdir(parents=True, exist_ok=True)
        (cl_proj / f"{parent_uuid}.jsonl").write_text(
            json.dumps({"type": "user", "cwd": str(work), "timestamp": "2026-12-16T10:00:00Z", "message": {"role": "user", "content": "Start parent task"}}) + "\n",
            encoding="utf-8",
        )
        (cl_proj / f"{child_uuid}.jsonl").write_text(
            "\n".join([
                json.dumps({"type": "user", "cwd": str(work), "timestamp": "2026-12-17T00:10:00Z", "message": {"role": "user", "content": f"Continue {parent_uuid} work"}}),
                json.dumps({"type": "assistant", "timestamp": "2026-12-17T01:50:00Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "CHECKPOINT-SUMMARY: exited2 sent to Neon, muxfix-gate4 running"}]}}),
                json.dumps({"type": "assistant", "timestamp": "2026-12-17T02:45:00Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "API Error: 403 quota exhausted"}]}}),
            ]) + "\n",
            encoding="utf-8",
        )
        interrupted_ho = generate_handoff(source="claude", prefix=child_uuid, home=self.home, cwd=unrelated, to_stdout=True)
        self.assertEqual(interrupted_ho["lineage"], [f"claude:{parent_uuid}", f"claude:{child_uuid}"])
        self.assertIn("CHECKPOINT-SUMMARY: exited2 sent to Neon, muxfix-gate4 running", interrupted_ho["markdown"])
        self.assertIn("API Error: 403 quota exhausted", interrupted_ho["markdown"])

        # Writing to a symlink output path must be refused
        sym_out = Path(self.tmp.name) / "link-handoff.md"
        real_target = Path(self.tmp.name) / "victim.md"
        real_target.write_text("keep", encoding="utf-8")
        os.symlink(real_target, sym_out)
        with self.assertRaises(RuntimeError):
            generate_handoff(source="claude", home=self.home, cwd=work, out_path=sym_out)
        self.assertEqual(real_target.read_text(encoding="utf-8"), "keep")

    def test_align_repo_and_memory_link_and_doctor(self) -> None:
        repo = Path(self.tmp.name) / "sample-repo"
        repo.mkdir()
        (repo / "CLAUDE.md").write_text("# Rules\n- Keep tests green\n- Use plain Chinese\n", encoding="utf-8")
        (repo / "AGENTS.md").write_text("# Old Rules\n- Unmerged unique rule\n", encoding="utf-8")
        with self.assertRaises(RuntimeError):
            align_repo_rules(repo)

        (repo / "AGENTS.md").write_text("# Old Rules\n- Keep tests green\n", encoding="utf-8")
        msg = align_repo_rules(repo)
        self.assertIn("consolidated_into_agents_md", msg)
        self.assertTrue((repo / "CLAUDE.md").is_symlink())
        self.assertFalse((repo / "AGENTS.md").is_symlink())
        self.assertEqual(os.readlink(repo / "CLAUDE.md"), "AGENTS.md")
        self.assertIn("Use plain Chinese", (repo / "AGENTS.md").read_text(encoding="utf-8"))

        idx = self.home / "MEMORY.md"
        r1 = memory_link_entry(idx, "[Design](design.md) — notes")
        self.assertIn("linked", r1)
        r2 = memory_link_entry(idx, "[Design](design.md) — duplicate")
        self.assertIn("already_present", r2)

        sync_all(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="sandbox")
        doc = run_doctor(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="sandbox")
        self.assertTrue(doc["ok"], f"Doctor failed: {doc}")

        # Verify purge_auth dry-run vs yes
        sec_f = self.home / ".config" / "agent-secrets" / "test.env"
        sec_f.write_text("KEY=1\n", encoding="utf-8")
        os.chmod(sec_f, 0o600)
        listed = purge_auth(self.home, yes=False)
        self.assertTrue(sec_f.is_file())
        self.assertTrue(any("agent-secrets" in x for x in listed))
        purge_auth(self.home, yes=True)
        self.assertFalse(sec_f.exists())

    def test_public_repo_privacy_check_passes_and_catches_violations(self) -> None:
        issues = run_privacy_check(KIT_ROOT, self.local_dir)
        self.assertEqual(issues, [])

        # Negative test: verify privacy check catches private IP, /home/<user>, token, and deny-list without echoing deny term
        dirty_repo = Path(self.tmp.name) / "dirty-repo"
        dirty_repo.mkdir()
        deny_word = "ultra" + "_internal_secret_codename"
        (self.local_dir / "privacy-deny.txt").write_text(deny_word + "\n", encoding="utf-8")
        bad_ip = "192.168" + ".55.12"
        bad_home = "/home/" + "bob/dev"
        bad_tok = "tvly-" + "AbCdEfGhIjKlMnOpQrSt"
        (dirty_repo / "sample.md").write_text(f"{bad_ip}\n{bad_home}\n{bad_tok}\n{deny_word}\n", encoding="utf-8")
        caught = run_privacy_check(dirty_repo, self.local_dir)
        self.assertEqual(len(caught), 4)
        joined = "\n".join(caught)
        self.assertNotIn(deny_word, joined, "Privacy report must not echo raw local deny-list term")

    def test_history_hardening_budgets_redaction_and_edge_cases(self) -> None:
        work = Path(self.tmp.name) / "edge-repo"
        work.mkdir()
        agentctl = str(KIT_ROOT / "bin" / "agentctl")

        # 1. CamelCase secrets, JSON tool outputs, hyphen-adjacent token, and raw session log paths
        hyphen_tok = "--sk-" + "XyZaBcDeFgHiJkLmNoPqRsTuVw"
        camel_secret = "opaqueCamelAccessSecret987654"
        json_out_secret = "opaqueJsonRefreshSecret123456"
        raw_log_path = str(self.home / ".claude" / "projects" / "slug" / "99998888.jsonl")

        cl_dir = self.home / ".claude" / "projects" / "edge"
        cl_dir.mkdir(parents=True)
        heavy_cn = "中文超长历史排查内容验证字节预算" * 800
        tool_uses = [
            {
                "type": "tool_use",
                "id": f"tu_{i}",
                "name": "Bash",
                "input": {
                    "command": f"inspect --arg {i} {hyphen_tok}",
                    "file_path": raw_log_path if i == 1 else f"src/file_{i}.py",
                    "nested": {"accessToken": camel_secret, "refreshToken": camel_secret},
                },
            }
            for i in range(1, 28)
        ]
        tool_results = [
            {
                "type": "tool_result",
                "tool_use_id": f"tu_{i}",
                "is_error": (i == 2),
                "content": json.dumps({"access_token": json_out_secret, "detail": f"step_{i}_output " + ("x" * 350 + " DEEP_TAIL_HIT")}),
            }
            for i in range(1, 28)
        ]
        cl_lines = [
            {"type": "user", "cwd": str(work), "isCompactSummary": True, "message": {"role": "user", "content": "EARLY_COMPACT_SUMMARY_KEYWORD"}},
            {"type": "user", "uuid": "u1", "cwd": str(work), "timestamp": 99999999999999999999, "message": {"role": "user", "content": f"首轮问题 {heavy_cn}"}},
            {"type": "assistant", "uuid": "a1", "cwd": str(work), "message": {"role": "assistant", "content": [{"type": "text", "text": heavy_cn}, *tool_uses]}},
            {"type": "user", "uuid": "tr1", "cwd": str(work), "message": {"role": "user", "content": tool_results}},
        ]
        (cl_dir / "edgeclaude1.jsonl").write_text("\n".join(json.dumps(x, ensure_ascii=False) for x in cl_lines) + "\n", encoding="utf-8")

        # Verify isCompactSummary did NOT create a turn (must be 1 turn, with summary searchable!)
        cand_cl = resolve_handle("claude:edgeclaude1", source=None, home=self.home, cwd=work)
        out_cl = history_outline(cand_cl)
        self.assertEqual(out_cl["total_turns"], 1)
        self.assertTrue(out_cl["has_compaction_summary"])
        hs_sum = history_search(cand_cl, "EARLY_COMPACT_SUMMARY_KEYWORD")
        self.assertEqual(hs_sum["total_matching_turns"], 1)
        # Tool output beyond 300 chars is searchable up to 4000 chars!
        hs_deep = history_search(cand_cl, "DEEP_TAIL_HIT", include_tools=True)
        self.assertEqual(hs_deep["total_matching_turns"], 1)

        # Verify --stdout creates ZERO files/dirs and does NOT prune old briefs!
        handoff_dir = self.home / "tmp" / "agent-handoffs"
        handoff_dir.mkdir(parents=True, mode=0o700)
        old_brief = handoff_dir / "handoff-claude-oldkeep.md"
        old_brief.write_text("# Old brief\n", encoding="utf-8")
        old_mtime = 1700000000.0
        os.utime(old_brief, (old_mtime, old_mtime))

        p_stdout = subprocess.run(
            [agentctl, "--target", str(self.home), "handoff", "claude:edgeclaude1", "--cwd", str(work), "--stdout"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertTrue(old_brief.is_file(), "--stdout must never prune existing handoff files")
        self.assertNotIn(camel_secret, p_stdout.stdout)
        self.assertNotIn(json_out_secret, p_stdout.stdout)
        self.assertNotIn("XyZaBcDeFgHiJkLmNoPqRsTuVw", p_stdout.stdout)
        self.assertNotIn("99998888.jsonl", p_stdout.stdout)

        # Verify strict final CLI UTF-8 byte budgets across list / outline / search / turn (--json and text, plus 64 KiB cap)
        for cmd_args, cap in [
            (["history", "list", "--any-cwd", "--max-bytes", "2048", "--json"], 2048),
            (["history", "outline", "claude:edgeclaude1", "--max-bytes", "2048", "--json"], 2048),
            (["history", "search", "claude:edgeclaude1", "中文", "--max-bytes", "2048", "--json"], 2048),
            (["history", "turn", "claude:edgeclaude1", "1", "--include-tools", "--max-bytes", "16384", "--json"], 16384),
            (["history", "turn", "claude:edgeclaude1", "1", "--include-tools", "--max-bytes", "120000", "--json"], 65536),
            (["history", "turn", "claude:edgeclaude1", "1", "--include-tools", "--max-bytes", "120000"], 65536),
        ]:
            proc = subprocess.run(
                [agentctl, "--target", str(self.home), *cmd_args],
                capture_output=True,
                check=True,
            )
            self.assertLessEqual(len(proc.stdout), cap, f"CLI output exceeded {cap} bytes for {cmd_args}: got {len(proc.stdout)}")
            if "--json" in cmd_args:
                parsed = json.loads(proc.stdout.decode("utf-8"))
                self.assertNotIn(camel_secret, proc.stdout.decode("utf-8"))
                self.assertNotIn(json_out_secret, proc.stdout.decode("utf-8"))
                if cmd_args[1] == "turn":
                    self.assertTrue(parsed["truncated"])

        # 2. AGY turn-index consistency when Turn #1 <USER_REQUEST> is only in transcript_full.jsonl + FIFO parallel tool pairing
        agy_logs = self.home / ".gemini" / "antigravity-cli" / "brain" / "agy-consistency" / ".system_generated" / "logs"
        agy_logs.mkdir(parents=True)
        (agy_logs / "transcript.jsonl").write_text(
            "\n".join([
                json.dumps({"type": "USER_INPUT", "step_index": 1, "cwd": str(work), "truncated_fields": ["content"], "content": "<CONTEXT_SUMMARY><summary>prior sum</summary></CONTEXT_SUMMARY>"}),
                json.dumps({"type": "PLANNER_RESPONSE", "step_index": 2, "content": "Reply 1", "tool_calls": [
                    {"name": "cmd_a", "function": "non-dict-string-safe", "args": {"cmd": "a"}},
                    {"name": "cmd_b", "args": {"cmd": "b"}},
                ]}),
                json.dumps({"type": "GENERIC", "step_index": 3, "exit_code": 0, "content": "a_ok"}),
                json.dumps({"type": "GENERIC", "step_index": 4, "exit_code": 1, "error": "b_failed"}),
                json.dumps({"type": "USER_INPUT", "step_index": 5, "content": "<USER_REQUEST>Second prompt</USER_REQUEST>"}),
            ]) + "\n",
            encoding="utf-8",
        )
        (agy_logs / "transcript_full.jsonl").write_text(
            json.dumps({
                "type": "USER_INPUT",
                "step_index": 1,
                "cwd": str(work),
                "content": "<CONTEXT_SUMMARY><summary>prior sum</summary></CONTEXT_SUMMARY><USER_REQUEST>First prompt in full</USER_REQUEST>",
            }) + "\n",
            encoding="utf-8",
        )
        cand_agy = resolve_handle("agy:agy-consistency", source=None, home=self.home, cwd=work)
        agy_out = history_outline(cand_agy)
        agy_t1 = history_turn(cand_agy, "1", include_tools=True)
        self.assertEqual(agy_out["total_turns"], 2)
        self.assertIn("First prompt in full", agy_out["turns"][0]["user_preview"])
        self.assertIn("First prompt in full", agy_t1["turns"][0]["user"])
        # FIFO pairing: cmd_a must be ok, cmd_b must be error!
        self.assertEqual([(t["name"], t["status"]) for t in agy_t1["turns"][0]["tools"]], [("cmd_a", "ok"), ("cmd_b", "error")])

        # 3. zah invalid prevLen / trailing CRC mismatch / drop_last tool retraction
        zah_dir = work / ".harness" / "sessions"
        zah_dir.mkdir(parents=True)
        g1 = zah_dir / "zedge.jsonl.g1"
        bad_crc_line = b'{"v":1,"seq":3,"crc":"deadbeef","e":{"t":"msg","m":{"role":"assistant","content":"CORRUPT"}}}\n'
        g1.write_bytes(
            _zah_rec(1, {"t": "seg", "gen": 1, "prevGen": 0, "prevLen": None})
            + _zah_rec(2, {"t": "msg", "m": {"role": "user", "content": "zah check"}})
            + _zah_rec(3, {"t": "msg", "m": {"role": "assistant", "content": [{"type": "toolCall", "id": "tc1", "name": "bad_tool", "arguments": {}}]}})
            + _zah_rec(4, {"t": "drop_last"})
            + bad_crc_line
        )
        cand_zah = resolve_handle("zah:zedge", source=None, home=self.home, cwd=work)
        zah_out = history_outline(cand_zah)
        self.assertEqual(zah_out["coverage"], "partial_with_skips", "Trailing CRC mismatch must downgrade coverage")
        self.assertEqual(zah_out["turns"][0]["tool_calls"], 0, "drop_last must retract tool-only assistant step")

        # 4. Empty/conflicting handles & explicit missing --prev-brief & body lineage pollution guard
        with self.assertRaises(ValueError):
            resolve_handle("pi:", source=None, home=self.home, cwd=work)
        with self.assertRaises(ValueError):
            resolve_handle("pi:abc", source="claude", home=self.home, cwd=work)
        with self.assertRaises(FileNotFoundError):
            generate_handoff(source="claude", prefix="edgeclaude1", home=self.home, cwd=work, prev_brief=work / "nonexistent.md", to_stdout=True)

        fake_prev = Path(self.tmp.name) / "prev.md"
        fake_prev.write_text(
            "# 任务交接单：claude:edgeclaude1\n"
            "- 任务 ID：`TASK-FIXED-1`\n"
            "- 接力来源链：`claude:real-hop-1`\n\n"
            "  ### 缩进三级标题正文\n"
            "- 来源链：`pi:body-example-must-not-inherit`\n",
            encoding="utf-8",
        )
        inherited = generate_handoff(source="agy", prefix="agy-consistency", home=self.home, cwd=work, prev_brief=fake_prev, to_stdout=True)
        self.assertEqual(inherited["task_id"], "TASK-FIXED-1")
        self.assertEqual(inherited["lineage"], ["claude:real-hop-1", "agy:agy-consistency"])

        # 5. Linear O(N) mask_secrets speed on 32 KiB continuous ASCII + Codex dict tool output + 25k-CJK query budget
        import time as _time
        t0 = _time.monotonic()
        _ = mask_secrets("A" * 32768)
        self.assertLess(_time.monotonic() - t0, 0.1, "mask_secrets must run in O(N) linear time without quadratic backtracking")

        cx_dir = self.home / ".codex" / "sessions" / "2026"
        cx_dir.mkdir(parents=True)
        cx_dict_secret = "codexDictAccessSecret777888"
        (cx_dir / "cxdict.jsonl").write_text(
            "\n".join([
                json.dumps({"type": "session_meta", "payload": {"id": "cxdict", "cwd": str(work)}}),
                json.dumps({"type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "<environment_context>skip</environment_context>"}, {"type": "input_text", "text": "Inspect $HOME/.codex/sessions/2026/cxdict.jsonl"}]}}),
                json.dumps({"type": "response_item", "payload": {"type": "function_call", "call_id": "fc1", "name": "shell", "arguments": {"cmd": "cat ~/.config/zah/sessions/s1.jsonl.g1"}}}),
                json.dumps({"type": "response_item", "payload": {"type": "function_call_output", "call_id": "fc1", "output": {"accessToken": cx_dict_secret, "note": "Process exited with code 2"}}}),
            ]) + "\n",
            encoding="utf-8",
        )
        cand_cx = resolve_handle("codex:cxdict", source=None, home=self.home, cwd=work)
        cx_turn = history_turn(cand_cx, "1", include_tools=True)
        cx_dump = json.dumps(cx_turn, ensure_ascii=False)
        self.assertNotIn(cx_dict_secret, cx_dump)
        self.assertNotIn("cxdict.jsonl", cx_dump)
        self.assertNotIn("s1.jsonl.g1", cx_dump)
        self.assertEqual(cx_turn["turns"][0]["tools"][0]["status"], "error")

        huge_q_proc = subprocess.run(
            [agentctl, "--target", str(self.home), "history", "search", "claude:edgeclaude1", "查" * 24000, "--max-bytes", "65536", "--json"],
            capture_output=True,
            check=True,
        )
        self.assertLessEqual(len(huge_q_proc.stdout), 65536)

    def test_bidirectional_align_repo_and_config_audit(self) -> None:
        sync_all(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="sandbox")
        ws = Path(self.tmp.name) / "ws"
        ws.mkdir()
        (ws / "CLAUDE.md").write_text("# Parent WS\n" + ("- Machine rule line\n" * 80), encoding="utf-8")
        os.symlink("CLAUDE.md", ws / "AGENTS.md")
        (ws / "GEMINI.md").write_text("# Parent WS\n" + ("- Machine rule line\n" * 80), encoding="utf-8")

        # Child repo 1: brand-new repo with ONLY AGENTS.md under parent CLAUDE.md (Claude blind spot!)
        r_new = ws / "new-service"
        (r_new / ".git").mkdir(parents=True)
        (r_new / "AGENTS.md").write_text("# New Service\n- Keep API clean\n", encoding="utf-8")

        # Child repo 2: old repo with CLAUDE.md + subset AGENTS.md + subdirectory missing AGENTS.md
        r_old = ws / "old-service"
        (r_old / ".git").mkdir(parents=True)
        (r_old / "CLAUDE.md").write_text("# Old Service\n- Rule A\n- Rule B\n", encoding="utf-8")
        (r_old / "AGENTS.md").write_text("# Old Service\n- Rule A\n", encoding="utf-8")
        sub_pkg = r_old / "backend"
        sub_pkg.mkdir()
        (sub_pkg / "CLAUDE.md").write_text("# Backend\n- Subdir rule\n", encoding="utf-8")
        # Direct 1st-level nested third-party .git clone inside r_old must be skipped
        vendored_clone = r_old / "third-party-clone"
        (vendored_clone / ".git").mkdir(parents=True)
        (vendored_clone / "CLAUDE.md").write_text("# Upstream\n- A\n", encoding="utf-8")
        (vendored_clone / "AGENTS.md").write_text("# Upstream\n- B\n", encoding="utf-8")
        # OpenClaw runtime persona template dir (SOUL.md + IDENTITY.md + AGENTS.md) must also be skipped
        persona_tpl = r_old / "custom-persona"
        persona_tpl.mkdir()
        (persona_tpl / "SOUL.md").write_text("# Soul\n", encoding="utf-8")
        (persona_tpl / "IDENTITY.md").write_text("# Identity\n", encoding="utf-8")
        (persona_tpl / "AGENTS.md").write_text("# Persona workspace\n", encoding="utf-8")

        # Configure workspace_dirs in local/host.json and run audit
        (self.local_dir / "host.json").write_text(json.dumps({"workspace_dirs": [str(ws)]}), encoding="utf-8")
        aud = run_config_audit(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="sandbox")
        codes = {f["code"] for f in aud["findings"]}
        self.assertNotIn("diverged_dual_rules", codes, "1st-level nested .git clone must be skipped")
        self.assertIn("parent_workspace_git_boundary_split", codes)
        self.assertIn("redundant_gemini_md", codes)
        self.assertIn("missing_claude_md", codes)
        self.assertIn("subset_dual_rules", codes)
        self.assertIn("missing_agents_md", codes)

        # Remediate with align_repo_rules and verify audit clears those project rule issues
        res_ws = align_repo_rules(ws, clean_gemini=True)
        self.assertIn("migrated_to_canonical_agents_md", res_ws)
        self.assertIn("removed redundant GEMINI.md", res_ws)
        self.assertFalse((ws / "GEMINI.md").exists())
        self.assertEqual(os.readlink(ws / "CLAUDE.md"), "AGENTS.md")

        res_new = align_repo_rules(r_new)
        self.assertIn("created_claude_symlink", res_new)
        self.assertTrue((r_new / "CLAUDE.md").is_symlink())
        self.assertEqual(os.readlink(r_new / "CLAUDE.md"), "AGENTS.md")
        # Idempotency: running align_repo_rules again on CLAUDE.md -> AGENTS.md must NOT create a mutual symlink loop!
        res_new_again = align_repo_rules(r_new)
        self.assertIn("already_aligned", res_new_again)
        self.assertTrue((r_new / "AGENTS.md").is_file() and not (r_new / "AGENTS.md").is_symlink())

        res_old = align_repo_rules(r_old)
        self.assertIn("consolidated_into_agents_md", res_old)
        self.assertEqual(os.readlink(r_old / "CLAUDE.md"), "AGENTS.md")
        self.assertIn("Rule B", (r_old / "AGENTS.md").read_text(encoding="utf-8"))

        res_sub = align_repo_rules(sub_pkg)
        self.assertIn("migrated_claude_to_agents_md", res_sub)
        self.assertEqual(os.readlink(sub_pkg / "CLAUDE.md"), "AGENTS.md")

        aud_after = run_config_audit(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="sandbox")
        codes_after = {f["code"] for f in aud_after["findings"]}
        for cleared in ("redundant_gemini_md", "missing_claude_md", "subset_dual_rules", "missing_agents_md", "legacy_symlink_direction"):
            self.assertNotIn(cleared, codes_after)

        # Global skill direction & duplicate real-dir detection
        sh_sk = self.home / ".agents" / "skills"
        cl_sk = self.home / ".claude" / "skills"
        ag_sk = self.home / ".gemini" / "config" / "skills"
        sh_sk.mkdir(parents=True, exist_ok=True)
        cl_sk.mkdir(parents=True, exist_ok=True)
        ag_sk.mkdir(parents=True, exist_ok=True)

        # Case 1: reverse symlink (.agents/skills/rev -> .claude/skills/rev) + indirect (.gemini -> .claude)
        (cl_sk / "rev-skill").mkdir()
        (cl_sk / "rev-skill" / "SKILL.md").write_text("---\nname: rev-skill\n---\n", encoding="utf-8")
        os.symlink(str(cl_sk / "rev-skill"), sh_sk / "rev-skill")
        os.symlink(str(cl_sk / "rev-skill"), ag_sk / "rev-skill")

        # Case 2: duplicate real directories in both .agents/skills and .claude/skills
        for root_d in (sh_sk, cl_sk):
            (root_d / "dup-skill").mkdir()
            (root_d / "dup-skill" / "SKILL.md").write_text("---\nname: dup-skill\n---\n", encoding="utf-8")

        aud_sk = run_config_audit(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="sandbox")
        sk_codes = {f["code"] for f in aud_sk["findings"]}
        self.assertIn("reverse_skill_symlink", sk_codes)
        self.assertIn("indirect_cli_skill_symlink", sk_codes)
        self.assertIn("duplicate_skill_real_dirs", sk_codes)

    def test_global_rule_drift_guard_and_git_hooks_and_autosync(self) -> None:
        # 1. Initial sync writes MANAGED BY AGENTCTL routing banner and records SHA-256 baseline
        rep0 = sync_all(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="dev-primary", opencode_major=2)
        self.assertEqual(rep0["drifted_rules"], [])
        claude_rule = self.home / ".claude" / "CLAUDE.md"
        agy_rule = self.home / ".gemini" / "GEMINI.md"
        self.assertTrue(claude_rule.read_text(encoding="utf-8").startswith("<!-- MANAGED BY AGENTCTL"))
        self.assertIn("~/.agent-kit/rules/GLOBAL.md", claude_rule.read_text(encoding="utf-8"))

        # 2. Simulate CLI directly appending a line to ~/.claude/CLAUDE.md while local/rules/GLOBAL.local.md also updates
        claude_rule.write_text(
            claude_rule.read_text(encoding="utf-8") + "\n- Direct CLI-appended rule that must not be lost\n",
            encoding="utf-8",
        )
        local_rules_dir = self.local_dir / "rules"
        local_rules_dir.mkdir(parents=True, exist_ok=True)
        (local_rules_dir / "GLOBAL.local.md").write_text("## Local Rule\n\n- Canonical local host rule\n", encoding="utf-8")

        rep1 = sync_all(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="dev-primary", opencode_major=2)
        # Clean endpoint (AGY) updated immediately; drifted endpoint (Claude) preserved & flagged!
        self.assertIn("Canonical local host rule", agy_rule.read_text(encoding="utf-8"))
        self.assertIn("Direct CLI-appended rule that must not be lost", claude_rule.read_text(encoding="utf-8"))
        self.assertNotIn("Canonical local host rule", claude_rule.read_text(encoding="utf-8"))
        self.assertEqual(len(rep1["drifted_rules"]), 1)
        self.assertEqual(rep1["drifted_rules"][0]["agent"], "claude")
        drift_alert = self.home / ".config" / "agent-kit" / "drift-alert.txt"
        self.assertTrue(drift_alert.is_file())
        self.assertEqual(stat.S_IMODE(drift_alert.stat().st_mode), 0o600)

        # 3. Audit pinpoints ONLY the unauthorized line against the last-synced baseline
        aud = run_config_audit(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="dev-primary")
        drift_findings = [f for f in aud["findings"] if f["code"] == "compiled_rule_drifted"]
        self.assertEqual(len(drift_findings), 1)
        self.assertEqual(drift_findings[0]["severity"], "error")
        self.assertIn("+ - Direct CLI-appended rule that must not be lost", drift_findings[0]["issue"].replace("+- ", "+ - "))

        # 4. Reconciling with force_rules=True backs up drifted file, updates Claude, and clears drift-alert.txt
        rep2 = sync_all(KIT_ROOT, home=self.home, local_dir=self.local_dir, role="dev-primary", opencode_major=2, force_rules=True)
        self.assertEqual(rep2["drifted_rules"], [])
        self.assertFalse(drift_alert.exists())
        self.assertIn("Canonical local host rule", claude_rule.read_text(encoding="utf-8"))
        self.assertNotIn("Direct CLI-appended rule that must not be lost", claude_rule.read_text(encoding="utf-8"))
        backups = list((self.home / ".config" / "agent-kit" / "backups").glob("CLAUDE.md.*.bak"))
        self.assertGreaterEqual(len(backups), 1)

        # 5. Git hooks respect custom user hooks and install managed hooks cleanly
        fake_kit = Path(self.tmp.name) / "fake-kit"
        (fake_kit / ".git" / "hooks").mkdir(parents=True)
        (fake_kit / "bin").mkdir()
        (fake_kit / "bin" / "agentctl").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        custom_hook = fake_kit / ".git" / "hooks" / "post-commit"
        custom_hook.write_text("#!/bin/sh\necho custom\n", encoding="utf-8")

        h_rep = install_git_hooks(fake_kit)
        self.assertIn("post-commit", h_rep["preserved_custom"])
        self.assertIn("post-merge", h_rep["installed"])
        h_st = git_hooks_status(fake_kit)
        self.assertEqual(h_st["post-commit"], "custom")
        self.assertEqual(h_st["post-merge"], "installed")
        removed = remove_git_hooks(fake_kit)
        self.assertIn("post-merge", removed)
        self.assertTrue(custom_hook.is_file(), "Custom user hook must never be deleted by remove_git_hooks")

        # 6. Linux crontab line & macOS LaunchAgent plist generation
        en_mac = enable_auto_sync(
            fake_kit,
            home=self.home,
            local_dir=self.local_dir,
            interval_minutes=5,
            platform_override="darwin",
            skip_scheduler_exec=True,
        )
        self.assertEqual(en_mac["scheduler"], "launchd")
        plist_p = self.home / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"
        self.assertTrue(plist_p.is_file())
        plist_obj = plistlib.loads(plist_p.read_bytes())
        self.assertEqual(plist_obj["StartInterval"], 300)
        self.assertIn(str(self.local_dir / "rules"), plist_obj["WatchPaths"])
        st_mac = auto_sync_status(fake_kit, home=self.home, platform_override="darwin", skip_scheduler_exec=True)
        self.assertTrue(st_mac["scheduler_enabled"])
        disable_auto_sync(fake_kit, home=self.home, remove_hooks=True, platform_override="darwin", skip_scheduler_exec=True)
        self.assertFalse(plist_p.exists())

    def test_chinese_freetext_credential_masking(self) -> None:
        import time as _time

        cases_must_redact = [
            ("1. 请使用 sudo 密码 FakeSudo99! 2. 群机器人的区别", "FakeSudo99!"),
            ("请使用 sudo 密码 pw99x 继续执行", "pw99x"),
            ("这个令牌是否可用：tok_demo_abc123", "tok_demo_abc123"),
            ("帮忙看下访问密钥是否有效: ak_short99", "ak_short99"),
            ("测试秘钥如下：SecKey_77", "SecKey_77"),
            ("服务器口令 Admin888，请登录核对", "Admin888"),
            ("密钥是mySecretVal12，注意保密", "mySecretVal12"),
            ("密码 是 FakePass99", "FakePass99"),
            ("口令 ：Tok_abc123", "Tok_abc123"),
            ("密码是星云Abc99", "星云Abc99"),
            ("口令: x9Z", "x9Z"),
            ("令牌：tok_" + "a" * 196, "tok_" + "a" * 196),
        ]
        for raw, secret_val in cases_must_redact:
            masked = mask_secrets(raw)
            self.assertNotIn(secret_val, masked, f"Failed to mask {secret_val!r} in {raw!r} -> {masked!r}")

        cases_must_preserve = [
            "令牌数量: 1200, 令牌预算: 4096",
            "密钥路径: ~/.config/test/key.pem, 密钥文件: /tmp/demo.pub",
            "密码错误，令牌已过期，密钥管理模块正常",
            "允许密钥为空: true, 密码校验: false",
            "令牌 (Token) 与密钥 [Secret] 参数 --token 文档 https://example.com/docs",
        ]
        for safe_raw in cases_must_preserve:
            self.assertEqual(mask_secrets(safe_raw), safe_raw)

        t0 = _time.monotonic()
        _ = mask_secrets(("令牌是否可用" * 2000) + ("A" * 32768))
        self.assertLess(_time.monotonic() - t0, 0.1, "Chinese credential regex must remain O(N)")


if __name__ == "__main__":
    unittest.main()
