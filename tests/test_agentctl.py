"""Unit and integration tests for agent-kit (sync, MCP multi-format & toggle isolation, doctor, 6-agent handoff, align-repo, memory link, privacy-check)."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KIT_ROOT / "lib"))

from agentkit.common import mask_secrets, strip_jsonc_comments  # noqa: E402
from agentkit.doctor import run_doctor, run_privacy_check  # noqa: E402
from agentkit.handoff import generate_handoff  # noqa: E402
from agentkit.sync_mcp import align_repo_rules, mcp_status, mcp_toggle, memory_link_entry, purge_auth, sync_all  # noqa: E402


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

        # 1. Claude JSONL
        c_dir = self.home / ".claude" / "projects" / "proj"
        c_dir.mkdir(parents=True)
        (c_dir / "11112222-3333.jsonl").write_text(
            json.dumps({"type": "summary", "summary": f"Implemented billing with key {fake_tok}"}) + "\n"
            + json.dumps({"cwd": str(work), "message": {"role": "user", "content": "Run unit tests next"}}) + "\n",
            encoding="utf-8",
        )
        # 2. AGY transcript.jsonl (with token at truncation boundary)
        a_dir = self.home / ".gemini" / "antigravity-cli" / "brain" / "agy-9988" / ".system_generated" / "logs"
        a_dir.mkdir(parents=True)
        (a_dir / "transcript.jsonl").write_text(
            json.dumps({"cwd": str(work), "role": "user", "content": ("x" * 892) + fake_tok}) + "\n",
            encoding="utf-8",
        )
        # 3. Codex JSONL
        x_dir = self.home / ".codex" / "sessions" / "2026"
        x_dir.mkdir(parents=True)
        (x_dir / "rollout-codex77.jsonl").write_text(
            json.dumps({"type": "session_meta", "payload": {"id": "codex77", "cwd": str(work)}}) + "\n"
            + json.dumps({"type": "message", "payload": {"role": "assistant", "content": f"Fixed race with {fake_tok}"}}) + "\n",
            encoding="utf-8",
        )
        # 4. OpenCode SQLite (multi-part message ordering + secret masking)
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
        conn.commit()
        conn.close()
        # 5. Pi JSONL
        p_dir = self.home / ".pi" / "agent" / "sessions"
        p_dir.mkdir(parents=True)
        (p_dir / "pi-55.jsonl").write_text(json.dumps({"cwd": str(work), "role": "user", "text": f"Pi task {fake_tok}"}) + "\n", encoding="utf-8")
        # 6. zah real multi-segment sessionlog (.jsonl.g1 + .jsonl.g2)
        z_dir = work / ".harness" / "sessions"
        z_dir.mkdir(parents=True)
        (z_dir / "zah-real-42.jsonl.g1").write_text(
            json.dumps({"v": 1, "seq": 1, "crc": "00000000", "e": {"t": "hdr", "id": "zah-real-42", "cwd": str(work), "created": 1760000000000}}) + "\n"
            + json.dumps({"v": 1, "seq": 2, "crc": "00000000", "e": {"t": "msg", "m": {"role": "user", "content": [{"type": "text", "text": "SEG-ONE-MSG"}]}}}) + "\n",
            encoding="utf-8",
        )
        (z_dir / "zah-real-42.jsonl.g2").write_text(
            json.dumps({"v": 1, "seq": 3, "crc": "00000000", "e": {"t": "msg", "m": {"role": "assistant", "content": [{"type": "text", "text": f"SEG-TWO-MSG {fake_tok}"}]}}}) + "\n",
            encoding="utf-8",
        )

        for src in ("claude", "agy", "codex", "opencode", "pi", "zah"):
            res = generate_handoff(source=src, home=self.home, cwd=work)
            out_file = Path(res["output"])
            self.assertTrue(out_file.is_file())
            self.assertEqual(stat.S_IMODE(out_file.lstat().st_mode), 0o600)
            self.assertGreaterEqual(res["turns_extracted"], 1, f"Zero turns extracted for {src}")
            body = out_file.read_text(encoding="utf-8")
            self.assertNotIn(fake_tok, body, f"Token leaked in {src}")
            if src == "opencode":
                self.assertLess(body.index("PART-ONE"), body.index("PART-TWO"))
            if src == "zah":
                self.assertIn("SEG-ONE-MSG", body)
                self.assertIn("SEG-TWO-MSG", body)

        # Unrelated directory must NOT silently pick another project's session unless any_cwd=True
        unrelated = Path(self.tmp.name) / "other-project"
        unrelated.mkdir()
        with self.assertRaises(RuntimeError):
            generate_handoff(source="claude", home=self.home, cwd=unrelated)
        res_any = generate_handoff(source="claude", home=self.home, cwd=unrelated, any_cwd=True)
        self.assertEqual(res_any["session_id"], "11112222-3333")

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
        self.assertIn("replaced_with_symlink", msg)
        self.assertTrue((repo / "AGENTS.md").is_symlink())
        self.assertEqual(os.readlink(repo / "AGENTS.md"), "CLAUDE.md")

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


if __name__ == "__main__":
    unittest.main()
