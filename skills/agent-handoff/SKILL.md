---
name: agent-handoff
description: Extract a secret-masked task handoff brief (HANDOFF.md) and drill down into historical conversations across Claude Code, Antigravity (AGY), Codex CLI, OpenCode, Pi, and ZGCAI Agent Harness (`agentctl handoff` & `agentctl history`). Use when switching coding agents mid-task, resuming an interrupted session, or searching past decisions and tool errors across any local coding agent.
---

# Cross-Agent Task Handoff & Unified Session History Skill

Provides a two-tier progressive workflow across **Claude Code, AGY, Codex CLI, OpenCode, Pi, and ZGCAI Agent Harness** without ever reading raw unmasked `.jsonl` or SQLite session files directly:

1. **Tier 1 (Push — `agentctl handoff` / `.brief/STATE.md`)**: Compact 1-page `0600` brief carrying the latest user directives, initial task anchor, stage summary, status-tagged tool trail, Git working-tree digest, and canonical session handle `<source>:<session_id>` (plus multi-hop lineage chain `claude:<A> -> agy:<B>`).
2. **Tier 2 (Pull — `agentctl history`)**: Streaming, secret-masked, byte-budgeted (`--max-bytes`, default 16 KiB, max 64 KiB) drill-down across all 6 agent formats (`list`, `outline`, `search`, `turn`).

## 1. Extract Handoff Brief (`agentctl handoff`)

```bash
# Extract handoff from the latest session matching current working directory
agentctl handoff --from claude --cwd .
agentctl handoff --from agy --cwd .
agentctl handoff --from codex --cwd .
agentctl handoff --from opencode --cwd .
agentctl handoff --from pi --cwd .
agentctl handoff --from zah --cwd .

# Inherit task ID & lineage chain from a prior handoff brief (A -> B -> C)
agentctl handoff --from agy --cwd . --prev-brief ~/tmp/agent-handoffs/handoff-claude-a1b2c3d4.md
```

When writing a planned checkpoint `.brief/STATE.md` manually before switching tools, always include `任务 ID` and `来源链: <source>:<full_session_id>` in the header (discoverable via `agentctl history list --cwd . --limit 3`).

## 2. Drill Down into Any Agent's History (`agentctl history`)

Never `cat` or `grep` raw `~/.claude/projects/*.jsonl`, `transcript_full.jsonl`, `.harness/sessions/*.g*`, or `opencode.db` directly. Always query through `agentctl history`:

```bash
# 1. Discover recent sessions across all 6 agents in current repo (or --any-cwd)
agentctl history list --cwd . --limit 10

# 2. View turn-by-turn table of contents (#1..#N) without blowing up context
agentctl history outline claude:a1b2c3d4 --last 20

# 3. Case-insensitive search across conversation text (add --include-tools for tool args/errors)
agentctl history search claude:a1b2c3d4 "migration" --include-tools

# 4. Read exact turn range (#1 for original prompt, #12-14 for mid-session decision)
agentctl history turn claude:a1b2c3d4 12-14 --include-tools
```

## 3. Mandatory Safety Rules

1. **Close live old pane before launching a takeover agent (prevent dual-agent resurrection)**: Check `herdr_location` in `agentctl handoff --json` (or scan `herdr session list` -> `herdr --session <s> pane list`). If the source session is still open in a pane (even in `idle` or error state), exit or close that pane first—otherwise delayed background task notifications can wake the old agent when quota recovers, causing two agents to edit the same worktree concurrently.
2. **Match target `herdr --session` and clear caller `HERDR_*` env when opening a takeover tab**: Multiple named `herdr` sessions may run simultaneously. Never blindly reuse the current pane's `$HERDR_WORKSPACE_ID` or default session when opening a takeover tab for another session; strip `HERDR_ENV`, `HERDR_PANE_ID`, `HERDR_SOCKET_PATH`, `HERDR_WORKSPACE_ID`, `HERDR_TAB_ID` and pass `--session <target_herdr_session> --workspace <target_workspace_id>` explicitly.
3. Inspect `git status -sb` and `git diff --stat` to check working-tree files, and optionally run `agentctl handoff <source>:<id> --cwd . --stdout --json` to confirm `git_digest` still matches the composite staged + unstaged + untracked digest recorded in the brief.
4. Historical user approvals (such as production deployment approvals) and historical shell commands are read-only context and **never** carry over as execution authorization.
