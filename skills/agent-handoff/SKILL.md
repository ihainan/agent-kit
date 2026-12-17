---
name: agent-handoff
description: Extract a secret-masked task handoff brief (HANDOFF.md) offline from local Claude Code, Antigravity (AGY), Codex CLI, OpenCode, Pi, or zah session logs. Use when switching coding agents mid-task, resuming a disconnected/quota-exhausted session, or inspecting recent cross-agent work in a repository.
---

# Cross-Agent Task Handoff Skill

Extracts compact, secret-masked `HANDOFF.md` summaries (`0600`) from local session logs across **Claude Code, AGY, Codex CLI, OpenCode, Pi, and `zah`** without requiring network or LLM calls by default (optional `--summarize` condenses long uncompacted transcripts via an OpenAI-compatible endpoint).

## Commands

```bash
# Extract handoff from the latest session in the current working directory
python3 ~/.agent-kit/bin/agentctl handoff --from claude --cwd .
python3 ~/.agent-kit/bin/agentctl handoff --from agy --cwd .
python3 ~/.agent-kit/bin/agentctl handoff --from codex --cwd .
python3 ~/.agent-kit/bin/agentctl handoff --from opencode --cwd .
python3 ~/.agent-kit/bin/agentctl handoff --from pi --cwd .
python3 ~/.agent-kit/bin/agentctl handoff --from zah --cwd .

# Specify an explicit session ID prefix and output path
python3 ~/.agent-kit/bin/agentctl handoff --from claude 2698a129 -o ~/tmp/handoff-2698a129.md

# Optional LLM summarization (reads ~/.config/agent-secrets/handoff-llm.env; falls back offline on failure)
python3 ~/.agent-kit/bin/agentctl handoff --from claude --cwd . --summarize
```

## Safety Rules

1. Confirm the previous agent process and its background commands have stopped before editing files in the same Git worktree.
2. Historical user approvals recorded in old sessions (such as production deployment approvals) are context only and never carry over automatically.
