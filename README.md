# agent-kit

Zero-dependency configuration compiler, environment auditor, and cross-agent session handoff toolkit for coding agents on Linux and macOS. Maintains one neutral source of rules, skills, and MCP server definitions across Claude Code, Antigravity (AGY), OpenAI Codex CLI, OpenCode, Pi, and ZGCAI Agent Harness (CLI: `zah`) using only the Python 3.11+ standard library.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
  <img alt="Single-source compiler and six-agent configuration topology" src="docs/assets/architecture-light.svg" width="100%">
</picture>

## Overview

- **Single-source rule compilation, drift protection, and ancestor-walk convergence**: Compiles `rules/GLOBAL.md`, thin per-agent overlays (`rules/overlays/<agent>.md`), and optional machine-private rules (`GLOBAL.local.md`) into native global configuration files with a top-of-file routing banner and SHA-256 baseline drift protection (preventing silent overwrites if an agent or CLI directly edits `~/.claude/CLAUDE.md`). For project repositories, `agentctl align-repo` and `agentctl audit` enforce `AGENTS.md` as the sole regular file (`< 18 KB` target, `24 KB` hard cap) paired with a same-directory relative symlink `CLAUDE.md -> AGENTS.md`, eliminating parent-directory `CLAUDE.md` shadowing in Claude Code and duplicate `GEMINI.md` loading in Antigravity.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/rule-hierarchy-dark.svg">
  <img alt="Ancestor directory walk boundaries and canonical AGENTS.md symlink layout" src="docs/assets/rule-hierarchy-light.svg" width="100%">
</picture>

- **Single-truth skills over always-on MCP servers**: Consolidates portable zero-secret CLI skills (`agent-handoff`, `bitwarden-vault`, `tavily-search`, `notion-cli`) and shared local skills under `~/.agents/skills/`, avoiding 120+ idle MCP tool schemas in every conversation turn. Stateful MCP servers (such as `playwright`) are compiled from `mcp/servers.json` into each CLI's native JSON or TOML schema while preserving manual per-CLI toggles across `agentctl sync` runs.
- **Two-tier cross-agent task handoff and pull-based session history**: Replaces brittle full-transcript conversion with a two-tier progressive workflow powered by one streaming 6-agent parser (`lib/agentkit/history.py`). Tier 1 (`agentctl handoff` and gitignored `.brief/STATE.md`) emits a `0600` secret-masked `HANDOFF.md` brief carrying the latest `#N` user directive first, the `#1` initial task anchor, status-tagged tool trails (`ok` / `error` / `pending`), Git diff SHA-256 digests, and multi-hop `<source>:<id>` lineage. Tier 2 (`agentctl history`) provides read-only, secret-masked, byte-budgeted (`16-64 KiB`) drill-down (`list`, `outline`, `search`, `turn`) across all six local session formats on demand.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/handoff-flow-dark.svg">
  <img alt="Two-tier task handoff and pull-based six-agent session history" src="docs/assets/handoff-flow-light.svg" width="100%">
</picture>

- **Multi-host role profiles and configuration hygiene**: Adapts `$HOME`, non-interactive `PATH`, build cache paths, and proxy bypass rules across Linux servers and macOS workstations (`dev-primary`, `macos`, `k8s-ops`, `sandbox`, `office-vm`, `inference`), backed by `agentctl doctor`, `agentctl audit`, `agentctl purge-auth`, and `agentctl privacy-check`.
- **Intent-aware Antigravity Auto Mode classifier hook (`agentctl agy-auto`)**: Optional Claude-Code-style `PreToolUse` + `PostToolUse` command safety classifier for Antigravity (`agy`) with multi-turn `transcript.jsonl` context, fine-grained `:ro`/`:rw` non-composable session grants, `PostToolUse` confirmation learning, early persistent stop-intent revocation, and an ordered multi-provider LLM fallback chain with per-provider circuit breakers and transactional backup/rollback.

| Agent | Global Rules | Project Rules | Skills Discovery | MCP Configuration | Session History Store |
| --- | --- | --- | --- | --- | --- |
| Claude Code (`2.1+`) | `~/.claude/CLAUDE.md` | `CLAUDE.md -> AGENTS.md` | `~/.claude/skills/* -> ~/.agents/skills/*` | `~/.claude.json` (`mcpServers` + `projects[*]`) | `~/.claude/projects/<slug>/*.jsonl` |
| Antigravity / AGY (`1.5+`) | `~/.gemini/GEMINI.md`, `~/.gemini/AGENTS.md` | `AGENTS.md` | `~/.agents/skills/` (native) | `~/.gemini/config/mcp_config.json` | `~/.gemini/antigravity-cli/brain/<id>/.../transcript.jsonl` |
| Codex CLI (`0.177+`) | `~/.codex/AGENTS.md` | `AGENTS.md` | `~/.agents/skills/` (native) | `~/.codex/config.toml` (managed block) | `~/.codex/sessions/**/*.jsonl` |
| OpenCode (`1.x` / `2.x`) | `~/.config/opencode/AGENTS.md` | `AGENTS.md` | `~/.agents/skills/` (native in `1.19.6+`) | `~/.config/opencode/opencode.json` | `~/.local/share/opencode/opencode.db` |
| Pi (`pi-coding-agent`) | `~/.pi/agent/AGENTS.md` | `AGENTS.md` | `~/.agents/skills/` (native) | `~/.pi/agent/mcp.json` | `~/.pi/agent/sessions/**/*.jsonl` |
| ZGCAI Agent Harness (`zah`) | `~/.config/zah/AGENTS.md` | `AGENTS.md` | `~/.agents/skills/` (native) | `~/.config/zah/mcp.json` | `.harness/**/sessionlog*` (CRC32 `seg` chain) |

## Getting Started

Prerequisites: `git` and `python3 >= 3.11` on Linux or macOS.

```bash
git clone https://github.com/ihainan/agent-kit.git ~/.agent-kit
~/.agent-kit/bin/agentctl sync --role dev-primary   # or --role macos
~/.agent-kit/bin/agentctl auto-sync enable          # optional per-host background sync
~/.agent-kit/bin/agentctl doctor
~/.agent-kit/bin/agentctl audit
```

Common day-to-day commands (add `~/.agent-kit/bin` to `PATH` or symlink `agentctl` into `~/.local/bin`):

```bash
# Enable, inspect, or disable per-host automatic sync (Git hooks + Linux crontab / macOS LaunchAgent)
agentctl auto-sync status
agentctl auto-sync enable --interval 5
agentctl auto-sync disable

# Audit global skills, rule drift, and repository AGENTS.md alignment with fix commands
agentctl audit --cwd ~/workspace

# Converge a repository onto AGENTS.md + relative symlink CLAUDE.md -> AGENTS.md
agentctl align-repo /path/to/repo --clean-gemini

# Inspect or toggle an MCP server for a single CLI or across all CLIs
agentctl mcp list
agentctl mcp enable notion --agent agy
agentctl mcp disable notion --agent all

# Extract a 0600 secret-masked task handoff brief when switching agents mid-task
agentctl handoff --from claude --cwd .
agentctl handoff --from agy --cwd . --prev-brief ~/tmp/agent-handoffs/handoff-claude-a1b2c3d4.md

# Drill down into any agent's historical session (read-only, secret-masked, byte-budgeted)
agentctl history list --cwd .
agentctl history outline claude:a1b2c3d4 --last 20
agentctl history search claude:a1b2c3d4 "migration" --include-tools
agentctl history turn claude:a1b2c3d4 12-14 --include-tools

# Append an index pointer to a shared local memory file under exclusive flock
agentctl memory link --file ~/.agents/memory/workspace/MEMORY.md --entry "- [Topic](topic.md) - summary"

# Audit or scrub local agent credentials before decommissioning a shared machine
agentctl purge-auth

# Inspect, apply, or roll back the optional Antigravity intent-aware Auto Mode hook
agentctl agy-auto status
agentctl agy-auto apply --dry-run
agentctl agy-auto apply
agentctl agy-auto rollback ~/.config/agent-kit/backups/agy-auto/<timestamp>-claude-auto

# Verify zero secrets, private IPs, user paths, or deny-listed terms before git push
agentctl privacy-check
```

## Configuration

Repository layout (`~/.agent-kit/`):

```text
~/.agent-kit/
├── bin/agentctl               # Zero-dependency CLI entry point (Python 3.11+ stdlib)
├── rules/
│   ├── GLOBAL.md              # Shared cross-agent engineering rules (< 14 KB)
│   └── overlays/<agent>.md    # Thin per-agent operational deltas
├── mcp/servers.json           # Neutral MCP registry and role-based default activation
├── hosts/
│   ├── defaults.json          # Cross-platform $HOME defaults
│   └── roles/<role>.json      # Role profiles (dev-primary, macos, k8s-ops, sandbox, office-vm, inference)
├── skills/<name>/SKILL.md     # Portable zero-secret CLI skills synced into ~/.agents/skills/
├── lib/agentkit/              # Rule/MCP compiler, config auditor, handoff builder, 6-agent history parser
└── tests/                     # Unit tests covering sync, audit, handoff, and 6-format log parsing
```

Untracked local isolation directories (never committed to Git):

- `~/.config/agent-kit/local/` (`0700`): Optional machine-private rules (`rules/GLOBAL.local.md`), host overrides (`host.json`), Antigravity Auto Mode classifier provider & topology config (`agy-classifier.json`, `0600`), and custom `privacy-deny.txt` patterns.
- `~/.config/agent-secrets/` (`0700` directory, `0600` files): Local API credentials (`tavily.env`, `notion.env`, `handoff-llm.env`) read on demand by CLI skills.
- `~/.config/agent-kit/backups/` (`0700`): Timestamped backups created automatically before atomic file replacement or `--clean-gemini` cleanup.

## Documentation

- [docs/architecture.md](docs/architecture.md) — Target paths, ancestor-walk alignment, atomic merge safety, two-tier handoff protocol, and `doctor` / `audit` checks.
