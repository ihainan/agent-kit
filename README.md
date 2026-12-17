# agent-kit

Zero-dependency configuration compiler, environment doctor, and cross-agent session handoff toolkit for coding agents on Linux and macOS. Synchronizes one neutral source of rules, skills, and MCP definitions across Claude Code, Antigravity (AGY), OpenAI Codex CLI, OpenCode, Pi, and `zah`.

## Overview

- **Single source for global and project rules**: Compiles `rules/GLOBAL.md` plus thin per-agent overlays into native rule files (`CLAUDE.md`, `GEMINI.md`, `AGENTS.md`) and aligns dual-rule repositories with POSIX relative symlinks (`AGENTS.md -> CLAUDE.md`).
- **Shared skills over heavy MCP**: Consolidates `SKILL.md` packages under `~/.agents/skills/` (including lightweight CLI skills for Bitwarden, Tavily, and Notion) while compiling stateful MCP servers (such as Playwright) into Claude JSON, AGY JSON, Codex TOML, OpenCode 1.x/2.x JSON, Pi JSON, and `zah` JSON.
- **Fast cross-agent task handoff**: Extracts compact, secret-masked `HANDOFF.md` summaries offline in seconds from Claude Code, AGY, Codex, OpenCode, Pi, and `zah` session logs, with optional OpenAI-compatible LLM summarization (`--summarize`).
- **Role-based multi-host setup**: Adapts `$HOME`, non-interactive `PATH`, build cache paths, and proxy bypass lists across Linux servers and macOS machines without storing credentials in Git.

## Getting Started

Prerequisites: `git` and `python3 >= 3.11` on Linux or macOS.

```bash
git clone https://github.com/ihainan/agent-kit.git ~/.agent-kit
~/.agent-kit/bin/agentctl sync --role dev-primary   # or --role macos
~/.agent-kit/bin/agentctl doctor
```

Common commands:

```bash
# Switch tasks across agents from the current project directory
agentctl handoff --from claude --cwd .
agentctl handoff --from agy --cwd . --summarize

# Toggle an MCP server for one CLI or across all CLIs
agentctl mcp list
agentctl mcp enable notion --agent agy
agentctl mcp disable notion --agent all

# Align an existing repository's AGENTS.md -> CLAUDE.md symlink
agentctl align-repo /path/to/repo

# Append a pointer to a shared memory index under file lock
agentctl memory link --file ~/.agents/memory/ai-workspace/MEMORY.md --entry "- [Topic](topic.md) — summary"

# Verify zero private data or secrets before pushing
agentctl privacy-check
```

## Configuration

- `rules/GLOBAL.md` and `rules/overlays/<agent>.md`: Shared engineering rules and per-agent deltas.
- `mcp/servers.json`: Neutral MCP server definitions and role-based default activation (`enabled_roles`). Manual per-CLI toggles are preserved across `agentctl sync` runs unless `--reset-mcp` is passed.
- `hosts/defaults.json` and `hosts/roles/<role>.json`: Role profiles (`dev-primary`, `macos`, `k8s-ops`, `sandbox`, `office-vm`, `inference`).
- `~/.config/agent-kit/local/` (outside Git, `0700`): Optional machine-private rules (`rules/GLOBAL.local.md`), host overrides (`host.json`), and `privacy-deny.txt` terms.
- `~/.config/agent-secrets/` (outside Git, `0700` dir / `0600` files): Local credential files (`tavily.env`, `notion.env`, `handoff-llm.env`).

## Documentation

- [docs/architecture.md](docs/architecture.md): Target paths, config merge safety, handoff format, and `doctor` checks.
