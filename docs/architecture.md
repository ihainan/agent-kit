# Architecture

## Supported Agents and Native Targets

`agentctl sync` compiles neutral definitions into each agent's native configuration layout under `$HOME` on Linux and macOS:

| Agent | Global Rules | Skills Discovery | MCP Configuration | Local Session Logs |
| --- | --- | --- | --- | --- |
| Claude Code (`2.1+`) | `~/.claude/CLAUDE.md` | `~/.claude/skills/` (symlinked entries to `~/.agents/skills/`) | `~/.claude.json` (`mcpServers` + `projects[*].mcpServers`) | `~/.claude/projects/<slug>/*.jsonl` |
| Antigravity / AGY (`1.5+`) | `~/.gemini/GEMINI.md`, `~/.gemini/AGENTS.md` | `~/.agents/skills/` (native) | `~/.gemini/config/mcp_config.json` (`mcpServers` + `disabled`) | `~/.gemini/antigravity-cli/brain/<id>/.system_generated/logs/transcript.jsonl` |
| Codex CLI (`0.177+`) | `~/.codex/AGENTS.md` | `~/.agents/skills/` (native) | `~/.codex/config.toml` (`# BEGIN AGENTCTL MCP` managed block) | `~/.codex/sessions/**/*.jsonl` |
| OpenCode (`1.x` / `2.x`) | `~/.config/opencode/AGENTS.md` | `~/.agents/skills/` (native in `1.19.6+`) | `~/.config/opencode/opencode.json` (`1.x`: `mcp.<name>.enabled`; `2.x`: `mcp.servers.<name>.disabled`) | `~/.local/share/opencode/opencode.db` |
| Pi (`pi-coding-agent`) | `~/.pi/agent/AGENTS.md` | `~/.agents/skills/` (native) | `~/.pi/agent/mcp.json` (via `pi-mcp-adapter`) | `~/.pi/agent/sessions/**/*.jsonl` |
| `zah` | `~/.config/zah/AGENTS.md` | `~/.agents/skills/` (native default) | `~/.config/zah/mcp.json` (`mcpServers`, enabled entries) | `.harness/**/sessionlog*` |

## Safe Configuration Merging

1. **Exclusive Locking and Atomic Replacement**: `agentctl sync` acquires an `fcntl.flock` lock at `~/.config/agent-kit/sync.lock`, backs up existing target files under `~/.config/agent-kit/backups/`, validates serialized JSON or TOML (`tomllib.loads`), writes a same-directory temporary file preserving permissions, and commits via `os.replace()`.
2. **Preserving Per-CLI Manual Toggles**: Managed server names are tracked in `~/.config/agent-kit/managed-state.json`. If a server already exists in a specific CLI's configuration, its local enabled/disabled state is preserved during routine `sync` runs so opening a server inside one CLI does not affect other CLIs or get overwritten unexpectedly. Passing `--reset-mcp` restores role defaults across all CLIs.
3. **Avoiding Runtime Contention on `~/.claude.json`**: Before mutating `~/.claude.json`, `agentctl` checks for running `claude` processes owned by the current user. If an active session is detected, direct file replacement is deferred with a warning unless `--force-claude` is specified.
4. **Global Git Ignore**: `agentctl sync` ensures `~/.config/git/ignore` includes `**/.brief/` so in-worktree `.brief/STATE.md` checkpoints are never accidentally staged.

## Cross-Agent Task Handoff and Unified Session History

Raw session logs contain model-specific encrypted reasoning blocks, heterogeneous schemas (200+ MB JSONL, SQLite tables, multi-generation CRC segment chains), and unmasked secrets. `agent-kit` uses a two-tier progressive architecture sharing one normalized 6-agent parser (`lib/agentkit/history.py`):

- **Planned switch (`.brief/STATE.md`)**: Maintain `.brief/STATE.md` (~50 lines, globally gitignored) with `任务 ID` and ordered `来源链` (`<source>:<full_session_id>`).
- **Unplanned switch (`agentctl handoff`)**: Extracts a `0600` Markdown brief containing the latest user directives (highest priority), initial task anchor (`#1`), compaction summary, status-tagged recent tool trail (`ok` / `error` / `pending`), Git diff SHA-256 digest, and multi-hop lineage chain (`--prev-brief` or `.brief/STATE.md`) without exposing raw filesystem log paths. Optional `--summarize` condenses via `~/.config/agent-secrets/handoff-llm.env` with offline fallback.
- **On-demand history drill-down (`agentctl history`)**: `list`, `outline`, `search`, and `turn` query any of the 6 agents using stable human-anchored turn numbers (`#1..#N`), AGY `transcript_full.jsonl` line-locked hydration, `zah` backward-linked `seg` (`prevGen` + `prevLen` + CRC32) chain validation, read-only SQLite transactions, recursive tool-argument secret redaction, and strict UTF-8 byte budgets (`--max-bytes`, default 16 KiB, max 64 KiB).

## Environment Doctor Checks

`agentctl doctor` performs six role-aware checks:

1. **Rule and skill size budgets**: Verifies every compiled rule file (after expanding `@[label](path)` includes) stays below `23,500` bytes (`MEMORY.md` warns above `18,000` bytes) and total serialized skill frontmatter stays within `45,000` characters.
2. **Repository rule standard & deep config audit (`agentctl audit`)**: Enforces `AGENTS.md` as the sole canonical project rule file paired with a same-directory relative symlink `CLAUDE.md -> AGENTS.md` (and cleans redundant `GEMINI.md` files), ensuring identical rule loading across all 6 CLIs regardless of parent directory `CLAUDE.md` files or `.git` boundary differences.
3. **Non-interactive shell `PATH`**: Tests clean non-login `sh -c` and compiled MCP `env.PATH` resolution for role-required binaries (`node >= 22`, etc.).
4. **Proxy bypass rules**: Confirms `NO_PROXY` / `no_proxy` includes loopback and configured private subnets when an HTTP proxy is active.
5. **Temporary disk and build caches**: Checks `/tmp` free space (`>= 1 GiB`) and verifies `GOTMPDIR`/`GOCACHE` point to configured data-disk cache directories on primary build hosts.
6. **Credential file permissions**: Uses `O_NOFOLLOW` metadata checks to verify `~/.config/agent-secrets/` is mode `0700` and secret/handoff files are mode `0600` owned by the current user.
