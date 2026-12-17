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

## Cross-Agent Task Handoff

Raw session logs contain model-specific encrypted reasoning blocks and incompatible tool schemas. `agentctl handoff` extracts portable task state instead:

- **Planned switch**: Maintain `.brief/STATE.md` (~50 lines) inside the active Git worktree.
- **Unplanned switch**: Run `agentctl handoff --from <agent> [--cwd <dir>] [<prefix>]`. The extractor runs offline in pure Python, locates sessions matching the working directory, aborts on multi-session ambiguity when no prefix is given, computes a SHA-256 digest of staged/unstaged diffs and untracked files, masks credential patterns, and writes a `0600` Markdown handoff brief.
- **Optional LLM summarization**: Passing `--summarize` reads `HANDOFF_LLM_BASE_URL`, `HANDOFF_LLM_API_KEY`, and `HANDOFF_LLM_MODEL` from `~/.config/agent-secrets/handoff-llm.env` (`0600`) to condense long uncompacted transcripts via an OpenAI-compatible chat completions endpoint, falling back automatically to deterministic extraction if unavailable.

## Environment Doctor Checks

`agentctl doctor` performs six role-aware checks:

1. **Rule and skill size budgets**: Verifies every compiled rule file (after expanding `@[label](path)` includes) stays below `23,500` bytes (`MEMORY.md` warns above `18,000` bytes) and total serialized skill frontmatter stays within `45,000` characters.
2. **Repository dual-rule consistency**: Verifies `AGENTS.md` symlinks are unbroken and warns if distinct regular `AGENTS.md` and `CLAUDE.md` files coexist in the same repository directory.
3. **Non-interactive shell `PATH`**: Tests clean non-login `sh -c` and compiled MCP `env.PATH` resolution for role-required binaries (`node >= 22`, etc.).
4. **Proxy bypass rules**: Confirms `NO_PROXY` / `no_proxy` includes loopback and configured private subnets when an HTTP proxy is active.
5. **Temporary disk and build caches**: Checks `/tmp` free space (`>= 1 GiB`) and verifies `GOTMPDIR`/`GOCACHE` point to configured data-disk cache directories on primary build hosts.
6. **Credential file permissions**: Uses `O_NOFOLLOW` metadata checks to verify `~/.config/agent-secrets/` is mode `0700` and secret/handoff files are mode `0600` owned by the current user.
