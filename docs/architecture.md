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
| ZGCAI Agent Harness (`zah`) | `~/.config/zah/AGENTS.md` | `~/.agents/skills/` (native default) | `~/.config/zah/mcp.json` (`mcpServers`, enabled entries) | `.harness/**/sessionlog*` |

## Ancestor Walk Boundaries and Canonical Repository Rules

The six supported CLIs walk ancestor directories with different stopping rules and fallback priorities:

- **Claude Code** walks from the working directory all the way to `/` (crossing `.git` boundaries) and loads `CLAUDE.md` files; it falls back to `AGENTS.md` only when zero `CLAUDE.md` files exist along the entire ancestor chain.
- **OpenCode** walks past `.git` up to `$HOME`, preferring `AGENTS.md` over `CLAUDE.md` in each directory.
- **Antigravity (AGY)**, **Codex CLI**, and **ZGCAI Agent Harness** stop at the enclosing `.git` root; AGY loads both `AGENTS.md` and `GEMINI.md` if both exist as distinct files.

To guarantee identical rule loading across all six CLIs at any directory depth:

1. Machine-wide cross-project rules live in `~/.config/agent-kit/local/rules/GLOBAL.local.md` rather than stray `CLAUDE.md` or `AGENTS.md` files in non-Git parent workspace folders.
2. Every repository directory (and sub-package rule directory) keeps `AGENTS.md` as the sole regular file (`< 18 KB` target, `24 KB` hard cap) plus a same-directory relative symlink `CLAUDE.md -> AGENTS.md`, with redundant non-symlink `GEMINI.md` files archived and removed via `agentctl align-repo --clean-gemini`.

## Safe Configuration Merging

1. **Exclusive Locking and Atomic Replacement**: `agentctl sync` acquires an `fcntl.flock` lock at `~/.config/agent-kit/sync.lock`, backs up existing target files under `~/.config/agent-kit/backups/`, validates serialized JSON or TOML (`tomllib.loads`), writes a same-directory temporary file preserving permissions, and commits via `os.replace()`.
2. **Preserving Per-CLI Manual Toggles**: Managed server names are tracked in `~/.config/agent-kit/managed-state.json`. If a server already exists in a specific CLI's configuration, its local enabled/disabled state is preserved during routine `sync` runs so opening a server inside one CLI does not affect other CLIs or get overwritten unexpectedly. Passing `--reset-mcp` restores role defaults across all CLIs.
3. **Avoiding Runtime Contention on `~/.claude.json`**: Before mutating `~/.claude.json`, `agentctl` checks for running `claude` processes owned by the current user. If an active session is detected, direct file replacement is deferred with a warning unless `--force-claude` is specified.
4. **Global Git Ignore**: `agentctl sync` ensures `~/.config/git/ignore` includes `**/.brief/` so in-worktree `.brief/STATE.md` checkpoints are never accidentally staged.
5. **Global Rule Routing Banner and SHA-256 Drift Guard**: Every compiled global rule file begins with a `MANAGED BY AGENTCTL` comment header directing LLM-driven rule edits (`Edit`/`Write`, `/learn`) to `~/.agent-kit/rules/GLOBAL.md` (zero-secret shared rules) or `~/.config/agent-kit/local/rules/GLOBAL.local.md` (machine-private rules). In addition, `managed-state.json` records the last-synced `SHA-256` and baseline text for each target rule file. If a CLI built-in command or user modifies `~/.claude/CLAUDE.md` directly, subsequent `agentctl sync` runs refuse to overwrite that file, record `~/.config/agent-kit/drift-alert.txt` (`0600`), and surface the exact unified diff via `agentctl audit` (`global/compiled_rule_drifted`) until reconciled and reset with `agentctl sync --force-rules`.
6. **Per-Host Automatic Sync Triggers (`Git Hooks` + `auto-sync`)**: Syncing into the current user's `$HOME` installs idempotent `post-commit`, `post-merge`, `post-rewrite`, and `post-checkout` hooks in `~/.agent-kit/.git/hooks/` (preserving any custom user hooks). Running `agentctl auto-sync enable` adds an opt-in per-host background trigger (a 5-minute user `crontab` entry on Linux or a `WatchPaths` + `StartInterval` `LaunchAgent` on macOS) strictly scoped to the current host user, with zero modifications to collaborating project repositories or other machines.

## Cross-Agent Task Handoff and Unified Session History

Raw session logs contain model-specific encrypted reasoning blocks, heterogeneous schemas (200+ MB JSONL, SQLite tables, multi-generation CRC segment chains), and unmasked secrets. `agent-kit` uses a two-tier progressive architecture sharing one normalized 6-agent parser (`lib/agentkit/history.py`):

- **Planned switch (`.brief/STATE.md`)**: Maintain `.brief/STATE.md` (~50 lines, globally gitignored) with task ID and ordered `<source>:<full_session_id>` lineage chain.
- **Unplanned switch (`agentctl handoff`)**: Extracts a `0600` Markdown brief containing the latest user directives (`#N`, highest priority), initial task anchor (`#1`), compaction summary, status-tagged recent tool trail (`ok` / `error` / `pending`), Git diff SHA-256 digest, and multi-hop lineage chain (`--prev-brief` or `.brief/STATE.md`) without exposing raw filesystem log paths. Optional `--summarize` condenses via `~/.config/agent-secrets/handoff-llm.env` with offline fallback.
- **On-demand history drill-down (`agentctl history`)**: `list`, `outline`, `search`, and `turn` query any of the six agents using stable human-anchored turn numbers (`#1..#N`), AGY `transcript_full.jsonl` line-locked hydration, ZGCAI Agent Harness backward-linked `seg` (`prevGen` + `prevLen` + CRC32) chain validation, read-only SQLite transactions, recursive tool-argument secret redaction, and strict UTF-8 byte budgets (`--max-bytes`, default 16 KiB, max 64 KiB).

## Environment Doctor and Deep Configuration Audit

`agentctl doctor` runs six role-aware health checks, complemented by `agentctl audit` for full-workspace drift inspection:

1. **Rule and skill size budgets**: Verifies every compiled rule file (after expanding `@[label](path)` includes) stays below `23,500` bytes (`MEMORY.md` warns above `18,000` bytes) and total serialized skill frontmatter stays within `45,000` characters.
2. **Repository rule standard and single-source skill audit (`agentctl audit`)**: Audits non-Git workspace folders, primary Git repositories, and sub-package rule directories (automatically skipping nested third-party `.git` clones, secondary worktrees by default, and container persona template directories containing `SOUL.md` + `IDENTITY.md`). Also inspects `~/.agents/skills/` and per-CLI skill directories (`~/.claude/skills/`, `~/.gemini/config/skills/`, `~/.codex/skills/`) to catch reverse symlinks, duplicate real directories, and diverged skill targets, printing exact remediation commands.
3. **Non-interactive shell `PATH`**: Tests clean non-login `sh -c` and compiled MCP `env.PATH` resolution for role-required binaries (`node >= 22`, etc.).
4. **Proxy bypass rules**: Confirms `NO_PROXY` / `no_proxy` includes loopback and configured private subnets when an HTTP proxy is active.
5. **Temporary disk and build caches**: Checks `/tmp` free space (`>= 1 GiB`) and verifies `GOTMPDIR` / `GOCACHE` point to configured data-disk cache directories on primary build hosts.
6. **Credential file permissions**: Uses `O_NOFOLLOW` metadata checks to verify `~/.config/agent-secrets/` is mode `0700` and secret, handoff, or Antigravity classifier config files (`agy-classifier.json`, `agy-openrouter-fallback.json`) are mode `0600` owned by the current user.

## Antigravity Intent-Aware Auto Mode Hook

Antigravity (`agy`) evaluates static permission rules with `Deny > Ask > Allow` precedence ahead of hooks, so any matching static `permissions.ask` rule intercepts the command before a `PreToolUse` hook can evaluate conversational intent. `agentctl agy-auto` installs a standalone stdlib hook (`lib/agentkit/agy_auto_hook.py` -> `~/.gemini/config/hooks/classifier_hook.py`) alongside empty static `permissions.ask` rules and Go-RE2-compatible hard `permissions.deny` rules:

1. **Three-tier `PreToolUse` + `PostToolUse` pipeline**:
   - **Layer 2A (Hard Redline Deny Gate)**: Runs on every `run_command` call (sandboxed and unsandboxed) with a quote-, subshell-, heredoc-, and here-string-aware scanner enforcing only catastrophic filesystem/device destruction, credential/hook self-protection, and non-exempt force-push `deny` rules (zero static `force_ask`).
   - **Layer 2B & Low-Risk Fast Path**: Deterministic restricted-POSIX allowlist for read-only inspection, local build/test tools, and configured dev/build hosts (`< 5 ms`, zero LLM calls), while routing inline code, script executions, and high-impact scopes (`host:<h>:ro`/`:rw`, `action:sudo:ro`/`:rw`, qualified k8s/git/PR/publish tags) to Layer 3.
   - **Layer 3 + `PostToolUse` Session Learning**: Reads recent human turns and subagent task briefs from `transcript.jsonl` (merging unflushed `lastUserInput` and enforcing early persistent stop-intent revocation with revocation epochs). Human-confirmed asks are promoted on `PostToolUse` (after strict composite-key, `cwd`, command-hash, and nested-cancellation checks) as non-composable individual grant records with independent TTLs.
2. **Multi-provider circuit-breaker failover**: Evaluates an ordered provider list (`primary` + `fallback_providers` in `~/.config/agent-kit/local/agy-classifier.json`, `0600`) with per-provider `CLOSED`/`OPEN`/`HALF_OPEN` breakers, non-blocking wall-clock timeouts (daemon thread + async socket shutdown within an `8.5 s` hook budget), and provider-agnostic turn/exact approval caches. Machine-specific dev/build hosts, wrappers, and exempt remotes are supplied via optional `topology` overrides in `agy-classifier.json`.
3. **Transactional manifest backup and rollback**: `agentctl agy-auto apply` acquires dual `fcntl.flock` locks, writes an exclusive `0700` backup directory under `~/.config/agent-kit/backups/agy-auto/` containing SHA-256 checksums and strict boolean `existed` flags in `manifest.json`, and commits files in safe order (`agy-classifier.json` -> `classifier_hook.py` -> `hooks.json` -> `settings.json`) with automatic rollback on mid-apply `OSError`. `agentctl agy-auto rollback <backup_dir>` pre-validates every digest and JSON file before mutating any live target.
