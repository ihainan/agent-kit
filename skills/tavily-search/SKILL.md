---
name: tavily-search
description: Web search, URL content extraction, and site mapping via the Tavily REST API or hosted OAuth MCP without running a persistent Tavily MCP connection. Reads TAVILY_API_KEY from ~/.config/agent-secrets/tavily.env (0600) so API keys never sit in plaintext MCP URLs.
---

# Tavily Search & Extract Skill

Zero-dependency Python 3 client for Tavily's stateless REST endpoints (`search`, `extract`, `map`) plus one-shot `mcp-call` bridge. Replaces the Tavily HTTP MCP server and keeps `TAVILY_API_KEY` out of agent MCP config files.

## Credential Setup

Store `TAVILY_API_KEY=<your-key>` in `~/.config/agent-secrets/tavily.env` (`chmod 600`).

## Commands

```bash
# Search the web
python3 ~/.agents/skills/tavily-search/scripts/tavily.py search "Agent Client Protocol stdio JSON-RPC" --max-results 5

# Deep search or news search
python3 ~/.agents/skills/tavily-search/scripts/tavily.py search "Linux kernel 6.18 release" --depth advanced --topic news

# Extract clean markdown/text from one or more URLs
python3 ~/.agents/skills/tavily-search/scripts/tavily.py extract "https://agentskills.io/specification"

# Map URLs on a site
python3 ~/.agents/skills/tavily-search/scripts/tavily.py map "https://agentskills.io" --max-depth 2
```
