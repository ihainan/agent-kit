---
name: notion-cli
description: On-demand Notion search, page fetch, and MCP one-shot bridge without keeping 62 Notion MCP tools permanently enabled. Supports either NOTION_TOKEN REST calls (~/.config/agent-secrets/notion.env) or one-shot mcporter calls against https://mcp.notion.com/mcp.
---

# Notion On-Demand Skill

Keeps Notion's 62 MCP tool definitions out of daily coding sessions. Use this skill for occasional Notion searches and page reads, or enable the `notion` MCP entry temporarily in a single CLI (`agentctl mcp enable notion --agent agy`) when doing heavy multi-step Notion editing.

## Commands

```bash
# Search pages/databases via Notion REST API (uses NOTION_TOKEN in ~/.config/agent-secrets/notion.env)
python3 ~/.agents/skills/notion-cli/scripts/notion_cli.py search "Roadmap"

# Fetch a Notion page metadata & child blocks via REST API
python3 ~/.agents/skills/notion-cli/scripts/notion_cli.py page <page-id>

# Or invoke Notion's hosted OAuth MCP on-demand via mcporter (zero permanent MCP context cost)
python3 ~/.agents/skills/notion-cli/scripts/notion_cli.py mcp-call notion-search query="Roadmap"
```
