---
name: bitwarden-vault
description: Query an unlocked local Bitwarden CLI vault (`bw`) without loading the 59-tool Bitwarden MCP server. Use when the user asks to check Bitwarden status, search vault items, read a username/URI/TOTP/note, or inject a secret directly into a local 0600 credential file.
---

# Bitwarden Vault Skill

Lightweight wrapper around the local `@bitwarden/cli` (`bw`) binary. Replaces the heavy 59-tool Bitwarden MCP server so vault schemas do not consume context in normal coding sessions.

## Session Resolution

`scripts/bw_vault.py` looks for `BW_SESSION` in order:
1. `BW_SESSION` environment variable
2. `~/.config/agent-secrets/bw.session` (`0600`)
3. `~/.config/bitwarden-mcp/session` (`0600`)

Never ask the user to type their Bitwarden Master Password into chat; if the vault is locked, instruct the user to run `bw unlock` in their own terminal and save the session key to `~/.config/agent-secrets/bw.session` (`chmod 600`).

## Commands

```bash
# Check vault lock status
python3 ~/.agents/skills/bitwarden-vault/scripts/bw_vault.py status

# Search vault items (prints id, name, username, URIs — never prints passwords)
python3 ~/.agents/skills/bitwarden-vault/scripts/bw_vault.py search "github"

# Read non-secret fields or masked password preview
python3 ~/.agents/skills/bitwarden-vault/scripts/bw_vault.py get <item-id> --field username
python3 ~/.agents/skills/bitwarden-vault/scripts/bw_vault.py get <item-id> --field password

# Write a secret directly into a local 0600 file without printing it to stdout/chat
python3 ~/.agents/skills/bitwarden-vault/scripts/bw_vault.py get <item-id> --field password \
  --write-file ~/.config/agent-secrets/example.env --env-var EXAMPLE_TOKEN
```
