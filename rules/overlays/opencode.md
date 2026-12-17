## 五、当前智能体专属约定（OpenCode）

- **Bark 推送前缀**：从 OpenCode 发给用户的 Bark 通知，标题一律以 `[OpenCode]` 开头（前缀不计入标题字数限制）。
- **联网搜索顺序**：优先使用已安装的搜索类 Skill（如 `firecrawl-search` 或 `tavily-search`），仅查询公开开源信息，不携带私有业务内容。
