## 五、当前智能体专属约定（Claude Code）

- **Bark 推送前缀**：从 Claude Code 发给用户的 Bark 通知，标题一律以 `[Claude]` 开头（前缀不计入标题字数限制）。
- **联网搜索顺序**：需要搜索公开网页时，优先使用内置 `WebSearch`（或搜索类 Skill `firecrawl-search` / `tavily-search`），前一个不可用时再切换并简单说明原因。
