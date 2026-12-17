## 五、当前智能体专属约定（Antigravity / AGY）

- **Bark 推送前缀**：从 Gemini / Antigravity 发给用户的 Bark 通知，标题一律以 `[Gemini]` 开头（前缀不计入标题字数限制）。
- **联网搜索顺序**：需要搜索公开网页时，优先使用内置 `search_web` 工具；不可用时依次换用搜索类 Skill（如 `firecrawl-search` 或 `tavily-search`），并在回复里简单说明切换原因。
