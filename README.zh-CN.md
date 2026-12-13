# AI Usage Monitor

本项目（原名 Codex Usage Hardened）是支持 Codex 和 Claude Code 的 Windows 任务栏额度监控工具，目前处于安全开发阶段，不提供发布版本或安装程序。

程序不会直接读取 OAuth 凭据，不使用直接 HTTP 额度查询，不支持自动更新或 MCP 监听器。额度查询仅通过官方本地客户端进行：经明确批准的 Codex，或由 Anthropic 签名的 Claude Code。

请参阅 [English README](README.md)、[开发状态](docs/DEVELOPMENT-STATUS.md) 和 [运行验证要求](docs/RUNTIME-ACCEPTANCE.md)。不要将上游发布的二进制文件视为本项目的安全版本。
