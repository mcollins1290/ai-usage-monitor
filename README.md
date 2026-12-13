# AI Usage Monitor

Shows your Codex or Claude Code five-hour and weekly quota in the Windows taskbar. Right-click the widget or tray icon to switch between them. Formerly Codex Usage Hardened.

This is an unfinished security-focused fork of [Codex Usage Monitor](https://github.com/upstream-ray/codex-usage-monitor), distributed under the original MIT license. See LICENSE for attribution.

The monitor never reads credentials or contacts a provider itself. It asks the official local client: an explicitly approved Codex executable, or Claude Code signed by Anthropic. No release or installer is provided; see [installation](docs/installation.md). The original application's installation instructions and binaries do not apply to this fork.

See [architecture](docs/hardened-architecture.md) and [implementation plan](docs/hardening-implementation-plan.md).
