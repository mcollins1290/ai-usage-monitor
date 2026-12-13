# Development status

**Last updated:** 2026-11-27 (US Eastern)  
**Decision:** GO for development and authenticated polling; final installation remains pending Windows CI and owner desktop acceptance.

## Objective

Deliver a lightweight Windows taskbar monitor showing Codex subscription five-hour and weekly remaining quota, reset countdowns, stale readings and manual refresh. Use only the official Codex app-server for quota retrieval; never read OAuth credentials or implement direct HTTP quota retrieval in the monitor. No inference, secondary providers, automatic updates, MCP listener or automatic executable trust.

## Branch and verification

- Active branch: `feature/security-remediation`
- Preserved handover: `168885d0b8616989834e83d38d5899737600776a`
- Current local candidate: `6b6129cf055e1ffd0f24ac1f65a1bd5dda062148`
- [Windows CI run 45932899764](https://github.com/mcollins1290/ai-usage-monitor/actions/runs/45932899764): success; formatting, locked dependency tests and optimized build passed.
- Tests: 86 passed, 0 failed, 4 ignored (two child fixtures invoked by parent tests).
- Local release build: passed with no compiler warnings.
- Native child containment, descendant rejection, forced shutdown, compatibility, isolated profile and negative version-probe tests passed. Schema 2 now binds evidence to the executable path as well as version/hash/policy; tests pending CI. No version probe or approval action is exposed to users yet.

**Temporary CI policy (owner authorized):** Windows CI is manual-only on this development branch until final verification. Intermediate commits are unverified; restore push and pull-request triggers and require a successful full Windows CI run before acceptance, merging or installation. All checks remain intact.

## Completed implementation (not necessarily runtime accepted)

- [x] Upstream security review, fork and independent review.
- [x] Remove active direct OAuth/HTTP quota path, inference fallback, updater and MCP listener.
- [x] Replace the temporary authenticated launch freeze with the reviewed fail-closed compatibility gate.
- [x] Isolate primary settings, startup registry key, window classes, mutex and executable name.
- [x] Remove upstream settings/startup migration and inherited installer/uninstaller.
- [x] Wait for initialization response before sending quota request.
- [x] Bound stdout frames and output queue; drain stderr without logging contents.
- [x] Release UI state lock before polling.
- [x] Add protocol regression tests, pin Rust toolchain, pass Windows CI.

## Open security review findings

| ID | Finding | Status |
| --- | --- | --- |
| H1 | Output queue deadlock | Remediated in source; runtime tests outstanding |
| H2 | Unbounded output allocation | Remediated in source; runtime tests outstanding |
| H3 | Job Object assignment after process creation | Creation-time JOB_LIST and HANDLE_LIST implemented; synthetic lifecycle tests passed on Windows |
| H4 | Missing runtime security gate | Reviewed invocation and authenticated acceptance recorded; compatibility gate required |
| H5 | Application identity isolation | Partial; audit remaining metadata, paths and scripts |
| M1 | Canonical path / hash-to-launch race | Read-only file sharing lock held and hash rechecked through launch; directory alias races still require review |
| M2 | Independent executable version verification | Isolated profile, strict parser and negative probe tests passed in CI; real Codex positive control and approval workflow integration pending |
| M3 | Initialization handshake | Implemented and unit tested |
| M4 | Tests exercise production protocol | Implemented and unit tested |
| M5 | Upgrade-friendly compatibility records | Schema 2 binds approval to path, version, hash and policy; new regression tests pending CI; external evidence collection and explicit approval UI outstanding |
| M6 | Child environment and working directory | Partial; authenticated configuration policy unresolved |
| M7 | Sanitized actionable error categories | Approval, executable change and authentication classifications implemented; UI review outstanding |
| M8 | UI lock during polling | Remediated in source |
| L1 | Residual provider/updater code | Codex-only production refactor complete; generic wording and historical documentation remain to reconcile |
| L2 | Toolchain pinning | Implemented |

## App-server evidence

- CLI 0.166.0: earlier local authenticated quota feasibility succeeded; executable subsequently replaced.
- CLI 0.172.0: the explicitly selected local executable passed the development-only Rust external T1 entry point in a fresh synthetic profile; initialize, initialized and account/rateLimits/read completed with the expected sanitized authentication-required result, bounded shutdown, reader completion and profile cleanup. This does not establish absence of MCP, hook or plugin startup activity.
- Startup integration side effects, authenticated behavior on 0.172.0 and full T2–T8 synthetic tests remain unverified. The reviewed invocation candidate now explicitly disables the official `plugins` feature and replaces `mcp_servers` with an empty table; this passed the bounded unauthenticated external exchange, but does not substitute for authenticated acceptance or prove unsupported integrations are recognized.
- Authorized unauthenticated official-runtime batch: T1 passed; T2 and T4 remained inconclusive because configuration recognition was not demonstrated; T3, T5 and T6 remain unexecuted/inconclusive; repeated T7 lifecycle checks and T8 observer positive controls passed. No authenticated or inference activity occurred.
- Never publish local executable paths, personal configuration, account data, credentials or private logs.

## Standing development mandate (owner authorized)

Complete autonomously as far as available evidence and permissions permit:

- Path-bound compatibility approval: schema 2 committed; final CI pending.
- User-facing approval workflow: Settings status, bounded JSON evidence import, default-No explicit confirmation and revocation implemented. Final CI and UI acceptance outstanding; external evidence is an attestation, not proof of provenance.
- Legacy code removal: provider scheduler, models, rendering arrays, icons and Claude/Antigravity localization removed. Generic appearance terminology and historical documentation remain to reconcile.
- Dependency security audit: inventory and advisory assessment required; final locked build and audit required.
- Authenticated runtime verification: synthetic tests and acceptance harness can be developed autonomously; genuine local authenticated evidence and startup safety acceptance remain required. Never substitute fabricated or CI credentials.

Continue without intermediate automatic CI; restore full CI at final verification. No release, main merge, local install, or live launch gate change without acceptance.

## Next implementation milestone

1. Verify schema 2 compatibility and approval validation tests on Windows.
2. Complete version verification and approval workflow, including release provenance and fresh-profile ownership.
3. Review remaining executable alias races and output lifecycle failure cases.
4. Improve sanitized errors, remove legacy code and resolve warnings.
5. Audit dependencies, repeat Windows CI and review release candidate.
6. Complete synthetic startup verification and separately authorized local authenticated acceptance.
7. Obtain explicit approval before merge, release or installation.

## Acceptance and operating boundaries

- Every candidate must pass formatting, locked tests and Windows release compilation.
- Production launch is enabled only for a fully approved identity matching the reviewed invocation policy and completed runtime evidence.
- No automatic approval of new executable versions or hashes.
- No merge to main, release publication, repository security-setting changes or local installation without explicit approval.
- GitHub commits and CI are the durable development evidence. Update this document at each substantive milestone, recording verified results separately from pending work.
- Development in chat is turn-based; no background development is implied by this document.

## Links

- [Active branch](https://github.com/mcollins1290/ai-usage-monitor/tree/feature/security-remediation)
- [Commit history](https://github.com/mcollins1290/ai-usage-monitor/commits/feature/security-remediation/)
- [CI runs](https://github.com/mcollins1290/ai-usage-monitor/actions)
- [Changes since handover](https://github.com/mcollins1290/ai-usage-monitor/compare/168885d0b8616989834e83d38d5899737600776a...feature/security-remediation)

### Credential monitoring cleanup

Removed credential snapshot types and callbacks. Production polling now uses explicit Codex-only state and the manual authentication retry gate.

### Verification preparation

Locked dependency inventory and final audit procedure added in `docs/DEPENDENCY-AUDIT.md`; synthetic and authenticated acceptance criteria added in `docs/RUNTIME-ACCEPTANCE.md`. Neither is a completed audit or runtime pass. Corrected paused-authentication tooltip to require manual refresh without implying credential watching or an automatic retry time.

### Advisory review and documentation cleanup

Manual RustSec review completed at database revision `c9f6c91a44dbad9d71742329e9df061279f9c4be`: four package-name matches, zero applicable advisories. Automated audit and yank checks remain pending. Removed misleading upstream download, install, policy and update instructions from active user documentation. No CI triggered.

### Approval persistence correction

Approval import rejects unknown identity fields and non-file or oversized evidence. Confirmation reports success only after settings persistence; failed approval saves restore the previous in-memory identity. Failed revocation saves keep the session revoked and explicitly warn that old disk state may remain. Authenticated production-path acceptance passed for the pinned 0.172.0 executable; final Windows CI remains pending.

### Approval regression coverage

Added tests for pre-granted consent rejection, explicit approval, changed executable hash between review and confirmation, the immutable launch freeze, and oversized/malformed evidence. Tests are source additions only; execution remains pending final CI.

### Codex-only scheduler boundary

Production initialization now uses a fixed Codex-only constructor and no longer reconfigures provider selection at runtime. Reset observations and adaptive polling consume explicit Codex state. Windows CI pending.

The generalized provider constructor and three-slot display model have been removed from production. Final CI remains pending.
