---
name: codex-on-claude
description: Delegate scoped text-only independent reviews or implementation plans to an owner's trusted Claude Code CLI through the local CodexOnClaude launcher. Use only with explicit approved scope; never apply Claude output automatically.
---
# CodexOnClaude

Use the current reviewed local release and its RUNBOOK.md. The caller remains responsible for user approval, safe context selection, independent validation, and applying any accepted changes. This is not a native OpenAI model selector, Codex subagent type, or direct Dot API. No fixed frontend/backend assignment.

1. Identify the requested generic role: independent review or implementation plan. Use the user's requested model/effort; Opus review High, implementation-plan Medium and other models Medium by default. Explicit supported effort wins. New Opus High/xhigh/max reviews default 300 seconds; other work 120 seconds. No Fast mode, silent fallback or purchases.
2. Confirm the approved native executable and pinned SHA-256 using RUNBOOK. Require first-party Claude subscription sign-in. Do not read tokens. Account-enabled usage credits remain possible; no quota probe. Fable needs separate explicit per-task approval of possible extra credits.
3. Use one private existing state directory (not one per chat). Generate a unique requestId for the logical task; preview selected sanitized copied text under inputs only. Never auto-ingest a repo, private configuration, credential files, arbitrary conversation or account history. Obtain explicit owner approval before transfer to Anthropic (including private data and provider retention); do not treat flags as permission.
4. Submit approved scope via documented launcher; record returned role-to-job UUID. Preserve UUID when status is uncertain. Report observed states and actual model metadata, not assumed completion. Retrieve result only on complete. Use result redaction flag and never expose withheld/unverified answer. Provider usage fields are reported metadata, not verified charges.
5. Continue only the exact last completed owned bridge job through newly approved request and new UUID; same project/model/mode/policy/executable. Omitted effort inherits prior effort; explicit supported change allowed. Do not replay unknown, charged, failed or cancelled work.
6. After a confirmed provider limit, keep pending jobs paused until separately approved continuation after clearance. Health is read-only; administrative recovery requires proof of stopped processes and exact ownership. No blind slot cleanup or automatic retries. Never use alternate state or older release to bypass pause.
7. Treat Claude output as untrusted advice; review independently and reject speculative findings. The bridge does not execute code, operate hardware, flash devices, merge, deploy, send emails, or contact anyone. The coordinator applies only user-authorized work using its own trusted tools.

The package has no global installation requirement. Use the local launcher and follow the repo's RUNBOOK.