# CodexOnClaude

A dependency-free, local bridge that lets a coordinating coding assistant delegate explicitly approved **text-only work to Claude Code**. Start an independent Claude reviewer, request an implementation plan, collect its report, and optionally continue the same owned session. The coordinator stays responsible for verifying advice, applying any accepted changes and testing.

This is an original implementation, not an official OpenAI or Anthropic plugin. It does not depend on any third-party bridge code, expose a public API, create a new native Codex subagent type, or provide access to ChatGPT Dots. A coordinator with access to the local computer may invoke the launcher. It does not give Claude tools, hardware access, a terminal, working repository access, or permission to edit code.

## What it provides

- Exact model selection and explicit effort control. Default: Opus review **high**, implementation plan **medium**, other models **medium**. Explicit supported effort overrides win. Opus high/xhigh/max reviews have a 300s default timeout; other work defaults to 120s, with an explicit bounded override.
- One local private state directory per deployment, three concurrent workers by default (configurable up to six), 24 waiting jobs. Distinct request UUIDs make duplicate submissions idempotent.
- Independent reviewer or implementation-plan roles; no fixed frontend/backend split. Assign the right model to each task, not a hardcoded owner role.
- A local no-network preview, explicitly selected text files, approved input digest, and a bounded isolated execution directory.
- Structured result receipts, exact provider-model attribution, status, cancellation and same-session follow-up. Omitted effort on a follow-up inherits the prior effort; explicit supported changes are allowed within the same model/project/mode/policy.
- Rate-limit pause with explicit queue resumption, no wrapper-level automatic replay of uncertain requests, and conservative administrator-confirmed local result/slot recovery.
- Local safety checks: pinned native Claude executable, subscription auth check, tool-free execution, no configured MCP servers, no browser, no shell evaluation, no Fast mode, no model-access fallback request, credential-pattern guard and output redaction.

## Requirements

- Node.js 20+ (no npm dependencies or installation scripts).
- A native Claude Code executable from the [official installation instructions](https://code.claude.com/docs/en/setup), independently verified and pinned by SHA-256.
- A supported Claude Code version providing restricted/safe mode and the required flags. The development environment used CLI 2.1.358. Flag availability and provider behavior can vary: see [Claude Code CLI reference](https://code.claude.com/docs/en/cli-reference) and [environment variables](https://code.claude.com/docs/en/env-vars).
- An existing owner-controlled first-party Claude subscription sign-in. The bridge checks documented auth status fields and refuses API-key, third-party or unknown billing. It never extracts or stores credentials.

Subscription sign-in **does not guarantee remaining included usage or disabled usage credits**. If your account already enables extra usage, the provider may bill beyond included limits. The bridge does not check quota by issuing paid probes, buy credits, or alter billing settings. Fable may consume additional usage credits and requires specific separate per-task owner approval. See [Claude usage credits](https://support.claude.com/en/articles/12429409-manage-usage-credits-for-paid-claude-plans) and [Fable on your plan](https://support.claude.com/en/articles/15424964-claude-fable-models-on-your-plan).

## Quick start

Read [RUNBOOK.md](RUNBOOK.md) for a portable setup and exact commands. The state directory must be private and outside the repository; copy config.example.json into that directory as config.json. All request JSON and explicitly approved text copies belong in that state's inputs/ folder; never put private project files in this repository.

A generic **illustrative** request, not authorization to submit:

~~~json
{
  "requestId": "<new UUIDv4>",
  "project": "synthetic-demo",
  "mode": "review",
  "model": "claude-opus-5-6",
  "task": "Identify the boundary error in an invented toy function.",
  "files": [],
  "scopeApproved": false
}
~~~

Omit effort and timeout to use defaults. The local preview does not invoke Claude. Only set scopeApproved true and pass --approve-live after the owner directly approves sharing the exact data with Anthropic. Determine the actual supported model IDs from [Anthropic's model documentation](https://platform.claude.com/docs/en/about-claude/models/choosing-a-model); an allowlisted ID is not proof of account entitlement. A provider response for an exact ID is accepted only if exclusive usage metadata identifies that ID; no silent alias/model substitution.

Commands (replace placeholders with actual validated absolute paths and returned job UUIDs):

~~~text
node bridge.mjs preview <state-dir> <request.json>
node bridge.mjs submit <state-dir> <request.json> <native-claude-executable> <trusted-sha256> --approve-live
node bridge.mjs health <state-dir>
node bridge.mjs status <state-dir> <job-uuid>
node bridge.mjs result <state-dir> <job-uuid>
node bridge.mjs cancel <state-dir> <job-uuid>
~~~

For follow-up, create a new approved request UUID and set resume to the exact last completed bridge job UUID, with the same project, model, mode, policy and executable. Do not resume arbitrary external Claude sessions.

Recovery commands are deliberately conservative and administrator-confirmed. Do not use them to resurrect uncertain charged work or reset a quota pause without confirmation. See [RUNBOOK.md](RUNBOOK.md).

## Security and trust boundaries

- The coordinator must enforce informed owner approval for every transfer of sensitive/private code. scopeApproved and --approve-live are assertions of prior approval, not a mechanism to obtain approval. The launcher sends only materialized approved text via stdin and does not automatically read the rest of a repository.
- Requested CLI restrictions are not an operating-system sandbox. Managed administrative settings and provider behavior may still apply. Never place sensitive or confidential context in the selected material without appropriate approval and redaction. Pattern matching is not complete secret detection.
- The launcher works under your local account. Its private state contains plaintext job inputs, redacted validated results and provenance. The Claude CLI may persist the provider conversation in its own normal session storage. Protect the state with OS access controls and do not publish or serve it. The bridge trusts the local state owner; it does not provide a hostile-same-user isolation boundary.
- A provider job can be in flight even when the wrapper cannot prove its final outcome. Unknown or interrupted process/receipt recovery fails closed and may retain a slot until an administrator checks it. No fully automated crash recovery or automatic charge replay. Do not migrate state across incompatible policy versions.
- Reported model usage and numeric token/cost fields are provider metadata, not verified billing, quota, or actual credit savings. The provider/CLI may have internal retries. Exact model rejection never replays automatically.
- The launcher is a review and plan assistant, not hardware automation, a firmware programmer, an autonomous executor, or a deployment service. Treat every returned answer as untrusted input.

## Testing

~~~text
node --test bridge.test.mjs
node preflight.mjs
~~~

The regression suite uses mock responses and local synthetic subprocesses only. It does **not** call Claude or consume model allowance. The distribution preflight scans the intended repository inventory for unexpected files, private path literals and credential-like material without printing matched secrets. It is defense-in-depth; review the intended Git diff before publication.

For external implementation guidance, optionally use [SKILL.md](SKILL.md) as a local document. No automatic skill or global settings installation is necessary.

## License

MIT — see [LICENSE](LICENSE).