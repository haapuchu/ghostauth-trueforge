---
name: digital-hygiene-audit
description: Audit personal OAuth grants (or imported app lists), live HIBP + synthetic breach exposures, trial traps, and inbox usage signals; correlate deterministically inside the sandbox; recover from tool failures; pause for human approval with full legal email previews; and output a sub-2-minute executive report.
---

# Digital Hygiene & Breach Kill-Switch Playbook

Follow this exact procedure whenever running a personal digital footprint, breach, OAuth, or trial-trap audit.

## Critical Parameter Rule
- **Direct MCP `call_tool` (LLM tool call)**: ALWAYS pass tool arguments inside `"input": { ... }` — NEVER `"body"`.
- **Daytona Python Code Mode (`mcp_client.call_tool`)**: Only read-only tools are allowed in Code Mode, using `body={...}`. Write/destructive tools (`import_oauth_grants`, `save_user_preference`, `revoke_oauth_grant`, `unsubscribe_sender`, `send_erasure_request`) MUST be called directly via `call_tool(..., input={...})`, NEVER inside Daytona Code Mode.

## 0. Custom App Import (If User Provides Custom Apps / Domains)
- If the user pastes their own connected apps or domains in chat, call `import_oauth_grants` on `identity-oauth-mcp` first (`input: { grants: [...], mode: "append" | "replace" }`).
- `breach-intel-mcp` (`check_domain_breaches`) automatically queries the live public Have I Been Pwned breach catalog for non-`.example` domains and uses synthetic breach/timeout fixtures for `.example` domains.

## 1. Recall Cross-Run Memory First
- Call `recall_user_preferences` on `audit-verifier-mcp` via `call_tool` (and `memory_search` if Zep memory is active).
- Never queue apps listed in `whitelist_apps` for revocation or deletion.
- Never re-send erasure emails to domains already inside `pending_erasure_requests` within their 30-day SLA window (`PENDING_SLA`).

## 2. Deterministic Sandbox Correlation (Code Mode)
When **sandbox is enabled**, execute ONE Python script inside Daytona using `/opt/tf/skills/digital-hygiene-audit/scripts/score_audit.py`. Do NOT run `list_tools`, `get_tool_output_schema`, or separate schema-probe scripts first — all 4 tool names and schemas are already exact below. Never `cat` raw JSON files to stdout (stdout must stay compact):
```python
import asyncio, json, os, sys
skill_scripts = "/opt/tf/skills/digital-hygiene-audit/scripts"
if not os.path.isdir(skill_scripts):
    skill_scripts = "/opt/tfy/skills/digital-hygiene-audit/scripts"
sys.path.insert(0, skill_scripts)
from mcp_client import call_tool
from score_audit import score_footprint

async def main():
    memory = await call_tool("audit-verifier-mcp", "recall_user_preferences", body={})
    grants = await call_tool("identity-oauth-mcp", "list_oauth_grants", body={})
    signals = await call_tool("inbox-signals-mcp", "dump_all_inbox_signals", body={})
    whitelist = {w["domain"].lower() for w in memory.get("memory", {}).get("whitelist_apps", [])}
    domains = [g["domain"] for g in grants.get("grants", []) if g["domain"].lower() not in whitelist]
    breaches = await call_tool("breach-intel-mcp", "check_domain_breaches", body={"domains": domains})
    state = {
        "oauth_grants": grants.get("grants", []),
        "inbox_signals": signals.get("signals", []),
        "memory": memory.get("memory", {}),
    }
    print(json.dumps(score_footprint(state, breaches), indent=2))

asyncio.run(main())
```
When running **without a sandbox**, spawn parallel sub-agents (`oauth-breach-scout` and `inbox-usage-detective`) and run `run_sandboxed_risk_correlator` on `audit-verifier-mcp`.

## 3. Handle Ambiguity & Failure Drills
Read `references/failure-and-erasure-playbook.md` when encountering errors or conflicts:
- **Drill 1 (`CAPTCHA_OR_404` or `UNSUBSCRIBE_UNSUPPORTED`)**: Look up `privacy_email` via `get_vendor_privacy_contact`, then queue `send_erasure_request` with **explicit `email_subject` and `email_body` arguments** so the user can inspect the legal DPDP Act 2023 / GDPR Art. 17 notice right inside the approval prompt, and include `manual_revoke_url` in the final report.
- **Drill 2 (`RATE_LIMIT_TIMEOUT` / HTTP 503 on breach check)**: Never classify timed-out domains as Safe. Keep them flagged as `UNVERIFIED` (`UNVERIFIED_HIGH_RISK`) and include them as rows in the Action Ledger Table.
- **Drill 3 (`CONFLICT_ACTIVE_DEPENDENCY`)**: If a breached app has recent orders, invoices, or 2FA codes (last 30 days), do NOT queue `revoke_oauth_grant` automatically. Use `ask_user_question` to let the user decide first, and persist any whitelist choice via `call_tool("audit-verifier-mcp", "save_user_preference", input={...})`.

## 4. Compulsory Human Approval Before Irreversible Actions
Before executing any destructive/write action (`revoke_oauth_grant`, `send_erasure_request`, `unsubscribe_sender`):
- Invoke the gated tools directly via `call_tool(..., input={...})` (batched in parallel for `CRITICAL_BREACHED` + urgent `URGENT_TRIAL_TRAP` findings) so TrueForge's native `Allow` / `Deny` checkpoint pauses before execution.
- Always supply clear `email_subject` and `email_body` fields when invoking `send_erasure_request`.
- If the user **denies** a call, respect the denial immediately, never retry it in the same turn, and record `"Kept (user denied)"` in the Action Ledger Table.

## 5. Final `< 2-Minute` Actionable Report
End every run with a crisp report a human can review and act on in under 2 minutes:
1. **30-Second Verdict Banner**: Total apps scanned, inbox signals correlated, critical breaches found, and upcoming trial charges intercepted.
2. **Action Ledger Table**: `App | Tier | Breach / Signal Reason | Action Taken / Status` — ALWAYS include `PENDING_SLA`, `UNVERIFIED` (`LegacyDocs Viewer`, `OldForum Digest`), `Conflict / Whitelisted`, and any `Kept (user denied)` rows in the table.
3. **Failure & Recovery Notes**: Any `CAPTCHA_OR_404` -> DPDP/GDPR fallback or `UNVERIFIED` breach-feed timeouts.
4. **Next Actions (< 1 min)**: Pending 30-day SLA tickets and any manual portal links if an API failed.
