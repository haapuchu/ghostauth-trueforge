# GhostAuth — Personal Breach, OAuth & Shadow-Account Kill-Switch

Built for **Code Relay 5.0 (IIT Bhubaneswar) — Agentic AI & Automation** on **TrueForge** (`truefoundry/trueforge`).

> **Core idea:** Every day, people leave 80+ third-party OAuth logins connected, ignore old accounts exposed in breaches, and miss silent auto-renewing free trials buried in inbox spam. GhostAuth runs a multi-step audit across your OAuth grants, inbox signals, and breach feeds—correlating them deterministically in Python, recovering from tool/portal failures, pausing for human approval before every irreversible revocation or DPDP/GDPR erasure request, and producing an executive report you can act on in under 2 minutes.

## Architecture

- **TrueForge Harness (`http://localhost:8790`)**: Orchestrates Gemini free-tier model routing, dynamic parallel sub-agents, context management (`preload: false`, compaction, large-tool-response offloading), `ask_user_question`, Generative UI, and compulsory human **Tool Approval** gates.
- **4 Local Streamable HTTP MCP Servers (`src/mcp/`)**:
  1. `identity-oauth-mcp` (`:8101/mcp`) — Lists connected OAuth apps, scopes, and dormancy; executes gated `revoke_oauth_grant` (simulates `CAPTCHA_OR_404` failure on legacy portals like `quickpdf.example`).
  2. `inbox-signals-mcp` (`:8102/mcp`) — Paginated inbox digest/search across 135 synthetic receipts, 2FA OTPs, upcoming trial renewals, and newsletters; executes gated `unsubscribe_sender` and `send_erasure_request` (DPDP Act 2023 / GDPR Art. 17).
  3. `breach-intel-mcp` (`:8103/mcp`) — Domain breach lookup (simulates `503 RATE_LIMIT_TIMEOUT` on `legacydocs.example` / `oldforum.example`) + vendor privacy contact discovery.
  4. `audit-verifier-mcp` (`:8104/mcp`) — Runs `skills/digital-hygiene-audit/scripts/score_audit.py` for deterministic risk correlation and persists cross-run user whitelist/SLA memory in `data/runtime_state.json`.
- **TrueForge Skill (`skills/digital-hygiene-audit/SKILL.md`)**: Progressive-disclosure playbook + failure/erasure escalation rules (`references/failure-and-erasure-playbook.md`) + deterministic scorer (`scripts/score_audit.py`).

## Quick Run (Local Free-Tier Mode)

1. Start TrueForge with localhost MCP allowlisting enabled (keeps your SQLite DB/keys intact) and verify Google Gemini is configured under **Settings → Models**:
   ```powershell
   $env:OUTBOUND_URL_ALLOWED_HOSTS = '["localhost","127.0.0.1"]'
   npx @truefoundry/trueforge@latest
   ```
   *(Or run `npm run start:trueforge`.)*
2. Install dependencies & generate synthetic fixtures:
   ```powershell
   npm install
   npm run fixtures
   ```
3. Start the 4 local MCP servers (keep running in Terminal 2):
   ```powershell
   npm run start:mcp
   ```
4. Register all MCP servers + create the `ghostauth` agent in TrueForge:
   ```powershell
   npm run setup:trueforge
   ```
5. Open `http://localhost:8790`, select **Agents → `ghostauth`**, and run:
   > *"Audit my digital footprint, catch any breached or dormant high-risk apps and silent trial traps, resolve conflicts with me first, ask my approval before revoking or sending erasure notices, and give me a <2-minute action report."*
6. Reset synthetic state anytime between demo runs:
   ```powershell
   npm run fixtures
   ```

## Smoke Test
```powershell
npm run test:mcp
```
