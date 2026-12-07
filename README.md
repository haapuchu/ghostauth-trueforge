# GhostAuth — Personal Breach, OAuth & Shadow-Account Kill-Switch

Built for **Code Relay 5.0 (IIT Bhubaneswar) — Agentic AI & Automation** on **TrueForge** (`truefoundry/trueforge`).

> **Core idea:** Every day, people leave 80+ third-party OAuth logins connected, ignore old accounts exposed in breaches, and miss silent auto-renewing free trials buried in inbox spam. GhostAuth runs a multi-step audit across your OAuth grants, inbox signals, and breach feeds—correlating them deterministically in Python, recovering from tool/portal failures, pausing for human approval before every irreversible revocation or DPDP/GDPR erasure request, and producing an executive report you can act on in under 2 minutes.

## Architecture

- **TrueForge Harness (`http://localhost:8790`)**: Orchestrates Gemini free-tier model routing, dynamic parallel sub-agents, context management (`preload: false`, compaction, large-tool-response offloading), `ask_user_question`, Generative UI, and compulsory human **Tool Approval** gates.
- **4 Local Streamable HTTP MCP Servers (`src/mcp/`)**:
  1. `identity-oauth-mcp` (`:8101/mcp`) — Lists connected OAuth apps, scopes, and dormancy; supports `import_oauth_grants` for pasting custom app lists; executes gated `revoke_oauth_grant` (simulates `CAPTCHA_OR_404` failure on legacy portals like `quickpdf.example`).
  2. `inbox-signals-mcp` (`:8102/mcp`) — Paginated inbox digest/search + 65 KB `dump_all_inbox_signals` across 135 synthetic receipts, 2FA OTPs, upcoming trial renewals, and newsletters; executes gated `unsubscribe_sender` and `send_erasure_request` (with full DPDP Act 2023 / GDPR Art. 17 `email_subject` & `email_body` previewed during approval).
  3. `breach-intel-mcp` (`:8103/mcp`) — Checks synthetic `.example` breach/timeout fixtures (`503 RATE_LIMIT_TIMEOUT` on `legacydocs.example` / `oldforum.example`) **plus** live public Have I Been Pwned (`/api/v3/breaches`) lookup for real domains, and vendor privacy contact discovery.
  4. `audit-verifier-mcp` (`:8104/mcp`) — Deterministic Python footprint correlation fallback and persistent cross-run user preference memory in `data/runtime_state.json`.
- **GhostAuth Forensic Web Console (`web/` via `@truefoundry/trueforge-sdk`)**: Archival forensic security UI (`http://localhost:5173`) displaying the live 28-app Connected Footprint Ledger, 30d DPDP/GDPR SLA tracker, custom domain live HIBP import, real-time TrueForge/Daytona SSE telemetry, interactive conflict disambiguation cards, and `Allow / Deny` tool approval gates with legal email previews.
- **TrueForge Skill & Daytona Sandbox (`skills/digital-hygiene-audit/SKILL.md`)**: Mounted into TrueForge's Daytona sandbox (`/opt/tf/skills/digital-hygiene-audit`), running [score_audit.py](skills/digital-hygiene-audit/scripts/score_audit.py) via TrueForge Code Mode (`mcp_client.call_tool`).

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
5. Launch the **GhostAuth Forensic Web Console** in Terminal 3:
   ```powershell
   npm --prefix web install
   npm run start:ui
   ```
   Open **`http://localhost:5173`** and click **Run Footprint Audit** (or inspect TrueForge's native runtime UI at `http://localhost:8790`).
6. Reset synthetic state anytime between demo runs (or click **Reset Demo** in the top bar):
   ```powershell
   npm run fixtures
   ```

## Smoke Test
```powershell
npm run test:mcp
```
