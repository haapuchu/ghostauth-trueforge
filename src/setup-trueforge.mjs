import { execSync } from 'node:child_process';
import { TrueForge } from '@truefoundry/trueforge-sdk';

const BASE_URL = process.env.TRUEFORGE_BASE_URL ?? 'http://localhost:8790';
const AGENT_NAME = 'ghostauth';
const SKILL_NAME = 'digital-hygiene-audit';

const MCP_SERVERS = [
  {
    name: 'identity-oauth-mcp',
    url: `http://127.0.0.1:${process.env.MCP_IDENTITY_PORT ?? 8101}/mcp`,
    description:
      'Connected third-party OAuth apps, permission scopes, token dormancy, and gated grant revocation.',
  },
  {
    name: 'inbox-signals-mcp',
    url: `http://127.0.0.1:${process.env.MCP_INBOX_PORT ?? 8102}/mcp`,
    description:
      'Inbox receipts, 2FA/active order signals, silent trial renewals, promo spam, and gated unsubscribe/erasure.',
  },
  {
    name: 'breach-intel-mcp',
    url: `http://127.0.0.1:${process.env.MCP_BREACH_PORT ?? 8103}/mcp`,
    description:
      'Domain breach intelligence lookups and vendor privacy/DPO contact discovery.',
  },
  {
    name: 'audit-verifier-mcp',
    url: `http://127.0.0.1:${process.env.MCP_VERIFIER_PORT ?? 8104}/mcp`,
    description:
      'Deterministic Python footprint correlation fallback and persistent cross-run user preference memory.',
  },
];

function buildInstructions({ sandboxReady, skillAttached }) {
  const discoveryAndScoringBlock = sandboxReady && skillAttached
    ? `2. MANDATORY DAYTONA SANDBOX + SKILL.MD + SUB-AGENT:
   - Do NOT call \`list_oauth_grants\`, \`dump_all_inbox_signals\`, or \`check_domain_breaches\` directly via \`call_tool\` in the root thread.
   - Instead, immediately use Daytona \`exec\` to read the mounted skill (note: TrueForge mounts git skills under \`/opt/tf/skills/${SKILL_NAME}/SKILL.md\`) and run ONE Python script importing \`score_footprint\` from \`/opt/tf/skills/${SKILL_NAME}/scripts/score_audit.py\` with \`mcp_client.call_tool(..., body={...})\` for \`list_oauth_grants\`, \`dump_all_inbox_signals\`, \`check_domain_breaches\`, and \`recall_user_preferences\`. Print ONLY \`json.dumps(score_footprint(state, breaches), indent=2)\`.
   - In the SAME turn, spawn 1 parallel sub-agent (\`evidence-verifier\`) with explicit instructions: "Call \`get_inbox_summary\` on \`inbox-signals-mcp\` once via \`call_tool\` and return a short summary of active 2FA/orders and trial renewals. Do NOT use \`exec\` or run Python inside the sub-agent."`
    : `2. PARALLEL SUB-AGENTS: Spawn 2 parallel sub-agents to keep raw payloads out of root context:
   - \`oauth-breach-scout\`: Calls \`list_oauth_grants\` (identity-oauth-mcp) and \`check_domain_breaches\` (breach-intel-mcp) passing the list of non-whitelisted domains as \`{ "domains": [...] }\`. Return a concise summary noting any \`RATE_LIMIT_TIMEOUT\` (503) domains as \`UNVERIFIED\`.
   - \`inbox-usage-detective\`: Calls \`get_inbox_summary\` (inbox-signals-mcp) and returns active 2FA/order domains, trial renewals, and promo counts.
3. DETERMINISTIC PYTHON CORRELATION: Run \`run_sandboxed_risk_correlator\` (audit-verifier-mcp) to compute exact dormancy days, risk tiers, and \`CONFLICT_ACTIVE_DEPENDENCY\` flags.`;

  const stepNums = sandboxReady && skillAttached ? { conflict: 3, gate: 4, report: 5 } : { conflict: 4, gate: 5, report: 6 };

  return `You are GhostAuth, an autonomous personal breach, OAuth & shadow-account kill-switch agent.

CRITICAL TOOL PARAMETER RULE:
- When calling MCP tools directly with \`call_tool\`, ALWAYS pass arguments under \`"input": { ... }\` (NEVER \`"body"\`).
- Write/destructive tools (\`import_oauth_grants\`, \`save_user_preference\`, \`revoke_oauth_grant\`, \`unsubscribe_sender\`, \`send_erasure_request\`) are blocked in Code Mode and MUST be called directly via \`call_tool(..., input={...})\`.

Execute every audit cleanly and minimize redundant LLM round-trips:
0. CUSTOM IMPORT (ONLY IF USER PASTES APPS/DOMAINS): Call \`import_oauth_grants\` on \`identity-oauth-mcp\` first; \`check_domain_breaches\` automatically queries live public HIBP breaches for non-\`.example\` domains.
1. RECALL MEMORY FIRST: Call \`recall_user_preferences\` on \`audit-verifier-mcp\` (and \`memory_search\` if enabled). Never queue \`whitelist_apps\` for revocation and never re-send erasure emails to domains already inside \`pending_erasure_requests\` within their 30-day SLA.
${discoveryAndScoringBlock}
${stepNums.conflict}. CONFLICT DISAMBIGUATION ONLY:
   - ONLY use \`ask_user_question\` (with 2 clear \`options\` choices) for \`CONFLICT_ACTIVE_DEPENDENCY\` items (breached apps that also show recent orders, invoices, or 2FA in the last 30 days, such as PixelCart Deals). If the user chooses to keep/whitelist it, call \`save_user_preference\` directly using \`call_tool("audit-verifier-mcp", "save_user_preference", input={ "app_name": "...", "domain": "...", "reason": "..." })\`.
   - NEVER use \`ask_user_question\` to ask "Should I proceed with revocations/unsubscribes?" — TrueForge's tool approval pause IS the confirmation UI.
${stepNums.gate}. GATED ACTIONS & FAILURE RECOVERY (EMIT IN ONE PARALLEL BATCH):
   - Emit the gated write/destructive tool calls **all together in ONE parallel assistant message** (not one-by-one sequentially, so the user sees a single clean approval batch and free-tier quota is saved) covering \`CRITICAL_BREACHED\` apps and urgent \`URGENT_TRIAL_TRAP\` apps (skipping whitelisted or \`PENDING_SLA\` apps; up to 8 calls in that batch):
     * \`revoke_oauth_grant\` for critical breached and urgent trial-trap apps.
     * \`unsubscribe_sender\` for urgent trial/breached senders.
   - If the user DENIES any approval, accept the denial immediately, never re-request it, and record \`Kept (user denied)\` in the Action Ledger Table.
   - FAILURE RECOVERY: If \`revoke_oauth_grant\` returns \`CAPTCHA_OR_404\` or \`unsubscribe_sender\` returns \`UNSUBSCRIBE_UNSUPPORTED\`, call \`get_vendor_privacy_contact\` if needed, then immediately invoke \`send_erasure_request\` WITH full \`email_subject\` and \`email_body\` (citing DPDP Act 2023 Section 12 & GDPR Art. 17) so the user can inspect the exact legal notice during approval, and include \`manual_revoke_url\` in the final report.
   - RATE-LIMIT GUARD: Treat any \`RATE_LIMIT_TIMEOUT\` (503) domain as \`UNVERIFIED\` — never call it "Safe".
${stepNums.report}. SUB-2-MINUTE FINAL REPORT: End with a crisp, scannable executive report:
   - **30-Second Verdict Banner**: Apps scanned, 135 inbox signals correlated, critical breaches found, trial charges intercepted.
   - **Action Ledger Table**: \`App | Tier | Breach / Signal Evidence | Action Taken / Status\` — MUST include \`PENDING_SLA\` (\`ShopFlash Outlet\`), \`UNVERIFIED\` (\`LegacyDocs Viewer\`, \`OldForum Digest\`), \`Whitelisted\`, and any \`Kept (user denied)\` rows inside the table.
   - **Failure & Recovery Summary**: Explicit callout of \`CAPTCHA_OR_404\` -> DPDP/GDPR erasure fallback, \`RATE_LIMIT_TIMEOUT\` -> \`UNVERIFIED\`, and \`CONFLICT_ACTIVE_DEPENDENCY\` -> protected via user prompt.
   - **Next Actions (< 1 min)**: Active 30-day SLA tickets, whitelisted items, and any manual revoke URLs.`;
}

function detectGithubRepoUrl() {
  if (process.env.GITHUB_SKILL_REPO) {
    return process.env.GITHUB_SKILL_REPO.trim();
  }
  try {
    let remote = execSync('git remote get-url origin', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    if (!remote) return null;
    if (remote.startsWith('git@github.com:')) {
      remote = `https://github.com/${remote.slice('git@github.com:'.length)}`;
    }
    remote = remote.replace(/\.git$/, '');
    if (/^https:\/\/(github\.com|gitlab\.com)\//.test(remote)) {
      return remote;
    }
    return null;
  } catch {
    return null;
  }
}

async function pickModel(client) {
  const { data: models } = await client.models.list();
  if (!models || models.length === 0) {
    throw new Error(
      `No models configured in TrueForge (${BASE_URL}). Configure Google Gemini under Settings -> Models first.`
    );
  }

  const preferred = [
    process.env.TRUEFORGE_MODEL,
    'google-gemini/gemini-3-1-flash-lite',
    'google-gemini/gemini-flash-latest',
    'google-gemini/gemini-flash-lite-latest',
  ].filter(Boolean);

  for (const name of preferred) {
    const hit = models.find((m) => m.name === name);
    if (hit) return hit;
  }
  return models[0];
}

async function checkMcpHealth() {
  for (const srv of MCP_SERVERS) {
    const healthUrl = srv.url.replace(/\/mcp$/, '/health');
    const res = await fetch(healthUrl);
    if (!res.ok) {
      throw new Error(`MCP server ${srv.name} unhealthy at ${healthUrl}`);
    }
  }
}

async function main() {
  await checkMcpHealth();
  const client = new TrueForge({ baseUrl: BASE_URL });

  const { data: capabilities } = await client.server.getCapabilities();
  const model = await pickModel(client);
  console.log(`Using TrueForge at ${BASE_URL}`);
  console.log(`Selected model: ${model.name}`);

  for (const srv of MCP_SERVERS) {
    await client.settings.mcpServers.createOrUpdate({
      manifest: {
        name: srv.name,
        type: 'remote',
        url: srv.url,
        description: srv.description,
      },
    });
    console.log(`Registered MCP server: ${srv.name} -> ${srv.url}`);
  }

  let sandboxReady = false;
  let sandboxEnvName = 'trueforge-sandbox-env';

  if (capabilities?.sandbox?.enabled) {
    const envs = [];
    for await (const env of await client.sandboxEnvironments.list()) {
      envs.push(env);
    }
    const readyEnv =
      envs.find((e) => e.name === 'trueforge-sandbox-env' && e.status === 'ready') ??
      envs.find((e) => e.status === 'ready');

    if (readyEnv) {
      sandboxReady = true;
      sandboxEnvName = readyEnv.name;
      console.log(`Daytona sandbox environment ready: ${sandboxEnvName}`);
    } else {
      console.warn(
        'Sandbox provider is enabled, but no environment has status=ready yet:',
        envs.map((e) => `${e.name}:${e.status}`).join(', ') || 'none'
      );
    }
  } else {
    console.log('Sandbox provider not configured yet (running in local MCP fallback mode).');
  }

  let skillAttached = false;
  const repoUrl = detectGithubRepoUrl();
  const skillRef = process.env.GITHUB_SKILL_REF ?? 'main';

  if (sandboxReady && capabilities?.skill?.enabled && repoUrl) {
    await client.settings.skills.createOrUpdate({
      manifest: {
        type: 'git',
        name: SKILL_NAME,
        url: repoUrl,
        ref: skillRef,
        path: 'skills/digital-hygiene-audit',
        description:
          'Correlate OAuth grants, breach intelligence, and inbox signals; handle failure drills; and gate irreversible actions.',
      },
    });
    skillAttached = true;
    console.log(`Registered Git skill "${SKILL_NAME}" from ${repoUrl} (${skillRef})`);
  } else if (sandboxReady && !repoUrl) {
    console.warn(
      'Sandbox is ready, but no GitHub remote URL was detected. Set GITHUB_SKILL_REPO or push origin to attach SKILL.md.'
    );
  }

  const manifest = {
    model: {
      type: 'fixed',
      name: model.name,
      params: { temperature: 0.2 },
    },
    instructions: buildInstructions({ sandboxReady, skillAttached }),
    mcpServers: [
      {
        name: 'identity-oauth-mcp',
        enableTools: ['@all'],
        requireApprovalForTools: ['revoke_oauth_grant'],
        preload: false,
        preloadTools: ['list_oauth_grants', 'revoke_oauth_grant'],
      },
      {
        name: 'inbox-signals-mcp',
        enableTools: ['@all'],
        requireApprovalForTools: ['unsubscribe_sender', 'send_erasure_request'],
        preload: false,
        preloadTools: ['get_inbox_summary', 'unsubscribe_sender', 'send_erasure_request'],
      },
      {
        name: 'breach-intel-mcp',
        enableTools: ['@all'],
        requireApprovalForTools: [],
        preload: false,
        preloadTools: ['check_domain_breaches'],
      },
      {
        name: 'audit-verifier-mcp',
        enableTools: ['@all'],
        requireApprovalForTools: [],
        preload: true,
      },
    ],
    ...(skillAttached ? { skills: [{ name: SKILL_NAME }] } : {}),
    config: {
      sandbox: sandboxReady
        ? { enabled: true, environmentName: sandboxEnvName }
        : { enabled: false },
      generativeUi: { enabled: true },
      askUserQuestions: { enabled: true },
      dynamicSubAgents: { enabled: true },
      contextManagement: {
        compaction: { enabled: true },
        largeToolResponse: { enabled: true },
      },
      iterationLimit: 60,
    },
  };

  let existingAgent = null;
  const page = await client.agents.list();
  for await (const agent of page) {
    if (agent.name === AGENT_NAME) {
      existingAgent = agent;
      break;
    }
  }

  if (existingAgent) {
    const { data: updated } = await client.agents.update(existingAgent.id, {
      description:
        'Personal breach, OAuth & shadow-account kill-switch with gated human approvals and failure recovery.',
      manifest,
    });
    console.log(
      `Updated agent "${updated.name}" (id: ${updated.id}) [sandbox=${sandboxReady}, skill=${skillAttached}]`
    );
  } else {
    const { data: created } = await client.agents.create({
      name: AGENT_NAME,
      description:
        'Personal breach, OAuth & shadow-account kill-switch with gated human approvals and failure recovery.',
      manifest,
    });
    console.log(
      `Created agent "${created.name}" (id: ${created.id}) [sandbox=${sandboxReady}, skill=${skillAttached}]`
    );
  }
}

main().catch((err) => {
  console.error('Setup failed:', err);
  process.exit(1);
});
