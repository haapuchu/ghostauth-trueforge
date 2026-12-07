import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { startIdentityOAuthServer } from '../src/mcp/identity-oauth-server.mjs';
import { startInboxSignalsServer } from '../src/mcp/inbox-signals-server.mjs';
import { startBreachIntelServer } from '../src/mcp/breach-intel-server.mjs';
import { startAuditVerifierServer } from '../src/mcp/audit-verifier-server.mjs';

async function connectMcp(url) {
  const client = new Client({ name: 'ghostauth-smoke-test', version: '0.1.0' });
  const transport = new StreamableHTTPClientTransport(new URL(url));
  await client.connect(transport);
  return { client, transport };
}

function parseToolText(res) {
  assert.ok(res.content?.[0]?.text, 'Expected text payload in MCP tool response');
  return JSON.parse(res.content[0].text);
}

async function main() {
  execSync('python scripts/generate_fixtures.py', { stdio: 'inherit' });

  const servers = await Promise.all([
    startIdentityOAuthServer(8201),
    startInboxSignalsServer(8202),
    startBreachIntelServer(8203),
    startAuditVerifierServer(8204),
  ]);

  try {
    // 1. identity-oauth-mcp (list, CAPTCHA_OR_404 drill, and custom OAuth import)
    const idMcp = await connectMcp('http://127.0.0.1:8201/mcp');
    const idTools = await idMcp.client.listTools();
    assert.equal(idTools.tools.length, 4);
    const grants = parseToolText(
      await idMcp.client.callTool({ name: 'list_oauth_grants', arguments: {} })
    );
    assert.equal(grants.count, 28);

    const quickPdfFail = await idMcp.client.callTool({
      name: 'revoke_oauth_grant',
      arguments: { grant_id: 'oauth-002', reason: 'Smoke test failure drill 1' },
    });
    assert.equal(quickPdfFail.isError, true);
    assert.equal(parseToolText(quickPdfFail).error_code, 'CAPTCHA_OR_404');

    const importRes = parseToolText(
      await idMcp.client.callTool({
        name: 'import_oauth_grants',
        arguments: {
          mode: 'append',
          grants: [{ app_name: 'Adobe Creative', domain: 'adobe.com', scopes: ['profile.email'] }],
        },
      })
    );
    assert.equal(importRes.ok, true);
    assert.equal(importRes.total_grants, 29);
    await idMcp.transport.close();

    // 2. inbox-signals-mcp (summary + erasure email preview)
    const inboxMcp = await connectMcp('http://127.0.0.1:8202/mcp');
    const inboxTools = await inboxMcp.client.listTools();
    assert.equal(inboxTools.tools.length, 5);
    const summary = parseToolText(
      await inboxMcp.client.callTool({ name: 'get_inbox_summary', arguments: {} })
    );
    assert.equal(summary.total_messages, 135);

    const erasureRes = parseToolText(
      await inboxMcp.client.callTool({
        name: 'send_erasure_request',
        arguments: {
          domain: 'quickpdf.example',
          app_name: 'QuickPDF Convert',
          privacy_email: 'dpo@quickpdf.example',
          reason: 'Smoke test erasure preview',
          email_subject: 'Test Subject — DPDP Erasure',
          email_body: 'Test formal deletion notice.',
        },
      })
    );
    assert.equal(erasureRes.ok, true);
    assert.equal(erasureRes.email_subject, 'Test Subject — DPDP Erasure');
    await inboxMcp.transport.close();

    // 3. breach-intel-mcp (synthetic + simulated 503 timeout + real HIBP public catalog)
    const breachMcp = await connectMcp('http://127.0.0.1:8203/mcp');
    const breachRes = parseToolText(
      await breachMcp.client.callTool({
        name: 'check_domain_breaches',
        arguments: {
          domains: ['cloudnotes.example', 'legacydocs.example', 'github.example', 'adobe.com'],
        },
      })
    );
    assert.equal(breachRes.partial_failure, true);
    assert.equal(breachRes.timeout_count, 1);
    assert.equal(breachRes.results[0].status, 'breached');
    assert.equal(breachRes.results[1].error_code, 'RATE_LIMIT_TIMEOUT');
    assert.equal(breachRes.results[2].status, 'no_known_breach');
    assert.equal(breachRes.results[3].status, 'breached');
    assert.ok(String(breachRes.results[3].source).startsWith('hibp_public'));
    await breachMcp.transport.close();

    // 4. audit-verifier-mcp
    const verMcp = await connectMcp('http://127.0.0.1:8204/mcp');
    const verRes = parseToolText(
      await verMcp.client.callTool({ name: 'run_sandboxed_risk_correlator', arguments: {} })
    );
    assert.equal(verRes.execution, 'python_sandbox_verified');
    assert.equal(verRes.report.totals.tier_breakdown.CONFLICT_ACTIVE_DEPENDENCY, 1);
    await verMcp.transport.close();

    console.log('ALL 4 MCP SERVERS PASSED END-TO-END SMOKE TESTS (INCLUDING LIVE HIBP + IMPORT + EMAIL PREVIEW)!');
  } finally {
    for (const s of servers) s.close();
    execSync('python scripts/generate_fixtures.py', { stdio: 'inherit' });
  }
}

main().catch((err) => {
  console.error('Smoke test failed:', err);
  process.exit(1);
});
