import { startIdentityOAuthServer } from './identity-oauth-server.mjs';
import { startInboxSignalsServer } from './inbox-signals-server.mjs';
import { startBreachIntelServer } from './breach-intel-server.mjs';
import { startAuditVerifierServer } from './audit-verifier-server.mjs';

const ports = {
  identity: Number(process.env.MCP_IDENTITY_PORT ?? 8101),
  inbox: Number(process.env.MCP_INBOX_PORT ?? 8102),
  breach: Number(process.env.MCP_BREACH_PORT ?? 8103),
  verifier: Number(process.env.MCP_VERIFIER_PORT ?? 8104),
};

async function main() {
  const servers = await Promise.all([
    startIdentityOAuthServer(ports.identity),
    startInboxSignalsServer(ports.inbox),
    startBreachIntelServer(ports.breach),
    startAuditVerifierServer(ports.verifier),
  ]);

  console.log('\nAll GhostAuth MCP servers are running:');
  console.log(`  - identity-oauth-mcp : http://127.0.0.1:${ports.identity}/mcp`);
  console.log(`  - inbox-signals-mcp  : http://127.0.0.1:${ports.inbox}/mcp`);
  console.log(`  - breach-intel-mcp   : http://127.0.0.1:${ports.breach}/mcp`);
  console.log(`  - audit-verifier-mcp : http://127.0.0.1:${ports.verifier}/mcp\n`);

  const shutdown = () => {
    console.log('\nShutting down GhostAuth MCP servers...');
    for (const s of servers) s.close();
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  console.error('Failed to start MCP servers:', err);
  process.exit(1);
});
