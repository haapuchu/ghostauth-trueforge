import { z } from 'zod';
import { loadBreachIntel, loadRuntimeState } from './state.mjs';
import { jsonToolResult, startMcpHttpServer } from './server-factory.mjs';

export function startBreachIntelServer(port = 8103) {
  return startMcpHttpServer({
    port,
    name: 'breach-intel-mcp',
    registerTools: (server) => {
      server.registerTool(
        'check_domain_breaches',
        {
          description:
            'Check one or more app domains against known credential/OAuth breach feeds. Returns verified breaches or explicit unverified timeout errors (503/429).',
          inputSchema: {
            domains: z
              .array(z.string())
              .min(1)
              .describe('List of domains to check (e.g. ["cloudnotes.example", "legacydocs.example"])'),
          },
          annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        },
        async ({ domains }) => {
          const intel = loadBreachIntel();
          const breachByDomain = new Map(
            (intel.breaches ?? []).map((b) => [b.domain.toLowerCase(), b])
          );
          const timeoutSet = new Set(
            (intel.simulate_timeout_domains ?? []).map((d) => d.toLowerCase())
          );

          const results = [];
          let timeoutCount = 0;

          for (const raw of domains) {
            const domain = raw.toLowerCase();
            if (timeoutSet.has(domain)) {
              timeoutCount += 1;
              results.push({
                domain,
                status: 'error',
                error_code: 'RATE_LIMIT_TIMEOUT',
                http_status: 503,
                retryable: true,
                unverified: true,
                message:
                  'Upstream breach feed timed out (503 Service Unavailable). Do NOT classify this domain as Safe; mark as UNVERIFIED and assess OAuth scope + dormancy.',
              });
              continue;
            }

            const breach = breachByDomain.get(domain);
            if (breach) {
              results.push({
                domain,
                status: 'breached',
                ...breach,
              });
            } else {
              results.push({
                domain,
                status: 'no_known_breach',
                verified: true,
              });
            }
          }

          return jsonToolResult({
            checked: results.length,
            partial_failure: timeoutCount > 0,
            timeout_count: timeoutCount,
            results,
          });
        }
      );

      server.registerTool(
        'get_vendor_privacy_contact',
        {
          description:
            'Look up vendor DPO/privacy email and manual revocation URL for recovery when automated revoke/unsubscribe fails.',
          inputSchema: {
            domain: z.string().describe('Target vendor domain (e.g. quickpdf.example)'),
          },
          annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        },
        async ({ domain }) => {
          const state = loadRuntimeState();
          const grant = (state.oauth_grants ?? []).find(
            (g) => g.domain.toLowerCase() === domain.toLowerCase()
          );
          if (!grant) {
            return jsonToolResult({ found: false, domain }, true);
          }
          return jsonToolResult({
            found: true,
            domain: grant.domain,
            app_name: grant.app_name,
            privacy_email: grant.privacy_email ?? `privacy@${grant.domain}`,
            manual_revoke_url: grant.manual_revoke_url ?? `https://${grant.domain}/account/security`,
          });
        }
      );
    },
  });
}
