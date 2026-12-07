import { z } from 'zod';
import {
  appendAuditLog,
  loadRuntimeState,
  saveRuntimeState,
} from './state.mjs';
import { jsonToolResult, startMcpHttpServer } from './server-factory.mjs';

export function startIdentityOAuthServer(port = 8101) {
  return startMcpHttpServer({
    port,
    name: 'identity-oauth-mcp',
    registerTools: (server) => {
      server.registerTool(
        'list_oauth_grants',
        {
          description:
            'List third-party apps connected via OAuth (scopes, category, last token refresh). Filter by category or minimum dormant days.',
          inputSchema: {
            category: z.string().optional().describe('Optional app category filter (e.g. shopping, utilities, developer)'),
            min_dormant_days: z.number().int().min(0).optional().describe('Only include grants unused for at least N days'),
            include_revoked: z.boolean().optional().describe('Include already-revoked grants (default false)'),
          },
          annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        },
        async ({ category, min_dormant_days, include_revoked = false }) => {
          const state = loadRuntimeState();
          const now = Date.now();
          const revokedSet = new Set(state.memory?.revoked_grants ?? []);

          let items = (state.oauth_grants ?? []).map((g) => {
            const dormantDays = Math.max(
              0,
              Math.floor((now - Date.parse(g.last_token_refresh)) / 86_400_000)
            );
            return {
              ...g,
              dormant_days: dormantDays,
              status: revokedSet.has(g.grant_id) || g.status === 'revoked' ? 'revoked' : 'active',
            };
          });

          if (!include_revoked) items = items.filter((g) => g.status === 'active');
          if (category) {
            const cat = category.toLowerCase();
            items = items.filter((g) => g.category?.toLowerCase() === cat);
          }
          if (typeof min_dormant_days === 'number') {
            items = items.filter((g) => g.dormant_days >= min_dormant_days);
          }

          return jsonToolResult({
            count: items.length,
            grants: items.map(({ revoke_endpoint_behavior, ...safe }) => safe),
          });
        }
      );

      server.registerTool(
        'get_oauth_grant_details',
        {
          description: 'Get full metadata for a specific OAuth grant by grant_id or domain.',
          inputSchema: {
            grant_id: z.string().optional().describe('Grant ID such as oauth-001'),
            domain: z.string().optional().describe('App domain such as cloudnotes.example'),
          },
          annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        },
        async ({ grant_id, domain }) => {
          const state = loadRuntimeState();
          const match = (state.oauth_grants ?? []).find(
            (g) =>
              (grant_id && g.grant_id === grant_id) ||
              (domain && g.domain.toLowerCase() === domain.toLowerCase())
          );
          if (!match) {
            return jsonToolResult({ found: false, error: 'OAuth grant not found' }, true);
          }
          const revoked = new Set(state.memory?.revoked_grants ?? []).has(match.grant_id);
          return jsonToolResult({
            found: true,
            grant: { ...match, status: revoked ? 'revoked' : 'active' },
          });
        }
      );

      server.registerTool(
        'revoke_oauth_grant',
        {
          description:
            'IRREVERSIBLE: Revoke OAuth access for a third-party app. Requires human approval. May fail with CAPTCHA_OR_404 on legacy portals.',
          inputSchema: {
            grant_id: z.string().describe('Grant ID to revoke (e.g. oauth-001)'),
            reason: z.string().describe('Verified justification for revoking this grant'),
          },
          annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false },
        },
        async ({ grant_id, reason }) => {
          const state = loadRuntimeState();
          const grant = (state.oauth_grants ?? []).find((g) => g.grant_id === grant_id);
          if (!grant) {
            return jsonToolResult({ ok: false, error: `Unknown grant_id: ${grant_id}` }, true);
          }

          const revokedList = state.memory?.revoked_grants ?? [];
          if (revokedList.includes(grant_id)) {
            return jsonToolResult({
              ok: true,
              already_revoked: true,
              grant_id,
              app_name: grant.app_name,
            });
          }

          // Simulated Failure Drill #1: automated revocation blocked by 404 / CAPTCHA
          if (grant.revoke_endpoint_behavior === 'captcha_404') {
            appendAuditLog(state, {
              action: 'revoke_oauth_grant_failed',
              grant_id,
              app_name: grant.app_name,
              domain: grant.domain,
              error_code: 'CAPTCHA_OR_404',
            });
            saveRuntimeState(state);

            return jsonToolResult(
              {
                ok: false,
                error_code: 'CAPTCHA_OR_404',
                http_status: 404,
                grant_id,
                app_name: grant.app_name,
                domain: grant.domain,
                privacy_email: grant.privacy_email,
                manual_revoke_url: grant.manual_revoke_url ?? `https://${grant.domain}/security`,
                message:
                  `Automated OAuth revocation endpoint for ${grant.app_name} returned 404 / CAPTCHA gate. ` +
                  `Recovery recommended: send a formal DPDP/GDPR erasure request to ${grant.privacy_email} and include manual_revoke_url in the final report.`,
              },
              true
            );
          }

          state.memory ??= {};
          state.memory.revoked_grants = [...revokedList, grant_id];
          grant.status = 'revoked';
          appendAuditLog(state, {
            action: 'revoke_oauth_grant',
            grant_id,
            app_name: grant.app_name,
            domain: grant.domain,
            reason,
          });
          saveRuntimeState(state);

          return jsonToolResult({
            ok: true,
            grant_id,
            app_name: grant.app_name,
            domain: grant.domain,
            status: 'revoked',
            reason,
          });
        }
      );

      server.registerTool(
        'import_oauth_grants',
        {
          description:
            'Import custom OAuth app grants (e.g. pasted user export or real domain list) into the active audit session so GhostAuth can evaluate custom apps alongside or instead of default fixtures.',
          inputSchema: {
            grants: z
              .array(
                z.object({
                  app_name: z.string().min(1),
                  domain: z.string().min(1),
                  scopes: z.array(z.string()).default(['profile.email']),
                  category: z.string().optional(),
                  last_token_refresh: z
                    .string()
                    .optional()
                    .describe('ISO timestamp (defaults to 240 days ago if unknown)'),
                  privacy_email: z.string().optional(),
                })
              )
              .min(1),
            mode: z
              .enum(['append', 'replace'])
              .optional()
              .describe('append (default) adds to current grants; replace audits only the imported grants'),
          },
          annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
        },
        async ({ grants, mode = 'append' }) => {
          const state = loadRuntimeState();
          const fallbackRefresh = new Date(Date.now() - 240 * 86_400_000).toISOString();
          const existing = mode === 'replace' ? [] : (state.oauth_grants ?? []);
          const startIdx = existing.length + 1;

          const normalized = grants.map((g, idx) => {
            const domain = g.domain.trim().toLowerCase();
            return {
              grant_id: `custom-${String(startIdx + idx).padStart(3, '0')}`,
              app_name: g.app_name.trim(),
              domain,
              category: g.category ?? 'imported',
              scopes: g.scopes?.length ? g.scopes : ['profile.email'],
              granted_at: g.last_token_refresh ?? fallbackRefresh,
              last_token_refresh: g.last_token_refresh ?? fallbackRefresh,
              revoke_endpoint_behavior: 'ok',
              privacy_email: g.privacy_email ?? `privacy@${domain}`,
              notes: 'Imported custom OAuth grant',
            };
          });

          state.oauth_grants = [...existing, ...normalized];
          appendAuditLog(state, {
            action: 'import_oauth_grants',
            mode,
            imported_count: normalized.length,
            domains: normalized.map((n) => n.domain),
          });
          saveRuntimeState(state);

          return jsonToolResult({
            ok: true,
            mode,
            imported_count: normalized.length,
            total_grants: state.oauth_grants.length,
            imported: normalized.map(({ grant_id, app_name, domain }) => ({
              grant_id,
              app_name,
              domain,
            })),
          });
        }
      );
    },
  });
}
