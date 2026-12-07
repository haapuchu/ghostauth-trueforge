import { z } from 'zod';
import { loadBreachIntel, loadRuntimeState } from './state.mjs';
import { jsonToolResult, startMcpHttpServer } from './server-factory.mjs';

const HIBP_CATALOG_URL = 'https://haveibeenpwned.com/api/v3/breaches';
const HIBP_CACHE_TTL_MS = 30 * 60 * 1000;
let hibpCache = { fetchedAt: 0, byDomain: null };

async function getPublicHibpByDomain() {
  if (hibpCache.byDomain && Date.now() - hibpCache.fetchedAt < HIBP_CACHE_TTL_MS) {
    return { ok: true, byDomain: hibpCache.byDomain, source: 'hibp_public_cache' };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  try {
    const res = await fetch(HIBP_CATALOG_URL, {
      headers: { 'User-Agent': 'GhostAuth-Audit/1.0' },
      signal: controller.signal,
    });
    if (!res.ok) {
      return { ok: false, status: res.status, error: `HIBP HTTP ${res.status}` };
    }
    const entries = await res.json();
    const byDomain = new Map();
    for (const b of entries) {
      const dom = String(b.Domain ?? '').trim().toLowerCase();
      if (!dom) continue;
      const list = byDomain.get(dom) ?? [];
      list.push(b);
      byDomain.set(dom, list);
    }
    hibpCache = { fetchedAt: Date.now(), byDomain };
    return { ok: true, byDomain, source: 'hibp_public_live' };
  } catch (err) {
    return { ok: false, status: 503, error: err?.message ?? 'HIBP request failed' };
  } finally {
    clearTimeout(timer);
  }
}

export function startBreachIntelServer(port = 8103) {
  return startMcpHttpServer({
    port,
    name: 'breach-intel-mcp',
    registerTools: (server) => {
      server.registerTool(
        'check_domain_breaches',
        {
          description:
            'Check domains against synthetic *.example breach fixtures AND live Have I Been Pwned public breach catalog for real domains. Returns verified breaches or explicit UNVERIFIED timeout errors.',
          inputSchema: {
            domains: z
              .array(z.string())
              .min(1)
              .describe('List of domains to check (e.g. ["cloudnotes.example", "adobe.com"])'),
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

          const hasRealDomains = domains.some(
            (d) => !String(d).trim().toLowerCase().endsWith('.example')
          );
          const hibp = hasRealDomains ? await getPublicHibpByDomain() : null;

          const results = [];
          let timeoutCount = 0;

          for (const raw of domains) {
            const domain = String(raw).trim().toLowerCase();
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

            const syntheticBreach = breachByDomain.get(domain);
            if (syntheticBreach) {
              results.push({
                domain,
                status: 'breached',
                source: 'synthetic_fixture',
                ...syntheticBreach,
              });
              continue;
            }

            if (!domain.endsWith('.example')) {
              if (!hibp?.ok) {
                timeoutCount += 1;
                results.push({
                  domain,
                  status: 'error',
                  error_code: 'UPSTREAM_HIBP_UNAVAILABLE',
                  http_status: hibp?.status ?? 503,
                  retryable: true,
                  unverified: true,
                  message: `Live public HIBP catalog unavailable (${hibp?.error ?? 'timeout'}). Mark as UNVERIFIED.`,
                });
                continue;
              }

              const matches = hibp.byDomain.get(domain);
              if (matches && matches.length > 0) {
                const latest = [...matches].sort((a, b) =>
                  String(b.BreachDate ?? '').localeCompare(String(a.BreachDate ?? ''))
                )[0];
                const sensitive = Boolean(latest.IsSensitive) || (latest.DataClasses ?? []).includes('Passwords');
                results.push({
                  domain,
                  status: 'breached',
                  source: hibp.source,
                  breach_name: latest.Title ?? latest.Name,
                  breach_date: latest.BreachDate,
                  severity: sensitive ? 'critical' : 'high',
                  pwn_count: latest.PwnCount,
                  exposed_data: (latest.DataClasses ?? []).slice(0, 6),
                  total_domain_breaches: matches.length,
                  verified: Boolean(latest.IsVerified ?? true),
                });
                continue;
              }
            }

            results.push({
              domain,
              status: 'no_known_breach',
              source: domain.endsWith('.example') ? 'synthetic_fixture' : hibp?.source ?? 'hibp_public',
              verified: true,
            });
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
          const normalized = domain.trim().toLowerCase();
          const grant = (state.oauth_grants ?? []).find(
            (g) => g.domain.toLowerCase() === normalized
          );
          return jsonToolResult({
            found: Boolean(grant),
            domain: grant?.domain ?? normalized,
            app_name: grant?.app_name ?? normalized,
            privacy_email: grant?.privacy_email ?? `privacy@${normalized}`,
            manual_revoke_url: grant?.manual_revoke_url ?? `https://${normalized}/account/security`,
          });
        }
      );
    },
  });
}
