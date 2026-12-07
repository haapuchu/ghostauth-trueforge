import { execFile } from 'node:child_process';
import path from 'node:path';
import { promisify } from 'node:util';
import { z } from 'zod';
import {
  ROOT_DIR,
  appendAuditLog,
  loadRuntimeState,
  saveRuntimeState,
} from './state.mjs';
import { jsonToolResult, startMcpHttpServer } from './server-factory.mjs';

const execFileAsync = promisify(execFile);

export function startAuditVerifierServer(port = 8104) {
  return startMcpHttpServer({
    port,
    name: 'audit-verifier-mcp',
    registerTools: (server) => {
      server.registerTool(
        'run_sandboxed_risk_correlator',
        {
          description:
            'Run deterministic Python correlation (scripts/score_audit.py) across OAuth grants, 135+ inbox signals, breaches, and memory to compute exact dormancy, conflict flags (CONFLICT_ACTIVE_DEPENDENCY), and priority tiers.',
          inputSchema: {},
          annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        },
        async () => {
          try {
            const scriptPath = path.join(
              ROOT_DIR,
              'skills',
              'digital-hygiene-audit',
              'scripts',
              'score_audit.py'
            );
            const { stdout, stderr } = await execFileAsync(
              'python',
              [
                scriptPath,
                '--state',
                path.join(ROOT_DIR, 'data', 'runtime_state.json'),
                '--breach',
                path.join(ROOT_DIR, 'data', 'breach_intel.json'),
              ],
              {
                cwd: ROOT_DIR,
                timeout: 15_000,
                maxBuffer: 2 * 1024 * 1024,
                env: {
                  ...process.env,
                  PYTHONDONTWRITEBYTECODE: '1',
                },
              }
            );
            const parsed = JSON.parse(stdout);
            return jsonToolResult({
              execution: 'python_sandbox_verified',
              stderr: stderr?.trim() || null,
              report: parsed,
            });
          } catch (err) {
            return jsonToolResult(
              {
                ok: false,
                error: `Verification script failed: ${err?.message ?? String(err)}`,
              },
              true
            );
          }
        }
      );

      server.registerTool(
        'recall_user_preferences',
        {
          description:
            'Recall persisted user memory across runs: whitelisted apps, erasure requests already inside 30-day SLA, revoked grants, and audit log.',
          inputSchema: {},
          annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        },
        async () => {
          const state = loadRuntimeState();
          return jsonToolResult({
            memory: state.memory ?? {},
          });
        }
      );

      server.registerTool(
        'save_user_preference',
        {
          description:
            'Persist a user whitelist decision or preference in memory so future audits skip protected apps.',
          inputSchema: {
            app_name: z.string().describe('App name to whitelist (e.g. PixelCart Deals)'),
            domain: z.string().describe('App domain (e.g. pixelcart.example)'),
            reason: z.string().describe('Why the user wants this app kept'),
          },
          annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
        },
        async ({ app_name, domain, reason }) => {
          const state = loadRuntimeState();
          state.memory ??= {};
          state.memory.whitelist_apps ??= [];
          const normalized = domain.toLowerCase();
          const existing = state.memory.whitelist_apps.find(
            (w) => w.domain.toLowerCase() === normalized
          );
          if (!existing) {
            state.memory.whitelist_apps.push({ app_name, domain: normalized, reason });
          } else {
            existing.reason = reason;
          }
          appendAuditLog(state, {
            action: 'save_user_preference_whitelist',
            app_name,
            domain: normalized,
            reason,
          });
          saveRuntimeState(state);

          return jsonToolResult({
            ok: true,
            whitelisted: { app_name, domain: normalized, reason },
          });
        }
      );
    },
  });
}
