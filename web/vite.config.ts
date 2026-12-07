import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import react from '@vitejs/plugin-react';
import { defineConfig, type Plugin } from 'vite';

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(__dirname, '..');
const STATE_PATH = path.join(REPO_ROOT, 'data', 'runtime_state.json');
const BREACH_PATH = path.join(REPO_ROOT, 'data', 'breach_intel.json');
const SCORER_PATH = path.join(
  REPO_ROOT,
  'skills',
  'digital-hygiene-audit',
  'scripts',
  'score_audit.py'
);
const GENERATOR_PATH = path.join(REPO_ROOT, 'scripts', 'generate_fixtures.py');

async function buildLedgerPayload() {
  if (!fs.existsSync(STATE_PATH)) {
    await execFileAsync('python', [GENERATOR_PATH], { cwd: REPO_ROOT, timeout: 10_000 });
  }
  const state = JSON.parse(fs.readFileSync(STATE_PATH, 'utf8'));
  const { stdout } = await execFileAsync(
    'python',
    [SCORER_PATH, '--state', STATE_PATH, '--breach', BREACH_PATH],
    {
      cwd: REPO_ROOT,
      timeout: 10_000,
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' },
    }
  );
  const scored = JSON.parse(stdout);
  const memory = state.memory ?? {};
  const revokedIds = new Set(memory.revoked_grants ?? []);
  const revokedGrants = (state.oauth_grants ?? [])
    .filter((g: { grant_id: string }) => revokedIds.has(g.grant_id))
    .map((g: { grant_id: string; app_name: string; domain: string; scopes: string[] }) => ({
      grant_id: g.grant_id,
      app_name: g.app_name,
      domain: g.domain,
      scopes: g.scopes,
    }));

  return {
    scored,
    memory: {
      user_email: memory.user_email ?? 'aarav.mehta.demo@example.com',
      whitelist_apps: memory.whitelist_apps ?? [],
      pending_erasure_requests: memory.pending_erasure_requests ?? [],
      revoked_grants: revokedGrants,
      unsubscribed_domains: memory.unsubscribed_domains ?? [],
      audit_history: (memory.audit_history ?? []).slice(-12).reverse(),
    },
  };
}

function ghostAuthLocalApiPlugin(): Plugin {
  return {
    name: 'ghostauth-local-api',
    configureServer(server) {
      server.middlewares.use('/local-api/ledger', async (_req, res) => {
        try {
          const payload = await buildLedgerPayload();
          res.setHeader('content-type', 'application/json');
          res.end(JSON.stringify(payload));
        } catch (err) {
          res.statusCode = 500;
          res.setHeader('content-type', 'application/json');
          res.end(JSON.stringify({ error: String(err) }));
        }
      });

      server.middlewares.use('/local-api/reset', async (req, res) => {
        if (req.method !== 'POST') {
          res.statusCode = 405;
          res.end(JSON.stringify({ error: 'Method not allowed' }));
          return;
        }
        try {
          await execFileAsync('python', [GENERATOR_PATH], {
            cwd: REPO_ROOT,
            timeout: 10_000,
          });
          const payload = await buildLedgerPayload();
          res.setHeader('content-type', 'application/json');
          res.end(JSON.stringify({ ok: true, ...payload }));
        } catch (err) {
          res.statusCode = 500;
          res.setHeader('content-type', 'application/json');
          res.end(JSON.stringify({ error: String(err) }));
        }
      });
    },
  };
}

export default defineConfig({
  plugins: [react(), ghostAuthLocalApiPlugin()],
  server: {
    host: true,
    port: 5173,
    proxy: {
      '/api': {
        target: process.env.TRUEFORGE_BASE_URL ?? 'http://localhost:8790',
        changeOrigin: true,
        timeout: 0,
        proxyTimeout: 0,
      },
    },
  },
});
