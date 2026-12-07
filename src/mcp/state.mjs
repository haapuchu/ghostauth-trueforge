import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const ROOT_DIR = path.resolve(__dirname, '../..');
export const DATA_DIR = path.join(ROOT_DIR, 'data');
export const STATE_PATH = path.join(DATA_DIR, 'runtime_state.json');
export const BREACH_PATH = path.join(DATA_DIR, 'breach_intel.json');

export function loadRuntimeState() {
  if (!fs.existsSync(STATE_PATH)) {
    throw new Error(
      `Missing ${STATE_PATH}. Run "python scripts/generate_fixtures.py" first.`
    );
  }
  return JSON.parse(fs.readFileSync(STATE_PATH, 'utf8'));
}

export function saveRuntimeState(state) {
  const tmp = `${STATE_PATH}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2), 'utf8');
  fs.renameSync(tmp, STATE_PATH);
}

export function loadBreachIntel() {
  if (!fs.existsSync(BREACH_PATH)) {
    throw new Error(
      `Missing ${BREACH_PATH}. Run "python scripts/generate_fixtures.py" first.`
    );
  }
  return JSON.parse(fs.readFileSync(BREACH_PATH, 'utf8'));
}

export function appendAuditLog(state, entry) {
  state.memory ??= {};
  state.memory.audit_history ??= [];
  state.memory.audit_history.push({
    timestamp: new Date().toISOString(),
    ...entry,
  });
}
