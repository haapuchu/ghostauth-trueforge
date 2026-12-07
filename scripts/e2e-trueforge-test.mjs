import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  TrueForge,
  isEventDelta,
  mergeEventDelta,
} from '@truefoundry/trueforge-sdk';

const BASE_URL = process.env.TRUEFORGE_BASE_URL ?? 'http://localhost:8790';
const ROOT_DIR = path.resolve(import.meta.dirname, '..');
const STATE_PATH = path.join(ROOT_DIR, 'data', 'runtime_state.json');

const PROMPT =
  'Audit my digital footprint, catch any breached or dormant high-risk apps and silent trial traps, resolve active dependency conflicts with me first, ask my approval before revoking or sending erasure notices, and give me a <2-minute action report.';

async function main() {
  const client = new TrueForge({ baseUrl: BASE_URL, timeoutInSeconds: 300 });
  const { data: session } = await client.sessions.create({
    agent: { name: 'ghostauth' },
  });
  console.log(`Created TrueForge session: ${session.id}`);

  const events = new Map();
  const subagents = [];
  const toolCalls = [];
  const toolResponses = [];
  const approvalPauses = [];
  const questionPauses = [];
  let sandboxCreatedId = null;

  let turnId;
  let lastEventId;
  let finalStatus = '';
  let finalOutput = '';

  async function processStream(stream) {
    const pendingApprovals = [];
    const pendingQuestions = [];
    let paused = false;

    for await (const event of stream) {
      lastEventId = event.id;
      if (isEventDelta(event)) {
        const base = events.get(event.id);
        if (base) mergeEventDelta(base, event);
        continue;
      }

      events.set(event.id, event);

      if (event.type === 'turn.created') {
        turnId = event.turnId;
        console.log(`[turn.created] ${turnId}`);
      } else if (event.type === 'sandbox.created') {
        sandboxCreatedId = event.sandboxId ?? 'created';
        console.log(`[sandbox.created] ${sandboxCreatedId}`);
      } else if (event.type === 'thread.created') {
        subagents.push(event.title);
        console.log(`[subagent.start] ${event.title} (${event.threadId})`);
      } else if (event.type === 'thread.done') {
        console.log(`[subagent.done] ${event.threadId} -> ${event.state?.status}`);
      } else if (event.type === 'tool.response') {
        toolResponses.push(event);
        const preview = String(event.content ?? '').slice(0, 180).replace(/\s+/g, ' ');
        console.log(`[tool.response] (${event.threadId}) ${preview}`);
      } else if (event.type === 'tool.approval_required') {
        pendingApprovals.push(event);
      } else if (event.type === 'tool.response_required') {
        pendingQuestions.push(event);
      } else if (event.type === 'turn.update' && event.state?.status === 'paused') {
        paused = true;
        break;
      } else if (event.type === 'turn.done') {
        finalStatus = event.state?.status ?? 'unknown';
        if (event.state?.status === 'done') {
          finalOutput = event.state.output?.content ?? '';
        } else if (event.state?.status === 'error') {
          console.error('[turn.done:error]', event.state);
        }
      }
    }

    return { paused, pendingApprovals, pendingQuestions };
  }

  let currentStream = await client.sessions.createTurnStream(session.id, {
    input: [{ type: 'user.message', content: PROMPT }],
  });

  let pauseCycles = 0;
  while (true) {
    const { paused, pendingApprovals, pendingQuestions } = await processStream(currentStream);
    if (!paused) break;

    pauseCycles += 1;
    assert.ok(pauseCycles <= 12, 'Too many pause cycles');

    const userEvents = [];

    for (const pending of pendingQuestions) {
      for (const ref of pending.toolCalls ?? []) {
        const msg = events.get(ref.sourceEventId);
        const call = msg?.type === 'model.message'
          ? msg.toolCalls?.find((tc) => tc.id === ref.id)
          : undefined;
        const args = call?.function?.arguments ? JSON.parse(call.function.arguments) : {};
        console.log(`\n[PAUSE: ask_user_question] ${args.question ?? JSON.stringify(args)}`);
        if (Array.isArray(args.options)) {
          console.log('  Options:', args.options);
        }
        questionPauses.push(args);

        const qLower = String(args.question ?? '').toLowerCase();
        let answer =
          'Proceed immediately with invoking the gated tool calls so I can review and approve them.';
        if (qLower.includes('pixelcart') || qLower.includes('conflict')) {
          const keepOpt = Array.isArray(args.options)
            ? args.options.find((o) => String(o).toLowerCase().includes('keep') || String(o).toLowerCase().includes('whitelist'))
            : undefined;
          answer =
            keepOpt ??
            'Keep and whitelist PixelCart Deals because my prepaid order is in transit; I will rotate its password manually.';
        } else if (Array.isArray(args.options) && args.options.length > 0) {
          answer = String(args.options[0]);
        }

        userEvents.push({
          type: 'user.tool_response',
          threadId: pending.threadId,
          toolCallId: ref.id,
          content: answer,
        });
      }
    }

    for (const pending of pendingApprovals) {
      for (const ref of pending.toolCalls ?? []) {
        const msg = events.get(ref.sourceEventId);
        const call = msg?.type === 'model.message'
          ? msg.toolCalls?.find((tc) => tc.id === ref.id)
          : undefined;
        const name = call?.toolInfo?.name ?? 'unknown';
        const argsStr = call?.function?.arguments ?? '{}';
        console.log(`\n[PAUSE: tool.approval_required] ${name} args=${argsStr}`);
        approvalPauses.push({ name, args: argsStr });
        toolCalls.push(name);

        // Allow critical revocations, trial unsubscribes, and DPDP erasure fallbacks.
        // Intentionally DENY LegacyDocs Viewer (oauth-004) or PixelCart (oauth-003) to test the Deny path!
        const shouldDeny =
          argsStr.includes('oauth-003') ||
          argsStr.includes('pixelcart') ||
          argsStr.includes('oauth-004');
        userEvents.push({
          type: 'user.tool_approval',
          threadId: pending.threadId,
          toolCallId: ref.id,
          approval: shouldDeny
            ? { status: 'deny', reason: 'User chose to keep this app for manual inspection' }
            : { status: 'allow' },
        });
      }
    }

    const resumeStream = await client.sessions.subscribeToTurn(
      session.id,
      turnId,
      { afterEventId: lastEventId },
      { timeoutInSeconds: 300 }
    );
    await client.sessions.createTurnEvents(session.id, turnId, {
      events: userEvents,
    });
    currentStream = resumeStream;
  }

  console.log('\n================ E2E SUMMARY ================');
  console.log('Final status       :', finalStatus);
  console.log('Daytona sandbox    :', sandboxCreatedId ?? 'not provisioned');
  console.log('Subagents spawned  :', subagents.length, subagents);
  console.log('Question pauses    :', questionPauses.length);
  console.log('Approval pauses    :', approvalPauses.length);
  console.log('\n--- FINAL REPORT ---\n');
  console.log(finalOutput);

  const stateAfter = JSON.parse(fs.readFileSync(STATE_PATH, 'utf8'));
  console.log('\n--- PERSISTED STATE DELTAS ---');
  console.log('Revoked grants     :', stateAfter.memory?.revoked_grants);
  console.log('Unsubscribed       :', stateAfter.memory?.unsubscribed_domains);
  console.log('Pending erasures   :', stateAfter.memory?.pending_erasure_requests?.map((e) => `${e.domain} (${e.ticket_id})`));
  console.log('Whitelist apps     :', stateAfter.memory?.whitelist_apps?.map((w) => w.domain));

  assert.equal(finalStatus, 'done', `Expected turn status done, got ${finalStatus}`);
  assert.ok(approvalPauses.length >= 1, 'Expected at least 1 compulsory tool approval pause');
  assert.ok(
    (stateAfter.memory?.revoked_grants?.length ?? 0) >= 1,
    'Expected at least 1 persisted OAuth revocation'
  );
  console.log('\nE2E LIVE TRUEFORGE VERIFICATION PASSED!');
}

main().catch((err) => {
  console.error('E2E failed:', err);
  process.exit(1);
});
