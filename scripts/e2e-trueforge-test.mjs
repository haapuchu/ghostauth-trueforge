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

const RUN1_PROMPT =
  'Audit my digital footprint, catch any breached or dormant high-risk apps and silent trial traps, resolve active dependency conflicts with me first, ask my approval before revoking or sending erasure notices (including full email_subject and email_body), and give me a <2-minute action report.';

const RUN2_PROMPT =
  'Run a follow-up digital hygiene audit now. Confirm which risks are already resolved or tracked under 30-day SLA from memory, keep my whitelisted apps untouched, and summarize the next remaining high-risk item without re-sending duplicate erasure notices.';

async function runAuditSession(client, prompt, { denyFirstMatch = [] } = {}) {
  const { data: session } = await client.sessions.create({
    agent: { name: 'ghostauth' },
  });
  console.log(`\nCreated TrueForge session: ${session.id}`);

  const events = new Map();
  const subagents = [];
  const approvalPauses = [];
  const questionPauses = [];
  const deniedCalls = [];
  const erasureApprovalsWithBody = [];
  let sandboxCreatedId = null;

  let turnId;
  let lastEventId;
  let finalStatus = '';
  let finalOutput = '';
  let deniedOne = false;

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
        const preview = String(event.content ?? '').slice(0, 170).replace(/\s+/g, ' ');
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
    input: [{ type: 'user.message', content: prompt }],
  });

  let pauseCycles = 0;
  while (true) {
    const { paused, pendingApprovals, pendingQuestions } = await processStream(currentStream);
    if (!paused) break;

    pauseCycles += 1;
    assert.ok(pauseCycles <= 30, 'Too many pause cycles');

    const userEvents = [];

    for (const pending of pendingQuestions) {
      for (const ref of pending.toolCalls ?? []) {
        const msg = events.get(ref.sourceEventId);
        const call = msg?.type === 'model.message'
          ? msg.toolCalls?.find((tc) => tc.id === ref.id)
          : undefined;
        const args = call?.function?.arguments ? JSON.parse(call.function.arguments) : {};
        console.log(`\n[PAUSE: ask_user_question] ${args.question ?? JSON.stringify(args)}`);
        if (Array.isArray(args.options)) console.log('  Options:', args.options);
        questionPauses.push(args);

        const qLower = String(args.question ?? '').toLowerCase();
        let answer = 'Proceed immediately with invoking the gated tool calls so I can review and approve them.';
        if (qLower.includes('pixelcart') || qLower.includes('conflict')) {
          const keepOpt = Array.isArray(args.options)
            ? args.options.find((o) => String(o).toLowerCase().includes('keep') || String(o).toLowerCase().includes('whitelist'))
            : undefined;
          answer = keepOpt ?? 'Keep and whitelist PixelCart Deals because my prepaid order is in transit; I will rotate its password manually.';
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

        if (argsStr.includes('send_erasure_request')) {
          try {
            const parsed = JSON.parse(argsStr);
            const inp = parsed.input ?? parsed;
            if (inp.email_subject && inp.email_body) {
              erasureApprovalsWithBody.push(inp.domain);
            }
          } catch {
            // ignore parse edge
          }
        }

        const isProtectedPixelcart = argsStr.includes('oauth-003') || argsStr.includes('pixelcart');
        const matchesDenyTarget =
          !deniedOne && denyFirstMatch.some((needle) => argsStr.includes(needle));
        const shouldDeny = isProtectedPixelcart || matchesDenyTarget;
        if (matchesDenyTarget) {
          deniedOne = true;
          deniedCalls.push(argsStr);
        }

        userEvents.push({
          type: 'user.tool_approval',
          threadId: pending.threadId,
          toolCallId: ref.id,
          approval: shouldDeny
            ? { status: 'deny', reason: 'User intentionally denied this action to keep access for now' }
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
    await client.sessions.createTurnEvents(session.id, turnId, { events: userEvents });
    currentStream = resumeStream;
  }

  return {
    finalStatus,
    sandboxCreatedId,
    subagents,
    questionPauses,
    approvalPauses,
    deniedCalls,
    erasureApprovalsWithBody,
    finalOutput,
  };
}

async function main() {
  const mode = process.argv.includes('--run2-only')
    ? 'run2'
    : process.argv.includes('--run1-only')
      ? 'run1'
      : 'both';

  const client = new TrueForge({ baseUrl: BASE_URL, timeoutInSeconds: 300 });

  if (mode === 'run1' || mode === 'both') {
    const r1 = await runAuditSession(client, RUN1_PROMPT, {
      denyFirstMatch: ['oauth-007', 'snapslide.example', 'oauth-006', 'resumeboost.example'],
    });
    console.log('\n================ RUN #1 SUMMARY ================');
    console.log('Final status            :', r1.finalStatus);
    console.log('Daytona sandbox         :', r1.sandboxCreatedId ?? 'not provisioned');
    console.log('Question pauses         :', r1.questionPauses.length);
    console.log('Approval pauses         :', r1.approvalPauses.length);
    console.log('Denied calls tested     :', r1.deniedCalls.length);
    console.log('Erasure previews shown  :', r1.erasureApprovalsWithBody);
    console.log('\n--- RUN #1 REPORT ---\n');
    console.log(r1.finalOutput);

    const stateAfterR1 = JSON.parse(fs.readFileSync(STATE_PATH, 'utf8'));
    console.log('\n--- STATE AFTER RUN #1 ---');
    console.log('Revoked grants   :', stateAfterR1.memory?.revoked_grants);
    console.log('Unsubscribed     :', stateAfterR1.memory?.unsubscribed_domains);
    console.log('Pending erasures :', stateAfterR1.memory?.pending_erasure_requests?.map((e) => `${e.domain} (${e.ticket_id})`));
    console.log('Whitelist apps   :', stateAfterR1.memory?.whitelist_apps?.map((w) => w.domain));

    assert.equal(r1.finalStatus, 'done', `Run #1 failed: ${r1.finalStatus}`);
    assert.ok(r1.sandboxCreatedId, 'Expected Daytona sandbox provisioning in Run #1');
    assert.ok(r1.approvalPauses.length >= 2, 'Expected multiple compulsory approval pauses in Run #1');
    assert.ok(r1.erasureApprovalsWithBody.length >= 1, 'Expected email_subject + email_body inside erasure approval payload');
    assert.ok((stateAfterR1.memory?.revoked_grants?.length ?? 0) >= 1, 'Expected persisted revocations');
  }

  if (mode === 'run2') {
    const stateBeforeR2 = JSON.parse(fs.readFileSync(STATE_PATH, 'utf8'));
    const erasuresBefore = stateBeforeR2.memory?.pending_erasure_requests?.length ?? 0;

    const r2 = await runAuditSession(client, RUN2_PROMPT);
    console.log('\n================ RUN #2 (MEMORY CONTINUITY) SUMMARY ================');
    console.log('Final status    :', r2.finalStatus);
    console.log('Daytona sandbox :', r2.sandboxCreatedId ?? 'not provisioned');
    console.log('Question pauses :', r2.questionPauses.length);
    console.log('Approval pauses :', r2.approvalPauses.length);
    console.log('\n--- RUN #2 REPORT ---\n');
    console.log(r2.finalOutput);

    const stateAfterR2 = JSON.parse(fs.readFileSync(STATE_PATH, 'utf8'));
    assert.equal(r2.finalStatus, 'done', `Run #2 failed: ${r2.finalStatus}`);
    // PixelCart was whitelisted in Run #1, so Run #2 must NOT re-ask about PixelCart!
    const reAskedPixelCart = r2.questionPauses.some((q) =>
      String(q.question ?? '').toLowerCase().includes('pixelcart')
    );
    assert.equal(reAskedPixelCart, false, 'Run #2 should remember PixelCart is whitelisted');
    assert.ok(
      (stateAfterR2.memory?.pending_erasure_requests?.length ?? 0) >= erasuresBefore,
      'Expected SLA tickets preserved across runs'
    );
  }

  console.log('\nE2E HARDENING VERIFICATION PASSED!');
}

main().catch((err) => {
  console.error('E2E failed:', err);
  process.exit(1);
});
