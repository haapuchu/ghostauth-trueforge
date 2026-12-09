import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  TrueForge,
  TrueForgeApi,
  isEventDelta,
  mergeEventDelta,
} from '@truefoundry/trueforge-sdk';
import { Play, RefreshCw, RotateCcw } from 'lucide-react';
import { GateRail } from './components/GateRail';
import { LedgerPanel } from './components/LedgerPanel';
import type {
  LedgerResponse,
  PendingApprovalItem,
  PendingQuestionItem,
  TraceEvent,
} from './types';

const RUN1_PROMPT =
  'Audit my digital footprint, catch any breached or dormant high-risk apps and silent trial traps, resolve active dependency conflicts with me first, ask my approval before revoking or sending erasure notices (including full email_subject and email_body), and give me a <2-minute action report.';

const RUN2_PROMPT =
  'Run a follow-up digital hygiene audit now. Confirm which risks are already resolved or tracked under 30-day SLA from memory, keep my whitelisted apps untouched, and summarize the next remaining high-risk item without re-sending duplicate erasure notices.';

function nowClock() {
  return new Date().toLocaleTimeString([], {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function extractTextContent(
  content: TrueForgeApi.ModelMessageEventContent | undefined | null
): string {
  if (!content) return '';
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content
      .map((item) => ('text' in item && typeof item.text === 'string' ? item.text : ''))
      .filter(Boolean)
      .join('\n\n');
  }
  return String(content);
}

function parseApproval(
  threadId: string,
  toolCallId: string,
  rawToolName: string,
  rawArgs: string
): PendingApprovalItem {
  let parsed: Record<string, unknown> = {};
  try {
    parsed = JSON.parse(rawArgs || '{}');
  } catch {
    parsed = {};
  }
  const serverName =
    typeof parsed.mcp_server === 'string' ? parsed.mcp_server : 'mcp-connector';
  const toolName =
    typeof parsed.tool_name === 'string' ? parsed.tool_name : rawToolName;
  const inp =
    parsed.input && typeof parsed.input === 'object'
      ? (parsed.input as Record<string, unknown>)
      : parsed;

  return {
    threadId,
    toolCallId,
    serverName,
    toolName,
    targetDomain: typeof inp.domain === 'string' ? inp.domain : '',
    targetApp: typeof inp.app_name === 'string' ? inp.app_name : '',
    grantId: typeof inp.grant_id === 'string' ? inp.grant_id : undefined,
    reason: typeof inp.reason === 'string' ? inp.reason : '',
    privacyEmail: typeof inp.privacy_email === 'string' ? inp.privacy_email : undefined,
    emailSubject: typeof inp.email_subject === 'string' ? inp.email_subject : undefined,
    emailBody: typeof inp.email_body === 'string' ? inp.email_body : undefined,
    rawArgs,
  };
}

export default function App() {
  const client = useMemo(
    () =>
      new TrueForge({
        baseUrl: window.location.origin,
        timeoutInSeconds: 600,
      }),
    []
  );

  const [ledger, setLedger] = useState<LedgerResponse | null>(null);
  const [running, setRunning] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [turnStatus, setTurnStatus] = useState('standby');
  const [sandboxId, setSandboxId] = useState<string | null>(null);
  const [subagents, setSubagents] = useState<string[]>([]);
  const [skillRead, setSkillRead] = useState(false);
  const [pendingQuestions, setPendingQuestions] = useState<PendingQuestionItem[]>([]);
  const [pendingApprovals, setPendingApprovals] = useState<PendingApprovalItem[]>([]);
  const [decisions, setDecisions] = useState<Record<string, 'allow' | 'deny'>>({});
  const [finalReport, setFinalReport] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [traces, setTraces] = useState<TraceEvent[]>([]);

  const eventsRef = useRef<Map<string, TrueForgeApi.TurnStreamingEvent>>(new Map());
  const sessionIdRef = useRef<string | null>(null);
  const turnIdRef = useRef<string | null>(null);
  const lastEventIdRef = useRef<string | undefined>(undefined);
  const traceSeqRef = useRef(0);

  const pushTrace = useCallback((kind: TraceEvent['kind'], label: string, detail: string) => {
    traceSeqRef.current += 1;
    const item: TraceEvent = {
      id: `${Date.now()}-${traceSeqRef.current}`,
      kind,
      label,
      detail: detail.slice(0, 220),
      time: nowClock(),
    };
    setTraces((prev) => [...prev.slice(-80), item]);
  }, []);

  const refreshLedger = useCallback(async () => {
    try {
      const res = await fetch('/local-api/ledger');
      if (res.ok) setLedger(await res.json());
    } catch {
      // ignore transient error
    }
  }, []);

  useEffect(() => {
    void refreshLedger();
  }, [refreshLedger]);

  const consumeStream = useCallback(
    async (stream: AsyncIterable<TrueForgeApi.TurnStreamingEvent>) => {
      const pausedQuestions: PendingQuestionItem[] = [];
      const pausedApprovals: PendingApprovalItem[] = [];

      for await (const event of stream) {
        lastEventIdRef.current = event.id;

        if (isEventDelta(event)) {
          const base = eventsRef.current.get(event.id);
          if (base) mergeEventDelta(base, event);
          continue;
        }

        eventsRef.current.set(event.id, event);

        if (event.type === 'turn.created') {
          turnIdRef.current = event.turnId;
          setTurnStatus('running');
          pushTrace('info', 'turn', `Started turn ${event.turnId.slice(0, 12)}...`);
        } else if (event.type === 'sandbox.created') {
          setSandboxId(event.sandboxId ?? 'daytona');
          pushTrace('sandbox', 'daytona', `Started ${event.sandboxId ?? 'sandbox'}`);
        } else if (event.type === 'thread.created') {
          setSubagents((prev) => [...prev, event.title]);
          pushTrace('subagent', 'subagent', `Started ${event.title}`);
        } else if (event.type === 'thread.done') {
          pushTrace('subagent', 'subagent', `${event.threadId.slice(0, 8)} finished`);
        } else if (event.type === 'tool.response') {
          const raw = String(event.content ?? '');
          if (raw.includes('digital-hygiene-audit')) {
            setSkillRead(true);
          }
          pushTrace('tool', 'tool.resp', raw.replace(/\s+/g, ' '));
          void refreshLedger();
        } else if (event.type === 'tool.response_required') {
          for (const ref of event.toolCalls ?? []) {
            const msg = eventsRef.current.get(ref.sourceEventId);
            const call =
              msg?.type === 'model.message'
                ? msg.toolCalls?.find((tc) => tc.id === ref.id)
                : undefined;
            let parsed: { question?: string; options?: string[] } = {};
            try {
              parsed = JSON.parse(call?.function?.arguments ?? '{}');
            } catch {
              parsed = {};
            }
            pausedQuestions.push({
              threadId: event.threadId,
              toolCallId: ref.id,
              question: parsed.question ?? 'Confirm how to handle this app',
              options: Array.isArray(parsed.options) ? parsed.options : [],
            });
          }
          pushTrace('pause', 'question', 'Paused to check active order/login conflict');
        } else if (event.type === 'tool.approval_required') {
          for (const ref of event.toolCalls ?? []) {
            const msg = eventsRef.current.get(ref.sourceEventId);
            const call =
              msg?.type === 'model.message'
                ? msg.toolCalls?.find((tc) => tc.id === ref.id)
                : undefined;
            const item = parseApproval(
              event.threadId,
              ref.id,
              call?.toolInfo?.name ?? 'gated_tool',
              call?.function?.arguments ?? '{}'
            );
            pausedApprovals.push(item);
          }
          pushTrace('pause', 'approval', `Waiting for approval (${pausedApprovals.length})`);
        } else if (event.type === 'turn.update' && event.state?.status === 'paused') {
          setTurnStatus('paused');
          setPendingQuestions(pausedQuestions);
          setPendingApprovals(pausedApprovals);
          setDecisions((prev) => {
            const next = { ...prev };
            for (const item of pausedApprovals) {
              if (!next[item.toolCallId]) next[item.toolCallId] = 'allow';
            }
            return next;
          });
          setRunning(false);
          return;
        } else if (event.type === 'turn.done') {
          setTurnStatus(event.state?.status ?? 'done');
          setPendingQuestions([]);
          setPendingApprovals([]);
          setRunning(false);
          if (event.state?.status === 'done') {
            setFinalReport(extractTextContent(event.state.output?.content));
            pushTrace('info', 'done', 'Audit finished');
          } else if (event.state?.status === 'error') {
            const msg = event.state.message ?? 'Turn failed';
            setErrorMsg(msg);
            pushTrace('error', 'error', msg);
          }
          void refreshLedger();
        }
      }
    },
    [pushTrace, refreshLedger]
  );

  const startAudit = useCallback(
    async (prompt: string) => {
      setRunning(true);
      setErrorMsg(null);
      setFinalReport('');
      setPendingQuestions([]);
      setPendingApprovals([]);
      setDecisions({});
      setSandboxId(null);
      setSubagents([]);
      setSkillRead(false);
      setTraces([]);
      eventsRef.current = new Map();
      lastEventIdRef.current = undefined;
      turnIdRef.current = null;

      try {
        const { data: session } = await client.sessions.create({
          agent: { name: 'ghostauth' },
        });
        sessionIdRef.current = session.id;
        pushTrace('info', 'session', `Opened TrueForge session ${session.id.slice(0, 12)}...`);

        const stream = await client.sessions.createTurnStream(session.id, {
          input: [{ type: 'user.message', content: prompt }],
        });
        await consumeStream(stream);
      } catch (err) {
        setRunning(false);
        setTurnStatus('error');
        const msg = err instanceof Error ? err.message : String(err);
        setErrorMsg(msg);
        pushTrace('error', 'error', msg);
      }
    },
    [client, consumeStream, pushTrace]
  );

  const resumeWithEvents = useCallback(
    async (userEvents: TrueForgeApi.TurnUserEventMessage[]) => {
      const sessionId = sessionIdRef.current;
      const turnId = turnIdRef.current;
      if (!sessionId || !turnId) return;

      setRunning(true);
      setTurnStatus('running');
      setPendingQuestions([]);
      setPendingApprovals([]);

      try {
        const resumeStream = await client.sessions.subscribeToTurn(
          sessionId,
          turnId,
          { afterEventId: lastEventIdRef.current },
          { timeoutInSeconds: 600 }
        );
        await client.sessions.createTurnEvents(sessionId, turnId, {
          events: userEvents,
        });
        await consumeStream(resumeStream);
      } catch (err) {
        setRunning(false);
        setTurnStatus('error');
        const msg = err instanceof Error ? err.message : String(err);
        setErrorMsg(msg);
        pushTrace('error', 'error', msg);
      }
    },
    [client, consumeStream, pushTrace]
  );

  const handleAnswerQuestion = (q: PendingQuestionItem, answer: string) => {
    pushTrace('info', 'answer', answer);
    void resumeWithEvents([
      {
        type: 'user.tool_response',
        threadId: q.threadId,
        toolCallId: q.toolCallId,
        content: answer,
      },
    ]);
  };

  const handleSubmitApprovals = () => {
    const events: TrueForgeApi.TurnUserEventMessage[] = pendingApprovals.map((item) => {
      const choice = decisions[item.toolCallId] ?? 'allow';
      pushTrace(
        'info',
        choice.toUpperCase(),
        `${item.toolName} (${item.targetApp || item.targetDomain || item.grantId})`
      );
      return {
        type: 'user.tool_approval',
        threadId: item.threadId,
        toolCallId: item.toolCallId,
        approval:
          choice === 'deny'
            ? { status: 'deny', reason: 'User denied action from GhostAuth' }
            : { status: 'allow' },
      };
    });
    void resumeWithEvents(events);
  };

  const handleReset = async () => {
    setResetting(true);
    try {
      const res = await fetch('/local-api/reset', { method: 'POST' });
      if (res.ok) {
        const payload = await res.json();
        setLedger(payload);
        setFinalReport('');
        setErrorMsg(null);
        setPendingApprovals([]);
        setPendingQuestions([]);
        setTurnStatus('standby');
        setSandboxId(null);
        setSubagents([]);
        setSkillRead(false);
        setTraces([]);
      }
    } finally {
      setResetting(false);
    }
  };

  const handleImportDomains = (rawInput: string) => {
    const domains = rawInput
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const grantsJson = JSON.stringify(
      domains.map((dom) => ({
        app_name: dom.split('.')[0].replace(/^./, (c) => c.toUpperCase()),
        domain: dom,
        scopes: ['drive.readonly', 'profile.email'],
      }))
    );
    void startAudit(
      `Import these custom apps with mode="append" via import_oauth_grants: ${grantsJson}. Then run the full audit including live HIBP public breach checks for these domains, pause for my approval before any irreversible action, and produce the <2-minute report.`
    );
  };

  const totals = ledger?.scored.totals;
  const slas = ledger?.memory.pending_erasure_requests ?? [];
  const whitelistCount = ledger?.memory.whitelist_apps.length ?? 0;

  return (
    <div className="ga-page">
      <header className="ga-masthead">
        <div className="ga-masthead-inner">
          <div>
            <div className="ga-kicker">
              <span className="ga-kicker-dot" />
              Built on TrueForge, Daytona Sandbox &amp; Gemini
            </div>
            <h1 className="ga-h1">GhostAuth</h1>

            <div className="ga-story-grid">
              <div className="ga-story-card">
                <div className="ga-story-label">The Problem</div>
                <p className="ga-story-text">
                  Over the years, people sign into dozens of apps with their email, forget old
                  accounts that get breached, and miss free trials that auto-renew. Cleaning this up
                  by hand takes hours, and revoking things blindly can lock you out of an active
                  order or login.
                </p>
              </div>
              <div className="ga-story-card">
                <div className="ga-story-label">What GhostAuth Solves With TrueForge</div>
                <p className="ga-story-text">
                  GhostAuth checks your connected apps, recent inbox receipts, and breach records
                  together inside TrueForge. It routes around broken opt-out links, remembers what
                  you kept last time, and pauses for your click before changing anything permanent.
                </p>
              </div>
            </div>
          </div>

          <div className="ga-actions">
            <button
              type="button"
              className="ga-btn ga-btn-primary"
              disabled={running}
              onClick={() => void startAudit(RUN1_PROMPT)}
            >
              <Play size={14} />
              {running ? 'Audit Running...' : 'Run Audit'}
            </button>
            <button
              type="button"
              className="ga-btn ga-btn-dark"
              disabled={running}
              onClick={() => void startAudit(RUN2_PROMPT)}
            >
              <RefreshCw size={14} />
              Run Follow-Up
            </button>
            <button
              type="button"
              className="ga-btn"
              disabled={running || resetting}
              onClick={() => void handleReset()}
            >
              <RotateCcw size={14} />
              {resetting ? 'Resetting...' : 'Reset Demo'}
            </button>
          </div>
        </div>
      </header>

      <section className="ga-platform-band" aria-label="How TrueForge Powers GhostAuth">
        <div className="ga-platform-inner">
          <div className="ga-platform-head">
            <span className="ga-platform-heading">How This App Uses TrueForge</span>
            <span className="ga-stat-label">
              4 MCP Connectors · Gemini 3.1 Flash Lite · {totals?.total_inbox_signals_correlated ?? 135} Inbox Signals
            </span>
          </div>

          <div className="ga-platform-grid">
            <div
              className={`ga-platform-card ${
                pendingApprovals.length > 0 ? 'held' : turnStatus === 'done' ? 'lit' : ''
              }`}
            >
              <div className="ga-platform-card-top">
                <span className="ga-platform-card-title">1. Approval Pauses</span>
                <span className="ga-platform-card-tag">
                  {pendingApprovals.length > 0 ? `${pendingApprovals.length} waiting` : 'Compulsory'}
                </span>
              </div>
              <p className="ga-platform-card-desc">
                TrueForge holds revocations, unsubscribes, and legal deletion emails until you
                review the details and click Allow or Deny.
              </p>
            </div>

            <div className={`ga-platform-card ${sandboxId || skillRead ? 'lit' : ''}`}>
              <div className="ga-platform-card-top">
                <span className="ga-platform-card-title">2. Daytona Sandbox + SKILL.md</span>
                <span className="ga-platform-card-tag">
                  {sandboxId ? 'Running' : skillRead ? 'Loaded' : 'On Demand'}
                </span>
              </div>
              <p className="ga-platform-card-desc">
                Pulls 135 inbox records into an isolated Daytona container and runs our Python
                scorer so raw email data never bloats the prompt.
              </p>
            </div>

            <div
              className={`ga-platform-card ${
                pendingQuestions.length > 0 ? 'held' : subagents.length > 0 ? 'lit' : ''
              }`}
            >
              <div className="ga-platform-card-top">
                <span className="ga-platform-card-title">3. Sub-Agents + Conflict Check</span>
                <span className="ga-platform-card-tag">
                  {pendingQuestions.length > 0
                    ? 'Asking you'
                    : subagents.length > 0
                      ? `${subagents.length} checked`
                      : 'Active'}
                </span>
              </div>
              <p className="ga-platform-card-desc">
                A sub-agent checks recent orders and 2FA codes. If a breached site still has an
                active delivery, GhostAuth stops and asks you first.
              </p>
            </div>

            <div className={`ga-platform-card ${slas.length > 1 || whitelistCount > 4 ? 'lit' : ''}`}>
              <div className="ga-platform-card-top">
                <span className="ga-platform-card-title">4. Memory + Failure Fallback</span>
                <span className="ga-platform-card-tag">
                  {whitelistCount} kept · {slas.length} SLAs
                </span>
              </div>
              <p className="ga-platform-card-desc">
                Remembers kept apps and 30-day deletion tickets across runs, and drafts DPDP/GDPR
                emails when a site blocks automatic removal.
              </p>
            </div>
          </div>
        </div>
      </section>

      <div className="ga-ribbon">
        <div className="ga-ribbon-inner">
          <div className="ga-stats">
            <div className="ga-stat">
              <span className="ga-stat-num">
                {totals?.active_grants_evaluated ?? 28}
              </span>
              <span className="ga-stat-label">Active Apps</span>
            </div>
            <div className="ga-stat">
              <span className="ga-stat-num danger">
                {totals?.tier_breakdown.CRITICAL_BREACHED ?? 0}
              </span>
              <span className="ga-stat-label">Breached</span>
            </div>
            <div className="ga-stat">
              <span className="ga-stat-num warn">
                {totals?.tier_breakdown.URGENT_TRIAL_TRAP ?? 0}
              </span>
              <span className="ga-stat-label">Trial Renewals</span>
            </div>
            <div className="ga-stat">
              <span className="ga-stat-num safe">
                {totals?.revoked_already ?? 0}
              </span>
              <span className="ga-stat-label">Revoked</span>
            </div>
            <div className="ga-stat">
              <span className="ga-stat-num safe">{slas.length}</span>
              <span className="ga-stat-label">Deletion Tickets</span>
            </div>
            <div className="ga-stat">
              <span className="ga-stat-num">{whitelistCount}</span>
              <span className="ga-stat-label">Kept Apps</span>
            </div>
          </div>
        </div>
      </div>

      <main className="ga-workspace">
        <LedgerPanel
          ledger={ledger}
          running={running}
          onImportDomains={handleImportDomains}
        />
        <GateRail
          running={running}
          turnStatus={turnStatus}
          pendingQuestions={pendingQuestions}
          pendingApprovals={pendingApprovals}
          decisions={decisions}
          finalReport={finalReport}
          errorMsg={errorMsg}
          traces={traces}
          onAnswerQuestion={handleAnswerQuestion}
          onSetDecision={(id, decision) =>
            setDecisions((prev) => ({ ...prev, [id]: decision }))
          }
          onSubmitApprovals={handleSubmitApprovals}
          onSendCustomPrompt={(text) => void startAudit(text)}
        />
      </main>
    </div>
  );
}
