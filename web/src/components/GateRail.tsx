import { useState } from 'react';
import Markdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import {
  CheckCircle2,
  Cpu,
  Send,
  ShieldCheck,
  Terminal,
  AlertTriangle,
} from 'lucide-react';
import type {
  PendingApprovalItem,
  PendingQuestionItem,
  TraceEvent,
} from '../types';

interface GateRailProps {
  running: boolean;
  turnStatus: string;
  sandboxId: string | null;
  subagents: string[];
  skillRead: boolean;
  pendingQuestions: PendingQuestionItem[];
  pendingApprovals: PendingApprovalItem[];
  decisions: Record<string, 'allow' | 'deny'>;
  finalReport: string;
  errorMsg: string | null;
  traces: TraceEvent[];
  onAnswerQuestion: (q: PendingQuestionItem, answer: string) => void;
  onSetDecision: (toolCallId: string, decision: 'allow' | 'deny') => void;
  onSubmitApprovals: () => void;
  onSendCustomPrompt: (text: string) => void;
}

export function GateRail({
  running,
  turnStatus,
  sandboxId,
  subagents,
  skillRead,
  pendingQuestions,
  pendingApprovals,
  decisions,
  finalReport,
  errorMsg,
  traces,
  onAnswerQuestion,
  onSetDecision,
  onSubmitApprovals,
  onSendCustomPrompt,
}: GateRailProps) {
  const [customAnswer, setCustomAnswer] = useState('');
  const [promptDraft, setPromptDraft] = useState('');
  const [showRawTrace, setShowRawTrace] = useState(false);

  return (
    <aside className="ga-rail" aria-label="TrueForge Agent & Human Gate Rail">
      <section className="ga-panel">
        <div className="ga-panel-header">
          <h2 className="ga-panel-title">
            <Cpu size={17} />
            TrueForge Harness &amp; Human Gate
          </h2>
          <span
            className={`ga-badge ${
              turnStatus === 'paused'
                ? 'danger'
                : turnStatus === 'done'
                  ? 'safe'
                  : turnStatus === 'error'
                    ? 'danger'
                    : 'neutral'
            }`}
          >
            {turnStatus || 'Standby'}
          </span>
        </div>

        {/* Live TrueForge Capability Telemetry */}
        <div className="ga-telemetry-grid">
          <div className={`ga-tel-item ${sandboxId ? 'lit' : ''}`}>
            <span>Daytona Sandbox</span>
            <span>{sandboxId ? 'Active' : 'Idle'}</span>
          </div>
          <div className={`ga-tel-item ${skillRead ? 'lit' : ''}`}>
            <span>Git SKILL.md</span>
            <span>{skillRead ? 'Mounted' : 'Ready'}</span>
          </div>
          <div className={`ga-tel-item ${subagents.length > 0 ? 'lit' : ''}`}>
            <span>Sub-Agents</span>
            <span>{subagents.length > 0 ? `${subagents.length} ran` : 'Ready'}</span>
          </div>
          <div
            className={`ga-tel-item ${
              pendingApprovals.length > 0 || pendingQuestions.length > 0 ? 'lit' : ''
            }`}
          >
            <span>HITL Gate</span>
            <span>
              {pendingApprovals.length > 0
                ? `${pendingApprovals.length} held`
                : pendingQuestions.length > 0
                  ? 'Question'
                  : 'Enforced'}
            </span>
          </div>
        </div>

        {errorMsg && (
          <div className="ga-gate-box" role="alert">
            <div className="ga-gate-title">Turn Error</div>
            <div style={{ fontSize: 12, marginTop: 4 }}>{errorMsg}</div>
          </div>
        )}

        {/* Active Conflict Question Card */}
        {pendingQuestions.map((q) => (
          <div key={q.toolCallId} className="ga-conflict-box">
            <h4>
              <AlertTriangle
                size={15}
                style={{ marginRight: 6, verticalAlign: 'text-bottom' }}
              />
              Conflict Disambiguation Required
            </h4>
            <p style={{ margin: '0 0 10px', fontSize: 13, lineHeight: 1.45 }}>
              {q.question}
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {q.options.map((opt) => (
                <button
                  key={opt}
                  type="button"
                  className="ga-btn ga-btn-dark ga-btn-sm"
                  style={{ justifyContent: 'flex-start' }}
                  onClick={() => onAnswerQuestion(q, opt)}
                >
                  {opt}
                </button>
              ))}
              {q.options.length === 0 && (
                <div style={{ display: 'flex', gap: 6 }}>
                  <input
                    className="ga-input"
                    value={customAnswer}
                    onChange={(e) => setCustomAnswer(e.target.value)}
                    placeholder="e.g. Keep and whitelist PixelCart Deals"
                  />
                  <button
                    type="button"
                    className="ga-btn ga-btn-dark ga-btn-sm"
                    onClick={() => {
                      onAnswerQuestion(
                        q,
                        customAnswer.trim() ||
                          'Keep and whitelist this app due to active dependency'
                      );
                      setCustomAnswer('');
                    }}
                  >
                    Reply
                  </button>
                </div>
              )}
            </div>
          </div>
        ))}

        {/* Compulsory Tool Approval Gate */}
        {pendingApprovals.length > 0 && (
          <div className="ga-gate-box">
            <div className="ga-gate-head">
              <h4 className="ga-gate-title">
                HOLD — {pendingApprovals.length} Irreversible Action
                {pendingApprovals.length > 1 ? 's' : ''} Pending Sign-Off
              </h4>
              <button
                type="button"
                className="ga-btn ga-btn-primary ga-btn-sm"
                onClick={onSubmitApprovals}
              >
                <ShieldCheck size={14} />
                Confirm Decisions
              </button>
            </div>

            {pendingApprovals.map((item) => {
              const choice = decisions[item.toolCallId] ?? 'allow';
              return (
                <div key={item.toolCallId} className="ga-gate-item">
                  <div className="ga-gate-item-top">
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span className="ga-badge danger">{item.toolName}</span>
                        <strong style={{ fontSize: 13 }}>
                          {item.targetApp || item.targetDomain || item.grantId}
                        </strong>
                      </div>
                      <div className="ga-domain">
                        {item.serverName}
                        {item.targetDomain ? ` · ${item.targetDomain}` : ''}
                        {item.privacyEmail ? ` -> ${item.privacyEmail}` : ''}
                      </div>
                      {item.reason && (
                        <div style={{ fontSize: 12, marginTop: 4, color: 'var(--ink-secondary)' }}>
                          {item.reason}
                        </div>
                      )}
                    </div>

                    <div className="ga-decision-pills">
                      <button
                        type="button"
                        className={`ga-decision-btn ${choice === 'allow' ? 'allow-active' : ''}`}
                        onClick={() => onSetDecision(item.toolCallId, 'allow')}
                      >
                        ALLOW
                      </button>
                      <button
                        type="button"
                        className={`ga-decision-btn ${choice === 'deny' ? 'deny-active' : ''}`}
                        onClick={() => onSetDecision(item.toolCallId, 'deny')}
                      >
                        DENY
                      </button>
                    </div>
                  </div>

                  {(item.emailSubject || item.emailBody) && (
                    <div className="ga-email-preview">
                      <strong>Legal Notice Preview:</strong>{' '}
                      {item.emailSubject ?? 'DPDP / GDPR Erasure Request'}
                      {item.emailBody && <pre>{item.emailBody}</pre>}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {/* Executive Sub-2-Minute Report */}
        {finalReport ? (
          <div className="ga-report">
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 6,
                fontFamily: 'var(--font-mono)',
                fontSize: 11,
                color: 'var(--accent-safe)',
                fontWeight: 600,
                textTransform: 'uppercase',
              }}
            >
              <CheckCircle2 size={14} />
              Actionable Report (&lt; 2 min review)
            </div>
            <Markdown remarkPlugins={[remarkGfm]}>{finalReport}</Markdown>
          </div>
        ) : (
          !running &&
          pendingApprovals.length === 0 &&
          pendingQuestions.length === 0 && (
            <div style={{ padding: 18, fontSize: 13, color: 'var(--ink-secondary)', lineHeight: 1.5 }}>
              Click <strong>Run Footprint Audit</strong> above to stream a live TrueForge turn:
              Daytona will mount <code>SKILL.md</code>, score all 28 grants &amp; 135 inbox signals
              in Python, pause on any active-order conflicts, and hold every irreversible action here
              for your explicit <strong>Allow / Deny</strong> sign-off.
            </div>
          )
        )}

        {/* Collapsible Live Trace Log */}
        <div
          style={{
            borderTop: '1px solid var(--border-hairline)',
            padding: '8px 16px',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
          }}
        >
          <span className="ga-stat-label">
            <Terminal size={12} style={{ marginRight: 5, verticalAlign: 'middle' }} />
            Harness Trace ({traces.length} events)
          </span>
          <button
            type="button"
            className="ga-btn ga-btn-sm"
            onClick={() => setShowRawTrace((v) => !v)}
          >
            {showRawTrace ? 'Hide Trace' : 'Show Trace'}
          </button>
        </div>

        {(showRawTrace || running) && traces.length > 0 && (
          <div className="ga-trace-list">
            {traces.map((t) => (
              <div key={t.id} className="ga-trace-row">
                <span style={{ color: '#9ca3af' }}>{t.time}</span>
                <span className={`ga-trace-tag ${t.kind}`}>{t.label}</span>
                <span>{t.detail}</span>
              </div>
            ))}
          </div>
        )}

        <form
          className="ga-prompt-bar"
          onSubmit={(e) => {
            e.preventDefault();
            if (!promptDraft.trim() || running) return;
            onSendCustomPrompt(promptDraft.trim());
            setPromptDraft('');
          }}
        >
          <input
            className="ga-input"
            value={promptDraft}
            onChange={(e) => setPromptDraft(e.target.value)}
            placeholder="Optional custom command (e.g. Check adobe.com breach)..."
            disabled={running}
          />
          <button
            type="submit"
            className="ga-btn ga-btn-dark ga-btn-sm"
            disabled={running || !promptDraft.trim()}
          >
            <Send size={13} />
            Run
          </button>
        </form>
      </section>
    </aside>
  );
}
