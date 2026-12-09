import { useState } from 'react';
import Markdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Send,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type {
  PendingApprovalItem,
  PendingQuestionItem,
  TraceEvent,
} from '../types';

interface GateRailProps {
  running: boolean;
  turnStatus: string;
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

function actionLabel(toolName: string): string {
  switch (toolName) {
    case 'revoke_oauth_grant':
      return 'Revoke OAuth';
    case 'unsubscribe_sender':
      return 'Unsubscribe';
    case 'send_erasure_request':
      return 'Send Deletion Email';
    default:
      return toolName;
  }
}

export function GateRail({
  running,
  turnStatus,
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

  const statusLabel =
    turnStatus === 'paused'
      ? 'Waiting for you'
      : turnStatus === 'done'
        ? 'Complete'
        : turnStatus === 'running'
          ? 'Running'
          : turnStatus === 'error'
            ? 'Error'
            : 'Ready';

  return (
    <aside className="ga-rail" aria-label="Live Audit and Approvals">
      <section className="ga-panel">
        <div className="ga-panel-header">
          <h2 className="ga-panel-title">
            <Cpu size={17} />
            Live Audit &amp; Approvals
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
            {statusLabel}
          </span>
        </div>

        {errorMsg && (
          <div className="ga-gate-box" role="alert">
            <div className="ga-gate-title">Something went wrong</div>
            <div style={{ fontSize: 12, marginTop: 4 }}>{errorMsg}</div>
          </div>
        )}

        {pendingQuestions.map((q) => (
          <div key={q.toolCallId} className="ga-conflict-box">
            <h4>
              <AlertTriangle
                size={15}
                style={{ marginRight: 6, verticalAlign: 'text-bottom' }}
              />
              Check this before removing access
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
                    placeholder="e.g. Keep PixelCart Deals for now"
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

        {pendingApprovals.length > 0 && (
          <div className="ga-gate-box">
            <div className="ga-gate-head">
              <h4 className="ga-gate-title">
                Waiting for your approval ({pendingApprovals.length})
              </h4>
              <button
                type="button"
                className="ga-btn ga-btn-primary ga-btn-sm"
                onClick={onSubmitApprovals}
              >
                <ShieldCheck size={14} />
                Submit Decisions
              </button>
            </div>

            {pendingApprovals.map((item) => {
              const choice = decisions[item.toolCallId] ?? 'allow';
              return (
                <div key={item.toolCallId} className="ga-gate-item">
                  <div className="ga-gate-item-top">
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span className="ga-badge danger">{actionLabel(item.toolName)}</span>
                        <strong style={{ fontSize: 13 }}>
                          {item.targetApp || item.targetDomain || item.grantId}
                        </strong>
                      </div>
                      <div className="ga-domain">
                        {item.serverName}
                        {item.targetDomain ? ` | ${item.targetDomain}` : ''}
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
                      <strong>Email Preview:</strong>{' '}
                      {item.emailSubject ?? 'DPDP / GDPR Erasure Request'}
                      {item.emailBody && <pre>{item.emailBody}</pre>}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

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
              Audit Summary (under 2 min review)
            </div>
            <Markdown remarkPlugins={[remarkGfm]}>{finalReport}</Markdown>
          </div>
        ) : (
          !running &&
          pendingApprovals.length === 0 &&
          pendingQuestions.length === 0 && (
            <div style={{ padding: 18, fontSize: 13, color: 'var(--ink-secondary)', lineHeight: 1.55 }}>
              Click <strong>Run Audit</strong> at the top right to start. TrueForge will spin up a
              Daytona sandbox, score all 28 apps and 135 emails, ask you about any active order
              conflicts, and pause here before removing access or sending deletion notices.
            </div>
          )
        )}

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
            Execution Log ({traces.length} events)
          </span>
          <button
            type="button"
            className="ga-btn ga-btn-sm"
            onClick={() => setShowRawTrace((v) => !v)}
          >
            {showRawTrace ? 'Hide Log' : 'Show Log'}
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
            placeholder="Ask a follow-up or check a domain (e.g. Check adobe.com)..."
            disabled={running}
          />
          <button
            type="submit"
            className="ga-btn ga-btn-dark ga-btn-sm"
            disabled={running || !promptDraft.trim()}
          >
            <Send size={13} />
            Send
          </button>
        </form>
      </section>
    </aside>
  );
}
