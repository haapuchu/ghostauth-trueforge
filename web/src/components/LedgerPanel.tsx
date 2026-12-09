import { useMemo, useState } from 'react';
import { FileWarning, Lock, ShieldAlert, Upload } from 'lucide-react';
import type { LedgerResponse, PriorityFinding } from '../types';

type FilterTab = 'priority' | 'breached' | 'trials' | 'conflicts' | 'slas' | 'protected';

interface LedgerPanelProps {
  ledger: LedgerResponse | null;
  running: boolean;
  onImportDomains: (rawInput: string) => void;
}

function tierBadge(tier: string): { label: string; cls: string } {
  switch (tier) {
    case 'CRITICAL_BREACHED':
      return { label: 'Critical Breach', cls: 'danger' };
    case 'CONFLICT_ACTIVE_DEPENDENCY':
      return { label: 'Active Order Conflict', cls: 'warn' };
    case 'URGENT_TRIAL_TRAP':
      return { label: 'Trial Renewal', cls: 'warn' };
    case 'UNVERIFIED_HIGH_RISK':
      return { label: 'Lookup Timed Out (503)', cls: 'warn' };
    case 'PENDING_SLA':
      return { label: '30d Deletion Ticket', cls: 'safe' };
    case 'DORMANT_HIGH_SCOPE':
      return { label: 'Dormant Access', cls: 'neutral' };
    default:
      return { label: tier.replace(/_/g, ' '), cls: 'neutral' };
  }
}

const RISKY_SCOPES = new Set([
  'drive.file_full',
  'drive.readonly',
  'mail.modify',
  'mail.read',
  'offline_access',
  'calendar.write',
  'contacts.read',
]);

export function LedgerPanel({ ledger, running, onImportDomains }: LedgerPanelProps) {
  const [tab, setTab] = useState<FilterTab>('priority');
  const [query, setQuery] = useState('');
  const [showImport, setShowImport] = useState(false);
  const [customInput, setCustomInput] = useState('adobe.com, dropbox.com');

  const findings = ledger?.scored.priority_findings ?? [];
  const slas = ledger?.memory.pending_erasure_requests ?? [];
  const revoked = ledger?.memory.revoked_grants ?? [];
  const whitelisted = ledger?.memory.whitelist_apps ?? [];
  const safeApps = ledger?.scored.protected_or_safe ?? [];

  const filteredFindings = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((item: PriorityFinding) => {
      if (tab === 'breached' && item.tier !== 'CRITICAL_BREACHED') return false;
      if (tab === 'trials' && item.tier !== 'URGENT_TRIAL_TRAP') return false;
      if (
        tab === 'conflicts' &&
        item.tier !== 'CONFLICT_ACTIVE_DEPENDENCY' &&
        item.tier !== 'UNVERIFIED_HIGH_RISK'
      ) {
        return false;
      }
      if (!q) return true;
      return (
        item.app_name.toLowerCase().includes(q) ||
        item.domain.toLowerCase().includes(q) ||
        item.reasons.some((r) => r.toLowerCase().includes(q))
      );
    });
  }, [findings, tab, query]);

  return (
    <section className="ga-panel" aria-label="Connected Apps">
      <div className="ga-panel-header">
        <h2 className="ga-panel-title">
          <ShieldAlert size={17} />
          Connected Apps &amp; Inbox Activity
        </h2>
        <button
          type="button"
          className="ga-btn ga-btn-sm"
          onClick={() => setShowImport((v) => !v)}
        >
          <Upload size={14} />
          {showImport ? 'Hide Domain Import' : 'Check Your Own Domains'}
        </button>
      </div>

      {showImport && (
        <div className="ga-drawer">
          <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 6 }}>
            Paste domains or app JSON. GhostAuth adds them via{' '}
            <code>import_oauth_grants</code> and checks live Have I Been Pwned records.
          </div>
          <textarea
            className="ga-textarea"
            value={customInput}
            onChange={(e) => setCustomInput(e.target.value)}
            placeholder="e.g. adobe.com, dropbox.com"
          />
          <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 8 }}>
            <button
              type="button"
              className="ga-btn ga-btn-dark ga-btn-sm"
              disabled={running || !customInput.trim()}
              onClick={() => {
                onImportDomains(customInput.trim());
                setShowImport(false);
              }}
            >
              Import and Check Breaches
            </button>
          </div>
        </div>
      )}

      <div className="ga-tabs" role="tablist">
        <button
          type="button"
          className={`ga-tab ${tab === 'priority' ? 'selected' : ''}`}
          onClick={() => setTab('priority')}
        >
          Needs Attention ({findings.length})
        </button>
        <button
          type="button"
          className={`ga-tab ${tab === 'breached' ? 'selected' : ''}`}
          onClick={() => setTab('breached')}
        >
          Breached ({ledger?.scored.totals.tier_breakdown.CRITICAL_BREACHED ?? 0})
        </button>
        <button
          type="button"
          className={`ga-tab ${tab === 'trials' ? 'selected' : ''}`}
          onClick={() => setTab('trials')}
        >
          Trials ({ledger?.scored.totals.tier_breakdown.URGENT_TRIAL_TRAP ?? 0})
        </button>
        <button
          type="button"
          className={`ga-tab ${tab === 'conflicts' ? 'selected' : ''}`}
          onClick={() => setTab('conflicts')}
        >
          Conflicts &amp; Timeouts (
          {(ledger?.scored.totals.tier_breakdown.CONFLICT_ACTIVE_DEPENDENCY ?? 0) +
            (ledger?.scored.totals.tier_breakdown.UNVERIFIED_HIGH_RISK ?? 0)}
          )
        </button>
        <button
          type="button"
          className={`ga-tab ${tab === 'slas' ? 'selected' : ''}`}
          onClick={() => setTab('slas')}
        >
          Deletion Tickets ({slas.length})
        </button>
        <button
          type="button"
          className={`ga-tab ${tab === 'protected' ? 'selected' : ''}`}
          onClick={() => setTab('protected')}
        >
          Revoked &amp; Kept ({revoked.length + safeApps.length})
        </button>
      </div>

      {tab !== 'slas' && tab !== 'protected' && (
        <div className="ga-search-row">
          <input
            type="search"
            className="ga-input"
            placeholder="Filter by app, domain, breach, or trial..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      )}

      {tab === 'slas' ? (
        <div className="ga-sla-grid">
          {slas.map((sla) => (
            <div key={sla.ticket_id} className="ga-sla-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                <strong className="ga-app-name">{sla.app_name}</strong>
                <span className="ga-badge safe">{sla.ticket_id}</span>
              </div>
              <div className="ga-domain">
                {sla.domain} ({sla.privacy_email ?? 'privacy contact'})
              </div>
              <div style={{ fontSize: 12, marginTop: 6, color: 'var(--ink-secondary)' }}>
                {sla.legal_basis ?? 'DPDP Act 2023 / GDPR Art. 17'} ({sla.sla_days}-day window)
              </div>
              {sla.email_subject && (
                <pre>
                  Subject: {sla.email_subject}
                  {sla.email_body ? `\n\n${sla.email_body}` : ''}
                </pre>
              )}
            </div>
          ))}
          {slas.length === 0 && (
            <div style={{ padding: 18, color: 'var(--ink-secondary)' }}>
              No open deletion requests right now.
            </div>
          )}
        </div>
      ) : tab === 'protected' ? (
        <div className="ga-table-wrap">
          <table className="ga-table">
            <thead>
              <tr>
                <th>App</th>
                <th>Status</th>
                <th>Reason</th>
              </tr>
            </thead>
            <tbody>
              {revoked.map((r) => (
                <tr key={r.grant_id}>
                  <td>
                    <div className="ga-app-name">{r.app_name}</div>
                    <div className="ga-domain">{r.domain}</div>
                  </td>
                  <td>
                    <span className="ga-badge safe">Revoked</span>
                  </td>
                  <td>OAuth token disconnected</td>
                </tr>
              ))}
              {whitelisted.map((w) => (
                <tr key={w.domain}>
                  <td>
                    <div className="ga-app-name">{w.app_name}</div>
                    <div className="ga-domain">{w.domain}</div>
                  </td>
                  <td>
                    <span className="ga-badge safe">
                      <Lock size={10} style={{ marginRight: 4, verticalAlign: 'middle' }} />
                      Kept
                    </span>
                  </td>
                  <td>{w.reason}</td>
                </tr>
              ))}
              {safeApps
                .filter((s) => s.tier === 'ACTIVE_SAFE')
                .map((s) => (
                  <tr key={s.domain}>
                    <td>
                      <div className="ga-app-name">{s.app_name}</div>
                      <div className="ga-domain">{s.domain}</div>
                    </td>
                    <td>
                      <span className="ga-badge neutral">Active</span>
                    </td>
                    <td>Used recently, no breach found</td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="ga-table-wrap">
          <table className="ga-table">
            <thead>
              <tr>
                <th>App</th>
                <th>Status</th>
                <th>Permissions &amp; Age</th>
                <th>What We Found</th>
              </tr>
            </thead>
            <tbody>
              {filteredFindings.map((item) => {
                const badge = tierBadge(item.tier);
                return (
                  <tr key={item.grant_id}>
                    <td>
                      <div className="ga-app-name">{item.app_name}</div>
                      <div className="ga-domain">{item.domain}</div>
                    </td>
                    <td>
                      <span className={`ga-badge ${badge.cls}`}>{badge.label}</span>
                    </td>
                    <td>
                      <div className="ga-scopes">
                        {item.risky_scopes.length > 0 ? (
                          item.risky_scopes.map((sc) => (
                            <span
                              key={sc}
                              className={`ga-scope ${RISKY_SCOPES.has(sc) ? 'risky' : ''}`}
                            >
                              {sc}
                            </span>
                          ))
                        ) : (
                          <span className="ga-scope">profile.basic</span>
                        )}
                      </div>
                      <div className="ga-domain">{item.dormant_days}d since last refresh</div>
                    </td>
                    <td>
                      <div style={{ fontSize: 12, lineHeight: 1.4 }}>
                        {item.reasons.join(' ')}
                      </div>
                      {item.recent_active_signals && item.recent_active_signals.length > 0 && (
                        <div style={{ marginTop: 4, fontSize: 11, color: 'var(--accent-warn)' }}>
                          <FileWarning
                            size={11}
                            style={{ marginRight: 4, verticalAlign: 'text-bottom' }}
                          />
                          Recent activity: {item.recent_active_signals[0].subject}
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })}
              {filteredFindings.length === 0 && (
                <tr>
                  <td colSpan={4} style={{ textAlign: 'center', color: 'var(--ink-secondary)' }}>
                    Nothing in this view right now.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
