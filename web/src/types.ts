export interface PriorityFinding {
  grant_id: string;
  app_name: string;
  domain: string;
  tier: string;
  conflict: boolean;
  dormant_days: number;
  risky_scopes: string[];
  breach_status: string;
  breach_name?: string;
  breach_severity?: string;
  already_unsubscribed: boolean;
  privacy_email?: string;
  recommended_action: string;
  reasons: string[];
  recent_active_signals?: { category: string; subject: string; received_at: string }[];
  trial_alerts?: { amount?: string; renewal_date?: string; subject: string }[];
}

export interface ProtectedApp {
  app_name: string;
  domain: string;
  tier: string;
}

export interface PendingErasure {
  domain: string;
  app_name: string;
  privacy_email?: string;
  sent_at: string;
  ticket_id: string;
  sla_days: number;
  legal_basis?: string;
  reason?: string;
  email_subject?: string;
  email_body?: string;
  status: string;
}

export interface WhitelistEntry {
  app_name: string;
  domain: string;
  reason: string;
}

export interface RevokedGrant {
  grant_id: string;
  app_name: string;
  domain: string;
  scopes: string[];
}

export interface LedgerResponse {
  scored: {
    generated_at: string;
    totals: {
      total_grants_scanned: number;
      active_grants_evaluated: number;
      revoked_already: number;
      total_inbox_signals_correlated: number;
      tier_breakdown: Record<string, number>;
    };
    priority_findings: PriorityFinding[];
    stale_low_risk_count: number;
    protected_or_safe: ProtectedApp[];
    top_promo_senders: {
      domain: string;
      sender: string;
      count: number;
      unsubscribe_supported: boolean;
    }[];
  };
  memory: {
    user_email: string;
    whitelist_apps: WhitelistEntry[];
    pending_erasure_requests: PendingErasure[];
    revoked_grants: RevokedGrant[];
    unsubscribed_domains: string[];
    audit_history: { timestamp: string; action: string; domain?: string; app_name?: string }[];
  };
}

export interface PendingQuestionItem {
  threadId: string;
  toolCallId: string;
  question: string;
  options: string[];
}

export interface PendingApprovalItem {
  threadId: string;
  toolCallId: string;
  serverName: string;
  toolName: string;
  targetDomain: string;
  targetApp: string;
  grantId?: string;
  reason: string;
  privacyEmail?: string;
  emailSubject?: string;
  emailBody?: string;
  rawArgs: string;
}

export interface TraceEvent {
  id: string;
  kind: 'info' | 'sandbox' | 'subagent' | 'tool' | 'pause' | 'error';
  label: string;
  detail: string;
  time: string;
}
