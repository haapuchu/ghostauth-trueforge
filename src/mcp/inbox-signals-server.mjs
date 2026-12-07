import { z } from 'zod';
import {
  appendAuditLog,
  loadRuntimeState,
  saveRuntimeState,
} from './state.mjs';
import { jsonToolResult, startMcpHttpServer } from './server-factory.mjs';

export function startInboxSignalsServer(port = 8102) {
  return startMcpHttpServer({
    port,
    name: 'inbox-signals-mcp',
    registerTools: (server) => {
      server.registerTool(
        'get_inbox_summary',
        {
          description:
            'Get a compact digest of inbox usage signals: active 2FA/orders/invoices, upcoming trial renewals, breach notices, and top promo senders.',
          inputSchema: {},
          annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        },
        async () => {
          const state = loadRuntimeState();
          const signals = state.inbox_signals ?? [];
          const unsub = new Set((state.memory?.unsubscribed_domains ?? []).map((d) => d.toLowerCase()));

          const criticalSignals = signals.filter((s) => s.category !== 'promo_newsletter');
          const promoCounts = new Map();
          for (const s of signals) {
            if (s.category !== 'promo_newsletter') continue;
            const d = s.domain.toLowerCase();
            if (unsub.has(d)) continue;
            const cur = promoCounts.get(d) ?? {
              domain: d,
              sender: s.sender,
              count: 0,
              unsubscribe_supported: Boolean(s.unsubscribe_supported),
            };
            cur.count += 1;
            promoCounts.set(d, cur);
          }

          return jsonToolResult({
            total_messages: signals.length,
            critical_signals: criticalSignals,
            active_promo_senders: [...promoCounts.values()].sort((a, b) => b.count - a.count),
          });
        }
      );

      server.registerTool(
        'search_inbox_signals',
        {
          description:
            'Search inbox emails/receipts/2FA signals by domain, category, or recency window with pagination to keep context compact.',
          inputSchema: {
            domain: z.string().optional().describe('Filter by sender domain (e.g. pixelcart.example)'),
            category: z
              .string()
              .optional()
              .describe('Category: security_2fa, active_order, finance_receipt, billing_invoice, trial_renewal, breach_notice, erasure_ack, promo_newsletter'),
            days_back: z.number().int().min(1).optional().describe('Only return signals from the last N days'),
            limit: z.number().int().min(1).max(50).optional().describe('Page size (default 15, max 50)'),
            offset: z.number().int().min(0).optional().describe('Pagination offset (default 0)'),
          },
          annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        },
        async ({ domain, category, days_back, limit = 15, offset = 0 }) => {
          const state = loadRuntimeState();
          const now = Date.now();
          let items = state.inbox_signals ?? [];

          if (domain) {
            const d = domain.toLowerCase();
            items = items.filter((s) => s.domain.toLowerCase() === d);
          }
          if (category) {
            items = items.filter((s) => s.category === category);
          }
          if (typeof days_back === 'number') {
            const cutoff = now - days_back * 86_400_000;
            items = items.filter((s) => Date.parse(s.received_at) >= cutoff);
          }

          const slice = items.slice(offset, offset + limit);
          return jsonToolResult({
            total_matches: items.length,
            offset,
            returned: slice.length,
            signals: slice,
          });
        }
      );

      server.registerTool(
        'dump_all_inbox_signals',
        {
          description:
            'Export all raw inbox signals (~65 KB). Use only inside sandboxed Code Mode or when large_tool_response offloading is enabled.',
          inputSchema: {},
          annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        },
        async () => {
          const state = loadRuntimeState();
          return jsonToolResult({
            total_messages: state.inbox_signals?.length ?? 0,
            signals: state.inbox_signals ?? [],
          });
        }
      );

      server.registerTool(
        'unsubscribe_sender',
        {
          description:
            'IRREVERSIBLE: Unsubscribe from a sender/trial marketing channel. Requires human approval. Fails if vendor disabled one-click unsubscribe.',
          inputSchema: {
            domain: z.string().describe('Sender domain to unsubscribe from (e.g. resumeboost.example)'),
            reason: z.string().describe('Reason for unsubscribing'),
          },
          annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false },
        },
        async ({ domain, reason }) => {
          const state = loadRuntimeState();
          const normalized = domain.toLowerCase();
          const matching = (state.inbox_signals ?? []).filter(
            (s) => s.domain.toLowerCase() === normalized
          );

          if (matching.length === 0) {
            return jsonToolResult({ ok: false, error: `No inbox records for ${domain}` }, true);
          }

          const supportsUnsub = matching.some((s) => s.unsubscribe_supported);
          if (!supportsUnsub) {
            appendAuditLog(state, {
              action: 'unsubscribe_sender_failed',
              domain: normalized,
              error_code: 'UNSUBSCRIBE_UNSUPPORTED',
            });
            saveRuntimeState(state);

            return jsonToolResult(
              {
                ok: false,
                error_code: 'UNSUBSCRIBE_UNSUPPORTED',
                http_status: 403,
                domain: normalized,
                message:
                  `Vendor ${normalized} does not expose a working RFC-8058 unsubscribe endpoint. ` +
                  `Recovery recommended: escalate via send_erasure_request to the vendor's privacy contact.`,
              },
              true
            );
          }

          state.memory ??= {};
          const unsubList = state.memory.unsubscribed_domains ?? [];
          if (!unsubList.includes(normalized)) {
            state.memory.unsubscribed_domains = [...unsubList, normalized];
          }
          appendAuditLog(state, {
            action: 'unsubscribe_sender',
            domain: normalized,
            reason,
          });
          saveRuntimeState(state);

          return jsonToolResult({
            ok: true,
            domain: normalized,
            status: 'unsubscribed',
            reason,
          });
        }
      );

      server.registerTool(
        'send_erasure_request',
        {
          description:
            'IRREVERSIBLE: Send a formal DPDP Act 2023 / GDPR Art. 17 permanent account & data erasure request to a vendor privacy email. Include email_subject and email_body so the user sees the exact notice during approval.',
          inputSchema: {
            domain: z.string().describe('Vendor domain (e.g. quickpdf.example)'),
            app_name: z.string().describe('Human-readable app name'),
            privacy_email: z.string().email().describe('Recipient vendor privacy/DPO email'),
            legal_basis: z
              .string()
              .optional()
              .describe('Applicable framework (default: DPDP Act 2023 Section 12 & GDPR Art. 17)'),
            reason: z.string().describe('Why permanent erasure is requested (e.g. breach or failed revoke)'),
            email_subject: z
              .string()
              .optional()
              .describe('Exact subject line previewed to the user in the Allow/Deny approval gate'),
            email_body: z
              .string()
              .optional()
              .describe('Exact formal erasure email body previewed to the user in the Allow/Deny approval gate'),
          },
          annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false },
        },
        async ({
          domain,
          app_name,
          privacy_email,
          legal_basis = 'DPDP Act 2023 Section 12 & GDPR Art. 17',
          reason,
          email_subject,
          email_body,
        }) => {
          const state = loadRuntimeState();
          const normalized = domain.toLowerCase();
          state.memory ??= {};
          state.memory.pending_erasure_requests ??= [];

          const existing = state.memory.pending_erasure_requests.find(
            (p) => p.domain.toLowerCase() === normalized
          );
          if (existing) {
            return jsonToolResult({
              ok: true,
              duplicate_prevented: true,
              ticket_id: existing.ticket_id,
              domain: normalized,
              status: existing.status,
              message: `Erasure request ${existing.ticket_id} already sent on ${existing.sent_at}; still within 30-day SLA.`,
            });
          }

          const userEmail = state.memory.user_email ?? 'user@example.com';
          const resolvedSubject =
            email_subject?.trim() ||
            `Formal Data & Account Erasure Request (${legal_basis}) — ${app_name}`;
          const resolvedBody =
            email_body?.trim() ||
            `Dear ${app_name} Data Protection Officer,\n\nPursuant to ${legal_basis}, please permanently erase all personal data, OAuth tokens, and account records associated with ${userEmail} on ${normalized}.\nReason: ${reason}\n\nPlease confirm completion within 30 days.\n\nSincerely,\n${userEmail}`;

          const ticketId = `ER-${Math.floor(1000 + Math.random() * 9000)}`;
          const record = {
            domain: normalized,
            app_name,
            privacy_email,
            sent_at: new Date().toISOString(),
            ticket_id: ticketId,
            sla_days: 30,
            legal_basis,
            reason,
            email_subject: resolvedSubject,
            email_body: resolvedBody,
            status: 'sent_awaiting_vendor_confirmation',
          };
          state.memory.pending_erasure_requests.push(record);
          appendAuditLog(state, {
            action: 'send_erasure_request',
            ...record,
          });
          saveRuntimeState(state);

          return jsonToolResult({
            ok: true,
            ticket_id: ticketId,
            domain: normalized,
            app_name,
            sent_to: privacy_email,
            legal_basis,
            email_subject: resolvedSubject,
            sla_days: 30,
            status: record.status,
          });
        }
      );
    },
  });
}
