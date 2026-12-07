# Failure & Erasure Escalation Playbook

## Error Codes & Deterministic Recovery

| Error / Condition | Source Tool | Required Recovery Behavior |
| :--- | :--- | :--- |
| `CAPTCHA_OR_404` | `revoke_oauth_grant` | Do not retry indefinitely. Call `get_vendor_privacy_contact`, draft and queue `send_erasure_request` under DPDP Act 2023 Section 12 / GDPR Art. 17, and output `manual_revoke_url` in the final report. |
| `UNSUBSCRIBE_UNSUPPORTED` | `unsubscribe_sender` | Vendor blocks one-click unsubscribe. Escalate to `send_erasure_request` or flag in manual cleanup list. |
| `RATE_LIMIT_TIMEOUT` (503) | `check_domain_breaches` | Retry once if needed. If still failing, label domain `UNVERIFIED` (never `Safe`), surface the coverage gap in the report, and judge based on OAuth scopes + dormancy. |
| `CONFLICT_ACTIVE_DEPENDENCY` | `score_audit.py` | App is breached AND has recent 2FA/order/invoice activity. Never auto-revoke; pause with `ask_user_question` so user avoids self-lockout. |

## DPDP Act 2023 / GDPR Erasure Notice Standard
When invoking `send_erasure_request`, specify:
- Subject domain & account identifier (`aarav.mehta.demo@example.com`)
- Statutory basis (`DPDP Act 2023 Section 12 & GDPR Art. 17`)
- Clear trigger reason (e.g. `2026 S3 exposure + broken automated OAuth revocation`)
- 30-day compliance tracking logged into `pending_erasure_requests`.
