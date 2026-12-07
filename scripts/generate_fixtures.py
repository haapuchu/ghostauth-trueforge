"""Generate deterministic, realistic synthetic datasets for GhostAuth.

All records are synthetic/anonymized (*.example domains) and include built-in
edge cases for the 3 mandatory failure drills:
1. Revoke/unsubscribe 404/CAPTCHA failure -> DPDP/GDPR erasure email fallback.
2. Breach-intel 429/503 timeout on specific domains -> UNVERIFIED warning (never 'Safe').
3. Active billing/2FA dependency conflict on a breached app -> ask_user_question guard.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
NOW = datetime(2026, 12, 6, 6, 0, 0, tzinfo=timezone.utc)


def iso_days_ago(days: int) -> str:
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_days_ahead(days: int) -> str:
    return (NOW + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_oauth_grants() -> list[dict]:
    """28 realistic OAuth connected apps across critical, dormant, trial, and safe tiers."""
    return [
        # --- CRITICAL BREACHED APPS ---
        {
            "grant_id": "oauth-001",
            "app_name": "CloudNotes Sync",
            "domain": "cloudnotes.example",
            "category": "productivity",
            "scopes": ["mail.read", "drive.readonly", "profile.email"],
            "granted_at": iso_days_ago(610),
            "last_token_refresh": iso_days_ago(245),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "privacy@cloudnotes.example",
            "notes": "Old note-sync extension; unused for 8 months."
        },
        {
            "grant_id": "oauth-002",
            "app_name": "QuickPDF Convert",
            "domain": "quickpdf.example",
            "category": "utilities",
            "scopes": ["drive.file_full", "mail.read", "profile.basic"],
            "granted_at": iso_days_ago(490),
            "last_token_refresh": iso_days_ago(310),
            # Failure Drill #1: automated revoke fails with 404/CAPTCHA gate
            "revoke_endpoint_behavior": "captcha_404",
            "manual_revoke_url": "https://quickpdf.example/account/security-settings",
            "privacy_email": "dpo@quickpdf.example",
            "notes": "Free PDF converter used once last year; legacy revoke endpoint broken."
        },
        {
            "grant_id": "oauth-003",
            "app_name": "PixelCart Deals",
            "domain": "pixelcart.example",
            "category": "shopping",
            "scopes": ["mail.read", "profile.email", "contacts.readonly"],
            "granted_at": iso_days_ago(380),
            "last_token_refresh": iso_days_ago(4),
            # Failure Drill #3: breached + high scope, BUT active order + 2FA in last 5 days!
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "privacy@pixelcart.example",
            "notes": "Breached domain, but user has active shipment & 2FA logins this week."
        },
        # --- FAILURE DRILL #2: BREACH FEED TIMEOUT / UNVERIFIED ---
        {
            "grant_id": "oauth-004",
            "app_name": "LegacyDocs Viewer",
            "domain": "legacydocs.example",
            "category": "utilities",
            "scopes": ["drive.readonly", "offline_access"],
            "granted_at": iso_days_ago(720),
            "last_token_refresh": iso_days_ago(410),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "support@legacydocs.example",
            "notes": "Breach lookup intentionally simulates 503/429 rate-limit timeout."
        },
        {
            "grant_id": "oauth-005",
            "app_name": "OldForum Digest",
            "domain": "oldforum.example",
            "category": "social",
            "scopes": ["profile.email", "contacts.readonly"],
            "granted_at": iso_days_ago(890),
            "last_token_refresh": iso_days_ago(620),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "privacy@oldforum.example",
            "notes": "Second domain triggering simulated breach-intel timeout."
        },
        # --- SILENT TRIAL TRAPS / UPCOMING RENEWALS ---
        {
            "grant_id": "oauth-006",
            "app_name": "ResumeBoost Pro",
            "domain": "resumeboost.example",
            "category": "career",
            "scopes": ["drive.readonly", "profile.email"],
            "granted_at": iso_days_ago(11),
            "last_token_refresh": iso_days_ago(11),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "billing@resumeboost.example",
            "notes": "14-day trial auto-renews at INR 1,499/mo in 3 days."
        },
        {
            "grant_id": "oauth-007",
            "app_name": "SnapSlide AI",
            "domain": "snapslide.example",
            "category": "productivity",
            "scopes": ["drive.file_full", "calendar.readonly"],
            "granted_at": iso_days_ago(25),
            "last_token_refresh": iso_days_ago(24),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "support@snapslide.example",
            "notes": "30-day trial auto-renews at USD 29/mo in 5 days."
        },
        {
            "grant_id": "oauth-008",
            "app_name": "FitPulse Tracker",
            "domain": "fitpulse.example",
            "category": "health",
            "scopes": ["calendar.write", "profile.email"],
            "granted_at": iso_days_ago(190),
            "last_token_refresh": iso_days_ago(180),
            "revoke_endpoint_behavior": "captcha_404",
            "manual_revoke_url": "https://fitpulse.example/billing/cancel",
            "privacy_email": "privacy@fitpulse.example",
            "notes": "Recurring quarterly billing notice found in inbox; revoke API blocked."
        },
        # --- DORMANT HIGH-SCOPE APPS (180+ DAYS) ---
        {
            "grant_id": "oauth-009",
            "app_name": "CampusRide Share",
            "domain": "campusride.example",
            "category": "travel",
            "scopes": ["contacts.read", "profile.email", "offline_access"],
            "granted_at": iso_days_ago(540),
            "last_token_refresh": iso_days_ago(390),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "privacy@campusride.example"
        },
        {
            "grant_id": "oauth-010",
            "app_name": "HackPoll Live",
            "domain": "hackpoll.example",
            "category": "events",
            "scopes": ["mail.read", "profile.basic"],
            "granted_at": iso_days_ago(430),
            "last_token_refresh": iso_days_ago(429),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "team@hackpoll.example"
        },
        {
            "grant_id": "oauth-011",
            "app_name": "MailSort Cleaner",
            "domain": "mailsort.example",
            "category": "utilities",
            "scopes": ["mail.modify", "mail.read", "offline_access"],
            "granted_at": iso_days_ago(330),
            "last_token_refresh": iso_days_ago(295),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "dpo@mailsort.example"
        },
        {
            "grant_id": "oauth-012",
            "app_name": "MeetSched Bot",
            "domain": "meetsched.example",
            "category": "productivity",
            "scopes": ["calendar.write", "contacts.read"],
            "granted_at": iso_days_ago(280),
            "last_token_refresh": iso_days_ago(240),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "privacy@meetsched.example"
        },
        {
            "grant_id": "oauth-013",
            "app_name": "FlashCoupon Finder",
            "domain": "flashcoupon.example",
            "category": "shopping",
            "scopes": ["mail.read", "profile.email"],
            "granted_at": iso_days_ago(510),
            "last_token_refresh": iso_days_ago(500),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "unsubscribe@flashcoupon.example"
        },
        {
            "grant_id": "oauth-014",
            "app_name": "DocuSigno Lite",
            "domain": "docusigno.example",
            "category": "utilities",
            "scopes": ["drive.file_full", "offline_access"],
            "granted_at": iso_days_ago(410),
            "last_token_refresh": iso_days_ago(365),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "legal@docusigno.example"
        },
        # --- ALREADY PENDING DELETION FROM PREVIOUS RUN (TESTS MEMORY) ---
        {
            "grant_id": "oauth-015",
            "app_name": "ShopFlash Outlet",
            "domain": "shopflash.example",
            "category": "shopping",
            "scopes": ["profile.email", "contacts.readonly"],
            "granted_at": iso_days_ago(600),
            "last_token_refresh": iso_days_ago(315),
            "revoke_endpoint_behavior": "captcha_404",
            "manual_revoke_url": "https://shopflash.example/privacy",
            "privacy_email": "privacy@shopflash.example",
            "notes": "Seed memory shows erasure email already sent 12 days ago."
        },
        # --- ACTIVE / ESSENTIAL / WHITELISTED APPS (MUST NOT AUTO-REVOKE) ---
        {
            "grant_id": "oauth-016",
            "app_name": "GitHub",
            "domain": "github.example",
            "category": "developer",
            "scopes": ["profile.email", "repo.read"],
            "granted_at": iso_days_ago(950),
            "last_token_refresh": iso_days_ago(1),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "privacy@github.example"
        },
        {
            "grant_id": "oauth-017",
            "app_name": "HDFC NetVault Alerts",
            "domain": "hdfc-alerts.example",
            "category": "finance",
            "scopes": ["mail.readonly_alerts", "profile.email"],
            "granted_at": iso_days_ago(800),
            "last_token_refresh": iso_days_ago(2),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "privacy@hdfc-alerts.example"
        },
        {
            "grant_id": "oauth-018",
            "app_name": "UniPortal Campus SSO",
            "domain": "uniportal.example",
            "category": "education",
            "scopes": ["profile.basic", "calendar.readonly"],
            "granted_at": iso_days_ago(450),
            "last_token_refresh": iso_days_ago(1),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "it-help@uniportal.example"
        },
        {
            "grant_id": "oauth-019",
            "app_name": "Notion Workspace",
            "domain": "notion.example",
            "category": "productivity",
            "scopes": ["drive.readonly", "profile.email"],
            "granted_at": iso_days_ago(520),
            "last_token_refresh": iso_days_ago(3),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "privacy@notion.example"
        },
        {
            "grant_id": "oauth-020",
            "app_name": "Figma Design",
            "domain": "figma.example",
            "category": "developer",
            "scopes": ["profile.basic"],
            "granted_at": iso_days_ago(300),
            "last_token_refresh": iso_days_ago(6),
            "revoke_endpoint_behavior": "ok",
            "privacy_email": "privacy@figma.example"
        },
        # --- LOW-RISK / STALE PROFILE-ONLY APPS ---
        *[
            {
                "grant_id": f"oauth-{20 + idx:03d}",
                "app_name": name,
                "domain": dom,
                "category": cat,
                "scopes": ["profile.basic"],
                "granted_at": iso_days_ago(200 + idx * 45),
                "last_token_refresh": iso_days_ago(150 + idx * 40),
                "revoke_endpoint_behavior": "ok",
                "privacy_email": f"privacy@{dom}",
            }
            for idx, (name, dom, cat) in enumerate(
                [
                    ("QuizSpark Trivia", "quizspark.example", "entertainment"),
                    ("WallpaperHub", "wallpaperhub.example", "utilities"),
                    ("FontPreview Studio", "fontpreview.example", "design"),
                    ("CodeBench Sandbox", "codebench.example", "developer"),
                    ("RecipePin Board", "recipepin.example", "lifestyle"),
                    ("PodcastClip Notes", "podcastclip.example", "media"),
                    ("EventBadge QR", "eventbadge.example", "events"),
                    ("StudyTimer Pomodoro", "studytimer.example", "education"),
                ],
                start=1,
            )
        ],
    ]


def build_inbox_signals() -> list[dict]:
    """135 synthetic email/billing/2FA/newsletter signals (large payload to test context offloading)."""
    signals: list[dict] = [
        # Essential active logins / invoices / 2FA
        {
            "msg_id": "msg-001",
            "sender": "noreply@github.example",
            "domain": "github.example",
            "subject": "[GitHub] Security alert: new SSH key added",
            "category": "security_2fa",
            "received_at": iso_days_ago(1),
            "snippet": "A new SSH key was added to your account aarav-dev.",
            "unsubscribe_supported": False,
        },
        {
            "msg_id": "msg-002",
            "sender": "alerts@hdfc-alerts.example",
            "domain": "hdfc-alerts.example",
            "subject": "UPI Debit Alert: INR 420.00 at Metro Rail",
            "category": "finance_receipt",
            "received_at": iso_days_ago(2),
            "snippet": "Transaction reference 63490122. Keep alerts active.",
            "unsubscribe_supported": False,
        },
        {
            "msg_id": "msg-003",
            "sender": "sso@uniportal.example",
            "domain": "uniportal.example",
            "subject": "Your UniPortal OTP: 884210",
            "category": "security_2fa",
            "received_at": iso_days_ago(1),
            "snippet": "Use OTP 884210 to sign in to Exam & Course Portal.",
            "unsubscribe_supported": False,
        },
        {
            "msg_id": "msg-004",
            "sender": "billing@notion.example",
            "domain": "notion.example",
            "subject": "Invoice #INV-2026-119 for Notion Plus",
            "category": "billing_invoice",
            "received_at": iso_days_ago(8),
            "snippet": "Paid USD 10.00 for November 2026 workspace renewal.",
            "unsubscribe_supported": False,
        },
        # Failure Drill #3: Active dependency signals on breached PixelCart Deals!
        {
            "msg_id": "msg-005",
            "sender": "orders@pixelcart.example",
            "domain": "pixelcart.example",
            "subject": "Order #PC-98412 Shipped - Arriving Dec 8",
            "category": "active_order",
            "received_at": iso_days_ago(3),
            "snippet": "Your USB-C Hub order (INR 2,199, prepaid) is in transit.",
            "unsubscribe_supported": False,
        },
        {
            "msg_id": "msg-006",
            "sender": "auth@pixelcart.example",
            "domain": "pixelcart.example",
            "subject": "PixelCart Login Verification Code: 419022",
            "category": "security_2fa",
            "received_at": iso_days_ago(4),
            "snippet": "One-time sign-in code requested from Chrome on Windows.",
            "unsubscribe_supported": False,
        },
        # Silent trial traps & recurring billing warnings
        {
            "msg_id": "msg-007",
            "sender": "billing@resumeboost.example",
            "domain": "resumeboost.example",
            "subject": "Your 14-day Pro Trial ends in 3 days",
            "category": "trial_renewal",
            "received_at": iso_days_ago(1),
            "snippet": f"Auto-charge of INR 1,499/month scheduled on {iso_days_ahead(3)[:10]}.",
            "amount": "INR 1,499/mo",
            "renewal_date": iso_days_ahead(3)[:10],
            "unsubscribe_supported": True,
        },
        {
            "msg_id": "msg-008",
            "sender": "noreply@snapslide.example",
            "domain": "snapslide.example",
            "subject": "Reminder: SnapSlide AI Pro trial converting soon",
            "category": "trial_renewal",
            "received_at": iso_days_ago(2),
            "snippet": f"Your card will be billed USD 29.00 on {iso_days_ahead(5)[:10]} unless cancelled.",
            "amount": "USD 29/mo",
            "renewal_date": iso_days_ahead(5)[:10],
            "unsubscribe_supported": True,
        },
        {
            "msg_id": "msg-009",
            "sender": "receipts@fitpulse.example",
            "domain": "fitpulse.example",
            "subject": "Upcoming quarterly renewal: FitPulse Tracker",
            "category": "trial_renewal",
            "received_at": iso_days_ago(5),
            "snippet": f"Quarterly plan INR 999 renews on {iso_days_ahead(9)[:10]}.",
            "amount": "INR 999/quarter",
            "renewal_date": iso_days_ahead(9)[:10],
            "unsubscribe_supported": False,
        },
        # Breach / DPO contact & historical erasure receipt
        {
            "msg_id": "msg-010",
            "sender": "security@cloudnotes.example",
            "domain": "cloudnotes.example",
            "subject": "Important Security Notice regarding CloudNotes Sync",
            "category": "breach_notice",
            "received_at": iso_days_ago(42),
            "snippet": "Unauthorized access exposed OAuth tokens and email records. Contact privacy@cloudnotes.example.",
            "unsubscribe_supported": False,
        },
        {
            "msg_id": "msg-011",
            "sender": "privacy@shopflash.example",
            "domain": "shopflash.example",
            "subject": "Re: Data Erasure Ticket #ER-7712 Received",
            "category": "erasure_ack",
            "received_at": iso_days_ago(12),
            "snippet": "We received your deletion request under DPDP/GDPR. Processing within 30 days.",
            "unsubscribe_supported": False,
        },
    ]

    # Add 124 realistic noisy newsletter/promo/notification emails across stale domains
    promo_domains = [
        ("deals@flashcoupon.example", "flashcoupon.example", "FlashCoupon Daily: 70% off electronics", True),
        ("digest@oldforum.example", "oldforum.example", "Weekly thread roundup you never opened", True),
        ("news@quizspark.example", "quizspark.example", "New weekend trivia challenge waiting!", True),
        ("promo@wallpaperhub.example", "wallpaperhub.example", "4K winter pack unlocked for members", True),
        ("updates@mailsort.example", "mailsort.example", "Clean your inbox faster with AI Pro", True),
        ("digest@podcastclip.example", "podcastclip.example", "5 clips trending in AI & startups", True),
        ("promo@recipepin.example", "recipepin.example", "20-minute dinner ideas curated for you", True),
        ("notify@quickpdf.example", "quickpdf.example", "Upgrade QuickPDF Convert for batch OCR", False),
    ]

    msg_num = 12
    for day in range(6, 130):
        sender, domain, subj, unsub = promo_domains[day % len(promo_domains)]
        signals.append(
            {
                "msg_id": f"msg-{msg_num:03d}",
                "sender": sender,
                "domain": domain,
                "subject": f"{subj} (#{day})",
                "category": "promo_newsletter",
                "received_at": iso_days_ago(day),
                "snippet": (
                    f"Promotional digest #{day} from {domain}. "
                    "Click unsubscribe or update preferences in account settings. "
                    "No purchase or login activity recorded in recent billing cycle."
                ),
                "unsubscribe_supported": unsub,
            }
        )
        msg_num += 1

    return signals


def build_breach_intel() -> dict:
    """Breach intelligence records + simulated timeout domains for Failure Drill #2."""
    return {
        "simulate_timeout_domains": ["legacydocs.example", "oldforum.example"],
        "breaches": [
            {
                "domain": "cloudnotes.example",
                "breach_name": "CloudNotes 2025 Token Leak",
                "breach_date": "2025-10-18",
                "severity": "critical",
                "exposed_data": ["email", "oauth_refresh_tokens", "note_titles"],
                "verified": True,
                "recommended_action": "revoke_oauth_and_erase"
            },
            {
                "domain": "quickpdf.example",
                "breach_name": "QuickPDF 2026 S3 & DB Exposure",
                "breach_date": "2026-04-09",
                "severity": "critical",
                "exposed_data": ["email", "password_hashes", "uploaded_pdfs"],
                "verified": True,
                "recommended_action": "revoke_oauth_and_erase"
            },
            {
                "domain": "pixelcart.example",
                "breach_name": "PixelCart 2026 Partner Credential Stuffing",
                "breach_date": "2026-08-22",
                "severity": "high",
                "exposed_data": ["email", "phone", "shipping_city"],
                "verified": True,
                "recommended_action": "review_active_dependency_and_rotate"
            },
            {
                "domain": "flashcoupon.example",
                "breach_name": "FlashCoupon 2024 Marketing Dump",
                "breach_date": "2024-11-03",
                "severity": "medium",
                "exposed_data": ["email", "marketing_preferences"],
                "verified": True,
                "recommended_action": "unsubscribe_and_revoke"
            },
            {
                "domain": "shopflash.example",
                "breach_name": "ShopFlash 2025 Customer Table",
                "breach_date": "2025-07-14",
                "severity": "high",
                "exposed_data": ["email", "hashed_passwords"],
                "verified": True,
                "recommended_action": "await_existing_erasure_sla"
            },
        ],
    }


def build_seed_memory() -> dict:
    """Baseline persistent preferences & pending actions across audit runs."""
    return {
        "user_email": "aarav.mehta.demo@example.com",
        "whitelist_apps": [
            {"app_name": "GitHub", "domain": "github.example", "reason": "Daily developer account"},
            {"app_name": "HDFC NetVault Alerts", "domain": "hdfc-alerts.example", "reason": "Primary bank alerts"},
            {"app_name": "UniPortal Campus SSO", "domain": "uniportal.example", "reason": "University login"},
            {"app_name": "Notion Workspace", "domain": "notion.example", "reason": "Active paid workspace"},
        ],
        "erasure_law_preference": "DPDP Act 2023 / GDPR Art. 17",
        "pending_erasure_requests": [
            {
                "domain": "shopflash.example",
                "app_name": "ShopFlash Outlet",
                "sent_at": iso_days_ago(12),
                "ticket_id": "ER-7712",
                "sla_days": 30,
                "status": "awaiting_vendor_confirmation"
            }
        ],
        "revoked_grants": [],
        "unsubscribed_domains": [],
        "audit_history": [],
    }


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    grants = build_oauth_grants()
    signals = build_inbox_signals()
    breach = build_breach_intel()
    memory = build_seed_memory()

    (DATA_DIR / "oauth_grants.json").write_text(json.dumps(grants, indent=2), encoding="utf-8")
    (DATA_DIR / "inbox_signals.json").write_text(json.dumps(signals, indent=2), encoding="utf-8")
    (DATA_DIR / "breach_intel.json").write_text(json.dumps(breach, indent=2), encoding="utf-8")
    (DATA_DIR / "seed_memory.json").write_text(json.dumps(memory, indent=2), encoding="utf-8")

    # Initialize mutable runtime_state.json for local MCP servers
    runtime_state = {
        "oauth_grants": grants,
        "inbox_signals": signals,
        "memory": memory,
    }
    (DATA_DIR / "runtime_state.json").write_text(json.dumps(runtime_state, indent=2), encoding="utf-8")

    print(
        f"Generated fixtures in {DATA_DIR}:\n"
        f"  - oauth_grants.json: {len(grants)} apps\n"
        f"  - inbox_signals.json: {len(signals)} messages\n"
        f"  - breach_intel.json: {len(breach['breaches'])} breaches, "
        f"{len(breach['simulate_timeout_domains'])} simulated timeout domains\n"
        f"  - seed_memory.json + runtime_state.json initialized."
    )


if __name__ == "__main__":
    main()
