"""Deterministic correlation & risk-scoring script for GhostAuth.

Runs either locally or inside TrueForge's Daytona sandbox (`/opt/tfy/skills/digital-hygiene-audit/scripts/score_audit.py`).
Supports both unified `--state` (local runtime_state.json) and modular `--grants/--signals/--breaches/--memory`
inputs (from offloaded MCP tool JSON files or Code Mode `mcp_client` calls).
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HIGH_RISK_SCOPES = {
    "drive.file_full",
    "drive.readonly",
    "mail.modify",
    "mail.read",
    "offline_access",
    "calendar.write",
    "contacts.read",
}

ACTIVE_SIGNAL_CATEGORIES = {
    "security_2fa",
    "active_order",
    "finance_receipt",
    "billing_invoice",
}


def parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def unwrap_grants(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, list):
        return raw
    if isinstance(raw, dict):
        if "grants" in raw:
            return raw["grants"]
        if "oauth_grants" in raw:
            return raw["oauth_grants"]
    return []


def unwrap_signals(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, list):
        return raw
    if isinstance(raw, dict):
        if "signals" in raw:
            return raw["signals"]
        if "inbox_signals" in raw:
            return raw["inbox_signals"]
    return []


def unwrap_memory(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw.get("memory", raw)
    return {}


def unwrap_breach_payload(raw: Any) -> tuple[dict[str, Any], set[str]]:
    """Accept either static breach_intel.json or live check_domain_breaches tool output."""
    if isinstance(raw, dict) and "results" in raw:
        breaches = []
        unverified = set()
        for item in raw.get("results", []):
            if item.get("status") == "breached":
                breaches.append(item)
            elif item.get("unverified") or item.get("status") == "error":
                if item.get("domain"):
                    unverified.add(item["domain"].lower())
        return {"breaches": breaches, "simulate_timeout_domains": list(unverified)}, unverified
    if isinstance(raw, dict):
        timeout_set = set(d.lower() for d in raw.get("simulate_timeout_domains", []))
        return raw, timeout_set
    return {"breaches": []}, set()


def score_footprint(
    state: dict[str, Any],
    breach_intel: dict[str, Any],
    unverified_domains: set[str] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    grants = unwrap_grants(state)
    signals = unwrap_signals(state)
    memory = unwrap_memory(state)

    breach_intel, parsed_unverified = unwrap_breach_payload(breach_intel)
    timeout_domains = set(parsed_unverified)
    if unverified_domains:
        timeout_domains |= set(d.lower() for d in unverified_domains)

    whitelist_by_domain = {
        w["domain"].lower(): w for w in memory.get("whitelist_apps", [])
    }
    pending_by_domain = {
        p["domain"].lower(): p for p in memory.get("pending_erasure_requests", [])
    }
    revoked_ids = set(memory.get("revoked_grants", []))
    unsubscribed_domains = set(d.lower() for d in memory.get("unsubscribed_domains", []))

    breaches_by_domain = {
        b["domain"].lower(): b for b in breach_intel.get("breaches", [])
    }

    signals_by_domain: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for sig in signals:
        signals_by_domain[sig["domain"].lower()].append(sig)

    findings: list[dict[str, Any]] = []
    summary_counts: dict[str, int] = defaultdict(int)

    for g in grants:
        if g["grant_id"] in revoked_ids or g.get("status") == "revoked":
            continue

        domain = g["domain"].lower()
        scopes = g.get("scopes", [])
        risky_scopes = [s for s in scopes if s in HIGH_RISK_SCOPES]
        last_refresh = parse_iso(g["last_token_refresh"])
        dormant_days = max(0, (now - last_refresh).days)

        dom_signals = signals_by_domain.get(domain, [])
        recent_active_signals = [
            s
            for s in dom_signals
            if s.get("category") in ACTIVE_SIGNAL_CATEGORIES
            and (now - parse_iso(s["received_at"])).days <= 30
        ]
        trial_signals = [
            s for s in dom_signals if s.get("category") == "trial_renewal"
        ]
        promo_count = sum(
            1 for s in dom_signals if s.get("category") == "promo_newsletter"
        )

        breach = breaches_by_domain.get(domain)
        is_unverified = domain in timeout_domains and breach is None
        whitelist_entry = whitelist_by_domain.get(domain)
        pending_entry = pending_by_domain.get(domain)

        conflict = False
        recommended_action = "none"
        tier = "ACTIVE_SAFE"
        reasons: list[str] = []

        if whitelist_entry:
            tier = "KEEP_WHITELISTED"
            recommended_action = "keep"
            reasons.append(f"Whitelisted: {whitelist_entry.get('reason', 'User preference')}")
        elif pending_entry:
            tier = "PENDING_SLA"
            recommended_action = "monitor_sla"
            sent_days = max(0, (now - parse_iso(pending_entry["sent_at"])).days)
            remaining = max(0, pending_entry.get("sla_days", 30) - sent_days)
            reasons.append(
                f"Erasure ticket {pending_entry.get('ticket_id')} sent {sent_days}d ago ({remaining}d SLA left)"
            )
        elif breach and recent_active_signals:
            tier = "CONFLICT_ACTIVE_DEPENDENCY"
            conflict = True
            recommended_action = "ask_user_question"
            reasons.append(
                f"Breached ({breach['breach_name']}, {breach['severity']}) "
                f"but {len(recent_active_signals)} active order/2FA signals in last 30d"
            )
        elif breach:
            tier = "CRITICAL_BREACHED"
            recommended_action = "revoke_and_erase"
            reasons.append(
                f"Confirmed breach: {breach['breach_name']} ({breach['breach_date']}); "
                f"exposed={','.join(breach['exposed_data'])}"
            )
        elif trial_signals:
            tier = "URGENT_TRIAL_TRAP"
            recommended_action = "unsubscribe_and_revoke"
            t = trial_signals[0]
            reasons.append(
                f"Upcoming auto-charge ({t.get('amount', 'unknown')}) on {t.get('renewal_date', 'soon')}"
            )
        elif is_unverified and (dormant_days >= 180 or risky_scopes):
            tier = "UNVERIFIED_HIGH_RISK"
            recommended_action = "revoke_with_warning"
            reasons.append(
                f"Breach feed timed out (UNVERIFIED, never treated as Safe); "
                f"dormant {dormant_days}d with scopes={','.join(risky_scopes or scopes)}"
            )
        elif dormant_days >= 180 and risky_scopes:
            tier = "DORMANT_HIGH_SCOPE"
            recommended_action = "revoke_oauth_grant"
            reasons.append(
                f"Dormant {dormant_days}d with high-privilege scopes: {','.join(risky_scopes)}"
            )
        elif dormant_days >= 180:
            tier = "STALE_LOW_RISK"
            recommended_action = "optional_revoke"
            reasons.append(f"Dormant {dormant_days}d (low scope)")
        else:
            tier = "ACTIVE_SAFE"
            recommended_action = "keep"
            reasons.append(f"Recently active ({dormant_days}d ago)")

        summary_counts[tier] += 1
        findings.append(
            {
                "grant_id": g["grant_id"],
                "app_name": g["app_name"],
                "domain": domain,
                "tier": tier,
                "conflict": conflict,
                "dormant_days": dormant_days,
                "risky_scopes": risky_scopes,
                "breach_status": (
                    "unverified_timeout"
                    if is_unverified
                    else ("breached" if breach else "none_known")
                ),
                "breach_details": breach,
                "recent_active_signals": [
                    {
                        "msg_id": s["msg_id"],
                        "category": s["category"],
                        "subject": s["subject"],
                        "received_at": s["received_at"],
                    }
                    for s in recent_active_signals
                ],
                "trial_alerts": [
                    {
                        "msg_id": s["msg_id"],
                        "amount": s.get("amount"),
                        "renewal_date": s.get("renewal_date"),
                        "subject": s["subject"],
                    }
                    for s in trial_signals
                ],
                "promo_email_count": promo_count,
                "already_unsubscribed": domain in unsubscribed_domains,
                "privacy_email": g.get("privacy_email"),
                "recommended_action": recommended_action,
                "reasons": reasons,
            }
        )

    tier_order = {
        "CONFLICT_ACTIVE_DEPENDENCY": 0,
        "CRITICAL_BREACHED": 1,
        "URGENT_TRIAL_TRAP": 2,
        "UNVERIFIED_HIGH_RISK": 3,
        "DORMANT_HIGH_SCOPE": 4,
        "STALE_LOW_RISK": 5,
        "PENDING_SLA": 6,
        "KEEP_WHITELISTED": 7,
        "ACTIVE_SAFE": 8,
    }
    findings.sort(key=lambda x: (tier_order.get(x["tier"], 99), -x["dormant_days"]))

    promo_by_domain: dict[str, dict[str, Any]] = {}
    for sig in signals:
        if sig.get("category") != "promo_newsletter":
            continue
        d = sig["domain"].lower()
        if d in unsubscribed_domains:
            continue
        entry = promo_by_domain.setdefault(
            d,
            {
                "domain": d,
                "sender": sig["sender"],
                "count": 0,
                "unsubscribe_supported": bool(sig.get("unsubscribe_supported", False)),
            },
        )
        entry["count"] += 1

    return {
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "totals": {
            "total_grants_scanned": len(grants),
            "active_grants_evaluated": len(findings),
            "revoked_already": len(revoked_ids),
            "total_inbox_signals_correlated": len(signals),
            "tier_breakdown": dict(summary_counts),
        },
        "priority_findings": [
            f
            for f in findings
            if f["tier"] not in {"ACTIVE_SAFE", "KEEP_WHITELISTED"}
        ],
        "protected_or_safe": [
            {
                "grant_id": f["grant_id"],
                "app_name": f["app_name"],
                "domain": f["domain"],
                "tier": f["tier"],
                "reasons": f["reasons"],
            }
            for f in findings
            if f["tier"] in {"ACTIVE_SAFE", "KEEP_WHITELISTED"}
        ],
        "top_promo_senders": sorted(
            promo_by_domain.values(), key=lambda x: -x["count"]
        ),
    }


def load_json(path_str: str) -> Any:
    return json.loads(Path(path_str).read_text(encoding="utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description="Score GhostAuth footprint deterministically.")
    parser.add_argument("--state", help="Path to unified runtime_state.json")
    parser.add_argument("--breach", default="data/breach_intel.json", help="Path to breach JSON or check_domain_breaches output")
    parser.add_argument("--grants", help="Path to list_oauth_grants JSON output (sandbox/Code Mode)")
    parser.add_argument("--signals", help="Path to dump_all_inbox_signals JSON output (sandbox/offloaded file)")
    parser.add_argument("--memory", help="Path to recall_user_preferences JSON output")
    args = parser.parse_args()

    if args.grants or args.signals or args.memory:
        state = {
            "oauth_grants": unwrap_grants(load_json(args.grants)) if args.grants else [],
            "inbox_signals": unwrap_signals(load_json(args.signals)) if args.signals else [],
            "memory": unwrap_memory(load_json(args.memory)) if args.memory else {},
        }
    else:
        state_path = args.state or "data/runtime_state.json"
        state = load_json(state_path)

    breach_intel = load_json(args.breach)
    report = score_footprint(state, breach_intel)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
