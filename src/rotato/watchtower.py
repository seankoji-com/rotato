"""Local triage of operator-supplied Watchtower findings and vault evidence."""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from contextlib import closing
from dataclasses import replace
from html import escape
from pathlib import Path
from typing import Any

from rotato.models import AccountState, AccountTarget
from rotato.vault import DiscoverySummary

# Order is also the sort order for overlapping findings.
FINDINGS = ("vulnerable", "reused", "terrible", "weak", "unsecured", "incomplete", "2fa", "passkey", "expiring")
PRIORITY = (*FINDINGS[:4], "short", *FINDINGS[4:])
PASSWORD_RISK = frozenset({"vulnerable", "reused", "terrible", "weak", "short"})
Key = tuple[str, str]


def item_link(account: str, vault: str, item: str) -> str:
    return f"onepassword://open/i?a={account}&v={vault}&i={item}"


def private_page(result: dict[str, Any]) -> str:
    """Local-only checklist with private item links. No passwords, titles or usernames."""
    directions = {
        "resolve_recovery": "Resolve lockout or staged change first",
        "check_duplicate": "Check for a duplicate before changing the password",
        "manual_password_review": "Change manually and preserve the existing sign-in factor",
        "verify_protection": "Check MFA and passkeys before a supervised change",
        "review_previous_run": "Check the previous result before retrying",
        "review_login": "Verify the account and its official sign-in address",
        "review_non_login": "Identify where this credential is used before changing it",
        "recheck_watchtower": "Verify the last change and refresh Watchtower",
        "rotate": "Review the login for supervised rotation",
    }
    rows = []
    for index, item in enumerate(result["items"], 1):
        link = escape(item["open_item"], quote=True)
        label = escape(item.get("domain") or f"Item {index:02}")
        action = directions[item["actions"][0]]
        detail = []
        if item["reuse_count"] > 1:
            detail.append(f"Group {item['reuse_group']} · {item['reuse_count']} matching logins")
        if "short" in item["findings"]:
            detail.append("Under 12 characters")
        if item["state"] != "PENDING":
            detail.append(item["state"].replace("_", " ").lower())
        rows.append(
            f'<tr><td><a href="{link}">{label} ↗</a></td><td>{action}'
            f"<small>{escape(' · '.join(detail))}</small></td></tr>"
        )
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'">
<title>Vulnerable passwords · Rotato</title>
<style>body{{max-width:820px;margin:4% auto;padding:20px;font:16px/1.5 system-ui;color:#172b40}}
td{{padding:14px 6px;border-top:1px solid #ccd5dd}}td:first-child{{min-width:96px}}
table{{width:100%;border-collapse:collapse}}a{{color:#075699;font-weight:600}}
small{{display:block;color:#496176}}@media print{{a{{text-decoration:none}}}}</style>
<h1>{len(rows)} vulnerable items</h1>
<p>Open each record in 1Password. Check the account before changing its password.
Group sizes include matching logins outside this list. Refresh Watchtower after each change.</p>
<p>Private snapshot. Keep this file on your device.</p>
<table><tbody>{"".join(rows)}</tbody></table></html>"""


def read_states(directory: Path) -> dict[Key, AccountState]:
    path = directory / "state.sqlite3"
    if not path.exists():
        return {}
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        return {
            (v, i): AccountState(state) for v, i, state in db.execute("SELECT vault_id,item_id,state FROM accounts")
        }


def evidence(tags: set[str], totp: bool, passkey: bool) -> str:
    if passkey or "rotato/passkey" in tags:
        return "passkey"
    if totp or "rotato/mfa" in tags:
        return "mfa"
    return "unprotected" if "rotato/unprotected" in tags else "unknown"


def load_findings(path: Path) -> dict[Key, set[str]]:
    """Accept only item references and enumerated findings, never credentials or URLs."""
    rows = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(rows, list):
        raise ValueError("expected a list of findings")
    result: dict[Key, set[str]] = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"item_id", "vault_id", "findings"}:
            raise ValueError("invalid finding keys")
        key = (row["vault_id"], row["item_id"])
        if not all(isinstance(x, str) and x.strip() for x in key):
            raise ValueError("missing item reference")
        flags = row["findings"]
        if not isinstance(flags, list) or not flags or any(f not in FINDINGS for f in flags):
            raise ValueError("unknown finding")
        result.setdefault(key, set()).update(flags)
    return result


def vulnerable_scope(summary: DiscoverySummary, refs: dict[Key, str], vault: Any) -> DiscoverySummary:
    """Preserve whole-vault reuse evidence but restrict actions to native alert IDs."""
    selected = [i for i in summary.audit if (i.vault_id, i.item_id) in refs]
    missing = refs.keys() - {(i.vault_id, i.item_id) for i in selected}
    if missing:
        from rotato.vault import AuditLogin

        for vid in {v for v, _ in missing}:
            for ov in vault.list_active_overviews(vid):
                if (vid, ov.id) not in missing or ov.vault_id != vid:
                    continue
                category = str(getattr(ov.category, "value", ov.category)).upper()
                if category == "LOGIN":
                    raise ValueError("Login changed during discovery. Refresh Watchtower.")
                selected.append(
                    AuditLogin(
                        vault_id=vid,
                        item_id=ov.id,
                        protection="unknown",
                        findings=(),
                        staged=False,
                        rotated=False,
                        has_password=False,
                        in_scope=False,
                        reuse_count=0,
                        manual_item=True,
                    )
                )
    if {(i.vault_id, i.item_id) for i in selected} != refs.keys():
        raise ValueError("Some Watchtower items are absent from the active vaults. No queue written.")
    targets = tuple(t for t in summary.targets if (t.vault_id, t.item_id) in refs)
    return replace(
        summary,
        audit=tuple(selected),
        targets=targets,
        total_logins_scanned=len(selected),
        reused_across_hosts_count=sum(t.reuse_host_count > 1 for t in targets),
        skipped_has_mfa=sum(i.protection in {"passkey", "mfa"} for i in selected),
        skipped_out_of_scope=sum(not i.in_scope for i in selected),
    )


def plan(
    summary: DiscoverySummary, supplied: dict[Key, set[str]], states: dict[Key, AccountState]
) -> tuple[dict[str, Any], list[AccountTarget]]:
    targets = {(t.vault_id, t.item_id): t for t in summary.targets}
    # The run ledger and engine currently key by item ID alone.
    vault_by_id = {item_id: vault_id for vault_id, item_id in states}
    seen: set[Key] = set()
    rows = []
    for item in summary.audit:
        key = (item.vault_id, item.item_id)
        if key in seen:
            raise ValueError("duplicate audit item")
        seen.add(key)
        collision = vault_by_id.setdefault(item.item_id, item.vault_id) != item.vault_id
        if collision:
            raise ValueError("An item ID spans multiple vaults. Reconcile the local state before planning.")
        signals = set(item.findings) | supplied.get(key, set())
        if item.short_password:
            signals.add("short")
        if item.reuse_count > 1:
            signals.add("reused")
        flags = [flag for flag in PRIORITY if flag in signals]
        state = states.get(key, AccountState.PENDING)
        actions = []
        protected = item.protection in {"mfa", "passkey"}
        if item.manual_item:
            actions.append("review_non_login")
        elif item.staged or state.category == "attention" or state == AccountState.SKIPPED_LOCKED_OUT:
            actions.append("resolve_recovery")
        elif item.possible_duplicate:
            actions.append("check_duplicate")
            actions.append("manual_password_review")
        elif not item.has_password or not item.in_scope or "unsecured" in signals or "incomplete" in signals:
            actions.append("review_login")
            if PASSWORD_RISK & signals:
                actions.append("manual_password_review")
        elif protected:
            if PASSWORD_RISK & signals:
                actions.append("manual_password_review")
        elif item.rotated or state.category == "completed":
            actions.append("recheck_watchtower")
        elif state.is_terminal or state == AccountState.IN_PROGRESS:
            actions.append("review_previous_run")
        elif key in targets:
            review = item.protection != "unprotected"
            targets[key] = replace(
                targets[key],
                require_unprotected_tag=not review,
                review_protection=review,
                audit_version=item.item_version,
            )
            actions.append("verify_protection" if review else "rotate")
        else:
            actions.append("review_login")
        if "2fa" in signals and not protected:
            actions.append("verify_or_enable_mfa")
        if "passkey" in signals and item.protection != "passkey":
            actions.append("review_passkey")
        if "expiring" in signals:
            actions.append("review_expiry")
        if flags and not actions:
            actions.append("recheck_watchtower")
        if not actions:
            continue
        rows.append(
            dict(
                vault_id=item.vault_id,
                item_id=item.item_id,
                protection=item.protection,
                findings=flags,
                actions=actions,
                reuse_count=item.reuse_count,
                reuse_group=item.reuse_group,
                state=state.value,
            )
        )
    if supplied.keys() - seen:
        raise ValueError("unmatched findings: check the active Login IDs and selected vaults")
    if len(seen) != summary.total_logins_scanned:
        raise ValueError("incomplete discovery")

    def rank(row: dict[str, Any]) -> tuple:
        flags = row["findings"]
        priority = PRIORITY.index(flags[0]) if flags else len(PRIORITY)
        return (
            row["actions"][0] != "resolve_recovery",
            priority,
            -row["reuse_count"],
            -len(flags),
            row["vault_id"],
            row["item_id"],
        )

    rows.sort(key=rank)
    ready = [targets[(r["vault_id"], r["item_id"])] for r in rows if r["actions"][0] in {"rotate", "verify_protection"}]
    counts = dict(
        scanned=len(seen),
        actionable=len(rows),
        rotation_candidates=len(ready),
        requires_review=sum(t.review_protection for t in ready),
        password_logins=sum(i.has_password for i in summary.audit),
        short_or_reused=sum(i.short_password or i.reuse_count > 1 for i in summary.audit),
        priority_candidates=sum(
            r["actions"][0] in {"rotate", "verify_protection"} and bool(PASSWORD_RISK.intersection(r["findings"]))
            for r in rows
        ),
        protection=dict(Counter(i.protection for i in summary.audit if i.has_password)),
        findings=dict(Counter(f for r in rows for f in r["findings"])),
        actions=dict(Counter(a for r in rows for a in r["actions"])),
    )
    return {"summary": counts, "items": rows}, ready
