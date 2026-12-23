"""Guided rotation: a prioritised, private plan you work through in your own browser.

Rotato reads the vault, decides what to fix first and links each account to its change-password page.
You make each change in your usual browser, where you are already signed in and 1Password can generate,
fill and save the new password (keeping the old one in the item's history). Running the guide again
re-scans the vault and reports what is fixed. Rotato never signs in to a site in this mode.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import socket
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from html import escape
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests

from rotato.directory import ATTRIBUTION, USER_AGENT, Directory, SiteSupport
from rotato.scope import evaluate_url_scope, extract_registrable_domain
from rotato.vault import AuditLogin, DiscoverySummary
from rotato.watchtower import item_link

SNAPSHOT_VERSION = 1
PROTECTED = frozenset({"mfa", "passkey"})
# Reasons that cannot be recomputed from a later scan. They stay attached while the item is unchanged.
# breached_site is recomputed from the declaration record in the progress file instead.
CARRIED = ("shares_breached_password", "vulnerable")
TIER = {
    "breached_site": 0,
    "shares_breached_password": 0,
    "vulnerable": 1,
    "reused": 2,
    "terrible": 3,
    "weak": 3,
    "short": 4,
}
NOT_200_PROBE = "/.well-known/resource-that-should-not-exist-whose-status-code-should-not-be-200"
Key = tuple[str, str]


@dataclass
class GuideItem:
    vault_id: str
    item_id: str
    title: str
    domain: str
    host: str
    reasons: tuple[str, ...]
    reuse_count: int
    reuse_group: int | None
    protection: str
    support: SiteSupport
    linkable: bool
    notes: tuple[str, ...] = ()
    open_item: str = ""
    change_link: bool | None = None  # None: not checked or inconclusive

    @property
    def key(self) -> str:
        return f"{self.vault_id}:{self.item_id}"

    @property
    def label(self) -> str:
        return self.title or self.domain or "Untitled login"

    @property
    def change_url(self) -> str:
        return f"https://{self.host}/.well-known/change-password" if self.linkable else ""

    @property
    def site_url(self) -> str:
        return f"https://{self.host}/" if self.linkable else ""

    @property
    def tier(self) -> int:
        return min((TIER[r] for r in self.reasons), default=len(TIER))

    @property
    def can_upgrade(self) -> bool:
        return self.protection not in PROTECTED and self.support.upgradeable


@dataclass
class Progress:
    started_at: str
    change_total: int
    change_fixed: list[GuideItem] = field(default_factory=list)
    change_removed: int = 0
    upgrade_total: int = 0
    upgrade_done: list[GuideItem] = field(default_factory=list)
    first_run: bool = True


@dataclass
class Guide:
    generated_at: str
    scanned: int
    finish: list[GuideItem]
    change: list[GuideItem]
    upgrade: list[GuideItem]
    progress: Progress
    directory_status: str
    breach_status: str
    run_id: str
    notices: list[str] = field(default_factory=list)  # what this run could not check, shown at the top


def _when(moment: datetime) -> str:
    return f"{moment.day} {moment:%b %Y, %H:%M}"


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip("[]"))
        return True
    except ValueError:
        return False


def normalise_sites(values: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """Turn 'https://www.Example.co.uk/login' or 'example.co.uk' into registrable domains."""
    result: list[str] = []
    for value in values:
        text = value.strip()
        if not text:
            continue
        host = urlsplit(text if "://" in text else f"https://{text}").hostname or ""
        domain = "" if _is_ip(host) else extract_registrable_domain(host.lower().rstrip("."))
        if not domain or "." not in domain:
            raise ValueError(f"Not a website domain: {value!r}")
        result.append(domain)
    return tuple(dict.fromkeys(result))


def account_uuid(value: str | None) -> str:
    """1Password item links need the account UUID, not its display name."""
    text = (value or "").strip()
    return text if re.fullmatch(r"[A-Z0-9]{26}", text) else ""


def _str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _version(value: Any) -> bool:
    return value is None or (isinstance(value, int) and not isinstance(value, bool))


def _check_snapshot(data: Any) -> None:
    """Raise ValueError unless every field has the shape build() relies on."""
    if not isinstance(data, dict) or data.get("version") != SNAPSHOT_VERSION:
        raise ValueError("version")
    datetime.fromisoformat(data["started_at"])
    scope, baseline = data["scope"], data["baseline"]
    if not isinstance(scope, dict) or not _str_list(scope.get("vaults")):
        raise ValueError("scope")
    if not isinstance(baseline, dict) or not all(_str_list(baseline.get(k)) for k in ("change", "upgrade")):
        raise ValueError("baseline")
    items, sites = data["items"], data["breached_sites"]
    if not isinstance(items, dict) or not isinstance(sites, dict):
        raise ValueError("items")
    for entry in items.values():
        if not isinstance(entry, dict) or not _version(entry.get("version")) or not _str_list(entry.get("carry")):
            raise ValueError("items")
    for record in sites.values():
        known = record.get("items") if isinstance(record, dict) else None
        if not isinstance(record.get("declared_at"), str) or not isinstance(known, dict):
            raise ValueError("breached_sites")
        if not all(isinstance(k, str) and _version(v) for k, v in known.items()):
            raise ValueError("breached_sites")


def load_snapshot(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        _check_snapshot(data)
        return data
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        raise ValueError(f"Guide progress file {path} is unreadable. Run with --restart to begin again.") from exc


def _notes(item: AuditLogin, signals: set[str], reasons: set[str]) -> tuple[str, ...]:
    notes: list[str] = []
    if item.possible_duplicate:
        notes.append(
            "Another login for this site has the same password. It may be the same account: change it once, "
            "then update or archive the other entry."
        )
    if not item.host:
        notes.append("No website is saved in this login. Find where it is used before changing it.")
    elif not item.in_scope:
        notes.append(
            "Rotato does not link to this address (local, private or excluded). Change it where it is managed."
        )
    if "unsecured" in signals and item.host and item.in_scope:
        # Local and private addresses (a router at 192.168.1.1) usually have no https:// version.
        notes.append("The saved address starts with http://. Update it to https:// when you save the new password.")
    if "incomplete" in signals:
        notes.append("1Password marks this login as incomplete. Check the username and website first.")
    if reasons and item.protection in PROTECTED:
        notes.append("A second factor is already on. The password still needs changing.")
    return tuple(notes)


def build(
    summary: DiscoverySummary,
    *,
    directory: Directory,
    snapshot: dict[str, Any] | None,
    scope: dict[str, Any],
    breached_sites: tuple[str, ...] = (),
    supplied: dict[Key, set[str]] | None = None,
    breach_checked: bool = False,
    account: str = "",
    now: datetime | None = None,
) -> tuple[Guide, dict[str, Any]]:
    """Plan the guide from a fresh scan and the previous progress file. Returns the guide and new progress."""
    now = (now or datetime.now()).astimezone()
    supplied = supplied or {}
    if snapshot is not None and snapshot["scope"] != scope:
        raise ValueError(
            "Progress was recorded for a different vault selection. Use the same --vault options or --restart."
        )
    previous = snapshot["items"] if snapshot else {}
    # Each declared breach remembers the version of every login on that site when it was declared (or first
    # seen afterwards). A login keeps the warning until its version changes. Naming a site again is a no-op.
    declared = (
        {d: {"declared_at": r["declared_at"], "items": dict(r["items"])} for d, r in snapshot["breached_sites"].items()}
        if snapshot
        else {}
    )
    for domain in breached_sites:
        declared.setdefault(domain, {"declared_at": now.isoformat(timespec="seconds"), "items": {}})

    keys = {(i.vault_id, i.item_id) for i in summary.audit}
    unmatched = supplied.keys() - keys
    if unmatched:
        raise ValueError("Some findings refer to logins that were not scanned. Check the vault selection and IDs.")

    reasons_by_key: dict[Key, set[str]] = {}
    for item in summary.audit:
        key = (item.vault_id, item.item_id)
        signals = set(item.findings) | supplied.get(key, set())
        reasons: set[str] = set()
        record = declared.get(item.registrable_domain) if item.registrable_domain else None
        if record is not None:
            known = record["items"]
            known.setdefault(f"{item.vault_id}:{item.item_id}", item.item_version)
            if known[f"{item.vault_id}:{item.item_id}"] == item.item_version:
                reasons.add("breached_site")
        old = previous.get(f"{item.vault_id}:{item.item_id}")
        if old and item.item_version is not None and old.get("version") == item.item_version:
            reasons.update(
                r for r in old.get("carry", ()) if r in CARRIED and not (r == "vulnerable" and breach_checked)
            )
        if "vulnerable" in signals:
            reasons.add("vulnerable")
        if item.reuse_count > 1:
            reasons.add("reused")
        reasons.update(signals & {"terrible", "weak"})
        if item.short_password:
            reasons.add("short")
        reasons_by_key[key] = reasons if item.has_password else set()

    breached_groups = {
        i.reuse_group
        for i in summary.audit
        if i.reuse_group is not None and "breached_site" in reasons_by_key[i.vault_id, i.item_id]
    }
    for item in summary.audit:
        reasons = reasons_by_key[item.vault_id, item.item_id]
        if item.reuse_group in breached_groups and "breached_site" not in reasons:
            reasons.add("shares_breached_password")

    finish: list[GuideItem] = []
    change: list[GuideItem] = []
    upgrade: list[GuideItem] = []
    everything: dict[str, GuideItem] = {}
    for item in summary.audit:
        key = (item.vault_id, item.item_id)
        signals = set(item.findings) | supplied.get(key, set())
        reasons = reasons_by_key[key]
        support = directory.lookup(item.host, item.registrable_domain) if item.in_scope else SiteSupport()
        if "2fa" in signals and not support.totp:
            support = replace(support, listed=True, methods=(*support.methods, "totp"))
        if "passkey" in signals and not support.passkey:
            support = replace(support, listed=True, passkey_mfa=True)
        entry = GuideItem(
            vault_id=item.vault_id,
            item_id=item.item_id,
            title=item.title,
            domain=item.registrable_domain or item.host,
            host=item.host,
            reasons=tuple(sorted(reasons, key=list(TIER).index)),
            reuse_count=item.reuse_count,
            reuse_group=item.reuse_group,
            protection=item.protection,
            support=support,
            linkable=bool(item.host and item.in_scope),
            notes=_notes(item, signals, reasons),
            open_item=item_link(account, item.vault_id, item.item_id) if account else "",
        )
        everything[entry.key] = entry
        if item.staged:
            finish.append(entry)
        elif reasons:
            change.append(entry)
        elif item.has_password and entry.linkable and entry.can_upgrade:
            upgrade.append(entry)

    group_tier: dict[int, int] = {}
    group_size: dict[int, int] = defaultdict(int)
    for entry in change:
        if entry.reuse_group is not None:
            group_tier[entry.reuse_group] = min(group_tier.get(entry.reuse_group, 99), entry.tier)
            group_size[entry.reuse_group] += 1

    def change_rank(e: GuideItem) -> tuple:
        grouped = e.reuse_group is not None and group_size[e.reuse_group] > 1
        lead = group_tier[e.reuse_group] if grouped else e.tier
        return (
            lead,
            -group_size[e.reuse_group] if grouped else -1,
            e.reuse_group if grouped else 0,
            e.tier,
            list(TIER).index(e.reasons[0]),  # the breached site leads its group
            not e.linkable,
            e.protection in PROTECTED,
            e.domain,
            e.label,
            e.key,
        )

    change.sort(key=change_rank)
    finish.sort(key=lambda e: (e.domain, e.label, e.key))
    upgrade.sort(key=lambda e: (not e.support.passkey_login, not e.support.passkey, e.domain, e.label, e.key))

    baseline = snapshot["baseline"] if snapshot else {"change": [], "upgrade": []}
    change_base = set(baseline.get("change", [])) | {e.key for e in (*finish, *change)}
    # Every login whose card offers a second factor counts, including password cards ("While you're there"),
    # so a factor added during a password change is credited and the total stays steady from the first run.
    upgrade_base = set(baseline.get("upgrade", [])) | {e.key for e in (*finish, *change, *upgrade) if e.can_upgrade}
    open_now = {e.key for e in (*finish, *change)}
    started_at = snapshot["started_at"] if snapshot else now.isoformat(timespec="seconds")
    progress = Progress(
        started_at=started_at,
        first_run=snapshot is None,
        change_total=len(change_base),
        change_fixed=sorted(
            (everything[k] for k in change_base if k in everything and k not in open_now), key=lambda e: e.label
        ),
        change_removed=sum(k not in everything for k in change_base),
        upgrade_total=len(upgrade_base),
        upgrade_done=sorted(
            (everything[k] for k in upgrade_base if k in everything and everything[k].protection in PROTECTED),
            key=lambda e: e.label,
        ),
    )
    items_out = {}
    for item in summary.audit:
        carry = sorted(reasons_by_key[item.vault_id, item.item_id] & set(CARRIED))
        if carry and item.item_version is not None:
            items_out[f"{item.vault_id}:{item.item_id}"] = {"version": item.item_version, "carry": carry}
    new_snapshot = {
        "version": SNAPSHOT_VERSION,
        "started_at": started_at,
        "updated_at": now.isoformat(timespec="seconds"),
        "scope": scope,
        "breached_sites": declared,
        "baseline": {"change": sorted(change_base), "upgrade": sorted(upgrade_base)},
        "items": items_out,
    }
    guide = Guide(
        generated_at=f"{_when(now)} {now.tzname() or ''}".strip(),
        scanned=summary.total_logins_scanned,
        finish=finish,
        change=change,
        upgrade=upgrade,
        progress=progress,
        directory_status=directory.status,
        breach_status="checked against Have I Been Pwned just now" if breach_checked else "not checked this run",
        run_id=hashlib.sha256(started_at.encode()).hexdigest()[:16],
    )
    return guide, new_snapshot


# -- optional change-password shortcut check ---------------------------------------------------------


def _resolve(host: str) -> list[str]:
    return [str(info[4][0]) for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)]


_PROBE_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.?")


def _public_https(url: str, denied: tuple[str, ...], resolve: Callable[[str], list[str]]) -> str | None:
    """The exact URL to request, or None unless it is standard-port HTTPS to a public, allowed host.

    The hostname text check alone misses names that resolve to private addresses (127.0.0.1.nip.io) and
    numeric forms such as 127.1. URL parsers also disagree: `https://127.0.0.1\\@good.example/` is
    good.example to urllib but 127.0.0.1 to requests. So refuse backslashes, control characters, userinfo
    and non-ASCII hosts, then rebuild the URL from the checked host and confirm that requests' parser
    sees the same host. A host could still change its DNS answer between this check and the request;
    the probe is opt-in, sends no credentials and reads only the status code.
    """
    if "\\" in url or any(ch.isspace() or not ch.isprintable() for ch in url):
        return None
    if not evaluate_url_scope(url, denied, require_https=True).allowed:
        return None
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if "@" in parts.netloc or parts.port not in (None, 443) or not _PROBE_HOST.fullmatch(host):
            return None
        safe = urlunsplit(("https", host, parts.path or "/", parts.query, ""))
        if urlsplit(requests.Request("GET", safe).prepare().url or "").hostname != host:
            return None
        addresses = resolve(host)
    except (OSError, ValueError, UnicodeError, requests.RequestException):
        return None
    if not addresses:
        return None
    for raw in addresses:
        try:
            address = ipaddress.ip_address(raw.split("%", 1)[0])
        except ValueError:
            return None
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        if not address.is_global:
            return None
    return safe


def _final_status(
    session: Any,
    url: str,
    *,
    denied: tuple[str, ...] = (),
    resolve: Callable[[str], list[str]] = _resolve,
    hops: int = 5,
) -> int | None:
    """Follow redirects by hand so every hop stays on a public HTTPS address. None when inconclusive."""
    for _ in range(hops + 1):
        safe = _public_https(url, denied, resolve)
        if safe is None:
            return None
        with session.get(
            safe, timeout=10, allow_redirects=False, stream=True, headers={"User-Agent": USER_AGENT}
        ) as response:
            status = response.status_code
            location = response.headers.get("Location", "")
        if status in {301, 302, 303, 307, 308} and location:
            url = urljoin(safe, location)
            continue
        return status
    return None


def check_change_links(
    hosts: set[str],
    *,
    denied: tuple[str, ...] = (),
    workers: int = 16,
    session_factory: Callable[[], Any] = requests.Session,
    resolve: Callable[[str], list[str]] = _resolve,
) -> dict[str, bool | None]:
    """Does each host support /.well-known/change-password (W3C)? True, False or None when unclear.

    Sends two anonymous requests per host, plus any redirects, without cookies or credentials.
    """
    local = threading.local()

    def probe(host: str) -> tuple[str, bool | None]:
        session = getattr(local, "session", None)
        if session is None:
            session = local.session = session_factory()
        try:
            status = _final_status(
                session, f"https://{host}/.well-known/change-password", denied=denied, resolve=resolve
            )
            if status is None:
                return host, None
            if not 200 <= status < 300:
                # Only "not found" means no shortcut. 401, 403 and 429 are usually bot walls: inconclusive.
                return host, False if status in {404, 410} else None
            control = _final_status(session, f"https://{host}{NOT_200_PROBE}", denied=denied, resolve=resolve)
            return host, True if control is not None and not 200 <= control < 300 else None
        except requests.RequestException:
            return host, None

    if not hosts:
        return {}
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 32))) as pool:
        return dict(pool.map(probe, sorted(hosts)))


def attach_links(guide: Guide, status: dict[str, bool | None]) -> None:
    for entry in (*guide.finish, *guide.change, *guide.upgrade):
        if entry.linkable:
            entry.change_link = status.get(entry.host)


LINK_CACHE_DAYS = 14


def load_link_cache(path: Path, now: datetime) -> dict[str, dict[str, Any]]:
    """Definite change-link results from the last two weeks, keyed by host. Anything unreadable is ignored."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    fresh: dict[str, dict[str, Any]] = {}
    for host, entry in data.items() if isinstance(data, dict) else ():
        try:
            checked = datetime.fromisoformat(entry["checked_at"])
            if isinstance(entry["works"], bool) and timedelta(0) <= now - checked < timedelta(days=LINK_CACHE_DAYS):
                fresh[str(host)] = {"works": entry["works"], "checked_at": entry["checked_at"]}
        except (TypeError, KeyError, ValueError):
            continue
    return fresh


# -- private HTML page -------------------------------------------------------------------------------

REASON_TEXT = {
    "breached_site": "You reported this site as breached",
    "shares_breached_password": "Same password as a breached site",
    "vulnerable": "Password found in known breaches",
    "terrible": "Very weak password",
    "weak": "Weak password",
    "short": "Under 12 characters",
}

SCRIPT = """
const key = 'rotato-guide-' + document.body.dataset.run;
const boxes = [...document.querySelectorAll('article input[type=checkbox]')];
const hide = document.querySelector('#hide');
const warn = document.querySelector('#storage');
let saved = {};
try { saved = JSON.parse(localStorage.getItem(key) || '{}') || {}; warn.hidden = true; } catch { warn.hidden = false; }
function store() {
  try { localStorage.setItem(key, JSON.stringify(saved)); warn.hidden = true; } catch { warn.hidden = false; }
}
function paint() {
  for (const box of boxes) box.closest('article').classList.toggle('ticked', box.checked);
  for (const scope of document.querySelectorAll('[data-count]')) {
    const all = scope.querySelectorAll('article input[type=checkbox]');
    const done = [...all].filter(b => b.checked).length;
    const out = scope.querySelector(':scope > h2 .ticks, :scope > .group-title .ticks');
    if (out) out.textContent = done ? done + ' of ' + all.length + ' ticked' : '';
  }
  if (hide) document.body.classList.toggle('hide-ticked', hide.checked);
}
for (const box of boxes) box.checked = !!saved[box.closest('article').dataset.key];
if (hide) hide.checked = !!saved['#hide'];
document.addEventListener('change', event => {
  const box = event.target;
  if (hide && box === hide) {
    if (hide.checked) saved['#hide'] = 1; else delete saved['#hide'];
  } else if (box.matches('article input[type=checkbox]')) {
    const id = box.closest('article').dataset.key;
    if (box.checked) saved[id] = 1; else delete saved[id];
  } else return;
  store();
  paint();
});
paint();
"""

STYLE = """
:root{--ink:#17242b;--muted:#53646d;--line:#d9e1e5;--bg:#f4f6f7;--card:#fff;--group:#e9eef1;--hot:#a3261b;
--hotbg:#fdecea;--warm:#835000;--warmbg:#fff3dc;--warmline:#d99a2b;--calm:#4f8fcc;--ok:#1d6b40;--okbg:#e3f2e8;
--link:#0b5cad;--btn:#0b5cad;--btnhover:#094c8f;--shadow:0 1px 2px rgba(16,32,40,.06);color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--ink:#e4ecef;--muted:#9fb0b8;--line:#2b3940;--bg:#0f161a;--card:#172126;
--group:#131c20;--hot:#ff8f80;--hotbg:#3b1e1b;--warm:#f1b860;--warmbg:#33270f;--warmline:#b98226;--calm:#6aa6dd;
--ok:#6fd39a;--okbg:#14301f;--link:#80b9ff;--btn:#1f6fcf;--btnhover:#2a7de0;--shadow:none}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}main{max-width:820px;margin:auto;padding:28px 20px 64px}
.meta{color:var(--muted);font-size:.88rem;margin:0}h1{font-size:2rem;line-height:1.2;margin:.3em 0 .2em;
letter-spacing:-.01em}.lede{color:var(--muted);margin:.2em 0 0;font-size:1.05rem}
.hero{display:flex;gap:14px;align-items:center}.hero svg{flex:none}
.notice{background:var(--warmbg);color:var(--warm);border-radius:10px;padding:10px 14px;margin:14px 0 0;
font-size:.95rem}.panel{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px;
margin:18px 0;box-shadow:var(--shadow)}.meters{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));
gap:14px 28px}.meter strong{font-size:1.35rem;display:block;line-height:1.3}.meter span{color:var(--muted);
font-size:.9rem}progress{display:block;width:100%;height:8px;accent-color:var(--ok);margin-top:6px}
details.how summary{cursor:pointer;font-weight:600}details.how ol{margin:.6em 0 0;padding-left:1.3em}
details.how li{margin:.35em 0}details.how p{margin:.6em 0 0;color:var(--muted);font-size:.93rem}
.toolbar{display:flex;justify-content:flex-end;margin:10px 0 -10px}label.toggle{font-size:.9rem;color:var(--muted);
display:inline-flex;gap:8px;align-items:center;cursor:pointer}h2{font-size:1.3rem;margin:1.9em 0 .15em}
section>.lede{margin-bottom:.5em;font-size:1rem}.ticks{font-weight:400;font-size:.95rem;color:var(--muted)}
.ticks:not(:empty)::before{content:"· "}
article{display:flex;gap:14px;background:var(--card);border:1px solid var(--line);border-left:4px solid var(--line);
border-radius:10px;padding:14px 16px;margin:10px 0;box-shadow:var(--shadow)}article.hot{border-left-color:var(--hot)}
article.warm{border-left-color:var(--warmline)}article.calm{border-left-color:var(--calm)}
article.ticked{opacity:.55}body.hide-ticked article.ticked{display:none}
body.hide-ticked .group:not(:has(article:not(.ticked))){display:none}
.done{display:flex;flex-direction:column;align-items:center;font-size:.75rem;color:var(--muted);gap:3px;
padding-top:2px;cursor:pointer}.done input{width:22px;height:22px;margin:0;accent-color:var(--ok);cursor:pointer}
.body{flex:1;min-width:0}h3{margin:0;font-size:1.08rem;overflow-wrap:anywhere}.domain{font-weight:400;
color:var(--muted);font-size:.9rem}.chips{margin:6px 0 0;display:flex;flex-wrap:wrap;gap:6px}.chip{font-size:.8rem;
padding:2px 9px;border-radius:99px;background:var(--warmbg);color:var(--warm)}.chip.hot{background:var(--hotbg);
color:var(--hot)}.chip.ok{background:var(--okbg);color:var(--ok)}.actions{margin:10px 0 0;display:flex;
flex-wrap:wrap;gap:8px 16px;align-items:center}a{color:var(--link)}.btn{display:inline-block;
background:var(--btn);color:#fff;text-decoration:none;padding:7px 14px;border-radius:7px;font-weight:600}
.btn:hover{background:var(--btnhover)}
:focus-visible{outline:3px solid #f2b705;outline-offset:2px}.extra,.note{margin:8px 0 0;font-size:.92rem}
.note{color:var(--muted)}.group{background:var(--group);border-radius:12px;padding:10px 12px 2px;margin:14px 0}
.group-title{margin:0 0 2px;font-weight:600;font-size:.95rem}code{background:var(--group);padding:1px 5px;
border-radius:4px}ul.fixed{list-style:none;padding:0;margin:.6em 0 0}ul.fixed li{display:flex;flex-wrap:wrap;
gap:4px 10px;align-items:center;padding:8px 0;border-bottom:1px solid var(--line)}ul.fixed li:last-child{border:0}
.check{color:var(--ok);font-weight:700}ul.next{margin:.4em 0 0;padding-left:1.2em}ul.next li{margin:.3em 0}
footer{margin-top:3em;font-size:.85rem;color:var(--muted)}aside{color:var(--hot)}
@media (max-width:520px){main{padding:18px 14px 48px}h1{font-size:1.65rem}article{padding:12px;gap:11px}
.group{padding:8px 8px 1px;margin:12px -4px}.panel{padding:14px}}
@media print{.btn{color:var(--link);background:none;padding:0}article{break-inside:avoid}.toolbar{display:none}}
"""

CHECK_BADGE = (
    '<svg width="44" height="44" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="12" '
    'fill="#1d6b40"/><path d="M6.8 12.6l3.3 3.3 7.1-7.4" fill="none" stroke="#fff" stroke-width="2.4" '
    'stroke-linecap="round" stroke-linejoin="round"/></svg>'
)


def plural(count: int, word: str, many: str = "") -> str:
    return f"{count} {word if count == 1 else many or word + 's'}"


def started_on(p: Progress) -> str:
    """The plan's start date, for example '23 Dec 2026'."""
    return _when(datetime.fromisoformat(p.started_at)).split(",")[0]


def _a(href: str, text: str, *, cls: str = "", new_tab: bool = True, title: str = "") -> str:
    attrs = f' class="{cls}"' if cls else ""
    attrs += ' target="_blank" rel="noopener noreferrer"' if new_tab else ""
    attrs += f' title="{escape(title, quote=True)}"' if title else ""
    return f'<a href="{escape(href, quote=True)}"{attrs}>{escape(text)}</a>'


def _chips(entry: GuideItem) -> str:
    chips = []
    for reason in entry.reasons:
        if reason == "reused":
            text = f"Same password on {entry.reuse_count} logins"
        else:
            text = REASON_TEXT[reason]
        hot = TIER[reason] <= 1
        chips.append(f'<span class="chip{" hot" if hot else ""}">{escape(text)}</span>')
    if entry.protection == "passkey":
        chips.append('<span class="chip ok">Passkey saved</span>')
    elif entry.protection == "mfa":
        chips.append('<span class="chip ok">Second factor on</span>')
    return f'<p class="chips">{"".join(chips)}</p>' if chips else ""


def _upgrade_links(entry: GuideItem, *, lead: str) -> str:
    if not entry.can_upgrade:
        return ""
    parts = []
    s = entry.support
    if s.passkey:
        what = "sign in with a passkey" if s.passkey_login else "add a passkey"
        parts.append(_a(s.passkey_docs, what) if s.passkey_docs else escape(what))
    if s.totp:
        what = "turn on an authenticator app"
        parts.append(_a(s.mfa_docs, what) if s.mfa_docs else escape(what))
    return f'<p class="extra">{escape(lead, quote=False)} {" · ".join(parts)}</p>'


def _card(entry: GuideItem, *, mode: str) -> str:
    actions = []
    if entry.linkable:
        if mode == "upgrade" or entry.change_link is False:
            actions.append(_a(entry.site_url, "Open site", cls="btn"))
        else:
            hint = (
                "Opens the site's change-password page."
                if entry.change_link
                else "Uses the site's change-password shortcut. If it lands on the home page, "
                "look in account or security settings."
            )
            actions.append(_a(entry.change_url, "Change password", cls="btn", title=hint))
            actions.append(_a(entry.site_url, "Open site"))
    if entry.open_item:
        actions.append(_a(entry.open_item, "Open in 1Password", new_tab=False))
    notes = list(entry.notes)
    if mode == "change" and entry.change_link is False:
        notes.insert(0, "This site has no change-password shortcut. Look in its account or security settings.")
    if mode == "finish":
        notes.insert(
            0,
            "Rotato's automated mode left a staged password (uplift_staged_password) in this item. "
            "Try signing in with it, then with the saved password, and keep whichever works. Run "
            "rotato report --reasons for the recorded outcome.",
        )
    tone = "calm" if mode == "upgrade" else "hot" if mode == "finish" or entry.tier <= 1 else "warm"
    body = [
        f'<h3>{escape(entry.label)} <span class="domain">{escape(entry.domain)}</span></h3>',
        _chips(entry) if mode != "upgrade" else "",
        f'<p class="actions">{"".join(actions)}</p>' if actions else "",
        _upgrade_links(entry, lead="Add:" if mode == "upgrade" else "While you're there:"),
        "".join(f'<p class="note">{escape(n)}</p>' for n in notes),
    ]
    return (
        f'<article class="{tone}" data-key="{escape(entry.key, quote=True)}"><label class="done"><input '
        f'type="checkbox" aria-label="Done: {escape(entry.label, quote=True)}">Done</label>'
        f'<div class="body">{"".join(body)}</div></article>'
    )


def _change_section(change: list[GuideItem]) -> str:
    blocks: list[str] = []
    index = 0
    while index < len(change):
        entry = change[index]
        group = [entry]
        if entry.reuse_group is not None:
            while index + len(group) < len(change) and change[index + len(group)].reuse_group == entry.reuse_group:
                group.append(change[index + len(group)])
        if len(group) > 1:
            cards = "".join(_card(e, mode="change") for e in group)
            blocks.append(
                f'<div class="group" data-count><p class="group-title">These {len(group)} logins share one '
                f'password. Give each its own. <span class="ticks"></span></p>{cards}</div>'
            )
        else:
            blocks.append(_card(entry, mode="change"))
        index += len(group)
    return "".join(blocks)


def _meters(p: Progress) -> str:
    meters = []
    if p.change_total:
        meters.append(
            f'<div class="meter"><strong>{len(p.change_fixed)} of {p.change_total}</strong>'
            f'<span>risky passwords changed</span><progress max="{p.change_total}" '
            f'value="{len(p.change_fixed)}" aria-label="Passwords changed"></progress></div>'
        )
    if p.upgrade_total:
        meters.append(
            f'<div class="meter"><strong>{len(p.upgrade_done)} of {p.upgrade_total}</strong>'
            f'<span>second factors added</span><progress max="{p.upgrade_total}" '
            f'value="{len(p.upgrade_done)}" aria-label="Second factors added"></progress></div>'
        )
    removed = (
        f'<p class="note">{escape(plural(p.change_removed, "login"))} from the plan left the vault.</p>'
        if p.change_removed
        else ""
    )
    return f'<div class="panel"><div class="meters">{"".join(meters)}</div>{removed}</div>' if meters else ""


def headline(guide: Guide) -> tuple[str, str, bool]:
    """Title, lede and whether this is the finished state."""
    p = guide.progress
    to_change = len(guide.change) + len(guide.finish)
    urgent = sum(e.tier <= 1 for e in guide.change) + len(guide.finish)
    started = started_on(p)
    if to_change and p.first_run:
        if not urgent:
            lede = ""
        elif urgent < to_change:
            lede = f"{plural(urgent, 'is', 'are')} urgent. "
        else:
            lede = "It's urgent. " if to_change == 1 else "All of them are urgent. "
        return f"Change {plural(to_change, 'password')}", f"{lede}Start at the top: the cards are in order.", False
    if to_change:
        done = len(p.change_fixed)
        lede = (
            f"{done} done since {started}. Keep going: the next one is at the top."
            if done
            else ("The most important are at the top.")
        )
        return f"{plural(to_change, 'password')} left to change", lede, False
    extra = (
        f" {plural(len(guide.upgrade), 'login')} can still add a second factor for extra protection."
        if guide.upgrade
        else ""
    )
    if p.change_total and not p.first_run:
        if guide.upgrade:
            return "Every risky password is changed", f"Since {started}, all {p.change_total} are done.{extra}", False
        factors = f" and {plural(len(p.upgrade_done), 'login')} gained a second factor" if p.upgrade_done else ""
        return (
            "You're all done",
            f"All {plural(p.change_total, 'risky password')} from your {started} plan are changed{factors}.",
            True,
        )
    if guide.upgrade:
        return "Your passwords look good", f"No reused, weak or breached passwords found.{extra}", False
    return (
        "Nothing to fix",
        f"No reused, weak or breached passwords in {plural(guide.scanned, 'login')}, and no missing second "
        "factors that the directories know about.",
        not p.first_run,
    )


def render(guide: Guide) -> str:
    digest = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
    p = guide.progress
    title, lede, finished = headline(guide)
    notices = "".join(f'<p class="notice" role="note">{escape(n, quote=False)}</p>' for n in guide.notices)
    hero = (
        f'<div class="hero">{CHECK_BADGE}<div><h1>{escape(title, quote=False)}</h1></div></div>'
        if finished
        else f"<h1>{escape(title, quote=False)}</h1>"
    )
    meters = "" if p.first_run else _meters(p)
    has_cards = bool(guide.finish or guide.change or guide.upgrade)
    how = ""
    if guide.change or guide.finish:
        how = (
            f'<details class="how panel"{" open" if p.first_run else ""}><summary>How to change each password'
            "</summary><ol><li>Select <strong>Change password</strong>. Where a site has no shortcut, the card "
            "says <strong>Open site</strong> instead: go to its account or security settings. Sign in if the site "
            "asks.</li>"
            "<li>Let 1Password suggest a new password, submit the form, and choose <strong>Update</strong> when "
            "1Password offers to save it. 1Password keeps the old password in the item's history.</li>"
            "<li>Tick <strong>Done</strong> and move to the next card. After a few, run <code>rotato guide</code> "
            "again: it re-scans the vault and confirms what you fixed.</li></ol><p>Rotato never signs in for you "
            "and never changes the vault. You make each change in your own browser.</p></details>"
        )
    toolbar = (
        '<div class="toolbar"><label class="toggle"><input type="checkbox" id="hide"> Hide ticked items</label></div>'
        if has_cards
        else ""
    )
    sections: list[str] = []
    if guide.finish:
        sections.append(
            f'<section data-count><h2>Finish these first <span class="ticks"></span></h2>'
            f'<p class="lede">An earlier automated run left these items mid-change.</p>'
            f"{''.join(_card(e, mode='finish') for e in guide.finish)}</section>"
        )
    if guide.change:
        sections.append(
            f'<section data-count><h2>Change these passwords <span class="ticks"></span></h2>'
            f'<p class="lede">Most urgent first. Logins that share a password are kept together.</p>'
            f"{_change_section(guide.change)}</section>"
        )
    if guide.upgrade:
        sections.append(
            f'<section data-count><h2>Add a second factor <span class="ticks"></span></h2>'
            f'<p class="lede">These passwords look fine, and each site supports a passkey or an authenticator app. '
            f"Save passkeys and authenticator codes in the matching 1Password item so Rotato can see them. If you "
            f"keep codes in another app, tag the item <code>Rotato/MFA</code>.</p>"
            f"{''.join(_card(e, mode='upgrade') for e in guide.upgrade)}</section>"
        )
    changed = {e.key for e in p.change_fixed}
    factored = {e.key for e in p.upgrade_done}
    done_items = sorted({e.key: e for e in (*p.change_fixed, *p.upgrade_done)}.values(), key=lambda e: e.label)
    if done_items:
        rows = []
        for e in done_items:
            chips = ('<span class="chip ok">Password changed</span>' if e.key in changed else "") + (
                '<span class="chip ok">Second factor added</span>' if e.key in factored else ""
            )
            rows.append(
                f'<li><span class="check" aria-hidden="true">✓</span><span>{escape(e.label)} '
                f'<span class="domain">{escape(e.domain)}</span></span>{chips}</li>'
            )
        sections.append(
            f'<section><h2>Fixed since you started</h2><p class="lede">Confirmed by the latest vault scan.</p>'
            f'<ul class="fixed">{"".join(rows)}</ul></section>'
        )
    if finished:
        sections.append(
            '<section><h2>What next</h2><ul class="next"><li>Run <code>rotato guide</code> again after the next '
            "breach news. It remembers this plan.</li><li>To start a fresh plan, run <code>rotato guide --restart"
            "</code>.</li><li>This page lists your logins. Keep it on this device, or delete it.</li></ul></section>"
        )
    if has_cards:
        privacy = (
            "<p>This page lists your logins and private 1Password item links. Keep it on this device. Ticks are "
            "saved in this browser only; the next scan is what confirms a fix.</p>"
        )
    elif done_items and not finished:
        privacy = "<p>This page lists your logins. Keep it on this device.</p>"
    else:
        privacy = ""  # the finished page says this under What next
    csp = (
        f"default-src 'none';style-src 'unsafe-inline';script-src 'sha256-{digest}';base-uri 'none';form-action 'none'"
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<title>Rotato guide</title><style>{STYLE}</style></head>
<body data-run="{guide.run_id}"><main>
<p class="meta">Rotato · private to this device · {escape(guide.generated_at)} · {guide.scanned} logins scanned</p>
{hero}<p class="lede">{escape(lede, quote=False)}</p>{notices}
{meters}{how}{toolbar}
<aside id="storage" hidden>This browser cannot save ticks for this file. They will be lost when you close it.</aside>
{"".join(sections)}
<footer><p>Second-factor support: {escape(ATTRIBUTION)}, {escape(guide.directory_status)}. Breach data:
{escape(guide.breach_status)}.</p>{privacy}</footer>
</main><script>{SCRIPT}</script></body></html>"""
