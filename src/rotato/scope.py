"""Deterministic scope containment and per-account domain pinning."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlparse

from publicsuffixlist import PublicSuffixList

_PSL = PublicSuffixList(accept_unknown=True, only_icann=False)

LOCAL_TLDS: tuple[str, ...] = (
    "local",
    "lan",
    "home.arpa",
    "internal",
    "localdomain",
)

DEFAULT_DENIED_DOMAINS: tuple[str, ...] = (
    # Local / mDNS / internal TLDs
    *LOCAL_TLDS,
    # Password managers (never self-rotate)
    "1password.com",
    "1password.eu",
    "1password.ca",
    "bitwarden.com",
    "bitwarden.eu",
    "dashlane.com",
    "lastpass.com",
    "keepersecurity.com",
    "keepersecurity.eu",
    "nordpass.com",
    "roboform.com",
    "pass.proton.me",
)

# Common multi-part public suffixes and shared hosting platforms.
MULTI_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "asn.au",
        "id.au",
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "me.uk",
        "co.nz",
        "org.nz",
        "net.nz",
        "govt.nz",
        "co.jp",
        "or.jp",
        "ne.jp",
        "ac.jp",
        "go.jp",
        "com.sg",
        "org.sg",
        "com.hk",
        "com.br",
        "com.mx",
        "co.za",
        "co.in",
        "com.cn",
        # Shared hosting where each sub-domain belongs to a different owner. Treating these as suffixes
        # pins an account to its own sub-domain instead of to everybody's.
        "github.io",
        "gitlab.io",
        "herokuapp.com",
        "netlify.app",
        "vercel.app",
        "pages.dev",
        "workers.dev",
        "web.app",
        "firebaseapp.com",
        "azurewebsites.net",
        "cloudfront.net",
        "appspot.com",
        "blogspot.com",
        "wordpress.com",
        "myshopify.com",
        "fly.dev",
        "onrender.com",
        "glitch.me",
        "repl.co",
        "ngrok.io",
        "wixsite.com",
        "squarespace.com",
        "weebly.com",
        "zendesk.com",
        "freshdesk.com",
        "atlassian.net",
        "sharepoint.com",
        "force.com",
        "typeform.com",
        "bigcartel.com",
    }
)
# Second-level labels that country registries use as public suffixes (co.kr, com.tw, ac.id, ...).
CC_SECOND_LEVEL_LABELS: frozenset[str] = frozenset(
    {"com", "co", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "asn", "id", "mil", "gob", "nom"}
)
# Multi-tenant social / generic IdP domains that must never be auto-saved onto an unrelated site's vault item.
SHARED_IDENTITY_DOMAINS: frozenset[str] = frozenset(
    {
        "google.com",
        "apple.com",
        "microsoft.com",
        "microsoftonline.com",
        "microsoftonline.us",
        "windows.net",
        "ciamlogin.com",
        "live.com",
        "facebook.com",
        "meta.com",
        "twitter.com",
        "x.com",
        "github.com",
        "linkedin.com",
        "amazon.com",
        "amazoncognito.com",
        "awsapps.com",
        "paypal.com",
        "yahoo.com",
        "salesforce.com",
        "force.com",
        "auth0.com",
        "okta.com",
        "oktapreview.com",
        "onelogin.com",
        "b2clogin.com",
        "duosecurity.com",
        "pingidentity.com",
        "cloudflareaccess.com",
        "jumpcloud.com",
        "clerk.accounts.dev",
        "clerk.dev",
        "stytch.com",
        "descope.com",
        "workos.com",
        "firebaseapp.com",
        "web.app",
        "shopify.com",
        "wordpress.com",
        "wix.com",
        "squarespace.com",
        "login.gov",
    }
)
# Domain-parking marketplaces and registrars that expired domains commonly redirect to.
DOMAIN_PARKING_DOMAINS: frozenset[str] = frozenset(
    {
        "hugedomains.com",
        "sedo.com",
        "sedoparking.com",
        "dan.com",
        "leasetoown.com",
        "afternic.com",
        "bodis.com",
        "parkingcrew.net",
        "above.com",
        "uniregistry.com",
        "godaddy.com",
        "namecheap.com",
        "epik.com",
        "atom.com",
        "squadhelp.com",
        "sav.com",
        "dynadot.com",
        "porkbun.com",
        "namesilo.com",
        "domainmarket.com",
        "buydomains.com",
        "register.com",
        "networksolutions.com",
        "squarespacedomains.com",
        "domains.google",
    }
)


def is_safe_redirect_domain_update(
    url: str,
    *,
    extra_denied_domains: Iterable[str] = (),
) -> ScopeDecision:
    """Return allowed=True only when a pre-login HTTPS redirect points to a safe brand/companion domain."""
    decision = evaluate_url_scope(url, extra_denied_domains=extra_denied_domains, require_https=True)
    if not decision.allowed:
        return decision
    dom = decision.registrable_domain
    host = decision.host
    if dom in SHARED_IDENTITY_DOMAINS or any(host == s or host.endswith(f".{s}") for s in SHARED_IDENTITY_DOMAINS):
        return ScopeDecision(False, f"shared_identity_provider:{dom}", host, dom)
    if dom in DOMAIN_PARKING_DOMAINS or any(host == s or host.endswith(f".{s}") for s in DOMAIN_PARKING_DOMAINS):
        return ScopeDecision(False, f"domain_parking_or_registrar:{dom}", host, dom)
    return decision


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str
    host: str = ""
    registrable_domain: str = ""


def _normalize_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def is_ip_disallowed(host: str) -> tuple[bool, str]:
    """Return (True, reason) if host is an IP literal (all private/local/CGNAT/raw IPs blocked)."""
    cleaned = host.strip("[]")
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False, ""

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    ):
        return True, f"disallowed_local_ip:{addr}"
    # Carrier-grade NAT 100.64.0.0/10
    if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.ip_network("100.64.0.0/10"):
        return True, f"disallowed_cgnat_ip:{addr}"
    # Raw public IP addresses are also out of scope for web account rotation
    return True, f"disallowed_raw_ip:{addr}"


def _is_public_or_tenant_suffix(host: str) -> bool:
    """Return True if host is itself a public, private-PSL, or shared-tenant suffix (not an owner domain)."""
    h = _normalize_host(host)
    if not h or "." not in h:
        return True
    if h in MULTI_PART_PUBLIC_SUFFIXES:
        return True
    return _PSL.privatesuffix(h) is None


def extract_registrable_domain(host: str) -> str:
    """Compute a conservative eTLD+1 using the offline Mozilla PSL (ICANN + Private) plus SaaS tenant suffixes."""
    h = _normalize_host(host)
    if not h or "." not in h:
        return h
    parts = [p for p in h.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)

    candidates: list[str] = []
    psl_reg = _PSL.privatesuffix(h)
    if psl_reg:
        candidates.append(psl_reg)
    else:
        # Host is itself a bare public/private suffix (e.g. github.io, readthedocs.io): pin strictly to itself.
        candidates.append(".".join(parts))

    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_PUBLIC_SUFFIXES and len(parts) >= 3:
        candidates.append(".".join(parts[-3:]))
    elif not candidates:
        two_letter_country = len(parts[-1]) == 2 and parts[-2] in CC_SECOND_LEVEL_LABELS
        candidates.append(".".join(parts[-3:]) if two_letter_country and len(parts) >= 3 else last_two)

    # Pick the most specific (longest label-count) boundary so shared SaaS tenants stay isolated.
    return max(candidates, key=lambda d: (d.count("."), len(d)))


def _matches_domain_suffix(host: str, suffix: str) -> bool:
    h = _normalize_host(host)
    s = _normalize_host(suffix)
    return bool(s) and (h == s or h.endswith("." + s))


def evaluate_url_scope(
    url: str,
    extra_denied_domains: tuple[str, ...] = (),
    *,
    require_https: bool = False,
) -> ScopeDecision:
    """Deterministically decide whether a URL is in scope for credential rotation."""
    if not url or not isinstance(url, str):
        return ScopeDecision(False, "empty_url")

    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return ScopeDecision(False, "malformed_url")
    scheme = parsed.scheme.lower()
    allowed_schemes = {"https"} if require_https else {"http", "https"}
    if scheme not in allowed_schemes:
        return ScopeDecision(False, f"disallowed_scheme:{parsed.scheme or 'none'}")

    raw_host = parsed.hostname or ""
    host = _normalize_host(raw_host)
    if not host:
        return ScopeDecision(False, "missing_host")

    if host == "localhost" or "." not in host:
        return ScopeDecision(False, f"disallowed_single_label_host:{host}", host=host)

    ip_blocked, ip_reason = is_ip_disallowed(host)
    if ip_blocked:
        return ScopeDecision(False, ip_reason, host=host)

    for denied in DEFAULT_DENIED_DOMAINS + extra_denied_domains:
        if _matches_domain_suffix(host, denied):
            return ScopeDecision(False, f"denied_domain:{denied}", host=host)

    reg_domain = extract_registrable_domain(host)
    for denied in DEFAULT_DENIED_DOMAINS + extra_denied_domains:
        if _matches_domain_suffix(reg_domain, denied):
            return ScopeDecision(False, f"denied_domain:{denied}", host=host, registrable_domain=reg_domain)

    return ScopeDecision(True, "allowed", host=host, registrable_domain=reg_domain)


def is_navigation_allowed(
    target_url: str,
    pinned_domain: str,
    extra_denied_domains: tuple[str, ...] = (),
    extra_allowed_domains: tuple[str, ...] = (),
    *,
    require_https: bool = False,
) -> ScopeDecision:
    """Check both global scope rules and per-account eTLD+1 domain pinning."""
    base = evaluate_url_scope(target_url, extra_denied_domains=extra_denied_domains, require_https=require_https)
    if not base.allowed:
        return base

    pinned = _normalize_host(pinned_domain)
    if _is_public_or_tenant_suffix(pinned):
        if base.host == pinned:
            return base
    elif base.registrable_domain == pinned:
        return base

    for allowed_extra in extra_allowed_domains:
        extra_norm = _normalize_host(allowed_extra)
        if not extra_norm:
            continue
        if _is_public_or_tenant_suffix(extra_norm):
            matched = base.host == extra_norm
        else:
            extra_reg = extract_registrable_domain(extra_norm)
            if extra_norm == extra_reg:
                matched = base.registrable_domain == extra_reg
            else:
                matched = base.registrable_domain == extra_reg and _matches_domain_suffix(base.host, extra_norm)
        if matched:
            return ScopeDecision(
                True,
                f"allowed_extra_domain:{allowed_extra}",
                host=base.host,
                registrable_domain=base.registrable_domain,
            )

    return ScopeDecision(
        False,
        f"off_pinned_domain:{base.registrable_domain}!=expected:{pinned}",
        host=base.host,
        registrable_domain=base.registrable_domain,
    )


def is_trusted_local_llm_url(
    url: str,
    *,
    trusted_hosts: tuple[str, ...] = (),
    allow_remote: bool = False,
) -> tuple[bool, str]:
    """Ensure LLM inference stays on trusted local/LAN infrastructure unless remote is opted in."""
    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return False, "malformed_url"
    if parsed.scheme.lower() not in {"http", "https"}:
        return False, f"invalid_scheme:{parsed.scheme}"
    host = _normalize_host(parsed.hostname or "")
    if not host:
        return False, "missing_host"
    if allow_remote:
        return True, "explicit_remote_allowed"
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True, "loopback"
    for suffix in LOCAL_TLDS:
        if _matches_domain_suffix(host, suffix):
            return True, f"local_tld:{suffix}"
    for trusted in trusted_hosts:
        if _matches_domain_suffix(host, trusted):
            return True, f"trusted_host:{trusted}"
    try:
        addr = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False, f"untrusted_public_llm_host:{host}"
    if addr.is_private or addr.is_loopback or addr.is_link_local:
        return True, f"private_lan_ip:{addr}"
    if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.ip_network("100.64.0.0/10"):
        return True, f"cgnat_lan_ip:{addr}"
    return False, f"untrusted_public_llm_ip:{addr}"
