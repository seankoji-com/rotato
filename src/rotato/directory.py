"""Which sites support authenticator apps and passkeys, from the public 2FA Directory projects.

Data: 2FA Directory (https://2fa.directory) and Passkeys Directory (https://passkeys.directory),
both CC BY 4.0. Rotato downloads each whole feed, so the request reveals nothing about your vault.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests

from rotato import __version__

TFA_URL = "https://api.2fa.directory/v4/all.json"
PASSKEYS_URL = "https://passkeys-api.2fa.directory/v1/all.json"
TFA_FILE = "2fa-directory.json"
PASSKEYS_FILE = "passkeys-directory.json"
MAX_AGE_S = 7 * 24 * 3600
MAX_BYTES = 16 * 1024 * 1024
USER_AGENT = f"rotato/{__version__} (+https://github.com/seankoji-com/rotato)"
ATTRIBUTION = "2FA Directory and Passkeys Directory (CC BY 4.0)"


@dataclass(frozen=True)
class SiteSupport:
    """What a site offers beyond a password, according to the public directories."""

    listed: bool = False
    methods: tuple[str, ...] = ()
    mfa_docs: str = ""
    passkey_login: bool = False
    passkey_mfa: bool = False
    passkey_docs: str = ""

    @property
    def totp(self) -> bool:
        return "totp" in self.methods

    @property
    def passkey(self) -> bool:
        return self.passkey_login or self.passkey_mfa

    @property
    def upgradeable(self) -> bool:
        return self.totp or self.passkey


def _https(value: Any) -> str:
    text = value.strip() if isinstance(value, str) else ""
    return text if text.lower().startswith("https://") and len(text) < 2048 and '"' not in text else ""


def _clean_tfa(raw: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(raw, dict):
        raise ValueError("2FA Directory feed is not an object")
    result: dict[str, dict[str, Any]] = {}
    for domain, entry in raw.items():
        if not isinstance(domain, str) or not isinstance(entry, dict):
            continue
        methods = entry.get("methods")
        methods = tuple(str(m) for m in methods if isinstance(m, str)) if isinstance(methods, list) else ()
        result[domain.strip().lower()] = {"methods": methods, "docs": _https(entry.get("documentation"))}
    return result


def _clean_passkeys(raw: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(raw, dict):
        raise ValueError("Passkeys Directory feed is not an object")
    result: dict[str, dict[str, Any]] = {}
    for domain, entry in raw.items():
        if not isinstance(domain, str) or not isinstance(entry, dict):
            continue
        result[domain.strip().lower()] = {
            "login": entry.get("passwordless") == "allowed",
            "mfa": entry.get("mfa") == "allowed",
            "docs": _https(entry.get("documentation")),
        }
    return result


class Directory:
    """Lookup over both directories. An empty directory answers 'not listed' for every site."""

    def __init__(self, tfa: Any = None, passkeys: Any = None, *, status: str = "not loaded") -> None:
        self._tfa = _clean_tfa(tfa) if tfa is not None else {}
        self._passkeys = _clean_passkeys(passkeys) if passkeys is not None else {}
        self._tfa_parents = self._parents(self._tfa)
        self._passkey_parents = self._parents(self._passkeys)
        self.status = status

    @staticmethod
    def _parents(table: dict[str, dict[str, Any]]) -> dict[str, list[str]]:
        """Map each parent domain to the listed subdomains under it, e.g. google.com -> mail.google.com."""
        parents: dict[str, list[str]] = {}
        for name in sorted(table):
            labels = name.split(".")
            for start in range(1, len(labels) - 1):
                parents.setdefault(".".join(labels[start:]), []).append(name)
        return parents

    @property
    def empty(self) -> bool:
        return not self._tfa and not self._passkeys

    @staticmethod
    def _candidates(host: str, domain: str) -> list[str]:
        host = host.strip().lower().rstrip(".")
        domain = domain.strip().lower().rstrip(".")
        if not domain:
            return [host] if host else []
        names: list[str] = []
        if host.endswith("." + domain) or host == domain:
            labels = host.split(".")
            for start in range(len(labels)):
                name = ".".join(labels[start:])
                names.append(name)
                if name == domain:
                    break
        else:
            names.append(domain)
        return list(dict.fromkeys(n for n in names if n))

    def lookup(self, host: str, domain: str) -> SiteSupport:
        tfa = pk = None
        for name in self._candidates(host, domain):
            tfa = tfa or self._tfa.get(name)
            pk = pk or self._passkeys.get(name)
        # Large providers are often listed only by product subdomain (mail.google.com, not google.com).
        # Entries under the same registrable domain belong to the same organisation, so use the best one.
        domain = domain.strip().lower().rstrip(".")
        if tfa is None and domain:
            siblings = self._tfa_parents.get(domain, ())
            tfa = max((self._tfa[n] for n in siblings), key=lambda e: len(e["methods"]), default=None)
        if pk is None and domain:
            siblings = self._passkey_parents.get(domain, ())
            pk = max((self._passkeys[n] for n in siblings), key=lambda e: (e["login"], e["mfa"]), default=None)
        if tfa is None and pk is None:
            return SiteSupport()
        tfa = tfa or {"methods": (), "docs": ""}
        pk = pk or {"login": False, "mfa": False, "docs": ""}
        return SiteSupport(
            listed=True,
            methods=tfa["methods"],
            mfa_docs=tfa["docs"],
            passkey_login=pk["login"],
            passkey_mfa=pk["mfa"],
            passkey_docs=pk["docs"],
        )


def _write_private(path: Path, content: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
        os.chmod(temp, 0o600)
        Path(temp).replace(path)
    finally:
        Path(temp).unlink(missing_ok=True)


def _download(url: str, session: Any) -> bytes:
    with session.get(url, timeout=20, stream=True, headers={"User-Agent": USER_AGENT}) as response:
        response.raise_for_status()
        chunks: list[bytes] = []
        size = 0
        for chunk in response.iter_content(65536):
            size += len(chunk)
            if size > MAX_BYTES:
                raise ValueError(f"{url} is larger than expected")
            chunks.append(chunk)
    return b"".join(chunks)


def load(
    cache_dir: Path,
    *,
    offline: bool = False,
    refresh: bool = False,
    session: Any = None,
    now: float | None = None,
) -> Directory:
    """Return directory data, downloading when the cache is missing or older than a week.

    Network failures fall back to any cached copy. With no data at all the guide still works; it just
    cannot say which sites support a second factor.
    """
    now = time.time() if now is None else now
    paths = (cache_dir / TFA_FILE, cache_dir / PASSKEYS_FILE)
    ages = [now - p.stat().st_mtime if p.exists() else None for p in paths]
    stale = refresh or any(age is None or age > MAX_AGE_S for age in ages)

    def cached(problem: str = "") -> Directory | None:
        if not all(p.exists() for p in paths):
            return None
        try:
            data = [json.loads(p.read_text(encoding="utf-8")) for p in paths]
            days = max(int((now - p.stat().st_mtime) // 86400) for p in paths)
            label = "today" if days == 0 else f"{days} day{'s' if days != 1 else ''} old"
            return Directory(*data, status=f"cached copy, {label}" + (f"; {problem}" if problem else ""))
        except (OSError, ValueError):
            return None

    if not stale and (fresh := cached()) is not None:
        return fresh
    problem = ""
    if not offline:  # stale, missing or unreadable cache
        session = session or requests.Session()
        try:
            payloads = [_download(url, session) for url in (TFA_URL, PASSKEYS_URL)]
            parsed = [json.loads(p) for p in payloads]
            directory = Directory(*parsed, status="downloaded just now")
            for path, payload in zip(paths, payloads, strict=True):
                _write_private(path, payload)
            return directory
        except (requests.RequestException, ValueError) as exc:
            problem = f"download failed ({type(exc).__name__})"
    fallback = cached(problem)
    if fallback is not None:
        return fallback
    if all(p.exists() for p in paths):
        problem = problem or "cache unreadable"
    reason = problem or ("offline and no cached copy" if offline else "not available")
    return Directory(status=f"unavailable: {reason}")
