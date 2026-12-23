"""Check password digests against Have I Been Pwned's Pwned Passwords range API (k-anonymity).

Only the first five hex characters of each SHA-1 digest leave this machine, with response padding on,
the same method 1Password Watchtower and browsers use. A failed lookup raises rather than reporting a
password as clean.
"""

from __future__ import annotations

import re
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

import requests

from rotato.directory import USER_AGENT

RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"
_DIGEST = re.compile(r"^[0-9A-F]{40}$")
_LINE = re.compile(r"^([0-9A-F]{35}):(\d+)$")


class PwnedCheckError(RuntimeError):
    """The breach check could not finish. No partial result is returned."""


def _parse(body: str) -> set[str]:
    """Breached suffixes from a range response. Anything else (a proxy page, an empty body) fails closed."""
    found: set[str] = set()
    rows = 0
    for line in body.splitlines():
        text = line.strip().upper()
        if not text:
            continue
        match = _LINE.match(text)
        if not match:
            raise PwnedCheckError("Pwned Passwords returned an unexpected response")
        rows += 1
        if int(match[2]) > 0:  # padding rows have a count of zero
            found.add(match[1])
    if not rows:  # with padding on, a real response always has hundreds of rows
        raise PwnedCheckError("Pwned Passwords returned an empty response")
    return found


def check(
    digests: set[str],
    *,
    workers: int = 8,
    session_factory: Callable[[], Any] = requests.Session,
) -> set[str]:
    """Return the subset of uppercase SHA-1 ``digests`` that appear in known breaches."""
    by_prefix: dict[str, set[str]] = defaultdict(set)
    for digest in digests:
        if not _DIGEST.match(digest):
            raise ValueError("expected uppercase SHA-1 hex digests")
        by_prefix[digest[:5]].add(digest[5:])
    if not by_prefix:
        return set()

    local = threading.local()

    def fetch(prefix: str) -> set[str]:
        session = getattr(local, "session", None)
        if session is None:
            session = local.session = session_factory()
        try:
            response = session.get(
                RANGE_URL.format(prefix=prefix),
                timeout=15,
                headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
            )
            response.raise_for_status()
        except requests.RequestException as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            cause = f"HTTP {status}" if status else type(exc).__name__
            # Keep the cause chained for debugging. It holds only the range URL, whose 5-character prefix is
            # what this request sent anyway; the CLI prints the message, never the chain.
            raise PwnedCheckError(f"Pwned Passwords lookup failed ({cause})") from exc
        hits = _parse(response.text)
        return {prefix + suffix for suffix in by_prefix[prefix] if suffix in hits}

    with ThreadPoolExecutor(max_workers=max(1, min(workers, 16))) as pool:
        results = list(pool.map(fetch, sorted(by_prefix)))
    return set().union(*results)
