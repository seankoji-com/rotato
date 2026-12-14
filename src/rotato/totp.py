"""Pure-Python RFC 6238 TOTP generator and otpauth:// parser (no external deps)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
import time
from dataclasses import dataclass
from urllib.parse import parse_qs, quote, unquote, urlparse

BASE32_RE = re.compile(r"^[A-Z2-7]{16,128}$")


@dataclass(frozen=True)
class TotpConfig:
    secret_b32: str
    issuer: str = ""
    account_name: str = ""
    digits: int = 6
    period: int = 30
    algorithm: str = "SHA1"

    def to_otpauth_uri(self) -> str:
        label = f"{self.issuer}:{self.account_name}" if self.issuer else self.account_name
        label_enc = quote(label or "account", safe=":@")
        params = [f"secret={self.secret_b32}"]
        if self.issuer:
            params.append(f"issuer={quote(self.issuer, safe='')}")
        if self.algorithm != "SHA1":
            params.append(f"algorithm={self.algorithm}")
        if self.digits != 6:
            params.append(f"digits={self.digits}")
        if self.period != 30:
            params.append(f"period={self.period}")
        return f"otpauth://totp/{label_enc}?{'&'.join(params)}"


def normalize_base32_secret(raw: str) -> str:
    cleaned = re.sub(r"[\s\-]+", "", raw.strip()).upper().rstrip("=")
    if not BASE32_RE.match(cleaned):
        raise ValueError("Invalid base32 TOTP secret")
    return cleaned


def parse_otpauth_uri(uri: str) -> TotpConfig:
    parsed = urlparse(uri.strip())
    if parsed.scheme.lower() != "otpauth" or parsed.netloc.lower() != "totp":
        raise ValueError("Only otpauth://totp/ URIs are supported")

    qs = parse_qs(parsed.query)
    raw_secret = (qs.get("secret") or [""])[0]
    secret_b32 = normalize_base32_secret(raw_secret)

    raw_label = unquote(parsed.path.lstrip("/"))
    issuer = (qs.get("issuer") or [""])[0].strip()
    account_name = raw_label
    if ":" in raw_label:
        label_issuer, label_account = raw_label.split(":", 1)
        if not issuer:
            issuer = label_issuer.strip()
        account_name = label_account.strip()

    digits = int((qs.get("digits") or ["6"])[0])
    period = int((qs.get("period") or ["30"])[0])
    algorithm = (qs.get("algorithm") or ["SHA1"])[0].upper()
    if digits not in {6, 8}:
        raise ValueError(f"Unsupported TOTP digits: {digits}")
    if period <= 0:
        raise ValueError(f"Invalid TOTP period: {period}")
    if algorithm not in {"SHA1", "SHA256", "SHA512"}:
        raise ValueError(f"Unsupported TOTP algorithm: {algorithm}")

    return TotpConfig(
        secret_b32=secret_b32,
        issuer=issuer,
        account_name=account_name,
        digits=digits,
        period=period,
        algorithm=algorithm,
    )


def generate_totp(
    secret_b32: str,
    *,
    digits: int = 6,
    period: int = 30,
    algorithm: str = "SHA1",
    timestamp: float | None = None,
) -> str:
    """Compute an RFC 6238 TOTP code."""
    normalized = normalize_base32_secret(secret_b32)
    padded = normalized + "=" * ((8 - len(normalized) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)

    now = time.time() if timestamp is None else timestamp
    counter = int(now // period)
    msg = struct.pack(">Q", counter)

    digest_fn = {
        "SHA1": hashlib.sha1,
        "SHA256": hashlib.sha256,
        "SHA512": hashlib.sha512,
    }[algorithm.upper()]

    digest = hmac.new(key, msg, digest_fn).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)
