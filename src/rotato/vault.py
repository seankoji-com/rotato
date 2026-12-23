"""Write-ahead vault protocol, shared value types, and password generator.

Rotato integrates with 1Password Desktop (:class:`rotato.onepassword.OnePasswordAdapter`) via the
``VaultAdapter`` protocol (also implemented by ``InMemoryVault`` in the offline self-test suite),
enforcing four write-ahead invariants:

1. **In-memory staging before keystrokes**: ``stage_new_password`` / ``stage_totp`` must durably
   store the candidate secret beside the primary credential and read it back before returning.
   Never write plaintext secrets to temporary files on disk.
2. **CAS conflict protection**: refuse to overwrite an existing different staged password or TOTP
   setup key.
3. **Read-back verified promotion**: ``promote_staged_password`` / ``promote_staged_totp`` must
   verify the staged value matches the proven credential, archive the previous password in
   ``uplift_previous_password``, confirm the new primary value via read-back, and only then remove
   the staged field.
4. **Never delete a typed password**: ``clear_staged_password`` retires an unused staged password
   into ``uplift_unused_password`` after confirming the old password still signs in.
"""

from __future__ import annotations

import secrets
import string
from dataclasses import dataclass
from typing import Callable, Protocol, runtime_checkable

from rotato.models import AccountCredentials, AccountTarget

STAGED_FIELD_LABEL = "uplift_staged_password"
STAGED_AT_FIELD_LABEL = "uplift_staged_at"
PREVIOUS_FIELD_LABEL = "uplift_previous_password"
ROTATED_AT_FIELD_LABEL = "uplift_rotated_at"
UNUSED_FIELD_LABEL = "uplift_unused_password"
STAGED_TOTP_FIELD_LABEL = "uplift_staged_totp"
RECOVERY_CODES_FIELD_LABEL = "uplift_totp_recovery_codes"

SAFE_SYMBOLS = "!@#$%^&*-_"
MIN_PASSWORD_LENGTH = 12


class VaultError(RuntimeError):
    """Raised when vault operations fail (never includes raw secrets in message)."""


def generate_strong_password(length: int = 20, *, include_symbols: bool = True, max_length: int = 0) -> str:
    """Generate a cryptographically random password with guaranteed character classes.

    ``max_length`` is the site's own limit on the field (0 when it declares none). A password longer
    than the field would be silently cut short by the site, leaving an account nobody can sign in to.
    """
    if max_length and max_length < length:
        length = max_length
    if length < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password length must be at least {MIN_PASSWORD_LENGTH} characters")
    required = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
    ]
    alphabet = string.ascii_uppercase + string.ascii_lowercase + string.digits
    if include_symbols:
        required.append(secrets.choice(SAFE_SYMBOLS))
        alphabet += SAFE_SYMBOLS

    remaining = [secrets.choice(alphabet) for _ in range(length - len(required))]
    chars = required + remaining
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


@dataclass(frozen=True)
class VaultRecord:
    """Identifier and display name for one vault/folder inside a password manager."""

    vault_id: str
    name: str


@dataclass(frozen=True)
class AuditLogin:
    """Evidence collected before rotation eligibility filters. No credential values."""

    vault_id: str
    item_id: str
    protection: str
    findings: tuple[str, ...]
    staged: bool
    rotated: bool
    has_password: bool
    in_scope: bool
    reuse_count: int
    reuse_group: int | None = None
    possible_duplicate: bool = False
    short_password: bool = False
    manual_item: bool = False
    item_version: int | None = None
    registrable_domain: str = ""
    title: str = ""
    host: str = ""


@dataclass(frozen=True)
class DiscoverySummary:
    """Secret-free result of scanning vault logins for rotation candidates."""

    total_logins_scanned: int
    reused_across_hosts_count: int
    skipped_out_of_scope: int
    skipped_has_mfa: int
    targets: tuple[AccountTarget, ...]
    audit: tuple[AuditLogin, ...] = ()


@runtime_checkable
class VaultAdapter(Protocol):
    """Backend-neutral write-ahead vault protocol used by :class:`rotato.harness.UpliftHarness`."""

    def health(self) -> tuple[bool, str]:
        """Return ``(ok, detail)`` describing whether the vault is unlocked and reachable."""
        ...

    def list_vaults(self) -> list[VaultRecord]:
        """Return accessible vaults or collections."""
        ...

    def discover_reused_logins(
        self,
        *,
        vaults: tuple[str, ...] = (),
        extra_denied_domains: tuple[str, ...] = (),
        include_all_in_scope: bool = True,
        batch_size: int = 50,
        progress_cb: Callable[[int, int], None] | None = None,
        breach_check: Callable[[set[str]], set[str]] | None = None,
    ) -> DiscoverySummary:
        """Scan logins strictly in memory and return a secret-free target manifest.

        ``breach_check`` receives uppercase SHA-1 digests of distinct passwords (never the passwords) and
        returns the digests known to be breached. Matching logins gain the ``vulnerable`` finding.
        """
        ...

    def read_account_credentials(self, item_id: str, vault_id: str) -> AccountCredentials:
        """Fetch live in-memory credentials for one login item."""
        ...

    def stage_new_password(self, item_id: str, vault_id: str, new_password: str) -> None:
        """Write-ahead stage a new password beside the untouched primary password and verify read-back."""
        ...

    def promote_staged_password(self, item_id: str, vault_id: str, verified_new_password: str) -> None:
        """Promote a clean-context verified password to primary, archiving the previous password."""
        ...

    def clear_staged_password(self, item_id: str, vault_id: str, expected: str | None = None) -> None:
        """Archive an unused staged password to ``uplift_unused_password`` without deleting it."""
        ...

    def stage_totp(
        self,
        item_id: str,
        vault_id: str,
        otpauth_uri: str,
        recovery_codes: tuple[str, ...] = (),
    ) -> None:
        """Write-ahead stage an ``otpauth://`` URI (and optional recovery codes) before submitting a code."""
        ...

    def promote_staged_totp(self, item_id: str, vault_id: str, otpauth_uri: str) -> None:
        """Promote a proven TOTP setup URI to a native OTP field and remove the staged copy last."""
        ...

    def archive_item(self, item_id: str, vault_id: str) -> None:
        """Reversibly archive an unambiguously non-functional login item (never permanently delete)."""
        ...

    def close(self) -> None:
        """Release any background connections or IPC sessions."""
        ...
