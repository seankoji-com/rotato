"""1Password SDK (``onepassword-sdk``) adapter using DesktopAuth IPC — zero secrets on disk."""

from __future__ import annotations

import asyncio
import atexit
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Coroutine, TypeVar

from rotato.models import AccountCredentials, AccountTarget
from rotato.redaction import SecretBox
from rotato.scope import evaluate_url_scope
from rotato.vault import (
    MIN_PASSWORD_LENGTH,
    PREVIOUS_FIELD_LABEL,
    RECOVERY_CODES_FIELD_LABEL,
    ROTATED_AT_FIELD_LABEL,
    SAFE_SYMBOLS,
    STAGED_AT_FIELD_LABEL,
    STAGED_FIELD_LABEL,
    STAGED_TOTP_FIELD_LABEL,
    UNUSED_FIELD_LABEL,
    AuditLogin,
    DiscoverySummary,
    VaultError,
    VaultRecord,
    generate_strong_password,
)
from rotato.watchtower import FINDINGS, evidence

OP_TIMEOUT_S = 90
INTEGRATION_NAME = "Rotato"
INTEGRATION_VERSION = "v0.1.0"
ACCOUNT_CONFIG_PATH = Path.home() / ".config" / "rotato" / "op-account"

_T = TypeVar("_T")


def _safe_op_error(message: str) -> str:
    """Strip quoted strings and key=value tokens so vault values can never surface in errors."""
    lines = [line.strip() for line in (message or "").strip().splitlines()[:2]]
    cleaned: list[str] = []
    for line in lines:
        if not line:
            continue
        sanitized = re.sub(r"""(["'`]).*?\1""", "<…>", line)
        sanitized = re.sub(
            r"\b(password|value|secret|token|otp|otpauth)\s*[:=]\s*\S+",
            r"\1=<…>",
            sanitized,
            flags=re.I,
        )
        cleaned.append(sanitized[:180])
    return " | ".join(cleaned)


class OnePasswordError(VaultError):
    """Raised when 1Password SDK calls fail (never includes raw secrets in message)."""


class NoAccountError(OnePasswordError):
    """No 1Password account name or UUID could be found for DesktopAuth."""


class SdkMissingError(OnePasswordError):
    """The optional onepassword-sdk package is not installed."""


class DesktopAuthError(OnePasswordError):
    """The 1Password desktop app refused, did not answer, or is locked."""

    def __init__(self, message: str, detail: str = "") -> None:
        super().__init__(message)
        self.detail = detail  # sanitised reason from the SDK, for display


def resolve_desktop_account(explicit: str | None = None) -> str:
    """Resolve the 1Password Desktop account name or UUID for DesktopAuth IPC."""
    if explicit and explicit.strip():
        return explicit.strip()
    for env_key in ("ROTATO_OP_ACCOUNT", "OP_ACCOUNT"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    try:
        saved = ACCOUNT_CONFIG_PATH.read_text(encoding="utf-8").strip()
        if saved:
            return saved
    except OSError:
        pass
    # Read-only metadata lookup if the `op` CLI happens to be installed (never accesses secrets).
    op_bin = shutil.which("op") or ("/opt/homebrew/bin/op" if Path("/opt/homebrew/bin/op").exists() else None)
    if op_bin:
        try:
            proc = subprocess.run(
                [op_bin, "account", "list", "--format", "json"],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                accounts = json.loads(proc.stdout)
                if isinstance(accounts, list) and len(accounts) == 1:
                    uuid = str(accounts[0].get("account_uuid") or "").strip()
                    if uuid:
                        return uuid
        except Exception:  # noqa: BLE001
            pass
    raise NoAccountError(
        "No 1Password Desktop account configured. Set OP_ACCOUNT / ROTATO_OP_ACCOUNT or pass --op-account "
        "with the account name shown in the 1Password desktop sidebar (or its account UUID)."
    )


class _AsyncSdkBridge:
    """Runs ``onepassword-sdk`` async coroutines on a dedicated background event loop thread.

    Keeps Playwright's sync greenlet loop isolated from the SDK's asyncio IPC client and preserves one
    authenticated DesktopAuth session across the entire run.
    """

    def __init__(self, account_name: str | None = None) -> None:
        self._account_name = account_name
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._client: Any | None = None
        atexit.register(self.close)

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        with self._lock:
            if self._loop is not None and self._loop.is_running():
                return self._loop
            loop = asyncio.new_event_loop()
            ready = threading.Event()

            def _runner() -> None:
                asyncio.set_event_loop(loop)
                ready.set()
                loop.run_forever()

            thread = threading.Thread(target=_runner, name="onepassword-sdk-loop", daemon=True)
            thread.start()
            ready.wait(timeout=5.0)
            self._loop = loop
            self._thread = thread
            return loop

    def run(self, coro: Coroutine[Any, Any, _T], *, timeout_s: float = OP_TIMEOUT_S) -> _T:
        loop = self._ensure_loop()
        future = asyncio.run_coroutine_threadsafe(coro, loop)
        try:
            return future.result(timeout=timeout_s)
        except TimeoutError:
            future.cancel()
            raise DesktopAuthError(
                f"1Password DesktopAuth request timed out after {int(timeout_s)}s "
                "(check whether 1Password Desktop is unlocked or awaiting approval)",
                f"no answer within {int(timeout_s)} seconds; it may be waiting for your approval",
            ) from None

    async def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            from onepassword import Client, DesktopAuth
        except ImportError as exc:
            raise SdkMissingError(
                "onepassword-sdk is not installed. Install with `uv sync --extra onepassword` "
                "or `pip install 'rotato[onepassword]'`."
            ) from exc
        account = resolve_desktop_account(self._account_name)
        try:
            self._client = await Client.authenticate(
                auth=DesktopAuth(account_name=account),
                integration_name=INTEGRATION_NAME,
                integration_version=INTEGRATION_VERSION,
            )
        except Exception as exc:  # noqa: BLE001
            detail = _safe_op_error(str(exc))
            raise DesktopAuthError(
                f"1Password DesktopAuth failed ({detail}). "
                "Verify 1Password Desktop is unlocked and Developer -> Integrate with other apps is enabled.",
                detail,
            ) from None
        return self._client

    def call(self, fn: Callable[[Any], Coroutine[Any, Any, _T]], *, timeout_s: float = OP_TIMEOUT_S) -> _T:
        async def _wrapped() -> _T:
            client = await self._get_client()
            try:
                return await fn(client)
            except OnePasswordError:
                raise
            except Exception as exc:  # noqa: BLE001
                raise OnePasswordError(f"1Password SDK error: {_safe_op_error(str(exc))}") from None

        return self.run(_wrapped(), timeout_s=timeout_s)

    def close(self) -> None:
        with self._lock:
            loop = self._loop
            thread = self._thread
            self._loop = None
            self._thread = None
            self._client = None
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(loop.stop)
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)


def _field_type_name(field: Any) -> str:
    ft = getattr(field, "field_type", None)
    if ft is None:
        return ""
    return str(getattr(ft, "value", ft)).upper()


def _make_field(item: Any, *, field_id: str, title: str, field_type: str, value: str) -> Any:
    """Create an ItemField matching either real ``onepassword-sdk`` Items or test doubles."""
    fields = list(getattr(item, "fields", None) or [])
    if fields and not hasattr(fields[0], "model_dump"):
        cls = type(fields[0])
        return cls(id=field_id, title=title, field_type=field_type, value=value, section_id=None)
    from onepassword import ItemField, ItemFieldType

    return ItemField(
        id=field_id,
        title=title,
        field_type=ItemFieldType(field_type),
        value=value,
        section_id=None,
    )


class OnePasswordAdapter:
    """In-memory 1Password DesktopAuth SDK adapter implementing :class:`rotato.vault.VaultAdapter`."""

    def __init__(
        self,
        account_name: str | None = None,
        *,
        dry_run: bool = False,
        bridge: _AsyncSdkBridge | None = None,
    ) -> None:
        self.account_name = account_name
        self.dry_run = dry_run
        self._bridge = bridge or _AsyncSdkBridge(account_name=account_name)

    def close(self) -> None:
        self._bridge.close()

    # -- low-level SDK primitives (overrideable in unit tests) -----------------

    def list_vaults(self) -> list[VaultRecord]:
        overviews = self._bridge.call(lambda client: client.vaults.list())
        return [VaultRecord(vault_id=str(v.id), name=str(v.title)) for v in overviews]

    def list_active_overviews(self, vault_id: str) -> list[Any]:
        def _list(client: Any) -> Coroutine[Any, Any, list[Any]]:
            from onepassword import ItemListFilterByState, ItemListFilterByStateInner

            filt = ItemListFilterByState(content=ItemListFilterByStateInner(active=True, archived=False))
            return client.items.list(vault_id, filt)

        return list(self._bridge.call(_list))

    def list_login_overviews(self, vault_id: str) -> list[Any]:
        overviews = self.list_active_overviews(vault_id)
        result: list[Any] = []
        for ov in overviews:
            cat = str(getattr(getattr(ov, "category", ""), "value", getattr(ov, "category", ""))).upper()
            state = str(getattr(getattr(ov, "state", ""), "value", getattr(ov, "state", "ACTIVE"))).upper()
            if cat == "LOGIN" and state != "ARCHIVED":
                result.append(ov)
        return result

    def get_item(self, item_id: str, vault_id: str) -> Any:
        return self._bridge.call(lambda client: client.items.get(vault_id, item_id))

    def get_items_batch(self, vault_id: str, item_ids: list[str]) -> list[Any]:
        if not item_ids:
            return []
        resp = self._bridge.call(lambda client: client.items.get_all(vault_id, list(item_ids)))
        items: list[Any] = []
        for entry in getattr(resp, "individual_responses", None) or []:
            content = getattr(entry, "content", None)
            if content is not None:
                items.append(content)
        return items

    def put_item(self, item: Any) -> Any:
        if self.dry_run:
            return item
        return self._bridge.call(lambda client: client.items.put(item))

    def archive_item(self, item_id: str, vault_id: str) -> None:
        """Move an item to 1Password's reversible Archive (never permanently deletes)."""
        if self.dry_run:
            return
        self._bridge.call(lambda client: client.items.archive(vault_id, item_id))

    def health(self) -> tuple[bool, str]:
        """Is 1Password Desktop unlocked and reachable over SDK DesktopAuth IPC?"""
        try:
            vaults = self.list_vaults()
        except OnePasswordError as exc:
            return False, str(exc)
        return True, f"1Password Desktop connected ({len(vaults)} vaults)"

    # -- field & metadata extraction ------------------------------------------

    @staticmethod
    def _fields(item: Any) -> list[Any]:
        return list(getattr(item, "fields", None) or [])

    @staticmethod
    def _extract_urls(item: Any) -> list[str]:
        # Older versions added redirect destinations without proof of ownership.
        regular: list[str] = []
        for entry in getattr(item, "websites", None) or []:
            url = str(getattr(entry, "url", "") or "").strip()
            if not url:
                continue
            label = str(getattr(entry, "label", "") or "").strip().lower()
            if label != "updated-redirect":
                regular.append(url)
        return regular

    @classmethod
    def _detect_mfa_flags(cls, item: Any) -> tuple[bool, bool, str | None]:
        """Return (has_totp, has_passkey, existing_totp_uri)."""
        has_totp = False
        has_passkey = bool(getattr(item, "passkeys", None) or getattr(item, "has_passkey", False))
        totp_uri: str | None = None
        for f in cls._fields(item):
            ftype = _field_type_name(f)
            fid = str(getattr(f, "id", "") or "").lower()
            title = str(getattr(f, "title", "") or "").lower()
            value = str(getattr(f, "value", "") or "")
            if title == STAGED_TOTP_FIELD_LABEL:
                continue  # a staged, unproven setup key does not make the account MFA-protected
            if ftype == "TOTP" or "otpauth://" in value.lower():
                has_totp = True
                if value.lower().startswith("otpauth://"):
                    totp_uri = value
            if ftype == "PASSKEY" or "passkey" in title or "passkey" in fid:
                has_passkey = True
        return has_totp, has_passkey, totp_uri

    @classmethod
    def _primary_password_field(cls, item: Any) -> Any:
        matches = [
            f
            for f in cls._fields(item)
            if str(getattr(f, "id", "") or "").lower() == "password"
            and _field_type_name(f) == "CONCEALED"
            and not getattr(f, "section_id", None)
        ]
        if len(matches) != 1:
            raise OnePasswordError(f"item has {len(matches)} primary password fields; expected exactly one")
        return matches[0]

    @classmethod
    def _username_value(cls, item: Any) -> str:
        for f in cls._fields(item):
            if str(getattr(f, "id", "") or "").lower() == "username" and not getattr(f, "section_id", None):
                return str(getattr(f, "value", "") or "")
        for f in cls._fields(item):
            if str(getattr(f, "title", "") or "").lower() == "username":
                return str(getattr(f, "value", "") or "")
        return ""

    @classmethod
    def _password_value(cls, item: Any) -> str:
        for f in cls._fields(item):
            if (
                str(getattr(f, "id", "") or "").lower() == "password"
                and _field_type_name(f) == "CONCEALED"
                and not getattr(f, "section_id", None)
            ):
                return str(getattr(f, "value", "") or "")
        return ""

    @classmethod
    def _custom_fields(cls, item: Any, label: str) -> list[Any]:
        target = label.lower()
        return [
            f
            for f in cls._fields(item)
            if str(getattr(f, "id", "") or "").lower() not in {"username", "password"}
            and str(getattr(f, "title", "") or "").lower() == target
        ]

    @classmethod
    def _custom_value(cls, item: Any, label: str) -> str:
        matches = cls._custom_fields(item, label)
        if len(matches) > 1:
            raise OnePasswordError(f"item has {len(matches)} fields labelled {label!r}; refusing to guess between them")
        return str(getattr(matches[0], "value", "") or "") if matches else ""

    @classmethod
    def _set_custom(cls, item: Any, *, label: str, value: str, field_type: str = "Concealed") -> None:
        matches = cls._custom_fields(item, label)
        if len(matches) > 1:
            raise OnePasswordError(f"item has {len(matches)} fields labelled {label!r}; refusing to guess between them")
        if matches:
            matches[0].value = value
            return
        fields = list(cls._fields(item))
        existing_ids = {str(getattr(f, "id", "") or "") for f in fields}
        base_id = label.lower().replace(" ", "_")
        field_id = base_id if base_id not in existing_ids else f"{base_id}_{secrets.token_hex(4)}"
        fields.append(_make_field(item, field_id=field_id, title=label, field_type=field_type, value=value))
        item.fields = fields

    @classmethod
    def _remove_custom(cls, item: Any, label: str) -> None:
        doomed = {id(f) for f in cls._custom_fields(item, label)}
        item.fields = [f for f in cls._fields(item) if id(f) not in doomed]

    @staticmethod
    def _same(a: str, b: str) -> bool:
        return secrets.compare_digest(a.encode("utf-8"), b.encode("utf-8"))

    def _require(self, condition: bool, item_id: str, what: str) -> None:
        if not condition:
            raise OnePasswordError(f"1Password read-back check failed for item {item_id}: {what}")

    @staticmethod
    def _tags(item: Any) -> set[str]:
        return {str(tag).strip().casefold() for tag in getattr(item, "tags", None) or ()}

    # -- reads & discovery -----------------------------------------------------

    def read_account_credentials(self, item_id: str, vault_id: str) -> AccountCredentials:
        item = self.get_item(item_id, vault_id)
        username = self._username_value(item)
        email = ""
        for f in self._fields(item):
            if str(getattr(f, "title", "") or "").lower() == "email" or _field_type_name(f) == "EMAIL":
                val = str(getattr(f, "value", "") or "")
                if val:
                    email = val
                    break
        if not email and "@" in username:
            email = username
        password = self._password_value(item)
        staged = self._custom_value(item, STAGED_FIELD_LABEL) or None
        staged_totp = self._custom_value(item, STAGED_TOTP_FIELD_LABEL) or None
        has_totp, has_passkey, totp_uri = self._detect_mfa_flags(item)
        tags = self._tags(item)
        return AccountCredentials(
            urls=tuple(self._extract_urls(item)),
            already_rotated=bool(self._custom_value(item, ROTATED_AT_FIELD_LABEL)),
            item_id=item_id,
            vault_id=vault_id,
            username=username,
            email=email,
            current_password=password,
            staged_new_password=staged,
            existing_totp_uri=totp_uri or ("otp-field-present" if has_totp else None),
            has_passkey=has_passkey or "rotato/passkey" in tags,
            external_mfa="rotato/mfa" in tags,
            confirmed_unprotected=evidence(tags, has_totp, has_passkey) == "unprotected",
            item_version=getattr(item, "version", None),
            staged_totp_uri=staged_totp,
        )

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
        """Scan 1Password Login items strictly in memory via SDK and return a secret-free target manifest.

        With ``breach_check``, distinct password SHA-1 digests (held in memory for this call only) are passed
        to the checker, and logins whose digest it returns gain the ``vulnerable`` finding.
        """
        all_vaults = self.list_vaults()
        if vaults:
            wanted = {v.strip().lower() for v in vaults if v.strip()}
            selected_vaults = [v for v in all_vaults if v.vault_id.lower() in wanted or v.name.lower() in wanted]
            if not wanted or wanted - {s.lower() for v in selected_vaults for s in (v.vault_id, v.name)}:
                raise OnePasswordError("Requested vault not found. Check the vault name or ID.")
        else:
            selected_vaults = all_vaults

        vault_overviews: list[tuple[VaultRecord, list[str]]] = []
        total = 0
        for vault in selected_vaults:
            overviews = self.list_login_overviews(vault.vault_id)
            ids = [str(getattr(ov, "id", "")) for ov in overviews if getattr(ov, "id", "")]
            if ids:
                vault_overviews.append((vault, ids))
                total += len(ids)

        salt = secrets.token_bytes(32)
        parsed_items: list[dict[str, Any]] = []
        hash_to_domains: dict[str, set[str]] = defaultdict(set)
        use_single_get = "get_item" in self.__dict__ and "get_items_batch" not in self.__dict__

        fetched: list[tuple[VaultRecord, Any]] = []
        done = 0
        step = max(batch_size, 1)
        for vault, item_ids in vault_overviews:
            if use_single_get:
                for iid in item_ids:
                    fetched.append((vault, self.get_item(iid, vault.vault_id)))
                    done += 1
                    if progress_cb:
                        progress_cb(done, total)
            else:
                for start in range(0, len(item_ids), step):
                    chunk = item_ids[start : start + step]
                    batch = self.get_items_batch(vault.vault_id, chunk)
                    if Counter(str(getattr(i, "id", "")) for i in batch) != Counter(chunk):
                        raise OnePasswordError("Incomplete Login batch. Discovery stopped before publishing results.")
                    for full_item in batch:
                        fetched.append((vault, full_item))
                    done += len(chunk)
                    if progress_cb:
                        progress_cb(done, total)
                    else:
                        print(f"    scanned {done}/{total} login items...", file=sys.stderr, flush=True)

        for vault, full_item in fetched:
            item_id = str(getattr(full_item, "id", ""))
            if getattr(full_item, "vault_id", vault.vault_id) != vault.vault_id:
                raise OnePasswordError("Unexpected vault in Login batch.")
            urls = self._extract_urls(full_item)
            username = self._username_value(full_item)
            email = username if "@" in username else ""
            password = self._password_value(full_item)
            has_totp, has_passkey, _ = self._detect_mfa_flags(full_item)
            tags = self._tags(full_item)

            scrub_box = SecretBox()
            if username:
                scrub_box.add_sensitive(username, ignore_case=True)
            if email:
                scrub_box.add_sensitive(email, ignore_case=True)
            if password:
                scrub_box.add_sensitive(password)

            raw_title = str(getattr(full_item, "title", ""))
            safe_title = scrub_box.scrub_text(raw_title)
            safe_urls: list[str] = []
            for u in urls:
                cleaned = u.split("?", 1)[0].split("#", 1)[0]
                if "://" in cleaned:
                    scheme, rest = cleaned.split("://", 1)
                    host_part, sep, path_part = rest.partition("/")
                    if "@" in host_part:
                        host_part = host_part.rsplit("@", 1)[-1]
                    safe_path = scrub_box.scrub_text(path_part)
                    cleaned = f"{scheme}://{host_part}{sep}{safe_path}"
                safe_urls.append(cleaned)
            safe_urls_tuple = tuple(safe_urls)

            primary_url = safe_urls_tuple[0] if safe_urls_tuple else ""
            scope_decision = evaluate_url_scope(primary_url, extra_denied_domains=extra_denied_domains)

            pw_cluster = ""
            pw_sha1 = ""
            if password:
                pw_cluster = hashlib.blake2b(password.encode("utf-8"), key=salt, digest_size=12).hexdigest()
                if scope_decision.registrable_domain:
                    hash_to_domains[pw_cluster].add(scope_decision.registrable_domain)
                if breach_check is not None:
                    # Pwned Passwords is keyed by SHA-1. Only a 5-character prefix of it leaves this process.
                    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
                    pw_sha1 = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()

            parsed_items.append(
                {
                    "item_id": item_id,
                    "vault_id": vault.vault_id,
                    "vault_name": vault.name,
                    "title": safe_title,
                    "urls": safe_urls_tuple,
                    "primary_url": primary_url,
                    "scope": scope_decision,
                    "protection": evidence(tags, has_totp, has_passkey),
                    "findings": tuple(f for f in FINDINGS if f"watchtower/{f}" in tags),
                    "staged": any(
                        self._custom_value(full_item, label) for label in (STAGED_FIELD_LABEL, STAGED_TOTP_FIELD_LABEL)
                    ),
                    "rotated": bool(self._custom_value(full_item, ROTATED_AT_FIELD_LABEL)),
                    "has_password": bool(password),
                    "short_password": 0 < len(password) < 12,
                    "item_version": getattr(full_item, "version", None),
                    "pw_cluster": pw_cluster,
                    "pw_sha1": pw_sha1,
                }
            )

        if breach_check is not None:
            breached = breach_check({e["pw_sha1"] for e in parsed_items if e["pw_sha1"]})
            for entry in parsed_items:
                if entry["pw_sha1"] in breached and "vulnerable" not in entry["findings"]:
                    entry["findings"] = ("vulnerable", *entry["findings"])
                entry["pw_sha1"] = ""

        reused_across_hosts = 0
        skipped_out_of_scope = 0
        skipped_has_mfa = 0
        targets: list[AccountTarget] = []
        audit: list[AuditLogin] = []
        frequencies = Counter(e["pw_cluster"] for e in parsed_items if e["pw_cluster"])
        groups = {c: n for n, c in enumerate((c for c, size in frequencies.items() if size > 1), 1)}
        site_counts = Counter((e["pw_cluster"], e["scope"].registrable_domain) for e in parsed_items if e["pw_cluster"])

        for entry in parsed_items:
            cluster = entry["pw_cluster"]
            audit.append(
                AuditLogin(
                    vault_id=entry["vault_id"],
                    item_id=entry["item_id"],
                    protection=entry["protection"],
                    findings=entry["findings"]
                    + (("unsecured",) if entry["primary_url"].lower().startswith("http://") else ()),
                    staged=entry["staged"],
                    rotated=entry["rotated"],
                    has_password=entry["has_password"],
                    short_password=entry["short_password"],
                    item_version=entry["item_version"],
                    registrable_domain=entry["scope"].registrable_domain,
                    title=entry["title"],
                    host=entry["scope"].host,
                    in_scope=entry["scope"].allowed,
                    reuse_count=frequencies[cluster],
                    reuse_group=groups.get(cluster),
                    possible_duplicate=site_counts[cluster, entry["scope"].registrable_domain] > 1,
                )
            )
            host_count = len(hash_to_domains.get(cluster, set())) if cluster else 0
            is_reused = host_count >= 2
            if is_reused:
                reused_across_hosts += 1
            elif not include_all_in_scope:
                continue

            scope = entry["scope"]
            if not scope.allowed:
                skipped_out_of_scope += 1
                continue
            if not entry["has_password"]:
                skipped_out_of_scope += 1
                continue
            if entry["protection"] in {"mfa", "passkey"}:
                skipped_has_mfa += 1
                continue

            targets.append(
                AccountTarget(
                    item_id=entry["item_id"],
                    vault_id=entry["vault_id"],
                    vault_name=entry["vault_name"],
                    title=entry["title"],
                    primary_url=entry["primary_url"],
                    primary_host=scope.host,
                    registrable_domain=scope.registrable_domain,
                    urls=entry["urls"],
                    has_totp=False,
                    has_passkey=False,
                    reuse_cluster_id=cluster,
                    reuse_host_count=host_count,
                )
            )

        targets.sort(
            key=lambda t: (0 if t.reuse_host_count >= 2 else 1, -t.reuse_host_count, t.registrable_domain, t.item_id)
        )
        return DiscoverySummary(
            total_logins_scanned=len(parsed_items),
            reused_across_hosts_count=reused_across_hosts,
            skipped_out_of_scope=skipped_out_of_scope,
            skipped_has_mfa=skipped_has_mfa,
            targets=tuple(targets),
            audit=tuple(audit),
        )

    # -- write-ahead mutations (100% in-memory via items.get / items.put) ------

    def stage_new_password(self, item_id: str, vault_id: str, new_password: str) -> None:
        """Write-ahead stage: store the new password beside the primary one, which is left untouched."""
        if self.dry_run:
            return
        item = self.get_item(item_id, vault_id)
        self._primary_password_field(item)
        existing = self._custom_value(item, STAGED_FIELD_LABEL)
        if existing and not self._same(existing, new_password):
            raise OnePasswordError(f"item {item_id} already holds a different staged password")
        self._set_custom(item, label=STAGED_FIELD_LABEL, value=new_password, field_type="Concealed")
        self._set_custom(
            item,
            label=STAGED_AT_FIELD_LABEL,
            value=datetime.now(timezone.utc).isoformat(),
            field_type="Text",
        )
        self.put_item(item)
        readback = self.get_item(item_id, vault_id)
        self._require(self._same(self._custom_value(readback, STAGED_FIELD_LABEL), new_password), item_id, "staged")

    def promote_staged_password(self, item_id: str, vault_id: str, verified_new_password: str) -> None:
        """Make the proven password primary. The replaced one is kept; the staged copy is removed last."""
        if self.dry_run:
            return
        item = self.get_item(item_id, vault_id)
        staged = self._custom_value(item, STAGED_FIELD_LABEL)
        if not self._same(staged, verified_new_password):
            raise OnePasswordError(f"item {item_id}: the staged password is not the one that was proven")
        primary = self._primary_password_field(item)
        previous = str(getattr(primary, "value", "") or "")
        primary.value = verified_new_password
        if previous and not self._same(previous, verified_new_password):
            self._set_custom(item, label=PREVIOUS_FIELD_LABEL, value=previous, field_type="Concealed")
        self._set_custom(
            item,
            label=ROTATED_AT_FIELD_LABEL,
            value=datetime.now(timezone.utc).isoformat(),
            field_type="Text",
        )
        # Step 1 keeps the staged copy so a failed write cannot strand the new password.
        self.put_item(item)
        readback = self.get_item(item_id, vault_id)
        now_primary = str(getattr(self._primary_password_field(readback), "value", "") or "")
        self._require(self._same(now_primary, verified_new_password), item_id, "primary password")
        if previous and not self._same(previous, verified_new_password):
            self._require(self._same(self._custom_value(readback, PREVIOUS_FIELD_LABEL), previous), item_id, "previous")
        # Step 2: re-check CAS on readback so cleanup never deletes a concurrent writer's staged password.
        readback_staged = self._custom_value(readback, STAGED_FIELD_LABEL)
        if readback_staged and not self._same(readback_staged, verified_new_password):
            raise OnePasswordError(
                f"item {item_id}: staged password changed concurrently during promotion; leaving staged field intact"
            )
        self._remove_custom(readback, STAGED_FIELD_LABEL)
        self._remove_custom(readback, STAGED_AT_FIELD_LABEL)
        self.put_item(readback)
        final = self.get_item(item_id, vault_id)
        self._require(not self._custom_value(final, STAGED_FIELD_LABEL), item_id, "staged copy removal")

    def clear_staged_password(self, item_id: str, vault_id: str, expected: str | None = None) -> None:
        """The old password was proven to still work: retire the staged one to an archive field, never delete."""
        if self.dry_run:
            return
        item = self.get_item(item_id, vault_id)
        staged = self._custom_value(item, STAGED_FIELD_LABEL)
        if not staged:
            return
        if expected is not None and not self._same(staged, expected):
            raise OnePasswordError(f"item {item_id}: the staged password changed while it was being checked")
        self._set_custom(item, label=UNUSED_FIELD_LABEL, value=staged, field_type="Concealed")
        self._remove_custom(item, STAGED_FIELD_LABEL)
        self._remove_custom(item, STAGED_AT_FIELD_LABEL)
        self.put_item(item)
        readback = self.get_item(item_id, vault_id)
        self._require(not self._custom_value(readback, STAGED_FIELD_LABEL), item_id, "staged copy removal")
        self._require(self._same(self._custom_value(readback, UNUSED_FIELD_LABEL), staged), item_id, "archived copy")

    def stage_totp(
        self,
        item_id: str,
        vault_id: str,
        otpauth_uri: str,
        recovery_codes: tuple[str, ...] = (),
    ) -> None:
        """Write-ahead: store the setup key in a custom Concealed field before any code is submitted."""
        if self.dry_run:
            return
        item = self.get_item(item_id, vault_id)
        existing = self._custom_value(item, STAGED_TOTP_FIELD_LABEL)
        if existing and not self._same(existing, otpauth_uri):
            raise OnePasswordError(f"item {item_id} already holds a different staged TOTP key")
        self._set_custom(item, label=STAGED_TOTP_FIELD_LABEL, value=otpauth_uri, field_type="Concealed")
        expected_codes = "\n".join(recovery_codes) if recovery_codes else ""
        if recovery_codes:
            self._set_custom(
                item,
                label=RECOVERY_CODES_FIELD_LABEL,
                value=expected_codes,
                field_type="Concealed",
            )
        self.put_item(item)
        readback = self.get_item(item_id, vault_id)
        self._require(self._same(self._custom_value(readback, STAGED_TOTP_FIELD_LABEL), otpauth_uri), item_id, "totp")
        if recovery_codes:
            self._require(
                self._same(self._custom_value(readback, RECOVERY_CODES_FIELD_LABEL), expected_codes),
                item_id,
                "totp recovery codes",
            )

    def promote_staged_totp(self, item_id: str, vault_id: str, otpauth_uri: str) -> None:
        """The site challenged for a code and accepted ours: promote the key to a real TOTP field."""
        if self.dry_run:
            return
        secret = (re.search(r"[?&]secret=([A-Za-z2-7]+)", otpauth_uri) or [None, ""])[1].upper()
        item = self.get_item(item_id, vault_id)
        staged = self._custom_value(item, STAGED_TOTP_FIELD_LABEL)
        if not self._same(staged, otpauth_uri):
            raise OnePasswordError(f"item {item_id}: the staged TOTP key is not the one that was proven")
        otp_fields = [f for f in self._fields(item) if _field_type_name(f) == "TOTP"]
        if len(otp_fields) > 1:
            raise OnePasswordError(f"item {item_id} has {len(otp_fields)} one-time-password fields")
        if otp_fields:
            otp_fields[0].value = otpauth_uri
        else:
            fields = list(self._fields(item))
            existing_ids = {str(getattr(f, "id", "") or "") for f in fields}
            otp_id = "uplift_totp" if "uplift_totp" not in existing_ids else f"uplift_totp_{secrets.token_hex(4)}"
            fields.append(
                _make_field(item, field_id=otp_id, title="one-time password", field_type="Totp", value=otpauth_uri)
            )
            item.fields = fields
        # Step 1: keep staged key until the real TOTP field is confirmed.
        self.put_item(item)
        readback = self.get_item(item_id, vault_id)
        stored = [
            str(getattr(f, "value", "") or "").upper() for f in self._fields(readback) if _field_type_name(f) == "TOTP"
        ]
        self._require(bool(secret) and any(secret in val for val in stored), item_id, "one-time password")
        # Step 2: re-check CAS on readback so cleanup never deletes a concurrent writer's staged TOTP key.
        readback_staged_totp = self._custom_value(readback, STAGED_TOTP_FIELD_LABEL)
        if readback_staged_totp and not self._same(readback_staged_totp, otpauth_uri):
            raise OnePasswordError(
                f"item {item_id}: staged TOTP key changed concurrently during promotion; leaving staged field intact"
            )
        self._remove_custom(readback, STAGED_TOTP_FIELD_LABEL)
        self.put_item(readback)
        final = self.get_item(item_id, vault_id)
        self._require(not self._custom_value(final, STAGED_TOTP_FIELD_LABEL), item_id, "staged TOTP removal")


__all__ = [
    "ACCOUNT_CONFIG_PATH",
    "DesktopAuthError",
    "DiscoverySummary",
    "MIN_PASSWORD_LENGTH",
    "NoAccountError",
    "OnePasswordAdapter",
    "OnePasswordError",
    "PREVIOUS_FIELD_LABEL",
    "RECOVERY_CODES_FIELD_LABEL",
    "ROTATED_AT_FIELD_LABEL",
    "SAFE_SYMBOLS",
    "STAGED_AT_FIELD_LABEL",
    "STAGED_FIELD_LABEL",
    "STAGED_TOTP_FIELD_LABEL",
    "SdkMissingError",
    "UNUSED_FIELD_LABEL",
    "VaultRecord",
    "generate_strong_password",
    "resolve_desktop_account",
]
