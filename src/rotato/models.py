"""Typed models, state enums, action schemas, and run policies for credential uplift."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

# Bumped whenever the engine changes enough that an account which failed or was skipped under the
# previous engine deserves one fresh attempt. Rows record the version that last touched them.
ENGINE_VERSION = 2


class AccountState(StrEnum):
    PENDING = "PENDING"
    IN_PROGRESS = "IN_PROGRESS"
    STAGED = "STAGED"
    VERIFYING = "VERIFYING"
    COMPLETED_PASSWORD_ROTATED = "COMPLETED_PASSWORD_ROTATED"
    COMPLETED_TOTP_AND_PASSWORD = "COMPLETED_TOTP_AND_PASSWORD"
    COMPLETED_TOTP_ONLY = "COMPLETED_TOTP_ONLY"
    DOMAIN_UPDATED = "DOMAIN_UPDATED"
    SKIPPED_OUT_OF_SCOPE = "SKIPPED_OUT_OF_SCOPE"
    SKIPPED_HAS_MFA = "SKIPPED_HAS_MFA"
    SKIPPED_MFA_CHALLENGE = "SKIPPED_MFA_CHALLENGE"
    SKIPPED_CAPTCHA = "SKIPPED_CAPTCHA"
    SKIPPED_UNSUPPORTED_AUTH = "SKIPPED_UNSUPPORTED_AUTH"
    SKIPPED_UNREACHABLE = "SKIPPED_UNREACHABLE"
    SKIPPED_OFF_DOMAIN = "SKIPPED_OFF_DOMAIN"
    SKIPPED_LOGIN_NOT_FOUND = "SKIPPED_LOGIN_NOT_FOUND"
    SKIPPED_LOGIN_REJECTED = "SKIPPED_LOGIN_REJECTED"
    SKIPPED_LOCKED_OUT = "SKIPPED_LOCKED_OUT"
    FAILED_NO_CHANGE = "FAILED_NO_CHANGE"
    FAILED_TRANSIENT = "FAILED_TRANSIENT"
    STAGED_UNVERIFIED = "STAGED_UNVERIFIED"
    NEEDS_HUMAN_RECOVERY = "NEEDS_HUMAN_RECOVERY"

    @property
    def category(self) -> str:
        """Operator-facing bucket: completed, skipped, manual, retry, attention or pending."""
        if self.value.startswith("COMPLETED_"):
            return "completed"
        if self is AccountState.DOMAIN_UPDATED:
            return "updated"
        if self.value.startswith("SKIPPED_"):
            return "skipped"
        if self is AccountState.FAILED_NO_CHANGE:
            return "manual"
        if self is AccountState.FAILED_TRANSIENT:
            return "retry"
        if self in {
            AccountState.NEEDS_HUMAN_RECOVERY,
            AccountState.STAGED_UNVERIFIED,
            AccountState.STAGED,
            AccountState.VERIFYING,
        }:
            return "attention"
        return "pending"

    @property
    def is_terminal(self) -> bool:
        """A terminal row is never picked up again by the same engine version."""
        return (
            self.category in {"completed", "updated", "skipped", "manual"} or self is AccountState.NEEDS_HUMAN_RECOVERY
        )


class FailureClass(StrEnum):
    """Why an account did not complete. Only SYSTEMIC and SAFETY can stop a batch."""

    NONE = "NONE"
    SITE = "SITE"
    SYSTEMIC = "SYSTEMIC"
    SAFETY = "SAFETY"


class Phase(StrEnum):
    LOGIN = "LOGIN"
    NAVIGATE_SECURITY = "NAVIGATE_SECURITY"
    ENROLL_TOTP = "ENROLL_TOTP"
    CHANGE_PASSWORD = "CHANGE_PASSWORD"
    VERIFY_LOGIN = "VERIFY_LOGIN"


class SecretHandle(StrEnum):
    USERNAME = "USERNAME"
    EMAIL = "EMAIL"
    CURRENT_PASSWORD = "CURRENT_PASSWORD"
    NEW_PASSWORD = "NEW_PASSWORD"
    TOTP_CODE = "TOTP_CODE"


PASSWORD_HANDLES = frozenset({SecretHandle.CURRENT_PASSWORD, SecretHandle.NEW_PASSWORD})
IDENTITY_HANDLES = frozenset({SecretHandle.USERNAME, SecretHandle.EMAIL})


class ActionType(StrEnum):
    CLICK = "click"
    FILL_TEXT = "fill_text"
    FILL_SECRET = "fill_secret"
    SELECT_OPTION = "select_option"
    PRESS_KEY = "press_key"
    WAIT = "wait"
    EXTRACT_TOTP = "extract_totp"
    PHASE_DONE = "phase_done"
    SKIP = "skip"
    FAIL = "fail"


@dataclass(frozen=True)
class AgentAction:
    """Validated action emitted by the planner model."""

    action: ActionType
    ref: str | None = None
    value: str | None = None
    secret_handle: SecretHandle | None = None
    reason: str = ""
    skip_code: str | None = None
    passkey_available: bool = False
    totp_available: bool = False

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> AgentAction:
        if not isinstance(raw, dict):
            raise ValueError("Agent action must be a JSON object")
        action_raw = raw.get("action")
        if not isinstance(action_raw, str):
            raise ValueError("Agent action missing string 'action' field")
        try:
            action = ActionType(action_raw)
        except ValueError as exc:
            raise ValueError(f"Unsupported action type: {action_raw!r}") from exc

        ref = raw.get("ref")
        if ref is not None and not isinstance(ref, str):
            raise ValueError("'ref' must be a string when provided")

        value = raw.get("value")
        if value is not None and not isinstance(value, str):
            raise ValueError("'value' must be a string when provided")

        secret_handle: SecretHandle | None = None
        if action == ActionType.FILL_SECRET:
            handle_raw = raw.get("secret_handle")
            if not isinstance(handle_raw, str):
                raise ValueError("fill_secret requires 'secret_handle'")
            try:
                secret_handle = SecretHandle(handle_raw)
            except ValueError as exc:
                raise ValueError(f"Unsupported secret_handle: {handle_raw!r}") from exc
            if not ref:
                raise ValueError("fill_secret requires 'ref'")
        elif action in {ActionType.CLICK, ActionType.FILL_TEXT, ActionType.SELECT_OPTION}:
            if not ref:
                raise ValueError(f"{action.value} requires 'ref'")
            if action in {ActionType.FILL_TEXT, ActionType.SELECT_OPTION} and value is None:
                raise ValueError(f"{action.value} requires 'value'")
        elif action == ActionType.PRESS_KEY and not value:
            raise ValueError("press_key requires 'value'")

        reason = str(raw.get("reason", ""))[:300]
        skip_code = raw.get("skip_code")
        if skip_code is not None:
            skip_code = str(skip_code)

        return cls(
            action=action,
            ref=ref,
            value=value,
            secret_handle=secret_handle,
            reason=reason,
            skip_code=skip_code,
            passkey_available=bool(raw.get("passkey_available", False)),
            totp_available=bool(raw.get("totp_available", False)),
        )


@dataclass(frozen=True)
class AccountTarget:
    """Secret-free manifest entry for one vault login item."""

    item_id: str
    vault_id: str
    vault_name: str
    title: str
    primary_url: str
    primary_host: str
    registrable_domain: str
    urls: tuple[str, ...] = ()
    has_totp: bool = False
    has_passkey: bool = False
    reuse_cluster_id: str = ""
    reuse_host_count: int = 0
    require_unprotected_tag: bool = False
    review_protection: bool = False
    audit_version: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "vault_id": self.vault_id,
            "vault_name": self.vault_name,
            "title": self.title,
            "primary_url": self.primary_url,
            "primary_host": self.primary_host,
            "registrable_domain": self.registrable_domain,
            "urls": list(self.urls),
            "has_totp": self.has_totp,
            "has_passkey": self.has_passkey,
            "reuse_cluster_id": self.reuse_cluster_id,
            "reuse_host_count": self.reuse_host_count,
            "require_unprotected_tag": self.require_unprotected_tag,
            "review_protection": self.review_protection,
            "audit_version": self.audit_version,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AccountTarget:
        return cls(
            item_id=str(data["item_id"]),
            vault_id=str(data["vault_id"]),
            vault_name=str(data.get("vault_name", "")),
            title=str(data.get("title", "")),
            primary_url=str(data["primary_url"]),
            primary_host=str(data["primary_host"]),
            registrable_domain=str(data["registrable_domain"]),
            urls=tuple(str(u) for u in data.get("urls", [])),
            has_totp=bool(data.get("has_totp", False)),
            has_passkey=bool(data.get("has_passkey", False)),
            reuse_cluster_id=str(data.get("reuse_cluster_id", "")),
            reuse_host_count=int(data.get("reuse_host_count", 0)),
            require_unprotected_tag=bool(data.get("require_unprotected_tag", False)),
            review_protection=bool(data.get("review_protection", False)),
            audit_version=data.get("audit_version"),
        )


@dataclass(frozen=True)
class AccountCredentials:
    """In-memory credentials fetched from the vault for a single account."""

    item_id: str
    vault_id: str
    username: str
    email: str
    current_password: str
    staged_new_password: str | None = None
    existing_totp_uri: str | None = None
    has_passkey: bool = False
    staged_totp_uri: str | None = None
    urls: tuple[str, ...] | None = None  # live item URLs (None only for test doubles that omit them)
    already_rotated: bool = False  # the vault carries this harness's own "rotated" marker
    external_mfa: bool = False
    confirmed_unprotected: bool = False
    item_version: int | None = None


@dataclass(frozen=True)
class PageElement:
    """Compact representation of one visible interactive element."""

    ref: str
    tag: str
    role: str
    input_type: str
    name: str
    label: str
    placeholder: str
    text: str
    href: str = ""
    disabled: bool = False
    kind: str = ""
    form: int = -1
    in_dialog: bool = False
    in_consent: bool = False
    obscured: bool = False
    autocomplete: str = ""
    maxlength: int = 0
    value_len: int = 0
    is_new: bool = False  # appeared after this page was first seen (a menu or dialog the harness opened)
    frame: str = ""  # frame prefix ("" for main frame, "f1", ... for child frames)

    @property
    def descriptor(self) -> str:
        """Lower-cased text a human would use to recognise the element."""
        return " ".join(p for p in (self.label, self.text, self.placeholder, self.name) if p).lower()

    @property
    def signature(self) -> str:
        """Stable identity across snapshots (refs are renumbered every snapshot)."""
        return f"{self.tag}|{self.input_type}|{(self.label or self.text or self.name)[:40].lower()}|{self.href[:60]}"


@dataclass(frozen=True)
class PageSnapshot:
    """Redacted DOM snapshot. Only `to_prompt_dict()` ever reaches a model."""

    url: str
    title: str
    headings: tuple[str, ...]
    alerts: tuple[str, ...]
    elements: tuple[PageElement, ...]
    detected_captcha: str | None = None
    detected_mfa_challenge: str | None = None
    detected_error_page: str | None = None
    detected_totp_uri: str | None = None
    detected_totp_secret: str | None = None
    detected_recovery_codes: tuple[str, ...] = ()
    text_lines: tuple[str, ...] = ()
    has_logout: bool = False
    dialog_open: bool = False
    dialog_text: str = ""
    blocked_navigation: str | None = None
    blocked_navigation_url: str | None = None
    http_status: int | None = None
    invisible_captcha: str | None = None
    page_busy: bool = False

    @property
    def fingerprint(self) -> str:
        """Cheap page identity used to notice that an action changed nothing."""
        basis = "\n".join([self.url, str(self.dialog_open), *(el.signature for el in self.elements)])
        return hashlib.blake2b(basis.encode("utf-8"), digest_size=8).hexdigest()

    def element(self, ref: str | None) -> PageElement | None:
        if not ref:
            return None
        for el in self.elements:
            if el.ref == ref:
                return el
        return None

    def to_prompt_dict(self) -> dict[str, Any]:
        """The only view of a page a model ever gets.

        Besides the per-account scrub applied when the snapshot was built, anything shaped like a code
        (setup keys, recovery codes, long digit runs, otpauth links) is masked here by pattern, so a
        secret the harness has not recognised yet still does not reach a prompt.
        """
        elements: list[dict[str, Any]] = []
        for el in self.elements[:90]:
            item: dict[str, Any] = {"ref": el.ref, "kind": el.kind or el.tag}
            label = mask_codes(el.label or el.text or el.placeholder or el.name)
            if label:
                item["label"] = label[:100]
            if el.input_type and el.tag == "input":
                item["type"] = el.input_type
            if el.tag == "input" and el.value_len:
                item["filled"] = True
            flags = [
                name
                for name, on in (
                    ("in_dialog", el.in_dialog),
                    ("cookie_banner", el.in_consent),
                    ("disabled", el.disabled),
                    ("covered", el.obscured),
                    ("new", el.is_new),
                )
                if on
            ]
            if flags:
                item["flags"] = flags
            elements.append(item)
        notices = [mask_codes(a) for a in self.alerts[:8]]
        headings = [mask_codes(h) for h in self.headings[:10]]
        if self.detected_recovery_codes:
            # Never send page headings/notices verbatim to a model when recovery codes are on screen.
            notices = ["[RECOVERY_CODES_SHOWN]" if _RECOVERY_SURFACE_RE.search(n) else n for n in notices]
        return {
            "url": mask_codes(self.url.split("?", 1)[0]),
            "title": mask_codes(self.title)[:120],
            "headings": headings,
            "notices": notices,
            "dialog_open": self.dialog_open,
            "totp_setup_key_detected": bool(self.detected_totp_uri or self.detected_totp_secret),
            "elements": elements,
        }


_RECOVERY_SURFACE_RE = re.compile(r"\b(recovery|backup|emergency|scratch)\s+codes?\b", re.I)


_CODE_SHAPES: tuple[re.Pattern[str], ...] = (
    re.compile(r"otpauth://\S+", re.I),
    re.compile(r"(?<![A-Za-z0-9])(?:[A-Z2-7]{4}[ \-]?){4,16}(?![A-Za-z0-9])"),  # base32 setup keys
    re.compile(r"(?<![A-Za-z0-9])(?=[A-Za-z0-9\-]*\d)[A-Za-z0-9]{4,8}(?:-[A-Za-z0-9]{4,8}){1,4}(?![A-Za-z0-9])"),
    re.compile(r"(?<!\d)\d(?:[ \-]?\d){5,}(?!\d)"),  # six or more digits, however they are spaced
    re.compile(r"(?<![A-Za-z0-9])(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{10,}(?![A-Za-z0-9])"),
)


def mask_codes(text: str) -> str:
    """Replace anything shaped like a code or key with a placeholder."""
    if not text:
        return text
    for shape in _CODE_SHAPES:
        text = shape.sub("[CODE]", text)
    return text


@dataclass(frozen=True)
class RunPolicy:
    """Deterministic guardrails that no model can override."""

    max_steps_per_phase: int = 12
    account_timeout_s: float = 480.0
    phase_timeout_s: float = 150.0
    max_parse_retries: int = 2
    # Consecutive SYSTEMIC failures (model, vault or browser unavailable) before the batch stops.
    max_consecutive_failures: int = 3
    # Accounts left with a typed-but-unproven password in one run before the batch stops.
    max_unverified_per_run: int = 3
    # Consecutive sites rejecting the stored credentials: a sign the harness is filling forms wrongly.
    max_consecutive_rejections: int = 10
    # Account lockouts observed in one run before the batch stops.
    max_lockouts_per_run: int = 1
    max_attempts_per_account: int = 2
    max_login_nav_clicks: int = 3
    max_nav_hops: int = 6
    login_result_timeout_s: float = 9.0
    busy_wait_cap_s: float = 15.0
    halt_on_needs_human_recovery: bool = True
    enable_totp_enrollment: bool = True
    archive_non_functional: bool = False
    password_length: int = 20
    dry_run: bool = False
    reviewed_item_id: str | None = None
    headless: bool = True
    headed_fallback_on_bot_wall: bool = False
    pause_on_captcha: bool = False
    captcha_wait_s: float = 120.0
    # Local-model CAPTCHA handoff: solve typed text-answer CAPTCHAs with the
    # configured local model instead of blocking rotation. No-op when no
    # solver is wired or the challenge has no typed-answer field.
    solve_captchas_with_llm: bool = True
    captcha_llm_attempts: int = 2
    captcha_llm_wait_s: float = 12.0
    workers: int = 1
    cdp_url: str | None = None
    extra_denied_domains: tuple[str, ...] = field(default_factory=tuple)
    extra_allowed_domains: tuple[str, ...] = field(default_factory=tuple)
