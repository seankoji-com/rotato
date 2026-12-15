"""Deterministic site flows: sign in, reach the change-password form, change it, prove the result.

Code does the work that has a right answer. A model is consulted only to find the way through an
unfamiliar page, and even then it cannot type free text, decide that a login succeeded, or submit a
password more than once.
"""

from __future__ import annotations

import re
import sys
import time
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

from rotato.agent import AgentOutcome, PhaseAgent, Planner, StepRecorder
from rotato.browser import (
    ActionFailed,
    BrowserSession,
    NavigationBlocked,
    SecretFillRefused,
    SiteUnreachable,
)
from rotato.classify import (
    AUTH_ONLY_URL_RE,
    EMAIL_OPTION_RE,
    EMAIL_REQUIRED_RE,
    EXTRA_IDENTIFIER_REQUIRED_RE,
    LOGIN_TEXT_RE,
    MISSING_IDENTIFIER_RE,
    PASSWORDLESS_HINT_RE,
    SECONDARY_EMAIL_RE,
    TERMS_REQUIRED_RE,
    ChangeForm,
    LoginForm,
    captcha_challenge_hint,
    consent_dismiss_candidate,
    detect_signup_redirect,
    extract_password_max_length,
    find_captcha_input,
    find_change_form,
    find_change_result,
    find_login_form,
    find_login_rejection,
    find_login_terms_checkbox,
    find_password_option,
    find_password_policy_notice,
    is_phone_only,
    login_entry_candidates,
    login_rejection_evidence,
    mfa_offer_signals,
    nav_candidates,
    new_lines,
    pick_submit,
)
from rotato.models import AccountTarget, PageElement, PageSnapshot, Phase, RunPolicy, SecretHandle, mask_codes
from rotato.redaction import SecretBox
from rotato.scope import evaluate_url_scope
from rotato.totp import TotpConfig, generate_totp, normalize_base32_secret, parse_otpauth_uri

LOGIN_PATHS = (
    "/login",
    "/signin",
    "/sign-in",
    "/log-in",
    "/account/login",
    "/accounts/login",
    "/auth/login",
    "/users/sign_in",
    "/my-account",
)
SECURITY_PATHS = (
    "/account/security",
    "/account/password",
    "/settings/security",
    "/settings/password",
    "/settings/personal",
    "/settings/account",
    "/settings/profile",
    "/account/change-password",
    "/account/edit",
    "/password/change",
    "/users/edit",
    "/my-account/edit-account/",
    "/account/settings",
    "/account/profile",
    "/profile/security",
    "/profile/password",
    "/user/settings",
    "/settings",
    "/account",
    "/profile",
)
SETTINGS_PAGE_RE = re.compile(r"security|password|account|settings|profile|two-?factor|2fa", re.I)


class AccountTimeout(RuntimeError):
    """The per-account time budget ran out."""


class LoginOutcome(StrEnum):
    ACCEPTED = "ACCEPTED"  # proven: a signed-in page with a new sign-out control
    ACCEPTED_WEAK = "ACCEPTED_WEAK"  # the form went away and nothing complained; not proof
    REJECTED = "REJECTED"  # the site said no
    LOCKOUT = "LOCKOUT"  # the site reported lockout / too many attempts / disabled account
    CAPTCHA = "CAPTCHA"
    MFA = "MFA"
    OFF_DOMAIN = "OFF_DOMAIN"
    UNREACHABLE = "UNREACHABLE"
    NOT_FOUND = "NOT_FOUND"
    UNSUPPORTED = "UNSUPPORTED"
    UNKNOWN = "UNKNOWN"


@dataclass
class SubmissionBudget:
    """Run-wide per-account cap on credential submissions across all sessions (login, reauth, verify)."""

    limit: int = 3
    used: int = 0

    def consume(self, _label: str = "") -> bool:
        if self.used >= self.limit:
            return False
        self.used += 1
        return True


_FAILURE_PRIORITY = {
    LoginOutcome.CAPTCHA: 5,
    LoginOutcome.UNSUPPORTED: 4,
    LoginOutcome.OFF_DOMAIN: 3,
    LoginOutcome.NOT_FOUND: 2,
    LoginOutcome.UNREACHABLE: 1,
}


@dataclass(frozen=True)
class LoginResult:
    outcome: LoginOutcome
    reason: str = ""
    submitted: bool = False
    totp_used: bool = False
    redirect_url: str = ""

    @property
    def accepted(self) -> bool:
        return self.outcome in {LoginOutcome.ACCEPTED, LoginOutcome.ACCEPTED_WEAK}


@dataclass(frozen=True)
class NavResult:
    found: bool
    reason: str = ""
    url: str = ""
    totp_offered: bool = False
    passkey_offered: bool = False
    gate: LoginOutcome | None = None


@dataclass(frozen=True)
class ChangeResult:
    typed: bool  # NEW_PASSWORD may have reached the page, so the account must be reconciled
    submitted: bool
    confirmed: bool = False  # the site itself said the password changed
    reason: str = ""
    probe_url: str = ""
    logged_out: bool = False


@dataclass(frozen=True)
class TotpResult:
    staged: bool
    claimed: bool
    reason: str = ""
    config: TotpConfig | None = None


class SiteFlows:
    """Everything the harness does inside one browser session for one account."""

    def __init__(
        self,
        *,
        session: BrowserSession,
        target: AccountTarget,
        secret_box: SecretBox,
        policy: RunPolicy,
        record: StepRecorder,
        planner: Planner | None = None,
        nav_planner: Planner | None = None,
        deadline: float | None = None,
        submission_budget: SubmissionBudget | None = None,
        captcha_solver: Any | None = None,
    ) -> None:
        self.session = session
        self.target = target
        self.box = secret_box
        self.policy = policy
        self.record = record
        self.planner = planner
        self.nav_planner = nav_planner or planner
        self.captcha_solver = captcha_solver
        self.deadline = deadline
        self.budget = submission_budget or SubmissionBudget(3)
        self.agent = PhaseAgent(session=session, secret_box=secret_box, policy=policy, record=record)
        self.landing_url = ""
        self._loaded_origin = ""
        self._noted_rejections: set[str] = set()
        # One USERNAME->EMAIL retry per login, shared by the identifier step and the password step.
        self._email_retried = False

    # -- shared helpers ----------------------------------------------------------

    def _note_rejection(self, phase: Phase, lines: Iterable[str], notices: Iterable[str]) -> None:
        """Store the line a rejected/locked verdict rests on: such verdicts can archive a vault item."""
        evidence = login_rejection_evidence(lines, notices)
        if not evidence:
            return
        safe = mask_codes(self.box.scrub_text(evidence))[:240]
        if safe in self._noted_rejections:
            return
        self._noted_rejections.add(safe)
        self.record(phase.value, "login_diag", "info", f"rejection_evidence={safe}")

    def _tick(self) -> None:
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise AccountTimeout("account_time_budget_exhausted")

    def _look(self, settle_ms: int = 6000) -> PageSnapshot:
        self._tick()
        self.session.settle(settle_ms)
        return self.session.snapshot(self.box)

    def _goto(self, url: str) -> int | LoginResult:
        """Load a URL; return its HTTP status (0 when unknown) or why it could not be loaded."""
        self._tick()
        try:
            status = self.session.goto(url)
        except NavigationBlocked as exc:
            return LoginResult(
                LoginOutcome.OFF_DOMAIN,
                self.box.scrub_text(str(exc))[:160],
                redirect_url=exc.url,
            )
        except SiteUnreachable as exc:
            detail = str(exc)[:80]
            if "ERR_HTTP2_PROTOCOL_ERROR" in detail:
                return LoginResult(LoginOutcome.CAPTCHA, "waf_http2_blocked")
            return LoginResult(LoginOutcome.UNREACHABLE, detail)
        parts = urlsplit(url)
        self._loaded_origin = f"{parts.scheme}://{parts.netloc}"
        return int(status or 0)

    def _gate(self, snapshot: PageSnapshot) -> LoginResult | None:
        """Conditions no amount of clicking should try to get past."""
        if snapshot.blocked_navigation:
            return LoginResult(
                LoginOutcome.OFF_DOMAIN,
                f"redirected_off_domain:{snapshot.blocked_navigation}",
                redirect_url=snapshot.blocked_navigation_url or "",
            )
        if snapshot.detected_error_page:
            return LoginResult(LoginOutcome.UNREACHABLE, f"browser_error_page:{snapshot.detected_error_page}")
        if snapshot.detected_captcha:
            answered = find_captcha_input(snapshot)
            if answered is not None and answered.value_len > 0:
                # An embedded typed-answer CAPTCHA already filled by the model: the site
                # validates it when the form is submitted, so do not gate again.
                return None
            return LoginResult(LoginOutcome.CAPTCHA, f"captcha:{snapshot.detected_captcha}")
        if snapshot.http_status in {403, 429} and len(snapshot.elements) <= 5 and find_login_form(snapshot) is None:
            return LoginResult(LoginOutcome.CAPTCHA, f"blocked_http_{snapshot.http_status}")
        if (
            snapshot.http_status in {502, 503, 504, 520, 521, 522, 523, 524, 525, 526}
            and len(snapshot.elements) <= 5
            and find_login_form(snapshot) is None
        ):
            return LoginResult(LoginOutcome.UNREACHABLE, f"http_{snapshot.http_status}")
        return None

    def _can_pause_for_captcha(self) -> bool:
        return bool(self.policy.pause_on_captcha) and not bool(getattr(self.session, "is_headless", True))

    def _can_solve_captcha_with_llm(self) -> bool:
        """True when the local-model CAPTCHA handoff can run on this session."""
        if not self.policy.solve_captchas_with_llm or self.captcha_solver is None:
            return False
        return callable(getattr(self.session, "screenshot_captcha", None)) and callable(
            getattr(self.session, "fill_text", None)
        )

    def _try_llm_captcha_solve(self, phase: Phase, snapshot: PageSnapshot, *, reason: str) -> PageSnapshot | None:
        """Answer a typed text CAPTCHA with the local model; bounded attempts.

        Returns the refreshed snapshot when the challenge clears, else None so
        the caller can fall back to the human pause or skip the account.
        Only typed-answer challenges qualify; checkbox-only widgets have no
        input field and return None immediately.
        """
        attempts = max(1, int(self.policy.captcha_llm_attempts or 1))
        for attempt in range(1, attempts + 1):
            image: bytes | None = None
            shot = getattr(self.session, "screenshot_captcha", None)
            if callable(shot):
                try:
                    image = shot()
                except Exception:  # noqa: BLE001 - screenshot is best-effort
                    image = None
            hint = captcha_challenge_hint(snapshot)
            if not image and not hint:
                self.record(phase.value, "captcha_llm", "no_widget", f"attempt={attempt} {reason}"[:200])
                return None
            target = find_captcha_input(snapshot)
            if target is None:
                # Checkbox/anchor widgets (reCAPTCHA, Turnstile) need a human.
                self.record(phase.value, "captcha_llm", "no_input", f"attempt={attempt} {reason}"[:200])
                return None
            try:
                answer = self.captcha_solver.solve(image, hint=hint, kind=snapshot.detected_captcha or "")
            except Exception as exc:  # noqa: BLE001 - solver failures are non-fatal
                self.record(
                    phase.value, "captcha_llm", "solver_error", f"attempt={attempt} {type(exc).__name__}: {exc}"[:200]
                )
                return None
            if not answer:
                self.record(phase.value, "captcha_llm", "no_answer", f"attempt={attempt} {reason}"[:200])
                return None
            try:
                self.session.fill_text(target.ref, answer)
            except Exception as exc:  # noqa: BLE001
                self.record(
                    phase.value, "captcha_llm", "fill_error", f"attempt={attempt} {type(exc).__name__}: {exc}"[:200]
                )
                return None
            self.record(phase.value, "captcha_llm", "answered", f"attempt={attempt} len={len(answer)}")
            form = find_login_form(snapshot)
            anchor = (form.identifier or form.password) if form is not None else None
            shares_password_form = target.form >= 0 and any(
                el.kind == "password" and not el.disabled and el.form == target.form for el in snapshot.elements
            )
            embedded = (
                anchor is not None and target.form >= 0 and anchor.form >= 0 and target.form == anchor.form
            ) or shares_password_form
            if embedded:
                # The CAPTCHA field lives inside the login form and is validated on submit.
                # Leave it filled and let the normal form flow continue; do not submit early.
                self.record(phase.value, "captcha_llm", "answered_embedded", f"attempt={attempt}")
                try:
                    return self.session.snapshot(self.box)
                except Exception:  # noqa: BLE001
                    return None
            # Standalone challenge page: submit and watch for the challenge to clear.
            try:
                self.session.press_key("Enter", target.ref)
            except Exception:  # noqa: BLE001 - some forms auto-submit on input; the wait loop below decides
                pass
            cleared = self._wait_for_captcha_clear(phase, snapshot)
            if cleared is not None:
                return cleared
            # Retry with a fresh snapshot (the site may serve a new challenge).
            try:
                snapshot = self.session.snapshot(self.box)
            except Exception:  # noqa: BLE001
                return None
        return None

    def _wait_for_captcha_clear(self, phase: Phase, before: PageSnapshot) -> PageSnapshot | None:
        """Poll until a solved CAPTCHA clears; extend the account deadline by the wait."""
        wait_s = max(4.0, float(self.policy.captcha_llm_wait_s or 12.0))
        started = time.monotonic()
        end = started + wait_s
        try:
            while time.monotonic() < end:
                self.session.wait(800)
                try:
                    snap = self.session.snapshot(self.box)
                except Exception:  # noqa: BLE001
                    continue
                if snap.blocked_navigation or snap.detected_error_page:
                    return snap
                if snap.detected_captcha is None:
                    self.record(phase.value, "captcha_llm", "cleared", f"waited={int(time.monotonic() - started)}s")
                    return snap
            self.record(phase.value, "captcha_llm", "timeout", f"waited={int(wait_s)}s")
        finally:
            if self.deadline is not None:
                self.deadline += time.monotonic() - started
        return None

    def _resolve_captcha(
        self,
        phase: Phase,
        snapshot: PageSnapshot,
        *,
        reason: str,
        after_submit: bool = False,
    ) -> PageSnapshot | None:
        """Local-model solve first, then the passive human pause as fallback."""
        if self._can_solve_captcha_with_llm():
            cleared = self._try_llm_captcha_solve(phase, snapshot, reason=reason)
            if cleared is not None:
                return cleared
        return self._wait_for_human_captcha_solve(phase, snapshot, reason=reason, after_submit=after_submit)

    def _wait_for_human_captcha_solve(
        self,
        phase: Phase,
        snapshot: PageSnapshot,
        *,
        reason: str,
        after_submit: bool = False,
    ) -> PageSnapshot | None:
        """Passively pause for the user to solve a CAPTCHA directly in the visible browser window.

        Never clicks, types into, or touches any CAPTCHA widget. Returns the refreshed snapshot once
        the challenge clears, or None if the wait times out.
        """
        if not self._can_pause_for_captcha():
            return None
        # Do not stall on static non-interactive HTTP 403/429 walls or hidden/invisible CAPTCHA tokens
        # that have no visible challenge widget for the user to solve.
        if snapshot.detected_captcha is None:
            return None
        wait_s = max(5.0, float(self.policy.captcha_wait_s or 120.0))
        bring = getattr(self.session, "bring_to_front", None)
        if callable(bring):
            bring()
        bell = "\a" if sys.stderr.isatty() else ""
        print(
            f"{bell}    [ACTION NEEDED] {self.target.registrable_domain}: Solve the CAPTCHA in Chrome "
            f"({reason}; waiting up to {int(wait_s)}s)...",
            file=sys.stderr,
            flush=True,
        )
        self.record(phase.value, "captcha_pause", "waiting", reason)
        started = time.monotonic()
        end = started + wait_s
        before_url = snapshot.url
        try:
            while time.monotonic() < end:
                self.session.wait(1500)
                try:
                    snap = self.session.snapshot(self.box)
                except Exception:  # noqa: BLE001
                    continue
                if snap.blocked_navigation or snap.detected_error_page:
                    return snap
                still_blocked_http = (
                    snap.http_status in {403, 429} and len(snap.elements) <= 5 and find_login_form(snap) is None
                )
                still_invisible = bool(
                    after_submit
                    and snap.http_status in {400, 403}
                    and snap.invisible_captcha
                    and snap.url == before_url
                )
                if snap.detected_captcha is None and not still_blocked_http and not still_invisible:
                    elapsed = time.monotonic() - started
                    print(
                        f"    [RESUMING] {self.target.registrable_domain}: CAPTCHA cleared after {int(elapsed)}s.",
                        file=sys.stderr,
                        flush=True,
                    )
                    self.record(phase.value, "captcha_pause", "cleared", f"waited={int(elapsed)}s")
                    return snap
            elapsed = time.monotonic() - started
            print(
                f"    [TIMEOUT] {self.target.registrable_domain}: CAPTCHA not cleared within {int(wait_s)}s; skipping.",
                file=sys.stderr,
                flush=True,
            )
            self.record(phase.value, "captcha_pause", "timeout", f"waited={int(elapsed)}s")
            return None
        finally:
            if self.deadline is not None:
                self.deadline += time.monotonic() - started

    def _check_gate(self, phase: Phase, snapshot: PageSnapshot) -> tuple[PageSnapshot, LoginResult | None]:
        gated = self._gate(snapshot)
        if (
            gated is not None
            and gated.outcome is LoginOutcome.CAPTCHA
            and (self._can_pause_for_captcha() or self._can_solve_captcha_with_llm())
        ):
            cleared = self._resolve_captcha(phase, snapshot, reason=gated.reason)
            if cleared is not None:
                return cleared, self._gate(cleared)
        return snapshot, gated

    def _agent_gate(self, snapshot: PageSnapshot) -> AgentOutcome | None:
        gated = self._gate(snapshot)
        if gated is None:
            return None
        if gated.outcome is LoginOutcome.CAPTCHA and (
            self._can_pause_for_captcha() or self._can_solve_captcha_with_llm()
        ):
            cleared = self._resolve_captcha(Phase.LOGIN, snapshot, reason=gated.reason)
            if cleared is not None and self._gate(cleared) is None:
                return None
        code = "CAPTCHA" if gated.outcome is LoginOutcome.CAPTCHA else gated.outcome.value
        return AgentOutcome(False, "gate", gated.reason, skip_code=code)

    def _click(self, phase: Phase, element: PageElement, why: str) -> bool:
        try:
            self.session.click(element.ref)
        except ActionFailed as exc:
            self.record(phase.value, "click", "retryable_error", f"{why}: {exc}"[:200], element.ref)
            return False
        self.record(phase.value, "click", "ok", f"{why}: {(element.label or element.text)[:60]}", element.ref)
        return True

    def _fill(self, phase: Phase, element: PageElement, handle: SecretHandle) -> int | None:
        """Type a secret; return the length now in the field, or None when it could not be typed."""
        try:
            typed = self.session.fill_secret(element.ref, handle, self.box)
        except (ActionFailed, SecretFillRefused) as exc:
            self.record(phase.value, "fill_secret", "error", f"handle={handle.value} {exc}"[:200], element.ref)
            return None
        self.record(phase.value, "fill_secret", "ok", f"handle={handle.value}", element.ref)
        return typed

    def _submit(
        self, phase: Phase, submit: PageElement | None, field: PageElement, what: str, *, before_url: str = ""
    ) -> None:
        if submit is not None:
            try:
                self.session.click(submit.ref)
                self.record(phase.value, what, "ok", f"clicked:{(submit.label or submit.text)[:40]}", submit.ref)
                return
            except ActionFailed:
                # Before falling back to Enter, confirm the click didn't already trigger navigation/submit.
                try:
                    check = self.session.snapshot(self.box)
                    if before_url and check.url.split("#")[0] != before_url.split("#")[0]:
                        self.record(phase.value, what, "ok", "navigated_during_click", submit.ref)
                        return
                    live_field = check.element(field.ref)
                    if live_field is None or live_field.value_len == 0:
                        self.record(phase.value, what, "ok", "field_cleared_during_click", submit.ref)
                        return
                except Exception:  # noqa: BLE001
                    return
        self.session.press_key("Enter", field.ref)
        self.record(phase.value, what, "ok", "pressed_enter", field.ref)

    def _dismiss_consent(self, phase: Phase, snapshot: PageSnapshot) -> bool:
        button = consent_dismiss_candidate(snapshot)
        if button is None:
            return False
        return self._click(phase, button, "cookie_banner")

    def _identifier_handle(self, element: PageElement) -> SecretHandle | None:
        has_user = self.box.has(SecretHandle.USERNAME)
        has_email = self.box.has(SecretHandle.EMAIL)
        visible_prompt = f"{element.label} {element.placeholder}".lower()
        desc = element.descriptor
        wants_email = (
            element.input_type == "email"
            or element.autocomplete.lower() == "email"
            or (
                bool(re.search(r"e-?mail", visible_prompt))
                and not re.search(r"\buser|\bmember|\bcustomer", visible_prompt)
            )
            or (bool(re.search(r"e-?mail", desc)) and "user" not in desc)
        )
        if wants_email and has_email:
            return SecretHandle.EMAIL
        if has_user:
            return SecretHandle.USERNAME
        return SecretHandle.EMAIL if has_email else None

    def _wants_phone_we_lack(self, form: LoginForm) -> bool:
        if form.identifier is None or form.password is not None or not is_phone_only(form.identifier):
            return False
        if not self.box.has(SecretHandle.USERNAME):
            return True
        return re.fullmatch(r"\+?[\d\s\-()]{6,}", self.box.get(SecretHandle.USERNAME)) is None

    def _candidate_urls(self) -> list[str]:
        urls: list[str] = []
        for raw in (self.target.primary_url, *self.target.urls):
            if not raw or not evaluate_url_scope(raw, self.policy.extra_denied_domains).allowed:
                continue
            # Prefer HTTPS first for legacy http:// vault entries; fill_secret refuses plaintext HTTP.
            if raw.lower().startswith("http://"):
                upgraded = "https://" + raw[7:]
                if upgraded not in urls:
                    urls.append(upgraded)
            if raw not in urls:
                urls.append(raw)
        urls = urls[:4]
        # Old deep links and login sub-domains die long before the site's front page does.
        host = self.target.primary_host or self.target.registrable_domain
        domain = self.target.registrable_domain
        for root in (f"https://{host}/", f"https://{domain}/", f"https://www.{domain}/"):
            if root not in urls and root.rstrip("/") not in {u.rstrip("/") for u in urls}:
                urls.append(root)
        return urls

    # -- sign-in -----------------------------------------------------------------

    def locate_login(self, phase: Phase = Phase.LOGIN) -> tuple[PageSnapshot, LoginForm] | LoginResult:
        """Find the sign-in form without typing anything."""
        tried: set[str] = set()
        worst: LoginResult | None = None
        dead_hosts: set[str] = set()
        loaded_any = ""

        def note(result: LoginResult) -> None:
            nonlocal worst
            if worst is None or _FAILURE_PRIORITY.get(result.outcome, 0) > _FAILURE_PRIORITY.get(worst.outcome, 0):
                worst = result

        for url in self._candidate_urls():
            host = urlsplit(url).netloc
            if host in dead_hosts:
                continue
            nav = self._goto(url)
            if isinstance(nav, LoginResult):
                note(nav)
                if nav.outcome is LoginOutcome.OFF_DOMAIN:
                    return nav
                if nav.outcome is LoginOutcome.UNREACHABLE:
                    dead_hosts.add(host)
                continue
            loaded_any = url
            consent_tried = False
            walls_waited = 0
            for _hop in range(self.policy.max_login_nav_clicks + 3):
                snapshot = self._look()
                gated = self._gate(snapshot)
                if gated is not None:
                    if gated.outcome is LoginOutcome.CAPTCHA and "human_gate" in gated.reason and walls_waited < 2:
                        walls_waited += 1  # "Just a moment..." interstitials often clear by themselves
                        self.session.wait(3000)
                        continue
                    if gated.outcome is LoginOutcome.CAPTCHA and (
                        self._can_pause_for_captcha() or self._can_solve_captcha_with_llm()
                    ):
                        cleared = self._resolve_captcha(phase, snapshot, reason=gated.reason)
                        if cleared is not None:
                            snapshot = cleared
                            gated = self._gate(snapshot)
                    if gated is not None:
                        note(gated)
                        break
                form = find_login_form(snapshot)
                if form is not None and self._wants_phone_we_lack(form):
                    # "Enter your phone number": look for the email/password alternative before giving up.
                    options = [
                        c
                        for c in login_entry_candidates(snapshot, tried)
                        if EMAIL_OPTION_RE.search(c.descriptor) or re.fullmatch(r"(with )?e-?mail.*", c.descriptor)
                    ]
                    if not options:
                        note(LoginResult(LoginOutcome.UNSUPPORTED, "sign_in_asks_for_a_phone_number"))
                        break
                    tried.add(options[0].signature)
                    self._click(phase, options[0], "use_email_instead")
                    continue
                if form is not None:
                    self.record(
                        phase.value, "login_form", "found", "identifier_first" if form.identifier_first else "password"
                    )
                    return snapshot, form
                if not consent_tried:
                    consent_tried = True
                    if self._dismiss_consent(phase, snapshot):
                        continue
                candidates = login_entry_candidates(snapshot, tried)
                if not candidates or len(tried) >= self.policy.max_login_nav_clicks + 1:
                    note(LoginResult(LoginOutcome.NOT_FOUND, "no_sign_in_form_or_link"))
                    break
                entry = candidates[0]
                tried.add(entry.signature)
                self._click(phase, entry, "login_entry")
                href = (entry.href or "").strip()
                here = snapshot.url.split("#", 1)[0].rstrip("/")
                if entry.kind == "link" and href.startswith("https://") and href.split("#", 1)[0].rstrip("/") != here:
                    after = self._look(2500)
                    if after.url.split("#", 1)[0].rstrip("/") == here and find_login_form(after) is None:
                        # The click went nowhere (new-tab link, overlay or script handler): open its address instead.
                        nav = self._goto(href)
                        if isinstance(nav, LoginResult):
                            note(nav)
                            break
                        self.record(phase.value, "click", "ok", "login_entry_address_opened", entry.ref)
            if worst is not None and worst.outcome in {LoginOutcome.CAPTCHA, LoginOutcome.OFF_DOMAIN}:
                return worst

        if loaded_any:
            origin = self._loaded_origin
            seen_probe_urls: dict[str, int] = {}
            for path in LOGIN_PATHS:
                nav = self._goto(origin + path)
                if isinstance(nav, LoginResult) or nav >= 400:
                    continue
                snapshot = self._look(2000)
                if self._gate(snapshot) is not None:
                    continue
                form = find_login_form(snapshot)
                if form is not None:
                    self.record(phase.value, "login_form", "found", f"known_path:{path}")
                    return snapshot, form
                norm_u = snapshot.url.split("#", 1)[0].rstrip("/")
                seen_probe_urls[norm_u] = seen_probe_urls.get(norm_u, 0) + 1
                if seen_probe_urls[norm_u] >= 3:
                    # Catch-all SPA redirect back to the same page; remaining LOGIN_PATHS will do the same.
                    break

            if self.nav_planner is not None and not isinstance(self._goto(loaded_any), LoginResult):
                base_snap = self._look(2000)
                if len(base_snap.elements) > 3:
                    outcome = self.agent.run(
                        planner=self.nav_planner,
                        phase=Phase.LOGIN,
                        goal=(
                            "Reach this site's sign-in form (an email/username box or a password box). "
                            "Only navigate; the harness types the credentials itself."
                        ),
                        done_check=lambda s: find_login_form(s) is not None,
                        gate=self._agent_gate,
                        max_steps=6,
                    )
                    if outcome.ok:
                        snapshot = self._look(2000)
                        form = find_login_form(snapshot)
                        if form is not None:
                            self.record(phase.value, "login_form", "found", "model_navigation")
                            return snapshot, form
                    elif outcome.skip_code == "CAPTCHA":
                        note(LoginResult(LoginOutcome.CAPTCHA, outcome.reason[:120]))
                    elif outcome.skip_code == "UNSUPPORTED_AUTH":
                        note(LoginResult(LoginOutcome.UNSUPPORTED, outcome.reason[:120]))
                    elif outcome.skip_code == LoginOutcome.OFF_DOMAIN.value:
                        note(LoginResult(LoginOutcome.OFF_DOMAIN, outcome.reason[:120]))
        return worst or LoginResult(LoginOutcome.NOT_FOUND, "no_sign_in_form_found")

    def login(
        self,
        password_handle: SecretHandle,
        *,
        totp: TotpConfig | None = None,
        phase: Phase = Phase.LOGIN,
    ) -> LoginResult:
        """Sign in with exactly one password submission and classify what the site answered."""
        located = self.locate_login(phase)
        if isinstance(located, LoginResult):
            return located
        snapshot, form = located
        if self._dismiss_consent(phase, snapshot):
            refreshed_snap = self._look(1500)
            refreshed_form = find_login_form(refreshed_snap)
            if refreshed_form is not None:
                snapshot, form = refreshed_snap, refreshed_form
        before_lines = snapshot.text_lines
        before_notices = snapshot.alerts

        identifier_handle_used: SecretHandle | None = None
        if form.identifier is not None:
            handle = self._identifier_handle(form.identifier)
            if handle is None:
                return LoginResult(LoginOutcome.UNSUPPORTED, "no_username_or_email_in_vault")
            if self._fill(phase, form.identifier, handle) is None:
                return LoginResult(LoginOutcome.UNKNOWN, "username_field_refused_input")
            identifier_handle_used = handle

        was_identifier_first = form.identifier_first
        if was_identifier_first:
            assert form.identifier is not None
            id_submit = form.submit
            if id_submit is None:
                after_id = self.session.snapshot(self.box)
                refreshed_id = find_login_form(after_id)
                if refreshed_id is not None and refreshed_id.submit is not None:
                    id_submit = refreshed_id.submit
            self._submit(phase, id_submit, form.identifier, "submit_identifier", before_url=snapshot.url)
            step = self._await_password_step(
                phase,
                before_lines,
                before_notices,
                identifier_handle_used=identifier_handle_used,
            )
            if isinstance(step, LoginResult):
                return step

        # Re-read the page: the password box may have only just appeared, and a challenge may be waiting.
        snapshot = self._look(2500)
        snapshot, gated = self._check_gate(phase, snapshot)
        if gated is not None:
            return gated
        form = find_login_form(snapshot, expect_password_step=was_identifier_first)
        if form is None or form.password is None:
            return LoginResult(LoginOutcome.UNKNOWN, "password_field_not_available")
        if not self.budget.consume("login"):
            self.record(phase.value, "submit_login", "refused", "submission_budget_exhausted")
            return LoginResult(LoginOutcome.UNKNOWN, "submission_budget_exhausted")
        before_url = snapshot.url
        before_has_logout = snapshot.has_logout
        before_lines = snapshot.text_lines
        before_notices = snapshot.alerts
        typed = self._fill(phase, form.password, password_handle)
        if typed is None:
            return LoginResult(LoginOutcome.UNKNOWN, "password_field_refused_input")
        if typed != len(self.box.get(password_handle)):
            return LoginResult(LoginOutcome.UNSUPPORTED, "site_shortened_the_password_field")
        # Guard against forms that auto-submit on password input/blur while leaving a submit button briefly visible.
        # Never look up the old ref across snapshots (refs renumber when dynamic widgets like "Show password" mount).
        self.session.wait(250)
        after_fill = self.session.snapshot(self.box)
        refreshed = find_login_form(after_fill, expect_password_step=was_identifier_first)
        auto_submitted = (
            after_fill.url.split("#")[0] != before_url.split("#")[0]
            or refreshed is None
            or refreshed.password is None
            or refreshed.password.value_len == 0
        )
        if auto_submitted:
            self.record(phase.value, "submit_login", "ok", "auto_submitted_on_input", form.password.ref)
        else:
            assert refreshed is not None and refreshed.password is not None
            submit_btn = refreshed.submit if refreshed.submit is not None else form.submit
            pw_field = refreshed.password
            self._submit(phase, submit_btn, pw_field, "submit_login", before_url=before_url)
        return self._await_login_result(
            phase,
            before_url,
            before_lines,
            before_notices,
            before_has_logout,
            totp,
            expect_password_step=was_identifier_first,
            password_handle=password_handle,
            identifier_handle_used=identifier_handle_used,
        )

    def _await_password_step(
        self,
        phase: Phase,
        before_lines: tuple[str, ...],
        before_notices: tuple[str, ...],
        *,
        identifier_handle_used: SecretHandle | None = None,
    ) -> None | LoginResult:
        started = time.monotonic()
        deadline = started + 7
        busy_cap = started + max(7.0, self.policy.busy_wait_cap_s)
        password_toggle_tried = False
        terms_checkbox_tried = False
        while True:
            snapshot = self._look(1800)
            snapshot, gated = self._check_gate(phase, snapshot)
            if gated is not None:
                return gated
            form = find_login_form(snapshot, expect_password_step=True)
            if form is not None and form.password is not None:
                return None
            if snapshot.page_busy:
                deadline = max(deadline, min(time.monotonic() + 2.0, busy_cap))
            fresh_lines = new_lines(before_lines, snapshot.text_lines)
            fresh_notices = new_lines(before_notices, snapshot.alerts)
            if any(
                SECONDARY_EMAIL_RE.search(line) for line in (*fresh_notices, *fresh_lines) if line and len(line) <= 240
            ):
                return LoginResult(LoginOutcome.UNSUPPORTED, "identifier_step:secondary_email_linked")
            if (
                identifier_handle_used is SecretHandle.USERNAME
                and not self._email_retried
                and any(
                    EMAIL_REQUIRED_RE.search(line)
                    for line in (*fresh_notices, *fresh_lines)
                    if line and len(line) <= 220
                )
            ):
                has_distinct_email = self.box.has(SecretHandle.EMAIL) and self.box.get(
                    SecretHandle.EMAIL
                ) != self.box.get(SecretHandle.USERNAME)
                if has_distinct_email:
                    refreshed_id = find_login_form(snapshot)
                    if refreshed_id is not None and refreshed_id.identifier is not None:
                        self._email_retried = True
                        identifier_handle_used = SecretHandle.EMAIL
                        if self._fill(phase, refreshed_id.identifier, SecretHandle.EMAIL) is not None:
                            before_lines = snapshot.text_lines
                            before_notices = snapshot.alerts
                            self._submit(
                                phase,
                                refreshed_id.submit,
                                refreshed_id.identifier,
                                "submit_identifier_email_retry",
                                before_url=snapshot.url,
                            )
                            deadline = max(deadline, time.monotonic() + 7)
                            continue
                elif "@" not in self.box.get(SecretHandle.USERNAME):
                    return LoginResult(LoginOutcome.UNSUPPORTED, "identifier_step:email_address_required")
            if not terms_checkbox_tried and any(
                TERMS_REQUIRED_RE.search(line) for line in (*fresh_notices, *fresh_lines) if line and len(line) <= 220
            ):
                checkbox = find_login_terms_checkbox(snapshot)
                if checkbox is not None:
                    terms_checkbox_tried = True
                    if self._click(phase, checkbox, "accept_login_terms"):
                        refreshed_id = find_login_form(self._look(1000))
                        if refreshed_id is not None and refreshed_id.identifier is not None:
                            self._submit(
                                phase,
                                refreshed_id.submit,
                                refreshed_id.identifier,
                                "submit_identifier_after_terms",
                                before_url=snapshot.url,
                            )
                            deadline = max(deadline, time.monotonic() + 7)
                            continue
            rejection = find_login_rejection(fresh_lines, fresh_notices)
            if rejection:
                self._note_rejection(phase, fresh_lines, fresh_notices)
            if rejection == "lockout":
                return LoginResult(LoginOutcome.LOCKOUT, "identifier_step:lockout")
            if rejection:
                return LoginResult(LoginOutcome.REJECTED, f"identifier_step:{rejection}")
            if detect_signup_redirect(snapshot, fresh_lines, fresh_notices):
                return LoginResult(LoginOutcome.REJECTED, "identifier_step:redirected_to_signup")
            if not password_toggle_tried:
                pw_toggle = find_password_option(snapshot)
                if pw_toggle is not None:
                    password_toggle_tried = True
                    if self._click(phase, pw_toggle, "use_password_instead"):
                        deadline = max(deadline, time.monotonic() + 8)
                        continue
            if snapshot.detected_mfa_challenge:
                return LoginResult(LoginOutcome.MFA, f"passwordless_or_code_login:{snapshot.detected_mfa_challenge}")
            if snapshot.http_status in {400, 403} and snapshot.invisible_captcha:
                cleared = self._resolve_captcha(
                    phase, snapshot, reason=f"captcha_after_submit:{snapshot.invisible_captcha}", after_submit=True
                )
                if cleared is not None:
                    deadline = max(deadline, time.monotonic() + 10)
                    continue
                return LoginResult(LoginOutcome.CAPTCHA, f"captcha_after_submit:{snapshot.invisible_captcha}")
            fresh_blob = "\n".join(new_lines(before_lines, snapshot.text_lines))
            if PASSWORDLESS_HINT_RE.search(fresh_blob):
                return LoginResult(LoginOutcome.MFA, "passwordless_or_email_link_login")
            if time.monotonic() > deadline:
                if snapshot.invisible_captcha:
                    cleared = self._resolve_captcha(
                        phase, snapshot, reason=f"captcha_after_submit:{snapshot.invisible_captcha}", after_submit=True
                    )
                    if cleared is not None:
                        deadline = max(deadline, time.monotonic() + 7)
                        continue
                    return LoginResult(LoginOutcome.CAPTCHA, f"captcha_after_submit:{snapshot.invisible_captcha}")
                has_pw = any(el.kind == "password" and not el.disabled for el in snapshot.elements)
                diag_bits = [
                    f"status={snapshot.http_status}",
                    f"path={urlsplit(snapshot.url).path[:40]}",
                    f"el={len(snapshot.elements)}",
                    f"pw={int(has_pw)}",
                    f"busy={int(snapshot.page_busy)}",
                    f"inv={snapshot.invisible_captcha or ''}",
                    "notices=" + " | ".join(new_lines(before_notices, snapshot.alerts)[:3]),
                    "lines=" + " | ".join(new_lines(before_lines, snapshot.text_lines)[:4]),
                ]
                diag = mask_codes(self.box.scrub_text("; ".join(diag_bits)))[:260]
                self.record(phase.value, "login_diag", "info", diag)
                return LoginResult(LoginOutcome.UNKNOWN, "no_password_step_after_identifier")
            self.session.wait(350)

    def _await_login_result(
        self,
        phase: Phase,
        before_url: str,
        before_lines: tuple[str, ...],
        before_notices: tuple[str, ...],
        before_has_logout: bool,
        totp: TotpConfig | None,
        *,
        expect_password_step: bool = False,
        password_handle: SecretHandle | None = None,
        identifier_handle_used: SecretHandle | None = None,
    ) -> LoginResult:
        started = time.monotonic()
        deadline = started + self.policy.login_result_timeout_s
        busy_cap = started + max(self.policy.login_result_timeout_s, self.policy.busy_wait_cap_s)
        totp_used = False
        post_submit_captcha_tried = False
        weak_polls = 0
        last_reason = "no_response_after_submit"
        while True:
            snapshot = self._look(1800)
            if snapshot.page_busy:
                deadline = max(deadline, min(time.monotonic() + 2.0, busy_cap))
            if snapshot.blocked_navigation:
                return LoginResult(
                    LoginOutcome.OFF_DOMAIN, f"post_login_redirect:{snapshot.blocked_navigation}", submitted=True
                )
            if snapshot.detected_error_page:
                return LoginResult(LoginOutcome.UNKNOWN, "browser_error_page_after_submit", submitted=True)
            fresh_lines = new_lines(before_lines, snapshot.text_lines)
            fresh_notices = new_lines(before_notices, snapshot.alerts)
            form = find_login_form(snapshot, expect_password_step=expect_password_step)
            if (
                form is not None
                and identifier_handle_used is SecretHandle.USERNAME
                and not self._email_retried
                and any(
                    EMAIL_REQUIRED_RE.search(line)
                    for line in (*fresh_notices, *fresh_lines)
                    if line and len(line) <= 220
                )
            ):
                has_distinct_email = self.box.has(SecretHandle.EMAIL) and self.box.get(
                    SecretHandle.EMAIL
                ) != self.box.get(SecretHandle.USERNAME)
                if (
                    has_distinct_email
                    and form.identifier is not None
                    and form.password is not None
                    and password_handle is not None
                    and self.budget.consume("login_email_retry")
                ):
                    self._email_retried = True
                    identifier_handle_used = SecretHandle.EMAIL
                    if (
                        self._fill(phase, form.identifier, SecretHandle.EMAIL) is not None
                        and self._fill(phase, form.password, password_handle) is not None
                    ):
                        before_lines = snapshot.text_lines
                        before_notices = snapshot.alerts
                        self._submit(
                            phase,
                            form.submit,
                            form.password,
                            "submit_login_email_retry",
                            before_url=snapshot.url,
                        )
                        deadline = max(deadline, time.monotonic() + self.policy.login_result_timeout_s)
                        continue
                elif "@" not in self.box.get(SecretHandle.USERNAME):
                    return LoginResult(
                        LoginOutcome.UNSUPPORTED,
                        "login_requires_email_address",
                        submitted=True,
                        totp_used=totp_used,
                    )
            rejection = find_login_rejection(fresh_lines, fresh_notices)
            if rejection:
                self._note_rejection(phase, fresh_lines, fresh_notices)
            if rejection == "lockout":
                return LoginResult(LoginOutcome.LOCKOUT, "lockout", submitted=True, totp_used=totp_used)
            if form is not None and not rejection and find_password_policy_notice(fresh_lines, fresh_notices):
                # The form refused to send a password that breaks its length rule: nothing was tested.
                return LoginResult(
                    LoginOutcome.UNSUPPORTED,
                    "stored_password_breaks_site_length_rule",
                    submitted=True,
                    totp_used=totp_used,
                )
            if form is not None and rejection:
                return LoginResult(LoginOutcome.REJECTED, rejection, submitted=True, totp_used=totp_used)
            if snapshot.detected_captcha:
                captcha_input = find_captcha_input(snapshot)
                embedded_on_login = (
                    form is not None
                    and captcha_input is not None
                    and captcha_input.form >= 0
                    and (
                        (
                            (form.identifier or form.password) is not None
                            and captcha_input.form == (form.identifier or form.password).form
                        )
                        or any(
                            el.kind == "password" and not el.disabled and el.form == captcha_input.form
                            for el in snapshot.elements
                        )
                    )
                )
                # After submitting login once, an embedded login-form CAPTCHA cannot be re-submitted
                # without spending another password attempt. Only solve standalone post-submit walls
                # (or pause for a human), and never loop repeatedly on the same challenge.
                if embedded_on_login:
                    cleared = self._wait_for_human_captcha_solve(
                        phase,
                        snapshot,
                        reason=f"captcha_after_submit:{snapshot.detected_captcha}",
                        after_submit=True,
                    )
                elif not post_submit_captcha_tried:
                    post_submit_captcha_tried = True
                    cleared = self._resolve_captcha(
                        phase,
                        snapshot,
                        reason=f"captcha_after_submit:{snapshot.detected_captcha}",
                        after_submit=True,
                    )
                else:
                    cleared = None
                if cleared is not None:
                    deadline = max(deadline, time.monotonic() + self.policy.login_result_timeout_s)
                    continue
                return LoginResult(
                    LoginOutcome.CAPTCHA, f"captcha_after_submit:{snapshot.detected_captcha}", submitted=True
                )
            if snapshot.detected_mfa_challenge and not (snapshot.has_logout and not before_has_logout):
                if totp is not None and not totp_used and self._answer_totp(phase, snapshot, totp):
                    totp_used = True
                    before_lines, before_notices = snapshot.text_lines, snapshot.alerts
                    continue
                reason = "totp_code_not_accepted" if totp_used else f"mfa:{snapshot.detected_mfa_challenge}"
                return LoginResult(LoginOutcome.MFA, reason, submitted=True, totp_used=totp_used)
            if form is not None:
                if rejection:
                    return LoginResult(LoginOutcome.REJECTED, rejection, submitted=True, totp_used=totp_used)
                if (
                    form.identifier is None
                    and not expect_password_step
                    and any(
                        MISSING_IDENTIFIER_RE.search(line)
                        for line in (*fresh_notices, *fresh_lines)
                        if line and len(line) <= 200
                    )
                ):
                    return LoginResult(
                        LoginOutcome.NOT_FOUND,
                        "missing_identifier_field_on_login_page",
                        submitted=True,
                        totp_used=totp_used,
                    )
                if any(
                    EXTRA_IDENTIFIER_REQUIRED_RE.search(line)
                    for line in (*fresh_notices, *fresh_lines)
                    if line and len(line) <= 200
                ):
                    return LoginResult(
                        LoginOutcome.UNSUPPORTED, "extra_identifier_required", submitted=True, totp_used=totp_used
                    )
                if snapshot.http_status in {400, 403} and snapshot.invisible_captcha:
                    cleared = self._resolve_captcha(
                        phase, snapshot, reason=f"captcha_after_submit:{snapshot.invisible_captcha}", after_submit=True
                    )
                    if cleared is not None:
                        deadline = max(deadline, time.monotonic() + self.policy.login_result_timeout_s)
                        continue
                    return LoginResult(
                        LoginOutcome.CAPTCHA,
                        f"captcha_after_submit:{snapshot.invisible_captcha}",
                        submitted=True,
                        totp_used=totp_used,
                    )
                last_reason = "sign_in_form_still_showing"
                weak_polls = 0
            elif rejection:
                # Identifier-first sites often bounce back to step 1 with an explicit rejection notice.
                if not snapshot.has_logout and find_login_form(snapshot, expect_password_step=False) is not None:
                    return LoginResult(LoginOutcome.REJECTED, rejection, submitted=True, totp_used=totp_used)
                # Contradictory evidence (rejection notice present while login form is absent): never accept.
                last_reason = f"contradictory_rejection_without_form:{rejection}"
                weak_polls = 0
            else:
                if (snapshot.http_status or 0) >= 500 and not snapshot.has_logout:
                    return LoginResult(
                        LoginOutcome.UNREACHABLE,
                        f"server_error_http_{snapshot.http_status}",
                        submitted=True,
                        totp_used=totp_used,
                    )
                if snapshot.has_logout and not before_has_logout:
                    self.landing_url = snapshot.url
                    return LoginResult(LoginOutcome.ACCEPTED, "signed_in_page_with_sign_out", True, totp_used)
                if detect_signup_redirect(snapshot, fresh_lines, fresh_notices):
                    return LoginResult(
                        LoginOutcome.REJECTED, "redirected_to_signup", submitted=True, totp_used=totp_used
                    )
                url_changed = snapshot.url.split("#")[0] != before_url.split("#")[0]
                still_on_login_url = bool(AUTH_ONLY_URL_RE.search(snapshot.url))
                sign_in_link = any(
                    el.kind in {"link", "button"} and len(el.descriptor) <= 40 and LOGIN_TEXT_RE.search(el.descriptor)
                    for el in snapshot.elements
                )
                has_password_box = any(el.kind == "password" and not el.disabled for el in snapshot.elements)
                if snapshot.page_busy or still_on_login_url:
                    weak_polls = 0
                elif not has_password_box and snapshot.elements and (url_changed or not sign_in_link):
                    weak_polls += 1
                    if weak_polls >= 3:
                        self.landing_url = snapshot.url
                        return LoginResult(LoginOutcome.ACCEPTED_WEAK, "form_gone_no_complaint", True, totp_used)
                last_reason = "no_sign_in_form_but_no_proof"
            if time.monotonic() > deadline:
                if form is not None and snapshot.invisible_captcha:
                    cleared = (
                        self._resolve_captcha(
                            phase,
                            snapshot,
                            reason=f"captcha_after_submit:{snapshot.invisible_captcha}",
                            after_submit=True,
                        )
                        if not post_submit_captcha_tried
                        else None
                    )
                    post_submit_captcha_tried = True
                    if cleared is not None:
                        deadline = max(deadline, time.monotonic() + self.policy.login_result_timeout_s)
                        continue
                    return LoginResult(
                        LoginOutcome.CAPTCHA,
                        f"captcha_after_submit:{snapshot.invisible_captcha}",
                        submitted=True,
                        totp_used=totp_used,
                    )
                has_pw = any(el.kind == "password" and not el.disabled for el in snapshot.elements)
                diag_bits = [
                    f"status={snapshot.http_status}",
                    f"path={urlsplit(snapshot.url).path[:40]}",
                    f"title={snapshot.title[:40]}",
                    f"el={len(snapshot.elements)}",
                    f"pw={int(has_pw)}",
                    f"busy={int(snapshot.page_busy)}",
                    f"inv={snapshot.invisible_captcha or ''}",
                    "notices=" + " | ".join(fresh_notices[:3]),
                    "lines=" + " | ".join(fresh_lines[:4]),
                ]
                diag = mask_codes(self.box.scrub_text("; ".join(diag_bits)))[:280]
                self.record(phase.value, "login_diag", "info", diag)
                return LoginResult(LoginOutcome.UNKNOWN, last_reason, submitted=True, totp_used=totp_used)
            self.session.wait(350)

    def _answer_totp(self, phase: Phase, snapshot: PageSnapshot, totp: TotpConfig) -> bool:
        field = next((el for el in snapshot.elements if el.kind == "otp" and not el.disabled), None)
        if field is None:
            inputs = [el for el in snapshot.elements if el.kind in {"text", "username"} and not el.disabled]
            field = inputs[0] if len(inputs) == 1 else None
        if field is None:
            return False
        code = generate_totp(totp.secret_b32, digits=totp.digits, period=totp.period, algorithm=totp.algorithm)
        self.box.register(SecretHandle.TOTP_CODE, code, redact=True)
        typed = self._fill(phase, field, SecretHandle.TOTP_CODE)
        if typed != len(code):
            return False
        order = {el.ref: idx for idx, el in enumerate(snapshot.elements)}
        members = [el for el in snapshot.elements if el.form == field.form and el.in_dialog == field.in_dialog]
        self._submit(phase, pick_submit(members, order, after=field), field, "submit_totp_code")
        return True

    # -- reaching and using the change-password form ------------------------------

    def reach_change_form(self) -> NavResult:
        phase = Phase.NAVIGATE_SECURITY
        tried: set[str] = set()
        totp_offered = False
        passkey_offered = False
        start_url = ""

        def observe(snapshot: PageSnapshot) -> ChangeForm | None:
            nonlocal totp_offered, passkey_offered
            if SETTINGS_PAGE_RE.search(snapshot.url) or any(SETTINGS_PAGE_RE.search(h) for h in snapshot.headings):
                totp, passkey = mfa_offer_signals(snapshot)
                totp_offered = totp_offered or totp
                passkey_offered = passkey_offered or passkey
            return find_change_form(snapshot, authenticated=True)

        def result(found: bool, reason: str, url: str = "", gate: LoginOutcome | None = None) -> NavResult:
            return NavResult(found, reason, url, totp_offered, passkey_offered, gate)

        for hop in range(self.policy.max_nav_hops + 1):
            snapshot = self._look()
            start_url = start_url or snapshot.url
            snapshot, gated = self._check_gate(phase, snapshot)
            if gated is not None:
                return result(False, gated.reason, gate=gated.outcome)
            if observe(snapshot) is not None:
                self.record(phase.value, "change_form", "found", f"hops={hop}")
                return result(True, "change_form_found", snapshot.url)
            login_form = find_login_form(snapshot)
            if login_form is not None and login_form.password is not None and not snapshot.has_logout:
                return result(False, "session_not_signed_in")
            candidates = nav_candidates(snapshot, tried)
            if not candidates:
                break
            tried.add(candidates[0].signature)
            self._click(phase, candidates[0], "towards_password_settings")

        # Run the model navigator BEFORE blind SECURITY_PATHS guessing so we keep live SPA/account state intact.
        planner_reason = ""
        if self.nav_planner is not None:

            def before_nav_secret(handle: SecretHandle, _page: PageSnapshot, _ref: str) -> None:
                if handle is SecretHandle.CURRENT_PASSWORD and not self.budget.consume("reauth_nav"):
                    raise SecretFillRefused("submission_budget_exhausted")

            outcome = self.agent.run(
                planner=self.nav_planner,
                phase=phase,
                goal=(
                    "You are signed in. Reach the page or dialog whose form changes this account's password "
                    "(usually under Account, Profile, Settings or Security). Report totp_available and "
                    "passkey_available if you see those options."
                ),
                allowed_handles=(SecretHandle.CURRENT_PASSWORD,),
                done_check=lambda s: find_change_form(s, authenticated=True) is not None,
                gate=self._agent_gate,
                before_secret_fill=before_nav_secret,
                fill_caps={SecretHandle.CURRENT_PASSWORD: 1},
            )
            totp_offered = totp_offered or outcome.totp_available
            passkey_offered = passkey_offered or outcome.passkey_available
            if outcome.ok:
                snapshot = self._look(2500)
                if observe(snapshot) is not None:
                    return result(True, "change_form_found_by_model", snapshot.url)
            if outcome.skip_code == "CAPTCHA":
                return result(False, outcome.reason[:120], gate=LoginOutcome.CAPTCHA)
            if outcome.skip_code == "MFA_CHALLENGE":
                return result(False, outcome.reason[:120], gate=LoginOutcome.MFA)
            if outcome.skip_code == LoginOutcome.OFF_DOMAIN.value:
                return result(False, outcome.reason[:120], gate=LoginOutcome.OFF_DOMAIN)
            if outcome.skip_code == LoginOutcome.UNREACHABLE.value:
                return result(False, outcome.reason[:120], gate=LoginOutcome.UNREACHABLE)
            planner_reason = outcome.reason[:80]

        origin = self._loaded_origin
        if origin:
            for path in SECURITY_PATHS:
                nav = self._goto(origin + path)
                if isinstance(nav, LoginResult) or nav >= 400:
                    continue
                snapshot = self._look()
                if self._gate(snapshot) is not None:
                    continue
                if observe(snapshot) is not None:
                    self.record(phase.value, "change_form", "found", f"known_path:{path}")
                    return result(True, "change_form_found", snapshot.url)
                strong = nav_candidates(snapshot, tried, min_score=8)
                if strong:
                    tried.add(strong[0].signature)
                    if self._click(phase, strong[0], "towards_password_settings"):
                        snapshot = self._look()
                        if observe(snapshot) is not None:
                            self.record(phase.value, "change_form", "found", f"known_path:{path}+1")
                            return result(True, "change_form_found", snapshot.url)

        return result(False, f"change_form_not_found:{planner_reason}" if planner_reason else "change_form_not_found")

    def change_password(self, prepare_new_password: Callable[[int], None]) -> ChangeResult:
        """Fill and submit the change-password form.

        `prepare_new_password(max_length)` generates the new password and stages it in the vault. It is
        called exactly once, immediately before the first keystroke of the new password, so nothing is
        ever typed into a site that is not already safely stored.
        """
        phase = Phase.CHANGE_PASSWORD
        snapshot = self._look(2500)
        form = find_change_form(snapshot, authenticated=True)
        probe_url = snapshot.url
        if form is None:
            return self._assisted_change(prepare_new_password, snapshot)

        if form.current is not None and self._fill(phase, form.current, SecretHandle.CURRENT_PASSWORD) is None:
            return ChangeResult(False, False, reason="current_password_field_refused_input", probe_url=probe_url)
        limits = [el.maxlength for el in (form.new, form.confirm) if el is not None and el.maxlength > 0]
        text_limit = extract_password_max_length(snapshot)
        if text_limit > 0:
            limits.append(text_limit)
        try:
            prepare_new_password(min(limits) if limits else 0)
        except SecretFillRefused as exc:  # e.g. the site caps passwords below a safe length
            self.record(phase.value, "stage_new_password", "refused", str(exc)[:120])
            return ChangeResult(False, False, reason=str(exc)[:120], probe_url=probe_url)
        expected = len(self.box.get(SecretHandle.NEW_PASSWORD))
        for field in (form.new, form.confirm):
            if field is None:
                continue
            typed = self._fill(phase, field, SecretHandle.NEW_PASSWORD)
            if typed != expected:
                # Refused or shortened: do not submit. Reconciliation will show the old password still works.
                return ChangeResult(True, False, reason="new_password_not_accepted_by_field", probe_url=probe_url)
        after_change = self.session.snapshot(self.box)
        refreshed_change = find_change_form(after_change, authenticated=True)
        change_submit = (
            refreshed_change.submit
            if (refreshed_change is not None and refreshed_change.submit is not None)
            else form.submit
        )
        submit_field = form.confirm or form.new
        if refreshed_change is not None and (refreshed_change.confirm or refreshed_change.new) is not None:
            submit_field = refreshed_change.confirm or refreshed_change.new
        self._submit(phase, change_submit, submit_field, "submit_change_password")
        return self._watch_change_result(snapshot, probe_url)

    def _assisted_change(self, prepare_new_password: Callable[[int], None], snapshot: PageSnapshot) -> ChangeResult:
        phase = Phase.CHANGE_PASSWORD
        probe_url = snapshot.url
        if self.planner is None:
            return ChangeResult(False, False, reason="change_form_fields_ambiguous_and_no_model", probe_url=probe_url)
        typed = False

        def before_fill(handle: SecretHandle, page: PageSnapshot, ref: str) -> None:
            nonlocal typed
            if handle is not SecretHandle.NEW_PASSWORD:
                return
            if not self.box.has(SecretHandle.NEW_PASSWORD):
                element = page.element(ref)
                prepare_new_password(element.maxlength if element else 0)
            typed = True

        outcome = self.agent.run(
            planner=self.planner,
            phase=phase,
            goal=(
                "Fill the change-password form: CURRENT_PASSWORD in the current/old password box, "
                "NEW_PASSWORD in the new password box and again in the confirm box. Submit it once."
            ),
            allowed_handles=(SecretHandle.CURRENT_PASSWORD, SecretHandle.NEW_PASSWORD),
            gate=self._agent_gate,
            before_secret_fill=before_fill,
            handle_ready=lambda h: h is SecretHandle.NEW_PASSWORD or self.box.has(h),
            fill_caps={SecretHandle.CURRENT_PASSWORD: 1, SecretHandle.NEW_PASSWORD: 2},
            stop_after_password_actions=1,
            max_steps=8,
        )
        if not typed:
            return ChangeResult(
                False, False, reason=f"new_password_never_typed:{outcome.reason[:80]}", probe_url=probe_url
            )
        if outcome.stop != "submitted" and not outcome.ok:
            return ChangeResult(
                True, False, reason=f"assisted_change_incomplete:{outcome.reason[:80]}", probe_url=probe_url
            )
        return self._watch_change_result(snapshot, probe_url)

    def _watch_change_result(self, before: PageSnapshot, probe_url: str) -> ChangeResult:
        deadline = time.monotonic() + 10
        reason = "submitted_site_gave_no_message"
        while True:
            snapshot = self._look(2500)
            if snapshot.blocked_navigation or snapshot.detected_error_page:
                reason = "page_error_after_submit"
                break
            verdict = find_change_result(
                new_lines(before.text_lines, snapshot.text_lines), new_lines(before.alerts, snapshot.alerts)
            )
            if verdict == "success":
                return ChangeResult(True, True, confirmed=True, reason="site_confirmed_change", probe_url=probe_url)
            if verdict == "error":
                reason = "site_reported_an_error"
                break
            login_form = find_login_form(snapshot)
            if login_form is not None and login_form.password is not None and find_change_form(snapshot) is None:
                return ChangeResult(True, True, reason="signed_out_after_submit", probe_url=probe_url, logged_out=True)
            if time.monotonic() > deadline:
                break
            self.session.wait(600)
        return ChangeResult(True, True, reason=reason, probe_url=probe_url)

    def enroll_totp(self, stage_totp: Callable[[TotpConfig, tuple[str, ...]], None]) -> TotpResult:
        """Opportunistic authenticator-app enrolment. The setup key is saved before any code is submitted."""
        if self.planner is None:
            return TotpResult(False, False, "model_assistance_disabled")
        captured: dict[str, TotpConfig] = {}
        code_submitted = False

        def on_extract(page: PageSnapshot) -> str:
            if code_submitted:
                return "refused: a verification code was already submitted for the staged key"
            if page.detected_totp_uri:
                config = parse_otpauth_uri(page.detected_totp_uri)
            elif page.detected_totp_secret:
                config = TotpConfig(
                    secret_b32=normalize_base32_secret(page.detected_totp_secret),
                    issuer=self.target.registrable_domain,
                    account_name=self.target.title,
                )
            else:
                return "not_found: open the authenticator app setup so the setup key is shown as text"
            if "config" in captured and captured["config"].secret_b32 != config.secret_b32:
                return "refused: a different setup key is already staged for this account"
            self.box.add_sensitive(config.secret_b32)
            stage_totp(config, page.detected_recovery_codes)
            captured["config"] = config
            return "ok: TOTP_CODE is ready"

        def before_fill(handle: SecretHandle, _page: PageSnapshot, _ref: str) -> None:
            nonlocal code_submitted
            if handle is SecretHandle.CURRENT_PASSWORD:
                if not self.budget.consume("reauth_totp"):
                    raise SecretFillRefused("submission_budget_exhausted")
            if handle is SecretHandle.TOTP_CODE:
                config = captured["config"]
                code = generate_totp(
                    config.secret_b32, digits=config.digits, period=config.period, algorithm=config.algorithm
                )
                self.box.register(SecretHandle.TOTP_CODE, code, redact=True)
                code_submitted = True

        outcome = self.agent.run(
            planner=self.planner,
            phase=Phase.ENROLL_TOTP,
            goal=(
                "Turn on two-factor authentication with an authenticator app. Open its setup, reply "
                "extract_totp when the setup key is visible, fill TOTP_CODE in the verification box, "
                "submit, and reply phase_done when the site confirms it is on. Do not choose SMS or email."
            ),
            allowed_handles=(SecretHandle.CURRENT_PASSWORD, SecretHandle.TOTP_CODE),
            gate=self._agent_gate,
            before_secret_fill=before_fill,
            on_extract_totp=on_extract,
            handle_ready=lambda h: ("config" in captured) if h is SecretHandle.TOTP_CODE else self.box.has(h),
            fill_caps={SecretHandle.CURRENT_PASSWORD: 1, SecretHandle.TOTP_CODE: 2},
        )
        config = captured.get("config")
        if config is not None:
            # Recovery codes are usually shown only after two-factor is switched on. Save them too.
            try:
                after = self._look(2500)
                if after.detected_recovery_codes:
                    stage_totp(config, after.detected_recovery_codes)
            except (ActionFailed, AccountTimeout):
                pass
        return TotpResult(config is not None, outcome.ok, outcome.reason[:120], config)

    def probe_authenticated(self, url: str) -> bool:
        """Load a page that only a signed-in user can use and check it really is that page."""
        nav = self._goto(url)
        if isinstance(nav, LoginResult) or nav >= 400:
            return False
        snapshot = self._look()
        if self._gate(snapshot) is not None:
            return False
        if find_change_form(snapshot) is not None:
            return True
        return snapshot.has_logout and find_login_form(snapshot) is None
