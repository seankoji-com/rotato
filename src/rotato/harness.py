"""Deterministic supervisor for zero-lockout credential rotation.

Invariants this file exists to keep, whatever a website or a model does:

1. A new password is stored in vault before its first keystroke reaches a website.
2. The primary password in vault changes only after a fresh browser proved the new one signs in.
3. A password that was typed into a site is deleted from vault only after a fresh browser proved
   the old one still signs in. If neither can be proven, both are kept.
4. Each sign-in attempt submits a password once. An account sees at most three per run.
5. A batch stops for lockout risk or broken infrastructure, never because a website was awkward.
"""

from __future__ import annotations

import os
import queue
import socket
import sys
import threading
import time
from dataclasses import dataclass, field, replace
from typing import Any, Callable

from rotato.browser import (
    BrowserFactory,
    BrowserLaunchError,
    BrowserSession,
    NetworkDown,
    SecretFillRefused,
)
from rotato.flows import (
    AccountTimeout,
    ChangeResult,
    LoginOutcome,
    LoginResult,
    NavResult,
    SiteFlows,
    SubmissionBudget,
)
from rotato.llm_client import PlannerUnavailable
from rotato.models import (
    AccountState,
    AccountTarget,
    FailureClass,
    Phase,
    RunPolicy,
    SecretHandle,
)
from rotato.redaction import SecretBox, SecretLeakError
from rotato.scope import evaluate_url_scope, is_safe_redirect_domain_update
from rotato.state import StateStore, parse_state
from rotato.totp import TotpConfig, parse_otpauth_uri
from rotato.vault import MIN_PASSWORD_LENGTH, VaultAdapter, VaultError, generate_strong_password

LOGIN_FAILURE_STATES: dict[LoginOutcome, AccountState] = {
    LoginOutcome.REJECTED: AccountState.SKIPPED_LOGIN_REJECTED,
    LoginOutcome.LOCKOUT: AccountState.SKIPPED_LOCKED_OUT,
    LoginOutcome.CAPTCHA: AccountState.SKIPPED_CAPTCHA,
    LoginOutcome.MFA: AccountState.SKIPPED_MFA_CHALLENGE,
    LoginOutcome.OFF_DOMAIN: AccountState.SKIPPED_OFF_DOMAIN,
    LoginOutcome.UNREACHABLE: AccountState.SKIPPED_UNREACHABLE,
    LoginOutcome.NOT_FOUND: AccountState.SKIPPED_LOGIN_NOT_FOUND,
    LoginOutcome.UNSUPPORTED: AccountState.SKIPPED_UNSUPPORTED_AUTH,
    LoginOutcome.UNKNOWN: AccountState.FAILED_NO_CHANGE,
}

HALT_EXPLANATIONS: dict[str, str] = {
    "preflight": "A dependency was not ready, so no account was touched",
    "dependency_down": "A dependency stopped working mid-run",
    "systemic_failures": "Several accounts in a row failed for infrastructure reasons",
    "safety": "An account may be locked out and needs you before anything else is changed",
    "lockout": "A site reported an account lockout; stopping before any further login attempts",
    "unverified_changes": "Several password changes could not be proven either way",
    "consecutive_login_rejections": "Many sites in a row rejected the stored credentials; check the first few by hand",
    "secret_leak_guard": "The redaction guard refused to write a record; this is a harness bug, not a site problem",
}


@dataclass(frozen=True)
class AccountResult:
    item_id: str
    state: AccountState
    reason: str
    failure_class: FailureClass = FailureClass.NONE
    signed_in: bool = False


@dataclass(frozen=True)
class BatchResult:
    run_id: str
    processed: int
    halted: bool
    halt_reason: str | None
    results: tuple[AccountResult, ...]
    already_done: int = 0

    @property
    def summary(self) -> str:
        """One human sentence for the operator."""
        tally: dict[str, int] = {}
        for result in self.results:
            tally[result.state.category] = tally.get(result.state.category, 0) + 1
        parts = [f"{n} {name}" for name, n in sorted(tally.items())]
        done = f"Processed {self.processed} account(s)" + (f": {', '.join(parts)}" if parts else "")
        if self.already_done:
            done += f" ({self.already_done} already settled)"
        if not self.halted:
            return done + "."
        code = (self.halt_reason or "").split(":", 1)[0]
        detail = (self.halt_reason or "").split(":", 1)[-1]
        return f"Stopped: {HALT_EXPLANATIONS.get(code, code)} ({detail}). {done}."


@dataclass(frozen=True)
class Verdict:
    proven: bool
    rejected: bool
    reason: str
    totp_used: bool = False
    locked_out: bool = False


@dataclass
class _Account:
    """Mutable per-account working state. Lives only for one process_account call."""

    run_id: str
    target: AccountTarget
    box: SecretBox
    deadline: float
    record: Callable[..., None]
    budget: SubmissionBudget = field(default_factory=lambda: SubmissionBudget(3))
    staged: bool = False  # NEW_PASSWORD is stored in the staged field in vault
    staged_totp: TotpConfig | None = None
    existing_totp: TotpConfig | None = None
    already_rotated: bool = False
    use_headed: bool = False
    signed_in: bool = False
    systemic: bool = False
    safety: bool = False
    probe_control: dict[str, bool] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


@dataclass
class _Breaker:
    systemic: int = 0
    unverified: int = 0
    rejected: int = 0
    lockouts: int = 0


def is_archivable_non_functional(state: AccountState, reason: str) -> bool:
    """True only for unambiguously non-functional credentials (rejected login or dead DNS)."""
    if state is AccountState.SKIPPED_LOGIN_REJECTED:
        return True
    if state is AccountState.SKIPPED_UNREACHABLE and "ERR_NAME_NOT_RESOLVED" in (reason or ""):
        return True
    return False


def _dedupe_targets(targets: list[AccountTarget] | tuple[AccountTarget, ...]) -> list[AccountTarget]:
    seen: set[str] = set()
    unique: list[AccountTarget] = []
    for target in targets:
        if target.item_id not in seen:
            seen.add(target.item_id)
            unique.append(target)
    return unique


_HEADLESS_BOT_WALL_PREFIXES: tuple[str, ...] = (
    "waf_http2_blocked",
    "blocked_http_403",
    "captcha:human_gate",
)


def _display_available() -> bool:
    """Return True when a desktop GUI session is available for headed Chrome fallback."""
    if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"):
        return False
    if sys.platform == "darwin" or sys.platform == "win32":
        return True
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def _is_headless_bot_wall(login: LoginResult) -> bool:
    return (
        login.outcome is LoginOutcome.CAPTCHA
        and not login.submitted
        and any(login.reason.startswith(prefix) for prefix in _HEADLESS_BOT_WALL_PREFIXES)
    )


def _default_network_check() -> bool:
    """Can this machine reach the internet at all? Stops a home-network outage looking like 300 dead sites."""
    for host in ("1.1.1.1", "8.8.8.8"):
        try:
            with socket.create_connection((host, 443), timeout=4):
                return True
        except OSError:
            continue
    return False


def _failure_class(exc: BaseException) -> FailureClass:
    if isinstance(exc, SecretLeakError):
        return FailureClass.SAFETY
    if isinstance(exc, (PlannerUnavailable, VaultError, BrowserLaunchError, NetworkDown)):
        return FailureClass.SYSTEMIC
    return FailureClass.SITE


class UpliftHarness:
    """Supervises one account at a time with scope, write-ahead, proof and circuit-breaker controls."""

    def __init__(
        self,
        *,
        vault: VaultAdapter | None = None,
        state: StateStore,
        browser_factory: BrowserFactory,
        llm: Any | None = None,
        nav_llm: Any | None = None,
        captcha_solver: Any | None = None,
        policy: RunPolicy | None = None,
        flows_factory: Callable[..., Any] | None = None,
        network_check: Callable[[], bool] | None = None,
    ) -> None:
        self.vault = vault
        self.state = state
        self.llm = llm
        self.nav_llm = nav_llm
        self.captcha_solver = captcha_solver
        self.browser_factory = browser_factory
        self.policy = policy or RunPolicy()
        self.flows_factory = flows_factory or SiteFlows
        self.network_check = network_check or _default_network_check

    # -- batch -------------------------------------------------------------------

    def preflight(self) -> list[str]:
        """Check every dependency once. An empty list means it is safe to start."""
        problems: list[str] = []
        health = getattr(self.vault, "health", None)
        if health is not None:
            ok, message = health()
            if not ok:
                problems.append(f"vault: {message}")
        if self.policy.dry_run:
            return problems
        for name, client in (("local model", self.llm), ("navigation model", self.nav_llm)):
            check = getattr(client, "health", None)
            if check is not None:
                ok, message = check()
                if not ok:
                    problems.append(f"{name}: {message}")
        if not self.network_check():
            problems.append("network: this machine cannot reach the internet")
        try:
            self.browser_factory.open_session(pinned_domain="preflight.invalid", headless=self.policy.headless).close()
        except BrowserLaunchError as exc:
            problems.append(f"browser: {exc}")
        return problems

    def run_batch(
        self,
        targets: list[AccountTarget] | tuple[AccountTarget, ...],
        *,
        limit: int | None = None,
        resume: bool = True,
        progress_cb: Callable[[int, int, str], None] | None = None,
    ) -> BatchResult:
        deduped = _dedupe_targets(targets)
        self.state.seed_targets(deduped)
        run_id = self.state.start_run(self.policy)
        results: list[AccountResult] = []
        already_done = 0
        halt_reason: str | None = None
        breaker = _Breaker()
        total = len(deduped)

        def progress(done: int, label: str) -> None:
            if progress_cb:
                progress_cb(done, total, label)

        try:
            progress(0, "Checking vault, planner, and browser...")
            problems = self.preflight()
            if problems:
                halt_reason = "preflight:" + "; ".join(problems)
            else:
                effective_workers = (
                    max(1, int(self.policy.workers))
                    if (
                        self.policy.headless
                        and not self.policy.pause_on_captcha
                        and not self.policy.dry_run
                        and not self.policy.cdp_url
                    )
                    else 1
                )
                work_items: list[tuple[int, AccountTarget]] = []
                for idx, target in enumerate(deduped, 1):
                    if limit is not None and len(work_items) >= limit:
                        break
                    if resume:
                        needed, why = self.state.needs_processing(
                            target.item_id, self.policy, current_domain=target.registrable_domain
                        )
                        if not needed:
                            already_done += 1
                            progress(idx, f"[{idx}/{total}] {target.registrable_domain} ({why})")
                            continue
                    work_items.append((idx, target))

                if effective_workers <= 1 or len(work_items) <= 1:
                    for idx, target in work_items:
                        progress(idx - 1, f"[{idx}/{total}] {target.registrable_domain}: working...")
                        result = self.process_account(run_id, target)
                        results.append(result)
                        progress(idx, f"[{idx}/{total}] {target.registrable_domain} -> {result.state.value}")
                        halt_reason = self._breaker_check(result, breaker)
                        if halt_reason:
                            break
                else:
                    # Release the main thread's preflight browser before worker threads spin up their own.
                    close_thread = getattr(self.browser_factory, "close_thread", None)
                    if callable(close_thread):
                        close_thread()
                    work_q: queue.Queue[tuple[int, AccountTarget]] = queue.Queue()
                    for item in work_items:
                        work_q.put(item)
                    stop_event = threading.Event()
                    state_lock = threading.Lock()
                    completed_count = already_done

                    def _worker() -> None:
                        nonlocal halt_reason, completed_count
                        try:
                            while not stop_event.is_set():
                                try:
                                    idx, target = work_q.get_nowait()
                                except queue.Empty:
                                    return
                                if stop_event.is_set():
                                    return
                                with state_lock:
                                    done_before = completed_count
                                progress(
                                    done_before,
                                    f"[{idx}/{total}] {target.registrable_domain}: working...",
                                )
                                result = self.process_account(run_id, target)
                                need_preflight = False
                                maybe_halt: str | None = None
                                with state_lock:
                                    results.append(result)
                                    completed_count += 1
                                    done_now = completed_count
                                    if halt_reason is None:
                                        maybe_halt, need_preflight = self._breaker_check_locked(result, breaker)
                                        if maybe_halt and not need_preflight:
                                            halt_reason = maybe_halt
                                            stop_event.set()
                                if need_preflight and not stop_event.is_set():
                                    problems = self.preflight()
                                    final_halt = ("dependency_down:" + "; ".join(problems)) if problems else maybe_halt
                                    if final_halt:
                                        with state_lock:
                                            if halt_reason is None:
                                                halt_reason = final_halt
                                                stop_event.set()
                                progress(
                                    done_now, f"[{idx}/{total}] {target.registrable_domain} -> {result.state.value}"
                                )
                        except BaseException as exc:  # noqa: BLE001 - never silently drop a crashed worker
                            with state_lock:
                                if halt_reason is None:
                                    halt_reason = f"worker_error:{type(exc).__name__}"
                                    stop_event.set()
                        finally:
                            ct = getattr(self.browser_factory, "close_thread", None)
                            if callable(ct):
                                ct()

                    n_workers = min(effective_workers, len(work_items))
                    threads = [
                        threading.Thread(target=_worker, name=f"rotato-w{i + 1}", daemon=True) for i in range(n_workers)
                    ]
                    for t in threads:
                        t.start()
                    try:
                        for t in threads:
                            t.join()
                    except BaseException:
                        # Stop and drain worker threads before finally closes StateStore/VaultAdapter.
                        stop_event.set()
                        for t in threads:
                            t.join(timeout=10.0)
                        raise
        finally:
            self.state.finish_run(run_id, halt_reason=halt_reason)
            closer = getattr(self.browser_factory, "close", None)
            if closer is not None:
                closer()
        return BatchResult(
            run_id=run_id,
            processed=len(results),
            halted=halt_reason is not None,
            halt_reason=halt_reason,
            results=tuple(results),
            already_done=already_done,
        )

    def _breaker_check_locked(self, result: AccountResult, breaker: _Breaker) -> tuple[str | None, bool]:
        """Update breaker counters fast under state_lock; return (halt_reason, needs_preflight)."""
        if result.failure_class is FailureClass.SAFETY:
            if result.state is not AccountState.NEEDS_HUMAN_RECOVERY:
                return f"secret_leak_guard:{result.item_id}", False
            if self.policy.halt_on_needs_human_recovery:
                return f"safety:{result.item_id}:{result.reason}", False
        need_preflight = False
        if result.failure_class is FailureClass.SYSTEMIC:
            breaker.systemic += 1
            need_preflight = True
            if breaker.systemic >= self.policy.max_consecutive_failures:
                return f"systemic_failures:{breaker.systemic} in a row, last: {result.reason}", True
        else:
            breaker.systemic = 0
        if result.state is AccountState.STAGED_UNVERIFIED:
            breaker.unverified += 1
            if breaker.unverified >= self.policy.max_unverified_per_run:
                return f"unverified_changes:{breaker.unverified} this run", False
        if result.state is AccountState.SKIPPED_LOCKED_OUT:
            breaker.lockouts += 1
            if breaker.lockouts >= self.policy.max_lockouts_per_run:
                return f"lockout:{result.item_id}:{result.reason}", False
        if result.state is AccountState.SKIPPED_LOGIN_REJECTED:
            breaker.rejected += 1
            if breaker.rejected >= self.policy.max_consecutive_rejections:
                return f"consecutive_login_rejections:{breaker.rejected}", False
        elif result.signed_in:
            breaker.rejected = 0
        return None, need_preflight

    def _breaker_check(self, result: AccountResult, breaker: _Breaker) -> str | None:
        """Decide whether the batch must stop. Ordinary per-site failures never stop it."""
        halt, need_preflight = self._breaker_check_locked(result, breaker)
        if need_preflight:
            problems = self.preflight()
            if problems:
                return "dependency_down:" + "; ".join(problems)
        return halt

    def probe(
        self,
        targets: list[AccountTarget] | tuple[AccountTarget, ...],
        *,
        limit: int | None = None,
        progress_cb: Callable[[int, int, str], None] | None = None,
    ) -> list[tuple[AccountTarget, str]]:
        """Visit each site and report whether a sign-in form can be found. No credentials, no changes."""
        deduped = _dedupe_targets(targets)
        self.state.seed_targets(deduped)
        selected = deduped[:limit] if limit is not None else deduped
        findings: list[tuple[AccountTarget, str]] = []
        try:
            for idx, target in enumerate(selected, 1):
                if progress_cb:
                    progress_cb(idx - 1, len(selected), f"[{idx}/{len(selected)}] probing {target.registrable_domain}")
                box = SecretBox()
                outcome = "ERROR"
                try:
                    scope = evaluate_url_scope(target.primary_url, self.policy.extra_denied_domains)
                    if not scope.allowed:
                        outcome = f"OUT_OF_SCOPE:{scope.reason}"
                    else:
                        session = self._open_session(target)
                        try:
                            flows = self.flows_factory(
                                session=session,
                                target=target,
                                secret_box=box,
                                policy=self.policy,
                                record=lambda *args, **kwargs: None,
                                planner=None,
                                nav_planner=self.nav_llm or self.llm,
                                captcha_solver=self.captcha_solver,
                                deadline=time.monotonic() + min(self.policy.account_timeout_s, 150),
                            )
                            located = flows.locate_login()
                        finally:
                            session.close()
                        if isinstance(located, LoginResult):
                            outcome = f"{located.outcome.value}:{located.reason}"
                        else:
                            outcome = "IDENTIFIER_FIRST" if located[1].identifier_first else "LOGIN_FORM"
                except Exception as exc:  # noqa: BLE001 - a probe must never stop the sweep
                    outcome = f"ERROR:{type(exc).__name__}:{box.scrub_text(str(exc))[:120]}"
                self.state.set_probe_outcome(target.item_id, outcome)
                findings.append((target, outcome))
        finally:
            closer = getattr(self.browser_factory, "close", None)
            if closer is not None:
                closer()
        return findings

    # -- one account ---------------------------------------------------------------

    def process_account(self, run_id: str, target: AccountTarget) -> AccountResult:
        box = SecretBox()

        def record(phase: str, action: str, outcome: str, detail: str = "", ref: str | None = None) -> None:
            self.state.record_step(
                run_id=run_id,
                item_id=target.item_id,
                phase=phase,
                action=action,
                target_ref=ref,
                outcome=outcome,
                detail=detail,
                secret_box=box,
            )

        ctx = _Account(
            run_id=run_id,
            target=target,
            box=box,
            deadline=time.monotonic() + self.policy.account_timeout_s,
            record=record,
        )
        try:
            return self._process(ctx)
        except Exception as exc:  # noqa: BLE001 - every failure must end in a recorded, classified state
            failure = _failure_class(exc)
            reason = box.scrub_text(f"{type(exc).__name__}: {exc}")[:300]
            # A stored-but-unproven password must stay visible as such, never be reported as "nothing happened".
            state = AccountState.STAGED_UNVERIFIED if ctx.staged else AccountState.FAILED_TRANSIENT
            try:
                return self._finish(ctx, state, reason, failure)
            except Exception:  # noqa: BLE001 - last resort when even the ledger write fails
                return AccountResult(target.item_id, state, "state_store_write_failed", FailureClass.SYSTEMIC)
        finally:
            box.clear()

    def _finish(
        self,
        ctx: _Account,
        state: AccountState,
        reason: str,
        failure: FailureClass | None = None,
        **flags: Any,
    ) -> AccountResult:
        if failure is None:
            if ctx.safety:
                failure = FailureClass.SAFETY
            elif state is AccountState.NEEDS_HUMAN_RECOVERY:
                failure = FailureClass.SAFETY
            elif ctx.systemic:
                failure = FailureClass.SYSTEMIC
            elif state.category in {"completed", "updated", "skipped"}:
                failure = FailureClass.NONE
            else:
                failure = FailureClass.SITE
        elif ctx.safety:
            failure = FailureClass.SAFETY
        if ctx.notes:
            reason = f"{reason} [{'; '.join(ctx.notes)}]"
        archived = False
        if (
            self.policy.archive_non_functional
            and not self.policy.dry_run
            and not ctx.staged
            and ctx.staged_totp is None
            and is_archivable_non_functional(state, reason)
            and hasattr(self.vault, "archive_item")
        ):
            try:
                self.vault.archive_item(ctx.target.item_id, ctx.target.vault_id)
                archived = True
                ctx.record("ARCHIVE", "archive_item", "ok", f"non_functional:{state.value}")
            except VaultError as exc:
                ctx.record("ARCHIVE", "archive_item", "error", str(exc)[:160])
        if archived:
            flags["archived_in_vault"] = True
        self.state.update_account(
            ctx.target.item_id,
            state=state,
            reason=reason,
            staged_in_vault=ctx.staged,
            failure_class=failure,
            secret_box=ctx.box,
            **flags,
        )
        return AccountResult(ctx.target.item_id, state, ctx.box.scrub_text(reason)[:300], failure, ctx.signed_in)

    def _open_session(
        self,
        target: AccountTarget,
        *,
        headless: bool | None = None,
        clean_context: bool = False,
    ) -> BrowserSession:
        # A login item can legitimately span domains (a shop and its account portal). Only domains the
        # user already saved on that same vault item (or explicitly allowlisted) are added, and global denylist applies.
        allowed: list[str] = []
        for url in target.urls:
            decision = evaluate_url_scope(url, self.policy.extra_denied_domains)
            if decision.allowed and decision.registrable_domain not in {target.registrable_domain, *allowed}:
                allowed.append(decision.registrable_domain)
        for extra in self.policy.extra_allowed_domains:
            decision = evaluate_url_scope(f"https://{extra.strip().lstrip('.')}/", self.policy.extra_denied_domains)
            if decision.allowed and decision.host not in {target.registrable_domain, *allowed}:
                allowed.append(decision.host)
        kwargs: dict[str, Any] = {
            "pinned_domain": target.registrable_domain,
            "extra_allowed_domains": tuple(allowed),
            "extra_denied_domains": self.policy.extra_denied_domains,
            "headless": self.policy.headless if headless is None else headless,
        }
        if clean_context:
            import inspect

            sig = inspect.signature(self.browser_factory.open_session)
            if "clean_context" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            ):
                kwargs["clean_context"] = True
        return self.browser_factory.open_session(**kwargs)

    def _flows(self, ctx: _Account, session: BrowserSession, deadline: float | None = None) -> Any:
        return self.flows_factory(
            session=session,
            target=ctx.target,
            secret_box=ctx.box,
            policy=self.policy,
            record=ctx.record,
            planner=self.llm,
            nav_planner=self.nav_llm or self.llm,
            captcha_solver=self.captcha_solver,
            deadline=deadline or ctx.deadline,
            submission_budget=ctx.budget,
        )

    def _process(self, ctx: _Account) -> AccountResult:
        target, box = ctx.target, ctx.box

        # 1. Fast scope check on manifest entry before touching vault.
        scope = evaluate_url_scope(target.primary_url, extra_denied_domains=self.policy.extra_denied_domains)
        if not scope.allowed:
            return self._finish(ctx, AccountState.SKIPPED_OUT_OF_SCOPE, scope.reason)

        # 2. Live credentials. Identity values are scrubbed case-insensitively from prompts, SQLite and logs.
        creds = self.vault.read_account_credentials(target.item_id, target.vault_id)
        if creds.username:
            box.register(SecretHandle.USERNAME, creds.username, redact=True, ignore_case=True)
        if creds.email:
            box.register(SecretHandle.EMAIL, creds.email, redact=True, ignore_case=True)
        if creds.current_password:
            box.register(SecretHandle.CURRENT_PASSWORD, creds.current_password, redact=True)
        self.state.scrub_account_metadata(target.item_id, box)

        # Re-derive scope and domain allowlist from the live vault item, never trusting a stale manifest.
        live_urls = getattr(creds, "urls", None)
        if live_urls is not None:
            if not live_urls:
                return self._finish(ctx, AccountState.SKIPPED_OUT_OF_SCOPE, "no_live_urls_in_vault")
            live_scope = evaluate_url_scope(live_urls[0], extra_denied_domains=self.policy.extra_denied_domains)
            if not live_scope.allowed:
                return self._finish(ctx, AccountState.SKIPPED_OUT_OF_SCOPE, live_scope.reason)
            target = replace(
                target,
                primary_url=live_urls[0],
                primary_host=live_scope.host,
                registrable_domain=live_scope.registrable_domain,
                urls=tuple(live_urls),
            )
            ctx.target = target
            scope = live_scope

        staged_totp_uri = getattr(creds, "staged_totp_uri", None)
        if (creds.existing_totp_uri or "").startswith("otpauth://"):
            ctx.existing_totp = parse_otpauth_uri(creds.existing_totp_uri)
        if staged_totp_uri:
            box.add_sensitive(staged_totp_uri)
            ctx.staged_totp = parse_otpauth_uri(staged_totp_uri)
            box.add_sensitive(ctx.staged_totp.secret_b32)

        row = self.state.get_account_row(target.item_id) or {}
        row_state = parse_state(row.get("state"))
        already_rotated = bool(getattr(creds, "already_rotated", False))
        ctx.already_rotated = already_rotated or row_state is AccountState.COMPLETED_PASSWORD_ROTATED
        # Crash after vault promotion removed the staged field, before SQLite recorded COMPLETED: do not rotate again.
        if (
            (row.get("promotion_pending") or row_state in {AccountState.VERIFYING, AccountState.STAGED})
            and not creds.staged_new_password
            and already_rotated
        ):
            if not staged_totp_uri:
                return self._finish(
                    ctx,
                    AccountState.COMPLETED_PASSWORD_ROTATED,
                    "reconciled_completed_promotion_from_vault_marker",
                    promotion_pending=False,
                    totp_pending=False,
                )
            self.state.update_account(
                target.item_id,
                state=AccountState.VERIFYING,
                phase=Phase.VERIFY_LOGIN.value,
                promotion_pending=False,
                totp_pending=True,
                increment_recovery_attempts=True,
                reason="reconciling_staged_totp_after_completed_promotion",
                secret_box=box,
            )
            return self._reconcile(ctx, confirmed=False, probe_url=str(row.get("auth_probe_url") or ""))

        unfinished = bool(creds.staged_new_password or staged_totp_uri)
        if row_state is AccountState.COMPLETED_PASSWORD_ROTATED and not unfinished:
            # Password was already rotated and staged TOTP is no longer in vault: preserve completion, never re-rotate.
            return self._finish(
                ctx,
                AccountState.COMPLETED_PASSWORD_ROTATED,
                "already_rotated_staged_totp_cleared_in_vault",
                totp_pending=False,
            )
        if (creds.existing_totp_uri or creds.has_passkey) and not unfinished:
            return self._finish(ctx, AccountState.SKIPPED_HAS_MFA, "existing_totp_or_passkey_in_vault")

        if self.policy.dry_run:
            ctx.record("DRY_RUN", "preflight", "ok", f"eligible domain={scope.registrable_domain}")
            return AccountResult(target.item_id, AccountState.PENDING, "dry_run_eligible")

        # 3. Unfinished business from an earlier run comes first, and is verify-only: nothing new is typed.
        if unfinished:
            if creds.staged_new_password:
                box.register(SecretHandle.NEW_PASSWORD, creds.staged_new_password, redact=True)
                ctx.staged = True
            self.state.update_account(
                target.item_id,
                state=AccountState.VERIFYING,
                phase=Phase.VERIFY_LOGIN.value,
                staged_in_vault=ctx.staged,
                totp_pending=bool(ctx.staged_totp),
                increment_recovery_attempts=True,
                reason="found_staged_secret_from_earlier_run",
                secret_box=box,
            )
            return self._reconcile(ctx, confirmed=False, probe_url=str(row.get("auth_probe_url") or ""))

        if not creds.current_password:
            return self._finish(ctx, AccountState.SKIPPED_UNSUPPORTED_AUTH, "no_password_in_vault")
        if not (creds.username or creds.email):
            return self._finish(ctx, AccountState.SKIPPED_UNSUPPORTED_AUTH, "no_username_or_email_in_vault")

        self.state.update_account(
            target.item_id,
            state=AccountState.IN_PROGRESS,
            phase=Phase.LOGIN.value,
            increment_attempts=True,
            reason="signing_in",
            secret_box=box,
        )

        # 4. One isolated browser session: sign in, find the form, change the password, maybe enrol TOTP.
        nav: NavResult | None = None
        change: ChangeResult | None = None
        session_error = ""
        session: BrowserSession | None = self._open_session(target)
        try:
            flows = self._flows(ctx, session)
            login = flows.login(SecretHandle.CURRENT_PASSWORD)
            want_headed_captcha = (
                self.policy.headless
                and self.policy.pause_on_captcha
                and login.outcome is LoginOutcome.CAPTCHA
                and _display_available()
            )
            want_headed_fallback = (
                self.policy.headless
                and self.policy.headed_fallback_on_bot_wall
                and _is_headless_bot_wall(login)
                and _display_available()
            )
            if want_headed_captcha or want_headed_fallback:
                ctx.record(
                    Phase.LOGIN.value,
                    "headed_captcha_assist" if want_headed_captcha else "headed_fallback",
                    "retry",
                    login.reason,
                )
                ctx.use_headed = True
                session.close()
                session = None
                session = self._open_session(target, headless=False)
                flows = self._flows(ctx, session)
                login = flows.login(SecretHandle.CURRENT_PASSWORD)
            ctx.record(Phase.LOGIN.value, "login_result", login.outcome.value, login.reason)
            if not login.accepted:
                if (
                    login.outcome is LoginOutcome.OFF_DOMAIN
                    and not login.submitted
                    and login.redirect_url
                    and hasattr(self.vault, "add_website_url")
                ):
                    redir = is_safe_redirect_domain_update(
                        login.redirect_url, extra_denied_domains=self.policy.extra_denied_domains
                    )
                    if redir.allowed and redir.host and redir.registrable_domain:
                        new_origin = f"https://{redir.host}/"
                        try:
                            self.vault.add_website_url(target.item_id, target.vault_id, new_origin)
                            ctx.record(
                                Phase.LOGIN.value,
                                "domain_updated",
                                "ok",
                                f"{target.registrable_domain}->{redir.registrable_domain}",
                            )
                            detail = f"domain_updated:{target.registrable_domain}->{redir.registrable_domain}"
                            return self._finish(ctx, AccountState.DOMAIN_UPDATED, f"{detail} ({new_origin})")
                        except Exception as exc:  # noqa: BLE001 - fall back to SKIPPED_OFF_DOMAIN if vault write fails
                            ctx.record(Phase.LOGIN.value, "domain_updated", "error", str(exc)[:160])
                if login.outcome is LoginOutcome.UNREACHABLE and not self.network_check():
                    raise NetworkDown("this machine cannot reach the internet")
                return self._finish(ctx, LOGIN_FAILURE_STATES[login.outcome], f"login:{login.reason}")
            ctx.signed_in = True

            self.state.update_account(
                target.item_id,
                state=AccountState.IN_PROGRESS,
                phase=Phase.NAVIGATE_SECURITY.value,
                reason="looking_for_change_password_form",
                secret_box=box,
            )
            nav = flows.reach_change_form()
            self.state.update_account(
                target.item_id,
                state=AccountState.IN_PROGRESS,
                phase=Phase.CHANGE_PASSWORD.value if nav.found else Phase.NAVIGATE_SECURITY.value,
                passkey_available=nav.passkey_offered or None,
                totp_available=nav.totp_offered or None,
                auth_probe_url=nav.url or None,
                reason=nav.reason,
                secret_box=box,
            )
            if nav.found:
                change = flows.change_password(lambda max_length: self._stage_new_password(ctx, max_length))
                ctx.record(
                    Phase.CHANGE_PASSWORD.value,
                    "change_result",
                    "submitted" if change.submitted else "not_submitted",
                    change.reason,
                )
            if (
                self.policy.enable_totp_enrollment
                and nav.totp_offered
                and self.llm is not None
                and not (change is not None and change.logged_out)
            ):
                self.state.update_account(
                    target.item_id,
                    state=AccountState.STAGED if ctx.staged else AccountState.IN_PROGRESS,
                    phase=Phase.ENROLL_TOTP.value,
                    reason="trying_authenticator_app_enrolment",
                    secret_box=box,
                )
                totp = flows.enroll_totp(lambda config, codes: self._stage_totp(ctx, config, codes))
                ctx.record(Phase.ENROLL_TOTP.value, "enrol_result", "staged" if totp.staged else "none", totp.reason)
        except Exception as exc:  # noqa: BLE001
            if not (ctx.staged or ctx.staged_totp):
                raise  # nothing was typed or stored: an ordinary failure, handled by the caller
            # Something broke after the new secret existed. Do not unwind; preserve safety/systemic class and reconcile.
            exc_class = _failure_class(exc)
            if exc_class is FailureClass.SAFETY:
                ctx.safety = True
            elif exc_class is FailureClass.SYSTEMIC:
                ctx.systemic = True
            session_error = box.scrub_text(f"{type(exc).__name__}: {exc}")[:160]
            ctx.notes.append(f"session_error:{session_error}")
        finally:
            if session is not None:
                session.close()

        # 5. Nothing was typed: nothing to prove, and no further sign-ins are spent on the account.
        if not ctx.staged and ctx.staged_totp is None:
            if nav is not None and not nav.found and nav.gate is not None:
                return self._finish(ctx, LOGIN_FAILURE_STATES[nav.gate], f"nav:{nav.reason}")
            reason = change.reason if change is not None else (nav.reason if nav is not None else "no_change")
            return self._finish(ctx, AccountState.FAILED_NO_CHANGE, f"signed_in_but_not_changed:{reason}")

        probe_url = (change.probe_url if change is not None else "") or (nav.url if nav is not None else "")
        return self._reconcile(ctx, confirmed=bool(change and change.confirmed), probe_url=probe_url)

    # -- write-ahead hooks -----------------------------------------------------------

    def _stage_new_password(self, ctx: _Account, max_length: int) -> None:
        """Called by the flows immediately before the first keystroke of the new password."""
        if ctx.box.has(SecretHandle.NEW_PASSWORD):
            return
        if max_length and max_length < MIN_PASSWORD_LENGTH:
            raise SecretFillRefused(f"site_limits_passwords_to_{max_length}_characters")
        password = generate_strong_password(self.policy.password_length, max_length=max_length)
        ctx.box.add_sensitive(password)
        self.vault.stage_new_password(ctx.target.item_id, ctx.target.vault_id, password)
        # Only now may it be typed: the handle becomes available after the vault write is read back.
        ctx.box.register(SecretHandle.NEW_PASSWORD, password, redact=True)
        ctx.staged = True
        self.state.update_account(
            ctx.target.item_id,
            state=AccountState.STAGED,
            phase=Phase.CHANGE_PASSWORD.value,
            staged_in_vault=True,
            reason="new_password_stored_in_vault_before_typing",
            secret_box=ctx.box,
        )
        ctx.record(Phase.CHANGE_PASSWORD.value, "stage_new_password", "ok", f"length={len(password)}")

    def _stage_totp(self, ctx: _Account, config: TotpConfig, recovery_codes: tuple[str, ...]) -> None:
        uri = config.to_otpauth_uri()
        ctx.box.add_sensitive(uri)
        ctx.box.add_sensitive(config.secret_b32)
        for code in recovery_codes:
            ctx.box.add_sensitive(code)
        self.vault.stage_totp(ctx.target.item_id, ctx.target.vault_id, uri, recovery_codes)
        ctx.staged_totp = config
        self.state.update_account(
            ctx.target.item_id,
            state=AccountState.STAGED if ctx.staged else AccountState.IN_PROGRESS,
            phase=Phase.ENROLL_TOTP.value,
            totp_pending=True,
            reason="totp_setup_key_staged_in_vault",
            secret_box=ctx.box,
        )
        ctx.record(Phase.ENROLL_TOTP.value, "stage_totp", "ok", f"recovery_codes={len(recovery_codes)}")

    # -- proof -----------------------------------------------------------------------

    def _reconcile(self, ctx: _Account, *, confirmed: bool, probe_url: str) -> AccountResult:
        """Establish, with fresh browsers, which password the site now holds, and make vault agree."""
        target, box = ctx.target, ctx.box
        self.state.update_account(
            target.item_id,
            state=AccountState.VERIFYING,
            phase=Phase.VERIFY_LOGIN.value,
            staged_in_vault=ctx.staged,
            totp_pending=bool(ctx.staged_totp),
            reason="proving_which_password_the_site_holds",
            secret_box=box,
        )
        totp = ctx.staged_totp or ctx.existing_totp

        new_verdict: Verdict | None = None
        if ctx.staged and box.has(SecretHandle.NEW_PASSWORD):
            new_verdict = self._verify(ctx, SecretHandle.NEW_PASSWORD, totp, probe_url, confirmed)
            if new_verdict.locked_out:
                return self._finish(
                    ctx,
                    AccountState.NEEDS_HUMAN_RECOVERY,
                    "account_locked_out_during_verification_both_passwords_kept",
                    FailureClass.SAFETY,
                    totp_pending=bool(ctx.staged_totp),
                )
            if new_verdict.proven:
                self.state.update_account(
                    target.item_id,
                    state=AccountState.VERIFYING,
                    phase=Phase.VERIFY_LOGIN.value,
                    promotion_pending=True,
                    reason="promoting_proven_password_in_vault",
                    secret_box=box,
                )
                self.vault.promote_staged_password(target.item_id, target.vault_id, box.get(SecretHandle.NEW_PASSWORD))
                ctx.staged = False
                both = self._promote_totp_if_proven(ctx, new_verdict)
                state = AccountState.COMPLETED_TOTP_AND_PASSWORD if both else AccountState.COMPLETED_PASSWORD_ROTATED
                return self._finish(
                    ctx,
                    state,
                    f"new_password_proven_and_promoted:{new_verdict.reason}",
                    totp_enrolled=both or None,
                    promotion_pending=False,
                    totp_pending=bool(ctx.staged_totp),
                )

        old_verdict = self._verify(ctx, SecretHandle.CURRENT_PASSWORD, totp, probe_url, confirmed=False)
        if old_verdict.locked_out:
            return self._finish(
                ctx,
                AccountState.NEEDS_HUMAN_RECOVERY,
                "account_locked_out_during_reconciliation_both_passwords_kept",
                FailureClass.SAFETY,
                totp_pending=bool(ctx.staged_totp),
            )
        if old_verdict.proven:
            if ctx.staged:
                # Only retire staged -> archived when the new password was explicitly rejected by the site.
                # If new-password login timed out or was inconclusive (e.g. async replication lag), keep staged.
                if new_verdict is None or not new_verdict.rejected:
                    new_reason = new_verdict.reason if new_verdict else "not_tested"
                    return self._finish(
                        ctx,
                        AccountState.STAGED_UNVERIFIED,
                        f"old_password_worked_but_new_password_unresolved_both_kept:new={new_reason}",
                        totp_pending=bool(ctx.staged_totp),
                    )
                self.vault.clear_staged_password(
                    target.item_id, target.vault_id, expected=box.get(SecretHandle.NEW_PASSWORD)
                )
                ctx.staged = False
            if self._promote_totp_if_proven(ctx, old_verdict):
                if ctx.already_rotated:
                    return self._finish(
                        ctx,
                        AccountState.COMPLETED_TOTP_AND_PASSWORD,
                        "totp_proven_after_password_rotation",
                        totp_enrolled=True,
                        totp_pending=False,
                    )
                return self._finish(
                    ctx,
                    AccountState.COMPLETED_TOTP_ONLY,
                    "totp_proven_password_unchanged",
                    totp_enrolled=True,
                    totp_pending=False,
                )
            if ctx.staged_totp is not None:
                if ctx.already_rotated:
                    return self._finish(
                        ctx,
                        AccountState.COMPLETED_PASSWORD_ROTATED,
                        "password_rotated_totp_setup_key_still_staged_in_uplift_staged_totp",
                        totp_pending=True,
                    )
                return self._finish(
                    ctx,
                    AccountState.STAGED_UNVERIFIED,
                    "password_unchanged_totp_setup_key_still_staged_in_uplift_staged_totp",
                    totp_pending=True,
                )
            return self._finish(
                ctx,
                AccountState.FAILED_NO_CHANGE,
                "password_unchanged_old_one_still_signs_in",
                totp_pending=False,
            )

        if not ctx.staged:
            # Only an authenticator setup key was stored, and it is still stored. Keep it visible for resume/handoff.
            return self._finish(
                ctx,
                AccountState.STAGED_UNVERIFIED,
                f"totp_setup_key_kept_unconfirmed:{old_verdict.reason}",
                totp_pending=True,
            )
        if new_verdict is not None and new_verdict.rejected and old_verdict.rejected:
            return self._finish(
                ctx,
                AccountState.NEEDS_HUMAN_RECOVERY,
                "site_rejected_both_passwords_both_kept_in_vault",
                totp_pending=bool(ctx.staged_totp),
            )
        new_reason = new_verdict.reason if new_verdict else "not_tested"
        return self._finish(
            ctx,
            AccountState.STAGED_UNVERIFIED,
            f"both_passwords_kept:new={new_reason};old={old_verdict.reason}",
            totp_pending=bool(ctx.staged_totp),
        )

    def _promote_totp_if_proven(self, ctx: _Account, verdict: Verdict) -> bool:
        """An authenticator enrolment counts only if the site asked for a code and accepted ours."""
        if ctx.staged_totp is None:
            return False
        if not verdict.totp_used:
            ctx.notes.append("totp_setup_key_kept_in_uplift_staged_totp_site_did_not_ask_for_a_code")
            return False
        self.vault.promote_staged_totp(ctx.target.item_id, ctx.target.vault_id, ctx.staged_totp.to_otpauth_uri())
        ctx.staged_totp = None
        return True

    def _probe_denies_unauthenticated(self, ctx: _Account, probe_url: str) -> bool:
        """Verify that an anonymous browser cannot load `probe_url` as an authenticated page."""
        if probe_url in ctx.probe_control:
            return ctx.probe_control[probe_url]
        session: BrowserSession | None = None
        try:
            session = self._open_session(ctx.target, headless=False if ctx.use_headed else None, clean_context=True)
            flows = self._flows(ctx, session, deadline=max(ctx.deadline, time.monotonic() + 45))
            # If the unauthenticated session sees an authenticated page, the probe URL is NOT proof of login.
            anon_accessible = bool(flows.probe_authenticated(probe_url))
            denies = not anon_accessible
        except Exception:  # noqa: BLE001 - if we cannot prove unauthenticated denial, do not trust the probe
            denies = False
        finally:
            if session is not None:
                session.close()
        ctx.probe_control[probe_url] = denies
        return denies

    def _verify(
        self,
        ctx: _Account,
        handle: SecretHandle,
        totp: TotpConfig | None,
        probe_url: str,
        confirmed: bool,
    ) -> Verdict:
        """Sign in once with one password in a brand-new browser context and say what was proven."""
        if not ctx.box.has(handle):
            return Verdict(False, False, "password_not_available")
        session: BrowserSession | None = None
        try:
            session = self._open_session(ctx.target, headless=False if ctx.use_headed else None, clean_context=True)
            # Proof must not be starved by a slow main session.
            flows = self._flows(ctx, session, deadline=max(ctx.deadline, time.monotonic() + 150))
            result: LoginResult = flows.login(handle, totp=totp, phase=Phase.VERIFY_LOGIN)
            want_verify_captcha = (
                self.policy.headless
                and not ctx.use_headed
                and self.policy.pause_on_captcha
                and result.outcome is LoginOutcome.CAPTCHA
                and _display_available()
            )
            want_verify_fallback = (
                self.policy.headless
                and not ctx.use_headed
                and self.policy.headed_fallback_on_bot_wall
                and _is_headless_bot_wall(result)
                and _display_available()
            )
            if want_verify_captcha or want_verify_fallback:
                ctx.record(
                    Phase.VERIFY_LOGIN.value,
                    "headed_captcha_assist" if want_verify_captcha else "headed_fallback",
                    "retry",
                    result.reason,
                )
                ctx.use_headed = True
                session.close()
                session = None
                session = self._open_session(ctx.target, headless=False, clean_context=True)
                flows = self._flows(ctx, session, deadline=max(ctx.deadline, time.monotonic() + 150))
                result = flows.login(handle, totp=totp, phase=Phase.VERIFY_LOGIN)
            ctx.record(Phase.VERIFY_LOGIN.value, f"verify_{handle.value.lower()}", result.outcome.value, result.reason)
            if result.outcome is LoginOutcome.LOCKOUT:
                return Verdict(False, False, f"lockout:{result.reason}", result.totp_used, locked_out=True)
            if result.outcome is LoginOutcome.ACCEPTED:
                return Verdict(True, False, "signed_in_page_with_sign_out", result.totp_used)
            if result.outcome is LoginOutcome.ACCEPTED_WEAK:
                if confirmed and handle is SecretHandle.NEW_PASSWORD:
                    return Verdict(True, False, "sign_in_accepted_and_site_had_confirmed_change", result.totp_used)
                if (
                    probe_url
                    and flows.probe_authenticated(probe_url)
                    and self._probe_denies_unauthenticated(ctx, probe_url)
                ):
                    return Verdict(True, False, "sign_in_accepted_and_private_page_loaded", result.totp_used)
                return Verdict(False, False, "sign_in_looked_accepted_but_unproven", result.totp_used)
            if result.outcome is LoginOutcome.REJECTED:
                return Verdict(False, True, f"rejected:{result.reason}", result.totp_used)
            return Verdict(False, False, f"{result.outcome.value.lower()}:{result.reason}"[:120], result.totp_used)
        except (PlannerUnavailable, BrowserLaunchError, NetworkDown, VaultError) as exc:
            ctx.systemic = True
            return Verdict(False, False, f"infrastructure:{type(exc).__name__}")
        except SecretLeakError:
            raise
        except AccountTimeout:
            return Verdict(False, False, "error:verification_timed_out")
        except Exception as exc:  # noqa: BLE001 - an unproven result is still a result
            return Verdict(False, False, f"error:{type(exc).__name__}")
        finally:
            if session is not None:
                session.close()


def halt_explanation(halt_reason: str | None) -> str:
    if not halt_reason:
        return ""
    code, _, detail = halt_reason.partition(":")
    return f"{HALT_EXPLANATIONS.get(code, code)}: {detail}" if detail else HALT_EXPLANATIONS.get(code, code)
