"""Bounded model-driven loop, used only where deterministic code could not find the way.

The model proposes one action at a time. Everything that matters is decided here in code: which
actions exist, which elements may be clicked, where a secret may be typed and how often, when the
goal is actually reached, and when to give up.
"""

from __future__ import annotations

import re
import time
from collections import Counter
from dataclasses import dataclass
from typing import Any, Callable, Protocol

from rotato.browser import ActionFailed, BrowserSession, SecretFillRefused
from rotato.classify import DANGEROUS_CLICK_RE, password_role
from rotato.llm_client import PlannerError, PlannerUnavailable
from rotato.models import (
    PASSWORD_HANDLES,
    ActionType,
    AgentAction,
    PageElement,
    PageSnapshot,
    Phase,
    RunPolicy,
    SecretHandle,
)
from rotato.redaction import SecretBox

CONFIRM_CLICK_RE = re.compile(r"\b(confirm|yes|ok(ay)?|continue|proceed|submit|agree|accept|do it)\b", re.I)
ACTIVATION_KEYS = frozenset({"Enter", "Space"})


def _is_dangerous_target(target: PageElement, snapshot: PageSnapshot) -> bool:
    if DANGEROUS_CLICK_RE.search(target.descriptor):
        return True
    if target.in_dialog and CONFIRM_CLICK_RE.search(target.descriptor):
        dialog_context = snapshot.dialog_text or " ".join(snapshot.headings)
        if DANGEROUS_CLICK_RE.search(dialog_context):
            return True
    return False


# How many times one handle may be typed in a single phase. A model that keeps retyping a password
# is a model that keeps submitting it; the cap is what protects the account from a lockout.
DEFAULT_FILL_CAPS: dict[SecretHandle, int] = {
    SecretHandle.USERNAME: 2,
    SecretHandle.EMAIL: 2,
    SecretHandle.CURRENT_PASSWORD: 1,
    SecretHandle.NEW_PASSWORD: 2,
    SecretHandle.TOTP_CODE: 2,
}


class Planner(Protocol):
    def next_action(
        self,
        *,
        phase: Phase,
        goal: str,
        snapshot: PageSnapshot,
        history: list[dict[str, Any]],
        available_handles: list[str],
        secret_box: SecretBox,
        max_parse_retries: int = 2,
    ) -> AgentAction: ...


class StepRecorder(Protocol):
    def __call__(self, phase: str, action: str, outcome: str, detail: str = "", ref: str | None = None) -> None: ...


@dataclass(frozen=True)
class AgentOutcome:
    ok: bool
    stop: str  # done_check | claimed | skip | fail | gate | budget | stuck | planner | no_planner | submitted
    reason: str = ""
    skip_code: str | None = None
    passkey_available: bool = False
    totp_available: bool = False
    filled: frozenset[SecretHandle] = frozenset()
    steps: int = 0


GateFn = Callable[[PageSnapshot], "AgentOutcome | None"]


class PhaseAgent:
    """Runs one bounded phase with a planner under deterministic controls."""

    def __init__(
        self,
        *,
        session: BrowserSession,
        secret_box: SecretBox,
        policy: RunPolicy,
        record: StepRecorder,
    ) -> None:
        self.session = session
        self.box = secret_box
        self.policy = policy
        self.record = record

    def run(
        self,
        *,
        planner: Planner | None,
        phase: Phase,
        goal: str,
        allowed_handles: tuple[SecretHandle, ...] = (),
        done_check: Callable[[PageSnapshot], bool] | None = None,
        gate: GateFn | None = None,
        max_steps: int | None = None,
        before_secret_fill: Callable[[SecretHandle, PageSnapshot, str], None] | None = None,
        on_extract_totp: Callable[[PageSnapshot], str] | None = None,
        handle_ready: Callable[[SecretHandle], bool] | None = None,
        fill_caps: dict[SecretHandle, int] | None = None,
        stop_after_password_actions: int | None = None,
    ) -> AgentOutcome:
        if planner is None:
            return AgentOutcome(False, "no_planner", "model_assistance_disabled")
        caps = {**DEFAULT_FILL_CAPS, **(fill_caps or {})}
        budget = max_steps or self.policy.max_steps_per_phase
        deadline = time.monotonic() + self.policy.phase_timeout_s
        history: list[dict[str, Any]] = []
        fills: Counter[SecretHandle] = Counter()
        repeats: Counter[tuple[str, str]] = Counter()
        unconfirmed_claims = 0
        consecutive_errors = 0
        actions_since_password: int | None = None
        passkey_seen = False
        totp_seen = False
        previous: PageSnapshot | None = None

        def outcome(
            ok: bool, stop: str, reason: str = "", skip_code: str | None = None, steps: int = 0
        ) -> AgentOutcome:
            return AgentOutcome(
                ok=ok,
                stop=stop,
                reason=reason,
                skip_code=skip_code,
                passkey_available=passkey_seen,
                totp_available=totp_seen,
                filled=frozenset(h for h, n in fills.items() if n),
                steps=steps,
            )

        for step in range(1, budget + 1):
            if time.monotonic() > deadline:
                return outcome(False, "budget", f"phase_timeout:{phase.value}", steps=step - 1)

            snapshot = self.session.snapshot(self.box)
            if history and previous is not None:
                history[-1]["effect"] = _effect(previous, snapshot)
            if gate is not None:
                gated = gate(snapshot)
                if gated is not None:
                    return gated
            if done_check is not None and done_check(snapshot):
                self.record(phase.value, "goal_reached", "ok", "confirmed_by_harness")
                return outcome(True, "done_check", "goal_confirmed_by_harness", steps=step - 1)
            if (
                stop_after_password_actions is not None
                and actions_since_password is not None
                and actions_since_password >= stop_after_password_actions
            ):
                return outcome(True, "submitted", "password_entered_and_submitted", steps=step - 1)

            available = [
                h.value
                for h in allowed_handles
                if fills[h] < caps.get(h, 1) and (handle_ready(h) if handle_ready else self.box.has(h))
            ]
            try:
                action = planner.next_action(
                    phase=phase,
                    goal=goal,
                    snapshot=snapshot,
                    history=history,
                    available_handles=available,
                    secret_box=self.box,
                    max_parse_retries=self.policy.max_parse_retries,
                )
            except PlannerUnavailable:
                raise
            except PlannerError as exc:
                self.record(phase.value, "planner", "bad_output", str(exc)[:200])
                return outcome(False, "planner", "planner_bad_output", steps=step)

            passkey_seen = passkey_seen or action.passkey_available
            totp_seen = totp_seen or action.totp_available
            previous = snapshot
            entry: dict[str, Any] = {"step": step, "action": action.action.value}
            target = snapshot.element(action.ref)
            if target is not None:
                entry["on"] = (target.label or target.text or target.kind)[:50]

            if action.action == ActionType.PHASE_DONE:
                if done_check is None:
                    self.record(phase.value, "phase_done", "claimed", action.reason)
                    return outcome(True, "claimed", action.reason, steps=step)
                unconfirmed_claims += 1
                self.record(phase.value, "phase_done", "unconfirmed", action.reason)
                if unconfirmed_claims >= 2:
                    return outcome(False, "fail", "goal_claimed_but_not_confirmed", steps=step)
                entry["result"] = "harness cannot confirm the goal is reached on this page; keep going or fail"
                history.append(entry)
                continue

            if action.action == ActionType.SKIP:
                self.record(phase.value, "skip", "skip", f"{action.skip_code}: {action.reason}")
                return outcome(False, "skip", action.reason or "planner_skip", (action.skip_code or "").upper(), step)

            if action.action == ActionType.FAIL:
                self.record(phase.value, "fail", "fail", action.reason)
                return outcome(False, "fail", action.reason or "planner_declared_failure", steps=step)

            if action.action in {ActionType.FILL_TEXT, ActionType.SELECT_OPTION}:
                # A model may never type or choose free values in the user's account.
                entry["result"] = "not permitted: free-text entry is disabled"
                self.record(phase.value, action.action.value, "denied", "free_text_disabled", action.ref)
                history.append(entry)
                consecutive_errors += 1
                if consecutive_errors >= 3:
                    return outcome(False, "stuck", "repeated_refused_actions", steps=step)
                continue

            if action.action == ActionType.EXTRACT_TOTP:
                result = on_extract_totp(snapshot) if on_extract_totp else "not_supported_in_this_phase"
                entry["result"] = result
                self.record(phase.value, "extract_totp", "ok" if result.startswith("ok") else "retry", result)
                history.append(entry)
                continue

            signature = (snapshot.fingerprint, f"{action.action.value}:{target.signature if target else action.value}")
            repeats[signature] += 1
            if repeats[signature] >= 3:
                self.record(phase.value, action.action.value, "stuck", "same_action_no_effect", action.ref)
                return outcome(False, "stuck", "repeated_action_without_effect", steps=step)

            try:
                if action.action == ActionType.FILL_SECRET:
                    handle = action.secret_handle
                    if handle is None or handle.value not in available:
                        raise SecretFillRefused("handle_not_available_in_this_phase")
                    if target is None:
                        raise ActionFailed("unknown_ref")
                    role = password_role(target)
                    if handle is SecretHandle.NEW_PASSWORD and role == "current":
                        raise SecretFillRefused("refused_new_password_in_current_password_field")
                    if handle is SecretHandle.CURRENT_PASSWORD and role in {"new", "confirm"}:
                        raise SecretFillRefused("refused_current_password_in_new_password_field")
                    if before_secret_fill is not None:
                        before_secret_fill(handle, snapshot, action.ref or "")
                    typed = self.session.fill_secret(action.ref or "", handle, self.box)
                    fills[handle] += 1
                    entry["handle"] = handle.value
                    if handle in PASSWORD_HANDLES and typed != len(self.box.get(handle)):
                        # The site shortened what was typed. Submitting would set a password nobody knows.
                        self.record(phase.value, "fill_secret", "truncated", f"handle={handle.value}", action.ref)
                        return outcome(False, "fail", "site_truncated_password", steps=step)
                    if handle in PASSWORD_HANDLES:
                        actions_since_password = 0
                    self.record(phase.value, "fill_secret", "ok", f"handle={handle.value}", action.ref)
                elif action.action == ActionType.CLICK:
                    if target is None:
                        raise ActionFailed("unknown_ref")
                    if _is_dangerous_target(target, snapshot):
                        raise SecretFillRefused("refused_dangerous_click")
                    self.session.click(action.ref or "")
                    if actions_since_password is not None:
                        actions_since_password += 1
                    self.record(phase.value, "click", "ok", action.reason, action.ref)
                elif action.action == ActionType.PRESS_KEY:
                    key = action.value or "Enter"
                    if key in ACTIVATION_KEYS and target is None:
                        raise SecretFillRefused("refused_untargeted_activation_key")
                    if target is not None and _is_dangerous_target(target, snapshot):
                        raise SecretFillRefused("refused_dangerous_key_action")
                    self.session.press_key(key, action.ref if target is not None else None)
                    if actions_since_password is not None:
                        actions_since_password += 1
                    self.record(phase.value, "press_key", "ok", key, action.ref)
                else:  # WAIT
                    self.session.wait(3500 if len(snapshot.elements) == 0 else 1500)
                    self.record(phase.value, "wait", "ok", action.reason)
                entry["result"] = "ok"
                consecutive_errors = 0
            except (ActionFailed, SecretFillRefused) as exc:
                consecutive_errors += 1
                message = self.box.scrub_text(str(exc))[:160]
                entry["result"] = f"error: {message}"
                self.record(phase.value, action.action.value, "retryable_error", message, action.ref)
                if consecutive_errors >= 3:
                    history.append(entry)
                    return outcome(False, "stuck", "three_actions_failed_in_a_row", steps=step)
            history.append(entry)

        return outcome(False, "budget", f"max_steps_exceeded:{phase.value}", steps=budget)


def _effect(before: PageSnapshot, after: PageSnapshot) -> str:
    if before.url != after.url:
        return "url_changed"
    if before.dialog_open != after.dialog_open:
        return "dialog_opened" if after.dialog_open else "dialog_closed"
    if before.fingerprint != after.fingerprint:
        return "page_changed"
    return "no_visible_change"
