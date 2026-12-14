"""Planner clients: local OpenAI-compatible endpoints, fallback chains, and CLI-backed planners.

All planners receive strictly redacted, opaque-handle JSON payloads produced via
``PageSnapshot.to_prompt_dict()`` and verified by ``SecretBox.assert_no_secrets()``.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from typing import Any, Sequence

import requests

from rotato.config import (
    DEFAULT_FALLBACK_MODELS,
    DEFAULT_LLM_BASE_URL,
    DEFAULT_LLM_MODEL,
    DEFAULT_REASONING_EFFORT,
)
from rotato.models import AgentAction, PageElement, PageSnapshot, Phase
from rotato.redaction import SecretBox
from rotato.scope import is_trusted_local_llm_url

# Optional $0-API-billing guard: blocks accidental paid API-credit prefixes unless opted in.
_PAID_MODEL_PREFIXES: tuple[str, ...] = ("api-", "openrouter/", "openai/", "anthropic/")
_REFUSAL_RE = re.compile(
    r"\b(i('?m| am) sorry|i cannot|i can'?t|unable to assist|cannot assist|cannot help with|"
    r"against my (guidelines|policy)|security policy|credential stuffing|unauthorized access)\b",
    re.I,
)


def is_allowed_zero_api_model(model: str) -> tuple[bool, str]:
    """Refuse paid API-billed model prefixes so runs stay on local inference or subscription gateways."""
    lowered = (model or "").strip().lower()
    if not lowered:
        return False, "empty_model_name"
    for prefix in _PAID_MODEL_PREFIXES:
        if lowered.startswith(prefix):
            return False, f"paid_api_model_prefix:{prefix}"
    return True, "local_or_subscription"


SYSTEM_PROMPT = """You help a deterministic security harness navigate one website. The harness signs in,
fills password forms and checks results itself. You are asked only when it cannot find the way.

You never see passwords or codes. To type one, use fill_secret with a handle the harness lists in
available_secret_handles (USERNAME, EMAIL, CURRENT_PASSWORD, NEW_PASSWORD, TOTP_CODE). You cannot type free text.

Reply with ONE JSON object and nothing else:
{"action": "click"|"fill_secret"|"press_key"|"wait"|"extract_totp"|"phase_done"|"skip"|"fail",
 "ref": "e12", "value": "Enter", "secret_handle": "CURRENT_PASSWORD", "reason": "short",
 "skip_code": "MFA_CHALLENGE"|"CAPTCHA"|"UNSUPPORTED_AUTH"|null,
 "passkey_available": false, "totp_available": false}

The page is a list of elements: ref, kind (password, username, otp, text, submit, button, link, checkbox,
select), label, and flags (in_dialog, cookie_banner, covered, disabled). Use only refs from the current
page; refs change after every action. recent_steps shows what each earlier action did; if a step says
no_visible_change, choose a different element instead of repeating it.

Rules:
1. Follow the goal for the current phase. Prefer elements flagged in_dialog when a dialog is open.
2. press_key accepts only Enter, Escape, Tab, ArrowDown, ArrowUp or Space.
3. On a CAPTCHA or bot wall reply skip with skip_code CAPTCHA. If the site only offers Google, Apple,
   Facebook or other single sign-on, reply skip with skip_code UNSUPPORTED_AUTH.
4. Never click anything that deletes or closes the account, buys, pays, subscribes or sends a
   password-reset email.
5. LOGIN: reach a sign-in form. NAVIGATE_SECURITY: reach the form that changes the account password;
   set totp_available when an authenticator app option is offered and passkey_available when passkeys are.
6. ENROLL_TOTP: open the authenticator-app setup. Setup keys are hidden from your view for privacy;
   whenever totp_setup_key_detected is true, immediately reply extract_totp, then fill the verification
   code with fill_secret TOTP_CODE, submit, and reply phase_done once the site confirms two-factor is on.
7. CHANGE_PASSWORD: CURRENT_PASSWORD goes in the current-password box, NEW_PASSWORD in the new and
   confirm boxes, then submit once and reply phase_done.
8. Reply phase_done only when the goal is visibly reached, fail when it cannot be reached.
"""

JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)
RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})


class PlannerError(RuntimeError):
    """The planner answered, but not with a usable action."""


class PlannerRefused(PlannerError):
    """The planner refused the turn (safety/content filter); eligible for fallback."""


class PlannerUnavailable(PlannerError):
    """The planner endpoint or command itself is down, unauthorised or unreachable (a systemic fault)."""


def parse_action_json(raw_text: str) -> AgentAction:
    """Extract and strictly validate a single AgentAction JSON object from model output."""
    text = raw_text.strip()
    match = JSON_FENCE_RE.search(text)
    if match:
        text = match.group(1).strip()
    elif not text.startswith("{"):
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            text = text[start : end + 1]

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PlannerError(f"Model returned invalid JSON: {exc}") from exc

    try:
        return AgentAction.from_dict(parsed)
    except ValueError as exc:
        raise PlannerError(f"Model action failed schema validation: {exc}") from exc


def build_redacted_prompt(
    *,
    phase: Phase,
    goal: str,
    snapshot: PageSnapshot,
    history: list[dict[str, Any]],
    available_handles: list[str],
    secret_box: SecretBox,
) -> str:
    """Serialize and double-verify a secret-free prompt payload."""
    prompt_payload = {
        "phase": phase.value,
        "goal": goal,
        "available_secret_handles": available_handles,
        "recent_steps": history[-8:],
        "page": snapshot.to_prompt_dict(),
    }
    scrubbed_payload = secret_box.scrub_obj(prompt_payload)
    user_content = json.dumps(scrubbed_payload, ensure_ascii=False)
    secret_box.assert_no_secrets(user_content)
    return user_content


def _health_probe_snapshot() -> PageSnapshot:
    return PageSnapshot(
        url="https://health.invalid/account",
        title="Account",
        headings=("Account",),
        alerts=(),
        elements=(PageElement("e1", "a", "", "", "", "Security settings", "", "Security settings", kind="link"),),
    )


class OpenAICompatiblePlanner:
    """OpenAI-compatible chat client for Ollama, vLLM, llama.cpp, LM Studio, or local LiteLLM."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_LLM_BASE_URL,
        model: str = DEFAULT_LLM_MODEL,
        api_key: str | None = None,
        reasoning_effort: str = DEFAULT_REASONING_EFFORT,
        trusted_hosts: tuple[str, ...] = (),
        allow_remote: bool = False,
        allow_paid_models: bool = False,
        timeout_s: float = 60.0,
        max_transport_retries: int = 2,
        session: requests.Session | None = None,
    ) -> None:
        ok, reason = is_trusted_local_llm_url(base_url, trusted_hosts=trusted_hosts, allow_remote=allow_remote)
        if not ok:
            raise ValueError(f"Refused untrusted LLM endpoint {base_url!r}: {reason}")
        if not allow_paid_models:
            m_ok, m_reason = is_allowed_zero_api_model(model)
            if not m_ok:
                raise ValueError(f"Refused paid API-billed model {model!r}: {m_reason}")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.reasoning_effort = reasoning_effort
        if api_key is not None:
            self.api_key = api_key
        else:
            self.api_key = os.environ.get("ROTATO_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY") or ""
        self.timeout_s = timeout_s
        self.max_transport_retries = max_transport_retries
        self._session = session or requests.Session()
        self._extras_supported = True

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
    ) -> AgentAction:
        """Request one schema-validated action (no secrets in the prompt, ever)."""
        user_content = build_redacted_prompt(
            phase=phase,
            goal=goal,
            snapshot=snapshot,
            history=history,
            available_handles=available_handles,
            secret_box=secret_box,
        )

        messages: list[dict[str, str]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_content},
        ]

        last_err: Exception | None = None
        for attempt in range(max_parse_retries + 1):
            try:
                raw_reply = self._chat_completion(messages)
            except (PlannerUnavailable, PlannerRefused):
                raise
            except PlannerError as exc:  # empty or malformed reply: ask again, same prompt
                last_err = exc
                continue
            try:
                return parse_action_json(raw_reply)
            except PlannerError as exc:
                if _REFUSAL_RE.search(raw_reply):
                    raise PlannerRefused(f"Model {self.model!r} refused turn: {raw_reply[:160]}") from exc
                last_err = exc
                if attempt >= max_parse_retries:
                    break
                messages.append({"role": "assistant", "content": raw_reply[:500]})
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"Your previous response was rejected ({exc}). "
                            "Reply with ONLY a single valid JSON object matching the required schema."
                        ),
                    }
                )
        raise PlannerError(f"Planner gave no valid action after {max_parse_retries + 1} attempts: {last_err}")

    def health(self) -> tuple[bool, str]:
        """One tiny end-to-end request: endpoint reachable, key accepted, model returns a valid action."""
        try:
            self.next_action(
                phase=Phase.NAVIGATE_SECURITY,
                goal="Health check: click the security settings link.",
                snapshot=_health_probe_snapshot(),
                history=[],
                available_handles=[],
                secret_box=SecretBox(),
                max_parse_retries=1,
            )
        except PlannerUnavailable as exc:
            return False, str(exc)
        except PlannerError as exc:
            return False, f"model {self.model!r} did not return a valid action: {exc}"
        return True, f"{self.model} ok"

    def _chat_completion(self, messages: list[dict[str, str]]) -> str:
        url = f"{self.base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        last_problem = "no response"
        for attempt in range(self.max_transport_retries + 1):
            body: dict[str, Any] = {
                "model": self.model,
                "messages": messages,
                "temperature": 0.0,
                "max_tokens": 1024,
            }
            if self._extras_supported:
                if self.reasoning_effort:
                    body["reasoning_effort"] = self.reasoning_effort
                body["response_format"] = {"type": "json_object"}
            try:
                resp = self._session.post(url, headers=headers, json=body, timeout=self.timeout_s)
            except requests.RequestException as exc:
                last_problem = f"cannot reach {self.base_url}: {type(exc).__name__}"
            else:
                status = resp.status_code
                if status == 200:
                    return self._extract_content(resp)
                detail = resp.text[:200].replace("\n", " ")
                if status == 400 and "invalid model name" in detail.lower():
                    raise PlannerUnavailable(f"model {self.model!r} is not served by {self.base_url} (HTTP 400)")
                if status == 400 and self._extras_supported:
                    self._extras_supported = False  # backend rejects response_format/reasoning_effort
                    continue
                if status in {401, 403}:
                    raise PlannerUnavailable(f"model endpoint rejected the API key (HTTP {status}): {detail}")
                if status == 404:
                    raise PlannerUnavailable(f"model {self.model!r} is not served by {self.base_url} (HTTP 404)")
                last_problem = f"HTTP {status}: {detail}"
                if status not in RETRYABLE_STATUS:
                    raise PlannerUnavailable(f"model endpoint error ({last_problem})")
            if attempt < self.max_transport_retries:
                time.sleep(2.0 * (attempt + 1))
        raise PlannerUnavailable(
            f"model endpoint unavailable after {self.max_transport_retries + 1} tries ({last_problem})"
        )

    @staticmethod
    def _extract_content(resp: requests.Response) -> str:
        try:
            data = resp.json()
        except ValueError as exc:
            raise PlannerError("Planner returned a non-JSON HTTP body") from exc
        choices = data.get("choices") or []
        if not choices:
            raise PlannerError("Planner returned empty choices")
        choice = choices[0]
        if str(choice.get("finish_reason") or "").lower() == "content_filter":
            raise PlannerRefused("Model stopped due to content_filter")
        msg = choice.get("message") or {}
        if msg.get("refusal"):
            raise PlannerRefused(f"Model refused turn: {str(msg['refusal'])[:160]}")
        content = msg.get("content") or ""
        if not isinstance(content, str) or not content.strip():
            raise PlannerError("Planner returned empty message content")
        return content


# Built-in local subscription CLI planner presets (never shell=True; strictly redacted stdin).
CLI_PLANNER_PRESETS: dict[str, tuple[str, ...]] = {
    "claude": ("claude", "-p", "--output-format", "text"),
    "codex": ("codex", "exec", "-"),
    "gemini": ("gemini", "-p", "Return one JSON AgentAction object for the redacted page snapshot on stdin."),
}


def resolve_planner_preset(name: str) -> tuple[str, ...]:
    """Return the argv tuple for a named CLI planner preset (claude, codex, gemini)."""
    key = (name or "").strip().lower()
    if key not in CLI_PLANNER_PRESETS:
        choices = ", ".join(sorted(CLI_PLANNER_PRESETS))
        raise ValueError(f"Unknown planner preset {name!r}. Supported presets: {choices}")
    return CLI_PLANNER_PRESETS[key]


class SubprocessCLIPlanner:
    """Extension point for local subscription CLIs (e.g. ``codex``, ``claude``, ``gemini``).

    Sends the redacted prompt (system instructions + scrubbed JSON snapshot) on stdin and expects
    a single AgentAction JSON object on stdout. Never invokes a shell and never receives secrets.
    """

    def __init__(self, command: Sequence[str], *, timeout_s: float = 90.0, name: str | None = None) -> None:
        argv = tuple(str(part) for part in command if str(part).strip())
        if not argv:
            raise ValueError("SubprocessCLIPlanner requires a non-empty command")
        self.command = argv
        self.timeout_s = timeout_s
        self.model = name or f"cli:{os.path.basename(argv[0])}"

    def next_action(
        self,
        *,
        phase: Phase,
        goal: str,
        snapshot: PageSnapshot,
        history: list[dict[str, Any]],
        available_handles: list[str],
        secret_box: SecretBox,
        max_parse_retries: int = 1,
    ) -> AgentAction:
        user_content = build_redacted_prompt(
            phase=phase,
            goal=goal,
            snapshot=snapshot,
            history=history,
            available_handles=available_handles,
            secret_box=secret_box,
        )
        prompt_text = f"{SYSTEM_PROMPT.strip()}\n\nINPUT_JSON:\n{user_content}\n"
        secret_box.assert_no_secrets(prompt_text)

        last_err: Exception | None = None
        for _ in range(max_parse_retries + 1):
            try:
                proc = subprocess.run(
                    list(self.command),
                    input=prompt_text,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=self.timeout_s,
                )
            except FileNotFoundError as exc:
                raise PlannerUnavailable(f"planner command not found: {self.command[0]}") from exc
            except subprocess.TimeoutExpired as exc:
                raise PlannerUnavailable(
                    f"planner command {self.command[0]!r} timed out after {int(self.timeout_s)}s"
                ) from exc
            except OSError as exc:
                raise PlannerUnavailable(f"planner command failed to launch: {exc}") from exc

            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout or "").strip()[:200].replace("\n", " ")
                raise PlannerUnavailable(f"planner command exited {proc.returncode}: {detail}")

            raw_reply = (proc.stdout or "").strip()
            try:
                return parse_action_json(raw_reply)
            except PlannerError as exc:
                if _REFUSAL_RE.search(raw_reply):
                    raise PlannerRefused(f"CLI planner {self.model!r} refused turn: {raw_reply[:160]}") from exc
                last_err = exc
        raise PlannerError(f"CLI planner gave no valid action after {max_parse_retries + 1} attempts: {last_err}")

    def health(self) -> tuple[bool, str]:
        try:
            self.next_action(
                phase=Phase.NAVIGATE_SECURITY,
                goal="Health check: click the security settings link.",
                snapshot=_health_probe_snapshot(),
                history=[],
                available_handles=[],
                secret_box=SecretBox(),
                max_parse_retries=0,
            )
        except PlannerUnavailable as exc:
            return False, str(exc)
        except PlannerError as exc:
            return False, f"CLI planner {self.model!r} did not return a valid action: {exc}"
        return True, f"{self.model} ok"


class FallbackPlanner:
    """Tries planners in priority order, advancing only on safety refusal or planner outage."""

    def __init__(self, planners: Sequence[Any]) -> None:
        if not planners:
            raise ValueError("FallbackPlanner requires at least one planner")
        self.planners = tuple(planners)
        self._active_index = 0

    @property
    def model(self) -> str:
        return str(getattr(self.planners[self._active_index], "model", "planner"))

    def health(self) -> tuple[bool, str]:
        errors: list[str] = []
        for idx, planner in enumerate(self.planners):
            ok, message = planner.health()
            if ok:
                self._active_index = idx
                if idx == 0:
                    return True, message
                return True, f"{message} (fallback after: {'; '.join(errors)})"
            errors.append(f"{getattr(planner, 'model', idx)}: {message}")
        return False, "; ".join(errors)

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
    ) -> AgentAction:
        last_exc: Exception | None = None
        for idx in range(self._active_index, len(self.planners)):
            planner = self.planners[idx]
            try:
                return planner.next_action(
                    phase=phase,
                    goal=goal,
                    snapshot=snapshot,
                    history=history,
                    available_handles=available_handles,
                    secret_box=secret_box,
                    max_parse_retries=max_parse_retries,
                )
            except (PlannerRefused, PlannerUnavailable) as exc:
                last_exc = exc
                if idx + 1 < len(self.planners):
                    if isinstance(exc, PlannerUnavailable) and "not served by" in str(exc):
                        self._active_index = idx + 1
                    continue
                raise
        assert last_exc is not None
        raise last_exc


__all__ = [
    "CLI_PLANNER_PRESETS",
    "DEFAULT_FALLBACK_MODELS",
    "DEFAULT_LLM_BASE_URL",
    "DEFAULT_LLM_MODEL",
    "DEFAULT_REASONING_EFFORT",
    "FallbackPlanner",
    "OpenAICompatiblePlanner",
    "PlannerError",
    "PlannerRefused",
    "PlannerUnavailable",
    "SYSTEM_PROMPT",
    "SubprocessCLIPlanner",
    "build_redacted_prompt",
    "is_allowed_zero_api_model",
    "parse_action_json",
    "resolve_planner_preset",
]
