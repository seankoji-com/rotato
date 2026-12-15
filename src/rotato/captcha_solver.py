"""CAPTCHA -> local-model handoff.

Text-answer CAPTCHAs (image challenges with a typed answer, "type the
characters", audio-transcription prompts) are solved by the local
OpenAI-compatible model (e.g. Ollama `qwen2.5:14b`, or a local qwen4
endpoint) instead of blocking the rotation run. The solver sees only a
screenshot of the CAPTCHA widget plus a short challenge hint from the
page; it never sees vault secrets.

Design notes:
  * Same trust/paid-model guards as the navigation planner
    (`llm_client.is_trusted_local_llm_url`, `is_allowed_zero_api_model`):
    the screenshot and hint may only reach a local endpoint unless the
    user explicitly allows remote, and paid model prefixes stay blocked.
  * If the endpoint rejects image input (vision-capable models are not
    guaranteed), one text-only retry is attempted using the challenge
    hint; if that also fails the CAPTCHA stays unsolved and the run
    falls back to the existing human-pause / skip behavior.
  * The solver is strictly best-effort: an unusable model answer or an
    unreachable endpoint is logged here and surfaced to the caller (as
    `None` or `CaptchaSolverError`), which falls back to the human-pause /
    skip path; a solver failure never crashes the rotation run.
"""

from __future__ import annotations

import base64
import logging
import re
from typing import Any, Protocol, Sequence

import requests

from rotato.config import DEFAULT_LLM_BASE_URL, DEFAULT_LLM_MODEL
from rotato.llm_client import is_allowed_zero_api_model, is_trusted_local_llm_url

logger = logging.getLogger(__name__)

# Answers are short: words or character strings. Bound length and charset so a
# rambling completion can never be typed into a form field.
MAX_ANSWER_LEN = 64
_UNSAFE_RE = re.compile(r"[\r\n\t]+")
_STRIP_RE = re.compile(r"""^[\s"'`]+|[\s"'`.]+$""")

SYSTEM_PROMPT = """You are solving a CAPTCHA challenge for a password-rotation tool.

You receive a screenshot of the CAPTCHA widget and, when available, a short
challenge hint from the page. Reply with ONLY the answer the user should
type into the CAPTCHA field: the exact characters, word or phrase shown.

Rules:
- One line, no punctuation around the answer, no explanation.
- If the answer is a word, reply with that word. If it is a string of
  characters, reply with exactly those characters.
- If you cannot read the answer from the image, reply with: UNSOLVED
"""


class CaptchaSolver(Protocol):
    """Minimal solver surface `SiteFlows` relies on."""

    def solve(self, image_png: bytes | None, *, hint: str = "", kind: str = "") -> str | None: ...

    def health(self) -> tuple[bool, str]: ...


class LocalModelCaptchaSolver:
    """Solve text-answer CAPTCHAs with a local OpenAI-compatible vision model.

    Parameters mirror the planner's trust surface: the endpoint must be a
    loopback/private address (or explicitly allowed), and model names with a
    paid-API prefix are blocked unless `allow_paid_models` is set.
    """

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_LLM_BASE_URL,
        model: str = DEFAULT_LLM_MODEL,
        api_key: str | None = None,
        trusted_hosts: Sequence[str] = (),
        allow_remote: bool = False,
        allow_paid_models: bool = False,
        timeout_s: float = 45.0,
        session: Any | None = None,
    ) -> None:
        base = base_url.rstrip("/")
        ok, why = is_trusted_local_llm_url(base, trusted_hosts=trusted_hosts, allow_remote=allow_remote)
        if not ok:
            raise ValueError(f"refusing untrusted CAPTCHA solver endpoint: {why}")
        if not allow_paid_models:
            m_ok, m_why = is_allowed_zero_api_model(model)
            if not m_ok:
                raise ValueError(f"refusing paid-prefix CAPTCHA model: {m_why}")
        self.base_url = base
        self.model = model
        self.timeout_s = timeout_s
        self._api_key = api_key
        self._session = session or requests
        self._vision_ok = True

    # -- public surface -----------------------------------------------------

    def health(self) -> tuple[bool, str]:
        try:
            resp = self._session.get(self.base_url + "/models", timeout=min(self.timeout_s, 5.0))
        except Exception as exc:  # noqa: BLE001
            return False, f"{type(exc).__name__}: {exc}"[:160]
        if getattr(resp, "status_code", 0) >= 400:
            return False, f"HTTP {resp.status_code}"
        return True, f"{self.model} @ {self.base_url}"

    def solve(self, image_png: bytes | None, *, hint: str = "", kind: str = "") -> str | None:
        """Return the answer text for a CAPTCHA, or None when unsolved.

        `image_png` is a PNG screenshot of the CAPTCHA widget (may be None
        when no widget screenshot is available). `hint` is a short
        challenge line taken from the page text. `kind` is the detected
        CAPTCHA family, for logging only.
        """
        if self._vision_ok and image_png:
            answer = self._ask(with_image=image_png, hint=hint, kind=kind)
            if answer is not None:
                return answer
        # Text-only fallback: endpoints without vision support, or a failed
        # image attempt, still get one shot with just the challenge hint.
        if hint:
            answer = self._ask(with_image=None, hint=hint, kind=kind)
            if answer is not None:
                return answer
        return None

    # -- internals ----------------------------------------------------------

    def _ask(self, *, with_image: bytes | None, hint: str, kind: str) -> str | None:
        content: Any
        if with_image is not None:
            b64 = base64.b64encode(with_image).decode("ascii")
            text = f"CAPTCHA type: {kind or 'unknown'}.\nChallenge hint: {hint}\nRead the answer from the screenshot."
            content = [
                {"type": "text", "text": text},
                {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{b64}"}},
            ]
        else:
            text = (
                f"CAPTCHA type: {kind or 'unknown'}.\nChallenge hint: {hint}\n"
                "No screenshot is available; answer from the hint text alone."
            )
            content = text
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": content},
        ]
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": 0,
            "max_tokens": 64,
        }
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        last_exc: Exception | None = None
        for attempt in (1, 2):
            try:
                resp = self._session.post(
                    self.base_url + "/chat/completions", json=payload, headers=headers, timeout=self.timeout_s
                )
                status = getattr(resp, "status_code", 0)
                if status == 400 and with_image is not None and self._looks_like_vision_rejection(resp):
                    # The model or gateway does not accept image input; stop
                    # sending images for the rest of this run.
                    self._vision_ok = False
                    return None
                if status >= 400:
                    last_exc = RuntimeError(f"HTTP {status}: {getattr(resp, 'text', '')[:160]}")
                    continue
                data = resp.json()
                try:
                    raw = str(data["choices"][0]["message"]["content"] or "")
                except (KeyError, IndexError, TypeError) as exc:
                    # A 200 whose body has no choices/message is a model or
                    # gateway fault, not a transport blip: surface the body.
                    raise CaptchaSolverError(f"unexpected response shape: {str(data)[:160]!r}") from exc
                answer = _sanitize_answer(raw)
                if answer:
                    return answer
                # The endpoint answered but gave nothing usable (empty, "UNSOLVED",
                # or stripped to nothing). Log only safe classification metadata so
                # echoed page text (e.g. a visible email) can never bypass SecretBox.
                stripped = raw.strip()
                if not stripped:
                    outcome = "empty"
                elif stripped.upper() == "UNSOLVED":
                    outcome = "unsolved"
                else:
                    outcome = "sanitized_empty"
                logger.warning(
                    "captcha solver (%s%s): unusable model answer (%s, raw_len=%d)",
                    kind or "unknown",
                    " via image" if with_image is not None else " text-only",
                    outcome,
                    len(raw),
                )
                return None
            except CaptchaSolverError:
                raise
            except Exception as exc:  # noqa: BLE001 - transport errors are non-fatal
                last_exc = exc
                if attempt == 1 and _is_retryable(exc):
                    continue
                break
        if last_exc is not None:
            # Surface transport failures once; callers log and move on.
            raise CaptchaSolverError(str(last_exc)) from last_exc
        return None

    def _looks_like_vision_rejection(self, resp: Any) -> bool:
        text = str(getattr(resp, "text", ""))[:500].lower()
        return any(word in text for word in ("image", "vision", "multimodal", "base64", "does not support"))


class CaptchaSolverError(RuntimeError):
    """The local endpoint could not be reached or returned garbage."""


def _sanitize_answer(raw: str) -> str | None:
    """Normalize a model completion into something safe to type into a field."""
    text = _UNSAFE_RE.sub(" ", raw).strip()
    text = _STRIP_RE.sub("", text)
    # Models sometimes wrap the answer in phrases like `Answer: xyz`.
    text = re.sub(r"^(the )?answer\s*(is)?\s*[:\-]\s*", "", text, flags=re.IGNORECASE)
    text = text.strip()
    if not text or text.upper() == "UNSOLVED":
        return None
    if len(text) > MAX_ANSWER_LEN:
        text = text[:MAX_ANSWER_LEN].strip()
    return text or None


def _is_retryable(exc: Exception) -> bool:
    if isinstance(exc, (requests.ConnectionError, requests.Timeout)):
        return True
    text = str(exc).lower()
    return any(marker in text for marker in ("timed out", "timeout", "502", "503", "504", "connection reset"))
