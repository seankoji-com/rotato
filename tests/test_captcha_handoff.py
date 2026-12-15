"""Tests for the CAPTCHA -> local-model handoff.

Covers the solver (sanitization, vision fallback, trust guards, transport
errors), the classify helpers that decide whether a challenge is answerable
(``find_captcha_input``, ``captcha_challenge_hint``), and the flow-level
integration in ``SiteFlows`` (embedded answers, standalone challenges,
checkbox-only widgets, and the answered-CAPTCHA gate exemption).
"""

from __future__ import annotations

import logging
from typing import Any

import pytest
import requests

from rotato.browser import _is_turnstile_src
from rotato.captcha_solver import (
    CaptchaSolverError,
    LocalModelCaptchaSolver,
    _sanitize_answer,
)
from rotato.classify import captcha_challenge_hint, find_captcha_input
from rotato.flows import LoginOutcome, SiteFlows
from rotato.models import (
    AccountTarget,
    PageElement,
    PageSnapshot,
    Phase,
    RunPolicy,
)
from rotato.redaction import SecretBox

# -- helpers ------------------------------------------------------------------


def _el(
    ref: str,
    tag: str = "input",
    typ: str = "text",
    label: str = "",
    name: str = "",
    *,
    kind: str | None = None,
    autocomplete: str = "",
    value_len: int = 0,
    form: int = -1,
    **kw: Any,
) -> PageElement:
    return PageElement(
        ref=ref,
        tag=tag,
        role=kw.get("role", ""),
        input_type=typ,
        name=name,
        label=label,
        placeholder=kw.get("placeholder", ""),
        text=kw.get("text", ""),
        href=kw.get("href", ""),
        kind=kind or typ,
        form=form,
        autocomplete=autocomplete,
        value_len=value_len,
        disabled=kw.get("disabled", False),
        obscured=kw.get("obscured", False),
    )


def _snap(*elements: PageElement, url: str = "https://shop.example/login", **kw: Any) -> PageSnapshot:
    return PageSnapshot(
        url=url,
        title=kw.get("title", "Log in"),
        headings=kw.get("headings", ()),
        alerts=kw.get("alerts", ()),
        elements=elements,
        detected_captcha=kw.get("detected_captcha"),
        text_lines=kw.get("text_lines", ()),
        has_logout=kw.get("has_logout", False),
        http_status=kw.get("http_status"),
    )


def _target(domain: str = "shop.example") -> AccountTarget:
    return AccountTarget(
        item_id="item-1",
        vault_id="v1",
        vault_name="Personal",
        title=f"Account {domain}",
        primary_url=f"https://{domain}/login",
        primary_host=domain,
        registrable_domain=domain,
    )


class RecordingCollector:
    def __init__(self) -> None:
        self.entries: list[tuple[str, str, str, str]] = []

    def __call__(self, phase: str, action: str, outcome: str, detail: str = "", ref: str | None = None) -> None:
        self.entries.append((phase, action, outcome, detail))


class FakeCaptchaSession:
    """BrowserSession stand-in that serves scripted snapshots and records writes.

    The first snapshot is passed to flows directly; this queue holds only the
    snapshots served afterwards by ``snapshot()``.
    """

    def __init__(self, snapshots: list[PageSnapshot]) -> None:
        self._snapshots = list(snapshots)
        self._i = 0
        self.filled: list[tuple[str, str]] = []
        self.pressed: list[tuple[str, str | None]] = []
        self.waits = 0

    def snapshot(self, box: SecretBox) -> PageSnapshot:
        idx = min(self._i, len(self._snapshots) - 1)
        self._i += 1
        return self._snapshots[idx]

    def fill_text(self, ref: str, value: str) -> int:
        self.filled.append((ref, value))
        return len(value)

    def press_key(self, key: str, ref: str | None = None) -> None:
        self.pressed.append((key, ref))

    def settle(self, timeout_ms: int = 6000) -> None:
        return None

    def screenshot_captcha(self) -> bytes | None:
        return b"\x89PNG-fake"

    def wait(self, ms: int = 1500) -> None:
        self.waits += 1

    @property
    def is_headless(self) -> bool:
        return True

    def close(self) -> None:
        pass


class ScriptedSolver:
    def __init__(self, answer: str | None) -> None:
        self.answer = answer
        self.calls: list[dict[str, Any]] = []

    def solve(self, image_png: bytes | None, *, hint: str = "", kind: str = "") -> str | None:
        self.calls.append({"image": image_png, "hint": hint, "kind": kind})
        return self.answer

    def health(self) -> tuple[bool, str]:
        return True, "scripted"


def _flows(
    session: FakeCaptchaSession,
    *,
    solver: Any,
    policy: RunPolicy | None = None,
) -> tuple[SiteFlows, RecordingCollector]:
    record = RecordingCollector()
    flows = SiteFlows(
        session=session,
        target=_target(),
        secret_box=SecretBox(),
        policy=policy or RunPolicy(),
        record=record,
        captcha_solver=solver,
    )
    return flows, record


# -- _sanitize_answer ---------------------------------------------------------


def test_sanitize_answer_strips_wrappers_and_quotes() -> None:
    assert _sanitize_answer("Answer: wxyz") == "wxyz"
    assert _sanitize_answer("the answer is: wxyz.") == "wxyz"
    assert _sanitize_answer('  "wxyz"  ') == "wxyz"
    assert _sanitize_answer("wxyz\r\n") == "wxyz"


def test_sanitize_answer_rejects_unsolved_and_empty() -> None:
    assert _sanitize_answer("UNSOLVED") is None
    assert _sanitize_answer("unsolved") is None
    assert _sanitize_answer("") is None
    assert _sanitize_answer("   ") is None


def test_sanitize_answer_truncates_ramble() -> None:
    long = "word " * 40
    out = _sanitize_answer(long)
    assert out is not None
    assert len(out) <= 64


# -- LocalModelCaptchaSolver --------------------------------------------------


class FakeResponse:
    def __init__(self, status: int = 200, payload: dict[str, Any] | None = None, text: str = "") -> None:
        self.status_code = status
        self._payload = payload if payload is not None else {}
        self.text = text

    def json(self) -> dict[str, Any]:
        return self._payload


class FakeHttpSession:
    def __init__(self, responses: list[Any]) -> None:
        self._responses = list(responses)
        self.posts: list[dict[str, Any]] = []

    def post(self, url: str, **kw: Any) -> Any:
        self.posts.append({"url": url, **kw})
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def get(self, url: str, **kw: Any) -> Any:
        return self._responses.pop(0)


def _solver(session: FakeHttpSession, **kw: Any) -> LocalModelCaptchaSolver:
    return LocalModelCaptchaSolver(
        base_url="http://127.0.0.1:11434/v1",
        model="qwen2.5:14b",
        session=session,
        **kw,
    )


def test_solver_rejects_untrusted_endpoint() -> None:
    with pytest.raises(ValueError, match="untrusted"):
        LocalModelCaptchaSolver(base_url="https://api.openai.com/v1", model="qwen2.5:14b")


def test_solver_rejects_paid_model_prefix() -> None:
    with pytest.raises(ValueError, match="paid-prefix"):
        LocalModelCaptchaSolver(base_url="http://127.0.0.1:11434/v1", model="openai/gpt-4o")


def test_solver_answers_from_image() -> None:
    http = FakeHttpSession([FakeResponse(200, {"choices": [{"message": {"content": "wxyz"}}]})])
    solver = _solver(http)
    assert solver.solve(b"\x89PNG-fake", hint="Type the characters shown", kind="datadome") == "wxyz"
    payload = http.posts[0]["json"]
    content = payload["messages"][1]["content"]
    assert isinstance(content, list)
    assert content[1]["type"] == "image_url"
    assert content[1]["image_url"]["url"].startswith("data:image/png;base64,")


def test_solver_falls_back_to_text_when_endpoint_rejects_images() -> None:
    http = FakeHttpSession(
        [
            FakeResponse(400, text="this model does not support image input"),
            FakeResponse(200, {"choices": [{"message": {"content": "wxyz"}}]}),
        ]
    )
    solver = _solver(http)
    assert solver.solve(b"\x89PNG-fake", hint="Type the characters shown") == "wxyz"
    # The retry must be text-only: no image_url part in the second request.
    second = http.posts[1]["json"]
    assert isinstance(second["messages"][1]["content"], str)
    # A later image attempt skips the image entirely.
    http._responses.append(FakeResponse(200, {"choices": [{"message": {"content": "abcd"}}]}))
    assert solver.solve(b"\x89PNG-fake", hint="Type the characters") == "abcd"
    third = http.posts[2]["json"]
    assert isinstance(third["messages"][1]["content"], str)


def test_solver_returns_none_when_model_cannot_read() -> None:
    # Image attempt and the text-only retry both come back UNSOLVED.
    http = FakeHttpSession(
        [
            FakeResponse(200, {"choices": [{"message": {"content": "UNSOLVED"}}]}),
            FakeResponse(200, {"choices": [{"message": {"content": "UNSOLVED"}}]}),
        ]
    )
    solver = _solver(http)
    assert solver.solve(b"\x89PNG-fake", hint="Type the characters shown") is None


def test_solver_raises_on_transport_failure_after_retry() -> None:
    http = FakeHttpSession([requests.ConnectionError("refused"), requests.ConnectionError("refused")])
    solver = _solver(http)
    with pytest.raises(CaptchaSolverError):
        solver.solve(b"\x89PNG-fake", hint="Type the characters shown")


def test_solver_unsolved_image_falls_through_to_hint_only() -> None:
    # Image attempt returns UNSOLVED (None) but a hint exists: one text-only shot follows.
    http = FakeHttpSession(
        [
            FakeResponse(200, {"choices": [{"message": {"content": "UNSOLVED"}}]}),
            FakeResponse(200, {"choices": [{"message": {"content": "wxyz"}}]}),
        ]
    )
    solver = _solver(http)
    assert solver.solve(b"\x89PNG-fake", hint="Type the characters shown") == "wxyz"
    assert len(http.posts) == 2


def test_solver_logs_unusable_model_answer(caplog: pytest.LogCaptureFixture) -> None:
    # An empty/unusable completion logs safe classification metadata without echoing raw model text.
    http = FakeHttpSession(
        [
            FakeResponse(200, {"choices": [{"message": {"content": "UNSOLVED"}}]}),
            FakeResponse(200, {"choices": [{"message": {"content": '""'}}]}),
        ]
    )
    solver = _solver(http)
    with caplog.at_level(logging.WARNING, logger="rotato.captcha_solver"):
        assert solver.solve(b"\x89PNG-fake", hint="Type the characters shown") is None
    assert "unusable model answer" in caplog.text
    assert "unsolved" in caplog.text
    assert "sanitized_empty" in caplog.text
    assert "raw_len=" in caplog.text


def test_solver_raises_descriptive_error_on_unexpected_shape() -> None:
    # A 200 whose body has no choices/message is a model or gateway fault; the
    # error must carry the response body, not a bare KeyError.
    http = FakeHttpSession([FakeResponse(200, {"error": "model overloaded"})])
    solver = _solver(http)
    with pytest.raises(CaptchaSolverError, match="unexpected response shape"):
        solver.solve(b"\x89PNG-fake", hint="Type the characters shown")


# -- classify helpers ---------------------------------------------------------


def test_find_captcha_input_finds_typed_challenge_fields() -> None:
    snap = _snap(
        _el("e1", label="Type the characters", name="captcha"),
        detected_captcha="datadome",
    )
    assert find_captcha_input(snap) is not None
    assert find_captcha_input(snap).ref == "e1"


def test_find_captcha_input_finds_enter_the_code_shown() -> None:
    snap = _snap(
        _el("e1", label="Enter the code shown", name="answer", kind="otp"),
        detected_captcha="recaptcha",
    )
    assert find_captcha_input(snap) is not None


def test_find_captcha_input_skips_mfa_otp_field() -> None:
    snap = _snap(
        _el("e1", label="Verification code", name="otp", autocomplete="one-time-code"),
        detected_captcha=None,
    )
    assert find_captcha_input(snap) is None


def test_find_captcha_input_skips_password_and_search_and_checkbox_only() -> None:
    snap = _snap(
        _el("e1", typ="password", label="Password", name="password"),
        _el("e2", typ="search", label="Search products", name="q"),
        detected_captcha="recaptcha",
    )
    assert find_captcha_input(snap) is None


def test_find_captcha_input_skips_disabled_and_obscured() -> None:
    snap = _snap(
        _el("e1", label="Type the characters", name="captcha", disabled=True),
        _el("e2", label="Type the characters", name="captcha", obscured=True),
        detected_captcha="datadome",
    )
    assert find_captcha_input(snap) is None


def test_find_captcha_input_skips_non_form_elements_matching_challenge() -> None:
    # fill_text() drives Playwright locator.fill(), which only accepts a real form
    # field. A div[role=textbox] or label that merely echoes the challenge wording
    # is not a valid answer target and must be skipped, not returned for filling.
    snap = _snap(
        _el("e1", tag="div", role="textbox", label="Type the characters", name="captcha", kind="text"),
        _el("e2", tag="label", label="Enter the code shown", name="answer", kind="otp"),
        detected_captcha="datadome",
    )
    assert find_captcha_input(snap) is None


def test_find_captcha_input_accepts_textarea_answer_field() -> None:
    snap = _snap(
        _el("e1", tag="textarea", label="Type the characters", name="captcha", kind="text"),
        detected_captcha="datadome",
    )
    found = find_captcha_input(snap)
    assert found is not None
    assert found.ref == "e1"


def test_captcha_challenge_hint_extracts_challenge_line() -> None:
    snap = _snap(text_lines=("Some navigation", "Type the characters shown: WXYZ7", "Footer"))
    assert captcha_challenge_hint(snap) == "Type the characters shown: WXYZ7"


def test_captcha_challenge_hint_empty_without_challenge_text() -> None:
    snap = _snap(text_lines=("Welcome back", "Footer"))
    assert captcha_challenge_hint(snap) == ""


# -- Turnstile iframe host detection (CodeQL: incomplete URL substring fix) ---


def test_is_turnstile_src_matches_exact_host_only() -> None:
    assert _is_turnstile_src("https://challenges.cloudflare.com/turnstile/v0/api.js") is True
    # Protocol-relative src resolves to the same hostname.
    assert _is_turnstile_src("//challenges.cloudflare.com/turnstile/v0/api.js") is True
    # Lookalike host: the real host is evil.test, not Cloudflare.
    assert _is_turnstile_src("https://challenges.cloudflare.com.evil.test/x") is False
    # The string buried in a query parameter must not count as the host.
    assert _is_turnstile_src("https://evil.test/?redirect=challenges.cloudflare.com") is False
    assert _is_turnstile_src("") is False
    assert _is_turnstile_src("not a url at all") is False


# -- flow integration ---------------------------------------------------------


def _login_form_snapshot(*, captcha_value_len: int = 0) -> PageSnapshot:
    """A login page with an embedded typed-answer CAPTCHA (same form as the credentials)."""
    return _snap(
        _el("e1", typ="email", label="Email", name="username", form=0),
        _el("e2", typ="password", label="Password", name="password", form=0),
        _el("e3", label="Type the characters", name="captcha", form=0, value_len=captcha_value_len),
        _el("e4", tag="button", typ="submit", label="Log in", form=0),
        detected_captcha="datadome",
        text_lines=("Log in", "Type the characters shown: WXYZ"),
    )


def test_embedded_captcha_is_filled_without_early_submit() -> None:
    initial = _login_form_snapshot()
    answered = _login_form_snapshot(captcha_value_len=4)
    session = FakeCaptchaSession([answered])
    solver = ScriptedSolver("wxyz")
    flows, record = _flows(session, solver=solver)

    cleared = flows._resolve_captcha(Phase.LOGIN, initial, reason="test")
    assert cleared is not None
    assert session.filled == [("e3", "wxyz")]
    # Embedded challenges are validated on form submit: no premature Enter.
    assert session.pressed == []
    # The answered CAPTCHA must no longer gate the page.
    assert flows._gate(cleared) is None
    assert any(a == "captcha_llm" and o == "answered_embedded" for _, a, o, _ in record.entries)


def test_standalone_captcha_submits_and_waits_for_clear() -> None:
    challenge = _snap(
        _el("e1", label="Enter the code shown", name="answer", form=-1),
        detected_captcha="recaptcha",
        text_lines=("Verify you are human", "Enter the code shown: QK3Z"),
    )
    cleared_page = _snap(
        _el("e1", typ="email", label="Email", name="username", form=0),
        _el("e2", typ="password", label="Password", name="password", form=0),
        detected_captcha=None,
    )
    session = FakeCaptchaSession([cleared_page])
    solver = ScriptedSolver("qk3z")
    flows, record = _flows(session, solver=solver)

    cleared = flows._resolve_captcha(Phase.LOGIN, challenge, reason="test")
    assert cleared is not None
    assert session.filled == [("e1", "qk3z")]
    assert session.pressed == [("Enter", "e1")]
    assert any(a == "captcha_llm" and o == "cleared" for _, a, o, _ in record.entries)


def test_checkbox_only_captcha_is_skipped_without_solver_call() -> None:
    snap = _snap(
        _el("e1", typ="email", label="Email", name="username"),
        _el("e2", typ="password", label="Password", name="password"),
        detected_captcha="recaptcha",
    )
    session = FakeCaptchaSession([snap])
    solver = ScriptedSolver("wxyz")
    flows, record = _flows(session, solver=solver)

    assert flows._resolve_captcha(Phase.LOGIN, snap, reason="test") is None
    assert solver.calls == []
    assert any(a == "captcha_llm" and o == "no_input" for _, a, o, _ in record.entries)


def test_solver_error_is_non_fatal_and_falls_back() -> None:
    snap = _login_form_snapshot()
    session = FakeCaptchaSession([snap])

    class BrokenSolver:
        def solve(self, image_png: bytes | None, *, hint: str = "", kind: str = "") -> str:
            raise RuntimeError("endpoint down")

        def health(self) -> tuple[bool, str]:
            return False, "down"

    flows, record = _flows(session, solver=BrokenSolver())
    # No human pause available headless: the account would be skipped, but nothing raises.
    assert flows._resolve_captcha(Phase.LOGIN, snap, reason="test") is None
    assert any(a == "captcha_llm" and o == "solver_error" for _, a, o, _ in record.entries)


def test_llm_captcha_disabled_by_policy() -> None:
    snap = _login_form_snapshot()
    session = FakeCaptchaSession([snap])
    solver = ScriptedSolver("wxyz")
    flows, _ = _flows(session, solver=solver, policy=RunPolicy(solve_captchas_with_llm=False))
    assert flows._can_solve_captcha_with_llm() is False
    assert flows._resolve_captcha(Phase.LOGIN, snap, reason="test") is None
    assert solver.calls == []


def test_gate_exempt_only_when_answer_field_holds_text() -> None:
    empty = _login_form_snapshot(captcha_value_len=0)
    filled = _login_form_snapshot(captcha_value_len=4)
    session = FakeCaptchaSession([empty])
    flows, _ = _flows(session, solver=ScriptedSolver("wxyz"))
    gated = flows._gate(empty)
    assert gated is not None and gated.reason.startswith("captcha:")
    assert flows._gate(filled) is None


def test_await_login_result_embedded_captcha_with_rejection_does_not_loop() -> None:
    # F1: After submit, a login form showing both bad-credentials rejection and a fresh
    # embedded CAPTCHA must return REJECTED immediately with 0 solver calls (never loop).
    rejected_snap = PageSnapshot(
        url="https://site.example/login",
        title="Sign in",
        headings=("Sign in",),
        alerts=("Invalid email or password",),
        elements=(
            _el("e1", typ="email", label="Email", name="username", form=0),
            _el("e2", typ="password", label="Password", name="password", form=0),
            _el("e3", typ="text", label="Type the characters", name="captcha", form=0),
            _el("e4", tag="button", typ="submit", label="Sign in", text="Sign in", kind="submit", form=0),
        ),
        text_lines=("Sign in", "Invalid email or password", "Type the characters shown"),
        detected_captcha="recaptcha",
    )
    session = FakeCaptchaSession([rejected_snap])
    solver = ScriptedSolver("wxyz")
    flows, _ = _flows(session, solver=solver, policy=RunPolicy(login_result_timeout_s=1.0))
    res = flows._await_login_result(Phase.LOGIN, "https://site.example/login", (), (), False, None)
    assert res.outcome is LoginOutcome.REJECTED
    assert solver.calls == []
    assert session.filled == []

    # F1: Without a rejection notice, a reloaded embedded CAPTCHA after submit returns CAPTCHA
    # without spinning on the solver or pressing Enter on the login form.
    reload_snap = _login_form_snapshot(captcha_value_len=0)
    session2 = FakeCaptchaSession([reload_snap])
    solver2 = ScriptedSolver("wxyz")
    flows2, _ = _flows(session2, solver=solver2, policy=RunPolicy(login_result_timeout_s=1.0))
    res2 = flows2._await_login_result(Phase.LOGIN, "https://site.example/login", (), (), False, None)
    assert res2.outcome is LoginOutcome.CAPTCHA
    assert solver2.calls == []
    assert session2.pressed == []


def test_screenshot_captcha_calls_evaluate_handle_without_timeout_and_disposes() -> None:
    # M1: Playwright's Page.evaluate_handle does not accept timeout=; handle must also be disposed.
    from rotato.browser import PlaywrightSession

    disposed = False

    class _FakeElement:
        def screenshot(self, *, timeout: int = 5000) -> bytes:
            return b"\x89PNG-ok"

    class _FakeHandle:
        def as_element(self) -> Any:
            return _FakeElement()

        def dispose(self) -> None:
            nonlocal disposed
            disposed = True

    class _StrictPage:
        def evaluate_handle(self, expression: str, arg: Any = None) -> Any:
            assert "el.tagName === 'FORM'" in expression
            assert 'input[type="password"]' in expression
            return _FakeHandle()

    sess = object.__new__(PlaywrightSession)
    sess._page = _StrictPage()  # type: ignore[assignment]
    assert sess.screenshot_captcha() == b"\x89PNG-ok"
    assert disposed is True


def test_fill_text_refuses_http_form_action_and_password_field() -> None:
    # M1: fill_text enforces the same HTTPS form_action check and refuses password inputs.
    from rotato.browser import PlaywrightSession, SecretFillRefused

    def _make_sess(meta: dict[str, str]) -> PlaywrightSession:
        sess = object.__new__(PlaywrightSession)
        sess._pinned_domain = "shop.example"
        sess._extra_allowed = ()
        sess._extra_denied = ()
        sess._local = None
        sess._blocked = []
        sess._blocked_urls = []
        sess._dialog_messages = []
        sess._last_status = 200

        class _Page:
            url = "https://shop.example/login"

        class _Frame:
            url = "https://shop.example/login"

        class _Loc:
            def evaluate(self, _expr: str, timeout: int = 3000) -> dict[str, str]:
                return meta

            def fill(self, _val: str, timeout: int = 5000) -> None:
                raise AssertionError("fill() must not be called")

        sess._page = _Page()  # type: ignore[assignment]
        sess._frames = {"": _Frame()}  # type: ignore[assignment]
        sess._locator = lambda _ref: _Loc()  # type: ignore[assignment]
        return sess

    with pytest.raises(SecretFillRefused, match="insecure_or_disallowed_form_action"):
        _make_sess({"tag": "input", "type": "text", "formAction": "http://shop.example/login"}).fill_text("e1", "abc")

    with pytest.raises(SecretFillRefused, match="non_secret_into_password_field"):
        _make_sess({"tag": "input", "type": "password", "formAction": "https://shop.example/login"}).fill_text(
            "e1", "abc"
        )
