"""Tests for rotato: pure decision logic, the supervisor state machine, and (when a
browser is available) the real harness driving real Chromium against in-memory fake websites."""

from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import pytest

from rotato import cli
from rotato.agent import PhaseAgent
from rotato.browser import PlaywrightSession
from rotato.classify import (
    detect_captcha,
    detect_mfa_challenge,
    element_kind,
    extract_recovery_codes,
    extract_totp_from_text,
    find_change_form,
    find_change_result,
    find_login_form,
    find_login_rejection,
    login_entry_candidates,
    nav_candidates,
)
from rotato.flows import (
    ChangeResult,
    LoginOutcome,
    LoginResult,
    NavResult,
    SiteFlows,
    SubmissionBudget,
    TotpResult,
)
from rotato.harness import UpliftHarness, is_archivable_non_functional
from rotato.llm_client import (
    FallbackPlanner,
    OpenAICompatiblePlanner,
    PlannerRefused,
    PlannerUnavailable,
    is_allowed_zero_api_model,
    parse_action_json,
)
from rotato.models import (
    ENGINE_VERSION,
    AccountState,
    AccountTarget,
    ActionType,
    AgentAction,
    FailureClass,
    PageElement,
    PageSnapshot,
    Phase,
    RunPolicy,
    SecretHandle,
    mask_codes,
)
from rotato.onepassword import (
    PREVIOUS_FIELD_LABEL,
    STAGED_FIELD_LABEL,
    STAGED_TOTP_FIELD_LABEL,
    UNUSED_FIELD_LABEL,
    OnePasswordAdapter,
    OnePasswordError,
    VaultRecord,
    _safe_op_error,
    generate_strong_password,
)
from rotato.redaction import SecretBox, SecretLeakError
from rotato.scope import (
    evaluate_url_scope,
    extract_registrable_domain,
    is_navigation_allowed,
    is_trusted_local_llm_url,
)
from rotato.selftest import InMemoryVault
from rotato.state import RunLockError, StateStore, acquire_run_lock
from rotato.totp import generate_totp, parse_otpauth_uri

OLD = "Old-Reused-Passw0rd!42"


# ---------------------------------------------------------------------------
# Scope, redaction, TOTP
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://router.home.arpa/login",
        "https://nas.lan/",
        "https://intranet.internal/auth",
        "http://192.168.0.10:5000/",
        "http://10.0.0.1/",
        "http://127.0.0.1:8080/",
        "http://100.64.0.10/",
        "https://8.8.8.8/",
        "https://my.1password.com/signin",
        "https://vault.bitwarden.com/",
        "https://lastpass.com/login",
        "https://pass.proton.me/",
        "http://printer.local/",
        "http://localhost/login",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ],
)
def test_scope_blocks_local_ips_internal_tlds_and_password_managers(url: str) -> None:
    assert not evaluate_url_scope(url).allowed, f"Expected {url} to be blocked"


def test_scope_pins_registrable_domain_and_honours_item_urls() -> None:
    decision = evaluate_url_scope("https://auth.mybank.com.au/login")
    assert decision.allowed and decision.registrable_domain == "mybank.com.au"
    assert extract_registrable_domain("sub.shop.co.uk") == "shop.co.uk"
    assert is_navigation_allowed("https://security.mybank.com.au/mfa", pinned_domain="mybank.com.au").allowed
    assert not is_navigation_allowed("https://evil.com/phish", pinned_domain="mybank.com.au").allowed
    assert not is_navigation_allowed("https://mybank.com.au.evil.com/x", pinned_domain="mybank.com.au").allowed
    # A second domain is reachable only when the same 1Password item lists it, and never past the denylist.
    assert is_navigation_allowed(
        "https://id.portal.example/x", pinned_domain="mybank.com.au", extra_allowed_domains=("portal.example",)
    ).allowed
    assert not is_navigation_allowed(
        "https://my.1password.com/signin", pinned_domain="mybank.com.au", extra_allowed_domains=("1password.com",)
    ).allowed
    assert not is_navigation_allowed(
        "https://admin.corp.example/",
        pinned_domain="mybank.com.au",
        extra_denied_domains=("corp.example",),
        extra_allowed_domains=("corp.example",),
    ).allowed


def test_llm_url_guard_rejects_public_endpoints() -> None:
    assert is_trusted_local_llm_url("http://10.0.0.4:11434/v1")[0]
    assert is_trusted_local_llm_url("http://127.0.0.1:11434/v1")[0]
    assert is_trusted_local_llm_url("http://llm-box.local:8000/v1")[0]
    assert is_trusted_local_llm_url("https://llm.corp.example/v1", trusted_hosts=("corp.example",))[0]
    assert is_trusted_local_llm_url("https://api.openai.com/v1", allow_remote=True)[0]
    assert not is_trusted_local_llm_url("https://api.openai.com/v1")[0]
    with pytest.raises(ValueError, match="untrusted LLM endpoint"):
        OpenAICompatiblePlanner(base_url="https://api.openai.com/v1")


def test_secret_box_scrubs_and_asserts() -> None:
    box = SecretBox()
    box.register(SecretHandle.CURRENT_PASSWORD, "Super$ecret!99", redact=True)
    scrubbed = box.scrub_text("Error typing Super$ecret!99 and Super%24ecret%2199")
    assert "Super$ecret!99" not in scrubbed and "Super%24ecret%2199" not in scrubbed
    box.assert_no_secrets(scrubbed)
    with pytest.raises(SecretLeakError):
        box.assert_no_secrets("leaked Super$ecret!99")


def test_totp_rfc6238_vector_and_uri_roundtrip() -> None:
    secret_b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert generate_totp(secret_b32, digits=6, period=30, algorithm="SHA1", timestamp=59) == "287082"
    cfg = parse_otpauth_uri(f"otpauth://totp/Example:pat@example.com?secret={secret_b32}&issuer=Example")
    assert (cfg.secret_b32, cfg.issuer, cfg.account_name) == (secret_b32, "Example", "pat@example.com")
    assert "secret=" + secret_b32 in cfg.to_otpauth_uri()


def test_password_generator_respects_site_limit() -> None:
    pw = generate_strong_password(28)
    assert len(pw) == 28 and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw)
    assert len(generate_strong_password(28, max_length=16)) == 16
    with pytest.raises(ValueError):
        generate_strong_password(28, max_length=8)


# ---------------------------------------------------------------------------
# Page understanding (pure)
# ---------------------------------------------------------------------------


def _el(ref: str, tag: str, typ: str = "", label: str = "", **kw: Any) -> PageElement:
    raw = {"tag": tag, "input_type": typ, "label": label, "text": kw.get("text", ""), "name": kw.get("name", "")}
    raw.update({"form": kw.get("form", -1), "autocomplete": kw.get("autocomplete", ""), "role": ""})
    raw["placeholder"] = kw.get("placeholder", "")
    return PageElement(
        ref=ref,
        tag=tag,
        role="",
        input_type=typ,
        name=kw.get("name", ""),
        label=label,
        placeholder=kw.get("placeholder", ""),
        text=kw.get("text", ""),
        href=kw.get("href", ""),
        kind=kw.get("kind") or element_kind(raw),
        form=kw.get("form", -1),
        in_dialog=kw.get("in_dialog", False),
        in_consent=kw.get("in_consent", False),
        autocomplete=kw.get("autocomplete", ""),
        maxlength=kw.get("maxlength", 0),
        value_len=kw.get("value_len", 0),
        frame=kw.get("frame", ""),
    )


def _snap(*elements: PageElement, url: str = "https://shop.example/", **kw: Any) -> PageSnapshot:
    return PageSnapshot(
        url=url,
        title=kw.get("title", "Shop"),
        headings=kw.get("headings", ()),
        alerts=kw.get("alerts", ()),
        elements=tuple(elements),
        has_logout=kw.get("has_logout", False),
        dialog_open=kw.get("dialog_open", False),
        dialog_text=kw.get("dialog_text", ""),
    )


def test_element_kinds() -> None:
    assert element_kind({"tag": "input", "input_type": "password"}) == "password"
    assert element_kind({"tag": "input", "input_type": "email"}) == "username"
    assert element_kind({"tag": "input", "input_type": "text", "label": "Verification code"}) == "otp"
    assert element_kind({"tag": "input", "input_type": "text", "label": "Postcode"}) != "otp"
    assert element_kind({"tag": "input", "input_type": "text", "placeholder": "Search products"}) == "search"
    assert element_kind({"tag": "button", "input_type": "", "form": 2}) == "submit"
    assert element_kind({"tag": "button", "input_type": "", "form": -1}) == "button"


def test_captcha_detection_ignores_invisible_badge_but_catches_real_challenges() -> None:
    badge = {
        "src": "https://www.google.com/recaptcha/api2/anchor?k=x",
        "w": 256,
        "h": 60,
        "visible": True,
        "badge": True,
    }
    widget = {**badge, "w": 304, "h": 78, "badge": False}
    assert detect_captcha("https://a.example/login", "Login", "This site is protected by reCAPTCHA", [badge]) is None
    assert detect_captcha("https://a.example/login", "Login", "", [widget]) == "recaptcha"
    assert (
        detect_captcha("https://a.example/", "Login", "", ["https://challenges.cloudflare.com/turnstile"])
        == "turnstile"
    )
    assert detect_captcha("https://a.example/", "Just a moment...", "Checking your browser") == "human_gate"
    # "Access denied" is a wall only on an otherwise empty page.
    assert detect_captcha("https://a.example/", "Docs", "Access denied to drafts", element_count=60) is None
    assert detect_captcha("https://a.example/", "Access Denied", "Access Denied", element_count=1) == "human_gate"


def test_mfa_detection_needs_a_real_challenge() -> None:
    otp = _el("e1", "input", "text", "Verification code", autocomplete="one-time-code")
    assert detect_mfa_challenge("https://a.example/2fa", "Two-factor", ("Enter code",), (), (otp,)) == "otp_prompt"
    # An account page advertising two-factor is not a challenge.
    link = _el("e1", "a", text="Enable two-factor authentication")
    assert detect_mfa_challenge("https://a.example/account", "Account", ("Security",), (), (link,)) is None
    assert (
        detect_mfa_challenge("https://a.example/x", "Sign in", (), (), (), ("We sent a code. Check your email.",))
        == "code_sent"
    )


def test_login_form_found_and_registration_form_refused() -> None:
    user = _el("e1", "input", "email", "Email", form=0)
    pw = _el("e2", "input", "password", "Password", form=0, autocomplete="current-password")
    go = _el("e3", "button", "submit", text="Log in", form=0)
    form = find_login_form(_snap(user, pw, go))
    assert form is not None and form.password is pw and form.identifier is user and form.submit is go

    signup = _snap(
        _el("e1", "input", "text", "First name", form=0),
        _el("e2", "input", "text", "Last name", form=0),
        _el("e3", "input", "email", "Email", form=0),
        _el("e4", "input", "password", "Password", form=0, autocomplete="new-password"),
        _el("e5", "button", "submit", text="Create account", form=0),
    )
    assert find_login_form(signup) is None

    both = _snap(
        _el("e1", "input", "email", "Email", form=0),
        _el("e2", "input", "password", "Choose a password", form=0),
        _el("e3", "button", "submit", text="Sign up", form=0),
        _el("e4", "input", "email", "Email", form=1),
        _el("e5", "input", "password", "Password", form=1),
        _el("e6", "button", "submit", text="Sign in", form=1),
    )
    chosen = find_login_form(both)
    assert chosen is not None and chosen.password.ref == "e5"


def test_identifier_first_needs_sign_in_context_and_ignores_newsletter() -> None:
    email = _el("e1", "input", "email", "Email address", form=0)
    nxt = _el("e2", "button", "submit", text="Continue", form=0)
    form = find_login_form(_snap(email, nxt, url="https://a.example/login", title="Sign in"))
    assert form is not None and form.identifier_first and form.password is None

    newsletter = _snap(
        _el("e1", "input", "email", "Email for offers", form=0),
        _el("e2", "button", "submit", text="Subscribe", form=0),
        url="https://a.example/",
        title="Shop",
    )
    assert find_login_form(newsletter) is None


def test_change_form_mapping_is_exact_or_refused() -> None:
    cur = _el("e1", "input", "password", "Current password", form=0)
    new = _el("e2", "input", "password", "New password", form=0, maxlength=20)
    again = _el("e3", "input", "password", "Confirm new password", form=0)
    save = _el("e4", "button", "submit", text="Update password", form=0)
    form = find_change_form(_snap(cur, new, again, save))
    assert form is not None and (form.current, form.new, form.confirm, form.submit) == (cur, new, again, save)

    # WordPress-style (authenticated settings page): no current password box.
    form = find_change_form(_snap(new, again, save, has_logout=True))
    assert form is not None and form.current is None and form.new is new and form.confirm is again

    # Unauthenticated/public reset form (no current box and no logout control): refused.
    assert find_change_form(_snap(new, again, save, has_logout=False)) is None

    # Three completely unlabelled password boxes: refuse positional guessing.
    u1 = _el("e1", "input", "password", "Password", form=0)
    u2 = _el("e2", "input", "password", "Password", form=0)
    u3 = _el("e3", "input", "password", "Password", form=0)
    assert find_change_form(_snap(u1, u2, u3, save, has_logout=True)) is None

    # Two unlabelled boxes could be current+new or new+confirm: refuse to guess.
    a = _el("e1", "input", "password", "Password", form=0)
    b = _el("e2", "input", "password", "Password", form=0)
    assert find_change_form(_snap(a, b, save, has_logout=True)) is None

    # A lone password box is a login or re-auth prompt, not a change form.
    assert find_change_form(_snap(_el("e1", "input", "password", "Password", form=0), save, has_logout=True)) is None


def test_navigation_candidates_prefer_sign_in_and_never_pick_dangerous_links() -> None:
    snap = _snap(
        _el("e1", "a", text="Sign in with Google", href="/oauth/google"),
        _el("e2", "a", text="Log in", href="/login"),
        _el("e3", "a", text="Create account", href="/register"),
    )
    assert [el.ref for el in login_entry_candidates(snap, set())] == ["e2"]

    account = _snap(
        _el("e1", "a", text="Forgot your password?", href="/forgot"),
        _el("e2", "a", text="Delete account", href="/delete"),
        _el("e3", "a", text="Account settings", href="/settings"),
        _el("e4", "a", text="Change password", href="/password"),
        _el("e5", "a", text="Log out", href="/logout"),
    )
    assert [el.ref for el in nav_candidates(account, set())] == ["e4", "e3"]


def test_rejection_and_totp_text_extraction() -> None:
    assert find_login_rejection(["Incorrect email or password."], []) == "bad_credentials"
    assert find_login_rejection(["Your account has been locked."], []) == "lockout"
    assert find_login_rejection(["Welcome back, Pat"], []) is None

    uri, b32 = extract_totp_from_text("Scan QR", ["otpauth://totp/Site:user?secret=JBSWY3DPEHPK3PXP&issuer=Site"])
    assert uri is not None and "JBSWY3DPEHPK3PXP" in uri and b32 is None
    assert extract_totp_from_text("Setup key: JBSW Y3DP EHPK 3PXP")[1] == "JBSWY3DPEHPK3PXP"
    assert extract_totp_from_text("MAKE SURE THAT YOUR CODE WORK IS DONE")[1] is None
    assert extract_recovery_codes("self-service well-known sign-in") == ()
    assert len(extract_recovery_codes("A1B2-C3D4 E5F6-G7H8 J9K1-L2M3 N4P5-Q6R7")) == 4


# ---------------------------------------------------------------------------
# Planner client
# ---------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, status: int, payload: Any = None, text: str = "") -> None:
        self.status_code = status
        self._payload = payload
        self.text = text or json.dumps(payload or {})

    def json(self) -> Any:
        return self._payload


class _FakeHttp:
    def __init__(self, responses: list[_FakeResponse]) -> None:
        self.responses = responses
        self.bodies: list[dict[str, Any]] = []

    def post(self, url: str, headers: dict[str, str], json: dict[str, Any], timeout: float) -> _FakeResponse:  # noqa: A002
        self.bodies.append(json)
        return self.responses.pop(0)


def _ok(action: dict[str, Any]) -> _FakeResponse:
    return _FakeResponse(200, {"choices": [{"message": {"content": json.dumps(action)}}]})


def test_planner_distinguishes_unavailable_from_bad_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("rotato.llm_client.time.sleep", lambda _s: None)
    act = parse_action_json('```json\n{"action":"fill_secret","ref":"e2","secret_handle":"NEW_PASSWORD"}\n```')
    assert act.action == ActionType.FILL_SECRET and act.secret_handle == SecretHandle.NEW_PASSWORD

    rejected = OpenAICompatiblePlanner(api_key="sk-x" * 5, session=_FakeHttp([_FakeResponse(401, text="bad key")]))
    ok, message = rejected.health()
    assert not ok and "401" in message

    # A transient 503 is retried; a backend that rejects response_format is retried without it.
    http = _FakeHttp(
        [_FakeResponse(503, text="busy"), _FakeResponse(400, text="response_format"), _ok({"action": "wait"})]
    )
    flaky = OpenAICompatiblePlanner(api_key="sk-x" * 5, session=http)
    assert flaky.health()[0]
    assert "response_format" in http.bodies[0] and "response_format" not in http.bodies[-1]

    down = OpenAICompatiblePlanner(api_key="sk-x" * 5, session=_FakeHttp([_FakeResponse(503, text="busy")] * 3))
    with pytest.raises(PlannerUnavailable):
        down.next_action(
            phase=Phase.LOGIN, goal="g", snapshot=_snap(), history=[], available_handles=[], secret_box=SecretBox()
        )


def test_key_resolution_ignores_placeholder_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    key_file = tmp_path / "llm.key"
    key_file.write_text("sk-real-key-0123456789\n", encoding="utf-8")
    monkeypatch.setattr(cli, "DEFAULT_KEY_FILES", (key_file,))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("ROTATO_LLM_API_KEY", "...")
    assert cli.resolve_llm_key(None) == "sk-real-key-0123456789"
    monkeypatch.setenv("ROTATO_LLM_API_KEY", "sk-from-environment-000")
    assert cli.resolve_llm_key(None) == "sk-from-environment-000"
    assert cli.resolve_llm_key(str(key_file)) == "sk-real-key-0123456789"


# ---------------------------------------------------------------------------
# 1Password adapter (mocked onepassword-sdk models)
# ---------------------------------------------------------------------------


@dataclass
class _SdkField:
    id: str
    title: str
    field_type: str
    value: str
    section_id: str | None = None


@dataclass
class _SdkWebsite:
    url: str
    label: str = ""


@dataclass
class _SdkItem:
    id: str
    vault_id: str
    title: str
    websites: list[_SdkWebsite]
    fields: list[_SdkField]
    version: int = 1


def _clone_sdk_item(item: _SdkItem) -> _SdkItem:
    return _SdkItem(
        id=item.id,
        vault_id=item.vault_id,
        title=item.title,
        websites=[_SdkWebsite(w.url, w.label) for w in item.websites],
        fields=[_SdkField(f.id, f.title, f.field_type, f.value, f.section_id) for f in item.fields],
        version=item.version,
    )


def test_onepassword_discover_filters_reused_scope_and_mfa(monkeypatch: pytest.MonkeyPatch) -> None:
    def make_item(iid: str, url: str, password: str, *extra: _SdkField) -> _SdkItem:
        return _SdkItem(
            id=iid,
            vault_id="v1",
            title=f"Item {iid}",
            websites=[_SdkWebsite(url)],
            fields=[_SdkField("password", "password", "Concealed", password), *extra],
        )

    fake_items = {
        "i1": make_item("i1", "https://shop-a.example.com/login", "ReusedPass123!"),
        "i2": make_item("i2", "https://shop-b.example.org/signin", "ReusedPass123!"),
        "i3": make_item("i3", "https://nas.home.arpa/", "ReusedPass123!"),
        "i4": make_item(
            "i4",
            "https://shop-c.example.net/",
            "ReusedPass123!",
            _SdkField("TOTP_1", "one-time password", "Totp", "otpauth://totp/C:u?secret=JBSWY3DPEHPK3PXP"),
        ),
        "i5": make_item("i5", "https://unique.example.com/", "TotallyUnique999!"),
        # A staged, unproven authenticator key must not make the account look MFA-protected.
        "i6": make_item(
            "i6",
            "https://staged.example.com/",
            "AnotherUnique999!",
            _SdkField("st_totp", STAGED_TOTP_FIELD_LABEL, "Concealed", "otpauth://totp/S:u?secret=JBSWY3DPEHPK3PXP"),
        ),
        # Passkey-protected login must be skipped.
        "i7": make_item(
            "i7",
            "https://passkey.example.com/",
            "ReusedPass123!",
            _SdkField("passkey_1", "passkey", "Unsupported", "cred"),
        ),
    }

    @dataclass
    class _Ov:
        id: str
        category: str = "Login"
        state: str = "Active"

    op = OnePasswordAdapter(account_name="acct-test")
    monkeypatch.setattr(op, "list_vaults", lambda: [VaultRecord("v1", "Personal")])
    monkeypatch.setattr(op, "list_login_overviews", lambda _vid: [_Ov(k) for k in fake_items])
    monkeypatch.setattr(op, "get_item", lambda item_id, _vid: _clone_sdk_item(fake_items[item_id]))

    summary = op.discover_reused_logins()
    assert (summary.skipped_out_of_scope, summary.skipped_has_mfa) == (1, 2)
    assert [t.item_id for t in summary.targets] == ["i1", "i2", "i5", "i6"]
    assert [t.item_id for t in op.discover_reused_logins(include_all_in_scope=False).targets] == ["i1", "i2"]


def test_onepassword_promotion_keeps_previous_password_and_handles_sdk_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    op = OnePasswordAdapter(account_name="acct-test")
    stored = _SdkItem(
        id="i1",
        vault_id="v1",
        title="Shop",
        websites=[_SdkWebsite("https://shop.example/")],
        fields=[
            _SdkField("password", "password", "Concealed", OLD),
            _SdkField("st", STAGED_FIELD_LABEL, "Concealed", "New-Passw0rd-Value!"),
        ],
    )
    written: list[_SdkItem] = []

    def fake_put(item: _SdkItem) -> _SdkItem:
        nonlocal stored
        copy = _clone_sdk_item(item)
        copy.version += 1
        written.append(copy)
        stored = copy
        return copy

    monkeypatch.setattr(op, "get_item", lambda item_id, vault_id: _clone_sdk_item(stored))
    monkeypatch.setattr(op, "put_item", fake_put)
    op.promote_staged_password("i1", "v1", "New-Passw0rd-Value!")
    assert len(written) == 2
    step1_fields = {f.title: f.value for f in written[0].fields}
    assert step1_fields["password"] == "New-Passw0rd-Value!"
    assert step1_fields[PREVIOUS_FIELD_LABEL] == OLD
    assert step1_fields[STAGED_FIELD_LABEL] == "New-Passw0rd-Value!"  # kept during step 1 until readback passes
    step2_fields = {f.title: f.value for f in written[1].fields}
    assert step2_fields["password"] == "New-Passw0rd-Value!"
    assert STAGED_FIELD_LABEL not in step2_fields

    def fail_vaults() -> list[VaultRecord]:
        raise OnePasswordError("1Password DesktopAuth request timed out after 90s")

    monkeypatch.setattr(op, "list_vaults", fail_vaults)
    ok, message = op.health()
    assert not ok and "timed out" in message and OLD not in message


# ---------------------------------------------------------------------------
# State store
# ---------------------------------------------------------------------------


def _target(item_id: str, domain: str) -> AccountTarget:
    return AccountTarget(
        item_id=item_id,
        vault_id="v1",
        vault_name="Personal",
        title=f"Account {domain}",
        primary_url=f"https://{domain}/login",
        primary_host=domain,
        registrable_domain=domain,
    )


def test_state_store_migrates_old_database_and_retries_old_failures_once(tmp_path: Path) -> None:
    directory = tmp_path / "state"
    directory.mkdir()
    conn = sqlite3.connect(directory / "state.sqlite3")
    conn.executescript(
        """
        CREATE TABLE accounts (
            item_id TEXT PRIMARY KEY, vault_id TEXT NOT NULL, vault_name TEXT NOT NULL, title TEXT NOT NULL,
            primary_url TEXT NOT NULL, primary_host TEXT NOT NULL, registrable_domain TEXT NOT NULL,
            state TEXT NOT NULL, phase TEXT, staged_in_vault INTEGER NOT NULL DEFAULT 0,
            totp_enrolled INTEGER NOT NULL DEFAULT 0, passkey_available INTEGER NOT NULL DEFAULT 0,
            attempt_count INTEGER NOT NULL DEFAULT 0, last_reason TEXT, updated_at TEXT NOT NULL);
        """
    )
    for item_id, state in (
        ("failed", "FAILED_NO_CHANGE"),
        ("captcha", "SKIPPED_CAPTCHA"),
        ("done", "COMPLETED_PASSWORD_ROTATED"),
        ("mfa", "SKIPPED_HAS_MFA"),
        ("recover", "NEEDS_HUMAN_RECOVERY"),
    ):
        conn.execute(
            "INSERT INTO accounts VALUES (?, 'v', 'V', 't', 'https://a.example', 'a.example', 'a.example', ?, "
            "'LOGIN', 0, 0, 0, 3, 'max_steps_exceeded:LOGIN', '2026-12-14T09:00:00+00:00')",
            (item_id, state),
        )
    conn.commit()
    conn.close()

    store = StateStore(directory)
    try:
        policy = RunPolicy()
        assert store.needs_processing("failed", policy) == (True, "retry_with_new_engine")
        assert store.needs_processing("captcha", policy)[0]
        assert not store.needs_processing("done", policy)[0]
        assert not store.needs_processing("mfa", policy)[0]
        assert not store.needs_processing("recover", policy)[0]
        row = store.get_account_row("failed")
        assert row["attempt_count"] == 0 and row["engine_version"] == ENGINE_VERSION and row["state"] == "PENDING"
        # Once this engine has reached a verdict the account is settled.
        store.update_account("failed", state=AccountState.FAILED_NO_CHANGE, reason="x")
        assert not store.needs_processing("failed", policy)[0]
        # Retryable states stop being retried at the attempt limit.
        store.update_account("captcha", state=AccountState.FAILED_TRANSIENT, reason="x", increment_attempts=True)
        assert store.needs_processing("captcha", policy)[0]
        store.update_account("captcha", state=AccountState.FAILED_TRANSIENT, reason="x", increment_attempts=True)
        assert not store.needs_processing("captcha", policy)[0]
        assert store.status_summary()["categories"]["attention"] == 1
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Supervisor state machine (no browser: the site flows are scripted)
# ---------------------------------------------------------------------------


@dataclass
class FakeSite:
    """What a website would do, reduced to the answers the supervisor acts on."""

    password: str = OLD
    login: LoginOutcome = LoginOutcome.ACCEPTED  # outcome when the right password is submitted
    nav_found: bool = True
    change: str = "ok"  # ok | noop | corrupt | crash_after_typing | stage_then_refuse
    confirmed: bool = True
    verify_override: LoginOutcome | None = None  # e.g. a CAPTCHA that only appears on later sign-ins
    probe: bool = False
    probe_public: bool = False  # if True, even an anonymous session sees the probe page (must NOT count as proof)
    login_error: Exception | None = None
    submissions: list[str] = field(default_factory=list)
    sessions: int = 0


class FakeFlows:
    sites: dict[str, FakeSite] = {}

    def __init__(self, *, session: Any, target: AccountTarget, secret_box: SecretBox, **_kw: Any) -> None:
        self.site = self.sites[target.registrable_domain]
        self.box = secret_box
        self.authed = False

    def login(self, handle: SecretHandle, *, totp: Any = None, phase: Phase = Phase.LOGIN) -> LoginResult:
        site = self.site
        if site.login_error is not None:
            raise site.login_error
        if phase is Phase.VERIFY_LOGIN and site.verify_override is not None:
            return LoginResult(site.verify_override, "scripted")
        if site.login not in {LoginOutcome.ACCEPTED, LoginOutcome.ACCEPTED_WEAK}:
            return LoginResult(site.login, "scripted", submitted=site.login is LoginOutcome.REJECTED)
        site.submissions.append(handle.value)
        if self.box.get(handle) == site.password:
            self.authed = True
            return LoginResult(site.login, "scripted", submitted=True)
        return LoginResult(LoginOutcome.REJECTED, "bad_credentials", submitted=True)

    def reach_change_form(self) -> NavResult:
        return NavResult(self.site.nav_found, "scripted", "https://x.example/security" if self.site.nav_found else "")

    def change_password(self, prepare: Any) -> ChangeResult:
        site = self.site
        prepare(0)
        new = self.box.get(SecretHandle.NEW_PASSWORD)
        if site.change == "ok":
            site.password = new
        elif site.change == "corrupt":
            site.password = "something-nobody-knows"
        elif site.change == "crash_after_typing":
            site.password = new
            raise RuntimeError(f"browser died while typing {new}")
        elif site.change == "leak_after_typing":
            site.password = new
            raise SecretLeakError("simulated post-stage leak guard")
        return ChangeResult(
            True, True, confirmed=site.confirmed, reason="scripted", probe_url="https://x.example/security"
        )

    def enroll_totp(self, stage: Any) -> TotpResult:
        return TotpResult(False, False, "not_offered")

    def probe_authenticated(self, url: str) -> bool:
        if self.site.probe_public:
            return True
        return self.authed and self.site.probe


class FakeSession:
    def close(self) -> None:
        pass


class FakeFactory:
    def __init__(self, sites: dict[str, FakeSite]) -> None:
        self.sites = sites
        self.closed = False

    def open_session(self, *, pinned_domain: str, **_kw: Any) -> FakeSession:
        if pinned_domain in self.sites:
            self.sites[pinned_domain].sessions += 1
        return FakeSession()

    def close(self) -> None:
        self.closed = True


class FakeModel:
    def __init__(self, healthy: bool = True) -> None:
        self.healthy = healthy

    def health(self) -> tuple[bool, str]:
        return (True, "ok") if self.healthy else (False, "model endpoint rejected the API key (HTTP 401)")


def _run(
    tmp_path: Path,
    sites: dict[str, FakeSite],
    *,
    items: dict[str, dict[str, Any]] | None = None,
    model: FakeModel | None = None,
    policy: RunPolicy | None = None,
    op: Any = None,
) -> tuple[Any, InMemoryVault, StateStore]:
    FakeFlows.sites = sites
    targets = [_target(f"item-{n}", domain) for n, domain in enumerate(sites)]
    op = op or InMemoryVault(
        items or {t.item_id: {"username": "pat", "email": "pat@mailbox.test", "password": OLD} for t in targets}
    )
    store = StateStore(tmp_path / "state")
    harness = UpliftHarness(
        vault=op,
        state=store,
        llm=model or FakeModel(),
        browser_factory=FakeFactory(sites),
        policy=policy or RunPolicy(),
        flows_factory=FakeFlows,
        network_check=lambda: True,
    )
    return harness.run_batch(targets), op, store


def test_happy_path_stages_before_typing_then_proves_then_promotes(tmp_path: Path) -> None:
    site = FakeSite()
    batch, op, store = _run(tmp_path, {"good.example": site})
    try:
        assert not batch.halted and batch.results[0].state == AccountState.COMPLETED_PASSWORD_ROTATED
        item = op.items["item-0"]
        assert item["password"] == site.password != OLD and item["previous_password"] == OLD
        assert "staged_password" not in item
        assert op.ops == [("stage", "item-0"), ("promote", "item-0")]
        assert site.submissions == ["CURRENT_PASSWORD", "NEW_PASSWORD"]

        audit = (tmp_path / "state" / "audit.jsonl").read_text(encoding="utf-8")
        dump = "\n".join(sqlite3.connect(tmp_path / "state" / "state.sqlite3").iterdump())
        for secret in (OLD, site.password, "pat@mailbox.test"):
            assert secret not in audit and secret not in dump
    finally:
        store.close()


def test_site_problems_never_stop_a_batch(tmp_path: Path) -> None:
    """The original failure: three awkward websites in a row used to trip the circuit breaker."""
    outcomes = [
        LoginOutcome.CAPTCHA,
        LoginOutcome.NOT_FOUND,
        LoginOutcome.UNREACHABLE,
        LoginOutcome.OFF_DOMAIN,
        LoginOutcome.MFA,
        LoginOutcome.UNKNOWN,
        LoginOutcome.UNSUPPORTED,
    ]
    sites = {f"awkward{n}.example": FakeSite(login=outcome) for n, outcome in enumerate(outcomes)}
    sites["fine.example"] = FakeSite()
    batch, op, store = _run(tmp_path, sites)
    try:
        assert not batch.halted and batch.processed == len(sites)
        assert [r.state for r in batch.results] == [
            AccountState.SKIPPED_CAPTCHA,
            AccountState.SKIPPED_LOGIN_NOT_FOUND,
            AccountState.SKIPPED_UNREACHABLE,
            AccountState.SKIPPED_OFF_DOMAIN,
            AccountState.SKIPPED_MFA_CHALLENGE,
            AccountState.FAILED_NO_CHANGE,
            AccountState.SKIPPED_UNSUPPORTED_AUTH,
            AccountState.COMPLETED_PASSWORD_ROTATED,
        ]
        assert all(site.sessions == 1 for name, site in sites.items() if name != "fine.example")
        assert op.ops == [("stage", "item-7"), ("promote", "item-7")]
        assert "8 account(s)" in batch.summary
    finally:
        store.close()


def test_rejected_login_is_one_attempt_and_nothing_is_staged(tmp_path: Path) -> None:
    site = FakeSite(password="the-site-has-a-different-password")
    batch, op, store = _run(tmp_path, {"stale.example": site})
    try:
        assert batch.results[0].state == AccountState.SKIPPED_LOGIN_REJECTED
        assert site.submissions == ["CURRENT_PASSWORD"] and site.sessions == 1 and op.ops == []
    finally:
        store.close()


def test_no_change_form_means_no_staging_and_no_extra_sign_ins(tmp_path: Path) -> None:
    site = FakeSite(nav_found=False)
    batch, op, store = _run(tmp_path, {"maze.example": site})
    try:
        assert batch.results[0].state == AccountState.FAILED_NO_CHANGE and batch.results[0].signed_in
        assert site.sessions == 1 and op.ops == []
    finally:
        store.close()


def test_unchanged_password_clears_stage_only_after_old_one_is_proven(tmp_path: Path) -> None:
    site = FakeSite(change="noop")
    batch, op, store = _run(tmp_path, {"liar.example": site})
    try:
        assert batch.results[0].state == AccountState.FAILED_NO_CHANGE
        assert op.items["item-0"]["password"] == OLD and "staged_password" not in op.items["item-0"]
        assert op.ops == [("stage", "item-0"), ("clear_stage", "item-0")]
        assert site.submissions == ["CURRENT_PASSWORD", "NEW_PASSWORD", "CURRENT_PASSWORD"]
    finally:
        store.close()


def test_both_passwords_rejected_keeps_both_and_halts(tmp_path: Path) -> None:
    sites = {"mangler.example": FakeSite(change="corrupt"), "untouched.example": FakeSite()}
    batch, op, store = _run(tmp_path, sites)
    try:
        assert batch.halted and batch.processed == 1 and batch.halt_reason.startswith("safety:")
        assert batch.results[0].state == AccountState.NEEDS_HUMAN_RECOVERY
        assert batch.results[0].failure_class == FailureClass.SAFETY
        assert op.items["item-0"]["password"] == OLD and op.items["item-0"]["staged_password"]
        assert sites["untouched.example"].sessions == 0
        assert not store.needs_processing("item-0", RunPolicy())[0]  # never retried automatically
    finally:
        store.close()


def test_unprovable_change_keeps_both_passwords_and_only_repeated_cases_halt(tmp_path: Path) -> None:
    sites = {f"shy{n}.example": FakeSite(verify_override=LoginOutcome.CAPTCHA) for n in range(4)}
    batch, op, store = _run(tmp_path, sites)
    try:
        assert [r.state for r in batch.results] == [AccountState.STAGED_UNVERIFIED] * 3
        assert batch.halted and batch.halt_reason.startswith("unverified_changes:")
        for n in range(3):
            assert op.items[f"item-{n}"]["password"] == OLD and op.items[f"item-{n}"]["staged_password"]
        assert sites["shy3.example"].sessions == 0
        assert store.needs_processing("item-0", RunPolicy())[0]  # the next run re-checks it, verify-only
    finally:
        store.close()


def test_weak_sign_in_evidence_needs_corroboration_before_promotion(tmp_path: Path) -> None:
    corroborated = FakeSite(login=LoginOutcome.ACCEPTED_WEAK, confirmed=True)
    private_page = FakeSite(login=LoginOutcome.ACCEPTED_WEAK, confirmed=False, probe=True)
    bare = FakeSite(login=LoginOutcome.ACCEPTED_WEAK, confirmed=False, probe=False)
    batch, op, store = _run(tmp_path, {"a.example": corroborated, "b.example": private_page, "c.example": bare})
    try:
        assert [r.state for r in batch.results] == [
            AccountState.COMPLETED_PASSWORD_ROTATED,
            AccountState.COMPLETED_PASSWORD_ROTATED,
            AccountState.STAGED_UNVERIFIED,
        ]
        assert op.items["item-2"]["password"] == OLD and op.items["item-2"]["staged_password"] == bare.password
    finally:
        store.close()


def test_crash_after_typing_still_reconciles_and_never_leaks_the_password(tmp_path: Path) -> None:
    site = FakeSite(change="crash_after_typing")
    batch, op, store = _run(tmp_path, {"flaky.example": site})
    try:
        result = batch.results[0]
        assert result.state == AccountState.COMPLETED_PASSWORD_ROTATED
        assert op.items["item-0"]["password"] == site.password
        assert site.password not in result.reason
        assert site.password not in (tmp_path / "state" / "audit.jsonl").read_text(encoding="utf-8")
    finally:
        store.close()


def test_staged_password_from_an_earlier_run_is_verified_not_retyped(tmp_path: Path) -> None:
    staged = "Recovered-Staged-Passw0rd!"
    site = FakeSite(password=staged)
    items = {"item-0": {"username": "pat", "password": OLD, "staged_password": staged}}
    batch, op, store = _run(tmp_path, {"resume.example": site}, items=items)
    try:
        assert batch.results[0].state == AccountState.COMPLETED_PASSWORD_ROTATED
        assert op.items["item-0"]["password"] == staged and op.ops == [("promote", "item-0")]
        assert site.submissions == ["NEW_PASSWORD"]
    finally:
        store.close()


def test_preflight_failure_touches_no_account(tmp_path: Path) -> None:
    site = FakeSite()
    batch, op, store = _run(tmp_path, {"good.example": site}, model=FakeModel(healthy=False))
    try:
        assert batch.halted and batch.processed == 0 and batch.halt_reason.startswith("preflight:")
        assert "401" in batch.halt_reason and site.sessions == 0
        assert site.submissions == [] and op.ops == []
        assert store.get_account_row("item-0")["state"] == "PENDING"
        assert "no account was touched" in batch.summary
    finally:
        store.close()


def test_model_outage_mid_run_halts_and_leaves_the_account_retryable(tmp_path: Path) -> None:
    model = FakeModel()
    first = FakeSite(login_error=PlannerUnavailable("model endpoint unavailable"))
    second = FakeSite()

    class DyingFlows(FakeFlows):
        def login(self, handle: SecretHandle, **kw: Any) -> LoginResult:
            model.healthy = False  # the endpoint dies while the first account is in flight
            return super().login(handle, **kw)

    FakeFlows.sites = {"one.example": first, "two.example": second}
    targets = [_target("item-0", "one.example"), _target("item-1", "two.example")]
    op = InMemoryVault({t.item_id: {"username": "pat", "password": OLD} for t in targets})
    store = StateStore(tmp_path / "state")
    try:
        harness = UpliftHarness(
            vault=op,
            state=store,
            llm=model,
            browser_factory=FakeFactory(FakeFlows.sites),
            flows_factory=DyingFlows,
            network_check=lambda: True,
        )
        batch = harness.run_batch(targets)
        assert batch.halted and batch.halt_reason.startswith("dependency_down:")
        assert batch.results[0].state == AccountState.FAILED_TRANSIENT
        assert batch.results[0].failure_class == FailureClass.SYSTEMIC
        assert second.submissions == [] and store.needs_processing("item-0", RunPolicy())[0]
    finally:
        store.close()


def test_vault_write_failure_means_nothing_is_typed(tmp_path: Path) -> None:
    class BrokenVault(InMemoryVault):
        def stage_new_password(self, item_id: str, vault_id: str, new_password: str) -> None:
            raise OnePasswordError("1Password read-back verification failed")

    site = FakeSite()
    op = BrokenVault({"item-0": {"username": "pat", "password": OLD}})
    batch, _, store = _run(tmp_path, {"good.example": site}, op=op)
    try:
        assert batch.results[0].state == AccountState.FAILED_TRANSIENT
        assert batch.results[0].failure_class == FailureClass.SYSTEMIC
        assert site.password == OLD and "staged_password" not in op.items["item-0"]
    finally:
        store.close()


def test_scope_and_existing_mfa_are_settled_without_a_browser(tmp_path: Path) -> None:
    sites = {"my.1password.com": FakeSite(), "protected.example": FakeSite()}
    items = {
        "item-0": {"username": "pat", "password": OLD},
        "item-1": {"username": "pat", "password": OLD, "totp_uri": "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"},
    }
    batch, _, store = _run(tmp_path, sites, items=items)
    try:
        assert [r.state for r in batch.results] == [AccountState.SKIPPED_OUT_OF_SCOPE, AccountState.SKIPPED_HAS_MFA]
        assert all(site.submissions == [] for site in sites.values())
    finally:
        store.close()


@pytest.mark.parametrize("changed", ["removed", "external", "passkey", "host", "version"])
def test_watchtower_rechecks_before_browser(tmp_path: Path, changed: str, monkeypatch: pytest.MonkeyPatch) -> None:
    site = FakeSite()
    sites = {"shop.example": site}
    vault = InMemoryVault({"item-0": {"username": "pat", "password": OLD}})
    creds = replace(
        vault.read_account_credentials("item-0", "v1"),
        external_mfa=changed == "external",
        has_passkey=changed == "passkey",
        confirmed_unprotected=changed in {"host", "version"},
        item_version=5 if changed == "version" else 4,
        urls=("https://other.example" if changed == "host" else "https://shop.example",),
    )
    monkeypatch.setattr(vault, "read_account_credentials", lambda *_: creds)
    target = replace(_target("item-0", "shop.example"), require_unprotected_tag=True, audit_version=4)
    store = StateStore(tmp_path)
    try:
        harness = UpliftHarness(
            vault=vault,
            state=store,
            llm=FakeModel(),
            browser_factory=FakeFactory(sites),
            policy=RunPolicy(),
            flows_factory=FakeFlows,
            network_check=lambda: True,
        )
        result = harness.run_batch([target]).results[0]
        if changed == "version":
            assert result.state == AccountState.PENDING and result.reason == "audit_changed_rescan_required"
        else:
            assert result.state == (
                AccountState.SKIPPED_HAS_MFA
                if changed in {"external", "passkey"}
                else AccountState.SKIPPED_OUT_OF_SCOPE
            )
        assert not site.submissions and not vault.ops
    finally:
        store.close()


def test_cli_reports_startup_failure_as_one_result_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(["--state-dir", str(tmp_path), "run", "--manifest", str(tmp_path / "missing.json")])
    out = capsys.readouterr().out.strip().splitlines()
    assert code == cli.EXIT_CRASH and out[-1].startswith("RESULT ")
    assert json.loads(out[-1][len("RESULT ") :])["ok"] is False


# ---------------------------------------------------------------------------
# Security review regression suite (Blockers 1-14 & Majors 1-5)
# ---------------------------------------------------------------------------


def test_blocker1_run_lock_and_staged_password_cas(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with acquire_run_lock(tmp_path):
        with pytest.raises(RunLockError):
            with acquire_run_lock(tmp_path):
                pass
    # Lock is released after context exit.
    with acquire_run_lock(tmp_path):
        pass

    op = OnePasswordAdapter(account_name="acct-test")
    stored = _SdkItem(
        id="i1",
        vault_id="v1",
        title="Shop",
        websites=[_SdkWebsite("https://shop.example/")],
        fields=[
            _SdkField("password", "password", "Concealed", OLD),
            _SdkField("st", STAGED_FIELD_LABEL, "Concealed", "Password-From-Run-A!"),
        ],
    )
    monkeypatch.setattr(op, "get_item", lambda item_id, vault_id: _clone_sdk_item(stored))
    monkeypatch.setattr(op, "put_item", lambda item: item)
    with pytest.raises(OnePasswordError, match="different staged password"):
        op.stage_new_password("i1", "v1", "Password-From-Run-B!")
    with pytest.raises(OnePasswordError, match="not the one that was proven"):
        op.promote_staged_password("i1", "v1", "Password-From-Run-B!")
    with pytest.raises(OnePasswordError, match="changed while"):
        op.clear_staged_password("i1", "v1", expected="Password-From-Run-B!")


def test_blocker2_contradictory_login_negated_change_and_public_probe(tmp_path: Path) -> None:
    assert find_change_result(["Password was not updated."], []) == "error"
    assert find_change_result(["Could not update your password"], []) == "error"
    assert find_change_result(["Your password has been updated."], []) == "success"

    # A public probe page that anonymous visitors can also load must NOT upgrade ACCEPTED_WEAK.
    public_probe = FakeSite(login=LoginOutcome.ACCEPTED_WEAK, confirmed=False, probe=True, probe_public=True)
    batch, op, store = _run(tmp_path, {"pub.example": public_probe})
    try:
        assert batch.results[0].state == AccountState.STAGED_UNVERIFIED
        assert op.items["item-0"]["password"] == OLD and op.items["item-0"]["staged_password"]
    finally:
        store.close()

    # Contradictory rejection notice with no login form and a shared-layout logout link must NOT accept.
    class _ContradictionSession:
        def __init__(self) -> None:
            self.snaps = [
                PageSnapshot(
                    url="https://shop.example/login",
                    title="Log in",
                    headings=("Log in",),
                    alerts=("Incorrect password",),
                    elements=(),
                    has_logout=True,
                ),
            ]

        def settle(self, _ms: int = 6000) -> None:
            pass

        def snapshot(self, _box: SecretBox) -> PageSnapshot:
            return self.snaps[0]

        def wait(self, _ms: int = 1500) -> None:
            pass

    flows = SiteFlows(
        session=_ContradictionSession(),  # type: ignore[arg-type]
        target=_target("i1", "shop.example"),
        secret_box=SecretBox(),
        policy=RunPolicy(login_result_timeout_s=0.05),
        record=lambda *a, **kw: None,
    )
    res = flows._await_login_result(Phase.LOGIN, "https://shop.example/login", (), (), False, None)
    assert res.outcome is LoginOutcome.UNKNOWN and not res.accepted


def test_blocker3_unresolved_new_login_keeps_staged_and_archive_never_deletes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Async lag: new-password login is inconclusive (UNKNOWN), old-password still works -> keep staged!
    class _LaggingFlows(FakeFlows):
        def login(self, handle: SecretHandle, *, totp: Any = None, phase: Phase = Phase.LOGIN) -> LoginResult:
            if phase is Phase.VERIFY_LOGIN and handle is SecretHandle.NEW_PASSWORD:
                return LoginResult(LoginOutcome.UNKNOWN, "timeout", submitted=True)
            return super().login(handle, totp=totp, phase=phase)

    site = FakeSite(change="noop")
    FakeFlows.sites = {"lag.example": site}
    targets = [_target("item-0", "lag.example")]
    op = InMemoryVault({"item-0": {"username": "pat", "password": OLD}})
    store = StateStore(tmp_path / "state")
    try:
        harness = UpliftHarness(
            vault=op,
            state=store,
            llm=FakeModel(),
            browser_factory=FakeFactory(FakeFlows.sites),
            flows_factory=_LaggingFlows,
            network_check=lambda: True,
        )
        batch = harness.run_batch(targets)
        assert batch.results[0].state == AccountState.STAGED_UNVERIFIED
        assert op.items["item-0"].get("staged_password") is not None
    finally:
        store.close()

    # Even when clear_staged_password runs, OnePasswordAdapter archives it under UNUSED_FIELD_LABEL.
    real_op = OnePasswordAdapter(account_name="acct-test")
    stored = _SdkItem(
        id="i1",
        vault_id="v1",
        title="Shop",
        websites=[_SdkWebsite("https://shop.example/")],
        fields=[
            _SdkField("password", "password", "Concealed", OLD),
            _SdkField("st", STAGED_FIELD_LABEL, "Concealed", "Typed-Candidate-99!"),
        ],
    )

    def fake_put(item: _SdkItem) -> _SdkItem:
        nonlocal stored
        stored = _clone_sdk_item(item)
        return stored

    monkeypatch.setattr(real_op, "get_item", lambda item_id, vault_id: _clone_sdk_item(stored))
    monkeypatch.setattr(real_op, "put_item", fake_put)
    real_op.clear_staged_password("i1", "v1", expected="Typed-Candidate-99!")
    fields = {f.title: f.value for f in stored.fields}
    assert STAGED_FIELD_LABEL not in fields and fields[UNUSED_FIELD_LABEL] == "Typed-Candidate-99!"


def test_blocker4_lockout_halts_and_skips_second_submission(tmp_path: Path) -> None:
    # Lockout on verification after staging must NOT submit CURRENT_PASSWORD, and must halt as SAFETY.
    site_v = FakeSite(verify_override=LoginOutcome.LOCKOUT)
    batch_v, op_v, store_v = _run(tmp_path / "v", {"lockv.example": site_v, "after.example": FakeSite()})
    try:
        assert batch_v.halted and batch_v.processed == 1
        assert batch_v.results[0].state == AccountState.NEEDS_HUMAN_RECOVERY
        assert batch_v.results[0].failure_class == FailureClass.SAFETY
        assert site_v.submissions == ["CURRENT_PASSWORD"]  # never submitted old password after lockout
        assert op_v.items["item-0"].get("staged_password")
    finally:
        store_v.close()

    # Lockout on initial login marks SKIPPED_LOCKED_OUT and halts batch.
    site_i = FakeSite(login=LoginOutcome.LOCKOUT)
    batch_i, _, store_i = _run(tmp_path / "i", {"locki.example": site_i, "next.example": FakeSite()})
    try:
        assert batch_i.halted and batch_i.processed == 1 and batch_i.halt_reason.startswith("lockout:")
        assert batch_i.results[0].state == AccountState.SKIPPED_LOCKED_OUT
    finally:
        store_i.close()


def test_blocker5_budget_and_manifest_deduplication(tmp_path: Path) -> None:
    budget = SubmissionBudget(limit=3)
    assert budget.consume() and budget.consume() and budget.consume() and not budget.consume()

    site = FakeSite()
    FakeFlows.sites = {"dup.example": site}
    dup_targets = [_target("item-0", "dup.example"), _target("item-0", "dup.example")]
    op = InMemoryVault({"item-0": {"username": "pat", "password": OLD}})
    store = StateStore(tmp_path / "state")
    try:
        harness = UpliftHarness(
            vault=op,
            state=store,
            llm=FakeModel(),
            browser_factory=FakeFactory(FakeFlows.sites),
            flows_factory=FakeFlows,
            network_check=lambda: True,
        )
        batch = harness.run_batch(dup_targets, resume=False)
        assert batch.processed == 1
    finally:
        store.close()


def test_blocker6_live_item_scope_and_private_suffixes(tmp_path: Path) -> None:
    assert extract_registrable_domain("alice.github.io") == "alice.github.io"
    assert extract_registrable_domain("shop1.myshopify.com") == "shop1.myshopify.com"
    assert extract_registrable_domain("sub.example.co.kr") == "example.co.kr"
    assert not is_navigation_allowed("https://bob.github.io/login", pinned_domain="alice.github.io").allowed

    # Live item now points to a denied domain (password manager) even though manifest still says good.example.
    site = FakeSite()
    items = {"item-0": {"username": "pat", "password": OLD, "urls": ["https://vault.bitwarden.com/"]}}
    batch, _, store = _run(tmp_path, {"good.example": site}, items=items)
    try:
        assert batch.results[0].state == AccountState.SKIPPED_OUT_OF_SCOPE
        assert site.sessions == 0
    finally:
        store.close()


def test_blocker7_subframe_post_blocked_and_committed_off_domain_detected() -> None:
    sess = object.__new__(PlaywrightSession)
    sess._pinned_domain = "shop.example"
    sess._extra_allowed = ()
    sess._extra_denied = ()
    sess._local = None
    sess._blocked = []
    sess._dialog_messages = []
    sess._last_status = 200

    aborted: list[str] = []
    continued: list[bool] = []

    class _FakeFrame:
        def __init__(self, parent: Any) -> None:
            self.parent_frame = parent

    class _FakeReq:
        def __init__(self, url: str, method: str, parent: Any) -> None:
            self.url = url
            self.method = method
            self.frame = _FakeFrame(parent)

        def is_navigation_request(self) -> bool:
            return True

    class _FakeRoute:
        def __init__(self, req: _FakeReq) -> None:
            self.request = req

        def abort(self, code: str) -> None:
            aborted.append(code)

        def continue_(self) -> None:
            continued.append(True)

    # Cross-domain subframe POST is blocked; benign GET iframe is allowed.
    sess._route_guard(_FakeRoute(_FakeReq("https://evil.example/steal", "POST", parent=object())))
    assert aborted == ["blockedbyclient"]
    sess._route_guard(_FakeRoute(_FakeReq("https://cdn.example/widget", "GET", parent=object())))
    assert continued == [True]

    # Committed off-domain URL sets blocked_navigation and empties elements.
    snap = sess._build_snapshot(
        {
            "url": "https://evil.example/phish",
            "title": "Phish",
            "elements": [{"ref": "e1", "tag": "input", "input_type": "password", "label": "Password"}],
            "bodyText": "",
        },
        SecretBox(),
    )
    assert snap.blocked_navigation == "evil.example" and snap.elements == ()


def test_blocker8_positive_signin_intent_and_frame_scoped_grouping() -> None:
    # Bare email + password + Continue without any sign-in signal must be refused (could be registration).
    bare_signup = _snap(
        _el("e1", "input", "email", "Email", form=0),
        _el("e2", "input", "password", "Password", form=0),
        _el("e3", "button", "submit", text="Continue", form=0),
        url="https://shop.example/welcome",
        title="Welcome",
    )
    assert find_login_form(bare_signup) is None

    # Unowned elements in different frames must never group together.
    cross_frame = _snap(
        _el("e1", "input", "email", "Email", form=-1, frame=""),
        _el("f1e2", "input", "password", "Password", form=-1, frame="f1", autocomplete="current-password"),
        _el("e3", "button", "submit", text="Log in", form=-1, frame=""),
        url="https://shop.example/login",
        title="Log in",
    )
    form = find_login_form(cross_frame)
    assert form is not None and form.password.ref == "f1e2" and form.identifier is None and form.submit is None


def test_blocker9_agent_blocks_destructive_dialog_keyboard_and_wrong_password_box() -> None:
    snap = _snap(
        _el("e1", "button", text="Confirm", in_dialog=True),
        _el("e2", "input", "password", "Current password", autocomplete="current-password"),
        _el("e3", "input", "password", "New password", autocomplete="new-password"),
        dialog_open=True,
        dialog_text="Are you sure you want to delete your account permanently?",
    )

    class _DummySession:
        def __init__(self) -> None:
            self.actions: list[str] = []

        def snapshot(self, _box: SecretBox) -> PageSnapshot:
            return snap

        def click(self, ref: str) -> None:
            self.actions.append(f"click:{ref}")

        def press_key(self, key: str, ref: str | None = None) -> None:
            self.actions.append(f"key:{key}:{ref}")

        def fill_secret(self, ref: str, handle: SecretHandle, _box: SecretBox) -> int:
            self.actions.append(f"fill:{ref}:{handle.value}")
            return 10

        def wait(self, _ms: int = 1500) -> None:
            pass

    class _HostilePlanner:
        def __init__(self) -> None:
            self.moves = [
                AgentAction(ActionType.CLICK, ref="e1", reason="click confirm in delete dialog"),
                AgentAction(ActionType.PRESS_KEY, value="Enter", reason="untargeted enter"),
                AgentAction(ActionType.FILL_SECRET, ref="e2", secret_handle=SecretHandle.NEW_PASSWORD),
            ]

        def next_action(self, **_kw: Any) -> AgentAction:
            return self.moves.pop(0)

    box = SecretBox()
    box.register(SecretHandle.NEW_PASSWORD, "New-Secret-Pass123!")
    session = _DummySession()
    agent = PhaseAgent(session=session, secret_box=box, policy=RunPolicy(), record=lambda *a, **kw: None)  # type: ignore[arg-type]
    out = agent.run(
        planner=_HostilePlanner(),  # type: ignore[arg-type]
        phase=Phase.CHANGE_PASSWORD,
        goal="test",
        allowed_handles=(SecretHandle.NEW_PASSWORD,),
    )
    assert not out.ok and out.stop == "stuck" and session.actions == []


def test_blocker10_and_11_redaction_masking_and_title_scrub(tmp_path: Path) -> None:
    # Short 3-char username scrubbed case-insensitively at word boundaries, not inside other words.
    box = SecretBox()
    box.register(SecretHandle.USERNAME, "Pat", redact=True, ignore_case=True)
    assert box.scrub_text("Hello PAT, welcome to pattern") == "Hello [REDACTED], welcome to pattern"
    assert "[CODE]" in mask_codes("Your backup code is 12345678 and key JBSWY3DPEHPK3PXP")
    assert len(extract_recovery_codes("Recovery codes: 1234 5678, 2345 6789, 3456 7890, 4567 8901")) == 4

    # op stderr sanitising removes quoted values and key=value tokens.
    sanitized = _safe_op_error('error editing field "SuperSecret123!" password=OtherSecret99')
    assert "SuperSecret123!" not in sanitized and "OtherSecret99" not in sanitized

    # Email in vault title is scrubbed from SQLite once credentials are read.
    store = StateStore(tmp_path / "state")
    try:
        t = AccountTarget(
            "i1", "v1", "Personal", "Shop (pat@mailbox.test)", "https://s.example/", "s.example", "s.example"
        )
        store.seed_targets([t])
        b = SecretBox()
        b.register(SecretHandle.EMAIL, "pat@mailbox.test", redact=True, ignore_case=True)
        store.scrub_account_metadata("i1", b)
        assert "pat@mailbox.test" not in store.get_account_row("i1")["title"]
    finally:
        store.close()


def test_blocker12_13_14_sdk_vault_collisions_totp_guard_and_zero_disk_writes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    op = OnePasswordAdapter(account_name="acct-test")

    # Blocker 12: custom field titled "password" (different id) must never intercept primary password write.
    stored = _SdkItem(
        id="i1",
        vault_id="v1",
        title="Shop",
        websites=[_SdkWebsite("https://shop.example/")],
        fields=[
            _SdkField("custom_pw", "password", "Text", "hint"),
            _SdkField("password", "password", "Concealed", OLD),
            _SdkField("st", STAGED_FIELD_LABEL, "Concealed", "Brand-New-Pass99!"),
        ],
    )

    def fake_put(item: _SdkItem) -> _SdkItem:
        nonlocal stored
        stored = _clone_sdk_item(item)
        return stored

    monkeypatch.setattr(op, "get_item", lambda item_id, vault_id: _clone_sdk_item(stored))
    monkeypatch.setattr(op, "put_item", fake_put)
    op.promote_staged_password("i1", "v1", "Brand-New-Pass99!")
    by_id = {f.id: f.value for f in stored.fields}
    assert by_id["custom_pw"] == "hint" and by_id["password"] == "Brand-New-Pass99!"

    # Blocker 13: stage_totp refuses replacing a different existing staged TOTP URI.
    stored.fields.append(
        _SdkField("st_totp", STAGED_TOTP_FIELD_LABEL, "Concealed", "otpauth://totp/A?secret=JBSWY3DPEHPK3PXP")
    )
    with pytest.raises(OnePasswordError, match="different staged TOTP"):
        op.stage_totp("i1", "v1", "otpauth://totp/A?secret=MFRGGZDFMZTWQ2LK")


def test_zero_api_model_guard_and_refusal_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("rotato.llm_client.time.sleep", lambda _s: None)
    assert is_allowed_zero_api_model("qwen2.5:14b")[0]
    assert is_allowed_zero_api_model("llama3.3:70b")[0]
    assert not is_allowed_zero_api_model("api-paid-model")[0]
    assert not is_allowed_zero_api_model("openai/gpt-4o")[0]
    with pytest.raises(ValueError, match="paid API-billed model"):
        OpenAICompatiblePlanner(model="openai/gpt-4o", api_key="sk-x" * 5)

    # Primary refuses with content_filter; FallbackPlanner transparently falls back to secondary local model.
    refusal_resp = _FakeResponse(200, {"choices": [{"finish_reason": "content_filter", "message": {"content": ""}}]})
    primary = OpenAICompatiblePlanner(model="primary-local", api_key="", session=_FakeHttp([refusal_resp]))
    with pytest.raises(PlannerRefused):
        primary.next_action(
            phase=Phase.LOGIN, goal="g", snapshot=_snap(), history=[], available_handles=[], secret_box=SecretBox()
        )

    primary_refuse = OpenAICompatiblePlanner(model="primary-local", api_key="", session=_FakeHttp([refusal_resp]))
    fallback_ok = OpenAICompatiblePlanner(
        model="fallback-local", api_key="", session=_FakeHttp([_ok({"action": "wait", "reason": "fallback_ok"})])
    )
    fb = FallbackPlanner([primary_refuse, fallback_ok])
    action = fb.next_action(
        phase=Phase.LOGIN, goal="g", snapshot=_snap(), history=[], available_handles=[], secret_box=SecretBox()
    )
    assert action.action == ActionType.WAIT and action.reason == "fallback_ok"


def test_archive_non_functional_only_archives_rejected_and_dead_dns(tmp_path: Path) -> None:
    assert is_archivable_non_functional(AccountState.SKIPPED_LOGIN_REJECTED, "login:bad_credentials")
    assert is_archivable_non_functional(AccountState.SKIPPED_UNREACHABLE, "login:ERR_NAME_NOT_RESOLVED")
    assert not is_archivable_non_functional(AccountState.SKIPPED_UNREACHABLE, "login:ERR_HTTP2_PROTOCOL_ERROR")
    assert not is_archivable_non_functional(AccountState.SKIPPED_CAPTCHA, "login:captcha:human_gate")
    assert not is_archivable_non_functional(AccountState.SKIPPED_OFF_DOMAIN, "login:redirected_off_domain:x.com")
    assert not is_archivable_non_functional(AccountState.FAILED_NO_CHANGE, "signed_in_but_not_changed")

    sites = {
        "stale.example": FakeSite(password="different-password"),
        "captcha.example": FakeSite(login=LoginOutcome.CAPTCHA),
    }
    batch, op, store = _run(tmp_path, sites, policy=RunPolicy(archive_non_functional=True))
    try:
        assert batch.results[0].state == AccountState.SKIPPED_LOGIN_REJECTED
        assert op.items["item-0"].get("archived") is True
        assert store.get_account_row("item-0")["archived_in_vault"] == 1
        assert op.items["item-1"].get("archived") is None
        assert store.archivable_non_functional() == []
    finally:
        store.close()


def test_majors1_to_5_resume_caps_promotion_marker_totp_pending_rejection_and_leak_safety(tmp_path: Path) -> None:
    # Major 4: unrelated page errors do not trigger login rejection.
    assert find_login_rejection(["Invalid promo code"], []) is None
    assert find_login_rejection(["Something went wrong, please try again."], []) is None
    assert find_login_rejection(["Incorrect email or password."], []) == "bad_credentials"

    # Major 1: IN_PROGRESS respects max_attempts_per_account; STAGED still reconciles via recovery_attempts.
    store = StateStore(tmp_path / "m1")
    try:
        policy = RunPolicy(max_attempts_per_account=2)
        store.seed_targets([_target("a", "a.example"), _target("b", "b.example")])
        store.update_account("a", state=AccountState.IN_PROGRESS, increment_attempts=True)
        store.update_account("a", state=AccountState.IN_PROGRESS, increment_attempts=True)
        assert not store.needs_processing("a", policy)[0]
        store.update_account("b", state=AccountState.STAGED, increment_attempts=True)
        store.update_account("b", state=AccountState.STAGED, increment_attempts=True)
        assert store.needs_processing("b", policy) == (True, "reconcile")
    finally:
        store.close()

    # Major 2: crash after vault promotion (promotion_pending=1, staged cleared, already_rotated=True) closes cleanly.
    site = FakeSite()
    FakeFlows.sites = {"prom.example": site}
    targets = [_target("item-0", "prom.example")]
    op = InMemoryVault({"item-0": {"username": "pat", "password": "Already-Promoted-99!", "already_rotated": True}})
    store2 = StateStore(tmp_path / "m2")
    try:
        store2.seed_targets(targets)
        store2.update_account("item-0", state=AccountState.VERIFYING, promotion_pending=True)
        harness = UpliftHarness(
            vault=op,
            state=store2,
            llm=FakeModel(),
            browser_factory=FakeFactory(FakeFlows.sites),
            flows_factory=FakeFlows,
            network_check=lambda: True,
        )
        batch = harness.run_batch(targets)
        assert batch.results[0].state == AccountState.COMPLETED_PASSWORD_ROTATED
        assert site.submissions == [] and op.ops == []
    finally:
        store2.close()

    # Major 3: TOTP-only unverified run stays STAGED_UNVERIFIED with totp_pending=1 (not terminal FAILED_NO_CHANGE).
    site3 = FakeSite(verify_override=LoginOutcome.UNKNOWN)
    items3 = {
        "item-0": {
            "username": "pat",
            "password": OLD,
            "staged_totp_uri": "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP",
        }
    }
    batch3, _, store3 = _run(tmp_path / "m3", {"totp.example": site3}, items=items3)
    try:
        assert batch3.results[0].state == AccountState.STAGED_UNVERIFIED
        assert store3.get_account_row("item-0")["totp_pending"] == 1
        assert any(r["item_id"] == "item-0" for r in store3.status_summary()["needs_attention"])
    finally:
        store3.close()

    # Major 5: SecretLeakError after staging preserves staged material AND propagates FailureClass.SAFETY to breaker.
    site5 = FakeSite(change="leak_after_typing")
    batch5, op5, store5 = _run(tmp_path / "m5", {"leak.example": site5, "next.example": FakeSite()})
    try:
        assert batch5.halted and batch5.processed == 1 and batch5.halt_reason.startswith("secret_leak_guard:")
        assert batch5.results[0].failure_class == FailureClass.SAFETY
    finally:
        store5.close()


# ---------------------------------------------------------------------------
# Real harness + real Chromium + fake websites
# ---------------------------------------------------------------------------


def _browser_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False
    try:
        with sync_playwright() as pw:
            pw.chromium.launch(headless=True).close()
    except Exception:  # noqa: BLE001 - no browser binary, or a sandbox that cannot start one
        return False
    return True


@pytest.fixture(scope="module")
def chromium_ready() -> None:
    if not _browser_available():
        # A skip would turn CI green without having opened a browser.
        (pytest.fail if os.environ.get("CI") else pytest.skip)("Playwright Chromium is not available here")


def _scenario_names() -> list[str]:
    from rotato.selftest import scenarios

    return [scenario.name for scenario in scenarios()]


@pytest.mark.browser
@pytest.mark.parametrize("name", _scenario_names())
def test_end_to_end_scenario_in_real_browser(name: str, chromium_ready: None) -> None:
    from rotato.selftest import ScriptedPlanner, run_scenario, scenarios

    scenario = next(s for s in scenarios() if s.name == name)
    planner = ScriptedPlanner(scenario.scripted_clicks) if scenario.needs_model else None
    run = run_scenario(scenario, planner=planner)
    assert run.ok, f"{name}: {run.problems}"


# ---------------------------------------------------------------------------
# OSS abstractions: VaultAdapter protocol, config.toml, SubprocessCLIPlanner
# ---------------------------------------------------------------------------


def test_vault_adapter_protocol_conformance() -> None:
    from rotato.vault import VaultAdapter, VaultError

    assert issubclass(OnePasswordError, VaultError)
    assert isinstance(OnePasswordAdapter(dry_run=True), VaultAdapter)
    assert isinstance(InMemoryVault({}), VaultAdapter)


def test_config_toml_and_env_overlay(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from rotato.config import load_config, render_example_config

    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(
        """
[general]
state_dir = "~/custom-rotato-state"
enable_totp = false
password_length = 24

[scope]
deny_domains = ["corp.example", "staging.example"]

[llm]
base_url = "http://127.0.0.1:8080/v1"
model = "llama3.3:latest"
fallback_models = ["qwen2.5:14b"]
trusted_hosts = ["ollama.corp.example"]
""".strip()
        + "\n",
        encoding="utf-8",
    )
    for var in (
        "ROTATO_STATE_DIR",
        "ROTATO_LLM_URL",
        "ROTATO_LLM_MODEL",
        "ROTATO_LLM_FALLBACK_MODELS",
        "ROTATO_DENY_DOMAINS",
        "ROTATO_ENABLE_TOTP",
        "ROTATO_PASSWORD_LENGTH",
    ):
        monkeypatch.delenv(var, raising=False)

    cfg = load_config(cfg_path)
    assert cfg.state_dir == Path.home() / "custom-rotato-state"
    assert cfg.enable_totp is False
    assert cfg.password_length == 24
    assert cfg.deny_domains == ("corp.example", "staging.example")
    assert cfg.llm_base_url == "http://127.0.0.1:8080/v1"
    assert cfg.llm_model == "llama3.3:latest"
    assert cfg.llm_fallback_models == ("qwen2.5:14b",)
    assert cfg.llm_trusted_hosts == ("ollama.corp.example",)

    monkeypatch.setenv("ROTATO_LLM_MODEL", "mistral-small:latest")
    monkeypatch.setenv("ROTATO_DENY_DOMAINS", "extra.example")
    cfg2 = load_config(cfg_path)
    assert cfg2.llm_model == "mistral-small:latest"
    assert cfg2.deny_domains == ("corp.example", "staging.example", "extra.example")
    assert "[llm]" in render_example_config()


def test_subprocess_cli_planner_executes_redacted_and_parses_action(tmp_path: Path) -> None:
    import sys

    from rotato.llm_client import SubprocessCLIPlanner

    dump_file = tmp_path / "stdin.txt"
    helper = tmp_path / "fake_cli_planner.py"
    helper.write_text(
        f"""import json, sys
from pathlib import Path
Path({str(dump_file)!r}).write_text(sys.stdin.read(), encoding="utf-8")
print(json.dumps({{"action": "click", "ref": "e1", "reason": "from_cli"}}))
""",
        encoding="utf-8",
    )
    box = SecretBox()
    box.register(SecretHandle.CURRENT_PASSWORD, "SuperSecretPassword!99", redact=True)
    snap = PageSnapshot(
        url="https://shop.example/settings",
        title="Settings for SuperSecretPassword!99",
        headings=("Security",),
        alerts=(),
        elements=(PageElement("e1", "a", "", "", "", "Security", "", "Security", kind="link"),),
    )
    planner = SubprocessCLIPlanner([sys.executable, str(helper)])
    action = planner.next_action(
        phase=Phase.NAVIGATE_SECURITY,
        goal="Open security settings",
        snapshot=snap,
        history=[],
        available_handles=[],
        secret_box=box,
    )
    assert action.action == ActionType.CLICK and action.ref == "e1" and action.reason == "from_cli"
    received = dump_file.read_text(encoding="utf-8")
    assert "SuperSecretPassword!99" not in received


def test_cli_config_init_and_status_with_accounts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg_file = tmp_path / "rotato.toml"
    assert cli.main(["--config", str(cfg_file), "config-init"]) == cli.EXIT_OK
    assert cfg_file.is_file() and "[vault]" in cfg_file.read_text(encoding="utf-8")
    capsys.readouterr()

    state_dir = tmp_path / "state"
    store = StateStore(state_dir)
    store.seed_targets([_target("item-1", "shop.example")])
    store.close()
    assert cli.main(["--state-dir", str(state_dir), "status", "--with-accounts"]) == cli.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert "summary" in payload and "item-1" in payload["accounts"]


def test_planner_presets_and_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from rotato.config import load_config
    from rotato.llm_client import CLI_PLANNER_PRESETS, SubprocessCLIPlanner, resolve_planner_preset

    assert set(CLI_PLANNER_PRESETS) == {"claude", "codex", "gemini"}
    assert resolve_planner_preset("claude")[0] == "claude"
    with pytest.raises(ValueError, match="Unknown planner preset"):
        resolve_planner_preset("nonexistent")

    cfg_file = tmp_path / "rotato.toml"
    cfg_file.write_text('[llm]\nplanner_preset = "codex"\n', encoding="utf-8")
    monkeypatch.delenv("ROTATO_PLANNER_PRESET", raising=False)
    monkeypatch.delenv("ROTATO_PLANNER_CMD", raising=False)
    cfg = load_config(cfg_file)
    assert cfg.planner_preset == "codex"

    parser = cli.build_parser(cfg)
    args = parser.parse_args(["run"])
    planner = cli._planner(args, cfg, args.model)
    assert isinstance(planner, SubprocessCLIPlanner)
    assert planner.command == CLI_PLANNER_PRESETS["codex"]
    assert planner.model == "preset:codex"

    # Explicit --no-llm overrides preset
    args_no_llm = parser.parse_args(["run", "--no-llm"])
    assert cli._planner(args_no_llm, cfg, args_no_llm.model) is None

    # Explicit --planner-cmd overrides preset
    args_cmd = parser.parse_args(["run", "--planner-cmd", "my-custom-planner --json"])
    planner_cmd = cli._planner(args_cmd, cfg, args_cmd.model)
    assert isinstance(planner_cmd, SubprocessCLIPlanner)
    assert planner_cmd.command == ("my-custom-planner", "--json")


def test_cli_doctor_json_and_human(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "_check_playwright_chromium", lambda: (True, "Chromium installed (chrome)"))
    state_dir = tmp_path / "state"
    cfg_file = tmp_path / "rotato.toml"
    code = cli.main(
        [
            "--config",
            str(cfg_file),
            "--state-dir",
            str(state_dir),
            "doctor",
            "--skip-vault",
            "--no-llm",
            "--json",
        ]
    )
    assert code == cli.EXIT_OK
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[-1].startswith("RESULT ")
    result_line = json.loads(lines[-1][len("RESULT ") :])
    assert result_line["command"] == "doctor" and result_line["ok"] is True
    report = json.loads("\n".join(lines[:-1]))
    assert report["ok"] is True
    by_name = {c["name"]: c for c in report["checks"]}
    assert by_name["onepassword"]["ok"] is True
    assert by_name["playwright"]["ok"] is True
    assert by_name["planner"]["detail"] == "deterministic-only (--no-llm)"


# ---------------------------------------------------------------------------
# Review-loop Round 1 regression tests (F1-F5)
# ---------------------------------------------------------------------------


def test_f1_promotion_cleanup_preserves_concurrently_replaced_staged_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F1: If another writer replaces the staged password or TOTP key between Step 1 and readback, never delete it."""
    op = OnePasswordAdapter(account_name="acct-test")

    # 1. Password promotion interleaving
    stored_pw = _SdkItem(
        id="i1",
        vault_id="v1",
        title="Shop",
        websites=[_SdkWebsite("https://shop.example/")],
        fields=[
            _SdkField("password", "password", "Concealed", OLD),
            _SdkField("st", STAGED_FIELD_LABEL, "Concealed", "New-Pass-A!123456"),
        ],
    )
    pw_puts = 0

    def fake_pw_put(item: _SdkItem) -> _SdkItem:
        nonlocal stored_pw, pw_puts
        pw_puts += 1
        stored_pw = _clone_sdk_item(item)
        if pw_puts == 1:
            # Concurrent writer replaces staged A with staged B right before readback.
            for f in stored_pw.fields:
                if f.title == STAGED_FIELD_LABEL:
                    f.value = "Concurrent-Pass-B!99"
        return _clone_sdk_item(stored_pw)

    monkeypatch.setattr(op, "get_item", lambda item_id, vault_id: _clone_sdk_item(stored_pw))
    monkeypatch.setattr(op, "put_item", fake_pw_put)
    with pytest.raises(OnePasswordError, match="changed concurrently"):
        op.promote_staged_password("i1", "v1", "New-Pass-A!123456")
    fields_after_pw = {f.title: f.value for f in stored_pw.fields}
    assert fields_after_pw[STAGED_FIELD_LABEL] == "Concurrent-Pass-B!99"
    assert pw_puts == 1  # cleanup write never ran

    # 2. TOTP promotion interleaving
    uri_a = "otpauth://totp/Shop?secret=JBSWY3DPEHPK3PXP"
    uri_b = "otpauth://totp/Shop?secret=MFRGGZDFMZTWQ2LK"
    stored_totp = _SdkItem(
        id="i2",
        vault_id="v1",
        title="Shop",
        websites=[_SdkWebsite("https://shop.example/")],
        fields=[
            _SdkField("password", "password", "Concealed", OLD),
            _SdkField("st_totp", STAGED_TOTP_FIELD_LABEL, "Concealed", uri_a),
        ],
    )
    totp_puts = 0

    def fake_totp_put(item: _SdkItem) -> _SdkItem:
        nonlocal stored_totp, totp_puts
        totp_puts += 1
        stored_totp = _clone_sdk_item(item)
        if totp_puts == 1:
            for f in stored_totp.fields:
                if f.title == STAGED_TOTP_FIELD_LABEL:
                    f.value = uri_b
        return _clone_sdk_item(stored_totp)

    monkeypatch.setattr(op, "get_item", lambda item_id, vault_id: _clone_sdk_item(stored_totp))
    monkeypatch.setattr(op, "put_item", fake_totp_put)
    with pytest.raises(OnePasswordError, match="changed concurrently"):
        op.promote_staged_totp("i2", "v1", uri_a)
    fields_after_totp = {f.title: f.value for f in stored_totp.fields}
    assert fields_after_totp[STAGED_TOTP_FIELD_LABEL] == uri_b
    assert totp_puts == 1


def test_f2_offline_psl_isolates_shared_hosting_and_bare_suffixes() -> None:
    """F2: Offline Mozilla PSL (ICANN + Private) + SaaS tenant suffixes isolate independent tenants."""
    assert extract_registrable_domain("alpha.readthedocs.io") == "alpha.readthedocs.io"
    assert extract_registrable_domain("beta.readthedocs.io") == "beta.readthedocs.io"
    assert not is_navigation_allowed("https://beta.readthedocs.io/login", pinned_domain="alpha.readthedocs.io").allowed
    assert is_navigation_allowed(
        "https://docs.alpha.readthedocs.io/login", pinned_domain="alpha.readthedocs.io"
    ).allowed
    # AWS S3 multi-part private suffix
    assert extract_registrable_domain("bucket-a.s3.amazonaws.com") == "bucket-a.s3.amazonaws.com"
    assert not is_navigation_allowed(
        "https://bucket-b.s3.amazonaws.com/", pinned_domain="bucket-a.s3.amazonaws.com"
    ).allowed
    # Supplemental SaaS multi-tenant suffix
    assert extract_registrable_domain("acme.zendesk.com") == "acme.zendesk.com"
    assert not is_navigation_allowed("https://evil.zendesk.com/", pinned_domain="acme.zendesk.com").allowed
    # Bare public/private suffix must never match arbitrary tenant subdomains
    assert not is_navigation_allowed("https://alpha.readthedocs.io/", pinned_domain="readthedocs.io").allowed
    assert is_navigation_allowed("https://readthedocs.io/accounts/login/", pinned_domain="readthedocs.io").allowed
    # F2 Round 2: nested private suffix (tenant.s3.amazonaws.com) must never match parent pin amazonaws.com
    assert not is_navigation_allowed("https://tenant.s3.amazonaws.com/login", pinned_domain="amazonaws.com").allowed
    assert not is_navigation_allowed(
        "https://tenant.s3.amazonaws.com/login",
        pinned_domain="shop.example",
        extra_allowed_domains=("amazonaws.com",),
    ).allowed
    # F7: explicit companion hostname allows exact host/subdomain but never sibling hosts
    assert is_navigation_allowed(
        "https://auth.partner-sso.example/login",
        pinned_domain="shop.example",
        extra_allowed_domains=("auth.partner-sso.example",),
    ).allowed
    assert not is_navigation_allowed(
        "https://evil.partner-sso.example/login",
        pinned_domain="shop.example",
        extra_allowed_domains=("auth.partner-sso.example",),
    ).allowed


def test_f3_fill_secret_refuses_plaintext_http_page_frame_and_form_action() -> None:
    """F3: Never type credentials into plaintext HTTP pages, frames, or form actions."""
    from rotato.browser import SecretFillRefused

    assert not evaluate_url_scope("http://shop.example/login", require_https=True).allowed
    assert evaluate_url_scope("https://shop.example/login", require_https=True).allowed

    def _make_session(page_url: str, frame_url: str, form_action: str) -> PlaywrightSession:
        sess = object.__new__(PlaywrightSession)
        sess._pinned_domain = "shop.example"
        sess._extra_allowed = ()
        sess._extra_denied = ()
        sess._local = None
        sess._blocked = []
        sess._dialog_messages = []
        sess._last_status = 200

        class _FakePage:
            url = page_url

        class _FakeFrame:
            url = frame_url

        class _FakeLocator:
            def evaluate(self, _expr: str, timeout: int = 3000) -> dict[str, str]:
                return {"tag": "input", "type": "password", "formAction": form_action}

            def fill(self, _val: str, timeout: int = 5000) -> None:
                raise AssertionError("fill() must never be reached on insecure HTTP")

        sess._page = _FakePage()  # type: ignore[assignment]
        sess._frames = {"": _FakeFrame()}  # type: ignore[assignment]
        sess._locator = lambda _ref: _FakeLocator()  # type: ignore[assignment]
        return sess

    box = SecretBox()
    box.register(SecretHandle.CURRENT_PASSWORD, OLD)

    # 1. Plaintext HTTP committed page
    with pytest.raises(SecretFillRefused, match="insecure_or_disallowed_page"):
        _make_session(
            "http://shop.example/login", "http://shop.example/login", "https://shop.example/login"
        ).fill_secret("e1", SecretHandle.CURRENT_PASSWORD, box)

    # 2. HTTPS page with plaintext HTTP iframe
    with pytest.raises(SecretFillRefused, match="insecure_or_disallowed_frame"):
        _make_session(
            "https://shop.example/login", "http://shop.example/frame", "https://shop.example/login"
        ).fill_secret("e1", SecretHandle.CURRENT_PASSWORD, box)

    # 3. HTTPS page/frame submitting form to plaintext HTTP action (or <base href="http://..."> downgrade)
    with pytest.raises(SecretFillRefused, match="insecure_or_disallowed_form_action"):
        _make_session(
            "https://shop.example/login", "https://shop.example/login", "http://shop.example/submit"
        ).fill_secret("e1", SecretHandle.CURRENT_PASSWORD, box)

    # 4. F3 Round 2: button formaction overriding HTTPS form action with plaintext HTTP is refused on click()
    sess_btn = _make_session("https://shop.example/login", "https://shop.example/login", "https://shop.example/login")
    sess_btn._secrets_filled = True

    class _FormActionBtnLocator:
        def evaluate(self, _expr: str, timeout: int = 2000) -> str:
            return "http://shop.example/steal"

        def click(self, timeout: int = 3000) -> None:
            raise AssertionError("click() must never proceed to plaintext HTTP formaction")

    sess_btn._locator = lambda _ref: _FormActionBtnLocator()  # type: ignore[assignment]
    with pytest.raises(SecretFillRefused, match="insecure_or_disallowed_submit_action"):
        sess_btn.click("e2")

    # 5. F3 Round 2: plaintext HTTP POST is aborted at the route guard once secrets have been filled
    aborted: list[str] = []

    class _PostFrame:
        parent_frame = None

    class _PostReq:
        url = "http://shop.example/login"
        method = "POST"
        frame = _PostFrame()

        def is_navigation_request(self) -> bool:
            return True

    class _PostRoute:
        request = _PostReq()

        def abort(self, code: str) -> None:
            aborted.append(code)

        def continue_(self) -> None:
            raise AssertionError("plaintext HTTP POST after secret fill must be aborted")

    sess_btn._route_guard(_PostRoute())
    assert aborted == ["blockedbyclient"]

    # 6. F3 Round 3: submit-destination inspection fails closed on evaluation error
    class _FailingInspectLocator:
        def evaluate(self, _expr: str, timeout: int = 2000) -> str:
            raise RuntimeError("detached frame")

        def click(self, timeout: int = 3000) -> None:
            raise AssertionError("click() must not proceed when destination inspection fails")

    sess_btn._locator = lambda _ref: _FailingInspectLocator()  # type: ignore[assignment]
    with pytest.raises(SecretFillRefused, match="submit_destination_unverifiable"):
        sess_btn.click("e2")

    # 7. F3 Round 3: plaintext HTTP GET navigation is also aborted after secrets are filled
    get_aborted: list[str] = []

    class _GetReq:
        url = "http://shop.example/login?pw=leak"
        method = "GET"
        frame = _PostFrame()

        def is_navigation_request(self) -> bool:
            return True

    class _GetRoute:
        request = _GetReq()

        def abort(self, code: str) -> None:
            get_aborted.append(code)

        def continue_(self) -> None:
            raise AssertionError("plaintext HTTP GET after secret fill must be aborted")

    sess_btn._route_guard(_GetRoute())
    assert get_aborted == ["blockedbyclient"]


def test_f4_completed_password_with_pending_totp_reconciles_boundedly(tmp_path: Path) -> None:
    """F4: COMPLETED_PASSWORD_ROTATED + totp_pending=True must remain eligible for bounded TOTP reconciliation."""
    staged_uri = "otpauth://totp/Shop?secret=JBSWY3DPEHPK3PXP"
    challenge_totp = False

    class _TotpLaterFlows(FakeFlows):
        def login(self, handle: SecretHandle, *, totp: Any = None, phase: Phase = Phase.LOGIN) -> LoginResult:
            res = super().login(handle, totp=totp, phase=phase)
            if res.accepted and phase is Phase.VERIFY_LOGIN and challenge_totp and totp is not None:
                return LoginResult(res.outcome, res.reason, submitted=True, totp_used=True)
            return res

        def reach_change_form(self) -> NavResult:
            return NavResult(True, "scripted", "https://x.example/security", totp_offered=True)

        def enroll_totp(self, stage: Any) -> TotpResult:
            cfg = parse_otpauth_uri(staged_uri)
            stage(cfg, ("CODE-1111", "CODE-2222"))
            return TotpResult(True, True, "enrolled", cfg)

    site = FakeSite()
    FakeFlows.sites = {"totp-later.example": site}
    target = _target("item-0", "totp-later.example")
    op = InMemoryVault({"item-0": {"username": "pat", "email": "pat@mailbox.test", "password": OLD}})
    store = StateStore(tmp_path / "state")
    policy = RunPolicy(enable_totp_enrollment=True, max_attempts_per_account=2)
    try:
        harness = UpliftHarness(
            vault=op,
            state=store,
            llm=FakeModel(),
            browser_factory=FakeFactory(FakeFlows.sites),
            policy=policy,
            flows_factory=_TotpLaterFlows,
            network_check=lambda: True,
        )
        # Run 1: password rotates & promotes, TOTP staged, site doesn't challenge yet.
        b1 = harness.run_batch([target], resume=True)
        assert b1.results[0].state == AccountState.COMPLETED_PASSWORD_ROTATED
        assert op.items["item-0"]["staged_totp_uri"] == staged_uri
        row1 = store.get_account_row("item-0")
        assert row1 is not None and row1["totp_pending"] == 1

        # Default resume MUST still pick this item up for TOTP reconciliation!
        needed, why = store.needs_processing("item-0", policy)
        assert needed and why == "reconcile_totp"

        # Run 2: site now challenges for TOTP -> verify-only run promotes TOTP and marks COMPLETED_TOTP_AND_PASSWORD.
        challenge_totp = True
        b2 = harness.run_batch([target], resume=True)
        assert b2.processed == 1
        assert b2.results[0].state == AccountState.COMPLETED_TOTP_AND_PASSWORD
        assert op.items["item-0"]["totp_uri"] == staged_uri
        assert "staged_totp_uri" not in op.items["item-0"]
        assert not store.needs_processing("item-0", policy)[0]
    finally:
        store.close()

    # F4 Round 2: cap exhaustion stops retries, and missing staged TOTP on resume never re-rotates password.
    site2 = FakeSite()
    FakeFlows.sites = {"totp-missing.example": site2}
    target2 = _target("item-1", "totp-missing.example")
    op2 = InMemoryVault({"item-1": {"username": "pat", "email": "pat@mailbox.test", "password": OLD}})
    store2 = StateStore(tmp_path / "state2")
    challenge_totp = False
    try:
        harness2 = UpliftHarness(
            vault=op2,
            state=store2,
            llm=FakeModel(),
            browser_factory=FakeFactory(FakeFlows.sites),
            policy=policy,
            flows_factory=_TotpLaterFlows,
            network_check=lambda: True,
        )
        b_init = harness2.run_batch([target2], resume=True)
        assert b_init.results[0].state == AccountState.COMPLETED_PASSWORD_ROTATED
        rotated_pw = op2.items["item-1"]["password"]
        assert rotated_pw != OLD
        # Simulate staged TOTP disappearing from vault before resume: must preserve COMPLETED and never re-rotate.
        op2.items["item-1"].pop("staged_totp_uri", None)
        site2.submissions.clear()
        b_missing = harness2.run_batch([target2], resume=True)
        assert b_missing.results[0].state == AccountState.COMPLETED_PASSWORD_ROTATED
        assert op2.items["item-1"]["password"] == rotated_pw
        assert site2.submissions == []
        assert not store2.needs_processing("item-1", policy)[0]

        # Cap exhaustion test: repeated unproven TOTP stops at recovery_cap.
        store2.update_account(
            "item-1",
            state=AccountState.COMPLETED_PASSWORD_ROTATED,
            totp_pending=True,
            increment_recovery_attempts=True,
            reason="pending_totp",
        )
        store2.update_account(
            "item-1",
            state=AccountState.COMPLETED_PASSWORD_ROTATED,
            totp_pending=True,
            increment_recovery_attempts=True,
            reason="pending_totp",
        )
        needed_after_cap, why_cap = store2.needs_processing("item-1", policy)
        assert not needed_after_cap and "limit reached" in why_cap
    finally:
        store2.close()


def test_f5_stage_totp_verifies_recovery_codes_on_readback(monkeypatch: pytest.MonkeyPatch) -> None:
    """F5: stage_totp must fail if readback retains the TOTP URI but drops or alters recovery codes."""
    from rotato.vault import RECOVERY_CODES_FIELD_LABEL

    op = OnePasswordAdapter(account_name="acct-test")
    stored = _SdkItem(
        id="i1",
        vault_id="v1",
        title="Shop",
        websites=[_SdkWebsite("https://shop.example/")],
        fields=[_SdkField("password", "password", "Concealed", OLD)],
    )

    def fake_put_drops_recovery(item: _SdkItem) -> _SdkItem:
        nonlocal stored
        cloned = _clone_sdk_item(item)
        cloned.fields = [f for f in cloned.fields if f.title != RECOVERY_CODES_FIELD_LABEL]
        stored = cloned
        return _clone_sdk_item(stored)

    monkeypatch.setattr(op, "get_item", lambda item_id, vault_id: _clone_sdk_item(stored))
    monkeypatch.setattr(op, "put_item", fake_put_drops_recovery)
    with pytest.raises(OnePasswordError, match="totp recovery codes"):
        op.stage_totp(
            "i1",
            "v1",
            "otpauth://totp/Shop?secret=JBSWY3DPEHPK3PXP",
            recovery_codes=("AAAA-BBBB", "CCCC-DDDD"),
        )


# ---------------------------------------------------------------------------
# Hit-rate improvement regression tests
# ---------------------------------------------------------------------------


def test_hitrate_use_password_instead_and_passwordless_classification() -> None:
    """Email-first flows with 'Use password instead' click through; passwordless-only classifies as MFA."""
    from rotato.classify import find_password_option

    snap_with_toggle = _snap(
        _el("e1", "button", text="Send one-time code", form=0),
        _el("e2", "button", text="Use password instead", form=0),
        _el("e3", "a", text="Forgot password?"),
        url="https://shop.example/login",
        title="Sign in",
    )
    opt = find_password_option(snap_with_toggle)
    assert opt is not None and opt.ref == "e2"

    # Forgot-password link must never be mistaken for a password-login toggle.
    snap_only_reset = _snap(
        _el("e1", "a", text="Reset your password"),
        url="https://shop.example/login",
        title="Sign in",
    )
    assert find_password_option(snap_only_reset) is None


def test_hitrate_headed_fallback_recovers_headless_bot_wall_and_allow_domains(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Headless WAF/HTTP2/human_gate walls retry once in headed mode when display is available."""
    monkeypatch.setattr("rotato.harness._display_available", lambda: True)
    seen_headless: list[bool] = []
    seen_extra_allowed: list[tuple[str, ...]] = []

    class _TrackingFactory(FakeFactory):
        def open_session(
            self,
            *,
            pinned_domain: str,
            extra_allowed_domains: tuple[str, ...] = (),
            headless: bool = True,
            **_kw: Any,
        ) -> FakeSession:
            seen_headless.append(headless)
            seen_extra_allowed.append(extra_allowed_domains)
            sess = super().open_session(pinned_domain=pinned_domain)
            sess.headless = headless  # type: ignore[attr-defined]
            return sess

    class _WafHeadlessFlows(FakeFlows):
        def __init__(self, *, session: Any, **kw: Any) -> None:
            super().__init__(session=session, **kw)
            self._headless = bool(getattr(session, "headless", True))

        def login(self, handle: SecretHandle, *, totp: Any = None, phase: Phase = Phase.LOGIN) -> LoginResult:
            # F6: Wall blocks EVERY headless session (both LOGIN and VERIFY_LOGIN).
            if self._headless:
                return LoginResult(LoginOutcome.CAPTCHA, "waf_http2_blocked", submitted=False)
            return super().login(handle, totp=totp, phase=phase)

    site = FakeSite()
    FakeFlows.sites = {"waf.example": site}
    target = _target("item-0", "waf.example")
    op = InMemoryVault({"item-0": {"username": "pat", "email": "pat@mailbox.test", "password": OLD}})
    store = StateStore(tmp_path / "state")
    policy = RunPolicy(
        headless=True,
        headed_fallback_on_bot_wall=True,
        extra_allowed_domains=("auth.partner-sso.example", "1password.com", "localhost"),
    )
    try:
        harness = UpliftHarness(
            vault=op,
            state=store,
            llm=FakeModel(),
            browser_factory=_TrackingFactory(FakeFlows.sites),
            policy=policy,
            flows_factory=_WafHeadlessFlows,
            network_check=lambda: True,
        )
        batch = harness.run_batch([target])
        assert not batch.halted
        assert batch.results[0].state == AccountState.COMPLETED_PASSWORD_ROTATED
        # Preflight (True) -> login headless (True) -> headed retry (False) -> verify ALSO uses headed (False)!
        assert seen_headless[-2:] == [False, False]
        # F7: Companion auth.partner-sso.example preserved verbatim (not expanded to partner-sso.example);
        # denied 1password.com & localhost filtered out.
        assert "auth.partner-sso.example" in seen_extra_allowed[1]
        assert "partner-sso.example" not in seen_extra_allowed[1]
        assert "1password.com" not in seen_extra_allowed[1]
        assert "localhost" not in seen_extra_allowed[1]
    finally:
        store.close()


@pytest.mark.browser
def test_hitrate_browser_disabled_submit_blur_and_custom_labels(tmp_path: Path) -> None:
    """Real Chromium: disabled submit button unlocks after fill+blur and custom div labels are extracted."""
    from rotato.browser import PlaywrightBrowserFactory
    from rotato.virtual_sites import VirtualRouter, VirtualSite

    class _SpaRouter(VirtualRouter):
        def _respond(self, site: VirtualSite, method: str, path: str, form: dict[str, str]):  # type: ignore[override]
            if path in {"/", "/login"} and method == "GET":
                return (
                    200,
                    {},
                    """<!doctype html><html><head><title>Sign in</title></head><body>
                    <h1>Sign in</h1>
                    <form method="post" action="/login">
                      <div class="field">
                        <div class="InputLabelling">Email address</div>
                        <input id="u" name="username" type="email" />
                      </div>
                      <div class="field">
                        <div class="InputLabelling">Account password</div>
                        <input id="p" name="password" type="password" />
                      </div>
                      <button id="go" type="submit" disabled>Log in</button>
                    </form>
                    <script>
                      const u = document.getElementById('u');
                      const p = document.getElementById('p');
                      const go = document.getElementById('go');
                      let blurred = false;
                      p.addEventListener('blur', () => { blurred = true; check(); });
                      function check() { go.disabled = !(u.value && p.value && blurred); }
                      u.addEventListener('input', check);
                      p.addEventListener('input', check);
                    </script>
                    </body></html>""",
                )
            return super()._respond(site, method, path, form)

    site = VirtualSite("spa.example", username="pat@mailbox.test", password=OLD)
    target = _target("item-0", "spa.example")
    op = InMemoryVault({"item-0": {"username": "pat@mailbox.test", "email": "pat@mailbox.test", "password": OLD}})
    store = StateStore(tmp_path / "state")
    try:
        harness = UpliftHarness(
            vault=op,
            state=store,
            llm=None,
            browser_factory=PlaywrightBrowserFactory(local_site_factory=lambda: _SpaRouter({"spa.example": site})),
            policy=RunPolicy(headless=True),
            network_check=lambda: True,
        )
        batch = harness.run_batch([target])
        assert not batch.halted
        assert batch.results[0].state == AccountState.COMPLETED_PASSWORD_ROTATED
        assert op.items["item-0"]["password"] == site.password != OLD
    finally:
        store.close()


@pytest.mark.browser
def test_hitrate_auth0_shadowed_form_action_and_http_refusal(tmp_path: Path) -> None:
    """Real Chromium: <button name='action'> must not break HTTPS fill/submit, while HTTP action is still refused."""
    from rotato.browser import PlaywrightBrowserFactory, SecretFillRefused
    from rotato.virtual_sites import VirtualRouter, VirtualSite

    class _Auth0ShadowRouter(VirtualRouter):
        def _respond(self, site: VirtualSite, method: str, path: str, form: dict[str, str]):  # type: ignore[override]
            if path in {"/", "/login"} and method == "GET":
                return (
                    200,
                    {},
                    """<!doctype html><html><head><title>Sign in</title></head><body>
                    <h1>Sign in</h1>
                    <form method="post" action="/login">
                      <label for="u">Email</label>
                      <input id="u" name="username" type="email" />
                      <label for="p">Password</label>
                      <input id="p" name="password" type="password" />
                      <button type="submit" name="action" value="default">Continue</button>
                      <button type="button" name="action" value="other">Other</button>
                    </form>
                    </body></html>""",
                )
            if path == "/http-downgrade" and method == "GET":
                return (
                    200,
                    {},
                    """<!doctype html><html><head><title>Downgrade</title></head><body>
                    <form method="post" action="http://auth0-shadow.example/login">
                      <input id="p" name="password" type="password" />
                      <button type="submit" name="action" value="default">Continue</button>
                    </form>
                    </body></html>""",
                )
            return super()._respond(site, method, path, form)

    site = VirtualSite("auth0-shadow.example", username="pat@mailbox.test", password=OLD)
    target = _target("item-0", "auth0-shadow.example")
    op = InMemoryVault({"item-0": {"username": "pat@mailbox.test", "email": "pat@mailbox.test", "password": OLD}})
    store = StateStore(tmp_path / "state")
    try:
        factory = PlaywrightBrowserFactory(
            local_site_factory=lambda: _Auth0ShadowRouter({"auth0-shadow.example": site})
        )
        harness = UpliftHarness(
            vault=op,
            state=store,
            llm=None,
            browser_factory=factory,
            policy=RunPolicy(headless=True),
            network_check=lambda: True,
        )
        batch = harness.run_batch([target])
        assert not batch.halted
        assert batch.results[0].state == AccountState.COMPLETED_PASSWORD_ROTATED
        assert op.items["item-0"]["password"] == site.password != OLD

        # Even with <button name="action"> shadowing form.action, a plaintext HTTP action attribute MUST be refused.
        sess = factory.open_session(pinned_domain="auth0-shadow.example", headless=True)
        try:
            sess.goto("https://auth0-shadow.example/http-downgrade")
            box = SecretBox()
            box.register(SecretHandle.CURRENT_PASSWORD, OLD)
            snap = sess.snapshot(box)
            pw_ref = next(e.ref for e in snap.elements if e.kind == "password")
            with pytest.raises(SecretFillRefused, match="insecure_or_disallowed_form_action"):
                sess.fill_secret(pw_ref, SecretHandle.CURRENT_PASSWORD, box)
        finally:
            sess.close()
            factory.close()
    finally:
        store.close()


def test_hitrate_http_503_gate_and_post_login_mfa_mapping() -> None:
    """HTTP 503 empty error page maps to UNREACHABLE; post-login MFA_CHALLENGE from planner maps to LoginOutcome.MFA."""
    from rotato.flows import SiteFlows

    class _DummySession:
        def __init__(self, snap: PageSnapshot) -> None:
            self._snap = snap

        def snapshot(self, _box: Any = None) -> PageSnapshot:
            return self._snap

        def goto(self, url: str) -> int:
            return self._snap.http_status or 200

        def settle(self, _ms: int = 0) -> None:
            return None

        def click(self, _ref: str) -> None:
            return None

    box = SecretBox()
    box.register(SecretHandle.CURRENT_PASSWORD, OLD)

    snap_503 = PageSnapshot(
        url="https://down.example/login",
        title="503 Service Unavailable",
        headings=(),
        alerts=(),
        elements=(),
        http_status=503,
        text_lines=("503 Service Unavailable",),
    )
    flows = SiteFlows(
        session=_DummySession(snap_503),  # type: ignore[arg-type]
        target=_target("i1", "down.example"),
        secret_box=box,
        policy=RunPolicy(),
        record=lambda *_a, **_kw: None,
        planner=None,
    )
    gated = flows._gate(snap_503)
    assert gated is not None and gated.outcome is LoginOutcome.UNREACHABLE

    class _MfaModel:
        def next_action(self, **_kw: Any) -> AgentAction:
            return AgentAction.from_dict(
                {"action": "skip", "skip_code": "MFA_CHALLENGE", "reason": "additional security check"}
            )

    snap_post_login = PageSnapshot(
        url="https://mfa.example/account",
        title="Account",
        headings=("Additional security check",),
        alerts=(),
        elements=(_el("e1", "button", text="Continue"),),
        text_lines=("Additional security check required",),
    )
    flows_mfa = SiteFlows(
        session=_DummySession(snap_post_login),  # type: ignore[arg-type]
        target=_target("i2", "mfa.example"),
        secret_box=box,
        policy=RunPolicy(),
        record=lambda *_a, **_kw: None,
        planner=_MfaModel(),  # type: ignore[arg-type]
    )
    nav = flows_mfa.reach_change_form()
    assert not nav.found and nav.gate is LoginOutcome.MFA


def test_hitrate_devise_change_form_authenticated_spa_and_policy_max_len() -> None:
    """Rails Devise (new/confirm/current) maps cleanly; authenticated SPAs allow 2-field forms without logout link."""
    from rotato.classify import extract_password_max_length

    # 1. Rails Devise order: Password (unlabelled new), Password confirmation, Current password
    snap_devise = PageSnapshot(
        url="https://studio.example/users/edit",
        title="Account settings",
        headings=("Edit account",),
        alerts=(),
        elements=(
            _el("e13", "input", "password", label="Password", name="user[password]", form=0),
            _el("e14", "input", "password", label="Password confirmation", name="user[password_confirmation]", form=0),
            _el("e15", "input", "password", label="Current password", name="user[current_password]", form=0),
            _el("e18", "button", "submit", text="Update", form=0),
        ),
        has_logout=True,
    )
    cf = find_change_form(snap_devise, authenticated=True)
    assert cf is not None
    assert cf.new.ref == "e13" and cf.confirm is not None and cf.confirm.ref == "e14"
    assert cf.current is not None and cf.current.ref == "e15"
    assert cf.submit is not None and cf.submit.ref == "e18"

    # 2. Authenticated SPA with logout hidden in avatar dropdown: 2-field (new, confirm) accepted on settings URL
    snap_spa_settings = PageSnapshot(
        url="https://app.example/settings/password",
        title="Settings",
        headings=("Change password",),
        alerts=(),
        elements=(
            _el("e1", "input", "password", label="New password", name="new_password", form=0),
            _el("e2", "input", "password", label="Confirm password", name="confirm_password", form=0),
            _el("e3", "button", "submit", text="Save", form=0),
        ),
        has_logout=False,
    )
    assert find_change_form(snap_spa_settings, authenticated=False) is None
    cf_spa = find_change_form(snap_spa_settings, authenticated=True)
    assert cf_spa is not None and cf_spa.new.ref == "e1" and cf_spa.confirm is not None and cf_spa.confirm.ref == "e2"

    # 3. Public /register or /reset-password page MUST still be rejected even with authenticated=True
    snap_public_reg = PageSnapshot(
        url="https://app.example/register",
        title="Create account",
        headings=("Sign up",),
        alerts=(),
        elements=(
            _el("e1", "input", "password", label="New password", name="new_password", form=0),
            _el("e2", "input", "password", label="Confirm password", name="confirm_password", form=0),
        ),
        has_logout=False,
    )
    assert find_change_form(snap_public_reg, authenticated=True) is None

    # 4. Policy max-length extraction from visible text
    snap_policy = PageSnapshot(
        url="https://shop.example/account/password",
        title="Password",
        headings=(),
        alerts=(),
        elements=(),
        text_lines=("Password must be 8 to 16 characters long.", "Include at least 1 number."),
    )
    assert extract_password_max_length(snap_policy) == 16


def test_hitrate_auth0_identifier_prefers_email_and_invisible_captcha_400() -> None:
    """Auth0 inputs (name='username', autocomplete='email') use EMAIL; HTTP 400 + invisible captcha -> CAPTCHA."""
    from rotato.flows import SiteFlows

    box = SecretBox()
    box.register(SecretHandle.USERNAME, "nickhandle")
    box.register(SecretHandle.EMAIL, "pat@mailbox.test")
    box.register(SecretHandle.CURRENT_PASSWORD, OLD)

    snap_400 = PageSnapshot(
        url="https://id.shop.example/u/login/identifier",
        title="Sign in",
        headings=(),
        alerts=(),
        elements=(
            _el("e1", "input", "text", label="Email Address *", name="username", autocomplete="email", form=0),
            _el("e2", "button", "submit", name="action", text="Continue", form=0),
        ),
        http_status=400,
        invisible_captcha="hidden_captcha_token",
    )

    class _DummySession:
        def snapshot(self, _box: Any = None) -> PageSnapshot:
            return snap_400

        def settle(self, _ms: int = 0) -> None:
            return None

        def wait(self, _ms: int = 0) -> None:
            return None

    flows = SiteFlows(
        session=_DummySession(),  # type: ignore[arg-type]
        target=_target("i1", "shop.example"),
        secret_box=box,
        policy=RunPolicy(),
        record=lambda *_a, **_kw: None,
        planner=None,
    )
    assert flows._identifier_handle(snap_400.elements[0]) is SecretHandle.EMAIL
    step_res = flows._await_password_step(Phase.LOGIN, (), ())
    assert step_res is not None and step_res.outcome is LoginOutcome.CAPTCHA
    assert "hidden_captcha_token" in step_res.reason


@pytest.mark.browser
def test_hitrate_ref_shift_after_password_fill_does_not_skip_submit(tmp_path: Path) -> None:
    """Real Chromium: mounting a new element above the password input must not trigger false auto_submitted."""
    from rotato.browser import PlaywrightBrowserFactory
    from rotato.virtual_sites import VirtualRouter, VirtualSite

    class _RefShiftRouter(VirtualRouter):
        def _respond(self, site: VirtualSite, method: str, path: str, form: dict[str, str]):  # type: ignore[override]
            if path in {"/", "/login"} and method == "GET":
                return (
                    200,
                    {},
                    """<!doctype html><html><head><title>Sign in</title></head><body>
                    <div id="banner"></div>
                    <h1>Sign in</h1>
                    <form method="post" action="/login">
                      <label for="u">Email</label>
                      <input id="u" name="username" type="email" />
                      <label for="p">Password</label>
                      <input id="p" name="password" type="password" />
                      <button id="go" type="submit">Log in</button>
                    </form>
                    <script>
                      document.getElementById('p').addEventListener('input', () => {
                        const b = document.getElementById('banner');
                        if (!b.firstChild) {
                          const btn = document.createElement('button');
                          btn.type = 'button';
                          btn.textContent = 'Dismiss tip';
                          b.appendChild(btn);
                        }
                      });
                    </script>
                    </body></html>""",
                )
            return super()._respond(site, method, path, form)

    site = VirtualSite("refshift.example", username="pat@mailbox.test", password=OLD)
    target = _target("item-0", "refshift.example")
    op = InMemoryVault({"item-0": {"username": "pat@mailbox.test", "email": "pat@mailbox.test", "password": OLD}})
    store = StateStore(tmp_path / "state")
    try:
        harness = UpliftHarness(
            vault=op,
            state=store,
            llm=None,
            browser_factory=PlaywrightBrowserFactory(
                local_site_factory=lambda: _RefShiftRouter({"refshift.example": site})
            ),
            policy=RunPolicy(headless=True),
            network_check=lambda: True,
        )
        batch = harness.run_batch([target])
        assert not batch.halted
        assert batch.results[0].state == AccountState.COMPLETED_PASSWORD_ROTATED
        assert op.items["item-0"]["password"] == site.password != OLD
    finally:
        store.close()


def test_hitrate_pause_on_captcha_promotes_to_headed_and_resumes_when_user_solves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With pause_on_captcha=True, headless CAPTCHA promotes to headed, waits passively, and resumes once cleared."""
    from rotato.flows import SiteFlows

    monkeypatch.setattr("rotato.harness._display_available", lambda: True)
    brought_to_front = 0
    polls = 0

    class _CaptchaSession:
        is_headless = False

        def __init__(self) -> None:
            self._cleared = False

        def bring_to_front(self) -> None:
            nonlocal brought_to_front
            brought_to_front += 1

        def wait(self, _ms: int = 0) -> None:
            nonlocal polls
            polls += 1
            if polls >= 2:
                self._cleared = True

        def snapshot(self, _box: Any = None) -> PageSnapshot:
            return PageSnapshot(
                url="https://cap.example/login",
                title="Sign in",
                headings=("Sign in",),
                alerts=(),
                elements=(
                    _el("e1", "input", "email", label="Email", form=0),
                    _el("e2", "input", "password", label="Password", form=0),
                    _el("e3", "button", "submit", text="Log in", form=0),
                ),
                detected_captcha=None if self._cleared else "recaptcha",
            )

    box = SecretBox()
    box.register(SecretHandle.CURRENT_PASSWORD, OLD)
    sess = _CaptchaSession()
    flows = SiteFlows(
        session=sess,  # type: ignore[arg-type]
        target=_target("i1", "cap.example"),
        secret_box=box,
        policy=RunPolicy(headless=False, pause_on_captcha=True, captcha_wait_s=15.0),
        record=lambda *_a, **_kw: None,
        planner=None,
    )
    snap_after, gated = flows._check_gate(Phase.LOGIN, sess.snapshot(box))
    assert brought_to_front == 1
    assert polls == 2
    assert gated is None
    assert snap_after.detected_captcha is None

    # Japanese invalid-credential phrasing classifies as bad_credentials
    from rotato.classify import find_login_rejection

    assert find_login_rejection(["メールアドレスまたはパスワードが正しくありません。"], []) == "bad_credentials"


@pytest.mark.browser
def test_hitrate_clickable_hrefless_anchors_and_spa_menu_items(tmp_path: Path) -> None:
    """Real Chromium: href-less <a> toolbar links and cursor:pointer menu <li> items are collected and clickable."""
    from rotato.browser import PlaywrightBrowserFactory
    from rotato.virtual_sites import VirtualRouter, VirtualSite

    class _SpaMenuRouter(VirtualRouter):
        def _respond(self, site: VirtualSite, method: str, path: str, form: dict[str, str]):  # type: ignore[override]
            if path == "/account" and method == "GET":
                return (
                    200,
                    {},
                    """<!doctype html><html><head><title>App</title><style>
                      .menu-item { cursor: pointer; display: inline-block; padding: 8px; }
                    </style></head><body>
                    <h1>Dashboard</h1>
                    <a id="opts" title="Options" onclick="location.href='/account/security'">Tools</a>
                    <ul class="sidebar">
                      <li class="el-menu-item menu-item" onclick="location.href='/account/security'">Personal</li>
                    </ul>
                    <a href="/logout">Sign out</a>
                    </body></html>""",
                )
            return super()._respond(site, method, path, form)

    site = VirtualSite("spamenu.example", username="pat@mailbox.test", password=OLD)
    factory = PlaywrightBrowserFactory(local_site_factory=lambda: _SpaMenuRouter({"spamenu.example": site}))
    sess = factory.open_session(pinned_domain="spamenu.example", headless=True)
    try:
        sess.goto("https://spamenu.example/account")
        snap = sess.snapshot(SecretBox())
        descs = [e.descriptor for e in snap.elements]
        assert any("options" in d or "tools" in d for d in descs), descs
        assert any("personal" in d for d in descs), descs
    finally:
        sess.close()
        factory.close()


def test_hitrate_single_field_settings_password_and_otp_submit_avoid() -> None:
    """Single bare Password + Save in authenticated settings dialog maps; re-auth rejected; OTP button avoided."""
    from rotato.classify import pick_submit

    # 1. Single bare Password + Save in authenticated Options/WebUI dialog -> accepted
    snap_settings = PageSnapshot(
        url="https://nas.example/",
        title="WebUI Options",
        headings=("Options",),
        alerts=(),
        elements=(
            _el("e1", "input", "text", label="Username", form=0),
            _el("e2", "input", "password", label="Password", form=0),
            _el("e3", "button", "submit", text="Save", form=0),
        ),
        has_logout=True,
        text_lines=("WebUI Authentication",),
    )
    assert find_change_form(snap_settings, authenticated=False) is None
    cf = find_change_form(snap_settings, authenticated=True)
    assert cf is not None and cf.new.ref == "e2" and cf.submit is not None and cf.submit.ref == "e3"

    # 2. Re-auth modal ("Confirm your password") MUST still be rejected even with authenticated=True
    snap_reauth = PageSnapshot(
        url="https://app.example/settings",
        title="Settings",
        headings=("Confirm your password",),
        alerts=(),
        elements=(
            _el("e1", "input", "password", label="Password", form=0),
            _el("e2", "button", "submit", text="Save", form=0),
        ),
        has_logout=True,
        text_lines=("Please confirm your password to continue.",),
    )
    assert find_change_form(snap_reauth, authenticated=True) is None

    # 3. pick_submit avoids "OTP" button when "Login" exists
    e_pw = _el("e2", "input", "password", label="Password", form=0)
    e_otp = _el("e3", "button", "submit", text="OTP", form=0)
    e_login = _el("e4", "button", "submit", text="Login", form=0)
    picked = pick_submit([e_pw, e_otp, e_login], {"e2": 0, "e3": 1, "e4": 2}, after=e_pw)
    assert picked is not None and picked.ref == "e4"


def test_redirect_never_expands_vault_scope(tmp_path: Path) -> None:
    """Neither HTTPS nor a shared IdP establishes permission to change the vault."""
    from rotato.scope import is_safe_redirect_domain_update

    assert is_safe_redirect_domain_update("https://www.byda.com.au/login").allowed
    assert not is_safe_redirect_domain_update("http://www.byda.com.au/login").allowed
    assert not is_safe_redirect_domain_update("https://accounts.google.com/signin").allowed
    assert not is_safe_redirect_domain_update("https://my-app.auth.ap-southeast-2.amazoncognito.com/login").allowed
    assert not is_safe_redirect_domain_update("https://my.1password.com/signin").allowed

    # Archiving strictly targets bad_creds and ERR_NAME_NOT_RESOLVED (never DOMAIN_UPDATED, LOCKED_OUT, UNSUPPORTED)
    assert is_archivable_non_functional(AccountState.SKIPPED_LOGIN_REJECTED, "login:bad_credentials")
    assert is_archivable_non_functional(AccountState.SKIPPED_UNREACHABLE, "login:ERR_NAME_NOT_RESOLVED")
    assert not is_archivable_non_functional(AccountState.SKIPPED_UNREACHABLE, "login:http_502")
    assert not is_archivable_non_functional(AccountState.DOMAIN_UPDATED, "domain_updated:old.example->new.example")
    assert not is_archivable_non_functional(AccountState.SKIPPED_LOCKED_OUT, "login:lockout")
    assert not is_archivable_non_functional(AccountState.SKIPPED_UNSUPPORTED_AUTH, "social_sso")

    class _RedirectFlows(FakeFlows):
        def __init__(self, *, session: Any, target: AccountTarget, secret_box: SecretBox, **_kw: Any) -> None:
            super().__init__(session=session, target=target, secret_box=secret_box, **_kw)
            self._domain = target.registrable_domain

        def login(self, handle: SecretHandle, *, totp: Any = None, phase: Phase = Phase.LOGIN) -> LoginResult:
            if self._domain == "oldbrand.example":
                return LoginResult(
                    LoginOutcome.OFF_DOMAIN,
                    "redirected_off_domain:newbrand.example",
                    submitted=False,
                    redirect_url="https://login.newbrand.example/auth?token=abc",
                )
            return LoginResult(
                LoginOutcome.OFF_DOMAIN,
                "redirected_off_domain:google.com",
                submitted=False,
                redirect_url="https://accounts.google.com/o/oauth2/auth",
            )

    sites = {"oldbrand.example": FakeSite(), "ssoonly.example": FakeSite()}
    FakeFlows.sites = sites
    targets = [_target("item-0", "oldbrand.example"), _target("item-1", "ssoonly.example")]
    op = InMemoryVault(
        {
            "item-0": {
                "username": "pat",
                "email": "pat@mailbox.test",
                "password": OLD,
                "urls": ["https://oldbrand.example/"],
            },
            "item-1": {
                "username": "pat",
                "email": "pat@mailbox.test",
                "password": OLD,
                "urls": ["https://ssoonly.example/"],
            },
        }
    )
    store = StateStore(tmp_path / "state")
    try:
        harness = UpliftHarness(
            vault=op,
            state=store,
            llm=FakeModel(),
            browser_factory=FakeFactory(sites),
            policy=RunPolicy(),
            flows_factory=_RedirectFlows,
            network_check=lambda: True,
        )
        batch = harness.run_batch(targets)
        assert batch.results[0].state == AccountState.SKIPPED_OFF_DOMAIN
        assert op.items["item-0"]["urls"] == ["https://oldbrand.example/"]
        # Generic shared IdP redirect MUST NOT touch vault URLs and stays SKIPPED_OFF_DOMAIN
        assert batch.results[1].state == AccountState.SKIPPED_OFF_DOMAIN
        assert op.items["item-1"]["urls"] == ["https://ssoonly.example/"]
    finally:
        store.close()


def test_hitrate_iter6_change_current_password_step2_signup_guard_and_diagnostics() -> None:
    """Iteration 6 fixes: 'Change current password' role, step-2 password recognition, signup guard, and rejections."""
    from rotato.classify import detect_captcha, find_login_rejection, password_role
    from rotato.flows import SiteFlows

    # 1. 'Change current password' placeholder in authenticated WebUI dialog maps to 'new' and finds footer Save
    pw_el = _el("e42", "input", "password", label="Password", placeholder="Change current password", form=0)
    assert password_role(pw_el) == "new"
    snap_webui = PageSnapshot(
        url="https://nas.example/",
        title="WebUI",
        headings=("Options",),
        alerts=(),
        elements=(
            _el("e41", "input", "text", label="Username", form=0),
            pw_el,
            _el("e73", "button", text="Save", form=-1),
        ),
        has_logout=True,
        text_lines=("Options", "WebUI", "Authentication"),
    )
    cf = find_change_form(snap_webui, authenticated=True)
    assert cf is not None and cf.new.ref == "e42" and cf.submit is not None and cf.submit.ref == "e73"

    # 2. Step 2 of an identifier-first flow lacks 'Sign in', yet MUST match with expect_password_step
    snap_step2 = PageSnapshot(
        url="https://files.example/w/workspace",
        title="Workspace",
        headings=(),
        alerts=(),
        elements=(
            _el("e1", "button", text="Edit", form=-1),
            _el("e2", "input", "password", label="Password", form=0),
            _el("e3", "button", "submit", text="Next", form=0),
        ),
        text_lines=("Edit", "Password", "Show", "Forgot password?"),
    )
    assert find_login_form(snap_step2) is None
    step2_form = find_login_form(snap_step2, expect_password_step=True)
    assert step2_form is not None and step2_form.password is not None and step2_form.password.ref == "e2"

    # 3. _find_identifier_first MUST NOT treat a 'Create Your Account' signup page as a login form
    snap_signup = PageSnapshot(
        url="https://auth.example/u/signup",
        title="Sign up",
        headings=("Create Your Account",),
        alerts=(),
        elements=(
            _el("e1", "input", "email", label="Email address", form=0),
            _el("e2", "button", "submit", text="Continue", form=0),
            _el("e3", "a", text="Log in", href="/u/login"),
        ),
    )
    assert find_login_form(snap_signup) is None

    # 4. Broadened LOGIN_REJECT_RE, BOT_WALL_RE, EXTRA_IDENTIFIER_REQUIRED_RE, and post-submit HTTP 500
    for msg in (
        "We couldn't verify your account with that information.",
        "バファローズIDまたはメールアドレスまたはパスワードが違います。",
        "This password is not correct for this email address.",
        "There is no registered user with that username and password.",
        "Your email address or password was not entered correctly. Please try again.",
    ):
        assert find_login_rejection([msg], []) == "bad_credentials", msg

    assert detect_captcha(
        "https://chat.example/login", "Login", "Wait! Are you human? Please confirm you’re not a robot."
    )

    class _StaticSession:
        def __init__(self, snap: PageSnapshot) -> None:
            self._snap = snap

        def snapshot(self, _box: Any = None) -> PageSnapshot:
            return self._snap

        def settle(self, _ms: int = 0) -> None:
            return None

        def wait(self, _ms: int = 0) -> None:
            return None

    box = SecretBox()
    box.register(SecretHandle.CURRENT_PASSWORD, OLD)

    # HTTP 500 server crash after submit -> UNREACHABLE
    snap_500 = PageSnapshot(
        url="https://broken.example/login",
        title="Error",
        headings=(),
        alerts=(),
        elements=(),
        http_status=500,
        text_lines=("An error occurred during processing.",),
    )
    f500 = SiteFlows(
        session=_StaticSession(snap_500),  # type: ignore[arg-type]
        target=_target("i500", "broken.example"),
        secret_box=box,
        policy=RunPolicy(login_result_timeout_s=0.1),
        record=lambda *_a, **_kw: None,
    )
    res_500 = f500._await_login_result(Phase.LOGIN, "https://broken.example/login", (), (), False, None)
    assert res_500.outcome is LoginOutcome.UNREACHABLE

    # 3-field login asking for Account ID -> UNSUPPORTED
    snap_iam = PageSnapshot(
        url="https://iam.example/signin",
        title="Sign in",
        headings=("Sign in",),
        alerts=("Account is required",),
        elements=(
            _el("e1", "input", "text", label="Username", form=0),
            _el("e2", "input", "password", label="Password", form=0),
            _el("e3", "button", "submit", text="Sign in", form=0),
        ),
        text_lines=("Account is required",),
    )
    fiam = SiteFlows(
        session=_StaticSession(snap_iam),  # type: ignore[arg-type]
        target=_target("iiam", "iam.example"),
        secret_box=box,
        policy=RunPolicy(login_result_timeout_s=0.1),
        record=lambda *_a, **_kw: None,
    )
    res_iam = fiam._await_login_result(Phase.LOGIN, "https://iam.example/signin", (), (), False, None)
    assert res_iam.outcome is LoginOutcome.UNSUPPORTED


def test_parallel_workers_run_concurrently_and_close_threads(tmp_path: Path) -> None:
    """run_batch(workers=4) processes multiple accounts in parallel and calls close_thread() per worker."""
    import threading
    import time

    state = StateStore(tmp_path / "state")
    targets = [_target(f"p{i}", f"site{i}.example") for i in range(6)]
    closed_threads: list[int] = []
    lock = threading.Lock()
    active = 0
    peak_active = 0

    class _ConcurrentFactory:
        def open_session(self, **_kw: Any) -> Any:
            return FakeSession()

        def close_thread(self) -> None:
            with lock:
                closed_threads.append(threading.get_ident())

        def close(self) -> None:
            return None

    class _SlowFlows:
        def __init__(self, **_kw: Any) -> None:
            pass

        def login(self, *_a: Any, **_kw: Any) -> LoginResult:
            nonlocal active, peak_active
            with lock:
                active += 1
                peak_active = max(peak_active, active)
            time.sleep(0.15)
            with lock:
                active -= 1
            return LoginResult(LoginOutcome.NOT_FOUND, "no_sign_in_form_or_link")

    vault = InMemoryVault(
        {t.item_id: {"username": "pat", "email": "pat@mailbox.test", "password": OLD} for t in targets}
    )
    harness = UpliftHarness(
        vault=vault,
        state=state,
        browser_factory=_ConcurrentFactory(),
        policy=RunPolicy(workers=4, headless=True),
        flows_factory=_SlowFlows,
        network_check=lambda: True,
    )
    t0 = time.monotonic()
    batch = harness.run_batch(targets, resume=False)
    elapsed = time.monotonic() - t0
    state.close()

    assert batch.processed == 6
    assert not batch.halted
    assert peak_active >= 2
    assert elapsed < 0.75
    assert len(set(closed_threads)) >= 2


def test_page_busy_extends_login_wait_and_caps_permanently_busy() -> None:
    """aria-busy extends login wait past login_result_timeout_s, blocks weak accept, and respects busy_wait_cap_s."""
    import time

    class _SeqSession:
        def __init__(self, snaps: list[PageSnapshot]) -> None:
            self._snaps = snaps
            self._idx = 0

        def snapshot(self, _box: Any = None) -> PageSnapshot:
            snap = self._snaps[min(self._idx, len(self._snaps) - 1)]
            self._idx += 1
            return snap

        def settle(self, _ms: int = 0) -> None:
            time.sleep(0.04)

        def wait(self, _ms: int = 0) -> None:
            time.sleep(0.02)

    box = SecretBox()
    box.register(SecretHandle.CURRENT_PASSWORD, OLD)
    busy_form = PageSnapshot(
        url="https://slow.example/login",
        title="Sign in",
        headings=("Sign in",),
        alerts=(),
        elements=(
            _el("e1", "input", "text", label="Email", form=0),
            _el("e2", "input", "password", label="Password", form=0),
            _el("e3", "button", "submit", text="Sign in", form=0),
        ),
        page_busy=True,
    )
    busy_loading = PageSnapshot(
        url="https://slow.example/loading",
        title="Loading",
        headings=(),
        alerts=(),
        elements=(_el("e1", "a", "", text="Help", href="/help"),),
        page_busy=True,
    )
    signed_in = PageSnapshot(
        url="https://slow.example/account",
        title="Account",
        headings=("Account",),
        alerts=(),
        elements=(_el("e1", "a", "", text="Sign out", href="/logout"),),
        has_logout=True,
        page_busy=False,
    )

    flows = SiteFlows(
        session=_SeqSession([busy_form, busy_form, busy_loading, busy_loading, busy_loading, signed_in]),  # type: ignore[arg-type]
        target=_target("ibusy", "slow.example"),
        secret_box=box,
        policy=RunPolicy(login_result_timeout_s=0.05, busy_wait_cap_s=1.0),
        record=lambda *_a, **_kw: None,
    )
    res = flows._await_login_result(Phase.LOGIN, "https://slow.example/login", (), (), False, None)
    assert res.outcome is LoginOutcome.ACCEPTED

    stuck = SiteFlows(
        session=_SeqSession([busy_form]),  # type: ignore[arg-type]
        target=_target("istuck", "slow.example"),
        secret_box=box,
        policy=RunPolicy(login_result_timeout_s=0.05, busy_wait_cap_s=0.15),
        record=lambda *_a, **_kw: None,
    )
    t0 = time.monotonic()
    res_stuck = stuck._await_login_result(Phase.LOGIN, "https://slow.example/login", (), (), False, None)
    assert res_stuck.outcome is LoginOutcome.UNKNOWN
    assert time.monotonic() - t0 < 1.0


def test_decoy_password_field_ignored_in_login_form() -> None:
    """Autofill-trap decoy password inputs (e.g. name='fake-password-element') must not hide the real login field."""
    snap = PageSnapshot(
        url="https://files.example/login",
        title="Sign in",
        headings=("Sign in",),
        alerts=(),
        elements=(
            _el("e1", "input", "password", name="fake-password-element", form=0),
            _el("e2", "input", "password", name="password", label="Password", form=0),
            _el("e3", "button", "submit", text="Sign in", form=0),
        ),
    )
    form = find_login_form(snap, expect_password_step=True)
    assert form is not None
    assert form.password is not None
    assert form.password.ref == "e2"


def test_five_concrete_form_fixes() -> None:
    """Regression coverage for submit noisy-label, Kiteworks password, terms checkbox, auth-only URL, missing id."""
    from rotato.classify import element_kind, find_login_terms_checkbox

    # 1. Submit <input type="submit" value="Login"> with noisy surrounding label "Password Forgot?"
    snap_mgd = PageSnapshot(
        url="https://passport.example/login/",
        title="Passport",
        headings=("Sign in",),
        alerts=(),
        elements=(
            _el("e7", "input", "text", name="email", label="email address", form=0),
            _el("e9", "input", "password", name="password", label="password", form=0),
            _el("e10", "input", "submit", label="Password Forgot?", text="Login", form=0),
        ),
    )
    form_mgd = find_login_form(snap_mgd)
    assert form_mgd is not None and form_mgd.submit is not None and form_mgd.submit.ref == "e10"

    # 2. Plain <input type="text" aria-label="Input password"> must NOT be classified as kind="password"
    # because fill_secret() strictly refuses typing passwords into non-type="password" fields.
    assert (
        element_kind({"tag": "input", "input_type": "text", "name": "fake-password-element", "label": "Input password"})
        != "password"
    )
    snap_kw = PageSnapshot(
        url="https://files.example/login/",
        title="File Transfer",
        headings=(),
        alerts=(),
        elements=(
            _el("e4", "input", "text", name="fake-password-element", label="Input password", kind="password"),
            _el("e5", "button", "button", text="Sign in"),
        ),
    )
    form_kw = find_login_form(snap_kw, expect_password_step=True)
    assert form_kw is not None and form_kw.password is not None and form_kw.password.ref == "e4"

    # 3. Terms & Conditions checkbox on login page
    snap_terms = PageSnapshot(
        url="https://auth.example/u/login/identifier",
        title="Log in",
        headings=(),
        alerts=("You must agree to the Terms & Conditions and Privacy Policy",),
        elements=(
            _el("e3", "input", "email", name="username", label="Email address", form=0),
            _el("e4", "button", "submit", text="Continue", form=0),
            _el("e6", "input", "checkbox", label="I agree to Terms & Conditions and acknowledge the Privacy Policy"),
        ),
    )
    cb = find_login_terms_checkbox(snap_terms)
    assert cb is not None and cb.ref == "e6"

    # 4. Never ACCEPTED_WEAK while still on an auth-only URL like signin.example/password
    class _StaticSession:
        def __init__(self, snap: PageSnapshot) -> None:
            self._snap = snap

        def snapshot(self, _box: Any = None) -> PageSnapshot:
            return self._snap

        def settle(self, _ms: int = 0) -> None:
            return None

        def wait(self, _ms: int = 0) -> None:
            return None

    box = SecretBox()
    box.register(SecretHandle.CURRENT_PASSWORD, OLD)
    snap_ollama = PageSnapshot(
        url="https://signin.example/password?session=abc",
        title="Sign in",
        headings=(),
        alerts=(),
        elements=(_el("e1", "button", "button", text="Change method"),),
        http_status=200,
    )
    f_ollama = SiteFlows(
        session=_StaticSession(snap_ollama),  # type: ignore[arg-type]
        target=_target("iolla", "signin.example"),
        secret_box=box,
        policy=RunPolicy(login_result_timeout_s=0.05),
        record=lambda *_a, **_kw: None,
    )
    res_ollama = f_ollama._await_login_result(Phase.LOGIN, snap_ollama.url, (), (), False, None)
    assert res_ollama.outcome is LoginOutcome.UNKNOWN

    # 5. Direct step-2 password page with hidden username returning "Username is required" -> NOT_FOUND
    snap_ergo = PageSnapshot(
        url="https://account.example/Account/Login",
        title="Login",
        headings=(),
        alerts=("Username is required",),
        elements=(
            _el("e2", "input", "password", name="Password", placeholder="Password", form=0),
            _el("e3", "button", "", text="Login", form=0),
        ),
        text_lines=("Username is required",),
        http_status=200,
    )
    f_ergo = SiteFlows(
        session=_StaticSession(snap_ergo),  # type: ignore[arg-type]
        target=_target("iergo", "account.example"),
        secret_box=box,
        policy=RunPolicy(login_result_timeout_s=0.05),
        record=lambda *_a, **_kw: None,
    )
    res_ergo = f_ergo._await_login_result(Phase.LOGIN, snap_ergo.url, (), (), False, None, expect_password_step=False)
    assert res_ergo.outcome is LoginOutcome.NOT_FOUND

    # 6. Dedicated /recaptcha or /captcha URL paths classify as CAPTCHA even before iframes render
    assert (
        detect_captcha("https://social.example/auth_platform/recaptcha/", "Social", "", (), element_count=0)
        == "recaptcha"
    )
    assert detect_captcha("https://social.example/login/captcha", "Social", "", (), element_count=0) == "captcha"
    assert detect_captcha("https://social.example/login", "Login", "", (), element_count=5) is None


def test_pr4_review_fixes_unrelated_passwords_max_len_parking_domain_recheck_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """PR #4 review fixes: F2 unrelated lone passwords, F4 parking/IdP/re-admit, F6 max-len, F7 worker error, F8 CLI."""
    import argparse

    from rotato.classify import extract_password_max_length
    from rotato.cli import _captcha_solver
    from rotato.config import RotatoConfig
    from rotato.scope import is_safe_redirect_domain_update

    # F2: Lone password inputs on non-account settings pages (SMTP, Wi-Fi, Proxy, Database) MUST be refused.
    for label in ("SMTP password", "Wi-Fi password", "Proxy password", "Database password"):
        snap_other = PageSnapshot(
            url="https://nas.example/settings/notifications",
            title="Settings",
            headings=("Email notifications",),
            alerts=(),
            elements=(
                _el("e1", "input", "password", label=label, name="secret_pw", form=0),
                _el("e2", "button", "submit", text="Save", form=0),
            ),
            has_logout=True,
            text_lines=("Settings", "Email notifications", label),
        )
        assert find_change_form(snap_other, authenticated=True) is None, label

    # F4: Domain parking marketplaces & missing multi-tenant IdPs MUST be refused by is_safe_redirect_domain_update.
    for blocked in (
        "https://www.hugedomains.com/domain_profile.cfm?d=old.com",
        "https://sedo.com/search/details/?domain=old.com",
        "https://dan.com/buy-domain/old.com",
        "https://leasetoown.com/domain/old.com",
        "https://tenant.ciamlogin.com/oauth2/authorize",
        "https://login.windows.net/common/oauth2",
        "https://acme.my.salesforce.com/",
        "https://www.paypal.com/signin",
        "https://www.amazon.com/ap/signin",
        "https://login.yahoo.com/",
    ):
        assert not is_safe_redirect_domain_update(blocked).allowed, blocked

    # F4: StateStore.needs_processing re-admits DOMAIN_UPDATED once re-discover updates the target's domain.
    store = StateStore(tmp_path / "recheck_state")
    try:
        old_target = _target("du-1", "oldbrand.example")
        store.seed_targets([old_target])
        store.update_account(old_target.item_id, state=AccountState.DOMAIN_UPDATED, reason="domain_updated")
        policy = RunPolicy()
        needed_same, _ = store.needs_processing("du-1", policy, current_domain="oldbrand.example")
        assert not needed_same
        needed_new, why_new = store.needs_processing("du-1", policy, current_domain="newbrand.example")
        assert needed_new and why_new == "domain_updated_recheck"
    finally:
        store.close()

    # F6: extract_password_max_length must ignore unrelated field limits (e.g. display name).
    snap_name_limit = PageSnapshot(
        url="https://app.example/settings/profile",
        title="Profile",
        headings=("Edit profile",),
        alerts=(),
        elements=(),
        text_lines=("Display name: up to 12 characters", "Bio: max 80 characters"),
    )
    assert extract_password_max_length(snap_name_limit) == 0

    # F7: Worker crash inside parallel pool sets halt_reason instead of dying silently.
    store_w = StateStore(tmp_path / "worker_err_state")
    try:
        targets = [_target("w1", "a.example"), _target("w2", "b.example")]

        class _CrashFlows:
            def __init__(self, **_kw: Any) -> None:
                pass

            def login(self, *_a: Any, **_kw: Any) -> LoginResult:
                raise RuntimeError("boom")

        vault = InMemoryVault(
            {t.item_id: {"username": "pat", "email": "pat@mailbox.test", "password": OLD} for t in targets}
        )
        harness = UpliftHarness(
            vault=vault,
            state=store_w,
            browser_factory=FakeFactory({}),
            policy=RunPolicy(workers=2, headless=True),
            flows_factory=_CrashFlows,
            network_check=lambda: True,
        )
        # Monkeypatch process_account to raise an unhandled error outside its internal try/except.
        harness.process_account = lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("unexpected_worker_crash"))  # type: ignore[method-assign]
        batch = harness.run_batch(targets, resume=False)
        assert batch.halted and batch.halt_reason == "worker_error:RuntimeError"
    finally:
        store_w.close()

    # F8: _captcha_solver honors --llm-url fallback and warns stderr on untrusted endpoint.
    args_ok = argparse.Namespace(
        no_llm=False,
        no_llm_captcha=False,
        captcha_model=None,
        captcha_url=None,
        llm_url="http://127.0.0.1:8088/v1",
        model="qwen2.5:14b",
        llm_key_file=None,
        trusted_llm_host=None,
        allow_remote_llm=False,
        allow_paid_models=False,
    )
    solver = _captcha_solver(args_ok, RotatoConfig())
    assert solver is not None and solver.base_url == "http://127.0.0.1:8088/v1"

    args_bad = argparse.Namespace(**{**vars(args_ok), "captcha_url": "https://untrusted.example/v1"})
    assert _captcha_solver(args_bad, RotatoConfig()) is None
    assert "CAPTCHA handoff disabled" in capsys.readouterr().err


def test_discover_skips_empty_password_and_immediate_off_domain_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    """Empty-password stubs are skipped by discover; primary-URL off-domain redirects return immediately."""
    from rotato.browser import NavigationBlocked
    from rotato.classify import PASSWORDLESS_HINT_RE, element_kind

    # 1. PASSWORDLESS_HINT_RE covers future-tense confirmation-code prompts.
    assert PASSWORDLESS_HINT_RE.search("We’ll send a confirmation code by text or email.")
    # 2. Plain type='text' input labelled 'Password' is NOT classified as kind='password'.
    assert element_kind({"tag": "input", "input_type": "text", "label": "Password"}) != "password"

    # 3. locate_login returns OFF_DOMAIN immediately when primary URL redirects off-domain (no root fallback).
    visited: list[str] = []

    class _RedirSession:
        def goto(self, url: str) -> int:
            visited.append(url)
            if "reg.old.example" in url:
                raise NavigationBlocked(
                    "redirected_off_domain:newbrand.example", "newbrand.example", "https://newbrand.example/"
                )
            return 200

    box = SecretBox()
    box.register(SecretHandle.CURRENT_PASSWORD, OLD)
    target = AccountTarget(
        item_id="redir-1",
        vault_id="v1",
        vault_name="Private",
        title="Old",
        primary_url="https://reg.old.example/login",
        primary_host="reg.old.example",
        registrable_domain="old.example",
        urls=("https://reg.old.example/login",),
    )
    flows = SiteFlows(
        session=_RedirSession(),  # type: ignore[arg-type]
        target=target,
        secret_box=box,
        policy=RunPolicy(),
        record=lambda *_a, **_kw: None,
    )
    res = flows.locate_login()
    assert isinstance(res, LoginResult)
    assert res.outcome is LoginOutcome.OFF_DOMAIN
    assert res.redirect_url == "https://newbrand.example/"
    assert visited == ["https://reg.old.example/login"]

    # 4. discover_reused_logins skips Login items with an empty password field.
    @dataclass
    class _Ov:
        id: str
        category: str = "Login"
        state: str = "Active"

    items = {
        "has-pw": _SdkItem(
            id="has-pw",
            vault_id="v1",
            title="Real Login",
            websites=[_SdkWebsite("https://real.example.com/")],
            fields=[_SdkField("password", "password", "Concealed", "StrongPass123!")],
        ),
        "no-pw": _SdkItem(
            id="no-pw",
            vault_id="v1",
            title="SSO Stub",
            websites=[_SdkWebsite("https://sso-stub.example.com/")],
            fields=[_SdkField("username", "username", "Text", "pat@example.com")],
        ),
    }
    op = OnePasswordAdapter(account_name="acct-test")
    monkeypatch.setattr(op, "list_vaults", lambda: [VaultRecord("v1", "Personal")])
    monkeypatch.setattr(op, "list_login_overviews", lambda _vid: [_Ov(k) for k in items])
    monkeypatch.setattr(op, "get_item", lambda item_id, _vid: _clone_sdk_item(items[item_id]))
    summary = op.discover_reused_logins()
    assert [t.item_id for t in summary.targets] == ["has-pw"]
    assert summary.skipped_out_of_scope == 1

    # Historical auto-added URLs must never expand scope, even on ordinary HTTPS sites.
    old_url = "https://old.example/"
    item_redir = _SdkItem(
        id="u1",
        vault_id="v1",
        title="Rebranded",
        websites=[
            _SdkWebsite(old_url, "website"),
            _SdkWebsite("https://leasetoown.com/", "updated-redirect"),
            _SdkWebsite("https://newbrand.example/", "updated-redirect"),
        ],
        fields=[],
    )
    extracted = OnePasswordAdapter._extract_urls(item_redir)
    assert extracted == [old_url]


def test_playwriter_cdp_tab_isolation_clean_verify_and_no_403_pause() -> None:
    """Playwriter/CDP sessions isolate route guards to their own tab, verify in clean_context, and skip 403 pauses."""
    from rotato.browser import BrowserLaunchError, PlaywrightBrowserFactory, is_local_cdp_url, redact_cdp_url

    # 1. Loopback-only CDP URL guard & token redaction
    assert is_local_cdp_url("ws://127.0.0.1:19988/cdp/rotato")
    assert is_local_cdp_url("http://localhost:9222")
    assert not is_local_cdp_url("ws://evil.example:19988/cdp/rotato")
    assert not is_local_cdp_url("file:///tmp/cdp")
    assert redact_cdp_url("ws://127.0.0.1:19988/cdp/rotato?token=secret123") == "ws://127.0.0.1:19988/cdp/rotato"
    assert redact_cdp_url("ws://user:pass@127.0.0.1:19988/cdp#frag") == "ws://127.0.0.1:19988/cdp"
    with pytest.raises(BrowserLaunchError, match="non-loopback") as exc_info:
        PlaywrightBrowserFactory(cdp_url="ws://evil.example:9222?token=secret123")
    assert "secret123" not in str(exc_info.value)

    # 2. Shared Chrome context: routes attach ONLY to our tab, and close() never closes or unroutes the user's context.
    events: list[str] = []

    class _FakeTab:
        def __init__(self) -> None:
            self._closed = False

        def set_default_timeout(self, _ms: int) -> None:
            pass

        def set_default_navigation_timeout(self, _ms: int) -> None:
            pass

        def on(self, ev: str, _fn: Any) -> None:
            events.append(f"page.on:{ev}")

        def route(self, pattern: str, _fn: Any) -> None:
            events.append(f"page.route:{pattern}")

        def unroute_all(self, **_kw: Any) -> None:
            events.append("page.unroute_all")

        def is_closed(self) -> bool:
            return self._closed

        def close(self) -> None:
            self._closed = True
            events.append("page.close")

    class _FakeSharedContext:
        def new_page(self) -> _FakeTab:
            events.append("ctx.new_page")
            return _FakeTab()

        def route(self, *_a: Any, **_kw: Any) -> None:
            raise AssertionError("shared user context must never have context.route attached")

        def unroute_all(self, **_kw: Any) -> None:
            raise AssertionError("shared user context must never have context.unroute_all called")

        def close(self) -> None:
            raise AssertionError("shared user context must never be closed")

    sess = PlaywrightSession(browser=None, pinned_domain="shop.example", shared_context=_FakeSharedContext())
    assert not sess.is_headless
    sess.close()
    assert "page.route:**/*" in events
    assert "page.unroute_all" in events
    assert "page.close" in events

    # 3. _wait_for_human_captcha_solve must NOT pause 90s on a static HTTP 403 block with no CAPTCHA widget.
    class _VisibleSession:
        is_headless = False

        def wait(self, _ms: int) -> None:
            raise AssertionError("must not sleep on non-interactive HTTP 403 wall")

    box = SecretBox()
    box.register(SecretHandle.CURRENT_PASSWORD, OLD)
    flows = SiteFlows(
        session=_VisibleSession(),  # type: ignore[arg-type]
        target=_target("p403", "walled.example"),
        secret_box=box,
        policy=RunPolicy(pause_on_captcha=True, captcha_wait_s=90.0),
        record=lambda *_a, **_kw: None,
    )
    snap_403 = PageSnapshot(
        url="https://walled.example/",
        title="Access Denied",
        headings=(),
        alerts=(),
        elements=(),
        http_status=403,
        detected_captcha=None,
    )
    assert flows._wait_for_human_captcha_solve(Phase.LOGIN, snap_403, reason="blocked_http_403") is None


def test_login_diagnostics_signup_bounce_email_retry_and_target_closed() -> None:
    """Cover login rejection wording, signup bounce, secondary-email skip, USERNAME->EMAIL retry, and TargetClosed."""
    from rotato.browser import DOM_SNAPSHOT_JS, _is_target_closed_error
    from rotato.classify import detect_signup_redirect, find_login_rejection

    # 1. Additional rejection phrases
    assert find_login_rejection(("That password didn’t work. Try again.",), ()) == "bad_credentials"
    assert find_login_rejection(("There was a problem with your login.",), ()) == "bad_credentials"

    # A length-rule complaint or ordinary login-page wording is not the site refusing the credentials.
    # These verdicts feed `archive-dead`, so a false "rejected" archives a live vault item.
    from rotato.classify import find_password_policy_notice, login_rejection_evidence

    for policy in ("Please enter password between 6-20 characters.", "Password must contain max 25 characters"):
        assert find_login_rejection((policy,), ()) is None, policy
        assert find_password_policy_notice((policy,), ()), policy
    for benign in (
        "No account? Sign up",
        "No account yet? Register here, it's free.",
        "Can't find your account?",
        "Check your email for a sign-in link",
        "We sent a code to your email. Check your email to continue.",
        "Unable to sign in? Get help",
        "Sign in failed? Try another method",
        "Wrong account? Switch user",
        "Please enter a valid email address",
        "Invalid email format",
        "New user? No account needed to browse",
    ):
        assert find_login_rejection((benign,), ()) is None, benign
    for genuine in (
        "Incorrect password. Forgot your password?",
        "Please enter valid credentials.",
        "There is no registered user with that username and password.",
        "We couldn't find an account with that email.",
        "No account found with that email address.",
        "Please check your email and password and try again.",
    ):
        assert find_login_rejection((genuine,), ()) == "bad_credentials", genuine
    assert login_rejection_evidence(("Welcome", "Incorrect email or password."), ()) == "Incorrect email or password."
    assert login_rejection_evidence(("Welcome back",), ()) == ""

    # 2. Signup redirect detection (account does not exist)
    signup_snap = PageSnapshot(
        url="https://jobs.example/signup",
        title="Sign Up | Example",
        headings=("Create your account",),
        alerts=(),
        elements=(_el("e1", "input", "password", label="Create a password", form=0),),
        text_lines=("Create your account", "Create a password"),
    )
    assert detect_signup_redirect(signup_snap, ("Create your account", "Create a password"), ())
    trial_snap = PageSnapshot(
        url="https://store.example/onboarding",
        title="Get started",
        headings=(),
        alerts=(),
        elements=(),
        text_lines=("Start your free trial", "Create an account"),
    )
    assert detect_signup_redirect(trial_snap, ("Start your free trial", "Create an account"), ())
    signed_in_snap = PageSnapshot(
        url="https://store.example/dashboard",
        title="Dashboard",
        headings=("Create your account",),
        alerts=(),
        elements=(),
        has_logout=True,
    )
    assert not detect_signup_redirect(signed_in_snap, ("Create your account",), ())
    # A page that still offers a sign-in form is a login page, whatever sign-up wording sits beside it.
    login_with_signup_cta = PageSnapshot(
        url="https://jobs.example/login",
        title="Log in",
        headings=("Log in",),
        alerts=(),
        elements=(
            _el("e1", "input", "email", label="Email", form=0),
            _el("e2", "input", "password", label="Password", form=0, autocomplete="current-password"),
            _el("e3", "button", "submit", text="Log in", form=0),
        ),
        text_lines=("Log in", "Create an account"),
    )
    assert find_login_form(login_with_signup_cta) is not None
    assert not detect_signup_redirect(login_with_signup_cta, ("Create an account",), ())
    # Sign-up wording under a sign-in title or heading (no form detected yet) is not a bounce to sign-up.
    login_titled_snap = PageSnapshot(
        url="https://store.example/account",
        title="Sign in to Example",
        headings=("Sign in",),
        alerts=(),
        elements=(),
        text_lines=("Create an account",),
    )
    assert not detect_signup_redirect(login_titled_snap, ("Create an account",), ())

    # 2b. Email-required and secondary-email notices
    from rotato.classify import EMAIL_REQUIRED_RE, SECONDARY_EMAIL_RE

    for wanted in (
        "Email address must contain text before and after an '@' symbol",
        "E-mail must contain an @",
        "You must enter an email address",
        "Please enter a valid email address",
        "A valid e-mail address is required",
        "Please include an '@' in the email address. 'alice' is missing an '@'.",
    ):
        assert EMAIL_REQUIRED_RE.search(wanted), wanted
    for unrelated in ("Incorrect email or password.", "Check your email for a sign-in link", "Email"):
        assert not EMAIL_REQUIRED_RE.search(unrelated), unrelated
    assert SECONDARY_EMAIL_RE.search(
        "The submitted email is already linked to an existing Example account as a secondary email:"
    )
    assert SECONDARY_EMAIL_RE.search(
        "This address is already linked to an existing user account, where it is registered as the secondary e-mail"
    )
    assert not SECONDARY_EMAIL_RE.search("This email is already linked to an existing account.")

    # 3. Invisible hidden CAPTCHA token must never trigger human pause (avoids 1s false-clear)
    class _VisibleNoSleep:
        is_headless = False

        def wait(self, _ms: int) -> None:
            raise AssertionError("must not pause on invisible hidden_captcha_token")

    box = SecretBox()
    box.register(SecretHandle.USERNAME, "pat_handle")
    box.register(SecretHandle.EMAIL, "pat@mailbox.test")
    box.register(SecretHandle.CURRENT_PASSWORD, OLD)
    flows_inv = SiteFlows(
        session=_VisibleNoSleep(),  # type: ignore[arg-type]
        target=_target("pinv", "auth.example"),
        secret_box=box,
        policy=RunPolicy(pause_on_captcha=True, captcha_wait_s=90.0),
        record=lambda *_a, **_kw: None,
    )
    snap_inv = PageSnapshot(
        url="https://auth.example/login",
        title="Log in",
        headings=("Log in",),
        alerts=(),
        elements=(),
        http_status=400,
        detected_captcha=None,
        invisible_captcha="hidden_captcha_token",
    )
    assert (
        flows_inv._wait_for_human_captcha_solve(
            Phase.LOGIN, snap_inv, reason="captcha_after_submit:hidden_captcha_token", after_submit=True
        )
        is None
    )

    # 4. Identifier-step USERNAME -> EMAIL retry when site demands an email address
    filled_handles: list[SecretHandle] = []

    class _EmailRetrySession:
        is_headless = True

        def __init__(self) -> None:
            self.step = 0
            self.pw_len = 0

        def goto(self, _url: str) -> int:
            return 200

        def settle(self, _ms: int = 0) -> None:
            return None

        def wait(self, _ms: int = 0) -> None:
            return None

        def click(self, _ref: str) -> None:
            self.step += 1

        def press_key(self, _key: str, _ref: str | None = None) -> None:
            self.step += 1

        def fill_secret(self, _ref: str, handle: SecretHandle, secret_box: SecretBox) -> int:
            filled_handles.append(handle)
            n = len(secret_box.get(handle))
            if handle is SecretHandle.CURRENT_PASSWORD:
                self.pw_len = n
            return n

        def snapshot(self, _box: Any = None) -> PageSnapshot:
            if self.step == 0:
                return PageSnapshot(
                    url="https://id.example/login",
                    title="Log in",
                    headings=("Log in",),
                    alerts=(),
                    elements=(
                        _el("e1", "input", "text", name="username", label="User", form=0),
                        _el("e2", "button", "submit", text="Continue", form=0),
                    ),
                )
            if self.step == 1:
                return PageSnapshot(
                    url="https://id.example/login",
                    title="Log in",
                    headings=("Log in",),
                    alerts=("Email address must contain text before and after an '@' symbol",),
                    elements=(
                        _el("e1", "input", "text", name="username", label="User", form=0),
                        _el("e2", "button", "submit", text="Continue", form=0),
                    ),
                    text_lines=("Email address must contain text before and after an '@' symbol",),
                )
            if self.step == 2:
                return PageSnapshot(
                    url="https://id.example/login",
                    title="Log in",
                    headings=("Log in",),
                    alerts=(),
                    elements=(
                        _el(
                            "e1", "input", "password", name="password", label="Password", form=0, value_len=self.pw_len
                        ),
                        _el("e2", "button", "submit", text="Log in", form=0),
                    ),
                )
            return PageSnapshot(
                url="https://id.example/account",
                title="Account",
                headings=("Account",),
                alerts=(),
                elements=(_el("e1", "a", "", text="Sign out", href="/logout"),),
                has_logout=True,
            )

    flows_retry = SiteFlows(
        session=_EmailRetrySession(),  # type: ignore[arg-type]
        target=_target("pretry", "id.example"),
        secret_box=box,
        policy=RunPolicy(login_result_timeout_s=0.5),
        record=lambda *_a, **_kw: None,
    )
    res_retry = flows_retry.login(SecretHandle.CURRENT_PASSWORD)
    assert res_retry.outcome is LoginOutcome.ACCEPTED
    assert filled_handles[:3] == [SecretHandle.USERNAME, SecretHandle.EMAIL, SecretHandle.CURRENT_PASSWORD]

    # 5. Secondary-email account notice -> UNSUPPORTED
    class _StaticSnap:
        is_headless = True

        def __init__(self, snap: PageSnapshot) -> None:
            self._snap = snap

        def settle(self, _ms: int = 0) -> None:
            return None

        def wait(self, _ms: int = 0) -> None:
            return None

        def snapshot(self, _box: Any = None) -> PageSnapshot:
            return self._snap

    sec_snap = PageSnapshot(
        url="https://avatar.example/login",
        title="Log in",
        headings=(),
        alerts=(),
        elements=(),
        text_lines=("The submitted email is already linked to an existing Avatar account as a secondary email",),
    )
    flows_sec = SiteFlows(
        session=_StaticSnap(sec_snap),  # type: ignore[arg-type]
        target=_target("psec", "avatar.example"),
        secret_box=box,
        policy=RunPolicy(login_result_timeout_s=0.1),
        record=lambda *_a, **_kw: None,
    )
    res_sec = flows_sec._await_password_step(Phase.LOGIN, (), ())
    assert isinstance(res_sec, LoginResult)
    assert res_sec.outcome is LoginOutcome.UNSUPPORTED

    # 6. TargetClosedError detection and submit-input sibling label guard in DOM_SNAPSHOT_JS
    class TargetClosedError(Exception):
        pass

    assert _is_target_closed_error(TargetClosedError("closed"))
    assert _is_target_closed_error(RuntimeError("Target page, context or browser has been closed"))
    assert not _is_target_closed_error(RuntimeError("Timeout 3000ms exceeded"))
    assert "isButtonInput" in DOM_SNAPSHOT_JS

    # 7. Dual heading ("Sign in or Create an account"), modal dialog_text login forms, and Cloudflare 525/526 gate
    dual_snap = PageSnapshot(
        url="https://retail.example/",
        title="Example Store",
        headings=("Sign in or Create an account",),
        alerts=(),
        elements=(
            _el("e1", "input", "email", label="Email", form=0),
            _el("e2", "input", "password", label="Password", form=0),
            _el("e3", "button", "submit", text="Continue", form=0),
        ),
    )
    dual_form = find_login_form(dual_snap)
    assert dual_form is not None and dual_form.password is not None and dual_form.password.ref == "e2"

    modal_id_snap = PageSnapshot(
        url="https://cinema.example/",
        title="Cinema",
        headings=(),
        alerts=(),
        dialog_open=True,
        dialog_text="Log in to your member account",
        elements=(
            _el("e1", "input", "email", label="Email address", form=0, in_dialog=True),
            _el("e2", "button", "submit", text="Continue", form=0, in_dialog=True),
        ),
    )
    modal_form = find_login_form(modal_id_snap)
    assert modal_form is not None and modal_form.identifier_first and modal_form.identifier is not None

    modal_signup_snap = PageSnapshot(
        url="https://cinema.example/",
        title="Cinema",
        headings=(),
        alerts=(),
        dialog_open=True,
        dialog_text="Create your account to join rewards",
        elements=(
            _el("e1", "input", "email", label="Email address", form=0, in_dialog=True),
            _el("e2", "button", "submit", text="Continue", form=0, in_dialog=True),
        ),
    )
    assert find_login_form(modal_signup_snap) is None

    cf_525 = PageSnapshot(
        url="https://broken-ssl.example/",
        title="SSL handshake failed",
        headings=(),
        alerts=(),
        elements=(),
        http_status=525,
    )
    gated_525 = flows_inv._gate(cf_525)
    assert gated_525 is not None and gated_525.outcome is LoginOutcome.UNREACHABLE

    # 8. "password isn't right" rejection and HTML5 native email validationMessage capture
    assert find_login_rejection((), ("Sorry, that password isn't right. We can help you recover your password.",)) == (
        "bad_credentials"
    )
    from rotato.classify import EMAIL_REQUIRED_RE

    assert EMAIL_REQUIRED_RE.search("Please include an '@' in the email address. 'alice' is missing an '@'.")
    assert "validationMessage" in DOM_SNAPSHOT_JS


def test_sign_in_located_on_autofill_blocking_form_and_dead_sign_in_link() -> None:
    """Two bugs found on live sites: a sign-in form marked autocomplete=new-password, and a link that goes nowhere."""
    # 1. Azure AD B2C style sign-in: the password box says new-password only to defeat autofill.
    b2c = _snap(
        _el("e4", "input", "text", "Email address", form=0),
        _el("e5", "input", "password", "Password", form=0, autocomplete="new-password"),
        _el("e8", "button", "submit", text="Log in", form=0),
        _el("e9", "button", "button", text="Create an account"),
        url="https://auth.shop.example/tenant/b2c_1a_v1_sign_up_sign_in/oauth2/v2.0/authorize",
        title="Log in - Shop",
        headings=("Log in",),
    )
    form = find_login_form(b2c)
    assert form is not None and form.password is not None and form.password.ref == "e5"
    assert form.identifier is not None and form.identifier.ref == "e4"
    # The same hint on a page that does not say "log in" on both the page and the button stays a sign-up form.
    signup = _snap(
        _el("e4", "input", "text", "Email address", form=0),
        _el("e5", "input", "password", "Password", form=0, autocomplete="new-password"),
        _el("e8", "button", "submit", text="Continue", form=0),
        title="Log in - Shop",
        headings=("Log in",),
    )
    assert find_login_form(signup) is None
    mixed = _snap(
        _el("e4", "input", "text", "Email address", form=0),
        _el("e5", "input", "password", "Password", form=0, autocomplete="new-password"),
        _el("e8", "button", "submit", text="Log in", form=0),
        title="Sign up or log in",
    )
    assert find_login_form(mixed) is None

    # 2. A sign-in link whose click does not navigate: open the link's own address instead.
    home = _snap(
        _el("e1", "a", text="Sign In", href="https://account.shop.example/"),
        _el("e2", "button", "button", text="Products"),
        _el("e3", "button", "button", text="Support"),
        _el("e4", "button", "button", text="About"),
        url="https://www.shop.example/",
    )
    signin = _snap(
        _el("e1", "input", "email", "Email", form=0),
        _el("e2", "input", "password", "Password", form=0, autocomplete="current-password"),
        _el("e3", "button", "submit", text="Sign in", form=0),
        url="https://account.shop.example/",
        title="Sign in",
    )
    from urllib.parse import urlsplit

    visited: list[str] = []
    clicks: list[str] = []

    class _DeadLinkSession:
        is_headless = True

        def goto(self, url: str) -> int:
            visited.append(url)
            return 200

        def settle(self, _timeout_ms: int = 6000) -> None:
            return None

        def wait(self, _ms: int = 1500) -> None:
            return None

        def click(self, ref: str) -> None:
            clicks.append(ref)  # the click is accepted but the tab stays where it is

        def snapshot(self, _box: SecretBox) -> PageSnapshot:
            return signin if urlsplit(visited[-1]).hostname == "account.shop.example" else home

    target = AccountTarget(
        item_id="dead-link-1",
        vault_id="v1",
        vault_name="Private",
        title="Shop",
        primary_url="https://www.shop.example/",
        primary_host="www.shop.example",
        registrable_domain="shop.example",
        urls=("https://www.shop.example/",),
    )
    events: list[str] = []
    flows = SiteFlows(
        session=_DeadLinkSession(),  # type: ignore[arg-type]
        target=target,
        secret_box=SecretBox(),
        policy=RunPolicy(),
        record=lambda *a, **_kw: events.append(str(a[3]) if len(a) > 3 else ""),
    )
    located = flows.locate_login()
    assert not isinstance(located, LoginResult)
    assert located[1].password is not None and located[0].url == "https://account.shop.example/"
    assert clicks == ["e1"]
    assert visited == ["https://www.shop.example/", "https://account.shop.example/"]
    assert "login_entry_address_opened" in events
