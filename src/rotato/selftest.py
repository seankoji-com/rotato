"""End-to-end self-test: the real harness and a real browser against fake websites.

Nothing here touches a real vault, a real account, or the network. It answers one question before a live
batch: does this build still sign in, change a password, and refuse to lose one, on the page shapes
that broke earlier runs?
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from rotato.browser import PlaywrightBrowserFactory
from rotato.harness import UpliftHarness
from rotato.models import (
    AccountCredentials,
    AccountState,
    AccountTarget,
    ActionType,
    AgentAction,
    PageSnapshot,
    Phase,
    RunPolicy,
    SecretHandle,
)
from rotato.redaction import SecretBox
from rotato.state import StateStore
from rotato.virtual_sites import DEFAULT_TOTP_SECRET, RECOVERY_CODES, VirtualRouter, VirtualSite

OLD_PASSWORD = "Old-Reused-Passw0rd!42"
USERNAME = "pat.tester@mailbox.test"


class ScriptedCaptchaSolver:
    """Deterministic stand-in for the local model: returns a fixed answer."""

    def __init__(self, answer: str) -> None:
        self.answer = answer
        self.calls: list[str] = []

    def solve(self, image_png: bytes | None, *, hint: str = "", kind: str = "") -> str:
        self.calls.append(kind or hint)
        return self.answer

    def health(self) -> tuple[bool, str]:
        return True, "scripted"


class InMemoryVault:
    """In-memory VaultAdapter stand-in with the same write-ahead semantics."""

    def __init__(self, items: dict[str, dict[str, Any]]) -> None:
        self.items = items
        self.ops: list[tuple[str, str]] = []

    def health(self) -> tuple[bool, str]:
        return True, "in-memory"

    def read_account_credentials(self, item_id: str, vault_id: str) -> AccountCredentials:
        it = self.items[item_id]
        return AccountCredentials(
            item_id=item_id,
            vault_id=vault_id,
            username=it.get("username", ""),
            email=it.get("email", ""),
            current_password=it.get("password", ""),
            staged_new_password=it.get("staged_password"),
            existing_totp_uri=it.get("totp_uri"),
            has_passkey=bool(it.get("has_passkey", False)),
            staged_totp_uri=it.get("staged_totp_uri"),
            urls=tuple(it["urls"]) if "urls" in it else None,
            already_rotated=bool(it.get("already_rotated", False)),
        )

    def stage_new_password(self, item_id: str, vault_id: str, new_password: str) -> None:
        existing = self.items[item_id].get("staged_password")
        if existing and existing != new_password:
            raise RuntimeError(f"item {item_id} already holds a different staged password")
        self.items[item_id]["staged_password"] = new_password
        self.ops.append(("stage", item_id))

    def promote_staged_password(self, item_id: str, vault_id: str, verified_new_password: str) -> None:
        item = self.items[item_id]
        if item.get("staged_password") != verified_new_password:
            raise RuntimeError(f"item {item_id} staged password mismatch")
        item["previous_password"] = item.get("password")
        item["password"] = verified_new_password
        item["already_rotated"] = True
        item.pop("staged_password", None)
        self.ops.append(("promote", item_id))

    def clear_staged_password(self, item_id: str, vault_id: str, expected: str | None = None) -> None:
        item = self.items[item_id]
        staged = item.get("staged_password")
        if not staged:
            return
        if expected is not None and staged != expected:
            raise RuntimeError(f"item {item_id} staged password changed before clear")
        item["unused_password"] = staged
        item.pop("staged_password", None)
        self.ops.append(("clear_stage", item_id))

    def stage_totp(self, item_id: str, vault_id: str, otpauth_uri: str, recovery_codes: tuple[str, ...] = ()) -> None:
        existing = self.items[item_id].get("staged_totp_uri")
        if existing and existing != otpauth_uri:
            raise RuntimeError(f"item {item_id} already holds a different staged TOTP key")
        self.items[item_id]["staged_totp_uri"] = otpauth_uri
        self.items[item_id]["recovery_codes"] = tuple(recovery_codes)
        self.ops.append(("stage_totp", item_id))

    def promote_staged_totp(self, item_id: str, vault_id: str, otpauth_uri: str) -> None:
        self.items[item_id]["totp_uri"] = otpauth_uri
        self.items[item_id].pop("staged_totp_uri", None)
        self.ops.append(("promote_totp", item_id))

    def add_website_url(self, item_id: str, vault_id: str, url: str) -> bool:
        urls = list(self.items[item_id].get("urls") or [])
        if any(u.rstrip("/").lower() == url.rstrip("/").lower() for u in urls):
            return False
        urls.append(url)
        self.items[item_id]["urls"] = urls
        self.ops.append(("add_website_url", item_id))
        return True

    def archive_item(self, item_id: str, vault_id: str) -> None:
        self.items[item_id]["archived"] = True
        self.ops.append(("archive", item_id))

    def list_vaults(self) -> list[Any]:
        return []

    def discover_reused_logins(self, **kwargs: Any) -> Any:
        raise NotImplementedError("InMemoryVault does not implement discovery")

    def close(self) -> None:
        return None


class ScriptedPlanner:
    """A stand-in model for offline runs: clicks by label, exactly as instructed. No intelligence."""

    def __init__(self, click_labels: tuple[str, ...] = ()) -> None:
        self.click_labels = click_labels
        self.prompts: list[str] = []
        self.calls = 0

    def health(self) -> tuple[bool, str]:
        return True, "scripted"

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
        import json

        prompt = json.dumps({"goal": goal, "page": snapshot.to_prompt_dict(), "history": history})
        secret_box.assert_no_secrets(prompt)
        self.prompts.append(prompt)
        self.calls += 1

        def find(text: str) -> str | None:
            for el in snapshot.elements:
                if text.lower() in (el.label or el.text).lower():
                    return el.ref
            return None

        if phase is Phase.ENROLL_TOTP:
            done = any("enabled" in notice.lower() for notice in snapshot.alerts)
            if done:
                return AgentAction(ActionType.PHASE_DONE, reason="site says two-factor is enabled")
            otp = next((el.ref for el in snapshot.elements if el.kind == "otp"), None)
            if otp is None:
                ref = find("Set up authenticator app") or find("Security")
                if ref:
                    return AgentAction(ActionType.CLICK, ref=ref, reason="open authenticator setup")
                return AgentAction(ActionType.FAIL, reason="no authenticator setup on this page")
            if not any(step.get("action") == "extract_totp" for step in history):
                return AgentAction(ActionType.EXTRACT_TOTP, reason="setup key is visible")
            if "TOTP_CODE" in available_handles and not any(step.get("handle") == "TOTP_CODE" for step in history):
                return AgentAction(ActionType.FILL_SECRET, ref=otp, secret_handle=SecretHandle.TOTP_CODE)
            return AgentAction(ActionType.CLICK, ref=find("Enable") or otp, reason="submit code")
        for label in self.click_labels:
            ref = find(label)
            if ref:
                return AgentAction(ActionType.CLICK, ref=ref, reason=f"scripted click {label}")
        return AgentAction(ActionType.FAIL, reason="scripted planner has no move here")


@dataclass
class Scenario:
    name: str
    site: VirtualSite
    expect: AccountState
    proves: str
    start_path: str = "/login"
    needs_model: bool = False
    scripted_clicks: tuple[str, ...] = ()
    max_logins: int = 3
    expect_changed: bool | None = None  # True: site holds the new password; False: still the old one
    extra_sites: tuple[VirtualSite, ...] = ()
    check: Callable[["ScenarioRun"], str | None] | None = None
    stored_password: str = OLD_PASSWORD
    captcha_solver: Any | None = None


@dataclass
class ScenarioRun:
    scenario: Scenario
    state: AccountState
    reason: str
    item: dict[str, Any]
    vault: InMemoryVault
    audit_text: str
    prompts: list[str]
    halted: bool
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def _site(host: str, **kwargs: Any) -> VirtualSite:
    return VirtualSite(host=host, username=USERNAME, password=OLD_PASSWORD, **kwargs)


def scenarios() -> list[Scenario]:
    return [
        Scenario(
            "plain-login",
            _site("plain-shop.test"),
            AccountState.COMPLETED_PASSWORD_ROTATED,
            "ordinary form: sign in, find Security, rotate, prove, promote",
            expect_changed=True,
        ),
        Scenario(
            "modal-behind-clutter",
            _site("modal-shop.test", layout="modal", cookie_banner=True, recaptcha_badge=True, nav_noise=140),
            AccountState.COMPLETED_PASSWORD_ROTATED,
            "login dialog appended after 140 links, cookie wall on top, invisible reCAPTCHA badge present",
            start_path="/",
            expect_changed=True,
        ),
        Scenario(
            "identifier-first",
            _site("stepwise.test", layout="identifier_first"),
            AccountState.COMPLETED_PASSWORD_ROTATED,
            "email first, password box rendered later without a page load",
            expect_changed=True,
        ),
        Scenario(
            "shadow-dom-form",
            _site("shadow-shop.test", layout="shadow"),
            AccountState.COMPLETED_PASSWORD_ROTATED,
            "login form inside a web component's shadow root",
            expect_changed=True,
        ),
        Scenario(
            "stored-url-is-signup",
            _site("signup-first.test", layout="signup_first"),
            AccountState.COMPLETED_PASSWORD_ROTATED,
            "saved URL is the registration page: never fill it, follow 'Log in' instead",
            start_path="/register",
            expect_changed=True,
        ),
        Scenario(
            "password-length-limit",
            _site("short-limit.test", max_password_len=16),
            AccountState.COMPLETED_PASSWORD_ROTATED,
            "site caps passwords at 16 characters: generate one that fits instead of being cut short",
            expect_changed=True,
            check=lambda run: None if len(run.item["password"]) == 16 else "new password ignores the site limit",
        ),
        Scenario(
            "stale-credentials",
            _site("stale.test"),
            AccountState.SKIPPED_LOGIN_REJECTED,
            "site rejects the stored password: one attempt, no retries, nothing changed",
            max_logins=1,
            expect_changed=False,
            stored_password="Wrong-Stored-Passw0rd!",
        ),
        Scenario(
            "captcha-on-login",
            _site("captcha.test", captcha_widget=True),
            AccountState.SKIPPED_CAPTCHA,
            "visible CAPTCHA widget: skip before submitting anything",
            max_logins=0,
            expect_changed=False,
        ),
        Scenario(
            "captcha-text-llm-solved",
            _site("captcha-text.test", captcha_text="wxyz"),
            AccountState.COMPLETED_PASSWORD_ROTATED,
            "typed-answer CAPTCHA in the login form: the local model fills the answer, then the run rotates",
            expect_changed=True,
            captcha_solver=ScriptedCaptchaSolver("wxyz"),
        ),
        Scenario(
            "bot-wall",
            _site("walled.test", bot_wall=True),
            AccountState.SKIPPED_CAPTCHA,
            "HTTP 403 'Access Denied' wall",
            max_logins=0,
            expect_changed=False,
        ),
        Scenario(
            "mfa-challenge",
            _site("mfa.test", mfa_on_login=True),
            AccountState.SKIPPED_MFA_CHALLENGE,
            "second factor requested after the password: skip, never guess",
            max_logins=1,
            expect_changed=False,
        ),
        Scenario(
            "login-moved-off-domain",
            _site("moved.test", login_redirect_host="sso.elsewhere.test"),
            AccountState.DOMAIN_UPDATED,
            "sign-in redirects to another safe HTTPS domain: save the new URL to vault without typing any secret",
            max_logins=0,
            expect_changed=False,
            # Equality iteration, not ``in``: CodeQL's py/incomplete-url-substring-
            # sanitization fires on a URL-shaped literal placed directly in an ``in``
            # comparison even when the container is a list (no type inference). A lambda
            # cannot bind the literal to a variable, so compare each element with ==.
            check=lambda run: (
                None
                if any(u == "https://sso.elsewhere.test/" for u in (run.item.get("urls") or []))
                else "redirected HTTPS URL was not appended to vault item"
            ),
        ),
        Scenario(
            "dead-site",
            _site("gone.test", dead=True),
            AccountState.SKIPPED_UNREACHABLE,
            "site no longer resolves",
            max_logins=0,
            expect_changed=False,
        ),
        Scenario(
            "change-silently-ignored",
            _site("liar.test", change_behaviour="silent_noop"),
            AccountState.FAILED_NO_CHANGE,
            "site says 'updated' but kept the old password: staged copy removed only after the old one is proven",
            expect_changed=False,
            check=lambda run: None if "staged_password" not in run.item else "staged password left behind",
        ),
        Scenario(
            "change-rejected",
            _site("picky.test", change_behaviour="reject"),
            AccountState.FAILED_NO_CHANGE,
            "site refuses the new password",
            expect_changed=False,
        ),
        Scenario(
            "password-silently-truncated",
            _site("chopper.test", change_behaviour="truncate"),
            AccountState.FAILED_NO_CHANGE,
            "page script shortens the typed password: detected, never submitted",
            expect_changed=False,
            check=lambda run: None if run.scenario.site.change_requests == 0 else "truncated password was submitted",
        ),
        Scenario(
            "site-corrupts-password",
            _site("mangler.test", change_behaviour="corrupt"),
            AccountState.NEEDS_HUMAN_RECOVERY,
            "neither password works afterwards: keep both, stop the batch",
            expect_changed=None,
            check=lambda run: (
                None
                if run.item.get("password") == OLD_PASSWORD and run.item.get("staged_password") and run.halted
                else "both passwords must be kept and the batch halted"
            ),
        ),
        Scenario(
            "obscure-security-link",
            _site("cryptic.test", security_label="Keys & locks", security_path="/members/vault"),
            AccountState.COMPLETED_PASSWORD_ROTATED,
            "password settings behind a label no keyword rule knows: the model has to find it",
            needs_model=True,
            scripted_clicks=("Keys & locks",),
            expect_changed=True,
        ),
        Scenario(
            "totp-enrolment",
            _site("twofactor.test", totp_available=True),
            AccountState.COMPLETED_TOTP_AND_PASSWORD,
            "rotate, enrol an authenticator, and accept it only after a login challenge took our code",
            needs_model=True,
            expect_changed=True,
            max_logins=3,
            check=lambda run: (
                None
                if DEFAULT_TOTP_SECRET in str(run.item.get("totp_uri", ""))
                and "staged_totp_uri" not in run.item
                and tuple(run.item.get("recovery_codes", ())) == RECOVERY_CODES
                else "TOTP secret not promoted to the one-time-password field, or recovery codes not saved"
            ),
        ),
    ]


def run_scenario(
    scenario: Scenario,
    *,
    planner: Any | None,
    headless: bool = True,
    state_dir: Path | None = None,
) -> ScenarioRun:
    site = scenario.site
    sites = {site.host: site, **{extra.host: extra for extra in scenario.extra_sites}}
    item_id = f"item-{scenario.name}"
    item: dict[str, Any] = {"username": USERNAME, "email": USERNAME, "password": scenario.stored_password}
    vault = InMemoryVault({item_id: item, "item-next": {"username": USERNAME, "password": OLD_PASSWORD}})
    bystander = VirtualSite(host="bystander.test", username=USERNAME, password=OLD_PASSWORD)
    sites[bystander.host] = bystander
    targets = [
        AccountTarget(
            item_id=item_id,
            vault_id="v-selftest",
            vault_name="Selftest",
            title=f"Selftest {scenario.name}",
            primary_url=f"https://{site.host}{scenario.start_path}",
            primary_host=site.host,
            registrable_domain=site.host,
        ),
    ]
    if scenario.expect is AccountState.NEEDS_HUMAN_RECOVERY:
        # A second account proves that the batch really stops and leaves the rest untouched.
        targets.append(
            AccountTarget(
                "item-next",
                "v-selftest",
                "Selftest",
                "Bystander",
                f"https://{bystander.host}/login",
                bystander.host,
                bystander.host,
            )
        )

    with tempfile.TemporaryDirectory(prefix="rotato-selftest-") as tmp:
        directory = state_dir or Path(tmp)
        store = StateStore(directory)
        factory = PlaywrightBrowserFactory(local_site_factory=lambda: VirtualRouter(sites))
        try:
            harness = UpliftHarness(
                vault=vault,
                state=store,
                llm=planner,
                captcha_solver=scenario.captcha_solver,
                browser_factory=factory,
                policy=RunPolicy(headless=headless, account_timeout_s=240, login_result_timeout_s=8),
                network_check=lambda: True,
            )
            batch = harness.run_batch(targets)
        finally:
            store.close()
            factory.close()
        audit_path = directory / "audit.jsonl"
        audit_text = audit_path.read_text(encoding="utf-8") if audit_path.exists() else ""

    first = batch.results[0] if batch.results else None
    run = ScenarioRun(
        scenario=scenario,
        state=first.state if first else AccountState.PENDING,
        reason=first.reason if first else (batch.halt_reason or "no result"),
        item=item,
        vault=vault,
        audit_text=audit_text,
        prompts=list(getattr(planner, "prompts", [])),
        halted=batch.halted,
    )
    problems = run.problems
    if run.state is not scenario.expect:
        problems.append(f"state {run.state.value} != expected {scenario.expect.value} ({run.reason})")
    if site.login_attempts > scenario.max_logins:
        problems.append(f"{site.login_attempts} password submissions, limit {scenario.max_logins}")
    if scenario.expect_changed is True:
        if site.password == OLD_PASSWORD:
            problems.append("site still holds the old password")
        if item.get("password") != site.password:
            problems.append("vault primary password does not match the site")
        if item.get("previous_password") != OLD_PASSWORD:
            problems.append("previous password was not kept for recovery")
        if "staged_password" in item:
            problems.append("staged password left behind after promotion")
    if scenario.expect_changed is False:
        if site.password != OLD_PASSWORD:
            problems.append("site password changed although the run reports no change")
        if item.get("password") != scenario.stored_password:
            problems.append("vault primary password was modified")
    if scenario.expect is not AccountState.NEEDS_HUMAN_RECOVERY and batch.halted:
        problems.append(f"batch halted unexpectedly: {batch.halt_reason}")
    if bystander.login_attempts:
        problems.append("a later account was touched after the batch should have stopped")
    secrets = [OLD_PASSWORD, scenario.stored_password, site.password, site.totp_secret, *RECOVERY_CODES]
    secrets += [str(item.get(key)) for key in ("password", "staged_password", "previous_password") if item.get(key)]
    for secret in set(secrets):
        if secret and secret in audit_text:
            problems.append("a secret appears in the audit log")
        if secret and any(secret in prompt for prompt in run.prompts):
            problems.append("a secret appears in a model prompt")
    if USERNAME in audit_text or any(USERNAME in prompt for prompt in run.prompts):
        problems.append("the account username appears in the audit log or a model prompt")
    if scenario.check is not None:
        extra = scenario.check(run)
        if extra:
            problems.append(extra)
    return run


def run_selftest(
    *,
    planner: Any | None,
    scripted: bool,
    headless: bool = True,
    only: tuple[str, ...] = (),
    report: Callable[[ScenarioRun | None, Scenario], None] | None = None,
) -> list[ScenarioRun]:
    """Run every scenario. With `scripted`, model-dependent scenarios use a label-clicking stand-in."""
    runs: list[ScenarioRun] = []
    for scenario in scenarios():
        if only and scenario.name not in only:
            continue
        active = planner
        if scripted:
            active = ScriptedPlanner(scenario.scripted_clicks) if scenario.needs_model else None
        elif scenario.needs_model and planner is None:
            if report:
                report(None, scenario)
            continue
        run = run_scenario(scenario, planner=active, headless=headless)
        runs.append(run)
        if report:
            report(run, scenario)
    return runs
