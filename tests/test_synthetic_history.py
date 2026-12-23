"""Offline timing regression benchmark weighted by the 18 unresolved records.

Reason counts and the mix of changed text/notices are historical. All 18 cases run directly against
the production engine with no monkeypatching of settle/wait behavior.
"""

from dataclasses import dataclass

import pytest

from rotato import selftest
from rotato.models import AccountState
from rotato.virtual_sites import VirtualRouter, VirtualSite, _page

STALE = "login:sign_in_form_still_showing"
STEP = "login:no_password_step_after_identifier"
EMPTY = "login:no_sign_in_form_but_no_proof"
ERROR = "login:browser_error_page_after_submit"
SHORT = "login:site_shortened_the_password_field"
MISSING = "signed_in_but_not_changed:change_form_not_found"

pytestmark = pytest.mark.browser


@dataclass(frozen=True)
class Case:
    reason: str
    delay_ms: int = 0
    layout: str = "plain"
    progress: str = ""


CASES = [
    *[Case(STALE, delay, layout) for layout in ("plain", "shadow") for delay in (6000, 7500)],
    Case(STALE, 10500, "plain", "text"),
    Case(STALE, 11000, "shadow", "text"),
    Case(STALE, 10500, "signup_first", "notice"),
    Case(STALE, 11000, "signup_first", "notice"),
    Case(STALE, 11500, "signup_first", "notice_only"),
    Case(STEP, 9500, "identifier_first"),
    Case(STEP, 10000, "identifier_first", "text"),
    Case(STEP, 10500, "identifier_first", "notice"),
    Case(STEP, 11000, "identifier_first", "notice"),
    Case(EMPTY, 10500),
    Case(ERROR),
    Case(ERROR, layout="shadow"),
    Case(SHORT),
    Case(MISSING),
]


class HistoryRouter(VirtualRouter):
    """Inject the delay once. Verification still requires a fresh login."""

    def __init__(self, sites, case):
        super().__init__(sites)
        self.case = case

    def _busy_script(self):
        script = "document.body.ariaBusy='true';"
        if self.case.progress == "notice_only":
            return script + "document.querySelector('h1').setAttribute('role','status');"
        if self.case.progress:
            script += "const p=document.createElement('p');p.textContent='Loading…';"
            if self.case.progress == "notice":
                script += "p.setAttribute('role','status');"
            script += "document.body.append(p);"
        return script

    def _login(self, site, error=""):
        page = super()._login(site, error)
        if site.login_attempts or error:
            return page
        if self.case.reason == SHORT:
            return page.replace("type='password'", "type='password' oninput='this.value=this.value.slice(0,8)'")
        if self.case.reason == STEP:
            return page.replace("() => setTimeout(", "() => { " + self._busy_script() + "setTimeout(").replace(
                "}, 500));", f"document.body.ariaBusy='false'; }}, {self.case.delay_ms}); }});"
            )
        return page

    def _respond(self, site, method, path, form):
        if path == "/login" and method == "POST" and self.case.reason == ERROR:
            site.login_attempts += 1
            return 200, {}, _page("Network failure", "<p>This site can’t be reached</p>")
        response = super()._respond(site, method, path, form)
        if (
            path == "/login"
            and method == "POST"
            and site.login_attempts == 1
            and self._sessions[site.host].get("auth")
            and self.case.reason in (STALE, EMPTY)
        ):
            page = self._login(site) if self.case.reason == STALE else _page("Loading", "")
            script = (
                f"<script>{self._busy_script()}"
                f"setTimeout(() => location.replace('/account'), {self.case.delay_ms});</script>"
            )
            return 200, {}, page.replace("</body>", script + "</body>")
        if path == site.security_path and self.case.reason == MISSING:
            return 200, {}, self._shell(site, "Preferences", "<p>No settings available.</p>")
        return response


@pytest.mark.parametrize("case", CASES, ids=[f"case-{n:02}" for n in range(1, len(CASES) + 1)])
def test_history(case, monkeypatch):
    site = VirtualSite(
        "history.test",
        selftest.USERNAME,
        selftest.OLD_PASSWORD,
        layout=case.layout,
        nav_noise=100 if case.layout == "signup_first" else 0,
    )
    monkeypatch.setattr(selftest, "VirtualRouter", lambda sites: HistoryRouter(sites, case))

    rotated = case.delay_ms > 0
    if rotated:
        expected = AccountState.COMPLETED_PASSWORD_ROTATED
    elif case.reason == SHORT:
        expected = AccountState.SKIPPED_UNSUPPORTED_AUTH
    else:
        expected = AccountState.FAILED_NO_CHANGE
    scenario = selftest.Scenario("history", site, expected, case.reason, expect_changed=rotated, max_logins=2)
    run = selftest.run_scenario(scenario, planner=None)
    assert run.ok, run.problems
    if rotated:
        assert site.login_attempts == 2 and site.change_requests == 1
    else:
        assert run.reason.startswith(case.reason), run.reason
        assert site.change_requests == 0
        assert "staged_password" not in run.item


def test_slow_login_without_aria_busy_succeeds(monkeypatch):
    """F3 regression: a slow (4.5s) login redirect without aria-busy must still succeed, not exit early."""
    case = Case(STALE, 4500, "plain")

    class _QuietRouter(HistoryRouter):
        def _busy_script(self):
            return ""

    site = VirtualSite("quiet-slow.test", selftest.USERNAME, selftest.OLD_PASSWORD, layout="plain")
    monkeypatch.setattr(selftest, "VirtualRouter", lambda sites: _QuietRouter(sites, case))
    scenario = selftest.Scenario(
        "history-quiet-slow",
        site,
        AccountState.COMPLETED_PASSWORD_ROTATED,
        "slow login without aria-busy",
        expect_changed=True,
        max_logins=2,
    )
    run = selftest.run_scenario(scenario, planner=None)
    assert run.ok, run.problems
    assert site.login_attempts == 2 and site.change_requests == 1
