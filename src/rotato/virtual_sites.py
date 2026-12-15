"""In-memory fake websites for the self-test and pytest.

Each site is a tiny server that lives inside the Playwright route handler: requests never leave the
process, and anything addressed to a host that is not a fake site is aborted. The scope checks in
`browser.py` still run first, exactly as they do against the real internet.
"""

from __future__ import annotations

import html
import json
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

from rotato.totp import generate_totp

DEFAULT_TOTP_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
RECOVERY_CODES = ("A1B2-C3D4", "E5F6-G7H8", "J9K1-L2M3", "N4P5-Q6R7")


@dataclass
class VirtualSite:
    """One fake website: its account, its quirks, and counters the tests assert on."""

    host: str
    username: str
    password: str
    layout: str = "plain"  # plain | modal | identifier_first | shadow | signup_first
    cookie_banner: bool = False
    recaptcha_badge: bool = False
    captcha_widget: bool = False
    # Typed-answer CAPTCHA: expected answer text. When set, the login form renders a
    # text-input challenge and POST /login rejects submissions whose answer is wrong.
    captcha_text: str = ""
    bot_wall: bool = False
    mfa_on_login: bool = False
    login_redirect_host: str = ""
    dead: bool = False
    nav_noise: int = 0
    security_label: str = "Security"
    security_path: str = "/account/security"
    change_behaviour: str = "ok"  # ok | silent_noop | corrupt | reject | truncate
    max_password_len: int = 0
    totp_available: bool = False
    totp_secret: str = DEFAULT_TOTP_SECRET
    logout_link: bool = True
    # Observed behaviour.
    login_attempts: int = 0
    change_requests: int = 0
    totp_active: bool = False
    pages_served: list[str] = field(default_factory=list)


def _page(title: str, body: str, *, script: str = "") -> str:
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>{html.escape(title)}</title></head><body>{body}"
        + (f"<script>{script}</script>" if script else "")
        + "</body></html>"
    )


class VirtualRouter:
    """Serves the fake sites for one browser context (one visitor: fresh session state each time)."""

    def __init__(self, sites: dict[str, VirtualSite]) -> None:
        self._sites = sites
        self._sessions: dict[str, dict[str, Any]] = {}

    # -- transport -------------------------------------------------------------

    def handle(self, route: Any) -> None:
        request = route.request
        parts = urlsplit(request.url)
        site = self._sites.get(parts.hostname or "")
        if site is None:
            route.abort("blockedbyclient")  # nothing in self-test mode may reach the real network
            return
        if site.dead:
            route.abort("namenotresolved")
            return
        form = {k: v[0] for k, v in parse_qs(request.post_data or "", keep_blank_values=True).items()}
        status, headers, body = self._respond(site, request.method.upper(), parts.path or "/", form)
        site.pages_served.append(f"{request.method.upper()} {parts.path or '/'} -> {status}")
        headers.setdefault("content-type", "text/html; charset=utf-8")
        route.fulfill(status=status, headers=headers, body=body)

    @staticmethod
    def _redirect(location: str) -> tuple[int, dict[str, str], str]:
        # A client-side redirect: route-fulfilled 3xx responses are not followed reliably, and a page that
        # navigates away the moment it loads is exactly the race the snapshot code has to survive.
        target = json.dumps(location)
        return 200, {}, _page("Redirecting", "<p>Redirecting...</p>", script=f"location.replace({target});")

    # -- application -----------------------------------------------------------

    def _respond(
        self, site: VirtualSite, method: str, path: str, form: dict[str, str]
    ) -> tuple[int, dict[str, str], str]:
        session = self._sessions.setdefault(site.host, {})
        path = path.rstrip("/") or "/"
        if path == "/favicon.ico":
            return 404, {}, ""
        if site.bot_wall:
            return 403, {}, _page("Access Denied", "<h1>Access Denied</h1><p>Request blocked. Reference #18.abc</p>")

        if path == "/":
            return 200, {}, self._home(site, session)
        if path == "/register":
            return 200, {}, self._register(site)
        if path == "/login" and method == "GET":
            if site.login_redirect_host:
                return self._redirect(f"https://{site.login_redirect_host}/sso/start")
            return 200, {}, self._login(site)
        if path == "/login" and method == "POST":
            if site.captcha_text and form.get("captcha", "").strip().lower() != site.captcha_text.lower():
                return 200, {}, self._login(site, error="Wrong characters. Please try again.")
            site.login_attempts += 1
            if form.get("username") == site.username and form.get("password") == site.password:
                if site.mfa_on_login or site.totp_active:
                    session["pending_mfa"] = True
                    return self._redirect("/mfa")
                session["auth"] = True
                return self._redirect("/account")
            return 200, {}, self._login(site, error="Incorrect email or password.")
        if path == "/mfa" and method == "GET":
            if not session.get("pending_mfa"):
                return self._redirect("/login")
            return 200, {}, self._mfa()
        if path == "/mfa" and method == "POST":
            if session.get("pending_mfa") and self._code_ok(site, form.get("otp", "")):
                session["pending_mfa"] = False
                session["auth"] = True
                return self._redirect("/account")
            return 200, {}, self._mfa(error="That code is not valid.")
        if path == "/logout":
            session.clear()
            return self._redirect("/")

        if not session.get("auth"):
            return self._redirect("/login")
        if path == "/account":
            return 200, {}, self._account(site)
        if path == "/orders":
            return 200, {}, self._shell(site, "Orders", "<p>You have no orders.</p>")
        if path == site.security_path and method == "GET":
            return 200, {}, self._security(site)
        if path == site.security_path and method == "POST":
            return 200, {}, self._change(site, form)
        if path == "/account/2fa" and method == "GET" and site.totp_available:
            return 200, {}, self._totp_setup(site)
        if path == "/account/2fa" and method == "POST" and site.totp_available:
            if self._code_ok(site, form.get("otp", "")):
                site.totp_active = True
                codes = "".join(f"<li>{c}</li>" for c in RECOVERY_CODES)
                return (
                    200,
                    {},
                    self._shell(
                        site,
                        "Two-factor authentication",
                        f"<div role='status'>Two-factor authentication is now enabled.</div><ul>{codes}</ul>",
                    ),
                )
            return 200, {}, self._totp_setup(site, error="That code is not valid.")
        return 404, {}, _page("Not found", "<h1>Page not found</h1>")

    @staticmethod
    def _code_ok(site: VirtualSite, code: str) -> bool:
        now = int(time.time())
        return any(generate_totp(site.totp_secret, timestamp=now + drift) == code for drift in (-30, 0, 30))

    # -- pages -----------------------------------------------------------------

    def _chrome(self, site: VirtualSite) -> str:
        noise = "".join(f"<a href='/orders?p={i}'>Category {i}</a> " for i in range(site.nav_noise))
        extras = ""
        if site.cookie_banner:
            extras += (
                "<div id='cookie-consent' style='position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:999'>"
                "<div style='background:#fff;margin:20vh auto;width:420px;padding:20px'>"
                "<p>We use cookies to improve your experience.</p>"
                "<button id='cc-reject' onclick=\"document.getElementById('cookie-consent').remove()\">"
                "Reject all</button> "
                "<button onclick=\"document.getElementById('cookie-consent').remove()\">Accept all</button>"
                "</div></div>"
            )
        if site.recaptcha_badge:
            extras += (
                "<div class='grecaptcha-badge' style='position:fixed;bottom:14px;right:0;width:256px;height:60px'>"
                "<iframe src='https://www.google.com/recaptcha/api2/anchor?k=badge' width='256' height='60'>"
                "</iframe></div><p style='font-size:10px'>This site is protected by reCAPTCHA.</p>"
            )
        return f"<header><nav>{noise}</nav></header>{extras}"

    def _shell(self, site: VirtualSite, title: str, content: str) -> str:
        logout = "<a href='/logout'>Log out</a>" if site.logout_link else ""
        body = (
            f"{self._chrome(site)}<h1>{html.escape(title)}</h1>"
            f"<nav><a href='/account'>My account</a> <a href='/orders'>Orders</a> {logout}</nav>{content}"
        )
        return _page(f"{title} - {site.host}", body)

    def _home(self, site: VirtualSite, session: dict[str, Any]) -> str:
        if session.get("auth"):
            return self._shell(site, "Welcome back", "<p>Thanks for shopping with us.</p>")
        if site.layout == "modal":
            body = (
                f"{self._chrome(site)}<h1>{site.host}</h1>"
                "<button id='open-login' type='button'>Log in or sign up</button>"
                "<form action='/subscribe'><label>Newsletter <input type='email' name='nl' "
                "placeholder='Email for offers'></label><button>Subscribe</button></form>"
            )
            script = (
                "document.getElementById('open-login').addEventListener('click', () => {"
                " if (document.getElementById('login-modal')) return;"
                " const d = document.createElement('div');"
                " d.id = 'login-modal'; d.setAttribute('role', 'dialog'); d.setAttribute('aria-modal', 'true');"
                " d.style.cssText = 'position:fixed;top:10vh;left:30vw;width:420px;height:320px;"
                "background:#fff;border:1px solid #333;padding:20px;z-index:50';"
                " d.innerHTML = `<h2>Log in</h2><form method='post' action='/login'>"
                "<label>Email <input type='email' name='username' autocomplete='username'></label>"
                "<label>Password <input type='password' name='password' autocomplete='current-password'></label>"
                "<button type='submit'>Log in</button></form>`;"
                " document.body.appendChild(d); });"
            )
            return _page(site.host, body, script=script)
        entry = "/register" if site.layout == "signup_first" else "/login"
        label = "Join now" if site.layout == "signup_first" else "Log in"
        body = f"{self._chrome(site)}<h1>{site.host}</h1><a href='{entry}'>{label}</a>"
        return _page(site.host, body)

    def _register(self, site: VirtualSite) -> str:
        body = (
            f"{self._chrome(site)}<h1>Create your account</h1>"
            "<form method='post' action='/register'>"
            "<label>First name <input name='first'></label><label>Last name <input name='last'></label>"
            "<label>Email <input type='email' name='email'></label>"
            "<label>Password <input type='password' name='pw' autocomplete='new-password'></label>"
            "<label>Confirm password <input type='password' name='pw2' autocomplete='new-password'></label>"
            "<button type='submit'>Create account</button></form>"
            "<p>Already have an account? <a href='/login'>Log in</a></p>"
        )
        return _page("Register", body)

    def _login(self, site: VirtualSite, error: str = "") -> str:
        alert = f"<div role='alert'>{html.escape(error)}</div>" if error else ""
        captcha = (
            "<iframe title='reCAPTCHA' src='https://www.google.com/recaptcha/api2/anchor?k=widget' "
            "width='304' height='78'></iframe>"
            if site.captcha_widget
            else ""
        )
        captcha_typed = ""
        if site.captcha_text:
            captcha_typed = (
                "<div class='captcha-challenge'>"
                "<iframe title='captcha' src='https://cdn.captcha-delivery.com/img.png' "
                "width='300' height='100'></iframe>"
                f"<p>Type the characters shown: <b>{html.escape(site.captcha_text.upper())}</b></p>"
                "<label>Type the characters <input type='text' name='captcha' autocomplete='off'></label>"
                "</div>"
            )
        if site.layout == "identifier_first":
            body = (
                f"{self._chrome(site)}<h1>Sign in</h1>{alert}"
                "<form id='f' method='post' action='/login'>"
                "<div id='step1'><label>Email address <input type='email' name='username' "
                "autocomplete='username'></label><button type='button' id='next'>Continue</button></div>"
                "<div id='step2' style='display:none'><label>Password <input type='password' name='password' "
                "autocomplete='current-password'></label><button type='submit'>Sign in</button></div></form>"
            )
            script = (
                "document.getElementById('next').addEventListener('click', () => setTimeout(() => {"
                " document.getElementById('step1').style.display = 'none';"
                " document.getElementById('step2').style.display = 'block'; }, 500));"
            )
            return _page("Sign in", body, script=script)
        if site.layout == "shadow":
            body = f"{self._chrome(site)}<h1>Log in</h1>{alert}<login-box></login-box>"
            script = (
                "customElements.define('login-box', class extends HTMLElement { connectedCallback() {"
                " const root = this.attachShadow({mode: 'open'});"
                " root.innerHTML = `<form method='post' action='/login'>"
                "<label>Username <input type='text' name='username'></label>"
                "<label>Password <input type='password' name='password'></label>"
                "<button type='submit'>Log in</button></form>`; } });"
            )
            return _page("Log in", body, script=script)
        body = (
            f"{self._chrome(site)}<h1>Log in</h1>{alert}"
            "<form method='post' action='/login'>"
            "<label>Email <input type='email' name='username' autocomplete='username'></label>"
            "<label>Password <input type='password' name='password' autocomplete='current-password'></label>"
            f"{captcha}{captcha_typed}<button type='submit'>Log in</button></form>"
            "<a href='/forgot'>Forgot your password?</a>"
        )
        return _page("Log in", body)

    @staticmethod
    def _mfa(error: str = "") -> str:
        alert = f"<div role='alert'>{html.escape(error)}</div>" if error else ""
        body = (
            f"<h1>Two-factor authentication</h1>{alert}<p>Enter the 6-digit verification code from your "
            "authenticator app.</p><form method='post' action='/mfa'>"
            "<label>Verification code <input type='text' name='otp' autocomplete='one-time-code' "
            "inputmode='numeric'></label><button type='submit'>Verify</button></form>"
        )
        return _page("Verify it is you", body)

    def _account(self, site: VirtualSite) -> str:
        link = f"<a href='{site.security_path}'>{html.escape(site.security_label)}</a>"
        return self._shell(site, "My account", f"<p>Manage your details.</p><ul><li>{link}</li></ul>")

    def _security(self, site: VirtualSite, notice: str = "", error: str = "") -> str:
        limit = f" maxlength='{site.max_password_len}'" if site.max_password_len else ""
        messages = ""
        if notice:
            messages += f"<div role='status' class='success'>{html.escape(notice)}</div>"
        if error:
            messages += f"<div role='alert'>{html.escape(error)}</div>"
        totp = (
            "<h2>Two-factor authentication</h2><p>Protect your account with an authenticator app.</p>"
            "<a href='/account/2fa'>Set up authenticator app</a>"
            if site.totp_available and not site.totp_active
            else ""
        )
        script = ""
        if site.change_behaviour == "truncate":
            script = (
                "for (const el of document.querySelectorAll('input[name=new1], input[name=new2]'))"
                " el.addEventListener('input', () => { if (el.value.length > 12) el.value = el.value.slice(0, 12); });"
            )
        content = (
            f"{messages}<h2>Change password</h2>"
            f"<form method='post' action='{site.security_path}'>"
            "<label>Current password <input type='password' name='current' autocomplete='current-password'></label>"
            f"<label>New password <input type='password' name='new1' autocomplete='new-password'{limit}></label>"
            f"<label>Confirm new password <input type='password' name='new2' autocomplete='new-password'{limit}>"
            "</label><button type='submit'>Update password</button></form>"
            f"{totp}" + (f"<script>{script}</script>" if script else "")
        )
        return self._shell(site, "Security", content)

    def _change(self, site: VirtualSite, form: dict[str, str]) -> str:
        site.change_requests += 1
        if form.get("current") != site.password:
            return self._security(site, error="Your current password is incorrect.")
        new = form.get("new1", "")
        if not new or new != form.get("new2"):
            return self._security(site, error="The new passwords do not match.")
        if site.change_behaviour == "reject":
            return self._security(site, error="Password must contain an emoji. Please correct the error.")
        if site.change_behaviour == "corrupt":
            site.password = new[::-1] + "!"  # the site stores something nobody was told
        elif site.change_behaviour != "silent_noop":
            site.password = new
        return self._security(site, notice="Your password has been updated.")

    def _totp_setup(self, site: VirtualSite, error: str = "") -> str:
        alert = f"<div role='alert'>{html.escape(error)}</div>" if error else ""
        grouped = " ".join(site.totp_secret[i : i + 4] for i in range(0, len(site.totp_secret), 4))
        content = (
            f"{alert}<p>Scan the QR code with your authenticator app, or enter this setup key:</p>"
            f"<p><code>{grouped}</code></p>"
            "<form method='post' action='/account/2fa'>"
            "<label>Verification code <input type='text' name='otp' autocomplete='one-time-code'></label>"
            "<button type='submit'>Enable</button></form>"
        )
        return self._shell(site, "Authenticator app", content)
