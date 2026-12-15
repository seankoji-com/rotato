"""Playwright browser broker: scope pinning, robust DOM snapshots, guarded secret injection."""

from __future__ import annotations

import re
import threading
import time
from typing import Any, Callable, Protocol
from urllib.parse import urlparse, urlsplit

from rotato.classify import (
    BASE32_BLOCK_RE,
    DANGEROUS_CLICK_RE,
    LOGIN_TEXT_RE,
    detect_captcha,
    detect_mfa_challenge,
    element_kind,
    extract_recovery_codes,
    extract_totp_from_text,
)
from rotato.models import (
    IDENTITY_HANDLES,
    PASSWORD_HANDLES,
    PageElement,
    PageSnapshot,
    SecretHandle,
)
from rotato.redaction import SecretBox
from rotato.scope import ScopeDecision, is_navigation_allowed

__all__ = [
    "ActionFailed",
    "BrowserFactory",
    "BrowserLaunchError",
    "BrowserSession",
    "BrowserTransientError",
    "NavigationBlocked",
    "NetworkDown",
    "PlaywrightBrowserFactory",
    "PlaywrightSession",
    "SecretFillRefused",
    "SiteUnreachable",
    "detect_captcha",
    "detect_mfa_challenge",
    "extract_totp_from_text",
]

MAX_ELEMENTS = 90
REF_RE = re.compile(r"(f\d{1,2})?e\d{1,4}")
ALLOWED_KEYS = frozenset({"Enter", "Escape", "Tab", "ArrowDown", "ArrowUp", "Space"})

# The site is gone or broken: a property of the site, not of this machine.
UNREACHABLE_NET_ERRORS = (
    "ERR_NAME_NOT_RESOLVED",
    "ERR_SSL_VERSION_OR_CIPHER_MISMATCH",
    "ERR_SSL_PROTOCOL_ERROR",
    "ERR_CERT_",
    "ERR_CONNECTION_REFUSED",
    "ERR_CONNECTION_RESET",
    "ERR_CONNECTION_CLOSED",
    "ERR_CONNECTION_TIMED_OUT",
    "ERR_ADDRESS_UNREACHABLE",
    "ERR_TOO_MANY_REDIRECTS",
    "ERR_EMPTY_RESPONSE",
    "ERR_HTTP2_PROTOCOL_ERROR",
    "ERR_TIMED_OUT",
    "ERR_ABORTED",
)
# This machine has no network: every site would look dead, so stop instead of skipping them all.
LOCAL_NETWORK_ERRORS = ("ERR_INTERNET_DISCONNECTED", "ERR_NETWORK_CHANGED", "ERR_PROXY_CONNECTION_FAILED")
TRANSIENT_PAGE_ERRORS = (
    "Execution context was destroyed",
    "Cannot find context with specified id",
    "frame was detached",
    "Frame was detached",
    "navigating and changing the content",
    "Target page, context or browser has been closed",
    "Target closed",
)

PLAYWRITER_DEFAULT_CDP_URL = "ws://127.0.0.1:19988/cdp/rotato"


def redact_cdp_url(url: str) -> str:
    """Return a log-safe CDP URL with query parameters, fragments, and userinfo removed."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return "<invalid-cdp-url>"
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port}{parts.path}"


def is_local_cdp_url(url: str) -> bool:
    """True only when a CDP endpoint points at loopback (127.0.0.1 / localhost / ::1)."""
    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return False
    if parsed.scheme not in {"ws", "wss", "http", "https"}:
        return False
    host = (parsed.hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"}


def _is_turnstile_src(src: str) -> bool:
    """True when an iframe src points at Cloudflare's Turnstile challenge host.

    Parsed-hostname equality (not substring matching) so a lookalike host such as
    ``challenges.cloudflare.com.evil.test`` or the string buried in a query parameter
    cannot masquerade as a Turnstile frame.
    """
    try:
        host = (urlparse(src).hostname or "").lower()
    except ValueError:
        return False
    return host == "challenges.cloudflare.com"


class NavigationBlocked(PermissionError):
    """A top-level navigation left the account's allowed domains and was refused."""

    def __init__(self, reason: str, domain: str = "", url: str = "") -> None:
        super().__init__(reason)
        self.domain = domain
        self.url = url


class SiteUnreachable(RuntimeError):
    """The site did not answer (DNS, TLS, refused, timeout)."""


class NetworkDown(RuntimeError):
    """The local machine has no usable network."""


class BrowserTransientError(RuntimeError):
    """The page kept navigating or closing underneath us."""


class BrowserLaunchError(RuntimeError):
    """Chromium could not be started."""


class SecretFillRefused(PermissionError):
    """The harness refused to type a secret into this element."""


class ActionFailed(RuntimeError):
    """A click or fill could not be carried out on the page."""


def _is_target_closed_error(exc: BaseException) -> bool:
    if "TargetClosed" in type(exc).__name__:
        return True
    msg = str(exc).lower()
    return "target page, context or browser has been closed" in msg or "connection closed" in msg


class BrowserSession(Protocol):
    """Protocol implemented by PlaywrightSession and test fakes."""

    def goto(self, url: str) -> int | None: ...
    def snapshot(self, secret_box: SecretBox) -> PageSnapshot: ...
    def settle(self, timeout_ms: int = 6000) -> None: ...
    def click(self, ref: str) -> None: ...
    def fill_secret(self, ref: str, handle: SecretHandle, secret_box: SecretBox) -> int: ...
    def fill_text(self, ref: str, value: str) -> int: ...
    def screenshot_captcha(self) -> bytes | None: ...
    def press_key(self, key: str, ref: str | None = None) -> None: ...
    @property
    def is_headless(self) -> bool: ...
    def bring_to_front(self) -> None: ...
    def wait(self, ms: int = 1500) -> None: ...
    def close(self) -> None: ...


class BrowserFactory(Protocol):
    """Creates isolated ephemeral browser contexts pinned to one account's domains."""

    def open_session(
        self,
        *,
        pinned_domain: str,
        extra_allowed_domains: tuple[str, ...] = (),
        extra_denied_domains: tuple[str, ...] = (),
        headless: bool = True,
    ) -> BrowserSession: ...


DOM_SNAPSHOT_JS = r"""
(opts) => {
  const REF = 'data-uplift-ref';
  const prefix = opts.prefix;
  const MAX = opts.maxElements;
  const vw = window.innerWidth, vh = window.innerHeight;
  const body = document.body, html = document.documentElement;
  const order = [];
  const shadowRoots = [];
  const visit = (el) => {
    if (el.hasAttribute(REF)) el.removeAttribute(REF);
    order.push(el);
    if (el.shadowRoot) {
      shadowRoots.push(el.shadowRoot);
      for (const c of el.shadowRoot.children) visit(c);
    }
    for (const c of el.children) visit(c);
  };
  if (html) visit(html);

  const parentOf = (el) => el.parentElement || (el.parentNode && el.parentNode.host) || null;
  const opacityCache = new Map();
  const opacityZero = (n) => {
    let v = opacityCache.get(n);
    if (v === undefined) { v = parseFloat(getComputedStyle(n).opacity) === 0; opacityCache.set(n, v); }
    return v;
  };
  const topAt = (cx, cy) => {
    let top = document.elementFromPoint(cx, cy);
    while (top && top.shadowRoot) {
      const inner = top.shadowRoot.elementFromPoint(cx, cy);
      if (!inner || inner === top) break;
      top = inner;
    }
    return top;
  };
  // A transparent <input>/<select> laid over a drawn label is a normal styled control, provided a click
  // at its centre really lands on it (or its label). A honeypot field is transparent and NOT clickable.
  const clickableControl = (el, rect) => {
    if (rect.width < 30 || rect.height < 12) return false;
    const cx = rect.left + rect.width / 2, cy = rect.top + rect.height / 2;
    if (cx < 0 || cy < 0 || cx > vw || cy > vh) return true;
    const top = topAt(cx, cy);
    if (!top) return false;
    if (top === el || el.contains(top)) return true;
    const label = top.closest ? top.closest('label') : null;
    return Boolean(label && (label.contains(el) || (el.id && label.htmlFor === el.id)));
  };
  const visibleRect = (el, control) => {
    const rect = el.getBoundingClientRect();
    if (rect.width < 1 || rect.height < 1) return null;
    if (rect.right + window.scrollX < 0 || rect.bottom + window.scrollY < 0) return null;
    const st = getComputedStyle(el);
    if (st.display === 'none' || st.visibility !== 'visible') return null;
    let depth = 0;
    for (let n = el; n; n = parentOf(n), depth++) {
      if (!opacityZero(n)) continue;
      if (control && depth <= 2 && clickableControl(el, rect)) continue;
      return null;
    }
    return rect;
  };
  const within = (el, set) => {
    for (let n = el; n; n = parentOf(n)) { if (set.has(n)) return true; }
    return false;
  };
  const clip = (s, n) => (s || '').replace(/\s+/g, ' ').trim().slice(0, n);

  // Deliberately no bare "cmp": Adobe Experience Manager prefixes every component class with "cmp-".
  const CONSENT_RE = /cookie|consent|gdpr|onetrust|privacy-?(banner|notice|popup)|cc-window|cc-banner|truste|osano|didomi|usercentrics|cookiebot/i;
  const attrBlob = (n) => (n.id || '') + ' ' + (typeof n.className === 'string' ? n.className : '') + ' ' + (n.getAttribute('aria-label') || '');
  const consentSet = new Set();
  for (const n of order) {
    if (n === body || n === html || n.tagName === 'MAIN') continue;
    if (CONSENT_RE.test(attrBlob(n)) && !n.querySelector('input[type="password"]')) consentSet.add(n);
  }

  const DIALOG_SEL = 'dialog[open], [role="dialog"], [role="alertdialog"], [aria-modal="true"]';
  const dialogSet = new Set();
  let dialogTitle = '';
  const dialogTexts = [];
  for (const n of order) {
    if (!n.matches(DIALOG_SEL) || within(n, consentSet)) continue;
    const rect = visibleRect(n);
    if (!rect || rect.width < 150 || rect.height < 100) continue;
    dialogSet.add(n);
    const dt = clip(n.innerText || n.textContent || '', 600);
    if (dt) dialogTexts.push(dt);
    if (!dialogTitle) {
      const h = n.querySelector('h1, h2, h3, [role="heading"]');
      dialogTitle = clip(n.getAttribute('aria-label') || (h ? h.innerText : ''), 400);
    }
  }
  const dialogOpen = dialogSet.size > 0;
  const dialogText = dialogTexts.join(' ').slice(0, 600);

  const labelOf = (el) => {
    const aria = el.getAttribute('aria-label');
    if (aria) return aria;
    const lb = el.getAttribute('aria-labelledby');
    if (lb) {
      const root = el.getRootNode();
      const t = lb.split(/\s+/).map((id) => {
        const n = root.getElementById ? root.getElementById(id) : document.getElementById(id);
        return n ? (n.innerText || n.textContent || '') : '';
      }).join(' ').trim();
      if (t) return t;
    }
    if (el.labels && el.labels.length) {
      const t = Array.from(el.labels).map((l) => l.innerText || l.textContent || '').join(' ').trim();
      if (t) return t;
    }
    const wrap = el.closest('label');
    if (wrap && wrap.innerText) return wrap.innerText;
    const titleAttr = el.getAttribute('title') || '';
    if (titleAttr) return titleAttr;
    const tag = el.tagName.toLowerCase();
    const inputType = tag === 'input' ? (el.getAttribute('type') || '').toLowerCase() : '';
    const isButtonInput = tag === 'input' && (
      inputType === 'submit' || inputType === 'button' || inputType === 'reset' || inputType === 'image'
    );
    if ((tag === 'input' && !isButtonInput) || tag === 'select' || tag === 'textarea') {
      const prev = el.previousElementSibling;
      if (prev && !prev.matches('input, button, select, textarea')) {
        const pt = (prev.innerText || prev.textContent || '').replace(/\s+/g, ' ').trim();
        if (pt && pt.length <= 60) return pt;
      }
      const parent = el.parentElement;
      if (parent) {
        const lbl = parent.querySelector('[class*="label" i], legend, dt');
        if (lbl && lbl !== el && !lbl.contains(el)) {
          const lt = (lbl.innerText || lbl.textContent || '').replace(/\s+/g, ' ').trim();
          if (lt && lt.length <= 60) return lt;
        }
      }
    }
    return '';
  };
  const textOf = (el, tag, type) => {
    if (tag === 'input') return (type === 'submit' || type === 'button' || type === 'reset') ? (el.value || '') : '';
    if (tag === 'select' || tag === 'textarea') return '';
    const t = el.innerText || el.textContent || '';
    if (t.trim()) return t;
    const img = el.querySelector('img[alt]');
    if (img) return img.getAttribute('alt') || '';
    const svgTitle = el.querySelector('svg title');
    return svgTitle ? (svgTitle.textContent || '') : '';
  };
  const obscured = (el, rect) => {
    const cx = rect.left + rect.width / 2, cy = rect.top + rect.height / 2;
    if (cx < 0 || cy < 0 || cx > vw || cy > vh) return false;
    const top = topAt(cx, cy);
    if (!top) return false;
    for (let n = top; n; n = parentOf(n)) { if (n === el) return false; }
    return !top.contains(el);
  };
  const herePath = window.location.origin + window.location.pathname;
  const known = new Set(opts.knownPath === herePath ? (opts.known || []) : []);
  const keyOf = (d) => d.tag + '|' + d.input_type + '|' + (d.label || d.text || d.name).slice(0, 40).toLowerCase() + '|' + d.href.slice(0, 60);

  const SEL = 'a, button, input, select, textarea, summary, [role="button"], [role="link"], [role="textbox"], [role="tab"], [role="menuitem"], [role="menuitemradio"], [role="menuitemcheckbox"], [role="option"], [role="checkbox"], [role="switch"], [onclick], [aria-haspopup], [aria-expanded]';
  const AUTH_RE = /log\s?-?in|sign\s?-?in|sign\s?-?out|log\s?-?out|account|password|security|profile|settings|personal|options|tools|preferences|web\s?ui|register|sign\s?-?up|continue|next|submit|save|update|edit|change|e-?mail|two|2fa|authenticat|verify|passkey/i;
  const MENU_CLS_RE = /(?:menu|dropdown|nav|tab|popover)[_-]?item/i;
  const forms = new Map();
  const formIndex = (el) => {
    const f = el.form || el.closest('form');
    if (!f) return -1;
    if (!forms.has(f)) forms.set(f, forms.size);
    return forms.get(f);
  };
  const isClickableFallback = (el, tag) => {
    if (tag !== 'li' && tag !== 'div' && tag !== 'span') return false;
    if (el.querySelector('input, button, a, select, textarea')) return false;
    const txt = (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim();
    if (!txt || txt.length > 50) return false;
    const cls = typeof el.className === 'string' ? el.className : '';
    if (!MENU_CLS_RE.test(cls) && !AUTH_RE.test(txt)) return false;
    try { return getComputedStyle(el).cursor === 'pointer'; } catch { return false; }
  };
  const found = [];
  const passwordForms = new Set();
  order.forEach((el, domIndex) => {
    const tag = el.tagName.toLowerCase();
    const matched = el.matches(SEL);
    if (!matched && !isClickableFallback(el, tag)) return;
    if (tag === 'a' && !el.hasAttribute('href') && !el.hasAttribute('onclick') && !el.getAttribute('title')) {
      const txt = (el.innerText || el.textContent || '').trim();
      if (!txt && !el.querySelector('img[alt], svg')) return;
    }
    const type = (el.getAttribute('type') || '').toLowerCase();
    if (tag === 'input' && type === 'hidden') return;
    const rect = visibleRect(el, tag === 'input' || tag === 'select' || tag === 'textarea');
    if (!rect) return;
    const form = formIndex(el);
    if (tag === 'input' && type === 'password' && form !== -1) passwordForms.add(form);
    const isValueField = tag === 'input' || tag === 'textarea';
    found.push({
      el, domIndex, rect,
      data: {
        tag,
        role: (el.getAttribute('role') || '').toLowerCase(),
        input_type: type,
        name: clip(el.getAttribute('name') || el.id || '', 400),
        label: clip(labelOf(el), 600),
        placeholder: clip(el.getAttribute('placeholder') || '', 400),
        text: clip(textOf(el, tag, type), 600),
        href: tag === 'a' ? (el.getAttribute('href') || '').slice(0, 400) : '',
        disabled: Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true'),
        autocomplete: (el.getAttribute('autocomplete') || '').toLowerCase().slice(0, 40),
        maxlength: (isValueField && el.maxLength > 0) ? el.maxLength : 0,
        value_len: (isValueField && typeof el.value === 'string') ? el.value.length : 0,
        form,
        in_dialog: within(el, dialogSet),
        in_consent: within(el, consentSet),
        obscured: obscured(el, rect),
      },
    });
  });
  for (const item of found) {
    const d = item.data;
    let s = 0;
    if (d.in_dialog) s += 100; else if (dialogOpen) s -= 40;
    if (d.tag === 'input' || d.tag === 'textarea' || d.tag === 'select') s += d.input_type === 'password' ? 90 : 50;
    if (d.form !== -1 && passwordForms.has(d.form)) s += 30;
    if (AUTH_RE.test(d.label + ' ' + d.text + ' ' + d.name + ' ' + d.placeholder + ' ' + d.href)) s += 40;
    if (d.in_consent) s += 20;
    // Whatever appeared since the last look (a menu, a dialog without ARIA roles) is what the last
    // click produced, so it must survive truncation on a link-heavy page.
    item.key = keyOf(d);
    d.is_new = known.size > 0 && !known.has(item.key);
    if (d.is_new) s += 60;
    item.score = s;
  }
  const chosen = found.slice().sort((a, b) => (b.score - a.score) || (a.domIndex - b.domIndex)).slice(0, MAX);
  chosen.sort((a, b) => a.domIndex - b.domIndex);
  const elements = chosen.map((item, i) => {
    const ref = prefix + (i + 1);
    item.el.setAttribute(REF, ref);
    return Object.assign({ ref }, item.data);
  });

  const textList = (selector, max, limit) => {
    const out = [];
    const seen = new Set();
    for (const n of order) {
      if (out.length >= max) break;
      if (!n.matches(selector) || !visibleRect(n)) continue;
      const t = clip(n.innerText || n.textContent || '', limit + 1);
      if (!t || t.length > limit || seen.has(t)) continue;
      seen.add(t);
      out.push(t);
    }
    return out;
  };
  const headings = textList('h1, h2, h3, [role="heading"]', 12, 600);
  if (dialogTitle && !headings.includes(dialogTitle)) headings.unshift(dialogTitle);
  const notices = textList(
    '[role="alert"], [role="status"], [aria-live="assertive"], [aria-live="polite"], .error, .errors, .alert, ' +
    '.warning, .notice, .message, .success, .invalid-feedback, .form-error, .field-error, .help-block, ' +
    '[class*="error" i], [class*="alert" i], [class*="success" i], [class*="notice" i], [class*="invalid" i]',
    10, 600);
  for (const item of found) {
    if (notices.length >= 12) break;
    const el = item.el;
    if (!el.willValidate || !el.validity || el.validity.valid || el.validity.valueMissing) continue;
    const vm = clip(el.validationMessage || '', 240);
    if (vm && !notices.includes(vm)) notices.push(vm);
  }

  const iframes = order.filter((n) => n.tagName === 'IFRAME').slice(0, 30).map((f) => {
    const rect = visibleRect(f);
    let badge = false;
    for (let n = f; n; n = parentOf(n)) { if (n.classList && n.classList.contains('grecaptcha-badge')) { badge = true; break; } }
    return { src: f.getAttribute('src') || '', w: rect ? rect.width : 0, h: rect ? rect.height : 0, visible: !!rect, badge };
  });

  const LOGOUT_HREF = /log-?_?out|sign-?_?out|logoff|signoff/i;
  const LOGOUT_TEXT = /^(log\s?-?out|sign\s?-?out|log off|sign off)$/i;
  let logoutVisible = false, logoutHidden = false;
  for (const n of order) {
    const t = n.tagName;
    let hit = false;
    if (t === 'A') {
      const txt = (n.textContent || '').trim();
      hit = LOGOUT_HREF.test(n.getAttribute('href') || '') || (txt.length <= 30 && LOGOUT_TEXT.test(txt));
    } else if (t === 'BUTTON') {
      const txt = (n.textContent || '').trim();
      hit = txt.length <= 30 && LOGOUT_TEXT.test(txt);
    } else if (t === 'FORM') {
      hit = LOGOUT_HREF.test(n.getAttribute('action') || '');
    }
    if (!hit) continue;
    if (visibleRect(n)) logoutVisible = true; else logoutHidden = true;
  }

  const otpSources = [];
  for (const n of order) {
    if (otpSources.length >= 8) break;
    for (const attr of ['href', 'data-otpauth', 'data-url', 'data-uri', 'data-qr', 'data-value', 'data-secret', 'title']) {
      const v = n.getAttribute(attr);
      if (v && /^otpauth:/i.test(v)) otpSources.push(v);
    }
    if ((n.tagName === 'INPUT' || n.tagName === 'TEXTAREA') && (n.readOnly || n.disabled) && typeof n.value === 'string') {
      const v = n.value.trim();
      if (/^otpauth:/i.test(v) || /^[A-Za-z2-7][A-Za-z2-7 \-]{15,80}$/.test(v)) otpSources.push(v);
    }
  }

  const hasEmptyHiddenCaptcha = order.some(
    (n) => n.tagName === 'INPUT' && (n.getAttribute('type') || '').toLowerCase() === 'hidden' &&
           /^(?:captcha|cf-turnstile-response|h-captcha-response|g-recaptcha-response)$/i.test(n.getAttribute('name') || '') &&
           !(n.value || '').trim()
  );

  const pageBusy = (
    document.documentElement?.getAttribute('aria-busy') === 'true' ||
    body?.getAttribute('aria-busy') === 'true' ||
    order.some((n) => n.getAttribute && n.getAttribute('aria-busy') === 'true' && !!visibleRect(n))
  );

  let bodyText = body ? (body.innerText || '') : '';
  for (const sr of shadowRoots) {
    for (const c of sr.children) { if (c.innerText) bodyText += '\n' + c.innerText; }
  }
  return {
    url: window.location.href,
    title: document.title || '',
    readyState: document.readyState,
    headings, notices, elements, iframes, otpSources,
    dialogOpen, dialogText, logoutVisible, logoutHidden, hasEmptyHiddenCaptcha, pageBusy,
    bodyText: bodyText.slice(0, 30000),
    elementCount: found.length,
    keys: found.slice(0, 800).map((item) => item.key),
    path: herePath,
  };
}
"""  # noqa: E501 - long selector lists read better unwrapped


class PlaywrightSession:
    """One isolated ephemeral browser context with route-level scope enforcement."""

    def __init__(
        self,
        *,
        browser: Any,
        pinned_domain: str,
        extra_allowed_domains: tuple[str, ...] = (),
        extra_denied_domains: tuple[str, ...] = (),
        local_site_handler: Any | None = None,
        is_headless: bool = True,
        shared_context: Any | None = None,
    ) -> None:
        self._pinned_domain = pinned_domain
        self._extra_allowed = tuple(extra_allowed_domains)
        self._extra_denied = tuple(extra_denied_domains)
        self._local = local_site_handler
        self._is_cdp_tab = shared_context is not None
        self._owns_context = shared_context is None
        self._is_headless = False if self._is_cdp_tab else is_headless
        self._blocked: list[ScopeDecision] = []
        self._blocked_urls: list[str] = []
        self._dialog_messages: list[str] = []
        self._last_status: int | None = None
        self._secrets_filled: bool = False
        self._frames: dict[str, Any] = {}
        # Elements present when a page (origin + path) was first seen. Anything absent from this
        # baseline appeared later, as the result of something the harness did.
        self._baseline: tuple[str, list[str]] = ("", [])
        self._pages: list[Any] = []
        if shared_context is not None:
            # Playwriter / real Chrome CDP mode: open one dedicated tab in the user's existing Chrome
            # and scope route guards strictly to this tab (and its popups) without touching other tabs.
            self._context = shared_context
            self._page = self._context.new_page()
            self._page.route("**/*", self._route_guard)
            self._page.on("popup", self._on_page)
            self._attach(self._page)
        else:
            self._context = browser.new_context(
                locale="en-AU",
                timezone_id="Australia/Sydney",
                viewport={"width": 1366, "height": 900},
                accept_downloads=False,
            )
            self._context.route("**/*", self._route_guard)
            self._context.on("page", self._on_page)
            self._page = self._context.new_page()

    # -- scope -----------------------------------------------------------------

    def _decide(self, url: str, *, require_https: bool = False) -> ScopeDecision:
        return is_navigation_allowed(
            url,
            pinned_domain=self._pinned_domain,
            extra_denied_domains=self._extra_denied,
            extra_allowed_domains=self._extra_allowed,
            require_https=require_https,
        )

    def _route_guard(self, route: Any) -> None:
        try:
            req = route.request
            method = str(getattr(req, "method", "GET") or "GET").upper()
            is_write = method not in {"GET", "HEAD", "OPTIONS"}
            secrets_filled = bool(getattr(self, "_secrets_filled", False))
            if req.is_navigation_request():
                is_main = req.frame.parent_frame is None
                is_subframe_write = (not is_main) and is_write
                if is_main or is_subframe_write:
                    # Once secrets have been filled in this session, refuse any plaintext HTTP downgrade (GET or POST).
                    decision = self._decide(req.url, require_https=secrets_filled)
                    if not decision.allowed:
                        self._blocked.append(decision)
                        if hasattr(self, "_blocked_urls"):
                            self._blocked_urls.append(str(req.url or ""))
                        route.abort("blockedbyclient")
                        return
            elif secrets_filled and is_write:
                # Never allow plaintext HTTP credential POST/PUT/PATCH requests after filling secrets.
                url = str(getattr(req, "url", "") or "")
                if url.lower().startswith("http://"):
                    decision = self._decide(url, require_https=True)
                    self._blocked.append(decision)
                    if hasattr(self, "_blocked_urls"):
                        self._blocked_urls.append(url)
                    route.abort("blockedbyclient")
                    return
            if self._local is not None:
                # Self-test sites are served from memory; nothing in this mode may reach the network.
                self._local.handle(route)
                return
            route.continue_()
        except Exception:  # noqa: BLE001 - a route already handled or a closed page must never kill the run
            return

    def _check_committed_url(self) -> ScopeDecision | None:
        """Revalidate the committed top-level page URL (catches server-side 302 redirects past route handlers)."""
        url = getattr(self._page, "url", "") or ""
        if url.startswith(("http://", "https://")):
            decision = self._decide(url)
            if not decision.allowed:
                self._blocked.append(decision)
                self._blocked_urls.append(url)
                return decision
        return None

    def _on_page(self, page: Any) -> None:
        self._pages.append(page)
        if getattr(self, "_is_cdp_tab", False):
            try:
                page.route("**/*", self._route_guard)
            except Exception:  # noqa: BLE001
                pass
        self._attach(page)

    def _attach(self, page: Any) -> None:
        page.set_default_timeout(10_000)
        page.set_default_navigation_timeout(15_000)
        page.on("dialog", self._on_dialog)
        page.on("response", self._on_response)

    def _on_dialog(self, dialog: Any) -> None:
        try:
            message = str(dialog.message)[:200]
            self._dialog_messages.append(message)
            if dialog.type == "prompt":
                dialog.dismiss()
            elif dialog.type == "confirm" and DANGEROUS_CLICK_RE.search(message):
                dialog.dismiss()
            else:
                dialog.accept()  # benign confirm("Save password?") must not be auto-cancelled
        except Exception:  # noqa: BLE001
            return

    def _on_response(self, response: Any) -> None:
        try:
            req = response.request
            if req.is_navigation_request() and req.frame.parent_frame is None:
                self._last_status = int(response.status)
        except Exception:  # noqa: BLE001
            return

    def _sync_active_page(self) -> None:
        """Follow a pop-up or new tab when it stays inside the account's domains."""
        live = [p for p in self._pages if not p.is_closed()]
        self._pages = live
        for page in reversed(live):
            if page is self._page:
                break
            try:
                page.wait_for_load_state("domcontentloaded", timeout=4_000)
            except Exception:  # noqa: BLE001
                pass
            url = page.url or ""
            if url in {"", "about:blank"}:
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and not page.is_closed():
                    url = page.url or ""
                    if url not in {"", "about:blank"}:
                        break
                    try:
                        page.wait_for_timeout(150)
                    except Exception:  # noqa: BLE001
                        break
            if url.startswith("http") and self._decide(url).allowed:
                self._page = page
                break
            try:
                page.close()
            except Exception:  # noqa: BLE001
                pass
        if self._page.is_closed():
            remaining = [p for p in self._pages if not p.is_closed()]
            chosen = None
            for p in reversed(remaining):
                url = p.url or ""
                if url in {"", "about:blank"} or (
                    url.startswith(("http://", "https://")) and self._decide(url).allowed
                ):
                    chosen = p
                    break
                try:
                    p.close()
                except Exception:  # noqa: BLE001
                    pass
            if chosen is None:
                raise BrowserTransientError("all_pages_closed")
            self._page = chosen

    # -- navigation ------------------------------------------------------------

    def goto(self, url: str) -> int | None:
        decision = self._decide(url)
        if not decision.allowed:
            raise NavigationBlocked(decision.reason, decision.registrable_domain, url)
        self._blocked.clear()
        self._blocked_urls.clear()
        self._last_status = None
        try:
            response = self._page.goto(url, wait_until="domcontentloaded", timeout=15_000)
        except Exception as exc:  # noqa: BLE001 - classified below
            message = str(exc)
            if self._blocked:
                last = self._blocked[-1]
                last_url = self._blocked_urls[-1] if self._blocked_urls else ""
                raise NavigationBlocked(
                    f"redirected_off_domain:{last.registrable_domain}", last.registrable_domain, last_url
                ) from None
            for code in LOCAL_NETWORK_ERRORS:
                if code in message:
                    raise NetworkDown(code) from None
            for code in UNREACHABLE_NET_ERRORS:
                if code in message:
                    raise SiteUnreachable(code) from None
            if "Timeout" in message:
                raise SiteUnreachable("navigation_timeout") from None
            if "chrome-error://" in message:
                raise SiteUnreachable("navigation_failed") from None
            if "interrupted by another navigation" in message or "NS_BINDING_ABORTED" in message:
                # The site redirected itself while loading (client-side router). The page is there; use it.
                try:
                    self._page.wait_for_load_state("domcontentloaded", timeout=8_000)
                except Exception:  # noqa: BLE001
                    pass
                off = self._check_committed_url()
                if off is not None:
                    last_url = self._blocked_urls[-1] if self._blocked_urls else ""
                    raise NavigationBlocked(
                        f"redirected_off_domain:{off.registrable_domain}", off.registrable_domain, last_url
                    ) from None
                return self._last_status
            raise SiteUnreachable(f"navigation_error:{type(exc).__name__}") from None
        if response is not None:
            self._last_status = int(response.status)
        off = self._check_committed_url()
        if off is not None:
            last_url = self._blocked_urls[-1] if self._blocked_urls else ""
            raise NavigationBlocked(f"redirected_off_domain:{off.registrable_domain}", off.registrable_domain, last_url)
        return self._last_status

    def settle(self, timeout_ms: int = 6000) -> None:
        """Wait until the page stops navigating and its DOM size stops changing."""
        deadline = time.monotonic() + timeout_ms / 1000
        try:
            self._page.wait_for_load_state("domcontentloaded", timeout=min(timeout_ms, 5_000))
        except Exception:  # noqa: BLE001
            pass
        previous: Any = None
        stable = 0
        while time.monotonic() < deadline:
            try:
                current = self._page.evaluate(
                    "() => {"
                    "  let busy = document.documentElement?.getAttribute('aria-busy') === 'true'"
                    "    || document.body?.getAttribute('aria-busy') === 'true';"
                    "  if (!busy) {"
                    "    for (const el of document.querySelectorAll('[aria-busy=\"true\"]')) {"
                    "      const s = getComputedStyle(el);"
                    "      if (s.display === 'none' || s.visibility === 'hidden') continue;"
                    "      const r = el.getBoundingClientRect();"
                    "      if (r.width > 0 && r.height > 0) { busy = true; break; }"
                    "    }"
                    "  }"
                    "  return [location.href, document.querySelectorAll('*').length, document.readyState, busy];"
                    "}"
                )
            except Exception:  # noqa: BLE001 - mid-navigation
                current = None
            if current is not None and current == previous and current[2] != "loading" and not current[3]:
                stable += 1
                if stable >= 2:
                    return
            else:
                stable = 0
            previous = current
            try:
                self._page.wait_for_timeout(150)
            except Exception:  # noqa: BLE001
                return

    # -- perception ------------------------------------------------------------

    def snapshot(self, secret_box: SecretBox) -> PageSnapshot:
        last_exc: Exception | None = None
        for _attempt in range(4):
            try:
                self._sync_active_page()
                return self._build_snapshot(self._collect_raw(), secret_box)
            except BrowserTransientError:
                raise
            except Exception as exc:  # noqa: BLE001 - retried when it is a navigation race
                if not any(marker in str(exc) for marker in TRANSIENT_PAGE_ERRORS):
                    raise
                last_exc = exc
                try:
                    self._page.wait_for_load_state("domcontentloaded", timeout=4_000)
                    self._page.wait_for_timeout(250)
                except Exception:  # noqa: BLE001
                    pass
        raise BrowserTransientError(f"page_kept_navigating:{type(last_exc).__name__}")

    def _collect_raw(self) -> dict[str, Any]:
        page = self._page
        self._frames = {"": page.main_frame}
        raw = page.evaluate(
            DOM_SNAPSHOT_JS,
            {
                "prefix": "e",
                "maxElements": MAX_ELEMENTS,
                "knownPath": self._baseline[0],
                "known": self._baseline[1],
            },
        )
        if str(raw.get("path", "")) != self._baseline[0]:
            self._baseline = (str(raw.get("path", "")), [str(k) for k in raw.get("keys") or []])
        extra_frames = 0
        for idx, frame in enumerate(page.frames):
            if frame is page.main_frame or extra_frames >= 3:
                continue
            try:
                url = frame.url or ""
                if not url.startswith("http") or not self._decide(url).allowed:
                    continue  # never read or type into a third-party frame
                box = frame.frame_element().bounding_box()
                if not box or box["width"] < 150 or box["height"] < 60:
                    continue
                prefix = f"f{idx}"
                child = frame.evaluate(DOM_SNAPSHOT_JS, {"prefix": f"{prefix}e", "maxElements": 30})
            except Exception:  # noqa: BLE001 - a frame that vanished is just not part of the page
                continue
            extra_frames += 1
            self._frames[prefix] = frame
            for el in child.get("elements") or []:
                el["frame"] = prefix
                if el.get("form", -1) != -1:
                    el["form"] = int(el["form"]) + 1000 * idx
                raw["elements"].append(el)
            raw["bodyText"] = str(raw.get("bodyText", "")) + "\n" + str(child.get("bodyText", ""))
            raw["notices"] = list(raw.get("notices") or []) + list(child.get("notices") or [])
            raw["otpSources"] = list(raw.get("otpSources") or []) + list(child.get("otpSources") or [])
            raw["logoutVisible"] = bool(raw.get("logoutVisible")) or bool(child.get("logoutVisible"))
            raw["pageBusy"] = bool(raw.get("pageBusy")) or bool(child.get("pageBusy"))
        return raw

    def _build_snapshot(self, raw: dict[str, Any], secret_box: SecretBox) -> PageSnapshot:
        # TOTP setup keys and recovery codes appear in page text. Find them first and register them as
        # sensitive, so the very snapshot that reveals them is already scrubbed before any model sees it.
        body_text = str(raw.get("bodyText", ""))
        otp_sources = [str(s) for s in raw.get("otpSources") or []]
        totp_uri, totp_secret = extract_totp_from_text(body_text, otp_sources)
        recovery_codes = extract_recovery_codes(body_text)
        if totp_uri:
            secret_box.add_sensitive(totp_uri)
            param = re.search(r"[?&]secret=([A-Za-z2-7]+)", totp_uri)
            if param:
                secret_box.add_sensitive(param.group(1))
        known_secret = totp_secret or ""
        for match in BASE32_BLOCK_RE.finditer(body_text):
            shown = match.group(0).strip()
            if known_secret and re.sub(r"[\s\-]+", "", shown).upper() == known_secret:
                secret_box.add_sensitive(shown)
        if totp_secret:
            secret_box.add_sensitive(totp_secret)
        for source in otp_sources:
            secret_box.add_sensitive(source)
        for code in recovery_codes:
            secret_box.add_sensitive(code)

        scrub = secret_box.scrub_text
        raw_url = str(raw.get("url", ""))
        url = scrub(raw_url)
        title = scrub(str(raw.get("title", "")))[:140]
        headings = tuple(scrub(str(h))[:140] for h in raw.get("headings") or [])
        notices = [scrub(str(a))[:300] for a in raw.get("notices") or []]
        notices.extend(scrub(f"dialog: {message}")[:300] for message in self._dialog_messages[-3:])
        self._dialog_messages.clear()
        dialog_text = scrub(str(raw.get("dialogText", "")))[:400]

        elements: list[PageElement] = []
        for item in (raw.get("elements") or [])[: MAX_ELEMENTS + 90]:
            elements.append(
                PageElement(
                    ref=str(item.get("ref", "")),
                    tag=str(item.get("tag", "")),
                    role=str(item.get("role", "")),
                    input_type=str(item.get("input_type", "")),
                    name=scrub(str(item.get("name", "")))[:80],
                    label=scrub(str(item.get("label", "")))[:120],
                    placeholder=scrub(str(item.get("placeholder", "")))[:80],
                    text=scrub(str(item.get("text", "")))[:120],
                    href=scrub(str(item.get("href", "")))[:200],
                    disabled=bool(item.get("disabled", False)),
                    kind=element_kind(item),
                    form=int(item.get("form", -1)),
                    in_dialog=bool(item.get("in_dialog", False)),
                    in_consent=bool(item.get("in_consent", False)),
                    obscured=bool(item.get("obscured", False)),
                    autocomplete=str(item.get("autocomplete", "")),
                    maxlength=int(item.get("maxlength", 0) or 0),
                    value_len=int(item.get("value_len", 0) or 0),
                    is_new=bool(item.get("is_new", False)),
                    frame=str(item.get("frame", "")),
                )
            )

        lines: list[str] = []
        for line in body_text.splitlines():
            cleaned = " ".join(scrub(line).split())[:240]
            if cleaned and (not lines or lines[-1] != cleaned):
                lines.append(cleaned)
            if len(lines) >= 500:
                break

        error_page: str | None = None
        lowered_head = body_text[:600].lower()
        if (
            url.startswith("chrome-error://")
            or "this site can’t be reached" in lowered_head
            or ("this site can't be reached" in lowered_head)
        ):
            error_page = "chrome_error_page"
        blocked: str | None = None
        blocked_url: str | None = None
        if raw_url.startswith(("http://", "https://")):
            url_decision = self._decide(raw_url)
            if not url_decision.allowed:
                blocked = url_decision.registrable_domain or url_decision.host or "off_domain"
                blocked_url = raw_url
                self._blocked.append(url_decision)
                if hasattr(self, "_blocked_urls"):
                    self._blocked_urls.append(raw_url)
        if blocked is None and self._blocked and error_page:
            blocked = self._blocked[-1].registrable_domain
            blocked_urls = getattr(self, "_blocked_urls", None)
            blocked_url = blocked_urls[-1] if blocked_urls else None

        captcha = detect_captcha(
            url,
            title,
            "\n".join(lines[:60]),
            raw.get("iframes") or [],
            element_count=int(raw.get("elementCount", len(elements)) or 0),
        )
        invisible_captcha: str | None = None
        if raw.get("hasEmptyHiddenCaptcha"):
            invisible_captcha = "hidden_captcha_token"
        elif any(isinstance(f, dict) and _is_turnstile_src(str(f.get("src", ""))) for f in (raw.get("iframes") or [])):
            invisible_captcha = "invisible_turnstile"
        element_tuple = () if blocked else tuple(elements)
        scrubbed_lines = tuple(lines)
        mfa = detect_mfa_challenge(url, title, headings, tuple(notices), element_tuple, scrubbed_lines)

        login_entry_visible = any(
            el.kind in {"link", "button"} and len(el.descriptor) <= 40 and LOGIN_TEXT_RE.search(el.descriptor)
            for el in element_tuple
        )
        has_logout = bool(raw.get("logoutVisible")) or (bool(raw.get("logoutHidden")) and not login_entry_visible)

        return PageSnapshot(
            url=url,
            title=title,
            headings=headings,
            alerts=tuple(dict.fromkeys(notices))[:12],
            elements=element_tuple,
            detected_captcha=captcha,
            detected_mfa_challenge=mfa,
            detected_error_page=error_page,
            detected_totp_uri=totp_uri,
            detected_totp_secret=totp_secret,
            detected_recovery_codes=recovery_codes,
            text_lines=scrubbed_lines,
            has_logout=has_logout,
            dialog_open=bool(raw.get("dialogOpen", False)),
            dialog_text=dialog_text,
            blocked_navigation=blocked,
            blocked_navigation_url=blocked_url,
            http_status=self._last_status,
            invisible_captcha=invisible_captcha,
            page_busy=bool(raw.get("pageBusy", False)),
        )

    # -- actions ---------------------------------------------------------------

    def _locator(self, ref: str) -> Any:
        match = REF_RE.fullmatch(ref or "")
        if not match:
            raise ActionFailed(f"invalid_ref:{ref!r}")
        frame = self._frames.get(match.group(1) or "")
        if frame is None:
            raise ActionFailed(f"stale_ref:{ref}")
        locator = frame.locator(f'[data-uplift-ref="{ref}"]').first
        try:
            if locator.count() == 0:
                raise ActionFailed(f"stale_ref:{ref}")
        except ActionFailed:
            raise
        except Exception as exc:  # noqa: BLE001
            if _is_target_closed_error(exc):
                raise BrowserTransientError(f"browser_target_closed:{type(exc).__name__}") from None
            raise ActionFailed(f"stale_ref:{ref}") from exc
        return locator

    def _frame_url_for(self, ref: str) -> str:
        match = REF_RE.fullmatch(ref or "")
        frame = self._frames.get((match.group(1) or "") if match else "")
        return str(getattr(frame, "url", "") or "")

    def _after_action(self) -> None:
        try:
            self._page.wait_for_load_state("domcontentloaded", timeout=3_000)
            self._page.wait_for_timeout(250)
        except Exception:  # noqa: BLE001
            return

    def _check_submit_destination(self, locator: Any, *, include_default_submit: bool = False) -> None:
        """Refuse submitting filled secrets to an insecure HTTP or off-domain formaction/action target."""
        if not getattr(self, "_secrets_filled", False):
            return
        try:
            if include_default_submit:
                action_url = locator.evaluate(
                    """el => {
                      const resolveAttr = (node, attr) => {
                        const raw = node && node.getAttribute ? node.getAttribute(attr) : null;
                        if (!raw) return '';
                        const t = raw.trim();
                        if (!t || t.startsWith('#') || /^javascript:/i.test(t)) return '';
                        try { return new URL(t, node.ownerDocument.baseURI).href; } catch { return t; }
                      };
                      const f = el.form || (el.closest && el.closest('form'));
                      if (!f) return '';
                      const defBtn = f.querySelector(
                        'button:not([type]):not([disabled]), button[type="submit"]:not([disabled]), ' +
                        'input[type="submit"]:not([disabled])'
                      );
                      return resolveAttr(defBtn, 'formaction') || resolveAttr(f, 'action');
                    }""",
                    timeout=2_000,
                )
            else:
                action_url = locator.evaluate(
                    """el => {
                      const resolveAttr = (node, attr) => {
                        const raw = node && node.getAttribute ? node.getAttribute(attr) : null;
                        if (!raw) return '';
                        const t = raw.trim();
                        if (!t || t.startsWith('#') || /^javascript:/i.test(t)) return '';
                        try { return new URL(t, node.ownerDocument.baseURI).href; } catch { return t; }
                      };
                      const f = el.form || (el.closest && el.closest('form'));
                      return resolveAttr(el, 'formaction') || resolveAttr(f, 'action');
                    }""",
                    timeout=2_000,
                )
        except Exception as exc:  # noqa: BLE001 - fail closed when submit destination cannot be verified
            raise SecretFillRefused(f"submit_destination_unverifiable:{type(exc).__name__}") from None
        dest = str(action_url or "").strip()
        if dest:
            decision = self._decide(dest, require_https=True)
            if not decision.allowed:
                raise SecretFillRefused(f"insecure_or_disallowed_submit_action:{decision.reason}")

    def click(self, ref: str) -> None:
        off = self._check_committed_url()
        if off is not None:
            raise NavigationBlocked(
                f"redirected_off_domain:{off.registrable_domain}",
                off.registrable_domain,
                str(getattr(self._page, "url", "") or ""),
            )
        locator = self._locator(ref)
        self._check_submit_destination(locator, include_default_submit=False)
        try:
            locator.scroll_into_view_if_needed(timeout=2_000)
        except Exception:  # noqa: BLE001
            pass
        try:
            locator.click(timeout=3_000)
        except Exception as first:  # noqa: BLE001
            if _is_target_closed_error(first):
                raise BrowserTransientError(f"browser_target_closed:{type(first).__name__}") from None
            if "Timeout" not in str(first):
                raise ActionFailed(f"click_failed:{type(first).__name__}") from None
            # Resolved but covered (cookie wall, sticky header, animation): click the element itself.
            try:
                locator.dispatch_event("click", timeout=2_000)
            except Exception as second:  # noqa: BLE001
                if _is_target_closed_error(second):
                    raise BrowserTransientError(f"browser_target_closed:{type(second).__name__}") from None
                raise ActionFailed(f"click_blocked:{type(second).__name__}") from None
        self._after_action()

    def fill_secret(self, ref: str, handle: SecretHandle, secret_box: SecretBox) -> int:
        """Type a secret into an element the harness judges safe for it; return the resulting length."""
        if self._check_committed_url() is not None:
            raise SecretFillRefused("page_outside_account_domains")
        page_url = str(getattr(self._page, "url", "") or "")
        page_decision = self._decide(page_url, require_https=True)
        if not page_decision.allowed:
            raise SecretFillRefused(f"insecure_or_disallowed_page:{page_decision.reason}")
        frame_url = self._frame_url_for(ref)
        frame_decision = self._decide(frame_url, require_https=True)
        if not frame_decision.allowed:
            raise SecretFillRefused(f"insecure_or_disallowed_frame:{frame_decision.reason}")
        locator = self._locator(ref)
        try:
            meta = locator.evaluate(
                """el => {
                  let formAction = '';
                  const f = el.form;
                  if (f && f.getAttribute) {
                    const raw = f.getAttribute('action');
                    if (raw) {
                      const t = raw.trim();
                      if (t && !t.startsWith('#') && !/^javascript:/i.test(t)) {
                        try { formAction = new URL(t, f.ownerDocument.baseURI).href; } catch { formAction = t; }
                      }
                    }
                  }
                  return {
                    tag: el.tagName.toLowerCase(),
                    type: (el.getAttribute('type') || 'text').toLowerCase(),
                    formAction,
                  };
                }""",
                timeout=3_000,
            )
        except Exception as exc:  # noqa: BLE001
            raise ActionFailed(f"element_gone:{type(exc).__name__}") from None
        form_action = str(meta.get("formAction", "") or "").strip()
        if form_action:
            action_decision = self._decide(form_action, require_https=True)
            if not action_decision.allowed:
                raise SecretFillRefused(f"insecure_or_disallowed_form_action:{action_decision.reason}")
        tag, typ = str(meta.get("tag", "")), str(meta.get("type", ""))
        if tag != "input":
            raise SecretFillRefused(f"not_an_input:{tag}")
        if handle in PASSWORD_HANDLES and typ != "password":
            raise SecretFillRefused(f"password_into_{typ}_field")
        if handle in IDENTITY_HANDLES and typ not in {"text", "email", "tel"}:
            raise SecretFillRefused(f"identity_into_{typ}_field")
        if handle == SecretHandle.TOTP_CODE and typ not in {"text", "tel", "number", "password"}:
            raise SecretFillRefused(f"code_into_{typ}_field")
        value = secret_box.get(handle)
        self._secrets_filled = True
        try:
            if getattr(self, "_is_cdp_tab", False):
                try:
                    locator.click(timeout=2_000)
                except Exception:  # noqa: BLE001
                    pass
            locator.fill(value, timeout=5_000)
            filled_len = int(locator.evaluate("el => el.value.length", timeout=3_000))
            try:
                locator.evaluate("el => el.dispatchEvent(new Event('blur', {bubbles: true}))", timeout=1_000)
            except Exception:  # noqa: BLE001 - best-effort validation trigger
                pass
            return filled_len
        except Exception as exc:  # noqa: BLE001 - Playwright call logs can echo the value; never re-raise them
            if _is_target_closed_error(exc):
                raise BrowserTransientError(f"browser_target_closed:{type(exc).__name__}") from None
            raise ActionFailed(f"fill_failed:{type(exc).__name__}") from None

    def fill_text(self, ref: str, value: str) -> int:
        """Type non-secret text (e.g. a CAPTCHA answer) under the same domain and HTTPS guards as fill_secret."""
        if self._check_committed_url() is not None:
            raise SecretFillRefused("page_outside_account_domains")
        page_url = str(getattr(self._page, "url", "") or "")
        page_decision = self._decide(page_url, require_https=True)
        if not page_decision.allowed:
            raise SecretFillRefused(f"insecure_or_disallowed_page:{page_decision.reason}")
        frame_url = self._frame_url_for(ref)
        frame_decision = self._decide(frame_url, require_https=True)
        if not frame_decision.allowed:
            raise SecretFillRefused(f"insecure_or_disallowed_frame:{frame_decision.reason}")
        locator = self._locator(ref)
        try:
            meta = locator.evaluate(
                """el => {
                  let formAction = '';
                  const f = el.form;
                  if (f && f.getAttribute) {
                    const raw = f.getAttribute('action');
                    if (raw) {
                      const t = raw.trim();
                      if (t && !t.startsWith('#') && !/^javascript:/i.test(t)) {
                        try { formAction = new URL(t, f.ownerDocument.baseURI).href; } catch { formAction = t; }
                      }
                    }
                  }
                  return {
                    tag: el.tagName.toLowerCase(),
                    type: (el.getAttribute('type') || 'text').toLowerCase(),
                    formAction,
                  };
                }""",
                timeout=3_000,
            )
        except Exception as exc:  # noqa: BLE001
            raise ActionFailed(f"element_gone:{type(exc).__name__}") from None
        form_action = str(meta.get("formAction", "") or "").strip()
        if form_action:
            action_decision = self._decide(form_action, require_https=True)
            if not action_decision.allowed:
                raise SecretFillRefused(f"insecure_or_disallowed_form_action:{action_decision.reason}")
        tag, typ = str(meta.get("tag", "")), str(meta.get("type", ""))
        if tag not in {"input", "textarea"}:
            raise SecretFillRefused(f"not_a_text_field:{tag}")
        if tag == "input" and typ == "password":
            raise SecretFillRefused("non_secret_into_password_field")
        self._secrets_filled = True
        try:
            if getattr(self, "_is_cdp_tab", False):
                try:
                    locator.click(timeout=2_000)
                except Exception:  # noqa: BLE001
                    pass
            locator.fill(value, timeout=5_000)
            filled_len = int(locator.evaluate("el => el.value.length", timeout=3_000))
            try:
                locator.evaluate("el => el.dispatchEvent(new Event('blur', {bubbles: true}))", timeout=1_000)
            except Exception:  # noqa: BLE001 - best-effort validation trigger
                pass
            return filled_len
        except Exception as exc:  # noqa: BLE001 - Playwright call logs can echo the value
            if _is_target_closed_error(exc):
                raise BrowserTransientError(f"browser_target_closed:{type(exc).__name__}") from None
            raise ActionFailed(f"fill_failed:{type(exc).__name__}") from None

    def screenshot_captcha(self) -> bytes | None:
        """PNG bytes of the visible CAPTCHA widget, or None when no widget is on screen.

        Looks for a CAPTCHA iframe, then a CAPTCHA image/canvas, then a narrow
        container whose class or id advertises a captcha/challenge (excluding
        any form or container holding password/email inputs so credentials never
        enter the screenshot).
        """
        handle = None
        try:
            handle = self._page.evaluate_handle(
                """
                () => {
                  const patSrc = 'recaptcha|hcaptcha|turnstile|challenges\\.cloudflare|' +
                    'funcaptcha|arkose|captcha|antibot|bot-detect';
                  const pats = new RegExp(patSrc, 'i');
                  const visible = (el) => {
                    const r = el.getBoundingClientRect();
                    if (r.width < 40 || r.height < 20) return false;
                    if (r.bottom < 0 || r.top > window.innerHeight) return false;
                    const cs = getComputedStyle(el);
                    return cs.visibility !== 'hidden' && cs.display !== 'none' && Number(cs.opacity || 1) > 0.05;
                  };
                  for (const f of document.querySelectorAll('iframe')) {
                    const src = f.getAttribute('src') || '';
                    const title = f.getAttribute('title') || '';
                    if ((pats.test(src) || pats.test(title)) && visible(f)) return f;
                  }
                  for (const img of document.querySelectorAll('img, canvas')) {
                    const src = img.getAttribute('src') || '';
                    const alt = img.getAttribute('alt') || '';
                    const cls = String(img.className || '');
                    const hit = pats.test(src) || pats.test(alt) || /captcha|challenge/i.test(cls);
                    if (hit && visible(img)) return img;
                  }
                  const sel = '[class*="captcha" i], [id*="captcha" i], [class*="challenge" i]';
                  for (const el of document.querySelectorAll(sel)) {
                    if (el.tagName === 'FORM') continue;
                    if (el.querySelector('input[type="password"], input[type="email"]')) continue;
                    if (visible(el)) return el;
                  }
                  return null;
                }
                """
            )
        except Exception:  # noqa: BLE001 - screenshot is best-effort
            return None
        try:
            element = handle.as_element()
            if element is None:
                return None
            return element.screenshot(timeout=5_000)
        except Exception:  # noqa: BLE001
            return None
        finally:
            try:
                handle.dispose()
            except Exception:  # noqa: BLE001
                pass

    def press_key(self, key: str, ref: str | None = None) -> None:
        off = self._check_committed_url()
        if off is not None:
            raise NavigationBlocked(
                f"redirected_off_domain:{off.registrable_domain}",
                off.registrable_domain,
                str(getattr(self._page, "url", "") or ""),
            )
        if key not in ALLOWED_KEYS:
            raise ActionFailed(f"key_not_allowed:{key[:20]}")
        if ref:
            try:
                locator = self._locator(ref)
                if key == "Enter":
                    self._check_submit_destination(locator, include_default_submit=True)
                locator.press(key, timeout=3_000)
            except (ActionFailed, SecretFillRefused):
                raise
            except Exception as exc:  # noqa: BLE001
                raise ActionFailed(f"press_failed:{type(exc).__name__}") from None
        else:
            self._page.keyboard.press(key)
        self._after_action()

    @property
    def is_headless(self) -> bool:
        return self._is_headless

    def bring_to_front(self) -> None:
        """Surface the visible browser window when human assistance (e.g. solving a CAPTCHA) is needed."""
        if self._is_headless:
            return
        if not getattr(self, "_is_cdp_tab", False):
            try:
                cdp = self._context.new_cdp_session(self._page)
                try:
                    win = cdp.send("Browser.getWindowForTarget")
                    win_id = win.get("windowId")
                    if win_id is not None:
                        cdp.send("Browser.setWindowBounds", {"windowId": win_id, "bounds": {"windowState": "normal"}})
                finally:
                    cdp.detach()
            except Exception:  # noqa: BLE001
                pass
        try:
            self._page.bring_to_front()
        except Exception:  # noqa: BLE001
            pass

    def wait(self, ms: int = 1500) -> None:
        try:
            self._page.wait_for_timeout(min(max(ms, 200), 10_000))
        except Exception:  # noqa: BLE001
            return

    def close(self) -> None:
        if getattr(self, "_owns_context", True):
            try:
                # Drop the route handler first so requests still in flight are not left waiting on it.
                self._context.unroute_all(behavior="ignoreErrors")
            except Exception:  # noqa: BLE001
                pass
            for page in list(self._pages) + [self._page]:
                try:
                    if not page.is_closed():
                        page.close()
                except Exception:  # noqa: BLE001
                    pass
            try:
                self._context.close()
            except Exception:  # noqa: BLE001
                return
            return
        # Shared Chrome (Playwriter / CDP): unroute and close ONLY tabs we opened; never touch the user's browser.
        seen_pages: set[int] = set()
        for page in list(self._pages) + [self._page]:
            if id(page) in seen_pages:
                continue
            seen_pages.add(id(page))
            try:
                page.unroute_all(behavior="ignoreErrors")
            except Exception:  # noqa: BLE001
                pass
            try:
                if not page.is_closed():
                    page.close()
            except Exception:  # noqa: BLE001
                pass


class PlaywrightBrowserFactory:
    """Keeps one Chromium process per worker thread and hands out a fresh, isolated context per session.

    When `cdp_url` is supplied (e.g. Playwriter's local Chrome relay), primary login/change sessions use
    a dedicated tab in the user's real Chrome while clean-context verification sessions stay isolated.
    """

    def __init__(
        self,
        *,
        local_site_factory: Callable[[], Any] | None = None,
        cdp_url: str | None = None,
    ) -> None:
        # `local_site_factory` exists only for the self-test and pytest: it serves fake sites from
        # memory and aborts every other request. No CLI flag or environment variable reaches it.
        if cdp_url is not None and not is_local_cdp_url(cdp_url):
            raise BrowserLaunchError(f"Refusing non-loopback CDP endpoint: {redact_cdp_url(cdp_url)[:120]}")
        self._local_site_factory = local_site_factory
        self._cdp_url = cdp_url.strip() if cdp_url else None
        self._tls = threading.local()

    def _ensure_cdp_browser(self) -> Any:
        browser = getattr(self._tls, "cdp_browser", None)
        if browser is not None and browser.is_connected():
            return browser
        self._close_cdp_thread()
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise BrowserLaunchError(
                "Playwright is not installed. Run through `uv run --with playwright ...`."
            ) from exc
        assert self._cdp_url is not None
        try:
            pw = sync_playwright().start()
            self._tls.cdp_pw = pw
            browser = pw.chromium.connect_over_cdp(self._cdp_url)
            self._tls.cdp_browser = browser
        except Exception as exc:  # noqa: BLE001
            self._close_cdp_thread()
            safe_url = redact_cdp_url(self._cdp_url)
            msg = re.sub(r"([?&]token=)[^&\s\"']+", r"\1[REDACTED]", str(exc).splitlines()[0], flags=re.I)
            raise BrowserLaunchError(f"Failed to connect to Chrome CDP ({safe_url}): {msg[:180]}") from None
        return browser

    def _ensure_browser(self, headless: bool) -> Any:
        browser = getattr(self._tls, "browser", None)
        cur_headless = getattr(self._tls, "headless", None)
        if browser is not None and cur_headless == headless and browser.is_connected():
            return browser
        self._close_local_thread()
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise BrowserLaunchError(
                "Playwright is not installed. Run through `uv run --with playwright ...` and install "
                "Chromium once with `uv run --with playwright playwright install chromium`."
            ) from exc
        try:
            pw = sync_playwright().start()
            self._tls.pw = pw
            if self._local_site_factory is None:
                args = ["--disable-blink-features=AutomationControlled"]
                if headless:
                    # Use Chrome's full new headless mode so invisible runs keep real Chrome's TLS/HTTP2
                    # fingerprint and never pop OS windows over the user's work.
                    args.insert(0, "--headless=new")
                launch_kwargs: dict[str, Any] = {
                    "headless": headless,
                    "args": args,
                    "ignore_default_args": ["--enable-automation"],
                }
                try:
                    browser = pw.chromium.launch(channel="chrome", **launch_kwargs)
                except Exception:  # noqa: BLE001 - fall back to bundled Chromium if Chrome is not installed
                    browser = pw.chromium.launch(**launch_kwargs)
            else:
                browser = pw.chromium.launch(headless=headless)
            self._tls.browser = browser
        except Exception as exc:  # noqa: BLE001
            self._close_local_thread()
            raise BrowserLaunchError(f"Chromium failed to start: {str(exc).splitlines()[0][:200]}") from None
        self._tls.headless = headless
        return browser

    def open_session(
        self,
        *,
        pinned_domain: str,
        extra_allowed_domains: tuple[str, ...] = (),
        extra_denied_domains: tuple[str, ...] = (),
        headless: bool = True,
        clean_context: bool = False,
    ) -> BrowserSession:
        if self._cdp_url is not None and not clean_context and self._local_site_factory is None:
            last_exc: Exception | None = None
            for attempt in (1, 2):
                cdp_browser = self._ensure_cdp_browser()
                contexts = list(getattr(cdp_browser, "contexts", ()) or ())
                if not contexts:
                    self._close_cdp_thread()
                    last_exc = BrowserLaunchError("Connected Chrome CDP browser has no active context.")
                    continue
                try:
                    return PlaywrightSession(
                        browser=cdp_browser,
                        pinned_domain=pinned_domain,
                        extra_allowed_domains=extra_allowed_domains,
                        extra_denied_domains=extra_denied_domains,
                        local_site_handler=None,
                        is_headless=False,
                        shared_context=contexts[0],
                    )
                except Exception as exc:  # noqa: BLE001
                    last_exc = exc
                    # If the previous site crashed the Playwright CDP driver, reconnect once cleanly.
                    self._close_cdp_thread()
                    if attempt == 2:
                        break
            raise BrowserLaunchError(f"Chrome CDP tab failed: {str(last_exc).splitlines()[0][:200]}") from None
        browser = self._ensure_browser(headless)
        try:
            return PlaywrightSession(
                browser=browser,
                pinned_domain=pinned_domain,
                extra_allowed_domains=extra_allowed_domains,
                extra_denied_domains=extra_denied_domains,
                local_site_handler=self._local_site_factory() if self._local_site_factory else None,
                is_headless=headless,
            )
        except Exception as exc:  # noqa: BLE001
            raise BrowserLaunchError(f"Browser context failed: {str(exc).splitlines()[0][:200]}") from None

    def _close_local_thread(self) -> None:
        for closer in (
            getattr(getattr(self._tls, "browser", None), "close", None),
            getattr(getattr(self._tls, "pw", None), "stop", None),
        ):
            if closer is None:
                continue
            try:
                closer()
            except Exception:  # noqa: BLE001
                pass
        self._tls.browser = None
        self._tls.pw = None
        self._tls.headless = None

    def _close_cdp_thread(self) -> None:
        # Only stop the Playwright driver (disconnects WebSocket without closing the user's Chrome).
        stop = getattr(getattr(self._tls, "cdp_pw", None), "stop", None)
        if stop is not None:
            try:
                stop()
            except Exception:  # noqa: BLE001
                pass
        self._tls.cdp_browser = None
        self._tls.cdp_pw = None

    def close_thread(self) -> None:
        """Close the calling thread's Chromium process and Playwright driver (must run on the owning thread)."""
        self._close_local_thread()
        self._close_cdp_thread()

    def close(self) -> None:
        self.close_thread()
