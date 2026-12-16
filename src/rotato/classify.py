"""Pure page understanding: element kinds, auth forms, gates and result signals.

Everything here is deterministic and browser-free so the decisions that matter (is this a login form,
did the site reject the password, is a challenge pending) can be unit-tested without a model.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urlsplit

from rotato.models import PageElement, PageSnapshot

LOGIN_TEXT_RE = re.compile(r"\b(log\s?-?in|sign\s?-?in|logon|log on|signin|login)\b", re.I)
REGISTER_TEXT_RE = re.compile(
    r"\b(register|sign\s?-?up|create (an |your |my |a )?(free )?account|join( now| us| free)?|get started)\b", re.I
)
REGISTER_URL_RE = re.compile(r"/(?:register|sign-?up|signup|join|create[-_]?account)\b", re.I)
RESET_URL_RE = re.compile(r"/(?:reset[-_]?password|forgot[-_]?password|password[-_]?reset|recover)\b", re.I)
RESET_TEXT_RE = re.compile(
    r"\b(reset (your |my )?password|forgot(ten)? (your )?password|set (a )?new password|password recovery)\b", re.I
)
NEWSLETTER_RE = re.compile(r"\b(subscribe|newsletter|sign\s?-?up|updates|offers|notify me|join)\b", re.I)
SOCIAL_RE = re.compile(r"\b(google|facebook|apple|microsoft|twitter|github|linkedin|amazon|sso|single sign)\b", re.I)
LOGINISH_URL_RE = re.compile(r"log-?_?in|sign-?_?in|signin|/auth|/session|/account|/sso|/identity", re.I)
AUTH_ONLY_URL_RE = re.compile(
    r"(?:^https?://(?:sign-?in|log-?in|login|signin|auth)\.|/(?:log-?_?in|sign-?_?in|signin|login|auth|sso|oauth)(?:/|$|\?))",
    re.I,
)
EMAIL_OPTION_RE = re.compile(
    r"\b(continue with e-?mail|use e-?mail( instead)?|(log|sign) in with (e-?mail|(a )?password)|"
    r"use (a |your )?password( instead)?|e-?mail and password)\b",
    re.I,
)
PASSWORD_OPTION_RE = re.compile(
    r"\b((?:use|enter|try|switch to) (?:a |my |your )?password(?: instead)?|"
    r"(?:log|sign)[- ]?in with (?:a |your )?password|"
    r"password instead|continue with password)\b",
    re.I,
)
PASSWORDLESS_HINT_RE = re.compile(
    r"magic link|sign[- ]?in link|log[- ]?in link|one[- ]?time (?:code|link|passcode)|"
    r"we(?:'ve| have|['’]ll| will)? (?:just )?(?:sent|send|e-?mailed|e-?mail) (?:you )?(?:a |an )?"
    r"(?:confirmation |verification )?(?:code|link|e-?mail)|"
    r"check your (?:e-?mail|inbox) (?:for|to)|enter the (?:\d[- ]?digit )?code|"
    r"sign[- ]?in with (?:a )?passkey|use your passkey",
    re.I,
)
PHONE_FIELD_RE = re.compile(r"phone|mobile", re.I)


def is_phone_only(element: PageElement) -> bool:
    """A sign-in box that wants a phone number, not an email address or username."""
    desc = element.descriptor
    wants_phone = element.input_type == "tel" or bool(PHONE_FIELD_RE.search(desc))
    return wants_phone and not re.search(r"e-?mail|user", desc)


def find_login_terms_checkbox(snapshot: PageSnapshot) -> PageElement | None:
    """Find an enabled Terms & Conditions / Privacy Policy agreement checkbox on a login step."""
    for el in snapshot.elements:
        if el.kind != "checkbox" or el.disabled or el.in_consent:
            continue
        desc = el.descriptor
        if TERMS_CHECKBOX_RE.search(desc) and not re.search(r"\b(marketing|newsletter|promo|remember|keep me)\b", desc):
            return el
    return None


def find_password_option(snapshot: PageSnapshot) -> PageElement | None:
    """Find a secondary 'Use password instead' / 'Sign in with password' toggle on email-first screens."""
    for el in snapshot.elements:
        if el.disabled or el.kind not in {"button", "submit", "link"}:
            continue
        desc = el.descriptor
        if not PASSWORD_OPTION_RE.search(desc):
            continue
        if RESET_TEXT_RE.search(desc) or REGISTER_TEXT_RE.search(desc):
            continue
        return el
    return None


CONTINUE_RE = re.compile(r"\b(next|continue|proceed|submit|go|log\s?-?in|sign\s?-?in|login|verify|confirm)\b", re.I)
NOT_A_SUBMIT_RE = re.compile(
    r"\b(forgot|reset|show|hide|toggle|visibility|reveal|cancel|close|back|clear|help|remember|eye|"
    r"otp|passcode|sms|magic link|passkey|appended action|prepended action)\b",
    re.I,
)

IDENTIFIER_FIELD_RE = re.compile(
    r"user|e-?mail|login|log_in|member|account (id|name|number)|customer (id|number)|phone|mobile|\bid\b", re.I
)
SEARCH_FIELD_RE = re.compile(r"search|query|\bq\b|keyword", re.I)
OTP_FIELD_RE = re.compile(
    r"\b(otp|totp|2fa|mfa|one[- ]?time|verification code|security code|auth(entication)? code|passcode|"
    r"authenticator|token)\b",
    re.I,
)
BARE_CODE_RE = re.compile(r"\bcode\b", re.I)
NOT_OTP_CODE_RE = re.compile(
    r"post|zip|promo|coupon|discount|country|area|gift|voucher|referral|invite|dial|bsb|swift", re.I
)

NEW_PASSWORD_RE = re.compile(r"\bnew\b|new[-_]?pass|pass[-_]?new|password1\b|pass1\b", re.I)
DECOY_PASSWORD_RE = re.compile(r"(?:^|[\W_])(fake|dummy|honeypot|trap|decoy)(?:[\W_]|$)", re.I)
TERMS_REQUIRED_RE = re.compile(
    r"\b(?:must|need to|please)\s+(?:agree|accept|acknowledge|consent)\b.{0,60}\b(?:terms|conditions|privacy|policy)\b",
    re.I,
)
TERMS_CHECKBOX_RE = re.compile(
    r"\b(?:agree|accept|acknowledge)\b.{0,80}\b(?:terms|conditions|privacy|policy)\b",
    re.I,
)
MISSING_IDENTIFIER_RE = re.compile(
    r"\b(?:username|user\s*name|e-?mail(?:\s+address)?)\s+(?:is\s+required|required|cannot\s+be\s+(?:empty|blank))\b",
    re.I,
)
CHANGE_CURRENT_PASSWORD_RE = re.compile(
    r"\b(?:change|update|replace|modify|edit)\s+(?:your\s+|my\s+)?(?:current|existing|old)\s+password\b",
    re.I,
)
CONFIRM_PASSWORD_RE = re.compile(
    r"confirm|repeat|again|re-?type|re-?enter|verif|password2\b|pass2\b|confirmation|password_confirm", re.I
)
CURRENT_PASSWORD_RE = re.compile(r"\b(current|old|existing|present)\b|current[-_]?pass|old[-_]?pass|pass[-_]?old", re.I)
CHANGE_SUBMIT_RE = re.compile(r"\b(save|update|change|set|submit|confirm|apply|continue|done|reset password)\b", re.I)
CHANGE_SUBMIT_AVOID_RE = re.compile(r"\b(cancel|delete|close|deactivate|back|discard|remove|log\s?-?out)\b", re.I)

NON_AUTH_ERROR_RE = re.compile(
    r"\b(promo|coupon|discount|voucher|gift|postcode|zip|shipping|billing|payment|card|cart|basket|product|quantity)\b",
    re.I,
)
AUTH_SUBJECT_RE = re.compile(
    r"\b(e-?mail|username|user|password|passcode|credentials?|log[- ]?in|sign[- ]?in|account)\b", re.I
)
LOGIN_REJECT_RE = re.compile(
    r"(?:incorrect|invalid|wrong|bad|unrecogni[sz]ed|unknown|not valid)\s+"
    r"(?:e-?mail|username|user(?:\s*name|\s*id)?|password|passcode|credentials?|"
    r"log[- ]?in|sign[- ]?in|account|details?)|"
    r"(?:e-?mail|username|user|password|credentials?|account|details?).{0,45}"
    r"(?:is\s+|are\s+|was\s+|were\s+)?(?:incc?or+ect|invalid|wrong|"
    r"not\s+(?:valid|correct|right|found|recogni[sz]ed|registered|entered\s+correctly)|"
    r"unrecogni[sz]ed|isn['’]?t\s+(?:right|correct|valid|registered)|does(?:n['’]?t|\s+not)\s+(?:match|exist)|"
    r"did(?:n['’]?t|\s+not)\s+(?:match|work)|don['’]?t\s+match|do\s+not\s+match)|"
    r"(?:couldn['’]?t\s+find|could\s+not\s+find|can['’]?t\s+find|cannot\s+find)\s+"
    r"(?:an?\s+|your\s+)?(?:registered\s+|matching\s+)?(?:account|user)|"
    # A bare "No account? Sign up" link is not a refusal: require the sentence to say none was found.
    r"\bno\s+(?:registered\s+|matching\s+|such\s+)?(?:account|user)\s+"
    r"(?:(?:was\s+|is\s+)?found|exists?|with|for|match|associated|registered|linked)|"
    r"(?:couldn['’]?t|could\s+not|unable\s+to)\s+verify\s+(?:your\s+)?(?:account|credentials?)|"
    r"(?:please\s+)?enter\s+(?:a\s+)?valid\s+credentials?|"
    r"unable\s+to\s+(?:log|sign)\s*in|"
    r"(?:was\s+a\s+)?problem\s+with\s+your\s+(?:log|sign)[- ]?in|"
    r"(?:log|sign)[- ]?in\s+failed|login\s+failed|authentication\s+failed|"
    # "Check your email for a sign-in link" is a passwordless prompt, so e-mail only counts beside a password.
    r"check\s+your\s+(?:username|password|details|credentials|e-?mail(?:\s+address)?\s*(?:and|or|/|&))|"
    r"invalid\s+credentials|incorrect\s+credentials|wrong\s+credentials|"
    r"メールアドレス.{0,20}パスワード.{0,20}(?:正しくありません|誤っています|一致しません|間違っています|が?違います)|"
    r"パスワード.{0,16}(?:正しくありません|誤っています|一致しません|間違っています|が?違います)|"
    r"ログイン.{0,12}(?:できません|失敗)",
    re.I,
)
# The stored password breaks the site's length rule. That is the form refusing to send it, not the site
# refusing the credentials, so it must never be reported as a rejected (archivable) sign-in.
PASSWORD_POLICY_RE = re.compile(
    r"(?:password|passcode)\s+must\s+(?:contain|be|have)\s+(?:max(?:imum)?|at\s+most|no\s+more\s+than)\s+\d+|"
    r"(?:enter\s+(?:a\s+)?)?password\s+(?:must\s+be\s+)?between\s+\d+\s*(?:[-–—]|to|and)\s*\d+\s*char",
    re.I,
)
# Help links phrased as questions ("Can't find your account?", "Unable to sign in? Get help") are not refusals.
QUESTION_SENTENCE_RE = re.compile(r"[^.!?。？]*[?？]")
IDENTIFIER_FORMAT_RE = re.compile(r"\bformat(?:ted)?\b", re.I)
CREDENTIAL_PAIR_RE = re.compile(r"password|passcode|credentials?", re.I)
EMAIL_REQUIRED_RE = re.compile(
    r"e-?mail(?:\s+address)?\s+must\s+contain.{0,50}@|"
    r"please\s+include\s+an?\s+['\"]?@['\"]?\s+in\s+the\s+e-?mail|"
    r"please\s+enter\s+a\s+part\s+(?:following|followed\s+by)\s+['\"]?@['\"]?|"
    r"\b(?:must|please)\s+enter\s+an?\s+(?:valid\s+)?e-?mail(?:\s+address)?\b|"
    r"\bvalid\s+e-?mail(?:\s+address)?\s+is\s+required\b",
    re.I,
)
SECONDARY_EMAIL_RE = re.compile(
    r"already\s+linked\s+to\s+an\s+existing\b.{0,80}\bsecondary\s+e-?mail",
    re.I,
)
SIGNUP_REDIRECT_RE = re.compile(
    r"\b(create\s+(?:your|an|a)\s+(?:free\s+)?account|create\s+a\s+password|start\s+your\s+free\s+trial)\b",
    re.I,
)
EXTRA_IDENTIFIER_REQUIRED_RE = re.compile(
    r"\b(?:account(?:\s+(?:id|alias|number))?|tenant(?:\s+id)?|company(?:\s+(?:id|code|name))?|"
    r"organi[sz]ation(?:\s+(?:id|code))?|workspace(?:\s+(?:id|url|name))?|client\s+id)\s+"
    r"(?:is\s+required|required|must\s+be\s+(?:entered|provided))\b",
    re.I,
)
LOCKOUT_RE = re.compile(
    r"locked|too many (attempts|tries|requests|failed)|temporarily (blocked|disabled|suspended)|suspended|"
    r"account (has been |is )?(disabled|deactivated)|password (has )?expired",
    re.I,
)
CHANGE_NEGATED_RE = re.compile(
    r"\b(not|n['’]t|never|cannot|can['’]t|couldn['’]t|could not|unable to|failed to|unsuccessful)\b",
    re.I,
)
CHANGE_SUCCESS_RE = re.compile(
    r"password.{0,50}(changed|updated|saved|reset|successful)|successfully (changed|updated|saved)|"
    r"(changes|details|settings|profile)( have been| were| has been)? (saved|updated)|"
    r"account details changed",
    re.I,
)
CHANGE_ERROR_RE = re.compile(
    r"(password|current|passwords).{0,70}(incorrect|invalid|wrong|too (short|long|weak|common)|"
    r"must (contain|include|be|have)|doesn.?t match|do(es)? not match|don.?t match|not strong|"
    r"requirement|cannot be|can.?t be|not allowed|same as|was not (changed|updated|saved)|"
    r"could not be (changed|updated|saved)|not (changed|updated|saved))|"
    r"(?:could(?:n['’]?t|\s+not)|cannot|can['’]?t|unable to|failed to)\s+(?:change|update|save)|"
    r"please (fix|correct)",
    re.I,
)

MFA_CHALLENGE_RE = re.compile(
    r"two-?factor|2fa|multi-?factor|authenticator app|verification code|security code|"
    r"one-?time (code|password|passcode|pin)|enter the \d[- ]?digit code|sms code",
    re.I,
)
MFA_SENT_RE = re.compile(
    r"we(.?ve| have)? (just )?(sent|e-?mailed|texted)|check your (e-?mail|inbox|phone)|magic link|"
    r"verify (it.?s|that it.?s) you|verify your identity|confirm (it.?s|that it.?s) you|"
    r"additional security check|"
    r"(new|unrecogni[sz]ed) (device|browser)|approve (the|this) (sign|log)[- ]?in|use your passkey",
    re.I,
)

BOT_WALL_RE = re.compile(
    r"verify (that )?you(.?re| are) (a )?human|are you (a )?(robot|human)|"
    r"(?:i.?m|confirm you(.?re| are)) not a robot|press (&|and) hold|"
    r"unusual (traffic|activity)|checking your browser|just a moment\.\.\.|attention required|"
    r"pardon our interruption|request (was |has been )?blocked|bot detection|"
    r"this browser or app may not be secure|"
    r"bad captcha|captcha\s+(?:response|verification|check|validation)?\s*(?:failed|invalid|required|expired)|"
    r"enter the challenge text|"
    r"enable javascript and cookies to continue|access (to this page has been )?denied",
    re.I,
)

TOTP_OFFER_RE = re.compile(
    r"authenticator app|two[- ]factor|2[- ]step|two[- ]step|\b2fa\b|multi[- ]factor|verification app", re.I
)
PASSKEY_OFFER_RE = re.compile(r"passkey|security key|webauthn", re.I)

NAV_STRONG_RE = re.compile(r"\b(change|update|edit|reset|set|manage)( your| my)? password\b|\bpassword\b", re.I)
NAV_SECURITY_RE = re.compile(
    r"\b(security|login (&|and) security|sign-?in (&|and) security|login details|sign-?in (details|options|"
    r"methods)|account security|privacy (&|and) security)\b",
    re.I,
)
NAV_ACCOUNT_RE = re.compile(
    r"\b(account details|account settings|my account|your account|account|profile|settings|preferences|"
    r"personal (details|info|information|settings)|personal|options|tools|web\s?ui|"
    r"edit profile|my details|my profile|manage account)\b",
    re.I,
)
NAV_AVOID_RE = re.compile(
    r"forgot|log\s?-?out|sign\s?-?out|delete|deactivate|close (my |your )?account|cancel|subscri|cart|basket|"
    r"checkout|order|help|support|privacy policy|terms|facebook|twitter|instagram|youtube|linkedin|tiktok|"
    r"wishlist|gift|blog|news|careers|contact|download|upgrade|pricing|billing|payment|invoice",
    re.I,
)
# Clicks a model may never make, whatever it thinks it is doing.
DANGEROUS_CLICK_RE = re.compile(
    r"delete (my |your |this )?account|close (my |your )?account|deactivate|terminate|remove (my )?account|"
    r"cancel (my |your )?(subscription|membership|plan|order)|place (your )?order|buy now|pay now|"
    r"purchase|confirm (order|payment|purchase)|complete (order|purchase)|upgrade|subscribe|donate|"
    r"transfer|send money|withdraw|unsubscribe|erase|wipe",
    re.I,
)
CONSENT_REJECT_RE = re.compile(
    r"\b(reject( all)?|decline( all)?|deny|necessary only|essential(s)? only|only (necessary|essential)|"
    r"refuse|no,? thanks)\b",
    re.I,
)
CONSENT_ACCEPT_RE = re.compile(
    r"\b(accept( all)?|agree|allow( all)?|got it|ok(ay)?|i understand|understood|continue|dismiss|close)\b", re.I
)

OTPAUTH_RE = re.compile(r"otpauth://totp/[^\s\"'<>]+", re.I)
BASE32_BLOCK_RE = re.compile(r"(?<![A-Za-z0-9])(?:[A-Z2-7]{4}[ \-]?){4,16}(?![A-Za-z0-9])")
RECOVERY_CODE_RE = re.compile(r"\b[A-Za-z0-9]{4,6}-[A-Za-z0-9]{4,6}(?:-[A-Za-z0-9]{4,6})?\b")
NUMERIC_RECOVERY_CODE_RE = re.compile(r"(?<!\d)\d{4}[ \-]\d{4}(?!\d)|(?<!\d)\d{8,12}(?!\d)")
RECOVERY_CONTEXT_RE = re.compile(r"\b(recovery|backup|emergency|scratch)\s+codes?\b", re.I)
FRAME_PREFIX_RE = re.compile(r"^(f\d{1,2})e\d+")


def element_kind(raw: dict[str, Any]) -> str:
    """Classify one raw DOM element into the vocabulary the rest of the harness reasons in."""
    tag = str(raw.get("tag", "")).lower()
    typ = str(raw.get("input_type", "")).lower()
    role = str(raw.get("role", "")).lower()
    autocomplete = str(raw.get("autocomplete", "")).lower()
    descriptor = " ".join(str(raw.get(key, "")) for key in ("label", "placeholder", "name", "text")).lower()

    if tag == "input":
        if typ == "password":
            return "password"
        if typ in {"submit", "image"}:
            return "submit"
        if typ in {"button", "reset"}:
            return "button"
        if typ in {"checkbox", "radio"}:
            return "checkbox"
        if typ in {"file", "range", "color", "date", "datetime-local", "month", "time", "week"}:
            return "other"
        if typ == "search" or SEARCH_FIELD_RE.search(descriptor):
            return "search"
        if autocomplete == "one-time-code" or OTP_FIELD_RE.search(descriptor):
            return "otp"
        if BARE_CODE_RE.search(descriptor) and not NOT_OTP_CODE_RE.search(descriptor):
            return "otp"
        if typ == "email" or autocomplete in {"username", "email"} or IDENTIFIER_FIELD_RE.search(descriptor):
            return "username"
        return "text"
    if tag == "textarea" or role == "textbox":
        return "text"
    if tag == "select":
        return "select"
    if tag == "button" or role == "button":
        if typ == "submit" or (typ == "" and int(raw.get("form", -1)) != -1 and tag == "button"):
            return "submit"
        return "button"
    if tag == "a" or role == "link":
        return "link"
    if role in {"checkbox", "switch"}:
        return "checkbox"
    if role in {"tab", "menuitem", "menuitemradio", "menuitemcheckbox", "option"} or tag == "summary":
        return "button"
    if tag in {"li", "div", "span"}:
        return "button"
    return "other"


def detect_captcha(
    url: str,
    title: str,
    text_blob: str,
    iframe_srcs: Iterable[Any] = (),
    *,
    element_count: int = 999,
) -> str | None:
    """Return a challenge name only when one is actually pending in front of the user.

    An invisible reCAPTCHA badge ("protected by reCAPTCHA") is not a challenge and must not skip the
    site. `iframe_srcs` items are dicts ({src, w, h, visible, badge}) or bare src strings (treated as a
    visible full-size widget).
    """
    for item in iframe_srcs:
        if isinstance(item, str):
            frame = {"src": item, "w": 304, "h": 78, "visible": True, "badge": False}
        else:
            frame = item
        if not frame.get("visible", True):
            continue
        src = str(frame.get("src", "")).lower()
        width = float(frame.get("w", 0) or 0)
        height = float(frame.get("h", 0) or 0)
        if "recaptcha" in src:
            if "bframe" in src and width >= 200 and height >= 200:
                return "recaptcha"
            if "anchor" in src and not frame.get("badge") and width >= 200 and height >= 60:
                return "recaptcha"
        elif "hcaptcha.com" in src and width >= 200 and height >= 60:
            return "hcaptcha"
        elif "challenges.cloudflare.com" in src and width >= 200 and height >= 50:
            return "turnstile"
        elif ("arkoselabs" in src or "funcaptcha" in src) and width >= 150 and height >= 80:
            return "arkose"
        elif "captcha-delivery.com" in src and width >= 150 and height >= 80:
            return "datadome"
    head = "\n".join([title, text_blob[:1500]])
    match = BOT_WALL_RE.search(head)
    if match:
        phrase = match.group(0).lower()
        # "access denied" alone appears on ordinary pages; only trust it on a near-empty wall page.
        if "access" in phrase and "denied" in phrase and element_count > 12:
            return None
        return "human_gate"
    path = urlsplit(url).path.lower()
    if re.search(r"/(?:re|h)?captcha(?:/|$)", path):
        return "recaptcha" if "recaptcha" in path else "captcha"
    return None


def detect_mfa_challenge(
    url: str,
    title: str,
    headings: tuple[str, ...],
    alerts: tuple[str, ...],
    elements: tuple[PageElement, ...],
    text_lines: tuple[str, ...] = (),
) -> str | None:
    """Detect a second-factor prompt standing between a login and the account."""
    visible = [el for el in elements if not el.disabled]
    has_password_input = any(el.input_type == "password" for el in visible)
    has_otp_input = any(
        (el.kind == "otp" or el.autocomplete == "one-time-code")
        or (
            el.tag == "input"
            and el.input_type in {"tel", "number", "text", ""}
            and re.search(r"otp|totp|2fa|mfa|code|token|pin|passcode", f"{el.name} {el.label} {el.placeholder}", re.I)
            and not NOT_OTP_CODE_RE.search(f"{el.name} {el.label} {el.placeholder}")
        )
        for el in visible
    )
    surface = "\n".join([url, title, *headings, *alerts])
    body = "\n".join(text_lines[:80])
    if has_otp_input and not has_password_input:
        if MFA_CHALLENGE_RE.search(surface) or MFA_CHALLENGE_RE.search(body) or MFA_SENT_RE.search(body):
            return "otp_prompt"
        if any(el.autocomplete == "one-time-code" for el in visible):
            return "otp_prompt"
    if not has_password_input and (MFA_SENT_RE.search(surface) or MFA_SENT_RE.search(body)):
        return "code_sent" if not re.search(r"passkey", surface + body, re.I) else "passkey_prompt"
    if MFA_CHALLENGE_RE.search(surface) and has_otp_input:
        return "otp_prompt"
    return None


def extract_totp_from_text(text_blob: str, hrefs: Iterable[str] = ()) -> tuple[str | None, str | None]:
    """Deterministically extract (otpauth_uri, raw_base32_secret) from page content."""
    for candidate in [*hrefs, text_blob]:
        match = OTPAUTH_RE.search(candidate or "")
        if match:
            return match.group(0), None
    for href in hrefs:
        cleaned = re.sub(r"[\s\-]+", "", href or "").upper()
        if re.fullmatch(r"[A-Z2-7]{16,64}", cleaned):
            return None, cleaned
    best: str | None = None
    for match in BASE32_BLOCK_RE.finditer(text_blob or ""):
        cleaned = re.sub(r"[\s\-]+", "", match.group(0)).upper()
        if len(cleaned) < 16 or len(cleaned) % 8 not in {0, 2, 4, 5, 7}:
            continue
        # Real secrets almost always contain a base32 digit; shouted prose ("MAKE SURE THAT YOUR") never does.
        if re.search(r"[2-7]", cleaned):
            return None, cleaned
        if " " not in match.group(0).strip() and "-" not in match.group(0) and best is None:
            best = cleaned
    return None, best


def extract_recovery_codes(text_blob: str) -> tuple[str, ...]:
    """Recovery codes are grouped tokens containing digits; ignore hyphenated prose."""
    blob = text_blob or ""
    found = [c for c in RECOVERY_CODE_RE.findall(blob) if re.search(r"\d", c)]
    unique = tuple(dict.fromkeys(found))
    if len(unique) >= 4:
        return unique[:16]
    if RECOVERY_CONTEXT_RE.search(blob):
        numeric = tuple(dict.fromkeys(NUMERIC_RECOVERY_CODE_RE.findall(blob)))
        if len(numeric) >= 4:
            return numeric[:16]
    return ()


# ---------------------------------------------------------------------------
# Auth form understanding
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LoginForm:
    password: PageElement | None
    identifier: PageElement | None
    submit: PageElement | None
    identifier_first: bool = False


@dataclass(frozen=True)
class ChangeForm:
    new: PageElement
    current: PageElement | None = None
    confirm: PageElement | None = None
    submit: PageElement | None = None


def _scopes(snapshot: PageSnapshot) -> list[list[PageElement]]:
    """Element sets to analyse, most specific first: an open dialog, then the whole page."""
    everything = [el for el in snapshot.elements if not el.in_consent]
    in_dialog = [el for el in everything if el.in_dialog]
    if snapshot.dialog_open and in_dialog:
        return [in_dialog, everything]
    return [everything]


def _index(snapshot: PageSnapshot) -> dict[str, int]:
    return {el.ref: idx for idx, el in enumerate(snapshot.elements)}


def _frame_of(el: PageElement) -> str:
    if el.frame:
        return el.frame
    match = FRAME_PREFIX_RE.match(el.ref)
    return match.group(1) if match else ""


def _group_members(scope: list[PageElement], anchor: PageElement) -> list[PageElement]:
    frame = _frame_of(anchor)
    if anchor.form != -1:
        return [el for el in scope if el.form == anchor.form and _frame_of(el) == frame]
    return [el for el in scope if el.form == -1 and el.in_dialog == anchor.in_dialog and _frame_of(el) == frame]


def pick_submit(
    members: list[PageElement],
    order: dict[str, int],
    *,
    after: PageElement | None,
    prefer: re.Pattern[str] = CONTINUE_RE,
    avoid: re.Pattern[str] = NOT_A_SUBMIT_RE,
) -> PageElement | None:
    best: tuple[int, int, PageElement] | None = None
    after_idx = order.get(after.ref, -1) if after else -1
    for el in members:
        if el.kind not in {"submit", "button"}:
            continue
        desc = el.descriptor
        own_text = el.text.strip().lower()
        avoid_target = own_text if (el.tag in {"button", "input"} and own_text) else desc
        if avoid.search(avoid_target) or SOCIAL_RE.search(avoid_target):
            continue
        score = 0
        if prefer.search(desc):
            score += 4
        if el.kind == "submit":
            score += 3
        elif el.tag in {"button", "input"} or el.role == "button":
            score += 2
        cleaned = desc.strip()
        if cleaned:
            score += 1
            if len(cleaned) <= 28:
                score += 2
        if order.get(el.ref, 0) > after_idx:
            score += 1
        if score < 4:
            continue
        candidate = (score, -order.get(el.ref, 0), el)
        if best is None or candidate[:2] > best[:2]:
            best = candidate
    return best[2] if best else None


def find_login_form(snapshot: PageSnapshot, *, expect_password_step: bool = False) -> LoginForm | None:
    """Find a sign-in form (never a registration form) or an identifier-first sign-in step."""
    order = _index(snapshot)
    for scope in _scopes(snapshot):
        form = _find_password_login(snapshot, scope, order, expect_password_step=expect_password_step)
        if form is None and not expect_password_step:
            form = _find_identifier_first(snapshot, scope, order)
        if form is not None:
            return form
    return None


def _find_password_login(
    snapshot: PageSnapshot,
    scope: list[PageElement],
    order: dict[str, int],
    *,
    expect_password_step: bool = False,
) -> LoginForm | None:
    passwords = [el for el in scope if el.kind == "password" and not el.disabled]
    if not passwords:
        return None
    groups: dict[tuple[str, int, bool], list[PageElement]] = {}
    for pw in passwords:
        groups.setdefault((_frame_of(pw), pw.form, pw.in_dialog if pw.form == -1 else False), []).append(pw)

    page_context = " ".join([snapshot.title, *snapshot.headings])
    url_is_register = bool(REGISTER_URL_RE.search(snapshot.url))
    url_is_reset = bool(RESET_URL_RE.search(snapshot.url))
    url_is_login = bool(LOGINISH_URL_RE.search(snapshot.url)) and not url_is_register and not url_is_reset
    page_is_register = bool(REGISTER_TEXT_RE.search(page_context)) and not bool(LOGIN_TEXT_RE.search(page_context))
    page_is_reset = bool(RESET_TEXT_RE.search(page_context)) and not bool(LOGIN_TEXT_RE.search(page_context))

    candidates: list[tuple[int, int, LoginForm]] = []
    for raw_group in groups.values():
        group = (
            [el for el in raw_group if not DECOY_PASSWORD_RE.search(el.name)] or raw_group
            if len(raw_group) > 1
            else raw_group
        )
        if len(group) != 1:
            continue  # two password boxes in one form is registration or change-password, never login
        pw = group[0]
        if NEW_PASSWORD_RE.search(pw.descriptor):
            continue
        if CONFIRM_PASSWORD_RE.search(pw.descriptor):
            continue
        members = _group_members(scope, pw)
        submit = pick_submit(members, order, after=pw)
        submit_is_login = bool(submit and LOGIN_TEXT_RE.search(submit.descriptor))
        # Some sign-in forms (Azure AD B2C tenants, for one) set autocomplete="new-password" only to defeat
        # browser autofill. Treat that hint as sign-up unless both the page and the button say "log in".
        if pw.autocomplete == "new-password" and not (
            submit_is_login and bool(LOGIN_TEXT_RE.search(page_context)) and not REGISTER_TEXT_RE.search(page_context)
        ):
            continue
        if submit and REGISTER_TEXT_RE.search(submit.descriptor) and not submit_is_login:
            continue
        if submit and RESET_TEXT_RE.search(submit.descriptor) and not submit_is_login:
            continue
        before = [el for el in members if order.get(el.ref, 0) < order.get(pw.ref, 0)]
        text_inputs = [el for el in members if el.kind in {"username", "text"} and not el.disabled]
        if len(text_inputs) > 2:
            continue  # name, address and friends: a sign-up form
        ident = next((el for el in reversed(before) if el.kind == "username" and not el.disabled), None)
        if ident is None:
            ident = next((el for el in reversed(before) if el.kind == "text" and not el.disabled), None)
        if ident is None and pw.form != -1:
            # Fallback when a site places the username input outside the password's <form> wrapper in the same frame.
            pw_idx = order.get(pw.ref, 0)
            frame = _frame_of(pw)
            prior_scope = [
                el
                for el in scope
                if order.get(el.ref, 0) < pw_idx and _frame_of(el) == frame and el.in_dialog == pw.in_dialog
            ]
            ident = next((el for el in reversed(prior_scope) if el.kind == "username" and not el.disabled), None)

        explicit_form_login = pw.autocomplete == "current-password" or submit_is_login
        # Refuse registration or password-reset pages unless the form itself explicitly declares login.
        if (url_is_register or page_is_register or url_is_reset or page_is_reset) and not explicit_form_login:
            continue
        # Positive sign-in intent: a bare email+password+Continue form with no login signal could be sign-up.
        # On step 2 of an identifier-first login (expect_password_step=True), sign-in intent is already established.
        ident_login = bool(ident and LOGIN_TEXT_RE.search(ident.descriptor))
        page_login = bool(LOGIN_TEXT_RE.search(page_context)) and not url_is_register and not url_is_reset
        dialog_head = snapshot.dialog_text[:120] if pw.in_dialog else ""
        dialog_login = bool(dialog_head and LOGIN_TEXT_RE.search(dialog_head))
        if not (
            expect_password_step or explicit_form_login or ident_login or page_login or dialog_login or url_is_login
        ):
            continue

        score = 0
        if pw.autocomplete == "current-password":
            score += 3
        if submit_is_login:
            score += 2
        if ident is not None:
            score += 1
        if pw.in_dialog:
            score += 1
        candidates.append((score, -order.get(pw.ref, 0), LoginForm(password=pw, identifier=ident, submit=submit)))
    if not candidates:
        return None
    candidates.sort(key=lambda c: (c[0], c[1]), reverse=True)
    return candidates[0][2]


def _find_identifier_first(snapshot: PageSnapshot, scope: list[PageElement], order: dict[str, int]) -> LoginForm | None:
    if any(el.kind == "password" for el in scope):
        return None
    context = " ".join([snapshot.title, *snapshot.headings])
    url_is_register = bool(REGISTER_URL_RE.search(snapshot.url))
    url_is_reset = bool(RESET_URL_RE.search(snapshot.url))
    page_is_register = bool(REGISTER_TEXT_RE.search(context)) and not bool(LOGIN_TEXT_RE.search(context))
    page_is_reset = bool(RESET_TEXT_RE.search(context)) and not bool(LOGIN_TEXT_RE.search(context))
    for el in scope:
        if el.kind != "username" or el.disabled:
            continue
        members = _group_members(scope, el)
        submit = pick_submit(members, order, after=el)
        submit_is_login = bool(submit and LOGIN_TEXT_RE.search(submit.descriptor))
        if submit and REGISTER_TEXT_RE.search(submit.descriptor) and not submit_is_login:
            continue
        if submit and RESET_TEXT_RE.search(submit.descriptor) and not submit_is_login:
            continue
        dialog_head = snapshot.dialog_text[:120] if el.in_dialog else ""
        dialog_is_register = bool(
            dialog_head and REGISTER_TEXT_RE.search(dialog_head) and not LOGIN_TEXT_RE.search(dialog_head)
        )
        if (
            url_is_register or page_is_register or dialog_is_register or url_is_reset or page_is_reset
        ) and not submit_is_login:
            continue
        blob = " ".join([el.descriptor, submit.descriptor if submit else ""])
        if NEWSLETTER_RE.search(blob) and not LOGIN_TEXT_RE.search(blob):
            continue
        signin_context = (
            (el.in_dialog and bool(LOGIN_TEXT_RE.search(context + " " + dialog_head + " " + blob)))
            or (bool(LOGINISH_URL_RE.search(snapshot.url)) and not url_is_register and not url_is_reset)
            or bool(LOGIN_TEXT_RE.search(context))
            or submit_is_login
        )
        if not signin_context:
            continue
        if len([m for m in members if m.kind in {"username", "text"} and not m.disabled]) > 2:
            continue
        return LoginForm(password=None, identifier=el, submit=submit, identifier_first=True)
    return None


SETTINGS_SAVE_RE = re.compile(r"\b(save|update|apply|change password|set password)\b", re.I)
REAUTH_PROMPT_RE = re.compile(
    r"\b(confirm your password|verify (your )?(identity|password)|re-?enter your (current )?password|"
    r"enter your current password|unlock)\b",
    re.I,
)
ACCOUNT_SETTINGS_CONTEXT_RE = re.compile(
    r"\b(account|profile|security|web\s?ui|authentication|login|user\s+settings|change\s+password)\b", re.I
)
UNRELATED_PASSWORD_RE = re.compile(
    r"\b(smtp|mail|e-?mail|imap|pop3|wi-?fi|wlan|ssid|wireless|proxy|socks|vpn|ftp|sftp|ssh|smb|nfs|"
    r"database|db|sql|mysql|postgres|redis|ldap|kerberos|keystore|cert(?:ificate)?|pfx|p12|"
    r"encrypt(?:ion)?|backup|archive|zip|pdf|master|vault|wallet|router|modem|hotspot|"
    r"camera|rtsp|ddns|torrent|tracker|rpc|api|webhook|token|secret)\b",
    re.I,
)


def find_change_form(snapshot: PageSnapshot, *, authenticated: bool = False) -> ChangeForm | None:
    """Find a change-password form and map its fields, or None when the mapping is not certain."""
    order = _index(snapshot)
    page_context = " ".join([snapshot.title, *snapshot.headings, snapshot.dialog_text])
    looks_like_public_auth = bool(REGISTER_URL_RE.search(snapshot.url) or RESET_URL_RE.search(snapshot.url)) or (
        bool(REGISTER_TEXT_RE.search(page_context)) and not bool(NAV_STRONG_RE.search(page_context))
    )
    for scope in _scopes(snapshot):
        passwords = [el for el in scope if el.kind == "password" and not el.disabled]
        groups: dict[tuple[str, int, bool], list[PageElement]] = {}
        for pw in passwords:
            groups.setdefault((_frame_of(pw), pw.form, pw.in_dialog if pw.form == -1 else False), []).append(pw)
        for raw_group in groups.values():
            group = (
                [el for el in raw_group if not DECOY_PASSWORD_RE.search(el.name)] or raw_group
                if len(raw_group) > 1
                else raw_group
            )
            ordered_group = sorted(group, key=lambda el: order.get(el.ref, 0))
            mapped = _map_change_fields(ordered_group)
            if mapped is None and authenticated and not looks_like_public_auth and len(ordered_group) == 1:
                # Authenticated settings/options dialog with a single bare "Password" box + "Save"/"Update" submit
                # (common in admin panels and self-hosted web UIs). Never accept login/re-auth prompts or
                # unrelated service passwords (SMTP, Wi-Fi, proxy, database, etc.).
                lone = ordered_group[0]
                if password_role(lone) is None and not UNRELATED_PASSWORD_RE.search(lone.descriptor):
                    members = _group_members(scope, lone)
                    submit = pick_submit(
                        members,
                        order,
                        after=lone,
                        prefer=CHANGE_SUBMIT_RE,
                        avoid=CHANGE_SUBMIT_AVOID_RE,
                    )
                    context_blob = " ".join([snapshot.url, page_context, *snapshot.text_lines[:40]])
                    if (
                        submit is not None
                        and SETTINGS_SAVE_RE.search(submit.descriptor)
                        and not LOGIN_TEXT_RE.search(submit.descriptor)
                        and ACCOUNT_SETTINGS_CONTEXT_RE.search(context_blob)
                        and not REAUTH_PROMPT_RE.search(context_blob)
                    ):
                        return ChangeForm(new=lone, current=None, confirm=None, submit=submit)
            if mapped is None:
                continue
            current, new, confirm = mapped
            if current is None and not snapshot.has_logout:
                # Without a current-password box or a visible logout link, only accept when the caller has
                # already authenticated and the page is not a public registration or forgot-password flow.
                if not authenticated or looks_like_public_auth:
                    continue
            members = _group_members(scope, new)
            submit = pick_submit(
                members,
                order,
                after=confirm or new,
                prefer=CHANGE_SUBMIT_RE,
                avoid=CHANGE_SUBMIT_AVOID_RE,
            )
            if submit is None:
                # Settings dialogs often place the Save/Update button in a modal footer outside <form>.
                frame = _frame_of(new)
                dialog_members = [el for el in scope if _frame_of(el) == frame and el.in_dialog == new.in_dialog]
                candidate = pick_submit(
                    dialog_members,
                    order,
                    after=confirm or new,
                    prefer=SETTINGS_SAVE_RE,
                    avoid=CHANGE_SUBMIT_AVOID_RE,
                )
                if candidate is not None and SETTINGS_SAVE_RE.search(candidate.descriptor):
                    submit = candidate
            return ChangeForm(new=new, current=current, confirm=confirm, submit=submit)
    return None


def password_role(el: PageElement) -> str | None:
    desc = el.descriptor
    if CHANGE_CURRENT_PASSWORD_RE.search(desc):
        return "new"
    if el.autocomplete == "current-password" or CURRENT_PASSWORD_RE.search(desc):
        return "current"
    if CONFIRM_PASSWORD_RE.search(desc):
        return "confirm"
    if el.autocomplete == "new-password" or NEW_PASSWORD_RE.search(desc):
        return "new"
    return None


_password_role = password_role


_CHANGE_TEMPLATES: dict[int, tuple[tuple[str, ...], ...]] = {
    1: (("new",),),
    2: (("current", "new"), ("new", "confirm"), ("new", "current")),
    3: (("current", "new", "confirm"), ("new", "confirm", "current")),
}

PASSWORD_MAX_LEN_RE = re.compile(
    r"(?:\b(?:between\s+\d+\s+(?:and|to)\s+|(?:\d{1,2})\s*(?:[-–—]|to)\s*)"
    r"(\d{1,3})\s*char(?:acter)?s?\b|"
    r"\b(?:max(?:imum)?(?:\s+of|\s+length(?:\s+is|\s+of)?)?|up\s+to|at\s+most|no\s+more\s+than)\s*"
    r"(\d{1,3})\s*char(?:acter)?s?\b)",
    re.I,
)


def extract_password_max_length(snapshot: PageSnapshot) -> int:
    """Return an explicit maximum password length stated in visible page policy text, or 0 if none."""
    lines = [*snapshot.alerts, *snapshot.headings, *snapshot.text_lines[:120]]
    limits: list[int] = []
    for line in lines:
        if not line or len(line) > 260:
            continue
        if not re.search(r"pass(?:word|phrase|code)", line, re.I):
            continue
        for match in PASSWORD_MAX_LEN_RE.finditer(line):
            raw = match.group(1) or match.group(2)
            if not raw:
                continue
            val = int(raw)
            if 8 <= val <= 128:
                limits.append(val)
    return min(limits) if limits else 0


def _map_change_fields(
    group: list[PageElement],
) -> tuple[PageElement | None, PageElement, PageElement | None] | None:
    """Map password boxes (in DOM order) to current/new/confirm, or None when it would be a guess."""
    templates = _CHANGE_TEMPLATES.get(len(group))
    if templates is None:
        return None
    roles = [password_role(el) for el in group]
    if len(group) == 1 and roles[0] != "new":
        return None  # a lone password box is a login or re-auth prompt unless it says "new"
    scored: list[tuple[int, tuple[str, ...]]] = []
    for template in templates:
        exact = 0
        for role, want in zip(roles, template, strict=True):
            if role is None:
                continue
            if role == want:
                exact += 1
            elif role == "new" and want == "confirm":
                continue  # "New password" twice: the second box is the confirmation
            else:
                break
        else:
            scored.append((exact, template))
    if not scored:
        return None
    scored.sort(key=lambda c: c[0], reverse=True)
    if scored[0][0] < 1:
        return None  # refuse to map completely unlabelled password boxes solely by position
    if len(scored) > 1 and scored[0][0] == scored[1][0]:
        return None  # two unlabelled boxes: current+new or new+confirm, cannot tell
    by_role = dict(zip(scored[0][1], group, strict=True))
    return by_role.get("current"), by_role["new"], by_role.get("confirm")


def login_entry_candidates(snapshot: PageSnapshot, tried: set[str]) -> list[PageElement]:
    """Links and buttons likely to lead to a sign-in form, best first."""
    for scope in _scopes(snapshot):
        scored: list[tuple[int, int, PageElement]] = []
        for idx, el in enumerate(scope):
            if el.kind not in {"link", "button", "submit"} or el.disabled or el.signature in tried:
                continue
            if el.kind == "submit" and el.form != -1:
                continue
            text = (el.label or el.text).strip()
            lowered = text.lower()
            if not text and not el.href:
                continue
            if SOCIAL_RE.search(lowered) or DANGEROUS_CLICK_RE.search(lowered):
                continue
            score = 0
            if EMAIL_OPTION_RE.search(lowered) and len(text) <= 40:
                score = 9 if el.in_dialog else 7
            elif el.in_dialog and re.fullmatch(r"(with )?e-?mail( address)?", lowered):
                score = 9
            elif LOGIN_TEXT_RE.search(lowered) and len(text) <= 40:
                score = 10 if len(text) <= 14 else 8
            elif re.fullmatch(r"(my |your )?(account|profile)", lowered):
                score = 4
            elif not text and re.search(r"log-?_?in|sign-?_?in|signin", el.href, re.I):
                score = 6
            if score and re.search(r"log-?_?in|sign-?_?in|signin|/account", el.href, re.I):
                score += 2
            if score > 0:
                scored.append((score, -idx, el))
        if scored:
            scored.sort(key=lambda c: (c[0], c[1]), reverse=True)
            return [el for _, _, el in scored]
    return []


def nav_candidates(snapshot: PageSnapshot, tried: set[str], min_score: int = 0) -> list[PageElement]:
    """Links and buttons likely to lead towards a change-password form, best first."""
    for scope in _scopes(snapshot):
        scored: list[tuple[int, int, PageElement]] = []
        for idx, el in enumerate(scope):
            if el.kind not in {"link", "button"} or el.disabled or el.signature in tried:
                continue
            text = (el.label or el.text).strip()
            if not text or len(text) > 60:
                continue
            lowered = text.lower()
            if NAV_AVOID_RE.search(lowered) or DANGEROUS_CLICK_RE.search(lowered) or SOCIAL_RE.search(lowered):
                continue
            if NAV_STRONG_RE.search(lowered):
                score = 10
            elif NAV_SECURITY_RE.search(lowered):
                score = 8
            elif NAV_ACCOUNT_RE.search(lowered):
                score = 5
            else:
                continue
            if score >= min_score:
                scored.append((score, -idx, el))
        if scored:
            scored.sort(key=lambda c: (c[0], c[1]), reverse=True)
            return [el for _, _, el in scored]
    return []


def consent_dismiss_candidate(snapshot: PageSnapshot) -> PageElement | None:
    """Prefer refusing cookies; fall back to accepting so the banner stops covering the page."""
    buttons = [el for el in snapshot.elements if el.in_consent and el.kind in {"button", "submit", "link"}]
    for pattern in (CONSENT_REJECT_RE, CONSENT_ACCEPT_RE):
        for el in buttons:
            if pattern.search(el.descriptor) and len(el.descriptor) <= 60:
                return el
    return None


def new_lines(before: Iterable[str], after: Iterable[str]) -> list[str]:
    seen = set(before)
    return [line for line in after if line not in seen]


def detect_signup_redirect(
    snapshot: PageSnapshot,
    fresh_lines: Iterable[str],
    fresh_notices: Iterable[str],
) -> bool:
    """True when a login/identifier submit bounced onto a sign-up / create-account flow (account does not exist)."""
    if snapshot.has_logout:
        return False
    if find_login_form(snapshot) is not None:
        return False
    if REGISTER_URL_RE.search(snapshot.url):
        return True
    candidates = [snapshot.title, *snapshot.headings, *fresh_notices, *fresh_lines]
    hits = [line for line in candidates if line and len(line) <= 220 and SIGNUP_REDIRECT_RE.search(line)]
    if not hits:
        return False
    return not any(
        line and len(line) <= 120 and LOGIN_TEXT_RE.search(line) for line in (snapshot.title, *snapshot.headings)
    )


def _login_rejection(lines: Iterable[str], notices: Iterable[str]) -> tuple[str | None, str]:
    verdict: str | None = None
    evidence = ""
    for line in [*notices, *lines]:
        if not line or len(line) > 260:
            continue
        if LOCKOUT_RE.search(line):
            return "lockout", line
        if NON_AUTH_ERROR_RE.search(line) and not AUTH_SUBJECT_RE.search(line):
            continue
        statement = QUESTION_SENTENCE_RE.sub(" ", line)
        if IDENTIFIER_FORMAT_RE.search(statement) and not CREDENTIAL_PAIR_RE.search(statement):
            continue
        if LOGIN_REJECT_RE.search(statement) and verdict is None:
            verdict, evidence = "bad_credentials", line
    return verdict, evidence


def find_login_rejection(lines: Iterable[str], notices: Iterable[str]) -> str | None:
    """Return 'lockout' or 'bad_credentials' when the site says the sign-in was refused."""
    return _login_rejection(lines, notices)[0]


def login_rejection_evidence(lines: Iterable[str], notices: Iterable[str]) -> str:
    """The exact line that made find_login_rejection decide, so the verdict can be audited later."""
    return _login_rejection(lines, notices)[1]


def find_password_policy_notice(lines: Iterable[str], notices: Iterable[str]) -> bool:
    """True when the page complains that the typed password breaks its length rule."""
    return any(line and len(line) <= 260 and PASSWORD_POLICY_RE.search(line) for line in (*notices, *lines))


def find_change_result(lines: Iterable[str], notices: Iterable[str]) -> str | None:
    """Return 'success' or 'error' from what the page said after a change-password submit."""
    candidates = [line for line in [*notices, *lines] if line and len(line) <= 260]
    if any(CHANGE_ERROR_RE.search(line) for line in candidates):
        return "error"
    if any(CHANGE_SUCCESS_RE.search(line) and not CHANGE_NEGATED_RE.search(line) for line in candidates):
        return "success"
    return None


def mfa_offer_signals(snapshot: PageSnapshot) -> tuple[bool, bool]:
    """(totp_offered, passkey_offered) judged from visible account-settings text."""
    blob = "\n".join([*snapshot.headings, *snapshot.text_lines[:200], *(el.descriptor for el in snapshot.elements)])
    return bool(TOTP_OFFER_RE.search(blob)), bool(PASSKEY_OFFER_RE.search(blob))


# A typed CAPTCHA answer field: labeled or named like a challenge. OTP-style
# one-time-code fields are excluded so this never grabs the MFA input.
CAPTCHA_INPUT_RE = re.compile(
    r"captcha|challenge|verification code below|type the (?:characters|letters|word|code)|"
    r"are you (?:a )?(?:human|robot)|spoken word|what do you see|enter the code shown|confirm you are human",
    re.IGNORECASE,
)
_OTP_AUTOCOMPLETE_RE = re.compile(r"one-time-code|sms-otp", re.IGNORECASE)


def find_captcha_input(snapshot: PageSnapshot) -> PageElement | None:
    """Return the visible text input a typed CAPTCHA answer belongs in, if any.

    Only text-ish inputs qualify; password fields and one-time-code (OTP)
    fields are skipped. This is used by the local-model CAPTCHA handoff to
    decide whether a challenge can be answered at all: checkbox-only
    CAPTCHAs (reCAPTCHA "I'm not a robot", Turnstile) have no input and
    return None.
    """
    for el in snapshot.elements:
        # "otp" kind is allowed: "enter the code shown" CAPTCHAs classify as
        # otp via BARE_CODE_RE. The strong CAPTCHA_INPUT_RE match below and
        # the one-time-code autocomplete check keep real MFA fields out.
        if el.kind and el.kind not in {"text", "input", "otp"}:
            continue
        # fill_text() drives Playwright's locator.fill(), which only accepts a real
        # form field. A label, div, span or button that merely matches the challenge
        # wording is not a valid answer target, so require an input or textarea tag.
        if el.tag not in {"input", "textarea"}:
            continue
        if el.input_type in {"password", "checkbox", "radio", "submit", "button", "hidden"}:
            continue
        if el.input_type and el.input_type not in {"text", "tel", "number", "search", "email", ""}:
            continue
        if _OTP_AUTOCOMPLETE_RE.search(el.autocomplete):
            continue
        if el.disabled or el.obscured:
            continue
        if not CAPTCHA_INPUT_RE.search(el.descriptor):
            continue
        return el
    return None


_CHALLENGE_HINT_RE = re.compile(
    r"type the (?:characters|letters|word|code)[^\n]{0,80}|"
    r"enter the (?:characters|letters|word|code|text)[^\n]{0,80}|"
    r"spoken word[^\n]{0,80}|what do you see[^\n]{0,80}",
    re.IGNORECASE,
)


def captcha_challenge_hint(snapshot: PageSnapshot) -> str:
    """Short challenge text near a CAPTCHA, for the solver's text-only path."""
    for line in snapshot.text_lines[:200]:
        match = _CHALLENGE_HINT_RE.search(line)
        if match:
            return match.group(0).strip()[:120]
    return ""
