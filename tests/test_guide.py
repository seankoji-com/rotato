"""Guided rotation. Synthetic vault, cached directory data, fake HTTP sessions: no network or real credentials."""

import hashlib
import json
import os
import re
from types import SimpleNamespace as Obj

import pytest
import requests

from rotato import cli, guide, pwned
from rotato import directory as site_directory
from rotato.onepassword import OnePasswordAdapter, VaultRecord

UUID = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
SHARED = "Shared-Secret-2019"


def hibp_digest(password: bytes) -> str:
    """The SHA-1 that Pwned Passwords' range API is keyed by (a protocol requirement, not a security choice)."""
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    return hashlib.sha1(password).hexdigest().upper()


def field(fid, value, ftype="Concealed", section=None, title=None):
    return Obj(id=fid, title=title or fid, field_type=ftype, value=value, section_id=section)


def login(key, site, password, *, version=1, tags=(), extra=(), title=None):
    return Obj(
        id=key,
        vault_id="v",
        title=title or f"{key} account",
        version=version,
        tags=tags,
        websites=[Obj(url=site, label="website")],
        fields=[field("username", f"{key}-user@mail.test", "Text"), field("password", password), *extra],
    )


def totp():
    return field("totp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", "Totp", "s1", "one-time password")


def install(monkeypatch, items):
    vault = OnePasswordAdapter(account_name="offline")
    monkeypatch.setattr(vault, "list_vaults", lambda: [VaultRecord("v", "Demo")])
    monkeypatch.setattr(vault, "list_login_overviews", lambda _: items)
    monkeypatch.setattr(vault, "get_items_batch", lambda vid, ids: [i for i in items if i.id in ids])
    monkeypatch.setattr(cli, "_build_vault", lambda *a, **kw: vault)
    monkeypatch.setattr(cli, "resolve_desktop_account", lambda _=None: UUID)
    return vault


@pytest.fixture
def state(tmp_path):
    """State dir with a fresh directory cache, so the guide never downloads anything."""
    cache = tmp_path / "directory"
    cache.mkdir()
    (cache / site_directory.TFA_FILE).write_text(
        json.dumps(
            {
                "delta.example": {"methods": ["totp", "sms"], "documentation": "https://delta.example/2fa"},
                "alpha.example": {"methods": ["totp"], "documentation": "javascript:alert(1)"},
                "theta.example": {},
            }
        )
    )
    (cache / site_directory.PASSKEYS_FILE).write_text(
        json.dumps({"delta.example": {"passwordless": "allowed", "documentation": "https://delta.example/passkeys"}})
    )
    return tmp_path


def run(state, *extra):
    return cli.main(["--state-dir", str(state), "guide", *extra])


def result(out):
    return json.loads(out.strip().splitlines()[-1].removeprefix("RESULT "))


def assert_no_secrets(items, *texts):
    for item in items:
        for f in item.fields:
            if f.id in {"username", "password", "totp"} or f.title.startswith("uplift_"):
                for text in texts:
                    assert f.value not in text


def test_plan_page_and_progress(monkeypatch, state, capsys):
    staged = field("uplift_staged_password", "Staged-Pass-12345", section="s1")
    items = [
        login("alpha", "https://login.alpha.example/signin", SHARED),
        login("beta", "https://beta.example/", SHARED),
        login("gamma", "https://gamma.example/", "abc123"),
        login("delta", "https://www.delta.example/", "Q7v!x9Lm2#pR8tZw4Ke"),
        login("epsilon", "https://epsilon.example/", "Z3k!p8Wq2#mR6tYv9Ld", extra=[totp()]),
        login("zeta", "https://zeta.example/", "N4j!r7Ts2#kP5wXq8Fb", extra=[staged]),
        login("eta", "http://192.168.1.1/admin", "router1"),
        login("theta", "https://theta.example/", "H6m!t3Vz9#qL2xRw5Kc", title="<img src=x onerror=alert(1)>"),
    ]
    install(monkeypatch, items)
    assert run(state, "--offline") == 0
    out = capsys.readouterr().out
    counts = result(out)["counts"]
    assert counts == dict(scanned=8, change=5, urgent=0, upgrade=1, fixed=0, baseline=5, upgraded=0)

    page = state / "guide.html"
    html = page.read_text()
    progress = (state / "guide.json").read_text()
    assert os.stat(page).st_mode & 0o777 == 0o600
    assert os.stat(state / "guide.json").st_mode & 0o777 == 0o600
    assert_no_secrets(items, html, progress, out)

    # Reused pair first, kept together, then the short password; host-level change links.
    assert html.index("alpha account") < html.index("gamma account")
    assert html.index("beta account") < html.index("gamma account")
    assert "These 2 logins share one password" in html
    assert "https://login.alpha.example/.well-known/change-password" in html
    assert f"onepassword://open/i?a={UUID}&amp;v=v&amp;i=alpha" in html
    # Third-party directory links must be https. MFA hint shows for alpha, without the bad link.
    assert "javascript:" not in html
    # Upgrade section: passkey sign-in and authenticator app for delta.
    upgrade = html[html.index("Add a second factor") :]
    assert "delta account" in upgrade and "https://delta.example/passkeys" in upgrade
    assert "sign in with a passkey" in upgrade and "https://delta.example/2fa" in upgrade
    # Protected, unique and strong: nothing to do. Theta's hostile title never reaches the page.
    assert "epsilon account" not in html and "onerror=alert" not in html
    assert html.index("Finish these first") < html.index("zeta account") < html.index("Change these passwords")
    assert "Rotato does not link to this address" in html and "192.168.1.1/.well-known" not in html

    # The person changes both shared passwords and adds an authenticator code to delta.
    items[0].fields[1].value, items[0].version = "Fresh-Unique-Alpha-91", 2
    items[1].fields[1].value, items[1].version = "Fresh-Unique-Beta-47", 2
    items[3].fields.append(totp())
    items[3].version = 2
    assert run(state, "--offline") == 0
    out = capsys.readouterr().out
    assert "Fixed since you started: 2 of 5" in out
    # Alpha's password is fixed, and its site supports an authenticator app, so it moves to the upgrade list.
    assert result(out)["counts"] == dict(scanned=8, change=3, urgent=0, upgrade=1, fixed=2, baseline=5, upgraded=1)
    html = page.read_text()
    upgrade = html[html.index("Add a second factor") : html.index("Fixed since you started")]
    assert "alpha account" in upgrade and "turn on an authenticator app" in upgrade and "javascript:" not in html
    fixed = html[html.index("Fixed since you started") :]
    assert "alpha account" in fixed and "beta account" in fixed and "delta account" in fixed
    assert "2 of 5 fixed" in html
    assert_no_secrets(items, html, (state / "guide.json").read_text(), out)


def test_breached_site_follows_the_password(monkeypatch, state, capsys):
    items = [
        login("a", "https://zz.example/", SHARED),
        login("b", "https://b.example/", SHARED),
        login("c", "https://c.example/", "Unique-Strong-Pass-77"),
    ]
    install(monkeypatch, items)
    assert run(state, "--offline", "--breached-site", "https://www.ZZ.example/login") == 0
    out = capsys.readouterr().out
    assert result(out)["counts"]["urgent"] == 2
    html = (state / "guide.html").read_text()
    assert "You reported this site as breached" in html and "Same password as a breached site" in html
    assert html.index("a account") < html.index("b account")  # the breached site leads its group
    assert "c account" not in html

    # Nothing changed: the warning stays without repeating the flag.
    assert run(state, "--offline") == 0
    assert result(capsys.readouterr().out)["counts"]["urgent"] == 2

    # a gets a new password. b is no longer reused but still holds the breached password.
    items[0].fields[1].value, items[0].version = "Brand-New-For-A-55", 2
    assert run(state, "--offline", "--breached-site", "zz.example") == 0
    counts = result(capsys.readouterr().out)["counts"]
    assert counts["change"] == 1 and counts["urgent"] == 1 and counts["fixed"] == 1
    html = (state / "guide.html").read_text()
    assert "Same password as a breached site" in html and "You reported this site as breached" not in html

    items[1].fields[1].value, items[1].version = "Brand-New-For-B-66", 2
    assert run(state, "--offline") == 0
    counts = result(capsys.readouterr().out)["counts"]
    assert counts["change"] == 0 and counts["fixed"] == 2 and counts["baseline"] == 2

    assert run(state, "--offline", "--restart") == 0
    assert result(capsys.readouterr().out)["counts"]["baseline"] == 0


def test_breach_check_sees_digests_only(monkeypatch, state, capsys):
    items = [
        login("a", "https://a.example/", "Hunter2-Is-Public"),
        login("b", "https://b.example/", "Unique-Strong-Pass-77"),
    ]
    install(monkeypatch, items)
    seen = []
    pwned_digest = hibp_digest(b"Hunter2-Is-Public")

    def fake_check(digests):
        seen.append(set(digests))
        return {pwned_digest}

    monkeypatch.setattr(pwned, "check", fake_check)
    assert run(state, "--check-breaches") == 0
    out = capsys.readouterr().out
    assert result(out)["counts"]["urgent"] == 1
    assert all(re.fullmatch(r"[0-9A-F]{40}", d) for d in seen[0]) and len(seen[0]) == 2
    html = (state / "guide.html").read_text()
    assert "Password found in known breaches" in html and "b account" not in html
    assert pwned_digest not in html + out + (state / "guide.json").read_text()

    # Without a fresh check the finding stays while the item is unchanged, and clears once it changes.
    assert run(state, "--offline") == 0
    assert result(capsys.readouterr().out)["counts"]["urgent"] == 1
    items[0].fields[1].value, items[0].version = "Replaced-Password-88", 2
    assert run(state, "--offline") == 0
    assert result(capsys.readouterr().out)["counts"] == dict(
        scanned=2, change=0, urgent=0, upgrade=0, fixed=1, baseline=1, upgraded=0
    )


def test_guide_refusals(monkeypatch, state, capsys):
    install(monkeypatch, [login("a", "https://a.example/", "abc")])
    assert run(state, "--offline", "--check-breaches") == 1
    assert "--offline makes no network requests" in capsys.readouterr().err
    assert run(state, "--offline", "--output", str(state / "guide.json")) == 1
    assert run(state, "--offline", "--breached-site", "localhost") == 1
    assert run(state, "--offline") == 0
    assert run(state, "--offline", "--vault", "Demo") == 1
    assert "different vault selection" in capsys.readouterr().err
    (state / "guide.json").write_text("{not json")
    assert run(state, "--offline") == 1
    assert "--restart" in capsys.readouterr().err
    assert run(state, "--offline", "--restart") == 0


def test_normalise_sites_and_uuid():
    assert guide.normalise_sites(["https://www.Example.co.uk/login", "example.co.uk", "mail.google.com"]) == (
        "example.co.uk",
        "google.com",
    )
    for bad in ("localhost", "192.168.1.1", "https://[::1]/"):
        with pytest.raises(ValueError):
            guide.normalise_sites([bad])
    assert guide.account_uuid(UUID) == UUID
    assert guide.account_uuid("my.1password.com") == ""


def test_directory_lookup_and_cleaning():
    sites = site_directory.Directory(
        {"example.com": {"methods": ["totp"], "documentation": "https://example.com/2fa"}, "bare.org": {}},
        {
            "accounts.example.com": {"mfa": "allowed", "documentation": 'https://x" onmouseover="alert(1)'},
            "evil.net": {"passwordless": "allowed", "documentation": "http://evil.net/plain"},
        },
    )
    hit = sites.lookup("accounts.example.com", "example.com")
    assert hit.totp and hit.passkey_mfa and not hit.passkey_login
    assert hit.mfa_docs == "https://example.com/2fa" and hit.passkey_docs == ""
    www = sites.lookup("www.example.com", "example.com")
    assert www.totp and www.passkey_mfa  # passkey support comes from the listed sibling accounts.example.com
    bare = sites.lookup("bare.org", "bare.org")
    assert bare.listed and not bare.upgradeable
    assert sites.lookup("evil.net", "evil.net").passkey_docs == ""
    assert not sites.lookup("unlisted.io", "unlisted.io").listed

    # Providers listed only by product subdomain still match their sign-in host.
    google = site_directory.Directory(
        {"mail.google.com": {"methods": ["sms", "totp"]}, "pay.google.com": {"methods": ["sms"]}},
        {"nest.google.com": {"mfa": "allowed"}, "drive.google.com": {"mfa": "allowed", "passwordless": "allowed"}},
    ).lookup("accounts.google.com", "google.com")
    assert google.totp and google.passkey_login
    tenant = site_directory.Directory({"other.github.io": {"methods": ["totp"]}}, {})
    assert not tenant.lookup("mine.github.io", "mine.github.io").listed


class FakeResponse:
    def __init__(self, status=200, text="", body=b"", location=""):
        self.status_code, self.text, self._body = status, text, body
        self.headers = {"Location": location} if location else {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code))

    def iter_content(self, _size):
        yield self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_directory_download_cache_and_fallback(tmp_path):
    class Good:
        def get(self, url, **_):
            return FakeResponse(body=json.dumps({"site.example": {"methods": ["totp"]}}).encode())

    class Down:
        def get(self, url, **_):
            raise requests.ConnectionError("offline")

    cache = tmp_path / "directory"
    empty = site_directory.load(cache, session=Down())
    assert empty.empty and "unavailable" in empty.status
    fresh = site_directory.load(cache, session=Good())
    assert fresh.lookup("site.example", "site.example").totp and fresh.status == "downloaded just now"
    assert os.stat(cache / site_directory.TFA_FILE).st_mode & 0o777 == 0o600
    later = site_directory.load(
        cache, session=Down(), now=os.stat(cache / site_directory.TFA_FILE).st_mtime + 9 * 86400
    )
    assert later.lookup("site.example", "site.example").totp
    assert "9 days old" in later.status and "download failed" in later.status
    assert "unavailable" in site_directory.load(tmp_path / "none", offline=True).status

    # A fresh but damaged cache is replaced when online, and reported when offline.
    (cache / site_directory.TFA_FILE).write_text("{truncated")
    assert "cache unreadable" in site_directory.load(cache, offline=True).status
    repaired = site_directory.load(cache, session=Good())
    assert repaired.status == "downloaded just now" and repaired.lookup("site.example", "site.example").totp


def test_pwned_range_check_uses_prefixes_and_ignores_padding():
    hit = hibp_digest(b"password")
    padded = hibp_digest(b"only-in-padding")
    requested = []

    class Session:
        def get(self, url, *, timeout, headers):
            requested.append((url, headers))
            prefix = url.rsplit("/", 1)[1]
            lines = [f"{hit[5:]}:52373976"] if prefix == hit[:5] else []
            lines.append(f"{padded[5:]}:0")
            return FakeResponse(text="\r\n".join(lines))

    assert pwned.check({hit, padded}, session_factory=Session) == {hit}
    assert sorted(u.rsplit("/", 1)[1] for u, _ in requested) == sorted({hit[:5], padded[:5]})
    assert all(h["Add-Padding"] == "true" for _, h in requested)
    assert pwned.check(set()) == set()
    with pytest.raises(ValueError):
        pwned.check({"password"})

    class Broken:
        def get(self, *a, **kw):
            raise requests.Timeout("slow")

    with pytest.raises(pwned.PwnedCheckError):
        pwned.check({hit}, session_factory=Broken)

    # A proxy page or empty body answering 200 must not read as "no breaches".
    for body in ("<html><body>Blocked by proxy</body></html>", "", f"{hit[5:]}:12\r\ngarbage"):

        class Odd:
            def get(self, *a, text=body, **kw):
                return FakeResponse(text=text)

        with pytest.raises(pwned.PwnedCheckError):
            pwned.check({hit}, session_factory=Odd)


def test_change_link_check_follows_safe_redirects_only():
    well_known = "/.well-known/change-password"
    routes = {
        "https://good.example" + well_known: (302, "/settings/security"),
        "https://good.example/settings/security": (200, ""),
        "https://good.example" + guide.NOT_200_PROBE: (404, ""),
        "https://missing.example" + well_known: (404, ""),
        "https://liar.example" + well_known: (200, ""),
        "https://liar.example" + guide.NOT_200_PROBE: (200, ""),
        # Each of these redirects must be refused before any request is sent to the target.
        "https://literal.example" + well_known: (302, "https://192.168.1.1/"),
        "https://rebind.example" + well_known: (302, "https://127.0.0.1.nip.io/admin"),
        "https://short.example" + well_known: (302, "https://127.1/"),
        "https://mapped.example" + well_known: (302, "https://mapped6.example/"),
        "https://port.example" + well_known: (302, "https://port.example:8443/x"),
        "https://deny.example" + well_known: (302, "https://blocked.example/"),
        "https://plain.example" + well_known: (302, "http://plain.example/"),
        # urllib reads these hosts as good.example or evil.example; requests would connect elsewhere.
        "https://slash.example" + well_known: (302, "https://127.0.0.1\\@good.example/x"),
        "https://slash2.example" + well_known: (302, "https://blocked.example\\@good.example/x"),
        "https://userinfo.example" + well_known: (302, "https://user@evil.example/"),
        "https://idn.example" + well_known: (302, "https://straße.example/"),
    }
    public = {"127.0.0.1.nip.io": ["127.0.0.1"], "127.1": ["127.0.0.1"], "mapped6.example": ["::ffff:10.0.0.1"]}
    visited = []

    class Session:
        def get(self, url, **kw):
            assert kw["allow_redirects"] is False
            visited.append(url)
            status, location = routes.get(url, (500, ""))
            return FakeResponse(status=status, location=location)

    def resolve(host):
        return public.get(host, ["93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"])

    hosts = {"good.example", "missing.example", "liar.example", "literal.example", "rebind.example", "short.example"}
    hosts |= {"mapped.example", "port.example", "deny.example", "plain.example"}
    hosts |= {"slash.example", "slash2.example", "userinfo.example", "idn.example"}
    status = guide.check_change_links(hosts, denied=("blocked.example",), session_factory=Session, resolve=resolve)
    assert status.pop("good.example") is True and status.pop("missing.example") is False
    assert set(status.values()) == {None}
    targets = {"192.168.1.1", "127.0.0.1", "127.1", "mapped6.example", ":8443", "blocked.example", "http://"}
    targets |= {"\\", "%5C", "@", "evil.example", "stra"}
    assert not [url for url in visited for target in targets if target in url]
    assert "https://good.example/x" not in visited  # refused, not quietly rewritten to the urllib host

    # Whatever reaches the session is the checked URL, rebuilt without port, userinfo or fragment.
    assert guide._public_https("https://GOOD.example:443/a?b#c", (), resolve) == "https://good.example/a?b"
    for bad in ("https://good.example\t/", "https://good.example/\x00", "https://good.example:0/"):
        assert guide._public_https(bad, (), resolve) is None

    # A login whose own host resolves privately is never contacted at all.
    assert guide.check_change_links({"intranet.example"}, session_factory=Session, resolve=lambda h: ["10.1.2.3"]) == {
        "intranet.example": None
    }
    assert not [url for url in visited if "intranet" in url]


def test_progress_file_validation_and_relative_output(monkeypatch, state, capsys):
    install(monkeypatch, [login("a", "https://a.example/", "abc")])
    assert run(state, "--offline") == 0
    good = json.loads((state / "guide.json").read_text())
    capsys.readouterr()
    for damage in (
        {"started_at": "not-a-date"},
        {"baseline": {"change": 5, "upgrade": []}},
        {"items": {"v:a": {"version": "4", "carry": []}}},
        {"breached_sites": {"a.example": "2026-12-23T10:00:00+11:00"}},
        {"scope": {"vaults": "Demo"}},
    ):
        (state / "guide.json").write_text(json.dumps(good | damage))
        assert run(state, "--offline") == 1
        assert "--restart" in capsys.readouterr().err
    assert run(state, "--offline", "--restart") == 0

    monkeypatch.chdir(state)
    assert run(state, "--offline", "--output", "relative.html") == 0
    assert result(capsys.readouterr().out)["ok"] is True
    assert (state / "relative.html").exists()


def test_new_login_on_a_declared_breached_site(monkeypatch, state, capsys):
    items = [login("a", "https://zz.example/", "Old-Password-Unique-1")]
    install(monkeypatch, items)
    assert run(state, "--offline", "--breached-site", "zz.example") == 0
    assert result(capsys.readouterr().out)["counts"]["urgent"] == 1

    # A second login on the same site appears later: it is flagged too, until it changes.
    items.append(login("b", "https://login.zz.example/", "Other-Password-Unique-2"))
    assert run(state, "--offline", "--breached-site", "zz.example") == 0
    assert result(capsys.readouterr().out)["counts"]["urgent"] == 2
    for item in items:
        item.fields[1].value += "-changed"
        item.version = 2
    assert run(state, "--offline", "--breached-site", "zz.example") == 0
    counts = result(capsys.readouterr().out)["counts"]
    assert counts["urgent"] == 0 and counts["fixed"] == 2
