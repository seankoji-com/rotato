"""Synthetic Watchtower remediation. No desktop, network or real credentials."""

import json
from types import SimpleNamespace as Obj

import pytest

from rotato import cli, desktop, watchtower
from rotato.models import AccountState
from rotato.onepassword import OnePasswordAdapter, OnePasswordError, VaultRecord
from rotato.state import StateStore


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(desktop, "dashboard", lambda show: {})


def login(key, *tags, password="sample-secret", site=None):
    return Obj(
        id=key,
        vault_id="v",
        title="private-title",
        version=4,
        tags=tags,
        websites=[Obj(url=site or f"https://{key}.example/login?token=hidden")],
        fields=[Obj(id="password", title="password", field_type="Concealed", value=password)],
    )


def adapter(monkeypatch, items):
    vault = OnePasswordAdapter(account_name="offline")
    monkeypatch.setattr(vault, "list_vaults", lambda: [VaultRecord("v", "Demo")])
    monkeypatch.setattr(vault, "list_login_overviews", lambda _: items)
    monkeypatch.setattr(vault, "get_items_batch", lambda vid, ids: [item for item in items if item.id in ids])
    monkeypatch.setattr(cli, "_build_vault", lambda *args, **kwargs: vault)
    return vault


def test_vulnerable_references():
    account, vault, item = "A" * 26, "b" * 26, "c" * 26
    row = f"{account}:{vault}:{item}"
    assert desktop.parse_vulnerable(row, 1) == {(vault, item): account}
    for data, count in ((row, 2), (row + "\n" + row, 2), ("bad", 1), ("", 0)):
        with pytest.raises(ValueError):
            desktop.parse_vulnerable(data, count)


def test_private_links_without_sdk(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(desktop, "vulnerable_items", lambda _: {("vault", "item"): "account"})
    monkeypatch.setattr(cli, "_build_vault", lambda *a, **kw: pytest.fail("unexpected SDK request"))
    page = tmp_path / "private.html"
    args = ["watchtower", "--vulnerable-only", "1", "--links-only", "--output", str(page)]
    assert cli.main(args) == 0
    assert "onepassword://open/i?a=account&amp;v=vault&amp;i=item" in page.read_text()
    assert "onepassword://" not in capsys.readouterr().out
    assert cli.main([*args, "--manifest", str(tmp_path / "ignored")]) != 0


def test_native_queue_only(tmp_path, monkeypatch, capsys):
    vault = adapter(monkeypatch, [login("first"), login("other")])
    refs = {("v", "first"): "a", ("v", "manual"): "a"}
    monkeypatch.setattr(desktop, "vulnerable_items", lambda n: refs)
    monkeypatch.setattr(
        vault, "list_active_overviews", lambda vid: [Obj(id="manual", vault_id=vid, category="Password")]
    )
    page = tmp_path / "list.html"
    manifest = tmp_path / "plan.json"
    args = [
        "--state-dir",
        str(tmp_path),
        "watchtower",
        "--vulnerable-only",
        "2",
        "--output",
        str(page),
        "--manifest",
        str(manifest),
    ]
    assert cli.main(args) == 0
    counts = json.loads(capsys.readouterr().out.split("RESULT ")[1])["counts"]
    assert counts["matched_logins"] == 1 and counts["actions"]["review_non_login"] == 1
    assert counts["findings"]["vulnerable"] == 2
    targets = cli._load_manifest(manifest)
    assert [t.item_id for t in targets] == ["first"] and targets[0].review_protection
    html = page.read_text()
    assert html.count("onepassword://open/i?") == 2 and "2 matching logins" in html
    assert all(s not in html for s in ("sample-secret", "private-title", "token=hidden", "other.example"))
    assert page.stat().st_mode & 0o777 == 0o600
    monkeypatch.setattr(vault, "list_active_overviews", lambda vid: [])
    assert cli.main(args) != 0 and page.read_text() == html


def test_queue(tmp_path, monkeypatch, capsys):
    tag = "Rotato/Unprotected"
    items = [
        login("first", tag, "Watchtower/weak"),
        login("second", tag, "Rotato/MFA"),
        login("unique", tag, password="unique-secret"),
        login("unknown", "Watchtower/2FA", password="other"),
        login("protected", tag, "Rotato/Passkey", "Watchtower/Weak", password="third"),
        login("unsafe", tag, site="http://unsafe.example", password="fourth"),
    ]
    adapter(monkeypatch, items)
    source = tmp_path / "input.json"
    source.write_text(json.dumps([dict(vault_id="v", item_id="first", findings=[f]) for f in ("vulnerable", "weak")]))
    manifest = tmp_path / "plan.json"
    assert (
        cli.main(
            [
                "--state-dir",
                str(tmp_path),
                "watchtower",
                "--vault",
                "Demo",
                "--findings",
                str(source),
                "--manifest",
                str(manifest),
            ]
        )
        == 0
    )
    report = tmp_path / "watchtower.json"
    data = json.loads(report.read_text())
    rows = {r["item_id"]: r for r in data["items"]}
    assert data["summary"]["scanned"] == 6
    assert rows["first"]["findings"] == ["vulnerable", "reused", "weak"]
    assert rows["first"]["reuse_group"] == rows["second"]["reuse_group"] is not None
    for key in ("second", "protected"):
        assert rows[key]["actions"] == ["manual_password_review"]
    assert rows["unknown"]["actions"] == ["verify_protection", "verify_or_enable_mfa"]
    assert rows["unknown"]["findings"] == ["short", "2fa"]
    assert rows["unsafe"]["actions"] == ["review_login", "manual_password_review"]
    ready = cli._load_manifest(manifest)
    assert [t.item_id for t in ready] == ["first", "unknown", "unique"]
    assert [t.review_protection for t in ready] == [False, True, False]
    assert all(t.audit_version == 4 for t in ready)
    assert "private-title" not in report.read_text() and "https://" not in report.read_text()
    output = capsys.readouterr()
    assert "first" not in output.out
    for path in (manifest, report):
        assert path.stat().st_mode & 0o777 == 0o600
        for secret in ("sample-secret", "unique-secret", "token=hidden"):
            assert secret not in path.read_text() + output.out + output.err
    assert not (tmp_path / "state.sqlite3").exists()


def test_manifest_to_dry_run(monkeypatch, tmp_path, capsys):
    item = login("unique", "Rotato/Unprotected")
    vault = adapter(monkeypatch, [item])
    monkeypatch.setattr(vault, "get_item", lambda *_: item)
    args = ["--state-dir", str(tmp_path)]
    manifest = ["--manifest", str(tmp_path / "ready.json")]
    assert cli.main([*args, "watchtower", "--include-domains", *manifest]) == 0
    report = json.loads((tmp_path / "watchtower.json").read_text())
    assert report["items"][0]["domain"] == "unique.example"
    assert cli.main([*args, "run", *manifest, "--dry-run"]) == 0
    assert "dry_run_eligible" in capsys.readouterr().out
    item.tags = ("Rotato/Unprotected", "Rotato/MFA")
    assert cli.main([*args, "run", *manifest, "--dry-run"]) == 0
    assert "SKIPPED_HAS_MFA" in capsys.readouterr().out


def test_desktop_aggregate(tmp_path, monkeypatch, capsys):
    native = desktop.parse_dashboard(
        "44 Weak passwords: Show Items\nShow 30 Weak Passwords\n"
        "Show 14 Terrible Passwords\n1 Vulnerable password: Show Item\n59 2FA available: Show Items\n"
        "2 Unknown: Show Items"
    )
    assert native == dict(weak=44, strength_weak=30, strength_terrible=14, vulnerable=1, **{"2fa": 59})
    monkeypatch.setattr(desktop, "dashboard", lambda show: native if show else {})
    adapter(monkeypatch, [login("unique")])
    assert cli.main(["--state-dir", str(tmp_path), "watchtower", "--desktop", "--summary-only"]) == 0
    counts = json.loads(capsys.readouterr().out.split("RESULT ")[1])["counts"]
    assert counts["desktop_current_collection"] == native and counts["findings"] == {}
    assert counts["requires_review"] == counts["rotation_candidates"] == 1
    assert not list(tmp_path.iterdir())


def test_untagged_review(tmp_path, monkeypatch, capsys):
    item = login("untagged")
    vault = adapter(monkeypatch, [item])
    monkeypatch.setattr(vault, "get_item", lambda *_: item)
    args = ["--state-dir", str(tmp_path)]
    manifest = ["--manifest", str(tmp_path / "plan.json")]
    assert cli.main([*args, "watchtower", *manifest]) == 0
    assert cli.main([*args, "run", *manifest]) == cli.EXIT_CRASH
    assert cli.main([*args, "run", *manifest, "--confirm-password-only"]) == cli.EXIT_CRASH
    assert cli.main([*args, "run", *manifest, "--dry-run"]) == 0
    assert "verify_protection_before_pilot" in capsys.readouterr().out
    item.tags = ("Rotato/MFA",)
    assert cli.main([*args, "run", *manifest, "--item-id", "untagged", "--confirm-password-only", "--dry-run"]) == 0
    assert "SKIPPED_HAS_MFA" in capsys.readouterr().out


def test_fail_closed(monkeypatch, tmp_path):
    vault = adapter(monkeypatch, [login("first")])
    with pytest.raises(OnePasswordError):
        vault.discover_reused_logins(vaults=("missing",))
    summary = vault.discover_reused_logins()
    with pytest.raises(ValueError, match="unmatched"):
        watchtower.plan(summary, {("wrong", "first"): {"weak"}}, {})
    with pytest.raises(ValueError, match="multiple vaults"):
        watchtower.plan(summary, {}, {("other", "first"): AccountState.PENDING})
    monkeypatch.setattr(vault, "get_items_batch", lambda *_: [])
    with pytest.raises(OnePasswordError, match="Incomplete"):
        vault.discover_reused_logins()
    for flags in (["unknown"], [], ["weak", {}], "weak"):
        path = tmp_path / "bad.json"
        path.write_text(json.dumps([dict(vault_id="v", item_id="i", findings=flags)]))
        with pytest.raises(ValueError):
            watchtower.load_findings(path)


def test_history_and_duplicates(monkeypatch, tmp_path):
    tag = "Rotato/Unprotected"
    items = [
        login("a", tag, site="https://same.example"),
        login("b", tag, site="https://same.example"),
        login("c", tag, password="another"),
        login("d", tag, password="different"),
    ]
    summary = adapter(monkeypatch, items).discover_reused_logins()
    store = StateStore(tmp_path)
    try:
        store.seed_targets(list(summary.targets))
        store.update_account("c", state=AccountState.SKIPPED_LOCKED_OUT)
        store.update_account("d", state=AccountState.COMPLETED_PASSWORD_ROTATED)
    finally:
        store.close()
    report, ready = watchtower.plan(summary, {}, watchtower.read_states(tmp_path))
    assert not ready
    assert report["items"][0]["actions"] == ["resolve_recovery"]
    assert report["summary"]["actions"] == dict(
        resolve_recovery=1, check_duplicate=2, manual_password_review=2, recheck_watchtower=1
    )
