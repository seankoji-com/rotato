import runpy
import sys
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

from rotato.watchtower import private_page

SCRIPT = Path(__file__).resolve().parents[1] / ".agents/skills/rotato/scripts/checklist.py"
helper = runpy.run_path(str(SCRIPT))


def report():
    def item(number, size, action="verify_protection"):
        return dict(
            open_item=f"onepassword://open/i?a=private&v=test&i={number}",
            domain=f"example{number}.test",
            actions=[action],
            reuse_count=size,
            reuse_group=number,
            findings=["vulnerable"],
            state="PENDING",
        )

    return private_page({"items": [item(1, 2), item(2, 6, "review_login"), item(3, 1), item(4, 5)]})


def test_closed_scope_and_privacy(tmp_path, monkeypatch):
    source = tmp_path / "report.html"
    output = tmp_path / "out.html"
    source.write_text(report())
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), str(source), str(output), "--expect", "2"])
    helper["main"]()
    html = output.read_text()
    assert html.index("example4.test") < html.index("example1.test")
    assert "example2.test" not in html and "example3.test" not in html
    assert "onepassword:" not in html and "a=private" not in html
    assert output.stat().st_mode & 0o077 == 0
    with pytest.raises(SystemExit):
        helper["main"]()
    assert output.read_text() == html


def test_scope_drift():
    with pytest.raises(ValueError):
        helper["select"](report(), 3)
    for invalid in (report().replace("i=4", "i=1"), report().replace("4 vulnerable", "5 vulnerable"), ""):
        with pytest.raises(ValueError):
            helper["select"](invalid, 2)


@pytest.mark.browser
def test_offline_resume(tmp_path):
    path = tmp_path / "check.html"
    source = report().replace("example4.test", "&lt;img src=x&gt;")
    path.write_text(helper["render"](source, 2, "today"))
    with sync_playwright() as pw:
        if not Path(pw.chromium.executable_path).exists():
            pytest.skip("Chromium unavailable")
        browser = pw.chromium.launch(headless=True)
        page = browser.new_page(offline=True)
        page.goto(path.as_uri())
        assert page.locator("img, a").count() == 0
        assert page.locator("aside").is_hidden()
        page.locator("#row-4").select_option("changed")
        assert page.locator("progress").get_attribute("value") == "0"
        page.locator("#row-1").select_option("verified")
        page.reload()
        assert page.locator("#row-4").input_value() == "changed"
        assert page.locator("progress").get_attribute("value") == "1"
        path.write_text(helper["render"](report(), 2, "today"))
        page.reload()
        assert page.locator("progress").get_attribute("value") == "0"
        browser.close()
