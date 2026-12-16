"""Create an offline, owner-only checklist from Rotato's private priority HTML."""

import argparse
import base64
import hashlib
import os
import re
from datetime import datetime
from html import escape, unescape
from pathlib import Path

ROW = re.compile(
    r'<tr><td><a href="(onepassword://open/i\?[^"]+)">([^<]*) ↗</a></td>'
    r"<td>([^<]*)<small>([^<]*)</small></td></tr>"
)
CHECK = "Check MFA and passkeys before a supervised change"


def select(page, expected):
    header = re.search(r"<h1>(\d+) vulnerable items</h1>", page)
    rows = ROW.findall(page)
    if not header or len(rows) != int(header[1]) or len({unescape(r[0]) for r in rows}) != len(rows):
        raise ValueError("Expected a complete priority report with distinct rows.")
    batch = []
    for number, (_, label, action, details) in enumerate(rows, 1):
        group = re.match(r"Group (\d+) · (\d+) matching logins(?: · |$)", details)
        if action == CHECK and group and int(group[2]) > 1:
            batch.append((int(group[2]), number, group[1], escape(unescape(label))))
    if not batch or len(batch) != expected:
        raise ValueError(f"Found {len(batch)} eligible rows. Check the report and expected count.")
    return sorted(batch, key=lambda row: -row[0])


SCRIPT = """
const rows = [...document.querySelectorAll('select')];
const key = 'rotato-' + document.body.dataset.batch;
const count = document.querySelector('output');
const warning = document.querySelector('aside');
function update() {
  const total = value => rows.filter(row => row.value === value).length;
  count.textContent = total('verified') + ' of ' + rows.length + ' verified · ' +
    total('changed') + ' awaiting verification · ' + total('review') + ' for review';
  document.querySelector('progress').value = total('verified');
}
try {
  const saved = JSON.parse(localStorage.getItem(key) || '{}');
  for (const row of rows) {
    if ([...row.options].some(o => o.value === saved[row.id])) row.value = saved[row.id];
  }
  localStorage.setItem(key, JSON.stringify(saved));
  warning.hidden = true;
} catch { warning.hidden = false; }
document.addEventListener('change', () => {
  update();
  try {
    localStorage.setItem(key, JSON.stringify(Object.fromEntries(rows.map(r => [r.id, r.value]))));
    warning.hidden = true;
  } catch { warning.hidden = false; }
});
update();
"""


def render(page, expected, date):
    batch = select(page, expected)
    key = hashlib.sha256(page.encode()).hexdigest()
    digest = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
    cards = "".join(
        f"""<label><span><strong>{label}</strong><br>Report row {number} · Group {group}
        · {size} matching logins</span><select id="row-{number}">
        <option value="pending">Check account and MFA</option>
        <option value="review">Needs review</option>
        <option value="changed">Saved, verify sign-in</option>
        <option value="verified">Fresh sign-in verified</option></select></label>"""
        for size, number, group, label in batch
    )
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
 content="default-src 'none';style-src 'unsafe-inline';script-src 'sha256-{digest}';base-uri 'none';form-action 'none'">
<title>Rotato | Private checklist</title>
<style>
body{{max-width:780px;margin:auto;padding:24px;font:16px/1.5 system-ui;color:#183544;background:#f6faf9}}
header{{position:sticky;top:0;background:#f6faf9;padding:14px 0;font-weight:600}}
progress{{width:100%;display:block;accent-color:#007662}}
label{{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
padding:16px 0;border-top:1px solid #becfcc;color:#496271;overflow-wrap:anywhere}}
strong{{color:#183544}}select{{font:inherit;padding:8px;max-width:100%}}aside{{color:#993600}}
</style><body data-batch="{key}">
<small>ROTATO / PRIVATE · Source file modified {escape(date)}</small>
<h1>Vulnerable and reused passwords</h1>
<p>Match the account in 1Password and check its MFA, passkeys and recovery options.
Use the service's own settings and save a unique generated password in the matching record.
Keep the current session open while you verify a fresh sign-in. If anything is unclear, mark it for review.</p>
<p>Group sizes include logins outside this list. Your choices stay in this browser profile at this file path.
Clearing browser data can erase them. This page records your checks and makes no account changes.</p>
<header><output aria-live="polite">0 of {expected} verified</output>
<progress max="{expected}" value="0"></progress>
<aside>Progress storage unavailable. Changes may be lost when you close this page.</aside></header>
{cards}<script>{SCRIPT}</script></body></html>"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--expect", type=int, required=True)
    args = parser.parse_args()
    try:
        date = datetime.fromtimestamp(args.report.stat().st_mtime).astimezone().isoformat(timespec="minutes")
        html = render(args.report.read_text(encoding="utf-8"), args.expect, date)
        with open(args.output, "x", encoding="utf-8", opener=lambda p, flags: os.open(p, flags, 0o600)) as out:
            out.write(html)
    except FileExistsError:
        parser.error("Output exists. Reopen it to resume or choose a new path.")
    except UnicodeError:
        parser.error("Expected a UTF-8 HTML report.")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(f"Prepared {args.expect} rows. No account changes.")


if __name__ == "__main__":
    main()
