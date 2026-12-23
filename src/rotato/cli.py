"""Operator CLI for Watchtower remediation and supervised credential rotation."""

from __future__ import annotations

import argparse
import json
import os
import platform
import shlex
import shutil
import signal
import stat
import sys
import tempfile
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from rotato import __version__, desktop, guide, pwned, watchtower
from rotato import directory as site_directory
from rotato import onepassword as onepassword_module
from rotato.browser import PLAYWRITER_DEFAULT_CDP_URL, PlaywrightBrowserFactory, is_local_cdp_url, redact_cdp_url
from rotato.captcha_solver import LocalModelCaptchaSolver
from rotato.config import (
    DEFAULT_CONFIG_DIR,
    RotatoConfig,
    load_config,
    render_example_config,
    resolve_config_path,
)
from rotato.harness import UpliftHarness, halt_explanation
from rotato.llm_client import (
    CLI_PLANNER_PRESETS,
    FallbackPlanner,
    OpenAICompatiblePlanner,
    SubprocessCLIPlanner,
    resolve_planner_preset,
)
from rotato.models import ENGINE_VERSION, AccountState, AccountTarget, RunPolicy
from rotato.onepassword import (
    DesktopAuthError,
    NoAccountError,
    OnePasswordAdapter,
    OnePasswordError,
    SdkMissingError,
    resolve_desktop_account,
)
from rotato.state import RunLockError, StateStore, acquire_run_lock, parse_state
from rotato.vault import VaultAdapter

EXIT_OK = 0
EXIT_CRASH = 1
EXIT_USAGE = 2
EXIT_HALTED = 3

DEFAULT_KEY_FILES: tuple[Path, ...] = (DEFAULT_CONFIG_DIR / "llm.key",)

STATE_ADVICE: dict[str, str] = {
    "NEEDS_HUMAN_RECOVERY": "Sign in by hand. Your vault holds both the old password and `uplift_staged_password`.",
    "STAGED_UNVERIFIED": (
        "Unproven change. Try `uplift_staged_password` first, then the saved password (or check `uplift_staged_totp`)."
    ),
    "DOMAIN_UPDATED": (
        "Login redirected to a new HTTPS domain; added that URL to 1Password (no password typed yet). "
        "Re-run `rotato discover` and `rotato run` to rotate on the updated domain."
    ),
    "SKIPPED_CAPTCHA": (
        "Bot protection the local model could not solve. Re-run with --pause-on-captcha to solve "
        "interactively in Chrome, or --no-llm-captcha to skip the model attempt."
    ),
    "SKIPPED_MFA_CHALLENGE": "The site asked for a second factor. Rotate by hand.",
    "SKIPPED_LOGIN_REJECTED": "The site refused the saved credentials (archivable via `rotato archive-dead`).",
    "SKIPPED_LOCKED_OUT": "The site reported a lockout or disabled account. Left untouched for manual recovery.",
    "SKIPPED_LOGIN_NOT_FOUND": "No sign-in form found. The site may have changed, or uses single sign-on.",
    "SKIPPED_OFF_DOMAIN": "Redirected to a denied or generic third-party identity provider; URL was not auto-added.",
    "SKIPPED_UNREACHABLE": "The site did not answer (dead DNS is archivable via `rotato archive-dead`).",
    "SKIPPED_UNSUPPORTED_AUTH": "Possible SSO, phone-only login, or incomplete vault entry. Left untouched for review.",
    "FAILED_NO_CHANGE": (
        "Signed in but could not change the password automatically. "
        "Any typed candidate is archived in `uplift_unused_password`."
    ),
    "FAILED_TRANSIENT": "Interrupted by an infrastructure problem. The next run retries it.",
}


def _emit_result(payload: dict[str, Any], *, human_on_tty: bool = False) -> None:
    """Last stdout line, machine-readable. The TUI and scripts read this instead of the exit code.

    Commands whose human output already says everything pass `human_on_tty`: they skip the line when stdout
    is a terminal, unless ROTATO_RESULT=1. Pipes and files (the TUI, scripts, tests) always get it. Other
    commands print it everywhere, because for some (watchtower --links-only) it is the only output.
    """
    if human_on_tty and sys.stdout.isatty() and os.environ.get("ROTATO_RESULT") != "1":
        return
    print("RESULT " + json.dumps(payload, sort_keys=True), flush=True)


def _interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _status(text: str = "") -> None:
    """One transient status line on a terminal; empty text clears it. Silent when stderr is not a terminal."""
    if sys.stderr.isatty():
        sys.stderr.write("\r\033[K" + text)
        sys.stderr.flush()


def _load_manifest(path: Path) -> list[AccountTarget]:
    data = json.loads(path.read_text(encoding="utf-8"))
    raw_targets = data.get("targets", data) if isinstance(data, dict) else data
    return [AccountTarget.from_dict(item) for item in raw_targets]


def _save_manifest(path: Path, summary_dict: dict[str, Any]) -> None:
    _save_private(path, json.dumps(summary_dict, indent=2, sort_keys=True))


def _save_private(path: Path, content: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(content)
            f.write("\n")
            f.close()
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def _select(args: argparse.Namespace) -> list[AccountTarget] | None:
    targets = _load_manifest(Path(args.manifest))
    if getattr(args, "item_id", None):
        targets = [t for t in targets if t.item_id == args.item_id]
        if not targets:
            print(f"Error: item_id {args.item_id!r} not found in manifest", file=sys.stderr)
            return None
    return targets


def _plausible_key(value: str) -> bool:
    cleaned = value.strip()
    if len(cleaned) < 8:
        return False
    lowered = cleaned.lower()
    if cleaned in {"...", "changeme", "placeholder"} or lowered.startswith("your-") or lowered.startswith("<"):
        return False
    return True


def resolve_llm_key(key_file: str | None) -> str:
    """Resolve an optional LLM API key without ever putting it on a command line.

    Precedence: explicit ``--llm-key-file`` / config ``key_file`` -> ``ROTATO_LLM_API_KEY`` ->
    ``OPENAI_API_KEY`` -> ``~/.config/rotato/llm.key``. Returns ``""`` when none is configured
    (valid for local servers such as Ollama or llama.cpp that require no auth).
    """
    candidates: list[Path] = [Path(key_file).expanduser()] if key_file else []
    if not key_file:
        for env_name in ("ROTATO_LLM_API_KEY", "OPENAI_API_KEY"):
            env_value = os.environ.get(env_name, "").strip()
            if _plausible_key(env_value):
                return env_value
    candidates.extend(DEFAULT_KEY_FILES)
    for path in candidates:
        try:
            value = path.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if _plausible_key(value):
            return value
    return ""


def _build_vault(args: argparse.Namespace, cfg: RotatoConfig, *, dry_run: bool = False) -> VaultAdapter:
    backend = (getattr(args, "vault_backend", None) or cfg.vault_backend or "onepassword").lower()
    if backend == "onepassword":
        account = getattr(args, "op_account", None) or cfg.op_account
        return OnePasswordAdapter(account_name=account, dry_run=dry_run)
    raise ValueError(f"Unsupported vault backend {backend!r}. Rotato uses 1Password DesktopAuth ('onepassword').")


def _merge_denied(cfg: RotatoConfig, cli_values: list[str] | None) -> tuple[str, ...]:
    return tuple(dict.fromkeys((*cfg.deny_domains, *(cli_values or ()))))


def _merge_allowed(cfg: RotatoConfig, cli_values: list[str] | None) -> tuple[str, ...]:
    return tuple(dict.fromkeys((*cfg.allow_domains, *(cli_values or ()))))


def _planner(
    args: argparse.Namespace,
    cfg: RotatoConfig,
    model: str | None,
) -> OpenAICompatiblePlanner | SubprocessCLIPlanner | FallbackPlanner | None:
    if getattr(args, "no_llm", False):
        return None

    raw_cmd = getattr(args, "planner_cmd", None)
    if raw_cmd:
        cmd_argv = tuple(shlex.split(raw_cmd))
    else:
        cmd_argv = cfg.planner_cmd

    if cmd_argv:
        return SubprocessCLIPlanner(cmd_argv)

    preset = getattr(args, "planner_preset", None) or cfg.planner_preset
    if preset:
        return SubprocessCLIPlanner(resolve_planner_preset(preset), name=f"preset:{preset.lower()}")

    if not model:
        return None

    api_key = resolve_llm_key(getattr(args, "llm_key_file", None) or cfg.llm_key_file)
    base_url = getattr(args, "llm_url", None) or cfg.llm_base_url
    effort = getattr(args, "reasoning_effort", cfg.llm_reasoning_effort)
    trusted_hosts = tuple(dict.fromkeys((*cfg.llm_trusted_hosts, *(getattr(args, "trusted_llm_host", None) or ()))))
    allow_remote = bool(getattr(args, "allow_remote_llm", False) or cfg.llm_allow_remote)
    allow_paid = bool(getattr(args, "allow_paid_models", False) or cfg.llm_allow_paid_models)

    def _make_client(model_name: str) -> OpenAICompatiblePlanner:
        return OpenAICompatiblePlanner(
            base_url=base_url,
            model=model_name,
            api_key=api_key,
            reasoning_effort=effort,
            trusted_hosts=trusted_hosts,
            allow_remote=allow_remote,
            allow_paid_models=allow_paid,
        )

    primary = _make_client(model)
    if getattr(args, "no_fallback", False):
        return primary
    raw_fallbacks = getattr(args, "fallback_model", None)
    fallback_names: list[str] = list(raw_fallbacks) if raw_fallbacks else list(cfg.llm_fallback_models)
    chain: list[OpenAICompatiblePlanner] = [primary]
    seen = {model.strip().lower()}
    for fb in fallback_names:
        fb_clean = (fb or "").strip()
        if not fb_clean or fb_clean.lower() in seen:
            continue
        seen.add(fb_clean.lower())
        chain.append(_make_client(fb_clean))
    return FallbackPlanner(chain) if len(chain) > 1 else primary


def _progress_writer(state_dir: Path, phase: str):
    progress_path = state_dir / "progress.json"
    lock = threading.Lock()

    def write(done: int, total: int, label: str) -> None:
        with lock:
            progress_path.write_text(
                json.dumps({"active": True, "phase": phase, "done": done, "total": total, "label": label}),
                encoding="utf-8",
            )
            print(f"    {label}", file=sys.stderr, flush=True)

    def clear() -> None:
        try:
            progress_path.unlink(missing_ok=True)
        except OSError:
            pass

    return write, clear


def cmd_config_init(args: argparse.Namespace, _cfg: RotatoConfig) -> int:
    text = render_example_config()
    if args.stdout:
        print(text, end="")
        return EXIT_OK
    dest = resolve_config_path(args.config)
    if dest.exists() and not args.force:
        print(f"Config already exists at {dest} (pass --force to overwrite or --stdout to preview).", file=sys.stderr)
        return EXIT_USAGE
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(text, encoding="utf-8")
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    print(f"Wrote starter config to {dest}")
    return EXIT_OK


def cmd_auth_check(args: argparse.Namespace, cfg: RotatoConfig) -> int:
    vault = _build_vault(args, cfg)
    try:
        ok, message = vault.health()
        print(json.dumps({"ok": ok, "message": message}))
        return EXIT_OK if ok else EXIT_HALTED
    finally:
        vault.close()


def _check_playwright_chromium() -> tuple[bool, str]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False, "playwright not installed"
    try:
        with sync_playwright() as pw:
            exe = Path(pw.chromium.executable_path)
            if exe.is_file():
                return True, f"Chromium installed ({exe.name})"
            return False, "Chromium binary missing (run `uv run playwright install chromium`)"
    except Exception as exc:  # noqa: BLE001
        return False, f"Playwright check failed: {type(exc).__name__}"


def cmd_doctor(args: argparse.Namespace, cfg: RotatoConfig) -> int:
    """Read-only environment health check (1Password DesktopAuth, Chromium, state dir, planner, TUI)."""
    checks: list[dict[str, Any]] = []

    py_ver = platform.python_version()
    py_ok = sys.version_info >= (3, 11)
    checks.append({"name": "python", "ok": py_ok, "detail": f"Python {py_ver}"})

    cfg_path = resolve_config_path(args.config)
    cfg_detail = (
        f"{cfg_path} (loaded)" if cfg_path.is_file() else f"{cfg_path} (using defaults; run `rotato config-init`)"
    )
    checks.append({"name": "config", "ok": True, "detail": cfg_detail})

    state_dir = Path(args.state_dir).expanduser()
    if state_dir.exists():
        mode = stat.S_IMODE(state_dir.stat().st_mode)
        perms_ok = (mode & 0o077) == 0
        checks.append(
            {
                "name": "state_dir",
                "ok": perms_ok,
                "detail": f"{state_dir} (mode {oct(mode)})" + ("" if perms_ok else " — expected 0700"),
            }
        )
    else:
        checks.append({"name": "state_dir", "ok": True, "detail": f"{state_dir} (will be created with mode 0700)"})

    if args.skip_vault:
        checks.append({"name": "onepassword", "ok": True, "detail": "skipped (--skip-vault)"})
    else:
        vault = _build_vault(args, cfg)
        try:
            op_ok, op_msg = vault.health()
        finally:
            vault.close()
        checks.append({"name": "onepassword", "ok": op_ok, "detail": op_msg})

    pw_ok, pw_msg = _check_playwright_chromium()
    checks.append({"name": "playwright", "ok": pw_ok, "detail": pw_msg})

    planner = _planner(args, cfg, args.model)
    if planner is None:
        checks.append({"name": "planner", "ok": True, "detail": "deterministic-only (--no-llm)"})
    elif args.check_planner:
        pl_ok, pl_msg = planner.health()
        checks.append({"name": "planner", "ok": pl_ok, "detail": pl_msg})
    else:
        checks.append(
            {
                "name": "planner",
                "ok": True,
                "detail": f"configured: {getattr(planner, 'model', 'custom')} (pass --check-planner to probe)",
            }
        )

    tui_bin = shutil.which("rotato-tui")
    tui_detail = f"found at {tui_bin}" if tui_bin else "not on PATH (optional; install via Homebrew or `make tui`)"
    checks.append({"name": "tui", "ok": True, "detail": tui_detail})

    all_ok = all(item["ok"] for item in checks)
    payload = {"ok": all_ok, "version": __version__, "engine_version": ENGINE_VERSION, "checks": checks}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Rotato v{__version__} (engine v{ENGINE_VERSION}) doctor")
        for item in checks:
            mark = "OK  " if item["ok"] else "FAIL"
            print(f"  [{mark}] {item['name']:<12} {item['detail']}")
    _emit_result(
        {
            "command": "doctor",
            "ok": all_ok,
            "summary": (
                f"Doctor: {sum(1 for c in checks if c['ok'])}/{len(checks)} checks passed."
                if all_ok
                else f"Doctor found {sum(1 for c in checks if not c['ok'])} issue(s)."
            ),
        }
    )
    return EXIT_OK if all_ok else EXIT_HALTED


def cmd_vaults(args: argparse.Namespace, cfg: RotatoConfig) -> int:
    vault = _build_vault(args, cfg)
    try:
        vaults = [{"id": v.vault_id, "name": v.name} for v in vault.list_vaults()]
        print(json.dumps(vaults))
        return EXIT_OK
    finally:
        vault.close()


def cmd_watchtower(args: argparse.Namespace, cfg: RotatoConfig) -> int:
    if args.vulnerable_only is not None and (args.vault or args.findings):
        raise ValueError("Use the complete desktop collection without --vault or --findings")
    if args.summary_only and (args.output or args.manifest or args.include_domains):
        raise ValueError("Summary-only mode cannot write reports or manifests")
    if args.desktop and args.vault:
        raise ValueError("Desktop counts refer to the current collection. Omit --vault or --desktop.")
    directory = Path(args.state_dir).expanduser()
    default_name = "vulnerable.json" if args.vulnerable_only is not None else "watchtower.json"
    report = Path(args.output).expanduser() if args.output else directory / default_name
    if args.links_only and (
        args.vulnerable_only is None
        or args.manifest
        or args.summary_only
        or args.include_domains
        or report.suffix.lower() != ".html"
    ):
        raise ValueError("Use --links-only with --vulnerable-only COUNT and --output PATH.html only")
    manifest = Path(args.manifest).expanduser() if args.manifest else None
    source = Path(args.findings).expanduser() if args.findings else None
    paths = [p.resolve() for p in (report, manifest, source) if p is not None]
    if len(set(paths)) != len(paths):
        raise ValueError("Use distinct paths for findings, report and rotation manifest")
    for output in (report, manifest):
        if output and output.name in {
            "state.sqlite3",
            "state.sqlite3-wal",
            "state.sqlite3-shm",
            ".run.lock",
            "audit.jsonl",
            "progress.json",
        }:
            raise ValueError("Choose an output path outside Rotato's internal state files")
    try:
        supplied = watchtower.load_findings(source) if source else {}
    except (ValueError, OSError) as exc:
        raise ValueError("Invalid findings file. Supply vault_id, item_id and recognised findings only.") from exc
    refs = desktop.vulnerable_items(args.vulnerable_only) if args.vulnerable_only is not None else {}
    if args.links_only:
        rows = [
            {
                "open_item": watchtower.item_link(account, vid, iid),
                "actions": ["review_login"],
                "reuse_count": 0,
                "state": "PENDING",
                "findings": ["vulnerable"],
            }
            for (vid, iid), account in refs.items()
        ]
        _save_private(report, watchtower.private_page({"items": rows}))
        _emit_result(
            {
                "command": "watchtower",
                "ok": True,
                "counts": {"native_vulnerable": len(rows), "vaults": len({v for v, _ in refs})},
                "summary": f"{len(rows)} desktop links. No SDK verification or rotation manifest.",
            }
        )
        return EXIT_OK
    if refs:
        supplied = {key: {"vulnerable"} for key in refs}
    native = {} if refs or args.vault or args.no_desktop else desktop.dashboard(args.desktop)
    if args.desktop and not native:
        raise ValueError("Open Watchtower in unlocked 1Password for Mac. Check Accessibility and Swift availability.")
    vault = _build_vault(args, cfg, dry_run=True)
    try:
        summary = vault.discover_reused_logins(
            vaults=tuple(args.vault or ()),
            extra_denied_domains=_merge_denied(cfg, args.deny_domain),
            include_all_in_scope=True,
        )
        scanned = summary.total_logins_scanned
        if refs:
            summary = watchtower.vulnerable_scope(summary, refs, vault)
    finally:
        vault.close()
    if not summary.total_logins_scanned:
        raise ValueError("No active Logins scanned. Check vault access and selection.")
    result, ready = watchtower.plan(summary, supplied, watchtower.read_states(directory))
    counts = result["summary"]
    if refs:
        counts.update(
            native_vulnerable=len(refs),
            active_logins_scanned=scanned,
            matched_vaults=len({key[0] for key in refs}),
            matched_logins=sum(not i.manual_item for i in summary.audit),
        )
        for row in result["items"]:
            vid, iid = row["vault_id"], row["item_id"]
            row["open_item"] = watchtower.item_link(refs[vid, iid], vid, iid)
    counts["desktop_current_collection"] = native or None
    if args.include_domains:
        domains = {(i.vault_id, i.item_id): i.registrable_domain for i in summary.audit}
        for row in result["items"]:
            row["domain"] = domains[row["vault_id"], row["item_id"]]
    if not args.summary_only:
        if refs and report.suffix.lower() == ".html":
            _save_private(report, watchtower.private_page(result))
        else:
            _save_manifest(report, result)
    if manifest:
        _save_manifest(
            manifest,
            {
                "total_logins_scanned": summary.total_logins_scanned,
                "reused_across_hosts_count": summary.reused_across_hosts_count,
                "skipped_out_of_scope": summary.skipped_out_of_scope,
                "skipped_has_mfa": summary.skipped_has_mfa,
                "eligible_target_count": len(ready),
                "targets": [t.to_dict() for t in ready],
            },
        )
    print(json.dumps(counts if args.summary_only else {"report": str(report), **counts}, indent=2))
    _emit_result(
        {
            "command": "watchtower",
            "ok": True,
            "counts": counts,
            "summary": f"{counts['actionable']} items to review. {len(ready)} candidates, "
            f"{counts['requires_review']} need protection checks. "
            + ("Verified desktop list." if refs else "Desktop counts included." if native else "Local checks only."),
        }
    )
    return EXIT_OK


INTERNAL_STATE_FILES = frozenset(
    {
        "state.sqlite3",
        "state.sqlite3-wal",
        "state.sqlite3-shm",
        ".run.lock",
        "audit.jsonl",
        "progress.json",
        "guide.json",
        "links.json",
    }
)


def _guide_vault_error(exc: OnePasswordError) -> Exception:
    """Turn 1Password failures into the next thing the person should do."""
    if isinstance(exc, NoAccountError):
        return ValueError(
            "Rotato needs to know which 1Password account to read. Run "
            'rotato guide --account "NAME" with the account name shown in the 1Password sidebar '
            "(or its sign-in address). Rotato remembers it for next time."
        )
    if isinstance(exc, SdkMissingError):
        return ValueError(
            "This install has no 1Password support. Reinstall with: uv tool install 'rotato[onepassword]'"
        )
    if isinstance(exc, DesktopAuthError):
        return ValueError(
            "Couldn't connect to 1Password. Unlock the 1Password app, turn on Settings > Developer > "
            "Integrate with other apps, and approve Rotato if 1Password asks. Then run rotato guide again."
            + (f"\n1Password said: {exc.detail}" if exc.detail else "")
        )
    return exc


def _remember_account(account: str, cfg: RotatoConfig) -> str:
    """Save an explicitly chosen account for later runs. A convenience: it never fails the run."""
    if cfg.op_account or os.environ.get("OP_ACCOUNT", "").strip():
        # Those settings win over the saved file, so saving would not change the next run.
        return (
            "Used that account for this run. Your Rotato config or OP_ACCOUNT setting still chooses the account "
            "on later runs."
        )
    path = onepassword_module.ACCOUNT_CONFIG_PATH
    try:
        if path.read_text(encoding="utf-8").strip() == account:
            return ""
    except OSError:
        pass
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        _save_private(path, account)
    except OSError as exc:
        return f"Couldn't save the account for next time ({exc.strerror or type(exc).__name__}). Pass --account again."
    return f"Saved {account!r} as your 1Password account for next time ({path})."


def _guide_notices(*, offline: bool, check_breaches: bool, breach_failure: str, directory_empty: bool) -> list[str]:
    notices = []
    if breach_failure:
        notices.append(
            f"The breach check didn't finish: {breach_failure.rstrip('.')}. So this run didn't look for passwords "
            "in known breaches. Earlier breach findings stay until those passwords change. Run rotato guide again "
            "later."
        )
    elif not check_breaches:
        notices.append(
            "The breach check was off for this run"
            + (" (offline)" if offline else "")
            + ", so it didn't look for passwords in known breaches. Earlier breach findings stay until those "
            "passwords change." + (" Run rotato guide without --offline to include it." if offline else "")
        )
    if directory_empty:
        notices.append(
            "Second-factor data isn't available yet, so this page can't suggest where to add passkeys or "
            "authenticator apps. Run rotato guide once while online to download it."
        )
    return notices


def _guide_summary(
    plan: guide.Guide, *, breach_checked: bool, link_counts: tuple[int, int] | None, sites_status: str
) -> list[str]:
    p = plan.progress
    to_change = len(plan.change) + len(plan.finish)
    title, lede, finished = guide.headline(plan)
    lines = [f"{title}. {lede}"]
    if not p.first_run and p.change_total and not finished:
        line = f"Since {guide.started_on(p)}: {len(p.change_fixed)} of {p.change_total} risky passwords changed"
        if p.upgrade_total:
            line += f", {len(p.upgrade_done)} of {p.upgrade_total} second factors added"
        lines.append(line + ".")
    first = (plan.finish or plan.change or [None])[0]
    if first is not None:
        why = guide.REASON_TEXT.get(first.reasons[0], "") if first.reasons else ""
        if first.reasons and first.reasons[0] == "reused":
            why = f"same password on {first.reuse_count} logins"
        # Titles come from the vault: drop control characters so a title cannot drive the terminal.
        label = "".join(ch for ch in first.label if ch.isprintable())[:80]
        lines.append(f"Next up: {label}" + (f" ({why[:1].lower() + why[1:]})" if why else "") + ".")
    if plan.upgrade and to_change:
        lines.append(f"Then add a second factor to {guide.plural(len(plan.upgrade), 'login')}.")
    if breach_checked:
        found = sum("vulnerable" in e.reasons for e in (*plan.finish, *plan.change))
        lines.append(
            "Breach check: "
            + (f"{guide.plural(found, 'password')} found in known breaches. " if found else "no breached passwords. ")
            + "Only the first 5 characters of each password's hash left this device."
        )
    if link_counts and link_counts[0]:
        checked, missing = link_counts
        lines.append(
            f"Change links: checked {guide.plural(checked, 'site')}"
            + (
                f"; {missing} {'has' if missing == 1 else 'have'} no shortcut, so "
                f"{'its card opens' if missing == 1 else 'their cards open'} the site instead."
                if missing
                else "."
            )
        )
    lines.extend(f"Note: {n}" for n in plan.notices)
    lines.append(f"Second-factor data: {sites_status}.")
    return lines


def cmd_guide(args: argparse.Namespace, cfg: RotatoConfig) -> int:
    """Write the private step-by-step plan. Reads the vault only; never signs in to a site."""
    if args.offline and (args.check_breaches or args.check_links or args.refresh_directory):
        raise ValueError(
            "--offline makes no network requests. Drop --check-breaches, --check-links or --refresh-directory."
        )
    check_breaches = not args.offline if args.check_breaches is None else args.check_breaches
    check_links = not args.offline if args.check_links is None else args.check_links
    open_page = _interactive() if args.open is None else args.open
    account_name = (args.account or "").strip()
    if args.account is not None and not account_name:
        raise ValueError("--account needs a name: the account name shown in the 1Password sidebar.")
    if account_name:
        args.op_account = account_name
    state_dir = Path(args.state_dir).expanduser().resolve()
    progress_path = state_dir / "guide.json"
    page = Path(args.output).expanduser().resolve() if args.output else state_dir / "guide.html"
    if page.suffix.lower() != ".html" or page.name in INTERNAL_STATE_FILES:
        raise ValueError("Choose an .html output path outside Rotato's internal state files")
    breached = guide.normalise_sites(args.breached_site or ())
    try:
        supplied = watchtower.load_findings(Path(args.findings).expanduser()) if args.findings else {}
    except (ValueError, OSError) as exc:
        raise ValueError("Invalid findings file. Supply vault_id, item_id and recognised findings only.") from exc
    snapshot = None if args.restart else guide.load_snapshot(progress_path)
    sites = site_directory.load(state_dir / "directory", offline=args.offline, refresh=args.refresh_directory)

    breach_failure = ""

    def breach_check(digests: set[str]) -> set[str]:
        # A failed lookup must not cost the whole scan: plan from the vault and say what was skipped.
        nonlocal breach_failure
        _status("Checking passwords against Have I Been Pwned…")
        try:
            return pwned.check(digests)
        except pwned.PwnedCheckError as exc:
            breach_failure = str(exc)
            return set()
        finally:
            _status()

    try:
        vault = _build_vault(args, cfg, dry_run=True)
        try:
            summary = vault.discover_reused_logins(
                vaults=tuple(args.vault or ()),
                extra_denied_domains=_merge_denied(cfg, args.deny_domain),
                include_all_in_scope=True,
                breach_check=breach_check if check_breaches else None,
                progress_cb=lambda done, total: _status(f"Reading 1Password: {done} of {total} logins"),
            )
        finally:
            _status()
            vault.close()
    except OnePasswordError as exc:
        raise _guide_vault_error(exc) from None
    if not summary.total_logins_scanned:
        raise ValueError("No active Logins scanned. Check vault access and selection.")
    saved_account = _remember_account(account_name, cfg) if account_name else ""
    try:
        account = guide.account_uuid(resolve_desktop_account(getattr(args, "op_account", None) or cfg.op_account))
    except OnePasswordError:
        account = ""

    breach_checked = check_breaches and not breach_failure
    plan, progress = guide.build(
        summary,
        directory=sites,
        snapshot=snapshot,
        scope={"vaults": sorted({v.strip().lower() for v in args.vault or () if v.strip()})},
        breached_sites=breached,
        supplied=supplied,
        breach_checked=breach_checked,
        account=account,
    )
    if breach_failure:
        plan.breach_status = "lookup failed this run"
    plan.notices = _guide_notices(
        offline=args.offline,
        check_breaches=check_breaches,
        breach_failure=breach_failure,
        directory_empty=sites.empty,
    )
    link_counts = None
    if check_links:
        hosts = {e.host for e in (*plan.finish, *plan.change) if e.linkable}
        links_path = state_dir / "links.json"
        now = datetime.now().astimezone()
        cache = guide.load_link_cache(links_path, now)
        known = {h: cache[h]["works"] for h in hosts if h in cache}
        if hosts - known.keys():
            _status(f"Checking change-password links for {guide.plural(len(hosts - known.keys()), 'site')}…")
        try:
            probed = guide.check_change_links(hosts - known.keys(), denied=_merge_denied(cfg, args.deny_domain))
        finally:
            _status()
        stamp = now.isoformat(timespec="seconds")
        cache.update({h: {"works": v, "checked_at": stamp} for h, v in probed.items() if v is not None})
        if hosts:
            _save_private(links_path, json.dumps(cache, indent=2, sort_keys=True))
        status = {**known, **probed}
        guide.attach_links(plan, status)
        link_counts = (len(hosts), sum(v is False for v in status.values()))
    _save_private(page, guide.render(plan))
    _save_private(progress_path, json.dumps(progress, indent=2, sort_keys=True))

    lines = _guide_summary(plan, breach_checked=breach_checked, link_counts=link_counts, sites_status=sites.status)
    opened = False
    if open_page:
        import webbrowser

        opened = webbrowser.open(page.as_uri())
    lines.append(f"Your guide: {page.as_uri()}" + (" (opened in your browser)" if opened else ""))
    if plan.change or plan.finish:
        lines.append("Work down the page, then run `rotato guide` again. It re-scans the vault to confirm each fix.")
    elif plan.upgrade:
        lines.append("Run `rotato guide` again after adding second factors to see them confirmed.")
    else:
        lines.append("Run `rotato guide` again after the next breach news. To start a fresh plan, add --restart.")
    if saved_account:
        lines.append(saved_account)
    print("\n".join(lines))
    p = plan.progress
    to_change = len(plan.change) + len(plan.finish)
    _emit_result(
        {
            "command": "guide",
            "ok": True,
            "counts": {
                "scanned": plan.scanned,
                "change": to_change,
                "urgent": sum(e.tier <= 1 for e in plan.change),
                "upgrade": len(plan.upgrade),
                "fixed": len(p.change_fixed),
                "baseline": p.change_total,
                "upgraded": len(p.upgrade_done),
            },
            "summary": lines[0],
        },
        human_on_tty=True,
    )
    return EXIT_OK


def cmd_discover(args: argparse.Namespace, cfg: RotatoConfig) -> int:
    vault = _build_vault(args, cfg)
    state_dir = Path(args.state_dir).expanduser()
    state_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(state_dir, 0o700)
    except OSError:
        pass
    write, clear = _progress_writer(state_dir, "discover")

    def on_progress(done: int, total: int) -> None:
        pct = int((done / total) * 100) if total > 0 else 0
        write(done, total, f"Scanning vaults: {done}/{total} ({pct}%)")

    on_progress(0, 0)
    try:
        summary = vault.discover_reused_logins(
            vaults=tuple(args.vault or ()),
            extra_denied_domains=_merge_denied(cfg, args.deny_domain),
            include_all_in_scope=not args.reused_only,
            progress_cb=on_progress,
        )
    finally:
        clear()
        vault.close()
    out_path = Path(args.manifest).expanduser()
    counts = {
        "total_logins_scanned": summary.total_logins_scanned,
        "reused_across_hosts_count": summary.reused_across_hosts_count,
        "skipped_out_of_scope": summary.skipped_out_of_scope,
        "skipped_has_mfa": summary.skipped_has_mfa,
        "eligible_target_count": len(summary.targets),
    }
    _save_manifest(out_path, {**counts, "targets": [t.to_dict() for t in summary.targets]})
    print(json.dumps({"manifest": str(out_path), **counts}, indent=2))
    _emit_result(
        {
            "command": "discover",
            "ok": True,
            "summary": f"Found {len(summary.targets)} eligible logins "
            f"({summary.reused_across_hosts_count} with a reused password).",
        }
    )
    return EXIT_OK


def _captcha_solver(args: argparse.Namespace, cfg: RotatoConfig) -> LocalModelCaptchaSolver | None:
    """Build the CAPTCHA handoff solver; None when disabled or the endpoint is untrusted.

    Uses a dedicated [captcha]/ROTATO_CAPTCHA_* endpoint when configured,
    otherwise the same local planner endpoint. Model resolution mirrors the
    planner: CLI flag > config override > --model/config default.
    """
    if getattr(args, "no_llm", False) or getattr(args, "no_llm_captcha", False):
        return None
    model = (
        getattr(args, "captcha_model", None) or cfg.llm_captcha_model or getattr(args, "model", None) or cfg.llm_model
    )
    base_url = (
        getattr(args, "captcha_url", None)
        or cfg.llm_captcha_base_url
        or getattr(args, "llm_url", None)
        or cfg.llm_base_url
    )
    api_key = resolve_llm_key(getattr(args, "llm_key_file", None) or cfg.llm_key_file)
    trusted_hosts = tuple(dict.fromkeys((*cfg.llm_trusted_hosts, *(getattr(args, "trusted_llm_host", None) or ()))))
    allow_remote = bool(getattr(args, "allow_remote_llm", False) or cfg.llm_allow_remote)
    allow_paid = bool(getattr(args, "allow_paid_models", False) or cfg.llm_allow_paid_models)
    try:
        return LocalModelCaptchaSolver(
            base_url=base_url,
            model=model,
            api_key=api_key,
            trusted_hosts=trusted_hosts,
            allow_remote=allow_remote,
            allow_paid_models=allow_paid,
        )
    except ValueError as exc:
        print(f"    [WARN] CAPTCHA handoff disabled: {exc}", file=sys.stderr, flush=True)
        return None


def cmd_run(args: argparse.Namespace, cfg: RotatoConfig) -> int:
    targets = _select(args)
    if targets is None:
        return EXIT_USAGE
    if args.confirm_password_only and (not args.item_id or len(targets) != 1):
        raise ValueError("Confirmation requires a single --item-id")
    if not args.dry_run and any(t.review_protection for t in targets) and not args.confirm_password_only:
        raise ValueError("Check for MFA and passkeys first. Use --item-id and --confirm-password-only for one login.")

    cdp_url = getattr(args, "cdp_url", None) or (
        PLAYWRITER_DEFAULT_CDP_URL if getattr(args, "playwriter", False) else None
    )
    if cdp_url is not None and not is_local_cdp_url(cdp_url):
        print(f"ERROR: refusing non-loopback --cdp-url: {redact_cdp_url(cdp_url)}", file=sys.stderr)
        return EXIT_USAGE
    if cdp_url is not None and "token=" not in cdp_url:
        pw_token = os.environ.get("PLAYWRITER_TOKEN", "").strip()
        if pw_token:
            from urllib.parse import quote

            sep = "&" if "?" in cdp_url else "?"
            cdp_url = f"{cdp_url}{sep}token={quote(pw_token, safe='')}"

    policy = RunPolicy(
        max_steps_per_phase=args.max_steps_per_phase,
        account_timeout_s=args.account_timeout_s,
        max_consecutive_failures=args.max_consecutive_failures,
        max_attempts_per_account=args.max_attempts,
        halt_on_needs_human_recovery=not args.continue_on_recovery,
        enable_totp_enrollment=False if args.no_totp else cfg.enable_totp,
        archive_non_functional=args.archive_non_functional,
        password_length=args.password_length,
        dry_run=args.dry_run,
        reviewed_item_id=args.item_id if args.confirm_password_only else None,
        headless=not args.headed,
        headed_fallback_on_bot_wall=bool(getattr(args, "headed_fallback", False)) and not args.no_headed_fallback,
        pause_on_captcha=args.pause_on_captcha,
        captcha_wait_s=max(10.0, min(float(args.captcha_wait_s), 600.0)),
        solve_captchas_with_llm=not getattr(args, "no_llm_captcha", False),
        workers=(
            1
            if cdp_url
            else (
                max(1, min(int(args.workers), 8))
                if args.workers is not None
                else (1 if (args.headed or args.pause_on_captcha or args.dry_run) else 4)
            )
        ),
        cdp_url=cdp_url,
        extra_denied_domains=_merge_denied(cfg, args.deny_domain),
        extra_allowed_domains=_merge_allowed(cfg, args.allow_domain),
    )

    state_dir = Path(args.state_dir).expanduser()
    try:
        lock_cm = acquire_run_lock(state_dir)
        lock_cm.__enter__()
    except RunLockError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        _emit_result({"command": "run", "ok": False, "halted": True, "halt_reason": "run_locked", "summary": str(exc)})
        return EXIT_HALTED

    state = StateStore(state_dir)
    write, clear = _progress_writer(state_dir, "run")
    vault = _build_vault(args, cfg, dry_run=args.dry_run)
    try:
        nav_model = args.nav_model if args.nav_model is not None else cfg.nav_model
        harness = UpliftHarness(
            vault=vault,
            state=state,
            llm=None if args.dry_run else _planner(args, cfg, args.model),
            nav_llm=None if (args.dry_run or not nav_model) else _planner(args, cfg, nav_model),
            captcha_solver=None if args.dry_run else _captcha_solver(args, cfg),
            browser_factory=PlaywrightBrowserFactory(cdp_url=cdp_url),
            policy=policy,
        )
        batch = harness.run_batch(targets, limit=args.limit, resume=not args.no_resume, progress_cb=write)
        results = [
            {"item_id": r.item_id, "state": r.state.value, "reason": r.reason, "class": r.failure_class.value}
            for r in batch.results
        ]
        print(
            json.dumps(
                {
                    "run_id": batch.run_id,
                    "processed": batch.processed,
                    "already_settled": batch.already_done,
                    "halted": batch.halted,
                    "halt_reason": batch.halt_reason,
                    "results": results,
                },
                indent=2,
            )
        )
        target_by_id = {t.item_id: t for t in targets}
        followup_groups = (
            (AccountState.DOMAIN_UPDATED, "DOMAIN UPDATED (1Password URL appended)"),
            (AccountState.SKIPPED_LOCKED_OUT, "LOCKED OUT — MANUAL RECOVERY (left untouched)"),
            (AccountState.SKIPPED_UNSUPPORTED_AUTH, "UNSUPPORTED / POSSIBLE SSO (left untouched)"),
        )
        for st_val, heading in followup_groups:
            hits = [r for r in batch.results if r.state is st_val]
            if not hits:
                continue
            print(f"\n== {heading} ({len(hits)}) ==", file=sys.stderr)
            for r in hits:
                dom = target_by_id[r.item_id].registrable_domain if r.item_id in target_by_id else r.item_id
                print(f"  - {dom:<32} {r.reason[:100]}", file=sys.stderr)
        _emit_result(
            {
                "command": "run",
                "ok": not batch.halted,
                "halted": batch.halted,
                "halt_reason": batch.halt_reason,
                "halt_explanation": halt_explanation(batch.halt_reason),
                "processed": batch.processed,
                "summary": batch.summary,
            }
        )
        return EXIT_HALTED if batch.halted else EXIT_OK
    finally:
        vault.close()
        clear()
        state.close()
        lock_cm.__exit__(None, None, None)


def cmd_probe(args: argparse.Namespace, cfg: RotatoConfig) -> int:
    targets = _select(args)
    if targets is None:
        return EXIT_USAGE
    state_dir = Path(args.state_dir).expanduser()
    try:
        lock_cm = acquire_run_lock(state_dir)
        lock_cm.__enter__()
    except RunLockError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        _emit_result({"command": "probe", "ok": False, "summary": str(exc)})
        return EXIT_HALTED
    state = StateStore(state_dir)
    write, clear = _progress_writer(state_dir, "probe")
    try:
        harness = UpliftHarness(
            vault=None,
            state=state,
            llm=_planner(args, cfg, args.model),
            captcha_solver=_captcha_solver(args, cfg),
            browser_factory=PlaywrightBrowserFactory(),
            policy=RunPolicy(headless=not args.headed, extra_denied_domains=_merge_denied(cfg, args.deny_domain)),
        )
        findings = harness.probe(targets, limit=args.limit, progress_cb=write)
        tally: dict[str, int] = {}
        for target, outcome in findings:
            kind = outcome.split(":", 1)[0]
            tally[kind] = tally.get(kind, 0) + 1
            print(f"{kind:<18} {target.registrable_domain:<34} {outcome.split(':', 1)[-1] if ':' in outcome else ''}")
        ready = tally.get("LOGIN_FORM", 0) + tally.get("IDENTIFIER_FIRST", 0)
        _emit_result(
            {
                "command": "probe",
                "ok": True,
                "tally": tally,
                "summary": f"Probed {len(findings)} site(s) without credentials: {ready} show a sign-in form "
                f"the harness can use; {len(findings) - ready} will be skipped.",
            }
        )
        return EXIT_OK
    finally:
        clear()
        state.close()
        lock_cm.__exit__(None, None, None)


def cmd_archive_dead(args: argparse.Namespace, cfg: RotatoConfig) -> int:
    """Reversibly archive already-recorded non-functional items (rejected login or dead DNS) in the vault."""
    state_dir = Path(args.state_dir).expanduser()
    try:
        lock_cm = acquire_run_lock(state_dir)
        lock_cm.__enter__()
    except RunLockError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        _emit_result({"command": "archive-dead", "ok": False, "summary": str(exc)})
        return EXIT_HALTED
    state = StateStore(state_dir)
    vault = _build_vault(args, cfg, dry_run=args.dry_run)
    try:
        rows = state.archivable_non_functional()
        archived: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        for row in rows:
            item_id = str(row["item_id"])
            vault_id = str(row["vault_id"])
            if args.dry_run:
                archived.append(
                    {
                        "item_id": item_id,
                        "domain": row["registrable_domain"],
                        "state": row["state"],
                        "reason": row["last_reason"],
                    }
                )
                continue
            try:
                vault.archive_item(item_id, vault_id)
                state.mark_archived(item_id)
                updated_row = state.get_account_row(item_id)
                state.append_audit(
                    {
                        "ts": updated_row["updated_at"] if updated_row else "",
                        "run_id": "archive-dead",
                        "item_id": item_id,
                        "phase": "ARCHIVE",
                        "action": "archive_item",
                        "target_ref": None,
                        "outcome": "ok",
                        "detail": f"non_functional:{row['state']}",
                    }
                )
                archived.append(
                    {
                        "item_id": item_id,
                        "domain": row["registrable_domain"],
                        "state": row["state"],
                        "reason": row["last_reason"],
                    }
                )
            except Exception as exc:  # noqa: BLE001
                failed.append({"item_id": item_id, "domain": row["registrable_domain"], "error": str(exc)[:160]})
        print(json.dumps({"dry_run": args.dry_run, "archived": archived, "failed": failed}, indent=2))
        verb = "Would archive" if args.dry_run else "Archived"
        _emit_result(
            {
                "command": "archive-dead",
                "ok": not failed,
                "archived_count": len(archived),
                "failed_count": len(failed),
                "summary": f"{verb} {len(archived)} non-functional item(s) in vault ({len(failed)} failed).",
            }
        )
        return EXIT_OK if not failed else EXIT_CRASH
    finally:
        vault.close()
        state.close()
        lock_cm.__exit__(None, None, None)


def cmd_status(args: argparse.Namespace, _cfg: RotatoConfig) -> int:
    state = StateStore(Path(args.state_dir).expanduser())
    try:
        summary = state.status_summary()
        if args.with_accounts:
            print(json.dumps({"summary": summary, "accounts": state.all_account_rows()}, indent=2))
        else:
            print(json.dumps(summary, indent=2))
        return EXIT_OK
    finally:
        state.close()


def cmd_report(args: argparse.Namespace, _cfg: RotatoConfig) -> int:
    """Plain-language follow-up list: what is done, and what is left for a human."""
    state = StateStore(Path(args.state_dir).expanduser())
    try:
        grouped = state.report()
    finally:
        state.close()
    order = ["attention", "completed", "updated", "manual", "skipped", "retry", "pending"]
    titles = {
        "attention": "NEEDS YOU",
        "completed": "DONE",
        "updated": "DOMAIN UPDATED (1Password URL appended)",
        "manual": "SIGNED IN, NOT CHANGED (do by hand)",
        "skipped": "SKIPPED (left untouched — review locked-out & SSO; archive dead via `rotato archive-dead`)",
        "retry": "WILL RETRY",
        "pending": "NOT STARTED",
    }
    for category in order:
        states = sorted(name for name in grouped if parse_state(name).category == category)
        total = sum(len(grouped[name]) for name in states)
        if not total:
            continue
        print(f"\n== {titles[category]} ({total}) ==")
        for name in states:
            rows = grouped[name]
            if category == "pending" and not args.all:
                print(f"  {name}: {len(rows)} account(s)")
                continue
            print(f"  {name} ({len(rows)}): {STATE_ADVICE.get(name, '')}")
            for row in rows:
                flags = [
                    label
                    for label, on in (
                        ("passkey offered", row.get("passkey_available")),
                        ("authenticator offered", row.get("totp_available") and not row.get("totp_enrolled")),
                        ("TOTP key staged in uplift_staged_totp", row.get("totp_pending")),
                        ("archived in vault", row.get("archived_in_vault")),
                    )
                    if on
                ]
                note = f" [{', '.join(flags)}]" if flags else ""
                print(f"    - {row['registrable_domain']:<32} {row['title'][:34]:<34}{note}")
                if args.reasons and row.get("last_reason"):
                    print(f"        {str(row['last_reason'])[:150]}")
    return EXIT_OK


def cmd_selftest(args: argparse.Namespace, cfg: RotatoConfig) -> int:
    from rotato.selftest import Scenario, ScenarioRun, run_selftest

    planner = None
    if not args.scripted:
        planner = _planner(args, cfg, args.model)
        if planner is not None:
            ok, message = planner.health()
            if not ok:
                print(f"Planner not usable ({message}); re-run with --scripted for an offline check.", file=sys.stderr)
                return EXIT_HALTED

    def report(run: ScenarioRun | None, scenario: Scenario) -> None:
        if run is None:
            print(f"SKIP  {scenario.name:<28} needs a planner")
            return
        mark = "PASS" if run.ok else "FAIL"
        print(f"{mark}  {scenario.name:<28} {run.state.value:<28} {scenario.proves}", flush=True)
        for problem in run.problems:
            print(f"        ! {problem}")
        if args.trace or not run.ok:
            for line in run.audit_text.splitlines():
                event = json.loads(line)
                detail = str(event.get("detail", ""))[:110]
                print(f"        {event['phase']:<17} {event['action']:<22} {event['outcome']:<16} {detail}")
            print(
                f"        site: {scenario.site.login_attempts} password submission(s), "
                f"{scenario.site.change_requests} change request(s); model calls: {len(run.prompts)}"
            )

    runs = run_selftest(
        planner=planner,
        scripted=args.scripted,
        headless=not args.headed,
        only=tuple(args.only or ()),
        report=report,
    )
    failed = [run for run in runs if not run.ok]
    if args.scripted:
        mode = "scripted stand-in model"
    elif planner:
        mode = f"live planner {getattr(planner, 'model', 'none')}"
    else:
        mode = "no planner"
    _emit_result(
        {
            "command": "selftest",
            "ok": not failed,
            "summary": f"Self-test ({mode}): {len(runs) - len(failed)}/{len(runs)} scenarios passed.",
            "failed": [run.scenario.name for run in failed],
        }
    )
    return EXIT_OK if not failed else EXIT_CRASH


def build_parser(cfg: RotatoConfig | None = None) -> argparse.ArgumentParser:
    active = cfg or load_config()
    parser = argparse.ArgumentParser(
        prog="rotato",
        description=(f"Rotato v{__version__} (engine v{ENGINE_VERSION}): Watchtower triage and supervised rotation."),
    )
    parser.add_argument("--version", action="version", version=f"rotato {__version__} (engine v{ENGINE_VERSION})")
    parser.add_argument(
        "--config",
        default=None,
        help="Path to TOML config file (default: ~/.config/rotato/config.toml or ROTATO_CONFIG)",
    )
    parser.add_argument(
        "--state-dir",
        default=str(active.state_dir),
        help=f"Private directory for SQLite state and redacted audit.jsonl (default: {active.state_dir})",
    )
    parser.add_argument(
        "--vault-backend",
        default=active.vault_backend,
        choices=["onepassword"],
        help="Vault adapter backend (default: onepassword)",
    )
    parser.add_argument(
        "--op-account",
        default=active.op_account,
        help="1Password Desktop account name or UUID for DesktopAuth IPC (default: OP_ACCOUNT or auto-detected)",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    manifest_default = str(active.state_dir / "manifest.json")

    def add_llm(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--llm-url",
            default=active.llm_base_url,
            help=f"OpenAI-compatible /v1 base URL (default: {active.llm_base_url})",
        )
        p.add_argument(
            "--model",
            default=active.llm_model,
            help=f"Primary model name (default: {active.llm_model})",
        )
        p.add_argument(
            "--reasoning-effort",
            default=active.llm_reasoning_effort,
            help="Optional reasoning_effort parameter for gateways that support it",
        )
        p.add_argument(
            "--fallback-model",
            action="append",
            help="Fallback model(s) used only if the primary refuses or is unavailable (repeatable)",
        )
        p.add_argument("--no-fallback", action="store_true", help="Disable fallback models")
        p.add_argument("--no-llm", action="store_true", help="Deterministic only: never ask a model for help")
        p.add_argument(
            "--no-llm-captcha",
            action="store_true",
            help="Never hand CAPTCHAs to the local model (typed-answer challenges stay skipped or paused)",
        )
        p.add_argument(
            "--captcha-model",
            default=None,
            help="Model for the CAPTCHA handoff (default: the --model / [llm] model)",
        )
        p.add_argument(
            "--captcha-url",
            default=None,
            help="OpenAI-compatible /v1 URL for the CAPTCHA handoff (default: the --llm-url / [llm] URL)",
        )
        p.add_argument(
            "--llm-key-file",
            default=active.llm_key_file,
            help="File holding an optional LLM API key (or set ROTATO_LLM_API_KEY / OPENAI_API_KEY)",
        )
        p.add_argument(
            "--trusted-llm-host",
            action="append",
            help="Additional private/LAN hostname suffix trusted for local inference (repeatable)",
        )
        p.add_argument(
            "--allow-remote-llm",
            action="store_true",
            default=active.llm_allow_remote,
            help="Explicitly allow non-local LLM endpoints (redacted page structure leaves your network)",
        )
        p.add_argument(
            "--allow-paid-models",
            action="store_true",
            default=active.llm_allow_paid_models,
            help="Allow paid API-billed model prefixes (api-, openrouter/, openai/, anthropic/)",
        )
        p.add_argument(
            "--planner-preset",
            default=None,
            choices=sorted(CLI_PLANNER_PRESETS),
            help="Built-in local subscription CLI planner preset (claude, codex, gemini); receives redacted JSON only",
        )
        p.add_argument(
            "--planner-cmd",
            default=None,
            help="Local CLI planner command (e.g. 'claude -p --output-format text'); receives redacted JSON on stdin",
        )

    p_cfg = sub.add_parser("config-init", help="Write a documented starter ~/.config/rotato/config.toml")
    p_cfg.add_argument("--force", action="store_true", help="Overwrite an existing config file")
    p_cfg.add_argument("--stdout", action="store_true", help="Print example config to stdout instead of writing")
    p_cfg.set_defaults(func=cmd_config_init)

    p_auth = sub.add_parser("auth-check", help="Verify 1Password DesktopAuth IPC connectivity")
    p_auth.set_defaults(func=cmd_auth_check)

    p_doc = sub.add_parser("doctor", help="Check 1Password DesktopAuth, Playwright Chromium, state dir, and planner")
    p_doc.add_argument("--json", action="store_true", help="Output structured JSON report")
    p_doc.add_argument("--skip-vault", action="store_true", help="Skip 1Password DesktopAuth check (offline mode)")
    p_doc.add_argument(
        "--check-planner",
        action="store_true",
        help="Send a redacted health probe to the active planner",
    )
    add_llm(p_doc)
    p_doc.set_defaults(func=cmd_doctor)

    p_vaults = sub.add_parser("vaults", help="List accessible vaults (JSON)")
    p_vaults.set_defaults(func=cmd_vaults)

    p_guide = sub.add_parser(
        "guide",
        help="Private step-by-step plan: change risky passwords and add MFA or passkeys yourself",
        description=(
            "Scan your 1Password vault and write a private page that lists the passwords to change, most urgent "
            "first, each linked to the site's change-password page. You make each change in your own browser. "
            "Run it again to confirm what is fixed. Rotato reads the vault only: it never signs in to a site and "
            "never changes the vault."
        ),
        epilog=(
            "By default Rotato checks passwords against Have I Been Pwned (only the first 5 characters of each "
            "SHA-1 hash leave this device), checks which change-password links work, and opens the page when run "
            "in a terminal. 1Password must be unlocked, with Settings > Developer > Integrate with other apps on."
        ),
    )
    p_guide.add_argument(
        "--breached-site",
        action="append",
        metavar="DOMAIN",
        help="A site that reported a breach. It and every login sharing its password go first (repeatable)",
    )
    p_guide.add_argument(
        "--account",
        metavar="NAME",
        help="The 1Password account to read: its name in the 1Password sidebar or its sign-in address. "
        "Remembered for next time",
    )
    p_guide.add_argument(
        "--check-breaches",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Check passwords against Have I Been Pwned (default: on unless --offline)",
    )
    p_guide.add_argument(
        "--check-links",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Check which sites support the standard change-password link, with anonymous requests. Results are "
        "kept for 2 weeks (default: on unless --offline)",
    )
    p_guide.add_argument(
        "--open",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Open the page in your browser (default: on when run in a terminal)",
    )
    p_guide.add_argument(
        "--offline", action="store_true", help="Make no network requests. Uses cached second-factor data if any"
    )
    p_guide.add_argument(
        "--restart", action="store_true", help="Forget earlier progress and breached-site reports and start again"
    )
    p_guide.add_argument("--vault", action="append", help="Limit to these vault names or IDs (repeatable)")
    p_guide.add_argument("--output", help="Private HTML page (default: STATE_DIR/guide.html)")
    p_guide.add_argument("--deny-domain", action="append", help="Additional domain suffix to treat as excluded")
    p_guide.add_argument("--findings", help="Local JSON list of vault_id, item_id and Watchtower findings")
    p_guide.add_argument(
        "--refresh-directory", action="store_true", help="Download second-factor data even if the cache is fresh"
    )
    p_guide.set_defaults(func=cmd_guide)

    audit = sub.add_parser(
        "watchtower",
        help="Plan Watchtower follow-up and confirmed password-only rotations",
        description="Read active Logins and local Watchtower findings. No browser, vault writes or site requests.",
    )
    audit.add_argument("--vault", action="append", help="Limit to these vault names or IDs (repeatable)")
    audit.add_argument("--deny-domain", action="append", help="Additional domain suffix to exclude")
    audit.add_argument("--findings", help="Local JSON list of vault_id, item_id and findings from Watchtower")
    audit.add_argument("--output", help="Private action queue (default: STATE_DIR/watchtower.json)")
    audit.add_argument("--include-domains", action="store_true", help="Add registrable domains to the private queue")
    mode = audit.add_mutually_exclusive_group()
    mode.add_argument(
        "--vulnerable-only",
        type=int,
        metavar="COUNT",
        help="Read the open macOS Vulnerable passwords list and require COUNT unique active records",
    )
    mode.add_argument(
        "--desktop", action="store_true", help="Open macOS Watchtower and require current collection counts"
    )
    mode.add_argument("--no-desktop", action="store_true", help="Skip desktop dashboard counts")
    audit.add_argument("--summary-only", action="store_true", help="Aggregate counts only. Do not write any files")
    audit.add_argument(
        "--links-only",
        action="store_true",
        help="Write only private HTML links from the open vulnerable list, without SDK access",
    )
    audit.add_argument("--manifest", help="Write candidates for review, including untagged logins")
    audit.set_defaults(func=cmd_watchtower)

    p_disc = sub.add_parser("discover", help="Scan vault Login items and write a secret-free target manifest")
    p_disc.add_argument("--manifest", default=manifest_default, help="Output path for the secret-free manifest")
    p_disc.add_argument("--vault", action="append", help="Limit discovery to specific vault name(s)/ID(s)")
    p_disc.add_argument("--deny-domain", action="append", help="Additional domain suffix to exclude")
    p_disc.add_argument(
        "--reused-only", action="store_true", help="Only include logins with passwords reused across multiple hosts"
    )
    p_disc.set_defaults(func=cmd_discover)

    p_run = sub.add_parser("run", help="Run supervised rotation against a manifest")
    p_run.add_argument("--manifest", default=manifest_default, help="Target manifest path")
    p_run.add_argument("--item-id", default=None, help="Run a single vault item_id (pilot mode)")
    p_run.add_argument(
        "--confirm-password-only", action="store_true", help="Confirm this one login has no MFA or passkey"
    )
    p_run.add_argument("--limit", type=int, default=None, help="Max accounts to work on in this run")
    p_run.add_argument("--dry-run", action="store_true", help="Check scope and MFA filters only; change nothing")
    p_run.add_argument(
        "--headed", action="store_true", help="Show the Chromium window (recommended to reduce WAF/CAPTCHA walls)"
    )
    p_run.add_argument(
        "--headed-fallback",
        action="store_true",
        help="Opt in to a single visible Chrome retry when headless hits a WAF/HTTP2/bot wall",
    )
    p_run.add_argument(
        "--no-headed-fallback",
        action="store_true",
        help="Explicitly disable headed Chrome fallback (default behavior)",
    )
    p_run.add_argument(
        "--pause-on-captcha",
        action="store_true",
        help="When a site shows a CAPTCHA, open/focus Chrome and pause for you to solve it instead of skipping",
    )
    p_run.add_argument(
        "--captcha-wait-s",
        type=float,
        default=120.0,
        help="Seconds to wait for you to solve a CAPTCHA when --pause-on-captcha is set (default: 120)",
    )
    p_run.add_argument(
        "--playwriter",
        action="store_true",
        help=(
            "Drive a dedicated tab in your running Chrome via Playwriter's local CDP relay "
            "(keeps clean-context verification isolated)"
        ),
    )
    p_run.add_argument(
        "--cdp-url",
        default=None,
        help="Connect to a local Chrome DevTools Protocol endpoint (loopback only, e.g. ws://127.0.0.1:19988/cdp/rotato)",
    )
    p_run.add_argument(
        "--workers",
        type=int,
        default=None,
        help="Parallel headless browser workers (1-8; default: 4 when headless, 1 when --headed or --pause-on-captcha)",
    )
    p_run.add_argument("--no-totp", action="store_true", help="Rotate passwords only; skip authenticator enrolment")
    p_run.add_argument(
        "--archive-non-functional",
        action="store_true",
        help="Reversibly archive items proven non-functional (explicit login rejection or dead DNS)",
    )
    p_run.add_argument("--no-resume", action="store_true", help="Reprocess items even if already settled")
    add_llm(p_run)
    p_run.add_argument(
        "--nav-model",
        default=None,
        help="Optional separate model for navigation only (sees redacted page structure, never secrets)",
    )
    p_run.add_argument("--max-steps-per-phase", type=int, default=12)
    p_run.add_argument("--account-timeout-s", type=float, default=480.0)
    p_run.add_argument(
        "--max-consecutive-failures",
        type=int,
        default=3,
        help="Stop after this many infrastructure failures in a row (site problems never stop a batch)",
    )
    p_run.add_argument("--max-attempts", type=int, default=2, help="Attempts per account across runs")
    p_run.add_argument("--continue-on-recovery", action="store_true", help="Do not stop on NEEDS_HUMAN_RECOVERY")
    p_run.add_argument("--password-length", type=int, default=active.password_length)
    p_run.add_argument("--deny-domain", action="append", help="Additional domain suffix to exclude")
    p_run.add_argument(
        "--allow-domain",
        action="append",
        help="Additional companion/rebrand auth domain allowed alongside each account's eTLD+1 (repeatable)",
    )
    p_run.set_defaults(func=cmd_run)

    p_probe = sub.add_parser("probe", help="Visit sites and report sign-in forms. No credentials, no changes")
    p_probe.add_argument("--manifest", default=manifest_default, help="Target manifest path")
    p_probe.add_argument("--item-id", default=None)
    p_probe.add_argument("--limit", type=int, default=None)
    p_probe.add_argument("--headed", action="store_true")
    p_probe.add_argument("--deny-domain", action="append")
    add_llm(p_probe)
    p_probe.set_defaults(func=cmd_probe)

    p_arch = sub.add_parser(
        "archive-dead",
        help="Reversibly archive already-recorded non-functional items (rejected login or dead DNS)",
    )
    p_arch.add_argument(
        "--dry-run",
        action="store_true",
        help="List items that would be archived without changing vault",
    )
    p_arch.set_defaults(func=cmd_archive_dead)

    p_stat = sub.add_parser("status", help="Progress counts, passkey flags and items needing attention (JSON)")
    p_stat.add_argument("--with-accounts", action="store_true", help="Include per-account rows (used by the TUI)")
    p_stat.set_defaults(func=cmd_status)

    p_rep = sub.add_parser("report", help="Readable follow-up list grouped by what you need to do")
    p_rep.add_argument("--reasons", action="store_true", help="Include the recorded reason for each account")
    p_rep.add_argument("--all", action="store_true", help="Also list accounts that have not been started")
    p_rep.set_defaults(func=cmd_report)

    p_self = sub.add_parser("selftest", help="Run the harness against built-in fake websites in a real browser")
    p_self.add_argument("--scripted", action="store_true", help="Offline: replace the model with a scripted stand-in")
    p_self.add_argument("--headed", action="store_true")
    p_self.add_argument("--only", action="append", help="Run only the named scenario (repeatable)")
    p_self.add_argument("--trace", action="store_true", help="Print the redacted audit trail of every scenario")
    add_llm(p_self)
    p_self.set_defaults(func=cmd_selftest)

    return parser


def _extract_config_arg(argv: list[str] | None) -> str | None:
    raw = list(sys.argv[1:] if argv is None else argv)
    for idx, token in enumerate(raw):
        if token == "--config" and idx + 1 < len(raw):
            return raw[idx + 1]
        if token.startswith("--config="):
            return token.split("=", 1)[1]
    return None


def _handle_sigterm(_signum: int, _frame: Any) -> None:
    raise KeyboardInterrupt


def main(argv: list[str] | None = None) -> int:
    # Playwright's debug logging prints typed values. Never let an inherited DEBUG setting turn it on.
    os.environ.pop("DEBUG", None)
    signal.signal(signal.SIGTERM, _handle_sigterm)
    cfg = load_config(_extract_config_arg(argv))
    parser = build_parser(cfg)
    args = parser.parse_args(argv)
    try:
        return int(args.func(args, cfg))
    except KeyboardInterrupt:
        human = args.command == "guide"
        if human and sys.stdout.isatty():
            print("\nInterrupted. Progress is saved; run rotato guide again.", file=sys.stderr)
        _emit_result(
            {"command": args.command, "ok": False, "summary": "Interrupted. Progress is saved; run again."},
            human_on_tty=human,
        )
        return EXIT_HALTED
    except Exception as exc:  # noqa: BLE001 - the operator gets readable lines, not a traceback
        lines = [line for line in str(exc).splitlines() if line.strip()][:4] or [type(exc).__name__]
        message = lines[0][:300]
        if isinstance(exc, (ValueError, OnePasswordError, pwned.PwnedCheckError, RunLockError)):
            # Expected problems the person can fix: say what to do, without Python class names.
            print("rotato: " + "\n".join(line[:400] for line in lines), file=sys.stderr)
        else:
            print(f"ERROR {type(exc).__name__}: {message}", file=sys.stderr)
        _emit_result(
            {"command": args.command, "ok": False, "summary": f"Failed: {message}"},
            human_on_tty=args.command == "guide",
        )
        return EXIT_CRASH


if __name__ == "__main__":
    raise SystemExit(main())
