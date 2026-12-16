"""Read dashboard counts and exact vulnerable item references from 1Password Desktop."""

import re
import subprocess
import sys
from pathlib import Path


def parse_vulnerable(output: str, expected: int) -> dict[tuple[str, str], str]:
    """Only accept complete, unique account/vault/item references from the native list."""
    refs = {}
    for line in output.splitlines():
        match = re.fullmatch(r"([A-Za-z2-7]{26}):([a-z2-7]{26}):([a-z2-7]{26})", line)
        if not match or (match[2], match[3]) in refs:
            raise ValueError("Invalid or duplicate Watchtower reference")
        refs[match[2], match[3]] = match[1]
    if expected <= 0 or len(refs) != expected:
        raise ValueError("Watchtower count mismatch. Check the current collection and refresh.")
    return refs


def vulnerable_items(expected: int) -> dict[tuple[str, str], str]:
    if sys.platform != "darwin" or expected <= 0:
        raise ValueError("Vulnerable list capture requires macOS and a positive dashboard count")
    try:
        subprocess.run(
            ["/usr/bin/osascript", "-e", 'tell application "1Password" to activate', "-e", "delay 0.5"],
            capture_output=True,
            check=True,
            timeout=8,
        )
        result = subprocess.run(
            ["/usr/bin/swift", str(Path(__file__).with_name("vulnerable_ax.swift")), str(expected)],
            capture_output=True,
            text=True,
            timeout=90,
        )
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Cannot read Watchtower. Check Swift and Accessibility access.") from None
    if result.returncode == 9:
        raise ValueError("The visible row count, list footer and requested count must match. Refresh Watchtower.")
    if result.returncode:
        raise ValueError(
            f"Watchtower capture stopped ({result.returncode}). Open Vulnerable passwords, "
            "check the count and keep 1Password in front."
        )
    return parse_vulnerable(result.stdout, expected)


_LABELS = {
    "vulnerable password": "vulnerable",
    "reused password": "reused",
    "weak password": "weak",
    "unsecured website": "unsecured",
    "incomplete login": "incomplete",
    "passkeys available": "passkey",
    "passkey available": "passkey",
    "2fa available": "2fa",
    "expiring item": "expiring",
    "1password account missing a recovery code": "missing_recovery_code",
    "1password accounts missing a recovery code": "missing_recovery_code",
    "compromised website": "compromised",
}


def parse_dashboard(output: str) -> dict[str, int]:
    counts = {}
    for line in output.lower().splitlines():
        if match := re.fullmatch(r"(\d+) (.+): show items?", line):
            key = _LABELS.get(match[2].removesuffix("s"))
            count = int(match[1])
        elif match := re.fullmatch(r"show (\d+) (weak|terrible) passwords?", line):
            key = "strength_" + match[2]
            count = int(match[1])
        else:
            continue
        if key:
            if key in counts and counts[key] != count:
                raise ValueError("Conflicting Watchtower counts. Refresh the dashboard.")
            counts[key] = count
    return counts


def dashboard(show: bool = False) -> dict[str, int]:
    """Auto mode reads an already visible dashboard. Explicit mode can open it."""
    if sys.platform != "darwin":
        return {}
    try:
        if show:
            subprocess.run(
                ["/usr/bin/osascript", "-e", 'tell application "1Password" to activate'],
                capture_output=True,
                check=True,
                timeout=8,
            )
        command = ["/usr/bin/swift", str(Path(__file__).with_name("watchtower_ax.swift"))]
        if show:
            command.append("--show")
        result = subprocess.run(command, capture_output=True, text=True, timeout=20, check=True)
    except (OSError, subprocess.SubprocessError):
        return {}
    return parse_dashboard(result.stdout)
