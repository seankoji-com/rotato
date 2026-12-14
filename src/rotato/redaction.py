"""In-memory secret container and deterministic redaction boundary."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import quote, quote_plus

from rotato.models import SecretHandle

REDACTED = "[REDACTED]"


class SecretLeakError(RuntimeError):
    """Raised if a secret value is detected in an outbound payload or audit record."""


class SecretBox:
    """Holds secrets for a single account and scrubs them from all outbound text."""

    def __init__(self) -> None:
        self._handles: dict[SecretHandle, str] = {}
        self._sensitive_values: list[str] = []
        self._patterns: list[re.Pattern[str]] = []

    def register(self, handle: SecretHandle, value: str, *, redact: bool = True, ignore_case: bool = False) -> None:
        if not value:
            return
        self._handles[handle] = value
        if redact:
            self.add_sensitive(value, ignore_case=ignore_case)

    def _add_pattern(self, expression: str, ignore_case: bool) -> None:
        pattern = re.compile(expression, re.I if ignore_case else 0)
        if all(existing.pattern != pattern.pattern or existing.flags != pattern.flags for existing in self._patterns):
            self._patterns.append(pattern)

    def add_sensitive(self, value: str, *, ignore_case: bool = False) -> None:
        """Register a value to scrub. `ignore_case` suits usernames, which sites echo in any casing."""
        if not value or len(value) < 2:
            return
        if len(value) < 4:
            # Too short to replace as a substring without mangling ordinary words: match it as a whole token.
            self._add_pattern(rf"(?<![A-Za-z0-9]){re.escape(value)}(?![A-Za-z0-9])", ignore_case)
            return
        if ignore_case:
            self._add_pattern(re.escape(value), True)
        variants = {
            value,
            quote(value, safe=""),
            quote_plus(value),
            json.dumps(value)[1:-1],
        }
        for variant in variants:
            if len(variant) >= 4 and variant not in self._sensitive_values:
                self._sensitive_values.append(variant)
        # Longest first prevents partial replacement fragments.
        self._sensitive_values.sort(key=len, reverse=True)

    def get(self, handle: SecretHandle) -> str:
        if handle not in self._handles:
            raise KeyError(f"Secret handle {handle.value} is not registered for this account")
        return self._handles[handle]

    def has(self, handle: SecretHandle) -> bool:
        return handle in self._handles

    def scrub_text(self, text: str) -> str:
        if not text:
            return text
        out = text
        for secret in self._sensitive_values:
            if secret in out:
                out = out.replace(secret, REDACTED)
        for pattern in self._patterns:
            out = pattern.sub(REDACTED, out)
        return out

    def scrub_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.scrub_text(obj)
        if isinstance(obj, list):
            return [self.scrub_obj(item) for item in obj]
        if isinstance(obj, tuple):
            return tuple(self.scrub_obj(item) for item in obj)
        if isinstance(obj, dict):
            return {self.scrub_text(str(k)): self.scrub_obj(v) for k, v in obj.items()}
        return obj

    def assert_no_secrets(self, text: str) -> None:
        for secret in self._sensitive_values:
            if secret in text:
                raise SecretLeakError("Refused to emit payload containing registered secret material")
        for pattern in self._patterns:
            if pattern.search(text):
                raise SecretLeakError("Refused to emit payload containing registered secret material")

    def clear(self) -> None:
        self._handles.clear()
        self._sensitive_values.clear()
        self._patterns.clear()
