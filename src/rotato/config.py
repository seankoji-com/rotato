"""Configuration loading for Rotato (~/.config/rotato/config.toml + env vars + CLI flags)."""

from __future__ import annotations

import os
import shlex
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_DIR = Path.home() / ".config" / "rotato"
DEFAULT_CONFIG_PATH = DEFAULT_CONFIG_DIR / "config.toml"
DEFAULT_STATE_DIR = Path.home() / ".local" / "state" / "rotato"

DEFAULT_LLM_BASE_URL = "http://127.0.0.1:11434/v1"
DEFAULT_LLM_MODEL = "qwen2.5:14b"
DEFAULT_FALLBACK_MODELS: tuple[str, ...] = ()
DEFAULT_REASONING_EFFORT = ""


def _parse_bool(raw: str) -> bool:
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_csv(raw: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def _as_str_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value.strip(),) if value.strip() else ()
    if isinstance(value, (list, tuple)):
        return tuple(str(v).strip() for v in value if str(v).strip())
    return ()


@dataclass(frozen=True)
class RotatoConfig:
    """Resolved runtime configuration (config.toml overlaid with ROTATO_* environment variables)."""

    state_dir: Path = DEFAULT_STATE_DIR
    vault_backend: str = "onepassword"
    op_account: str | None = None
    deny_domains: tuple[str, ...] = ()
    allow_domains: tuple[str, ...] = ()
    llm_base_url: str = DEFAULT_LLM_BASE_URL
    llm_model: str = DEFAULT_LLM_MODEL
    llm_fallback_models: tuple[str, ...] = DEFAULT_FALLBACK_MODELS
    llm_reasoning_effort: str = DEFAULT_REASONING_EFFORT
    llm_key_file: str | None = None
    llm_trusted_hosts: tuple[str, ...] = ()
    llm_allow_remote: bool = False
    llm_allow_paid_models: bool = False
    # Optional dedicated endpoint/model for the CAPTCHA handoff; defaults to the [llm] planner settings.
    llm_captcha_base_url: str | None = None
    llm_captcha_model: str | None = None
    planner_cmd: tuple[str, ...] = ()
    planner_preset: str | None = None
    nav_model: str | None = None
    enable_totp: bool = True
    password_length: int = 20


def resolve_config_path(explicit: str | Path | None = None) -> Path:
    if explicit is not None:
        return Path(explicit).expanduser()
    env_path = os.environ.get("ROTATO_CONFIG", "").strip()
    if env_path:
        return Path(env_path).expanduser()
    return DEFAULT_CONFIG_PATH


def load_config(path: str | Path | None = None) -> RotatoConfig:
    """Load config.toml if present, then overlay ROTATO_* environment variables."""
    cfg_path = resolve_config_path(path)
    data: dict[str, Any] = {}
    if cfg_path.is_file():
        with cfg_path.open("rb") as fh:
            parsed = tomllib.load(fh)
        if isinstance(parsed, dict):
            data = parsed

    general = data.get("general") if isinstance(data.get("general"), dict) else {}
    vault = data.get("vault") if isinstance(data.get("vault"), dict) else {}
    scope = data.get("scope") if isinstance(data.get("scope"), dict) else {}
    llm = data.get("llm") if isinstance(data.get("llm"), dict) else {}

    state_dir_raw = os.environ.get("ROTATO_STATE_DIR", "").strip() or str(general.get("state_dir") or "")
    state_dir = Path(state_dir_raw).expanduser() if state_dir_raw else DEFAULT_STATE_DIR

    vault_backend = (
        os.environ.get("ROTATO_VAULT_BACKEND", "").strip() or str(vault.get("backend") or "onepassword")
    ).lower()

    op_account = os.environ.get("ROTATO_OP_ACCOUNT", "").strip() or str(vault.get("op_account") or "").strip() or None

    deny_domains = _as_str_tuple(scope.get("deny_domains"))
    if env_deny := os.environ.get("ROTATO_DENY_DOMAINS", "").strip():
        deny_domains = tuple(dict.fromkeys((*deny_domains, *_parse_csv(env_deny))))

    allow_domains = _as_str_tuple(scope.get("allow_domains"))
    if env_allow := os.environ.get("ROTATO_ALLOW_DOMAINS", "").strip():
        allow_domains = tuple(dict.fromkeys((*allow_domains, *_parse_csv(env_allow))))

    llm_base_url = os.environ.get("ROTATO_LLM_URL", "").strip() or str(llm.get("base_url") or DEFAULT_LLM_BASE_URL)
    llm_model = os.environ.get("ROTATO_LLM_MODEL", "").strip() or str(llm.get("model") or DEFAULT_LLM_MODEL)

    if env_fb := os.environ.get("ROTATO_LLM_FALLBACK_MODELS", "").strip():
        llm_fallback_models = _parse_csv(env_fb)
    else:
        llm_fallback_models = _as_str_tuple(llm.get("fallback_models"))

    llm_reasoning_effort = os.environ.get("ROTATO_REASONING_EFFORT", "").strip() or str(
        llm.get("reasoning_effort") or DEFAULT_REASONING_EFFORT
    )
    llm_key_file = os.environ.get("ROTATO_LLM_KEY_FILE", "").strip() or str(llm.get("key_file") or "").strip() or None

    llm_trusted_hosts = _as_str_tuple(llm.get("trusted_hosts"))
    if env_hosts := os.environ.get("ROTATO_LLM_TRUSTED_HOSTS", "").strip():
        llm_trusted_hosts = tuple(dict.fromkeys((*llm_trusted_hosts, *_parse_csv(env_hosts))))

    llm_allow_remote = bool(llm.get("allow_remote", False))
    if "ROTATO_ALLOW_REMOTE_LLM" in os.environ:
        llm_allow_remote = _parse_bool(os.environ["ROTATO_ALLOW_REMOTE_LLM"])

    llm_allow_paid_models = bool(llm.get("allow_paid_models", False))
    if "ROTATO_ALLOW_PAID_MODELS" in os.environ:
        llm_allow_paid_models = _parse_bool(os.environ["ROTATO_ALLOW_PAID_MODELS"])

    planner_cmd_raw = llm.get("planner_cmd")
    if env_cmd := os.environ.get("ROTATO_PLANNER_CMD", "").strip():
        planner_cmd = tuple(shlex.split(env_cmd))
    elif isinstance(planner_cmd_raw, str) and planner_cmd_raw.strip():
        planner_cmd = tuple(shlex.split(planner_cmd_raw))
    else:
        planner_cmd = _as_str_tuple(planner_cmd_raw)

    planner_preset = (
        os.environ.get("ROTATO_PLANNER_PRESET", "").strip().lower()
        or str(llm.get("planner_preset") or "").strip().lower()
        or None
    )

    nav_model = os.environ.get("ROTATO_NAV_MODEL", "").strip() or str(llm.get("nav_model") or "").strip() or None

    captcha_base_url = (
        os.environ.get("ROTATO_CAPTCHA_URL", "").strip() or str(llm.get("captcha_base_url") or "").strip() or None
    )
    captcha_model = (
        os.environ.get("ROTATO_CAPTCHA_MODEL", "").strip() or str(llm.get("captcha_model") or "").strip() or None
    )

    enable_totp = bool(general.get("enable_totp", True))
    if "ROTATO_ENABLE_TOTP" in os.environ:
        enable_totp = _parse_bool(os.environ["ROTATO_ENABLE_TOTP"])

    password_length = int(os.environ.get("ROTATO_PASSWORD_LENGTH", "").strip() or general.get("password_length") or 20)

    return RotatoConfig(
        state_dir=state_dir,
        vault_backend=vault_backend,
        op_account=op_account,
        deny_domains=deny_domains,
        allow_domains=allow_domains,
        llm_base_url=llm_base_url,
        llm_model=llm_model,
        llm_fallback_models=llm_fallback_models,
        llm_reasoning_effort=llm_reasoning_effort,
        llm_key_file=llm_key_file,
        llm_trusted_hosts=llm_trusted_hosts,
        llm_allow_remote=llm_allow_remote,
        llm_allow_paid_models=llm_allow_paid_models,
        planner_cmd=planner_cmd,
        planner_preset=planner_preset,
        nav_model=nav_model,
        llm_captcha_base_url=captcha_base_url,
        llm_captcha_model=captcha_model,
        enable_totp=enable_totp,
        password_length=password_length,
    )


def render_example_config() -> str:
    """Return a documented starter config.toml with zero personal defaults."""
    return """# Rotato configuration (~/.config/rotato/config.toml)
# CLI flags override ROTATO_* environment variables, which override this file.

[general]
# Private directory for SQLite progress state and append-only redacted audit.jsonl
state_dir = "~/.local/state/rotato"
enable_totp = true
password_length = 20

[vault]
# 1Password DesktopAuth IPC (enable 1Password -> Settings -> Developer -> Integrate with other apps)
backend = "onepassword"
# Optional: 1Password Desktop account name or UUID (otherwise uses OP_ACCOUNT or auto-detects)
# op_account = "Personal"

[scope]
# Extra domain suffixes to never touch (in addition to localhost, private/CGNAT/raw IPs,
# *.local/*.lan/*.home.arpa/*.internal, and built-in password manager domains).
deny_domains = [
  # "aws.amazon.com",
  # "example-internal.corp",
]
# Optional companion / rebranded auth domains allowed alongside each account's eTLD+1
# (never overrides built-in private/local/password-manager deny rules):
allow_domains = [
  # "auth.partner-sso.example",
]

[llm]
# Any local OpenAI-compatible server: Ollama, vLLM, llama.cpp, LM Studio, or local LiteLLM.
# Use `--no-llm` on the CLI to run strictly deterministic mode with no model at all.
base_url = "http://127.0.0.1:11434/v1"
model = "qwen2.5:14b"
# Optional fallback models tried only on safety refusal or model outage:
fallback_models = []
# Optional reasoning effort parameter for gateways that support it (e.g. "low"):
reasoning_effort = ""
# Optional path to a file containing an API key (never pass keys on the CLI):
# key_file = "~/.config/rotato/llm.key"
# Optional LAN/private hostnames trusted for local inference:
trusted_hosts = []
# Keep false unless you intentionally allow redacted page snapshots to leave your local network:
allow_remote = false
# Keep false to block accidental paid API-billed model prefixes (api-, openai/, anthropic/, openrouter/):
allow_paid_models = false
# Optional built-in local subscription CLI preset ("claude", "codex", or "gemini"):
# planner_preset = "claude"
# Or provide a custom CLI planner command (receives redacted JSON on stdin, emits 1 JSON action):
# planner_cmd = ["claude", "-p", "--output-format", "text"]
"""
