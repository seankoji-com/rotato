# rotato

**Deterministic, zero-lockout 1Password credential rotation and TOTP enrollment harness — with a Charm v2 Go TUI.**

[Documentation & Interactive Vault Simulator](https://seankoji-com.github.io/rotato/) · [Releases](https://github.com/seankoji-com/rotato/releases) · [Security Policy](SECURITY.md)

Rotato rotates weak or reused web passwords in **1Password Desktop** and enrolls RFC 6238 authenticator apps (TOTP) under strict write-ahead, clean-context verification, and zero-secret-exposure invariants. Most login, navigation, password-change, and proof flows run deterministically in Python + Playwright Chromium; an optional local or subscription-backed LLM is consulted only as a bounded, blind helper when a site layout is unfamiliar.

---

## Why Rotato?

Automating password changes with a naive browser agent is dangerous: a dropped tab, silent password truncation, or hallucinated "success" can lock you out of your own account — and passing real credentials through an LLM leaks secrets into prompts and logs.

Rotato enforces five non-negotiable invariants in code:

1. **Write-ahead staging in memory (zero plaintext temp files)**: New passwords and TOTP setup keys are staged in your password manager over authenticated IPC (`onepassword-sdk` `DesktopAuth`) and read-back verified *before* the first keystroke reaches the site.
2. **Clean-context proof before promotion**: The primary vault password changes *only* after a brand-new, cookie-free browser context proves the new password signs in. Weak login signals require an independent unauthenticated control probe.
3. **Never delete a typed password**: If the old password still signs in *and* the site explicitly rejected the new password, the candidate is archived in `uplift_unused_password`. If verification is inconclusive, both passwords stay preserved (`STAGED_UNVERIFIED`). If both fail or the site reports lockout, Rotato preserves both, records `NEEDS_HUMAN_RECOVERY`, and halts the batch.
4. **Blind opaque handles + deterministic controls**: Any LLM planner sees only redacted page structure (`SecretBox` + `mask_codes` + `totp_setup_key_detected: bool`). It emits opaque handles (`USERNAME`, `EMAIL`, `CURRENT_PASSWORD`, `NEW_PASSWORD`, `TOTP_CODE`), never raw secrets. Destructive-dialog, keyboard-allowlist, and password-role guards live in deterministic code.
5. **Run lock, CAS checks, submission budget & lockout circuit breaker**: Exclusive `.run.lock`, vault compare-and-swap checks, a max-3 password-submission budget per account, lockout circuit breaker, and an offline **18-scenario fake-website Chromium self-test**.

---

## Architecture

```mermaid
flowchart TD
    TUI["Charm v2 Go TUI (rotato-tui)"] --> CLI["Python CLI (rotato)"]
    CLI --> Harness["Deterministic Supervisor (UpliftHarness)"]
    Harness --> State["SQLite State Ledger + Redacted audit.jsonl + .run.lock"]
    Harness --> Vault["VaultAdapter Protocol (1Password DesktopAuth IPC)"]
    Harness --> Flows["Deterministic SiteFlows (Login, Nav, Change, TOTP, Verify)"]
    Flows --> Browser["Playwright Chromium Broker (eTLD+1 Pinning + SecretBox Injection)"]
    Flows -->|"Redacted DOM only (no secrets)"| Planner["Optional Bounded Planner (Ollama / vLLM / llama.cpp / CLI)"]
    Planner -->|"Opaque handle action JSON"| Flows
```

### Write-Ahead State Machine

1. **Scope + MFA preflight**: Rejects `localhost`, RFC1918/CGNAT/raw IPs, `.local`/`.lan`/`.home.arpa`/`.internal`, built-in password-manager domains, user-configured deny lists, and items already protected by TOTP or passkeys.
2. **Login & locate form**: Deterministic classifier locates login and change-password forms (dismissing cookie banners, respecting `maxlength`, and capping submissions).
3. **Stage before typing**: `stage_new_password()` writes `uplift_staged_password` in the vault and reads it back before Playwright types a single character.
4. **Clean-context verification**: Closes the session, opens a fresh browser context, and attempts sign-in with `NEW_PASSWORD` (and `TOTP_CODE` if enrolled).
5. **Promote or reconcile**:
   - Proven new password → `promote_staged_password()` moves old password to `uplift_previous_password`, updates primary, reads back, then removes `uplift_staged_password`.
   - Rejected new + proven old → `clear_staged_password()` archives candidate to `uplift_unused_password`.
   - Inconclusive → `STAGED_UNVERIFIED` (both kept; crash-resumable without re-typing).
   - Both rejected or lockout → `NEEDS_HUMAN_RECOVERY` (both kept; batch halts).

---

## Quickstart

### 1. Install

Requires Python 3.11+, [`uv`](https://docs.astral.sh/uv/), 1Password Desktop (`Settings -> Developer -> Integrate with other apps`), and (for building the TUI from source) Go 1.25+.

**Homebrew (prebuilt Go TUI) + `uv` (Python engine):**

```bash
brew install seankoji-com/tap/rotato
uv tool install 'rotato[onepassword]'
uvx playwright install chromium
```

*(When installed with `uv tool install`, run `rotato` directly without `uv run`; from a source checkout, prefix commands with `uv run`.)*

**From source:**

```bash
git clone https://github.com/seankoji-com/rotato.git
cd rotato

# Install Python engine + Playwright Chromium + 1Password SDK
uv sync --extra dev --extra onepassword
uv run playwright install chromium
make tui
```

### 2. Verify Your Environment & Run the 18-Scenario Offline Self-Test

Check 1Password DesktopAuth IPC, Chromium, state permissions, and active planner config:

```bash
rotato doctor              # or: uv run rotato doctor (from source)
```

Prove every safety invariant locally against 18 built-in fake websites (real Chromium, zero network, zero vault mutations):

```bash
rotato selftest --scripted # or: uv run rotato selftest --scripted
```

### 3. Initialize Configuration

```bash
uv run rotato config-init
# Edit ~/.config/rotato/config.toml to set deny_domains, vault account, and local LLM settings
```

### 4. Discover, Probe, Dry-Run, Pilot, Batch

```bash
# Verify 1Password DesktopAuth IPC (enable Settings -> Developer -> Integrate with other apps)
uv run rotato auth-check

# Scan vaults strictly in memory; write a secret-free target manifest to ~/.local/state/rotato/manifest.json
uv run rotato discover --reused-only

# Optional: probe sites without credentials to see which expose usable sign-in forms
uv run rotato probe --limit 10

# Dry-run preflight (no browser, no vault mutations)
uv run rotato run --dry-run

# Single-account headed pilot (recommended first live run)
uv run rotato run --item-id <ITEM_ID> --headed

# Deterministic-only run (zero LLM calls)
uv run rotato run --item-id <ITEM_ID> --no-llm --headed

# Supervised batch run (resumable across interruptions)
uv run rotato run --limit 10

# Human-readable follow-up report
uv run rotato report --reasons
```

### 5. Launch the Charm v2 Go TUI

```bash
rotato-tui        # if installed via Homebrew
# or ./tui/rotato-tui when built from source
```

TUI keybindings: `v` vault picker • `d` discover • `p` probe selected (no credentials) • `t` dry-run • `r` pilot selected • `b` batch all • `x` 18-scenario offline selftest • `g` follow-up report • `l` toggle deterministic-only (`--no-llm`) • `m` headed/headless • `o` TOTP on/off • `/` filter • `tab` switch pane • `?` help • `q` quit.

---

## Zero-API-Cost & Local LLM Configuration

Rotato is built to run at **$0 API cost**:

- **Deterministic-only mode (`--no-llm`)**: Handles standard login forms, change-password forms, and clean-context verification with no model at all.
- **Any local OpenAI-compatible server**: Works out of the box with **Ollama**, **vLLM**, **llama.cpp**, **LM Studio**, or a local **LiteLLM** gateway (`http://127.0.0.1:11434/v1` by default).
- **Refusal & outage fallback chain**: Configure `fallback_models` in `config.toml` (or repeatable `--fallback-model`) to fall back transparently if a primary model refuses a security-settings turn or is unavailable.
- **Paid-model & remote-host guards**: Refuses public LLM URLs (unless `--allow-remote-llm`) and paid API-billed prefixes (`api-`, `openai/`, `anthropic/`, `openrouter/`, unless `--allow-paid-models`).

### Local Subscription CLI Planners (`--planner-preset claude|codex|gemini`)

Rotato includes built-in presets on top of `SubprocessCLIPlanner` so you can plug in local subscription-backed CLIs without paying per-token API fees:

```bash
uv run rotato run --item-id <ITEM_ID> --planner-preset claude --headed
# Or configure permanently in ~/.config/rotato/config.toml:
```

```toml
[llm]
# Built-in presets: "claude", "codex", or "gemini"
planner_preset = "claude"
# Or provide a custom command receiving redacted JSON on stdin:
# planner_cmd = ["claude", "-p", "--output-format", "text"]
```

Because `build_redacted_prompt()` runs `PageSnapshot.to_prompt_dict()`, `SecretBox.scrub_obj()`, and `SecretBox.assert_no_secrets()` *before* spawning the subprocess (with `shell=False`), raw passwords, emails, and TOTP secrets never reach stdin.

---

## 1Password DesktopAuth IPC Integration

Rotato is built specifically for **1Password Desktop** via `onepassword-sdk` (`DesktopAuth` IPC) — zero service-account tokens, zero vault exports, and zero plaintext files on disk:

1. `stage_new_password` / `stage_totp`: stores candidate secrets in `uplift_staged_password` / `uplift_staged_totp` beside the untouched primary field and verifies read-back before returning.
2. CAS conflict check: refuses to overwrite an existing different staged secret.
3. `promote_staged_password` / `promote_staged_totp`: archives the previous password in `uplift_previous_password`, updates the primary password or native TOTP field, confirms read-back, and removes the staged field last.
4. `clear_staged_password`: moves an unused staged password to `uplift_unused_password`; never permanently deletes a typed password.

---

## Real-World Headless Benchmark (222 Live Accounts)

Anonymized metrics from an actual supervised headless trial across a personal 1Password vault (`channel="chrome"`, `onepassword-sdk` `DesktopAuth` IPC, local/fallback planner):

- **Discovery throughput**: **739** Login items scanned strictly in RAM across 7 vaults in **~12 seconds** via batched `items.get_all` → **531** eligible targets (**44** reused-password accounts prioritized first).
- **Runtime pace**: **222** accounts settled in headless mode at **~13.5–16.6s/account** (e.g., 106 accounts in 23m 53s; 25 reused-password accounts in 6m 55s).
- **Safety invariant record**: **0** `NEEDS_HUMAN_RECOVERY`, **0** lost credentials, **0** unintended lockouts (1 pre-existing lockout detected without retrying; automatic write-ahead rollback to `uplift_unused_password` verified live on a site that silently rejected a password change).

| Outcome (222 settled headless) | Count | Share | Notes |
| --- | ---: | ---: | --- |
| `COMPLETED_PASSWORD_ROTATED` | 2 | 0.9% | Clean-context proven & promoted |
| Reversibly archived dead/stale (`archive-dead`) | 35 | 15.8% | 29 `SKIPPED_LOGIN_REJECTED` + 6 DNS-dead (`ERR_NAME_NOT_RESOLVED`), recoverable in 1Password Archive |
| `FAILED_NO_CHANGE` | 53 | 23.9% | Mostly persistent sign-in forms (27) and passwordless/email-OTP flows after identifier step (17) |
| `SKIPPED_CAPTCHA` | 49 | 22.1% | Headless bot walls / HTTP 403 / CAPTCHAs — use `--headed` for higher completion |
| `SKIPPED_OFF_DOMAIN` | 26 | 11.7% | Rebranded, companion, or third-party SSO redirects refused by eTLD+1 pinning |
| `SKIPPED_UNREACHABLE` (non-DNS) | 13 | 5.9% | 10 WAF `ERR_HTTP2_PROTOCOL_ERROR` + 3 other network errors (left unarchived; 6 DNS-dead counted in archived row above) |
| `SKIPPED_LOGIN_NOT_FOUND` | 18 | 8.1% | No standard login form discovered |
| `SKIPPED_UNSUPPORTED_AUTH` | 14 | 6.3% | Social/SSO-only or missing username/password |
| `SKIPPED_MFA_CHALLENGE` | 8 | 3.6% | Site challenged for existing second factor |
| `FAILED_TRANSIENT` | 3 | 1.4% | Retryable (incl. clean pause when 1Password Desktop auto-locks after ~24 min) |
| `SKIPPED_LOCKED_OUT` | 1 | 0.5% | Pre-existing lockout detected cleanly without retrying |

*(Totals reflect 222 settled accounts from the **v0.1.0 headless baseline**: 37 / 222 = **16.7%** resolved automatically via verified rotation or safe reversible archiving; the remaining accounts were safely triaged into an actionable human follow-up report via `rotato report --reasons` with zero credential loss. Subsequent engine upgrades directly target the top failure buckets from this trial: `blur` + post-fill submit refresh for SPA forms, `"Use password instead"` toggles on email-first screens, custom DOM label extraction, automatic single headed-Chrome fallback on headless WAF/HTTP2/403 walls, and opt-in `--allow-domain` for companion auth portals.)*

---

## State & Audit Files

All local state is stored outside the repository in `~/.local/state/rotato/` (`0700` dir, `0600` files):

- `manifest.json` — secret-free target list (usernames, emails, passwords, and query strings scrubbed)
- `state.sqlite3` — durable per-account state machine, run history, and step telemetry (no secrets)
- `audit.jsonl` — append-only redacted audit log verified by `SecretBox.assert_no_secrets()`
- `.run.lock` — exclusive non-blocking process lock

---

## Development & Releases

```bash
make check       # ruff lint + format check + pytest (unit & Chromium E2E) + go test
make selftest    # run the 18-scenario offline browser self-test
```

Tagging `vX.Y.Z` runs [.github/workflows/release.yml](.github/workflows/release.yml) to cross-compile `rotato-tui` archives with checksums/attestations and attach Python wheel/sdist artifacts to the GitHub Release. To enable automatic PyPI uploads via OIDC Trusted Publishing, register the `pypi` environment on PyPI and set the repository variable `PYPI_PUBLISH_ENABLED=true`.

## License

[MIT](LICENSE)
