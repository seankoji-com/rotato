# rotato

**Deterministic, zero-lockout credential rotation and TOTP enrollment harness — with a Charm v2 Go TUI.**

Rotato rotates weak or reused web passwords and enrolls RFC 6238 authenticator apps (TOTP) under strict write-ahead, clean-context verification, and zero-secret-exposure invariants. Most login, navigation, password-change, and proof flows run deterministically in Python + Playwright Chromium; an optional local or subscription-backed LLM is consulted only as a bounded, blind helper when a site layout is unfamiliar.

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

Requires Python 3.11+, [`uv`](https://docs.astral.sh/uv/), and (for the optional TUI) Go 1.25+.

```bash
git clone https://github.com/seankoji-com/rotato.git
cd rotato

# Install Python engine + Playwright Chromium (add --extra onepassword for 1Password SDK)
uv sync --extra dev --extra onepassword
uv run playwright install chromium
```

### 2. Run the 18-Scenario Offline Self-Test (Real Chromium, Zero Network)

Prove every safety invariant locally against built-in fake websites before touching any real account:

```bash
uv run rotato selftest --scripted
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
make tui
./tui/rotato-tui
```

TUI keybindings: `v` vault picker • `d` discover • `t` dry-run • `r` pilot selected • `b` batch all • `m` headed/headless • `o` TOTP on/off • `/` filter • `tab` switch pane • `q` quit.

---

## Zero-API-Cost & Local LLM Configuration

Rotato is built to run at **$0 API cost**:

- **Deterministic-only mode (`--no-llm`)**: Handles standard login forms, change-password forms, and clean-context verification with no model at all.
- **Any local OpenAI-compatible server**: Works out of the box with **Ollama**, **vLLM**, **llama.cpp**, **LM Studio**, or a local **LiteLLM** gateway (`http://127.0.0.1:11434/v1` by default).
- **Refusal & outage fallback chain**: Configure `fallback_models` in `config.toml` (or repeatable `--fallback-model`) to fall back transparently if a primary model refuses a security-settings turn or is unavailable.
- **Paid-model & remote-host guards**: Refuses public LLM URLs (unless `--allow-remote-llm`) and paid API-billed prefixes (`api-`, `openai/`, `anthropic/`, `openrouter/`, unless `--allow-paid-models`).

### Local Subscription CLI Planners (`codex`, `claude`, `gemini`)

Rotato includes a `SubprocessCLIPlanner` extension point (`--planner-cmd` or `llm.planner_cmd` in `config.toml`) so you can plug in local subscription-backed CLIs without paying per-token API fees:

```toml
[llm]
# Receives the redacted system instructions + scrubbed page JSON on stdin,
# and returns one AgentAction JSON object on stdout.
planner_cmd = ["claude", "-p", "--output-format", "text"]
# Or a thin wrapper around `codex exec` or `gemini -p`
```

Because `build_redacted_prompt()` runs `PageSnapshot.to_prompt_dict()`, `SecretBox.scrub_obj()`, and `SecretBox.assert_no_secrets()` *before* spawning the subprocess (with `shell=False`), raw passwords, emails, and TOTP secrets never reach stdin.

---

## Adding Another Password Manager (`VaultAdapter`)

1Password (`OnePasswordAdapter` via `onepassword-sdk` `DesktopAuth`) is built in behind the backend-neutral [`VaultAdapter`](src/rotato/vault.py) protocol. To add **Bitwarden**, **KeePassXC**, or **pass**, implement `VaultAdapter` while upholding its four write-ahead invariants:

1. `stage_new_password` / `stage_totp`: store in memory/IPC beside the primary secret and read-back verify before returning.
2. CAS conflict check: refuse to overwrite an existing different staged secret.
3. `promote_staged_password` / `promote_staged_totp`: archive previous secret to `uplift_previous_password`, verify read-back of the new primary, and delete the staged field last.
4. `clear_staged_password`: move an unused staged password to `uplift_unused_password`; never permanently delete a typed password.

---

## State & Audit Files

All local state is stored outside the repository in `~/.local/state/rotato/` (`0700` dir, `0600` files):

- `manifest.json` — secret-free target list (usernames, emails, passwords, and query strings scrubbed)
- `state.sqlite3` — durable per-account state machine, run history, and step telemetry (no secrets)
- `audit.jsonl` — append-only redacted audit log verified by `SecretBox.assert_no_secrets()`
- `.run.lock` — exclusive non-blocking process lock

---

## Development

```bash
make check       # ruff lint + format check + pytest (unit & Chromium E2E) + go test
make selftest    # run the 18-scenario offline browser self-test
```

## License

[MIT](LICENSE)
