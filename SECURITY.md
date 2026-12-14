# Security Policy

Rotato is designed to automate credential rotation and TOTP enrollment **without** creating new lockout or secret-leak failure modes.

## Core Security Invariants

1. **In-memory write-ahead staging**: New passwords and TOTP setup keys are staged in your password manager over authenticated IPC (e.g., `onepassword-sdk` `DesktopAuth`) and read-back verified before a single keystroke reaches a website. No plaintext secret temp files are ever written to disk.
2. **Clean-context proof before promotion**: The primary password in your vault is replaced only after a brand-new, isolated browser context proves the new password signs in. Weak login signals require an unauthenticated control probe confirming that an anonymous browser cannot load the same private URL.
3. **Never delete a typed password**:
   - If the old password is proven to still sign in *and* the site explicitly rejected the new password, the staged candidate is moved to `uplift_unused_password` (never deleted).
   - If the new password login was inconclusive or timed out, both passwords stay preserved (`STAGED_UNVERIFIED`).
   - If both passwords are rejected or a lockout occurs, Rotato preserves both credentials, marks `NEEDS_HUMAN_RECOVERY`, and halts the batch.
4. **Blind opaque handles**: Any optional LLM planner receives only redacted DOM structure (`PageSnapshot.to_prompt_dict()`) scrubbed by `SecretBox` and pattern-masked by `mask_codes`. The model emits opaque handles (`USERNAME`, `EMAIL`, `CURRENT_PASSWORD`, `NEW_PASSWORD`, `TOTP_CODE`); the browser broker resolves and fills values locally.
5. **Deterministic controls outside the LLM**:
   - Destructive-action and confirmation-dialog click guards (`delete`, `close account`, `pay`, `reset password`, etc.)
   - Keyboard allowlist (`Enter`, `Escape`, `Tab`, `ArrowDown`, `ArrowUp`, `Space`)
   - Password-role field guards (cannot type `CURRENT_PASSWORD` into a new-password box or vice versa)
   - Per-account submission budget (at most 3 password submissions across all phases)
   - Global scope denylist (loopback, RFC1918/CGNAT/raw IPs, local/internal TLDs, password managers) + per-account `eTLD+1` navigation pinning
   - Exclusive `.run.lock`, compare-and-swap vault checks, and lockout/systemic circuit breakers
   - Stripped `DEBUG` environment variable so Playwright never logs typed values

## Local-Only Inference Default

By default, Rotato refuses LLM endpoints outside loopback, private LAN IPs, `.local`/`.lan`/`.home.arpa`/`.internal`, or explicitly configured `trusted_hosts`. Paid API-billed model prefixes (`api-`, `openai/`, `anthropic/`, `openrouter/`) are also refused unless explicitly opted in.

If you opt into `--allow-remote-llm`, be aware that **redacted** page structure (element labels, headings, and stripped URLs without secrets, usernames, or code shapes) will be sent to that endpoint.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories on `seankoji-com/rotato` (`Security` → `Advisories` → `Report a vulnerability`). Include reproduction steps, affected component (`vault`, `browser`, `redaction`, `scope`, `llm_client`, or `tui`), and impact.
