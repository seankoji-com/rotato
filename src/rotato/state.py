"""Durable SQLite progress store and append-only redacted JSONL audit log."""

from __future__ import annotations

import fcntl
import json
import os
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from rotato.config import DEFAULT_STATE_DIR
from rotato.models import ENGINE_VERSION, AccountState, AccountTarget, FailureClass, RunPolicy
from rotato.redaction import SecretBox


class RunLockError(RuntimeError):
    """Raised when another rotato run already holds the state-directory lock."""


@contextmanager
def acquire_run_lock(state_dir: Path = DEFAULT_STATE_DIR) -> Iterator[Path]:
    """Non-blocking exclusive lock preventing concurrent runs from racing on the same vault items."""
    directory = Path(state_dir)
    directory.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    lock_path = directory / ".run.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RunLockError(f"Another rotato run already holds {lock_path}; wait for it to finish first.") from None
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))
        yield lock_path
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


# Columns added after the initial schema. Existing databases are migrated in place.
_ACCOUNT_MIGRATIONS: tuple[tuple[str, str], ...] = (
    ("staged_in_vault", "INTEGER NOT NULL DEFAULT 0"),
    ("failure_class", "TEXT NOT NULL DEFAULT 'NONE'"),
    ("engine_version", "INTEGER NOT NULL DEFAULT 1"),
    ("auth_probe_url", "TEXT"),
    ("totp_available", "INTEGER NOT NULL DEFAULT 0"),
    ("probe_outcome", "TEXT"),
    ("recovery_attempts", "INTEGER NOT NULL DEFAULT 0"),
    ("promotion_pending", "INTEGER NOT NULL DEFAULT 0"),
    ("totp_pending", "INTEGER NOT NULL DEFAULT 0"),
    ("archived_in_vault", "INTEGER NOT NULL DEFAULT 0"),
)
# States decided by vault contents or scope rules alone; a new engine would decide the same.
_ENGINE_INDEPENDENT = frozenset({AccountState.SKIPPED_HAS_MFA, AccountState.SKIPPED_OUT_OF_SCOPE})
_RECOVERY_STATES = frozenset({AccountState.STAGED, AccountState.VERIFYING, AccountState.STAGED_UNVERIFIED})


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_state(raw: Any) -> AccountState:
    try:
        return AccountState(str(raw))
    except ValueError:
        return AccountState.PENDING


class StateStore:
    """SQLite state machine ledger + append-only redacted audit log. Never stores secrets."""

    def __init__(self, state_dir: Path = DEFAULT_STATE_DIR) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.state_dir, 0o700)
        except OSError:
            pass
        self.db_path = self.state_dir / "state.sqlite3"
        self.audit_path = self.state_dir / "audit.jsonl"
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, timeout=30, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._init_schema()
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                dry_run INTEGER NOT NULL,
                policy_json TEXT NOT NULL,
                halt_reason TEXT
            );

            CREATE TABLE IF NOT EXISTS accounts (
                item_id TEXT PRIMARY KEY,
                vault_id TEXT NOT NULL,
                vault_name TEXT NOT NULL,
                title TEXT NOT NULL,
                primary_url TEXT NOT NULL,
                primary_host TEXT NOT NULL,
                registrable_domain TEXT NOT NULL,
                state TEXT NOT NULL,
                phase TEXT,
                staged_in_vault INTEGER NOT NULL DEFAULT 0,
                totp_enrolled INTEGER NOT NULL DEFAULT 0,
                passkey_available INTEGER NOT NULL DEFAULT 0,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                last_reason TEXT,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS step_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                item_id TEXT NOT NULL,
                ts TEXT NOT NULL,
                phase TEXT NOT NULL,
                action TEXT NOT NULL,
                target_ref TEXT,
                outcome TEXT NOT NULL,
                detail TEXT NOT NULL
            );
            """
        )
        existing = {row["name"] for row in self._conn.execute("PRAGMA table_info(accounts)")}
        for name, ddl in _ACCOUNT_MIGRATIONS:
            if name in existing:
                continue
            try:
                self._conn.execute(f"ALTER TABLE accounts ADD COLUMN {name} {ddl}")
            except sqlite3.OperationalError as exc:
                if "duplicate column" not in str(exc).lower():
                    raise
        self._conn.commit()

    def start_run(self, policy: RunPolicy) -> str:
        run_id = uuid.uuid4().hex[:12]
        with self._lock:
            self._conn.execute(
                "INSERT INTO runs (run_id, started_at, dry_run, policy_json) VALUES (?, ?, ?, ?)",
                (
                    run_id,
                    _utc_now(),
                    int(policy.dry_run),
                    json.dumps(
                        {
                            "engine_version": ENGINE_VERSION,
                            "max_steps_per_phase": policy.max_steps_per_phase,
                            "account_timeout_s": policy.account_timeout_s,
                            "max_consecutive_failures": policy.max_consecutive_failures,
                            "max_unverified_per_run": policy.max_unverified_per_run,
                            "max_attempts_per_account": policy.max_attempts_per_account,
                            "halt_on_needs_human_recovery": policy.halt_on_needs_human_recovery,
                            "enable_totp_enrollment": policy.enable_totp_enrollment,
                            "archive_non_functional": policy.archive_non_functional,
                            "password_length": policy.password_length,
                            "dry_run": policy.dry_run,
                        },
                        sort_keys=True,
                    ),
                ),
            )
            self._conn.commit()
        return run_id

    def finish_run(self, run_id: str, halt_reason: str | None = None) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE runs SET finished_at = ?, halt_reason = ? WHERE run_id = ?",
                (_utc_now(), halt_reason, run_id),
            )
            self._conn.commit()

    def seed_targets(self, targets: tuple[AccountTarget, ...] | list[AccountTarget]) -> int:
        inserted = 0
        now = _utc_now()
        with self._lock:
            for t in targets:
                cur = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO accounts (
                        item_id, vault_id, vault_name, title, primary_url,
                        primary_host, registrable_domain, state, engine_version, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        t.item_id,
                        t.vault_id,
                        t.vault_name,
                        t.title,
                        t.primary_url,
                        t.primary_host,
                        t.registrable_domain,
                        AccountState.PENDING.value,
                        ENGINE_VERSION,
                        now,
                    ),
                )
                inserted += cur.rowcount
            self._conn.commit()
        return inserted

    def get_account_row(self, item_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM accounts WHERE item_id = ?", (item_id,)).fetchone()
            return dict(row) if row is not None else None

    def scrub_account_metadata(self, item_id: str, secret_box: SecretBox) -> None:
        """Scrub account title/URL in SQLite once live credentials are known (e.g. email in item title)."""
        with self._lock:
            row = self.get_account_row(item_id)
            if row is None:
                return
            safe_title = secret_box.scrub_text(str(row.get("title") or ""))
            safe_url = secret_box.scrub_text(str(row.get("primary_url") or "").split("?", 1)[0])
            if safe_title != row.get("title") or safe_url != row.get("primary_url"):
                self._conn.execute(
                    "UPDATE accounts SET title = ?, primary_url = ? WHERE item_id = ?",
                    (safe_title, safe_url, item_id),
                )
                self._conn.commit()

    def needs_processing(
        self, item_id: str, policy: RunPolicy, *, current_domain: str | None = None
    ) -> tuple[bool, str]:
        """Should this run touch the account? Returns (yes/no, why)."""
        with self._lock:
            row = self.get_account_row(item_id)
            if row is None:
                return True, "new"
            state = parse_state(row["state"])
            if state.category == "completed":
                if int(row.get("totp_pending") or 0):
                    recovery_cap = max(policy.max_attempts_per_account, 2)
                    if int(row.get("recovery_attempts") or 0) >= recovery_cap:
                        return False, f"{state.value}: totp reconciliation limit reached"
                    return True, "reconcile_totp"
                return False, f"already {state.value}"
            if state is AccountState.DOMAIN_UPDATED and current_domain:
                recorded_domain = str(row.get("registrable_domain") or "").lower()
                if recorded_domain and current_domain.lower() != recorded_domain:
                    self._conn.execute(
                        "UPDATE accounts SET registrable_domain = ?, state = ?, attempt_count = 0, updated_at = ? "
                        "WHERE item_id = ?",
                        (current_domain.lower(), AccountState.PENDING.value, _utc_now(), item_id),
                    )
                    self._conn.commit()
                    return True, "domain_updated_recheck"
            if state in _ENGINE_INDEPENDENT:
                return False, f"already {state.value}"
            if state is AccountState.NEEDS_HUMAN_RECOVERY:
                return False, "waiting for operator: NEEDS_HUMAN_RECOVERY"
            if int(row.get("engine_version") or 1) < ENGINE_VERSION:
                self._conn.execute(
                    "UPDATE accounts SET attempt_count = 0, recovery_attempts = 0, engine_version = ?, state = ? "
                    "WHERE item_id = ?",
                    (ENGINE_VERSION, AccountState.PENDING.value, item_id),
                )
                self._conn.commit()
                return True, "retry_with_new_engine"
            if state.is_terminal:
                return False, f"already {state.value}"
            if state in _RECOVERY_STATES:
                recovery_cap = max(policy.max_attempts_per_account, 2)
                if int(row.get("recovery_attempts") or 0) >= recovery_cap:
                    return False, f"{state.value}: reconciliation limit reached"
                return True, "reconcile"
            if state in {AccountState.IN_PROGRESS, AccountState.FAILED_TRANSIENT}:
                if int(row["attempt_count"]) >= policy.max_attempts_per_account:
                    return False, f"{state.value}: attempt limit reached"
            return True, "pending"

    def update_account(
        self,
        item_id: str,
        *,
        state: AccountState,
        phase: str | None = None,
        staged_in_vault: bool | None = None,
        totp_enrolled: bool | None = None,
        passkey_available: bool | None = None,
        totp_available: bool | None = None,
        totp_pending: bool | None = None,
        promotion_pending: bool | None = None,
        archived_in_vault: bool | None = None,
        auth_probe_url: str | None = None,
        failure_class: FailureClass | None = None,
        increment_attempts: bool = False,
        increment_recovery_attempts: bool = False,
        reason: str = "",
        secret_box: SecretBox | None = None,
    ) -> None:
        safe_reason = secret_box.scrub_text(reason) if secret_box else reason
        if secret_box:
            secret_box.assert_no_secrets(safe_reason)

        updates = ["state = ?", "updated_at = ?", "last_reason = ?", "engine_version = ?"]
        params: list[Any] = [state.value, _utc_now(), safe_reason[:400], ENGINE_VERSION]
        if phase is not None:
            updates.append("phase = ?")
            params.append(phase)
        for column, value in (
            ("staged_in_vault", staged_in_vault),
            ("totp_enrolled", totp_enrolled),
            ("passkey_available", passkey_available),
            ("totp_available", totp_available),
            ("totp_pending", totp_pending),
            ("promotion_pending", promotion_pending),
            ("archived_in_vault", archived_in_vault),
        ):
            if value is not None:
                updates.append(f"{column} = ?")
                params.append(int(value))
        if auth_probe_url is not None:
            safe_url = secret_box.scrub_text(auth_probe_url) if secret_box else auth_probe_url
            updates.append("auth_probe_url = ?")
            params.append(safe_url[:500])
        if failure_class is not None:
            updates.append("failure_class = ?")
            params.append(failure_class.value)
        if increment_attempts:
            updates.append("attempt_count = attempt_count + 1")
        if increment_recovery_attempts:
            updates.append("recovery_attempts = recovery_attempts + 1")

        params.append(item_id)
        with self._lock:
            self._conn.execute(f"UPDATE accounts SET {', '.join(updates)} WHERE item_id = ?", params)
            self._conn.commit()

    def set_probe_outcome(self, item_id: str, outcome: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE accounts SET probe_outcome = ? WHERE item_id = ?", (outcome[:200], item_id))
            self._conn.commit()

    def record_step(
        self,
        *,
        run_id: str,
        item_id: str,
        phase: str,
        action: str,
        target_ref: str | None,
        outcome: str,
        detail: str,
        secret_box: SecretBox | None = None,
    ) -> None:
        safe_detail = secret_box.scrub_text(detail) if secret_box else detail
        if secret_box:
            secret_box.assert_no_secrets(safe_detail)
        ts = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO step_events (run_id, item_id, ts, phase, action, target_ref, outcome, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (run_id, item_id, ts, phase, action, target_ref, outcome, safe_detail[:500]),
            )
            self._conn.commit()
            self.append_audit(
                {
                    "ts": ts,
                    "run_id": run_id,
                    "item_id": item_id,
                    "phase": phase,
                    "action": action,
                    "target_ref": target_ref,
                    "outcome": outcome,
                    "detail": safe_detail[:500],
                },
                secret_box=secret_box,
            )

    def append_audit(self, event: dict[str, Any], *, secret_box: SecretBox | None = None) -> None:
        safe_event = secret_box.scrub_obj(event) if secret_box else event
        line = json.dumps(safe_event, sort_keys=True, ensure_ascii=False)
        if secret_box:
            secret_box.assert_no_secrets(line)
        with self._lock:
            with self.audit_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
            try:
                os.chmod(self.audit_path, 0o600)
            except OSError:
                pass

    def status_summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for row in self._conn.execute("SELECT state, COUNT(*) AS n FROM accounts GROUP BY state"):
            counts[str(row["state"])] = int(row["n"])
        categories: dict[str, int] = {}
        for state, n in counts.items():
            category = parse_state(state).category
            categories[category] = categories.get(category, 0) + n

        needs_human = [
            dict(row)
            for row in self._conn.execute(
                """
                SELECT item_id, title, registrable_domain, state, staged_in_vault, totp_pending,
                       last_reason, updated_at
                FROM accounts
                WHERE state IN ('NEEDS_HUMAN_RECOVERY', 'STAGED_UNVERIFIED', 'STAGED', 'VERIFYING')
                   OR totp_pending = 1
                ORDER BY updated_at DESC
                """
            )
        ]
        passkey_candidates = [
            dict(row)
            for row in self._conn.execute(
                """
                SELECT item_id, title, registrable_domain, state
                FROM accounts
                WHERE passkey_available = 1
                ORDER BY registrable_domain
                """
            )
        ]
        last_run = self._conn.execute(
            "SELECT run_id, started_at, finished_at, dry_run, halt_reason FROM runs ORDER BY started_at DESC LIMIT 1"
        ).fetchone()
        return {
            "counts": counts,
            "categories": categories,
            "total": sum(counts.values()),
            "needs_attention": needs_human,
            "passkey_candidates": passkey_candidates,
            "last_run": dict(last_run) if last_run else None,
        }

    def all_account_rows(self) -> dict[str, dict[str, Any]]:
        """Return compact account status rows keyed by item_id (used by the TUI)."""
        return {
            str(r["item_id"]): dict(r)
            for r in self._conn.execute(
                """
                SELECT item_id, state, COALESCE(phase, '') AS phase, staged_in_vault, totp_enrolled,
                       COALESCE(totp_pending, 0) AS totp_pending,
                       COALESCE(archived_in_vault, 0) AS archived_in_vault,
                       passkey_available, attempt_count, COALESCE(last_reason, '') AS last_reason, updated_at
                FROM accounts
                """
            )
        }

    def mark_archived(self, item_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE accounts SET archived_in_vault = 1, updated_at = ? WHERE item_id = ?",
                (_utc_now(), item_id),
            )
            self._conn.commit()

    def archivable_non_functional(self) -> list[dict[str, Any]]:
        """Unarchived items already proven non-functional (explicit login rejection or dead DNS)."""
        return [
            dict(row)
            for row in self._conn.execute(
                """
                SELECT item_id, vault_id, vault_name, title, registrable_domain, state, last_reason
                FROM accounts
                WHERE COALESCE(archived_in_vault, 0) = 0
                  AND COALESCE(staged_in_vault, 0) = 0
                  AND COALESCE(totp_pending, 0) = 0
                  AND (
                    state = 'SKIPPED_LOGIN_REJECTED'
                    OR (state = 'SKIPPED_UNREACHABLE' AND last_reason LIKE '%ERR_NAME_NOT_RESOLVED%')
                  )
                ORDER BY registrable_domain, item_id
                """
            )
        ]

    def report(self) -> dict[str, list[dict[str, Any]]]:
        """Every account grouped by state, for the operator's follow-up list."""
        grouped: dict[str, list[dict[str, Any]]] = {}
        for row in self._conn.execute(
            """
            SELECT item_id, title, registrable_domain, vault_name, state, last_reason, attempt_count,
                   staged_in_vault, totp_enrolled, totp_available, totp_pending,
                   COALESCE(archived_in_vault, 0) AS archived_in_vault,
                   passkey_available, probe_outcome
            FROM accounts ORDER BY state, registrable_domain
            """
        ):
            grouped.setdefault(str(row["state"]), []).append(dict(row))
        return grouped
