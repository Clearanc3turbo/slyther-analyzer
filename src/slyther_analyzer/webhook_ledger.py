"""Local verification and tamper-evident storage for GitHub webhook deliveries."""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import sqlite3
from typing import Iterator


_SIGNATURE_PATTERN = re.compile(r"sha256=[0-9a-f]{64}\Z")
_EMPTY_HASH = "0" * 64


class WebhookSignatureError(ValueError):
    """Raised when a GitHub webhook signature is missing or invalid."""


class DeliveryConflictError(RuntimeError):
    """Raised when a delivery ID is reused for different webhook content."""


class LedgerIntegrityError(RuntimeError):
    """Raised when stored webhook records fail hash-chain verification."""


def verify_github_signature(
    secret: str | bytes,
    body: bytes,
    signature: str,
) -> None:
    """Validate GitHub's X-Hub-Signature-256 header for the exact request body."""
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    if not secret_bytes:
        raise ValueError("webhook secret must not be empty")
    if not isinstance(body, bytes):
        raise TypeError("webhook body must be bytes")
    if not isinstance(signature, str) or not _SIGNATURE_PATTERN.fullmatch(signature):
        raise WebhookSignatureError("invalid GitHub webhook signature")

    expected = "sha256=" + hmac.new(
        secret_bytes,
        body,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise WebhookSignatureError("invalid GitHub webhook signature")


class SQLiteWebhookLedger:
    """Persist verified GitHub deliveries in a local SQLite WAL hash chain."""

    def __init__(self, database: str | Path, secret: str | bytes) -> None:
        if str(database) == ":memory:":
            raise ValueError("webhook ledger requires a persistent database path")
        self._database = Path(database).expanduser().resolve()
        self._secret = secret.encode("utf-8") if isinstance(secret, str) else secret
        if not self._secret:
            raise ValueError("webhook secret must not be empty")

        self._database.parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as connection:
            mode = connection.execute("PRAGMA journal_mode=WAL").fetchone()
            if mode is None or mode[0].lower() != "wal":
                raise RuntimeError("SQLite could not enable WAL journal mode")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS webhook_deliveries (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    delivery_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    body BLOB NOT NULL,
                    body_sha256 TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                )
                """
            )
            connection.commit()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self._database, timeout=5.0)
        try:
            connection.execute("PRAGMA busy_timeout=5000")
            connection.execute("PRAGMA synchronous=FULL")
            yield connection
        finally:
            connection.close()

    def accept_delivery(
        self,
        delivery_id: str,
        event_type: str,
        body: bytes,
        signature: str,
    ) -> bool:
        """Verify and record a delivery; return False for an exact duplicate."""
        verify_github_signature(self._secret, body, signature)
        if not delivery_id or not delivery_id.strip():
            raise ValueError("delivery ID must not be empty")
        if not event_type or not event_type.strip():
            raise ValueError("event type must not be empty")

        body_hash = hashlib.sha256(body).hexdigest()
        received_at = datetime.now(timezone.utc).isoformat()
        with self._connection() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                existing = connection.execute(
                    """
                    SELECT event_type, body_sha256
                    FROM webhook_deliveries
                    WHERE delivery_id = ?
                    """,
                    (delivery_id,),
                ).fetchone()
                if existing is not None:
                    connection.rollback()
                    if existing != (event_type, body_hash):
                        raise DeliveryConflictError(
                            "delivery ID was already used for different content"
                        )
                    return False

                previous = connection.execute(
                    """
                    SELECT event_hash
                    FROM webhook_deliveries
                    ORDER BY sequence DESC
                    LIMIT 1
                    """
                ).fetchone()
                previous_hash = previous[0] if previous else _EMPTY_HASH
                cursor = connection.execute(
                    """
                    INSERT INTO webhook_deliveries (
                        delivery_id, event_type, received_at, body, body_sha256,
                        previous_hash, event_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        delivery_id,
                        event_type,
                        received_at,
                        body,
                        body_hash,
                        previous_hash,
                        "",
                    ),
                )
                sequence = cursor.lastrowid
                if sequence is None:
                    raise RuntimeError("SQLite did not return the ledger sequence")
                event_hash = self._event_hash(
                    sequence,
                    delivery_id,
                    event_type,
                    received_at,
                    body_hash,
                    previous_hash,
                )
                connection.execute(
                    "UPDATE webhook_deliveries SET event_hash = ? WHERE sequence = ?",
                    (event_hash, sequence),
                )
                connection.commit()
                return True
            except Exception:
                connection.rollback()
                raise

    def verify_chain(self) -> None:
        """Verify payload hashes and chain links, raising on any inconsistency."""
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT sequence, delivery_id, event_type, received_at, body,
                       body_sha256, previous_hash, event_hash
                FROM webhook_deliveries
                ORDER BY sequence
                """
            )
            previous_hash = _EMPTY_HASH
            for expected_sequence, row in enumerate(rows, start=1):
                (
                    sequence,
                    delivery_id,
                    event_type,
                    received_at,
                    body,
                    body_hash,
                    stored_previous,
                    event_hash,
                ) = row
                actual_body_hash = hashlib.sha256(body).hexdigest()
                expected_hash = self._event_hash(
                    sequence,
                    delivery_id,
                    event_type,
                    received_at,
                    body_hash,
                    stored_previous,
                )
                if (
                    sequence != expected_sequence
                    or body_hash != actual_body_hash
                    or stored_previous != previous_hash
                    or event_hash != expected_hash
                ):
                    raise LedgerIntegrityError(
                        f"webhook ledger integrity check failed at sequence {sequence}"
                    )
                previous_hash = event_hash

    @staticmethod
    def _event_hash(
        sequence: int,
        delivery_id: str,
        event_type: str,
        received_at: str,
        body_hash: str,
        previous_hash: str,
    ) -> str:
        record = {
            "body_sha256": body_hash,
            "delivery_id": delivery_id,
            "event_type": event_type,
            "previous_hash": previous_hash,
            "received_at": received_at,
            "sequence": sequence,
        }
        encoded = json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()
