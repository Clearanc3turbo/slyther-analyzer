"""Tests for local GitHub webhook verification and audit storage."""

from contextlib import closing
import hashlib
import hmac
import sqlite3

import pytest

from slyther_analyzer.webhook_ledger import (
    DeliveryConflictError,
    LedgerIntegrityError,
    SQLiteWebhookLedger,
    WebhookSignatureError,
)


SECRET = b"local-test-secret-with-enough-entropy"


def signature(body: bytes) -> str:
    digest = hmac.new(SECRET, body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def test_ledger_verifies_deduplicates_and_chains_deliveries(tmp_path):
    database = tmp_path / "audit" / "webhooks.sqlite3"
    ledger = SQLiteWebhookLedger(database, SECRET)
    body = b'{"action":"completed"}'

    assert ledger.accept_delivery("delivery-1", "workflow_run", body, signature(body))
    assert not ledger.accept_delivery(
        "delivery-1",
        "workflow_run",
        body,
        signature(body),
    )
    assert ledger.accept_delivery("delivery-2", "check_suite", b"{}", signature(b"{}"))

    ledger.verify_chain()
    with closing(sqlite3.connect(database)) as connection:
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert connection.execute(
            "SELECT COUNT(*) FROM webhook_deliveries"
        ).fetchone()[0] == 2


def test_invalid_signature_is_not_recorded(tmp_path):
    ledger = SQLiteWebhookLedger(tmp_path / "webhooks.sqlite3", SECRET)

    with pytest.raises(WebhookSignatureError):
        ledger.accept_delivery("delivery-1", "workflow_run", b"{}", "sha256=invalid")

    with closing(sqlite3.connect(tmp_path / "webhooks.sqlite3")) as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM webhook_deliveries"
        ).fetchone()[0] == 0


def test_reused_delivery_id_with_different_content_is_rejected(tmp_path):
    ledger = SQLiteWebhookLedger(tmp_path / "webhooks.sqlite3", SECRET)
    ledger.accept_delivery("delivery-1", "workflow_run", b"{}", signature(b"{}"))

    with pytest.raises(DeliveryConflictError):
        ledger.accept_delivery(
            "delivery-1",
            "workflow_run",
            b'{"different":true}',
            signature(b'{"different":true}'),
        )


def test_chain_verification_detects_payload_tampering(tmp_path):
    database = tmp_path / "webhooks.sqlite3"
    ledger = SQLiteWebhookLedger(database, SECRET)
    ledger.accept_delivery("delivery-1", "workflow_run", b"{}", signature(b"{}"))

    with closing(sqlite3.connect(database)) as connection:
        connection.execute(
            "UPDATE webhook_deliveries SET body = ? WHERE delivery_id = ?",
            (b'{"tampered":true}', "delivery-1"),
        )
        connection.commit()

    with pytest.raises(LedgerIntegrityError):
        ledger.verify_chain()


def test_ledger_requires_persistent_storage(tmp_path):
    with pytest.raises(ValueError, match="persistent database path"):
        SQLiteWebhookLedger(":memory:", SECRET)
