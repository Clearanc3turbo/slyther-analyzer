import argparse
import hashlib
import math
import os
import sqlite3
import struct
import sys
import tempfile
from typing import Any, Dict, List, Optional, Tuple


PI_VALUE = math.pi
HARMONIC_DERIVATIVES: Dict[str, float] = {
    "pi": PI_VALUE,
    "pi_over_2": PI_VALUE / 2.0,
    "two_pi": 2.0 * PI_VALUE,
    "pi_squared": PI_VALUE ** 2,
    "golden_pi": PI_VALUE * ((1.0 + math.sqrt(5.0)) / 2.0),
    "adonis_cadence": (PI_VALUE ** 3) / 10.0,
}

PI_PAYLOAD_STRUCT = struct.Struct("<Qdd32s")  # 8 + 8 + 8 + 32 = 56 bytes


def cascading_harmonic_adonis_ratio(step: int, base_amplitude: float = 1.0) -> float:
    """Deterministic cascading harmonic Adonis projection normalized to pi derivatives."""
    safe_step = max(1, int(step))
    harmonic_sum = 0.0
    for k in range(1, safe_step + 1):
        harmonic_sum += math.sin(k * PI_VALUE / 6.0) ** 2 + (1.0 / (k * PI_VALUE))
    return base_amplitude * (harmonic_sum * PI_VALUE) / safe_step


def encode_pi_rail_payload_56(
    *,
    amount_units: int,
    step: int,
    rail_context: Tuple[str, ...] = (),
) -> Tuple[bytes, float]:
    """Pack a deterministic 56-byte .pi test rail payload and return its harmonic ratio."""
    ratio = cascading_harmonic_adonis_ratio(step=step)
    digest = hashlib.sha256("|".join(("pi-sandbox", str(step), *rail_context)).encode("utf-8")).digest()
    packed = PI_PAYLOAD_STRUCT.pack(amount_units, ratio, PI_VALUE, digest)
    return packed, ratio


class PiSandboxLedger:
    """Isolated local SQLite WAL ledger for .pi harmonic sandbox testing (no /dev/shm or network)."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._conn = sqlite3.connect(db_path)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pi_sandbox_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                step INTEGER NOT NULL,
                symbol TEXT NOT NULL,
                harmonic_ratio REAL NOT NULL,
                payload_sha256 TEXT NOT NULL,
                status TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def record_intent(self, *, step: int, symbol: str, amount_units: int) -> Dict[str, Any]:
        if amount_units <= 0 or step <= 0:
            status = "QUARANTINED:PI_INVALID_STEP_OR_AMOUNT"
            self._conn.execute(
                """
                INSERT INTO pi_sandbox_events (step, symbol, harmonic_ratio, payload_sha256, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                (step, symbol, 0.0, hashlib.sha256(b"invalid").hexdigest(), status),
            )
            self._conn.commit()
            return {"accepted": False, "status": status, "harmonic_ratio": 0.0}

        payload, ratio = encode_pi_rail_payload_56(
            amount_units=amount_units,
            step=step,
            rail_context=(".pi", symbol),
        )
        p_hash = hashlib.sha256(payload).hexdigest()
        status = "PI_SANDBOX_VERIFIED"
        self._conn.execute(
            """
            INSERT INTO pi_sandbox_events (step, symbol, harmonic_ratio, payload_sha256, status)
            VALUES (?, ?, ?, ?, ?)
            """,
            (step, symbol, ratio, p_hash, status),
        )
        self._conn.commit()
        return {"accepted": True, "status": status, "harmonic_ratio": ratio, "payload_sha256": p_hash}

    def close(self) -> None:
        self._conn.close()


def run_pi_sandbox_suite(steps: int = 5, verbose: bool = False) -> Tuple[str, ...]:
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = os.path.join(tmpdir, "pi_sandbox.sqlite")
        ledger = PiSandboxLedger(db_file)
        try:
            statuses: List[str] = []
            for s in range(1, steps + 1):
                res = ledger.record_intent(step=s, symbol="PI-SANDBOX", amount_units=1000 * s)
                assert res["accepted"] is True
                assert math.isfinite(res["harmonic_ratio"]) and res["harmonic_ratio"] > 0.0
                statuses.append(res["status"])
                if verbose:
                    print(f"[step={s}] ratio={res['harmonic_ratio']:.6f} status={res['status']}")

            bad = ledger.record_intent(step=0, symbol="PI-SANDBOX", amount_units=0)
            assert bad["accepted"] is False and bad["status"] == "QUARANTINED:PI_INVALID_STEP_OR_AMOUNT"
            statuses.append(bad["status"])
            return tuple(statuses)
        finally:
            ledger.close()


def test_pi_harmonic_sandbox() -> None:
    statuses = run_pi_sandbox_suite(steps=5, verbose=False)
    assert "PI_SANDBOX_VERIFIED" in statuses
    assert "QUARANTINED:PI_INVALID_STEP_OR_AMOUNT" in statuses


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Standalone .pi cascading harmonic Adonis sandbox runner.")
    parser.add_argument("--steps", type=int, default=5, help="Number of harmonic cascade steps (default: 5)")
    parser.add_argument("--verbose", action="store_true", help="Print per-step harmonic ratios")
    args = parser.parse_args(argv)
    try:
        statuses = run_pi_sandbox_suite(steps=args.steps, verbose=args.verbose)
    except AssertionError as exc:
        print(f"PI_SANDBOX_FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"PI_SANDBOX_PASSED: {len(statuses)} events verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
