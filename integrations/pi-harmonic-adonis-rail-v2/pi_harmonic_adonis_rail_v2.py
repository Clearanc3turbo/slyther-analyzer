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

REMEDIATION_PLAYBOOK: Dict[str, str] = {
    "QUARANTINED:PI_INVALID_STEP_OR_AMOUNT": "QUARANTINE_AND_HALT",
    "QUARANTINED:PI_HARMONIC_DRIFT_BREACH": "QUARANTINE_AND_HALT",
    "QUARANTINED:PI_LOCKUP_OR_TRANCHE_EXCEEDED": "THROTTLE_TRANCHE_AND_REPRICE",
    "QUARANTINED:PI_ATTESTATION_OR_KYC_REQUIRED": "HOLD_FOR_VERIFIED_ATTESTATION",
    "REMEDIATE:PI_AMM_LIQUIDITY_UNAVAILABLE": "HOLD_FOR_MAINNET_LIQUIDITY",
    "REMEDIATE:PI_SLIPPAGE_EXCEEDED": "THROTTLE_TRANCHE_AND_REPRICE",
    "REMEDIATE:PI_BREAKER_OPEN": "REQUIRE_ATTESTED_RESET",
}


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
    digest = hashlib.sha256("|".join(("pi-rail-v2", str(step), *rail_context)).encode("utf-8")).digest()
    packed = PI_PAYLOAD_STRUCT.pack(amount_units, ratio, PI_VALUE, digest)
    return packed, ratio


def evaluate_and_remediate_pi_intent(
    *,
    step: int,
    symbol: str,
    amount_units: int,
    intent_ctx: Optional[Dict[str, Any]] = None,
    max_tranche_units: int = 25_000,
    max_slippage_bps: int = 150,
    max_ratio_drift: float = 12.0,
) -> Dict[str, Any]:
    """Validate .pi rail constraints and return a deterministic decision + remediation action."""
    ctx = intent_ctx or {}
    if step <= 0 or amount_units <= 0:
        code = "QUARANTINED:PI_INVALID_STEP_OR_AMOUNT"
        return {
            "allowed": False,
            "status": code,
            "remediation": REMEDIATION_PLAYBOOK[code],
            "harmonic_ratio": 0.0,
        }

    ratio = cascading_harmonic_adonis_ratio(step=step)
    if not math.isfinite(ratio) or ratio <= 0.0 or ratio > max_ratio_drift:
        code = "QUARANTINED:PI_HARMONIC_DRIFT_BREACH"
        return {
            "allowed": False,
            "status": code,
            "remediation": REMEDIATION_PLAYBOOK[code],
            "harmonic_ratio": ratio if math.isfinite(ratio) else 0.0,
        }

    if ctx.get("require_attestation", True) and not ctx.get("attestation_verified", True):
        code = "QUARANTINED:PI_ATTESTATION_OR_KYC_REQUIRED"
        return {
            "allowed": False,
            "status": code,
            "remediation": REMEDIATION_PLAYBOOK[code],
            "harmonic_ratio": ratio,
        }

    if ctx.get("lockup_conflict", False) or amount_units > max_tranche_units:
        code = "QUARANTINED:PI_LOCKUP_OR_TRANCHE_EXCEEDED"
        return {
            "allowed": False,
            "status": code,
            "remediation": REMEDIATION_PLAYBOOK[code],
            "harmonic_ratio": ratio,
        }

    slippage_bps = int(ctx.get("slippage_bps", 0))
    if slippage_bps > max_slippage_bps:
        code = "REMEDIATE:PI_SLIPPAGE_EXCEEDED"
        return {
            "allowed": False,
            "status": code,
            "remediation": REMEDIATION_PLAYBOOK[code],
            "harmonic_ratio": ratio,
        }

    if ctx.get("requires_mainnet_amm", False) and not ctx.get("mainnet_amm_live", False):
        code = "REMEDIATE:PI_AMM_LIQUIDITY_UNAVAILABLE"
        return {
            "allowed": False,
            "status": code,
            "remediation": REMEDIATION_PLAYBOOK[code],
            "harmonic_ratio": ratio,
        }

    payload, _ = encode_pi_rail_payload_56(
        amount_units=amount_units,
        step=step,
        rail_context=(".pi", symbol),
    )
    return {
        "allowed": True,
        "status": "PI_RAIL_VERIFIED",
        "remediation": "NONE",
        "harmonic_ratio": ratio,
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
    }


class PiRailRemediationLedger:
    """Isolated local SQLite WAL ledger with circuit breaker and full remediation tracking."""

    def __init__(self, db_path: str, max_consecutive_failures: int = 2) -> None:
        self.db_path = db_path
        self.max_consecutive_failures = max_consecutive_failures
        self._failures: Dict[str, int] = {}
        self._breaker_open: Dict[str, bool] = {}
        self._conn = sqlite3.connect(db_path)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pi_rail_remediation_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                step INTEGER NOT NULL,
                symbol TEXT NOT NULL,
                harmonic_ratio REAL NOT NULL,
                payload_sha256 TEXT NOT NULL,
                status TEXT NOT NULL,
                remediation TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def _log(self, step: int, symbol: str, ratio: float, digest_hex: str, status: str, remediation: str) -> None:
        self._conn.execute(
            """
            INSERT INTO pi_rail_remediation_log (step, symbol, harmonic_ratio, payload_sha256, status, remediation)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (step, symbol, ratio, digest_hex, status, remediation),
        )
        self._conn.commit()

    def record_intent(
        self,
        *,
        step: int,
        symbol: str,
        amount_units: int,
        intent_ctx: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if self._breaker_open.get(symbol, False):
            code = "REMEDIATE:PI_BREAKER_OPEN"
            rem = REMEDIATION_PLAYBOOK[code]
            self._log(step, symbol, 0.0, hashlib.sha256(b"breaker").hexdigest(), code, rem)
            return {"accepted": False, "status": code, "remediation": rem, "harmonic_ratio": 0.0}

        decision = evaluate_and_remediate_pi_intent(
            step=step,
            symbol=symbol,
            amount_units=amount_units,
            intent_ctx=intent_ctx,
        )
        ratio = float(decision["harmonic_ratio"])
        if decision["allowed"]:
            self._failures[symbol] = 0
            p_hash = str(decision["payload_sha256"])
            self._log(step, symbol, ratio, p_hash, decision["status"], decision["remediation"])
            return {
                "accepted": True,
                "status": decision["status"],
                "remediation": decision["remediation"],
                "harmonic_ratio": ratio,
                "payload_sha256": p_hash,
            }

        fail_count = self._failures.get(symbol, 0) + 1
        self._failures[symbol] = fail_count
        bad_hash = hashlib.sha256(f"{step}:{symbol}:{decision['status']}".encode("utf-8")).hexdigest()
        self._log(step, symbol, ratio, bad_hash, decision["status"], decision["remediation"])

        if fail_count >= self.max_consecutive_failures:
            self._breaker_open[symbol] = True
            self._log(
                step,
                symbol,
                ratio,
                hashlib.sha256(f"breaker:{symbol}".encode("utf-8")).hexdigest(),
                "BREAKER_OPEN",
                REMEDIATION_PLAYBOOK["REMEDIATE:PI_BREAKER_OPEN"],
            )
            return {
                "accepted": False,
                "status": "BREAKER_OPEN",
                "remediation": REMEDIATION_PLAYBOOK["REMEDIATE:PI_BREAKER_OPEN"],
                "harmonic_ratio": ratio,
            }

        return {
            "accepted": False,
            "status": decision["status"],
            "remediation": decision["remediation"],
            "harmonic_ratio": ratio,
        }

    def reset_breaker(self, symbol: str, challenge: str, response: str) -> bool:
        if challenge and challenge == response:
            self._breaker_open[symbol] = False
            self._failures[symbol] = 0
            self._log(
                0,
                symbol,
                0.0,
                hashlib.sha256(f"reset:{symbol}".encode("utf-8")).hexdigest(),
                "BREAKER_RESET_ATTESTED",
                "NONE",
            )
            return True
        return False

    def close(self) -> None:
        self._conn.close()


def run_pi_sandbox_suite(steps: int = 5, verbose: bool = False) -> Tuple[str, ...]:
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = os.path.join(tmpdir, "pi_sandbox.sqlite")
        ledger = PiRailRemediationLedger(db_file, max_consecutive_failures=2)
        try:
            statuses: List[str] = []
            for s in range(1, steps + 1):
                res = ledger.record_intent(step=s, symbol="PI-SANDBOX", amount_units=1000 * s)
                assert res["accepted"] is True
                assert math.isfinite(res["harmonic_ratio"]) and res["harmonic_ratio"] > 0.0
                statuses.append(res["status"])
                if verbose:
                    print(f"[step={s}] ratio={res['harmonic_ratio']:.6f} status={res['status']}")

            amm_hold = ledger.record_intent(
                step=1,
                symbol="PI-MAINNET-SIM",
                amount_units=5000,
                intent_ctx={"requires_mainnet_amm": True, "mainnet_amm_live": False},
            )
            assert amm_hold["accepted"] is False
            assert amm_hold["status"] == "REMEDIATE:PI_AMM_LIQUIDITY_UNAVAILABLE"
            assert amm_hold["remediation"] == "HOLD_FOR_MAINNET_LIQUIDITY"
            statuses.append(amm_hold["status"])

            lockup_trip = ledger.record_intent(
                step=2,
                symbol="PI-MAINNET-SIM",
                amount_units=5000,
                intent_ctx={"lockup_conflict": True},
            )
            assert lockup_trip["accepted"] is False
            assert lockup_trip["status"] == "BREAKER_OPEN"
            assert lockup_trip["remediation"] == "REQUIRE_ATTESTED_RESET"
            statuses.append(lockup_trip["status"])

            assert ledger.reset_breaker("PI-MAINNET-SIM", "pi-att-01", "pi-att-01") is True
            statuses.append("BREAKER_RESET_ATTESTED")

            recovered = ledger.record_intent(
                step=3,
                symbol="PI-MAINNET-SIM",
                amount_units=5000,
                intent_ctx={"requires_mainnet_amm": False, "lockup_conflict": False},
            )
            assert recovered["accepted"] is True
            statuses.append(recovered["status"])

            bad = ledger.record_intent(step=0, symbol="PI-SANDBOX", amount_units=0)
            assert bad["accepted"] is False and bad["status"] == "QUARANTINED:PI_INVALID_STEP_OR_AMOUNT"
            assert bad["remediation"] == "QUARANTINE_AND_HALT"
            statuses.append(bad["status"])

            rows = ledger._conn.execute("SELECT status, remediation FROM pi_rail_remediation_log ORDER BY id ASC").fetchall()
            assert len(rows) >= 10
            return tuple(statuses)
        finally:
            ledger.close()


def test_pi_harmonic_sandbox() -> None:
    statuses = run_pi_sandbox_suite(steps=5, verbose=False)
    assert "PI_RAIL_VERIFIED" in statuses
    assert "REMEDIATE:PI_AMM_LIQUIDITY_UNAVAILABLE" in statuses
    assert "BREAKER_OPEN" in statuses
    assert "BREAKER_RESET_ATTESTED" in statuses
    assert "QUARANTINED:PI_INVALID_STEP_OR_AMOUNT" in statuses


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Tuned .pi cascading harmonic Adonis sandbox & remediation runner.")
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
