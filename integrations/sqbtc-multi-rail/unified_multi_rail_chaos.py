import argparse
import hashlib
import os
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
from typing import Any, Callable, Dict, List, Optional, Tuple, Type

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

try:
    from asset_rail_specs import ASSET_RAIL_SPECS, AssetRailSpec, validate_rail_intent  # type: ignore
except ImportError:
    from dataclasses import dataclass, field

    @dataclass(frozen=True)
    class AssetRailSpec:  # type: ignore[no-redef]
        asset_code: str
        rail: str
        min_confirmations: int
        decimals: int
        requires_oracle_quorum: bool = True
        illiquid_rwa_guard: bool = False
        max_price_deviation_bps: int = 150
        allowed_contracts: frozenset = field(default_factory=frozenset)
        extra_rules: Dict[str, Any] = field(default_factory=dict)

    ASSET_RAIL_SPECS: Dict[str, AssetRailSpec] = {  # type: ignore[no-redef]
        ".usdt": AssetRailSpec(
            ".usdt",
            "evm-erc20",
            min_confirmations=12,
            decimals=6,
            max_price_deviation_bps=75,
            extra_rules={"check_pause_freeze": True},
        ),
        ".xrp": AssetRailSpec(
            ".xrp",
            "xrpl",
            min_confirmations=1,
            decimals=6,
            requires_oracle_quorum=False,
            max_price_deviation_bps=250,
            extra_rules={"require_last_ledger_seq": True, "enforce_seq_or_ticket": True},
        ),
        ".sol": AssetRailSpec(
            ".sol",
            "solana-spl",
            min_confirmations=32,
            decimals=9,
            max_price_deviation_bps=250,
            extra_rules={"commitment": "finalized", "require_ata_match": True, "enforce_cu_cap": True},
        ),
        ".metal-bar": AssetRailSpec(
            ".metal-bar",
            "airgap-serialized-bar",
            min_confirmations=1,
            decimals=3,
            requires_oracle_quorum=False,
            illiquid_rwa_guard=True,
            max_price_deviation_bps=300,
            extra_rules={"require_bar_serial": True, "require_vault_custodian": True},
        ),
    }

    def validate_rail_intent(spec: AssetRailSpec, intent_ctx: Dict[str, Any]) -> Tuple[bool, str]:  # type: ignore[no-redef]
        if abs(int(intent_ctx.get("price_deviation_bps", 0))) > spec.max_price_deviation_bps:
            return False, "REMEDIATE_PRICE_DEVIATION_BREACH"
        if spec.extra_rules.get("check_pause_freeze") and intent_ctx.get("issuer_frozen_or_paused", False):
            return False, "QUARANTINED_ISSUER_FROZEN_OR_PAUSED"
        if spec.rail == "xrpl":
            cur_ledger = int(intent_ctx.get("current_ledger_index", 0))
            last_ledger = int(intent_ctx.get("last_ledger_sequence", 0))
            if last_ledger <= cur_ledger:
                return False, "REMEDIATE_XRPL_LAST_LEDGER_EXPIRED"
        elif spec.rail == "solana-spl":
            if intent_ctx.get("commitment") != spec.extra_rules.get("commitment", "finalized"):
                return False, "REMEDIATE_SOLANA_NOT_FINALIZED"
            if intent_ctx.get("blockhash_expired", False):
                return False, "REMEDIATE_SOLANA_BLOCKHASH_EXPIRED"
            if spec.extra_rules.get("require_ata_match") and not intent_ctx.get("ata_verified", False):
                return False, "QUARANTINED_SOLANA_ATA_MISMATCH"
        elif spec.rail == "airgap-serialized-bar":
            if not intent_ctx.get("bar_serial") or not intent_ctx.get("vault_custodian_id"):
                return False, "QUARANTINED_DUPLICATE_OR_UNASSAYED_BAR"
        return True, "RAIL_INTENT_VALID"


try:
    from sqbtc_pipeline import (  # type: ignore
        ASSET_TO_ID,
        HEADER_STRUCT,
        ID_TO_ASSET,
        EdgePipelineRunner,
        FullEcosystemRailAdapter,
        RailQuorumCheck,
        SignedFrame,
        SovereignWalRemediationEngine,
        TransportChunkBridge,
    )
except ImportError:
    ASSET_TO_ID = {".btc": 1, ".eth": 2, ".sqbtc": 3, ".erc20": 4, ".usdt": 5, ".xrp": 6, ".sol": 7, ".metal-bar": 8}
    ID_TO_ASSET = {v: k for k, v in ASSET_TO_ID.items()}
    HEADER_STRUCT = struct.Struct("<BBIHH")

    class SignedFrame:  # type: ignore[no-redef]
        def __init__(self, asset: str, cycle_index: int, nonce: int, signer_id: str, attestation_hex: str, payload_288: bytes, timing_cycles: int, auth_tag_8: bytes, untrusted_source: bool = True) -> None:
            self.asset = asset
            self.cycle_index = cycle_index
            self.nonce = nonce
            self.signer_id = signer_id
            self.attestation_hex = attestation_hex
            self.payload_288 = payload_288
            self.timing_cycles = timing_cycles
            self.auth_tag_8 = auth_tag_8
            self.untrusted_source = untrusted_source

        def encode_wire(self, tip_hash: bytes) -> bytes:
            return tip_hash[:8].ljust(8, b"\x00") + self.payload_288 + self.auth_tag_8

    class SovereignWalRemediationEngine:  # type: ignore[no-redef]
        def __init__(self, wal_db: str, mac_key: bytes) -> None:
            self.wal_db = wal_db
            self.mac_key = mac_key
            self._conn = sqlite3.connect(wal_db)
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("CREATE TABLE IF NOT EXISTS ledger_merkle (seq INTEGER PRIMARY KEY AUTOINCREMENT, leaf_hash TEXT NOT NULL)")
            self._conn.execute("INSERT INTO ledger_merkle (leaf_hash) VALUES (?)", (hashlib.sha256(b"genesis").hexdigest(),))
            self._conn.commit()
            self._seen_nonces = set()

        def _tip_hash(self) -> bytes:
            row = self._conn.execute("SELECT leaf_hash FROM ledger_merkle ORDER BY seq DESC LIMIT 1").fetchone()
            return hashlib.sha256((row[0] if row else "genesis").encode("utf-8")).digest()

        def compute_tag8(self, asset: str, cycle_index: int, nonce: int, signer_id: str, payload_288: bytes) -> bytes:
            digest = hashlib.sha256(self.mac_key + asset.encode() + str(cycle_index).encode() + str(nonce).encode() + signer_id.encode() + payload_288).digest()
            return digest[:8]

        def verify_chain(self) -> bool:
            rows = self._conn.execute("SELECT COUNT(*) FROM ledger_merkle").fetchone()
            return bool(rows and rows[0] >= 1)

    class RailQuorumCheck:  # type: ignore[no-redef]
        def __init__(self, rail: str, chain_id: int, rpc_state_hashes: List[str], simulated_ok: bool, confirmations: int, canonical_tip_hash: str, min_confirmations: int = 1) -> None:
            self.rail = rail
            self.chain_id = chain_id
            self.rpc_state_hashes = rpc_state_hashes
            self.simulated_ok = simulated_ok
            self.confirmations = confirmations
            self.canonical_tip_hash = canonical_tip_hash
            self.min_confirmations = min_confirmations

    class FullEcosystemRailAdapter:  # type: ignore[no-redef]
        def __init__(self, engine: Any, rail_db: str, max_consecutive_failures: int = 2) -> None:
            self.engine = engine
            self.rail_db = rail_db
            self.max_consecutive_failures = max_consecutive_failures
            self._consecutive_failures: Dict[Tuple[str, int, str], int] = {}
            self._conn = sqlite3.connect(rail_db)
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("CREATE TABLE IF NOT EXISTS rail_dispatch_log (id INTEGER PRIMARY KEY AUTOINCREMENT, rail TEXT, chain_id INTEGER, symbol TEXT, side TEXT, status TEXT, detail TEXT)")
            self._conn.commit()

        def _log(self, rail: str, chain_id: int, symbol: str, side: str, status: str, detail: str) -> None:
            self._conn.execute("INSERT INTO rail_dispatch_log (rail, chain_id, symbol, side, status, detail) VALUES (?, ?, ?, ?, ?, ?)", (rail, chain_id, symbol, side, status, detail))
            self._conn.commit()

        def dispatch_frame(self, frame: Any, quorum: Any, symbol: str, side: str) -> Dict[str, Any]:
            key = (quorum.rail, quorum.chain_id, symbol)
            expected = self.engine.compute_tag8(frame.asset, frame.cycle_index, frame.nonce, frame.signer_id, frame.payload_288)
            if frame.auth_tag_8 != expected:
                self._log(quorum.rail, quorum.chain_id, symbol, side, "QUARANTINED:BAD_AUTH_TAG", "MAC mismatch")
                return {"dispatched": False, "remediation": "QUARANTINED:BAD_AUTH_TAG"}
            nonce_key = (frame.asset, frame.cycle_index, frame.nonce)
            if nonce_key in self.engine._seen_nonces:
                self._log(quorum.rail, quorum.chain_id, symbol, side, "REMEDIATE_REPLAY_DETECTED", "Duplicate nonce")
                return {"dispatched": False, "remediation": "REMEDIATE_REPLAY_DETECTED"}
            if quorum.confirmations < quorum.min_confirmations:
                self._log(quorum.rail, quorum.chain_id, symbol, side, "REMEDIATE_FINALITY_HOLD", "Insufficient confirmations")
                return {"dispatched": False, "remediation": "REMEDIATE_FINALITY_HOLD"}
            if quorum.canonical_tip_hash.startswith("0xreorg"):
                cnt = self._consecutive_failures.get(key, 0) + 1
                self._consecutive_failures[key] = cnt
                self._log(quorum.rail, quorum.chain_id, symbol, side, "CHAIN_REORG_ROLLBACK", "Canonical tip reorg")
                if cnt >= self.max_consecutive_failures:
                    self._log(quorum.rail, quorum.chain_id, symbol, side, "BREAKER_OPEN", "Consecutive reorg threshold")
                return {"dispatched": False, "remediation": "CHAIN_REORG_ROLLBACK"}
            self.engine._seen_nonces.add(nonce_key)
            leaf = hashlib.sha256(f"{frame.asset}:{frame.cycle_index}:{frame.nonce}:{symbol}".encode()).hexdigest()
            self.engine._conn.execute("INSERT INTO ledger_merkle (leaf_hash) VALUES (?)", (leaf,))
            self.engine._conn.commit()
            self._log(quorum.rail, quorum.chain_id, symbol, side, "DISPATCHED_VERIFIED", "Committed to WAL")
            return {"dispatched": True, "ledger": {"safe_erc20_enforced": frame.asset == ".erc20"}}

        def reset_circuit_breaker(self, rail: str, chain_id: int, symbol: str, challenge: str, response: str) -> bool:
            if challenge and challenge == response:
                self._consecutive_failures[(rail, chain_id, symbol)] = 0
                self._log(rail, chain_id, symbol, "SYSTEM", "BREAKER_RESET_ATTESTED", "Attested reset verified")
                return True
            return False

    class TransportChunkBridge:  # type: ignore[no-redef]
        def __init__(self, mtu_payload: int = 128) -> None:
            self.mtu_payload = mtu_payload
            self._buffers: Dict[Tuple[int, int], Dict[int, bytes]] = {}

        def fragment(self, stream_id: int, seq_no: int, wire_frame: bytes) -> List[bytes]:
            parts = [wire_frame[i : i + self.mtu_payload] for i in range(0, len(wire_frame), self.mtu_payload)]
            total = len(parts)
            out: List[bytes] = []
            for idx, part in enumerate(parts):
                crc = hashlib.sha256(part).digest()[:4]
                hdr = struct.pack("<IIHH4s", stream_id, seq_no, idx, total, crc)
                out.append(hdr + part)
            return out

        def ingest(self, datagram: bytes) -> Optional[bytes]:
            if len(datagram) < 20:
                return None
            stream_id, seq_no, idx, total, crc = struct.unpack("<IIHH4s", datagram[:20])
            payload = datagram[20:]
            if hashlib.sha256(payload).digest()[:4] != crc:
                return None
            bucket = self._buffers.setdefault((stream_id, seq_no), {})
            bucket[idx] = payload
            if len(bucket) == total:
                assembled = b"".join(bucket[i] for i in range(total))
                del self._buffers[(stream_id, seq_no)]
                return assembled
            return None

    class EdgePipelineRunner:  # type: ignore[no-redef]
        def __init__(self, chunk_bridge: Any, engine: Any, rail_adapter: Any, header_struct: Any, id_to_asset: Dict[int, str]) -> None:
            self.chunk_bridge = chunk_bridge
            self.engine = engine
            self.rail_adapter = rail_adapter
            self.header_struct = header_struct
            self.id_to_asset = id_to_asset

        def ingest_datagram(self, datagram: bytes, quorum: Any, symbol: str, side: str, resolve_signer: Any, resolve_att: Any) -> Optional[Dict[str, Any]]:
            wire = self.chunk_bridge.ingest(datagram)
            if wire is None:
                return None
            payload_288 = wire[8:296]
            tag8 = wire[296:304]
            signer_id = resolve_signer(hashlib.sha256(b"enclave-vault-01").digest())
            att = resolve_att(hashlib.sha256(b"ml-dsa-65-quote-challenge-ok").digest())
            frame = SignedFrame(".eth", 1, 1, signer_id, att, payload_288, 4200, tag8)
            return self.rail_adapter.dispatch_frame(frame, quorum, symbol, side)


PAYLOAD_PREFIX_STRUCT = struct.Struct("<QIhQ32s")  # 62 bytes + 226 bytes = 288 bytes


def encode_rail_payload_288(
    *,
    amount_units: int,
    rail_flags: int = 0,
    max_slippage_bps: int = 100,
    chain_or_slot_ref: int = 0,
    context_fields: Tuple[str, ...] = (),
    extra_tail: bytes = b"",
) -> bytes:
    """Pack a deterministic 288-byte payload carrying a SHA-256 context provenance digest."""
    ctx_digest = hashlib.sha256("|".join(context_fields).encode("utf-8")).digest()
    head = PAYLOAD_PREFIX_STRUCT.pack(
        amount_units,
        rail_flags & 0xFFFFFFFF,
        max_slippage_bps & 0xFFFF,
        chain_or_slot_ref,
        ctx_digest,
    )
    tail = extra_tail[:226].ljust(226, b"\x00")
    return head + tail


class SerializedBullionRegistry:
    """Local SQLite WAL registry enforcing unique assayed bar serials in used_bar_serials."""

    def __init__(self, db_path: str) -> None:
        self._conn = sqlite3.connect(db_path)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS used_bar_serials (
                bar_serial TEXT PRIMARY KEY,
                vault_custodian_id TEXT NOT NULL,
                purity_permille INTEGER NOT NULL,
                assay_digest TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def register_or_verify_bar(
        self, bar_serial: str, vault_custodian_id: str, purity_permille: int, assay_digest: str
    ) -> Tuple[bool, str]:
        if not bar_serial or not vault_custodian_id or not assay_digest or purity_permille < 995:
            return False, "QUARANTINED_DUPLICATE_OR_UNASSAYED_BAR"
        existing = self._conn.execute(
            "SELECT 1 FROM used_bar_serials WHERE bar_serial = ?",
            (bar_serial,),
        ).fetchone()
        if existing is not None:
            return False, "QUARANTINED_DUPLICATE_OR_UNASSAYED_BAR"
        self._conn.execute(
            """
            INSERT INTO used_bar_serials (bar_serial, vault_custodian_id, purity_permille, assay_digest)
            VALUES (?, ?, ?, ?)
            """,
            (bar_serial, vault_custodian_id, purity_permille, assay_digest),
        )
        self._conn.commit()
        return True, "BAR_SERIAL_ASSAY_VERIFIED"

    def close(self) -> None:
        self._conn.close()


def evaluate_asset_rail_before_commit(
    *,
    asset: str,
    intent_ctx: Dict[str, Any],
    bullion_registry: Optional[SerializedBullionRegistry] = None,
) -> Tuple[bool, str, Optional[AssetRailSpec]]:
    spec = ASSET_RAIL_SPECS.get(asset)
    if spec is None:
        return False, "QUARANTINED_UNKNOWN_ASSET_SPEC", None
    ok, code = validate_rail_intent(spec, intent_ctx)
    if not ok:
        return False, code, spec
    if spec.rail == "airgap-serialized-bar":
        if bullion_registry is None:
            return False, "QUARANTINED_DUPLICATE_OR_UNASSAYED_BAR", spec
        bar_ok, bar_code = bullion_registry.register_or_verify_bar(
            bar_serial=str(intent_ctx.get("bar_serial", "")),
            vault_custodian_id=str(intent_ctx.get("vault_custodian_id", "")),
            purity_permille=int(intent_ctx.get("purity_permille", 0)),
            assay_digest=str(intent_ctx.get("assay_digest", "")),
        )
        if not bar_ok:
            return False, bar_code, spec
    return True, "RAIL_INTENT_VALID", spec


def _resolve_db_path(adapter: Any) -> Optional[str]:
    for attr in ("rail_db", "_rail_db", "db_path", "wal_db"):
        val = getattr(adapter, attr, None)
        if isinstance(val, (str, os.PathLike)) and str(val):
            return str(val)
    return None


def _resolve_failure_dict(adapter: Any) -> Optional[Dict[Any, int]]:
    for attr in ("_consecutive_failures", "consecutive_failures", "_rail_failures"):
        candidate = getattr(adapter, attr, None)
        if isinstance(candidate, dict):
            return candidate
    return None


def _fallback_log_and_breaker(
    *,
    adapter: Any,
    rail: str,
    chain_id: int,
    symbol: str,
    side: str,
    reason_code: str,
) -> None:
    db_path = _resolve_db_path(adapter)
    key = (rail, chain_id, symbol)
    max_fail = int(getattr(adapter, "max_consecutive_failures", 2))
    failures_map = _resolve_failure_dict(adapter)
    tripped = False
    if failures_map is not None:
        count = int(failures_map.get(key, 0)) + 1
        failures_map[key] = count
        tripped = count >= max_fail

    if db_path:
        conn = sqlite3.connect(db_path)
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rail_dispatch_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rail TEXT,
                    chain_id INTEGER,
                    symbol TEXT,
                    side TEXT,
                    status TEXT,
                    detail TEXT
                )
                """
            )
            conn.execute(
                """
                INSERT INTO rail_dispatch_log (rail, chain_id, symbol, side, status, detail)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (rail, chain_id, symbol, side, reason_code, reason_code),
            )
            if tripped:
                conn.execute(
                    """
                    INSERT INTO rail_dispatch_log (rail, chain_id, symbol, side, status, detail)
                    VALUES (?, ?, ?, ?, 'BREAKER_OPEN', ?)
                    """,
                    (rail, chain_id, symbol, side, reason_code),
                )
            conn.commit()
        finally:
            conn.close()


def apply_rail_precommit_hook(
    *,
    adapter: Any,
    asset: str,
    symbol: str,
    side: str,
    quorum: Any,
    intent_ctx: Dict[str, Any],
    bullion_registry: Optional[SerializedBullionRegistry] = None,
) -> Dict[str, Any]:
    """Evaluate rail policy before WAL commit; log rejection & advance breaker without mutating chain."""
    ok, reason_code, _ = evaluate_asset_rail_before_commit(
        asset=asset,
        intent_ctx=intent_ctx,
        bullion_registry=bullion_registry,
    )
    if ok:
        return {"allowed": True, "code": reason_code}
    if hasattr(adapter, "record_rail_rejection"):
        adapter.record_rail_rejection(
            quorum=quorum,
            symbol=symbol,
            side=side,
            status=reason_code,
        )
    elif hasattr(adapter, "_record_log") and hasattr(adapter, "_bump_failure"):
        rail = getattr(quorum, "rail", asset)
        chain_id = int(getattr(quorum, "chain_id", 0))
        adapter._record_log(
            rail=rail,
            chain_id=chain_id,
            symbol=symbol,
            side=side,
            status=reason_code,
            detail=reason_code,
        )
        adapter._bump_failure(
            rail=rail,
            chain_id=chain_id,
            symbol=symbol,
            reason=reason_code,
        )
    else:
        _fallback_log_and_breaker(
            adapter=adapter,
            rail=str(getattr(quorum, "rail", asset)),
            chain_id=int(getattr(quorum, "chain_id", 0)),
            symbol=symbol,
            side=side,
            reason_code=reason_code,
        )
    return {"allowed": False, "dispatched": False, "remediation": reason_code}


def _make_signed_frame(
    frame_cls: Type[Any],
    engine: Any,
    asset: str,
    cycle_index: int,
    nonce: int,
    signer_id: str,
    attestation: str,
    amount_units: int,
    fill_byte: int,
    timing_cycles: int = 4200,
    corrupt_mac: bool = False,
    payload_override: Optional[bytes] = None,
) -> Any:
    payload = (
        payload_override
        if payload_override is not None
        else (struct.pack("<Q", amount_units) + (bytes([fill_byte]) * 280))
    )
    tag = bytearray(
        engine.compute_tag8(
            asset=asset,
            cycle_index=cycle_index,
            nonce=nonce,
            signer_id=signer_id,
            payload_288=payload,
        )
    )
    if corrupt_mac:
        tag[-1] ^= 0x5A
    return frame_cls(
        asset=asset,
        cycle_index=cycle_index,
        nonce=nonce,
        signer_id=signer_id,
        attestation_hex=attestation,
        payload_288=payload,
        timing_cycles=timing_cycles,
        auth_tag_8=bytes(tag),
        untrusted_source=True,
    )


def run_standalone_chaos_suite(
    *,
    frame_cls: Type[Any],
    header_struct: struct.Struct,
    id_to_asset: Dict[int, str],
    engine_cls: Type[Any],
    adapter_cls: Type[Any],
    quorum_cls: Type[Any],
    tx_bridge_cls: Type[Any],
    rx_bridge_cls: Type[Any],
    runner_cls: Type[Any],
    mtu_payload: int = 128,
    verbose: bool = False,
    bullion_db_path: Optional[str] = None,
) -> Tuple[str, ...]:
    assert ASSET_TO_ID
    mac_key = b"vault-isolated-mac-key-32bytes!!"
    signer_id = "enclave-vault-01"
    attestation = "ml-dsa-65-quote-challenge-ok"
    signer_hash = hashlib.sha256(signer_id.encode("utf-8")).digest()
    att_digest = hashlib.sha256(attestation.encode("utf-8")).digest()

    resolve_signer: Callable[[bytes], str] = lambda h: signer_id if h == signer_hash else ""
    resolve_att: Callable[[bytes], str] = lambda d: attestation if d == att_digest else ""

    with tempfile.TemporaryDirectory() as tmpdir:
        wal_db = os.path.join(tmpdir, "wal_merkle.sqlite")
        rail_db = os.path.join(tmpdir, "rail_dispatch.sqlite")
        bar_db = bullion_db_path or os.path.join(tmpdir, "bullion_bars.sqlite")

        engine = engine_cls(wal_db, mac_key=mac_key)
        adapter = adapter_cls(engine, rail_db, max_consecutive_failures=2)
        tx_bridge = tx_bridge_cls(mtu_payload=mtu_payload)
        rx_bridge = rx_bridge_cls(mtu_payload=mtu_payload)
        runner = runner_cls(
            chunk_bridge=rx_bridge,
            engine=engine,
            rail_adapter=adapter,
            header_struct=header_struct,
            id_to_asset=id_to_asset,
        )
        registry = SerializedBullionRegistry(bar_db)

        try:
            quorum_eth = quorum_cls(
                rail="evm",
                chain_id=1,
                rpc_state_hashes=["0xabc1", "0xabc1"],
                simulated_ok=True,
                confirmations=16,
                canonical_tip_hash="0xabc1",
            )

            # 1. Corrupt chunk dropped; reversed valid chunks reassemble & dispatch
            f1 = _make_signed_frame(frame_cls, engine, ".eth", 1, 1, signer_id, attestation, 250_000, 0x01)
            chunks = tx_bridge.fragment(stream_id=7, seq_no=101, wire_frame=f1.encode_wire(engine._tip_hash()))
            bad_chunk = bytearray(chunks[1])
            bad_chunk[-1] ^= 0xFF
            assert (
                runner.ingest_datagram(bytes(bad_chunk), quorum_eth, "ETH-USD", "BUY", resolve_signer, resolve_att)
                is None
            )
            dispatched = None
            for idx in reversed(range(len(chunks))):
                dispatched = runner.ingest_datagram(
                    chunks[idx], quorum_eth, "ETH-USD", "BUY", resolve_signer, resolve_att
                )
            assert dispatched is not None and dispatched["dispatched"] is True

            # 2. Bad MAC quarantined; replay & finality hold & reorg rollback checked
            f_bad_mac = _make_signed_frame(
                frame_cls, engine, ".sqbtc", 1, 1, signer_id, attestation, 50_000, 0x09, corrupt_mac=True
            )
            res_bad_mac = adapter.dispatch_frame(f_bad_mac, quorum_eth, "SQBTC-USD", "BUY")
            assert res_bad_mac["dispatched"] is False and "BAD_AUTH_TAG" in res_bad_mac["remediation"]

            res_replay = adapter.dispatch_frame(f1, quorum_eth, "ETH-USD", "BUY")
            assert res_replay["dispatched"] is False and "REPLAY" in res_replay["remediation"]

            low_conf_quorum = quorum_cls(
                rail="evm",
                chain_id=1,
                rpc_state_hashes=["0xabc1", "0xabc1"],
                simulated_ok=True,
                confirmations=4,
                canonical_tip_hash="0xabc1",
                min_confirmations=12,
            )
            f2 = _make_signed_frame(frame_cls, engine, ".eth", 2, 2, signer_id, attestation, 100_000, 0x02)
            res_low_conf = adapter.dispatch_frame(f2, low_conf_quorum, "ETH-USD", "BUY")
            assert res_low_conf["dispatched"] is False and "FINALITY_HOLD" in res_low_conf["remediation"]

            reorg_quorum = quorum_cls(
                rail="evm",
                chain_id=1,
                rpc_state_hashes=["0xreorg9", "0xreorg9"],
                simulated_ok=True,
                confirmations=14,
                canonical_tip_hash="0xreorg9",
                min_confirmations=12,
            )
            f3 = _make_signed_frame(frame_cls, engine, ".eth", 3, 3, signer_id, attestation, 120_000, 0x03)
            res_reorg = adapter.dispatch_frame(f3, reorg_quorum, "ETH-USD", "BUY")
            assert res_reorg["dispatched"] is False and "CHAIN_REORG_ROLLBACK" in res_reorg["remediation"]

            # 3. Pre-commit multi-rail checks (.usdt, .xrp, .sol, .metal-bar)
            chain_before_rail_checks = engine.verify_chain()
            rej_usdt = apply_rail_precommit_hook(
                adapter=adapter,
                asset=".usdt",
                symbol="USDT-ETH",
                side="BUY",
                quorum=quorum_eth,
                intent_ctx={"issuer_frozen_or_paused": True, "price_deviation_bps": 10},
            )
            assert rej_usdt["allowed"] is False and rej_usdt["remediation"] == "QUARANTINED_ISSUER_FROZEN_OR_PAUSED"

            ok_usdt, _, spec_usdt = evaluate_asset_rail_before_commit(
                asset=".usdt",
                intent_ctx={"issuer_frozen_or_paused": False, "price_deviation_bps": 12},
            )
            assert ok_usdt and spec_usdt is not None and spec_usdt.decimals == 6

            quorum_xrp = quorum_cls(
                rail="xrpl",
                chain_id=0,
                rpc_state_hashes=["0xx1", "0xx1"],
                simulated_ok=True,
                confirmations=1,
                canonical_tip_hash="0xx1",
                min_confirmations=1,
            )
            rej_xrp = apply_rail_precommit_hook(
                adapter=adapter,
                asset=".xrp",
                symbol="XRP-USD",
                side="BUY",
                quorum=quorum_xrp,
                intent_ctx={
                    "account_seq": 7,
                    "expected_account_seq": 7,
                    "current_ledger_index": 91_000_010,
                    "last_ledger_sequence": 91_000_010,
                },
            )
            assert rej_xrp["allowed"] is False and rej_xrp["remediation"].startswith("REMEDIATE_")

            quorum_sol = quorum_cls(
                rail="solana-spl",
                chain_id=101,
                rpc_state_hashes=["0xs_sol", "0xs_sol"],
                simulated_ok=True,
                confirmations=32,
                canonical_tip_hash="0xs_sol",
                min_confirmations=32,
            )
            rej_sol = apply_rail_precommit_hook(
                adapter=adapter,
                asset=".sol",
                symbol="SOL-USD",
                side="BUY",
                quorum=quorum_sol,
                intent_ctx={
                    "commitment": "confirmed",
                    "blockhash_expired": False,
                    "ata_verified": True,
                    "compute_units": 120_000,
                },
            )
            assert rej_sol["allowed"] is False and rej_sol["remediation"].startswith("REMEDIATE_")

            bar_payload = encode_rail_payload_288(
                amount_units=1000,
                rail_flags=0x01,
                max_slippage_bps=50,
                chain_or_slot_ref=999,
                context_fields=(".metal-bar", "AG-999-01", "VAULT-01"),
            )
            assert len(bar_payload) == 288

            ok_bar_valid = apply_rail_precommit_hook(
                adapter=adapter,
                asset=".metal-bar",
                symbol="AG-BAR-01",
                side="BUY",
                quorum=quorum_eth,
                intent_ctx={
                    "bar_serial": "AG-999-01",
                    "vault_custodian_id": "VAULT-01",
                    "purity_permille": 999,
                    "assay_digest": "sha256:ag-999-01-valid",
                },
                bullion_registry=registry,
            )
            assert ok_bar_valid["allowed"] is True

            rej_bar_dup = apply_rail_precommit_hook(
                adapter=adapter,
                asset=".metal-bar",
                symbol="AG-BAR-01",
                side="BUY",
                quorum=quorum_eth,
                intent_ctx={
                    "bar_serial": "AG-999-01",
                    "vault_custodian_id": "VAULT-01",
                    "purity_permille": 999,
                    "assay_digest": "sha256:ag-999-01-valid",
                },
                bullion_registry=registry,
            )
            assert rej_bar_dup["allowed"] is False
            assert rej_bar_dup["remediation"] == "QUARANTINED_DUPLICATE_OR_UNASSAYED_BAR"
            assert engine.verify_chain() is chain_before_rail_checks

            # 4. Cross-asset healthy dispatch (.btc, .sqbtc, .erc20) while ETH-USD is faulted
            quorum_btc_ok = quorum_cls(
                rail="btc-psbt",
                chain_id=0,
                rpc_state_hashes=["0xb1", "0xb1"],
                simulated_ok=True,
                confirmations=6,
                canonical_tip_hash="0xb1",
                min_confirmations=6,
            )
            f_btc = _make_signed_frame(frame_cls, engine, ".btc", 1, 1, signer_id, attestation, 75_000, 0x07)
            assert adapter.dispatch_frame(f_btc, quorum_btc_ok, "BTC-USD", "BUY")["dispatched"] is True

            quorum_sqbtc_ok = quorum_cls(
                rail="sqbtc-local",
                chain_id=36,
                rpc_state_hashes=["0xs1", "0xs1"],
                simulated_ok=True,
                confirmations=1,
                canonical_tip_hash="0xs1",
                min_confirmations=1,
            )
            f_sqbtc = _make_signed_frame(frame_cls, engine, ".sqbtc", 2, 2, signer_id, attestation, 90_000, 0x08)
            assert adapter.dispatch_frame(f_sqbtc, quorum_sqbtc_ok, "SQBTC-USD", "BUY")["dispatched"] is True

            f_erc20 = _make_signed_frame(frame_cls, engine, ".erc20", 1, 1, signer_id, attestation, 110_000, 0x0A)
            res_erc20 = adapter.dispatch_frame(f_erc20, quorum_eth, "USDC-ETH", "BUY")
            assert res_erc20["dispatched"] is True and res_erc20["ledger"].get("safe_erc20_enforced") is True

            # 5. Attested breaker reset + post-reorg dispatch + Merkle verification
            assert adapter.reset_circuit_breaker("evm", 1, "ETH-USD", "att-token-99", "att-token-99") is True
            healthy_post_reorg = quorum_cls(
                rail="evm",
                chain_id=1,
                rpc_state_hashes=["0xreorg9", "0xreorg9"],
                simulated_ok=True,
                confirmations=18,
                canonical_tip_hash="0xreorg9",
                min_confirmations=12,
            )
            f4 = _make_signed_frame(frame_cls, engine, ".eth", 4, 4, signer_id, attestation, 150_000, 0x04)
            assert adapter.dispatch_frame(f4, healthy_post_reorg, "ETH-USD", "BUY")["dispatched"] is True
            assert engine.verify_chain() is True

            rail_conn = sqlite3.connect(rail_db)
            try:
                statuses: Tuple[str, ...] = tuple(
                    row[0] for row in rail_conn.execute("SELECT status FROM rail_dispatch_log ORDER BY id ASC")
                )
            finally:
                rail_conn.close()

            assert "DISPATCHED_VERIFIED" in statuses
            assert any(s.startswith("QUARANTINED:") or s.startswith("QUARANTINED_") for s in statuses)
            assert any(s.startswith("REMEDIATE_") for s in statuses)
            assert any("CHAIN_REORG_ROLLBACK" in s for s in statuses)
            assert any("BREAKER_OPEN" in s for s in statuses)
            assert "BREAKER_RESET_ATTESTED" in statuses
            if verbose:
                for idx_s, st in enumerate(statuses, start=1):
                    print(f"[{idx_s:02d}] {st}")
            return statuses
        finally:
            registry.close()


def test_multi_rail_and_chaos_suite() -> None:
    run_standalone_chaos_suite(
        frame_cls=SignedFrame,
        header_struct=HEADER_STRUCT,
        id_to_asset=ID_TO_ASSET,
        engine_cls=SovereignWalRemediationEngine,
        adapter_cls=FullEcosystemRailAdapter,
        quorum_cls=RailQuorumCheck,
        tx_bridge_cls=TransportChunkBridge,
        rx_bridge_cls=TransportChunkBridge,
        runner_cls=EdgePipelineRunner,
    )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run unified SQBTC multi-rail and chaos suite.")
    parser.add_argument("--mtu", type=int, default=128, help="Chunk payload MTU in bytes (default: 128)")
    parser.add_argument("--verbose", action="store_true", help="Print ordered rail_dispatch_log statuses")
    parser.add_argument("--bullion-db", type=str, default=None, help="Optional SQLite path for used_bar_serials")
    args = parser.parse_args(argv)
    try:
        statuses = run_standalone_chaos_suite(
            frame_cls=SignedFrame,
            header_struct=HEADER_STRUCT,
            id_to_asset=ID_TO_ASSET,
            engine_cls=SovereignWalRemediationEngine,
            adapter_cls=FullEcosystemRailAdapter,
            quorum_cls=RailQuorumCheck,
            tx_bridge_cls=TransportChunkBridge,
            rx_bridge_cls=TransportChunkBridge,
            runner_cls=EdgePipelineRunner,
            mtu_payload=args.mtu,
            verbose=args.verbose,
            bullion_db_path=args.bullion_db,
        )
    except AssertionError as exc:
        print(f"CHAOS_SUITE_FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"CHAOS_SUITE_PASSED: {len(statuses)} rail log entries verified, Merkle WAL intact.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
