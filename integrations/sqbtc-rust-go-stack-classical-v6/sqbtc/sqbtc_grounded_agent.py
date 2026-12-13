from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import time
import unittest
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Callable, Dict, List, Optional

sys.modules["socket"] = None


class TrustLevel(str, Enum):
    UNTRUSTED_EXTERNAL = "untrusted_external"
    OPERATOR_TRUSTED = "operator_trusted"


class ReplanDecision(str, Enum):
    ACCEPT_COMMIT = "REPLAN_ACCEPT_COMMIT"
    ISOLATE_UNTRUSTED = "REPLAN_ISOLATE_UNTRUSTED"
    THROTTLE_RESAMPLE = "REPLAN_THROTTLE_RESAMPLE"
    QUARANTINE_DROP = "REPLAN_QUARANTINE_DROP"


@dataclass(frozen=True)
class GroundedPacket:
    packet_id: str
    payload: str
    source_hash: str
    trust_level: TrustLevel
    cosine_similarity: float = 1.0
    timing_cycles: int = 1700


@dataclass
class LedgerBlock:
    index: int
    packet_id: str
    payload_sha256: str
    prev_hash: str
    curr_hash: str
    decision: ReplanDecision
    tool_dispatch_allowed: bool

    def to_dict(self) -> Dict[str, object]:
        d = asdict(self)
        d["decision"] = self.decision.value
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_json(cls, raw_json: str) -> "LedgerBlock":
        data = json.loads(raw_json)
        return cls(
            index=int(data["index"]),
            packet_id=str(data["packet_id"]),
            payload_sha256=str(data["payload_sha256"]),
            prev_hash=str(data["prev_hash"]),
            curr_hash=str(data["curr_hash"]),
            decision=ReplanDecision(str(data["decision"])),
            tool_dispatch_allowed=bool(data["tool_dispatch_allowed"]),
        )


@dataclass
class GroundedLLMFramework:
    """Deterministic, provenance-gated, Merkle-logged LLM execution pipeline."""

    similarity_gate: float = 0.95
    cycle_gate: int = 1709
    cycle_ceiling: int = 2136
    db_path: str = ":memory:"
    tools: Dict[str, Callable[[str], str]] = field(default_factory=dict)
    chain: List[LedgerBlock] = field(default_factory=list)
    _conn: Optional[sqlite3.Connection] = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA mmap_size=268435456;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS grounded_merkle_blocks (
                idx INTEGER PRIMARY KEY,
                packet_id TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                curr_hash TEXT NOT NULL,
                decision TEXT NOT NULL,
                tool_dispatch_allowed INTEGER NOT NULL,
                recorded_ns INTEGER NOT NULL
            );
            """
        )
        conn.commit()
        self._conn = conn

    def register_tool(self, name: str, fn: Callable[[str], str]) -> None:
        self.tools[name] = fn

    @staticmethod
    def sha256_hex(data: str) -> str:
        return hashlib.sha256(data.encode("utf-8")).hexdigest()

    def verify_provenance(self, packet: GroundedPacket) -> bool:
        return bool(packet.payload.strip()) and packet.source_hash == self.sha256_hex(packet.payload)

    def evaluate_replan(self, packet: GroundedPacket) -> ReplanDecision:
        if not self.verify_provenance(packet):
            return ReplanDecision.QUARANTINE_DROP
        if not (0.0 <= packet.cosine_similarity <= 1.0) or packet.cosine_similarity < self.similarity_gate:
            return ReplanDecision.QUARANTINE_DROP
        if packet.timing_cycles > self.cycle_ceiling:
            return ReplanDecision.QUARANTINE_DROP
        if packet.timing_cycles > self.cycle_gate:
            return ReplanDecision.THROTTLE_RESAMPLE
        if packet.trust_level != TrustLevel.OPERATOR_TRUSTED:
            return ReplanDecision.ISOLATE_UNTRUSTED
        return ReplanDecision.ACCEPT_COMMIT

    def append_block(
        self, packet: GroundedPacket, decision: ReplanDecision, dispatch_ok: bool
    ) -> LedgerBlock:
        prev_hash = self.chain[-1].curr_hash if self.chain else "0" * 64
        payload_hash = self.sha256_hex(packet.payload)
        idx = len(self.chain)
        raw = f"{idx}|{packet.packet_id}|{payload_hash}|{prev_hash}|{decision.value}|{int(dispatch_ok)}"
        curr_hash = self.sha256_hex(raw)
        blk = LedgerBlock(
            index=idx,
            packet_id=packet.packet_id,
            payload_sha256=payload_hash,
            prev_hash=prev_hash,
            curr_hash=curr_hash,
            decision=decision,
            tool_dispatch_allowed=dispatch_ok,
        )
        self.chain.append(blk)
        if self._conn is not None:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO grounded_merkle_blocks (
                        idx, packet_id, payload_sha256, prev_hash, curr_hash,
                        decision, tool_dispatch_allowed, recorded_ns
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        blk.index,
                        blk.packet_id,
                        blk.payload_sha256,
                        blk.prev_hash,
                        blk.curr_hash,
                        blk.decision.value,
                        int(blk.tool_dispatch_allowed),
                        time.time_ns(),
                    ),
                )
        return blk

    def verify_chain(self) -> bool:
        expected_prev = "0" * 64
        for blk in self.chain:
            if blk.prev_hash != expected_prev:
                return False
            raw = (
                f"{blk.index}|{blk.packet_id}|{blk.payload_sha256}|"
                f"{blk.prev_hash}|{blk.decision.value}|{int(blk.tool_dispatch_allowed)}"
            )
            if self.sha256_hex(raw) != blk.curr_hash:
                return False
            expected_prev = blk.curr_hash
        return True

    def execute(
        self,
        packet: GroundedPacket,
        llm_renderer: Callable[[str], str],
        tool_name: Optional[str] = None,
    ) -> Dict[str, object]:
        decision = self.evaluate_replan(packet)

        if decision in (ReplanDecision.THROTTLE_RESAMPLE, ReplanDecision.QUARANTINE_DROP):
            return {
                "status": "rejected",
                "decision": decision.value,
                "tool_dispatch_allowed": False,
                "output": None,
                "chain_valid": self.verify_chain(),
            }

        dispatch_ok = decision == ReplanDecision.ACCEPT_COMMIT
        block = self.append_block(packet, decision, dispatch_ok)
        rendered = llm_renderer(packet.payload)

        tool_output: Optional[str] = None
        if dispatch_ok and tool_name and tool_name in self.tools:
            tool_output = self.tools[tool_name](rendered)

        return {
            "status": "committed",
            "decision": decision.value,
            "tool_dispatch_allowed": dispatch_ok,
            "merkle_tip": block.curr_hash,
            "output": rendered,
            "tool_output": tool_output,
            "chain_valid": self.verify_chain(),
        }

    def close(self) -> None:
        if self._conn is not None:
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            self._conn.close()
            self._conn = None


class TestGroundedFramework(unittest.TestCase):
    def test_replan_branches_and_tamper_detection(self) -> None:
        fw = GroundedLLMFramework()
        fw.register_tool("echo_audit", lambda txt: f"AUDIT_OK::{txt}")
        src = "Deterministic sensor state verified at 295K and 99.99% chamber purity."
        h = fw.sha256_hex(src)

        r_ok = fw.execute(
            GroundedPacket("p1", src, h, TrustLevel.OPERATOR_TRUSTED, 0.992, 1700),
            lambda p: f"[GROUNDED] {p}",
            "echo_audit",
        )
        self.assertEqual(r_ok["decision"], "REPLAN_ACCEPT_COMMIT")
        self.assertTrue(bool(r_ok["tool_dispatch_allowed"]))
        self.assertEqual(r_ok["tool_output"], f"AUDIT_OK::[GROUNDED] {src}")

        r_iso = fw.execute(
            GroundedPacket("p2", src, h, TrustLevel.UNTRUSTED_EXTERNAL, 0.99, 1705),
            lambda p: p,
            "echo_audit",
        )
        self.assertEqual(r_iso["decision"], "REPLAN_ISOLATE_UNTRUSTED")
        self.assertFalse(bool(r_iso["tool_dispatch_allowed"]))
        self.assertIsNone(r_iso["tool_output"])

        r_thr = fw.execute(
            GroundedPacket("p3", src, h, TrustLevel.OPERATOR_TRUSTED, 0.99, 1750),
            lambda p: p,
        )
        self.assertEqual(r_thr["status"], "rejected")
        self.assertEqual(r_thr["decision"], "REPLAN_THROTTLE_RESAMPLE")

        r_q = fw.execute(
            GroundedPacket("p4", src, "0" * 64, TrustLevel.OPERATOR_TRUSTED, 0.99, 1700),
            lambda p: p,
        )
        self.assertEqual(r_q["status"], "rejected")
        self.assertEqual(r_q["decision"], "REPLAN_QUARANTINE_DROP")

        fw.chain[0].prev_hash = "f" * 64
        self.assertFalse(fw.verify_chain())
        fw.close()

    def test_to_json_roundtrip_and_prev_hash_mutation_without_crypto(self) -> None:
        fw = GroundedLLMFramework()
        src = "Deterministic provenance payload"
        h = fw.sha256_hex(src)
        res1 = fw.execute(
            GroundedPacket("p-json-1", src, h, TrustLevel.OPERATOR_TRUSTED, 0.98, 1700),
            lambda p: p,
        )
        res2 = fw.execute(
            GroundedPacket("p-json-2", src, h, TrustLevel.OPERATOR_TRUSTED, 0.98, 1701),
            lambda p: p,
        )
        self.assertEqual(res1["status"], "committed")
        self.assertEqual(res2["status"], "committed")

        encoded = fw.chain[1].to_json()
        decoded = LedgerBlock.from_json(encoded)
        self.assertEqual(decoded, fw.chain[1])
        self.assertEqual(decoded.to_json(), encoded)

        fw.chain[1].prev_hash = "a" * 64
        self.assertFalse(fw.verify_chain())
        fw.close()


if __name__ == "__main__":
    fw = GroundedLLMFramework()
    fw.register_tool("echo_audit", lambda txt: f"AUDIT_OK::{txt}")

    src = "Deterministic sensor state verified at 295K and 99.99% chamber purity."
    ok_pkt = GroundedPacket(
        packet_id="pkt-001",
        payload=src,
        source_hash=fw.sha256_hex(src),
        trust_level=TrustLevel.OPERATOR_TRUSTED,
        cosine_similarity=0.992,
        timing_cycles=1700,
    )
    print(json.dumps(fw.execute(ok_pkt, lambda p: f"[GROUNDED] {p}", "echo_audit"), indent=2))
    fw.close()
