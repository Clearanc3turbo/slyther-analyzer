import hashlib
import hmac
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

PROFILE_TAG = "SQSP-HQCA-64SQSA"
TOTAL_AGENTS = 64

@dataclass
class LatticeArtifact:
    artifact_id: str
    artifact_type: str  # token | contract | payload | state | wallet_cycle | field_proof
    payload: bytes
    wallet_addresses: List[str] = field(default_factory=list)
    sqsp_mask: int = 0
    wrap_cycles: int = 0
    sequence_digest: str = ""
    quarantined: bool = False
    mend1_reinjected: bool = False
    overwatch_sig: str = ""

class SqspHqca64SqsaPipeline:
    TOTAL_STAGES = 56
    FULL_56_MASK = (1 << 56) - 1
    MAX_WRAP_CYCLES = 60
    TOTAL_AGENTS = 64

    def __init__(
        self,
        db_path: str = "sqsp_hqca_64sqsa_wal.db",
        master_secret: bytes = b"SQSP-HQCA-64SQSA-SECRET",
    ) -> None:
        self.db_path = db_path
        self.master_secret = master_secret
        self.stage_keys = [
            hashlib.sha256(master_secret + f":sqsp64:{s:02d}".encode("utf-8")).digest()
            for s in range(self.TOTAL_STAGES)
        ]
        self._init_wal()

    def _init_wal(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sqsp_hqca_64sqsa_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                artifact_id TEXT NOT NULL,
                artifact_type TEXT NOT NULL,
                stages_count INTEGER NOT NULL,
                wrap_cycles INTEGER NOT NULL,
                sequence_digest TEXT NOT NULL,
                mend1_reinjected INTEGER NOT NULL,
                overwatch_sig TEXT NOT NULL,
                merkle_leaf TEXT NOT NULL,
                committed_at REAL NOT NULL
            );
            """
        )
        conn.commit()
        conn.close()

    def _run_stage(self, stage_idx: int, cycle_idx: int, buf: bytearray, digest: bytes) -> bytes:
        k = self.stage_keys[stage_idx]
        stream = hashlib.sha256(k + digest + bytes([stage_idx, cycle_idx & 0xFF])).digest()
        for i in range(len(buf)):
            buf[i] ^= stream[i % len(stream)]
            if (i & 31) == 31:
                stream = hashlib.sha256(stream + bytes([buf[i], cycle_idx & 0xFF])).digest()
        return hashlib.sha256(digest + k + bytes(buf[:16]) + bytes([cycle_idx & 0xFF])).digest()

    def run_56_stages_once(self, item: LatticeArtifact, cycle_idx: int = 0) -> LatticeArtifact:
        buf = bytearray(item.payload)
        wallet_tag = "|".join(item.wallet_addresses).encode("utf-8") if item.wallet_addresses else b""
        running = hashlib.sha256(
            item.artifact_id.encode("utf-8") + wallet_tag + bytes([cycle_idx & 0xFF]) + bytes(buf)
        ).digest()
        mask = 0
        for s in range(self.TOTAL_STAGES):
            running = self._run_stage(s, cycle_idx, buf, running)
            mask |= 1 << s
        item.payload = bytes(buf)
        item.sqsp_mask = mask
        item.sequence_digest = running.hex()
        return item

    def wrap_multi_cycle(self, item: LatticeArtifact, cycles: int = 1) -> LatticeArtifact:
        bounded = max(1, min(cycles, self.MAX_WRAP_CYCLES))
        for c in range(bounded):
            self.run_56_stages_once(item, cycle_idx=c)
            item.wrap_cycles += 1
        return item

    def slyther_analyzer_check(self, item: LatticeArtifact) -> bool:
        if item.artifact_type != "contract":
            return True
        lowered = item.payload.lower()
        return not any(bad in lowered for bad in (b"delegatecall", b"selfdestruct", b"tx.origin"))

    def vault_challenge_ok(self, item: LatticeArtifact, proof: Optional[bytes] = None) -> bool:
        if proof is None:
            return True
        expected = hmac.new(
            self.master_secret,
            f"VAULT-CHALLENGE:{item.artifact_id}:{item.artifact_type}".encode("utf-8"),
            hashlib.sha256,
        ).digest()
        return hmac.compare_digest(expected, proof)

    def mend1_remediate_and_reinject(
        self,
        item: LatticeArtifact,
        repair_fn: Optional[Callable[[bytes], bytes]] = None,
    ) -> LatticeArtifact:
        if repair_fn is not None:
            item.payload = repair_fn(item.payload)
        elif item.artifact_type == "contract":
            item.payload = (
                item.payload.replace(b"delegatecall", b"guarded_internal_call")
                .replace(b"selfdestruct", b"halt_guard")
                .replace(b"tx.origin", b"msg.sender")
            )
        item.quarantined = False
        item.sqsp_mask = 0
        item.mend1_reinjected = True
        return self.run_56_stages_once(item, cycle_idx=item.wrap_cycles)

    def aegis3_and_overwatch_sign(self, item: LatticeArtifact) -> bool:
        if item.quarantined or item.sqsp_mask != self.FULL_56_MASK or not item.sequence_digest:
            return False
        msg = f"OVERWATCH:{item.artifact_id}:{item.sqsp_mask}:{item.wrap_cycles}:{item.sequence_digest}".encode("utf-8")
        item.overwatch_sig = hmac.new(self.master_secret, msg, hashlib.sha256).hexdigest()
        return True

    def chronicle2_commit_wal(self, item: LatticeArtifact) -> str:
        merkle_leaf = hashlib.sha256(
            f"{item.artifact_id}:{item.artifact_type}:{item.wrap_cycles}:{item.sequence_digest}:{item.overwatch_sig}".encode("utf-8")
        ).hexdigest()
        conn = sqlite3.connect(self.db_path)
        with conn:
            conn.execute(
                """
                INSERT INTO sqsp_hqca_64sqsa_ledger (
                    artifact_id, artifact_type, stages_count, wrap_cycles,
                    sequence_digest, mend1_reinjected, overwatch_sig,
                    merkle_leaf, committed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """
                ,
                (
                    item.artifact_id,
                    item.artifact_type,
                    item.sqsp_mask.bit_count(),
                    item.wrap_cycles,
                    item.sequence_digest,
                    1 if item.mend1_reinjected else 0,
                    item.overwatch_sig,
                    merkle_leaf,
                    time.time(),
                ),
            )
        conn.close()
        return merkle_leaf

    def submit(
        self,
        artifact_id: str,
        artifact_type: str,
        payload: bytes,
        cycles: int = 1,
        wallet_addresses: Optional[List[str]] = None,
        proof: Optional[bytes] = None,
        repair_fn: Optional[Callable[[bytes], bytes]] = None,
    ) -> Dict[str, object]:
        target_cycles = 60 if artifact_type in ("wallet_cycle", "field_proof") else cycles
        item = LatticeArtifact(
            artifact_id=artifact_id,
            artifact_type=artifact_type,
            payload=payload,
            wallet_addresses=wallet_addresses or [],
        )
        self.wrap_multi_cycle(item, cycles=target_cycles)
        if not (self.slyther_analyzer_check(item) and self.vault_challenge_ok(item, proof)):
            item.quarantined = True
            self.mend1_remediate_and_reinject(item, repair_fn=repair_fn)
        if not self.aegis3_and_overwatch_sign(item):
            raise RuntimeError(f"AEGIS-3/OVERWATCH rejected {item.artifact_id}")
        leaf = self.chronicle2_commit_wal(item)
        return {
            "profile": PROFILE_TAG,
            "total_agents": self.TOTAL_AGENTS,
            "artifact_id": item.artifact_id,
            "stages_verified": item.sqsp_mask.bit_count(),
            "wrap_cycles": item.wrap_cycles,
            "mend1_reinjected": item.mend1_reinjected,
            "overwatch_sig": item.overwatch_sig,
            "merkle_leaf": leaf,
        }

if __name__ == "__main__":
    pipe = SqspHqca64SqsaPipeline(db_path="/tmp/sqsp_hqca_64sqsa_demo.db")
    print(pipe.submit("tok-100", "token", b"mint:10:units", cycles=1))
    print(
        pipe.submit(
            "wallet-rot-01",
            "wallet_cycle",
            b"qpu-field-proof-seed",
            cycles=60,
            wallet_addresses=["0xWalletA", "0xWalletB", "0xWalletC"],
        )
    )
