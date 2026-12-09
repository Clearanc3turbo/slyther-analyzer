import hashlib
import hmac
import sqlite3

U64_MASK = (1 << 64) - 1
SPLITMIX_GAMMA = 0x9E3779B97F4A7C15
MUL1 = 0xBF58476D1CE4E5B9
MUL2 = 0x94D049BB133111EB
KEY32 = bytes.fromhex("f403a50cda3e6143eb30432ac3466f0f3229b13b94dd4030682fcb64dd1196bc")


def rotl64(x: int, r: int) -> int:
    r &= 63
    return ((x << r) | (x >> (64 - r))) & U64_MASK


def mix64(x: int) -> int:
    z = x & U64_MASK
    z = ((z ^ (z >> 30)) * MUL1) & U64_MASK
    z = ((z ^ (z >> 27)) * MUL2) & U64_MASK
    return z ^ (z >> 31)


def derive_subkeys_36(key32: bytes, domain: bytes, nonce_limb: int) -> list[int]:
    out: list[int] = []
    idx = 0
    while len(out) < 36:
        msg = domain + b"|" + nonce_limb.to_bytes(8, "big") + b"|" + idx.to_bytes(4, "big")
        digest = hmac.new(key32, msg, hashlib.sha256).digest()
        for off in range(0, 32, 8):
            if len(out) < 36:
                out.append(int.from_bytes(digest[off : off + 8], "big"))
        idx += 1
    return out


def encrypt_sqbtc_36_limbs(
    plaintext: bytes, key32: bytes, nonce_limb: int, domain: bytes = b"SQBTC-36L-V1"
) -> list[int]:
    if len(plaintext) > 270:
        raise ValueError("Plaintext must fit within 270 bytes")
    pad_n = 270 - len(plaintext)
    msg_frame = (
        len(plaintext).to_bytes(8, "big")
        + plaintext
        + (b"\x00" * pad_n)
        + pad_n.to_bytes(2, "big")
    )
    tag8 = hmac.new(key32, domain + nonce_limb.to_bytes(8, "big") + msg_frame, hashlib.sha256).digest()[:8]
    full_288 = msg_frame + tag8

    pt_limbs = [int.from_bytes(full_288[i : i + 8], "big") for i in range(0, 288, 8)]
    subkeys = derive_subkeys_36(key32, domain, nonce_limb)

    ct_limbs: list[int] = []
    chain = nonce_limb & U64_MASK
    for i in range(36):
        mask = mix64((subkeys[i] ^ chain ^ ((i * SPLITMIX_GAMMA) & U64_MASK)) & U64_MASK)
        step = ((pt_limbs[i] + subkeys[i]) & U64_MASK) ^ mask
        c_i = rotl64(step, (subkeys[i] + i) & 63)
        ct_limbs.append(c_i)
        chain = (mix64(c_i ^ chain) + subkeys[(i + 1) % 36]) & U64_MASK
    return ct_limbs


class SlytherAnalyzerGate:
    def __init__(self) -> None:
        self.seen_nonces: set[int] = set()

    def audit_mint_request(
        self, recipient: str, amount_limbs: int, nonce_limb: int, ct_limbs: list[int]
    ) -> tuple[bool, list[str]]:
        findings: list[str] = []
        if not recipient or len(recipient.strip()) < 4:
            findings.append("ERR_INVALID_RECIPIENT")
        if amount_limbs <= 0 or amount_limbs > (1 << 60):
            findings.append("ERR_AMOUNT_OUT_OF_BOUNDS")
        if len(ct_limbs) != 36 or any(not isinstance(x, int) or x < 0 or x > U64_MASK for x in ct_limbs):
            findings.append("ERR_MALFORMED_36_LIMBS")
        if nonce_limb in self.seen_nonces:
            findings.append("ERR_NONCE_REPLAY_DETECTED")
        return (len(findings) == 0), findings


class LedgerSentryMintEngine:
    def __init__(self, db_path: str, key32: bytes) -> None:
        self.key32 = key32
        self.gate = SlytherAnalyzerGate()
        self.conn = sqlite3.connect(db_path)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS minted_36l_ledger (
                mint_id INTEGER PRIMARY KEY AUTOINCREMENT,
                recipient TEXT NOT NULL,
                amount_limbs INTEGER NOT NULL,
                nonce_limb TEXT NOT NULL,
                ct_sha256 TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                curr_hash TEXT NOT NULL,
                ct_limbs_str TEXT NOT NULL
            );
            """
        )
        self.conn.commit()

    def _last_hash(self) -> str:
        row = self.conn.execute("SELECT curr_hash FROM minted_36l_ledger ORDER BY mint_id DESC LIMIT 1;").fetchone()
        return row[0] if row else "0" * 64

    def guarded_mint(self, recipient: str, amount_limbs: int, nonce_limb: int, note: bytes) -> dict:
        ct_limbs = encrypt_sqbtc_36_limbs(note, self.key32, nonce_limb)
        ok, findings = self.gate.audit_mint_request(recipient, amount_limbs, nonce_limb, ct_limbs)
        if not ok:
            return {"minted": False, "findings": findings}

        self.gate.seen_nonces.add(nonce_limb)
        ct_bytes = b"".join(x.to_bytes(8, "big") for x in ct_limbs)
        ct_sha = hashlib.sha256(ct_bytes).hexdigest()
        limbs_str = "-".join(str(x) for x in ct_limbs)
        prev = self._last_hash()
        curr = hashlib.sha256(f"{prev}|{recipient}|{amount_limbs}|{nonce_limb}|{ct_sha}".encode()).hexdigest()

        try:
            with self.conn:
                self.conn.execute(
                    """
                    INSERT INTO minted_36l_ledger
                    (recipient, amount_limbs, nonce_limb, ct_sha256, prev_hash, curr_hash, ct_limbs_str)
                    VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (recipient, amount_limbs, hex(nonce_limb), ct_sha, prev, curr, limbs_str),
                )
        except Exception as exc:
            self.conn.rollback()
            self.gate.seen_nonces.discard(nonce_limb)
            return {"minted": False, "findings": [f"ERR_DB_COMMIT:{exc}"]}

        return {
            "minted": True,
            "recipient": recipient,
            "amount_limbs": amount_limbs,
            "ct_sha256": ct_sha,
            "merkle_hash": curr,
        }
