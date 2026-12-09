#!/usr/bin/env python3
"""
SQ-Net Cascading Harmonic Adonis CCW Passphrase & Wallet Key Generator.
Zero external network/DNS/API dependencies; deterministic local key derivation.
"""

from __future__ import annotations

import hashlib
import hmac
import math
from dataclasses import dataclass
from typing import Iterable

F_SHARP_4_HZ = 369.9944227116344
SE_ANCHOR_DEG = 315.0
CCW_SPAN_DEG = 45.0
ADONIS_NOTES = ("B", "A", "E", "D", "F#", "B")
ADONIS_SEMITONES_FROM_FSHARP = {
    "B": 5,
    "A": 3,
    "E": -2,
    "D": -4,
    "F#": 0,
}
WORDLIST_64 = (
    "aether", "anchor", "apex", "arc", "atlas", "aurora", "axis", "azimuth",
    "base", "beacon", "binary", "bloch", "bridge", "cadence", "cayley", "cell",
    "chain", "cipher", "clock", "cluster", "core", "crystal", "delta", "dissonance",
    "domain", "drift", "echo", "edge", "enclave", "entropy", "epoch", "euler",
    "facet", "fidelity", "flux", "frame", "gate", "gauge", "glyph", "grain",
    "harmonic", "helix", "hilbert", "horizon", "index", "kagome", "kernel", "lattice",
    "ledger", "lobe", "manifold", "merkle", "mesh", "node", "orbit", "phase",
    "prism", "pulse", "puf", "qubit", "quantum", "ray", "ring", "unitary",
)


@dataclass(frozen=True)
class SqNetWalletBundle:
    passphrase: str
    seed_hex: str
    public_wallet_id: str
    private_key_hex: str
    cascade_digest: str


def ccw_gate_angle_deg(step_k: int, total_steps: int = 18) -> float:
    if total_steps <= 1:
        return SE_ANCHOR_DEG
    return SE_ANCHOR_DEG + (CCW_SPAN_DEG * (step_k % total_steps)) / (total_steps - 1)


def adonis_freq_from_angle(angle_deg: float, note: str, ring_overtone: int = 1) -> float:
    delta_deg = (angle_deg - SE_ANCHOR_DEG) % 360.0
    semitone_offset = ADONIS_SEMITONES_FROM_FSHARP[note] + (delta_deg / 30.0)
    return F_SHARP_4_HZ * (2.0 ** (semitone_offset / 12.0)) * max(1, ring_overtone)


def derive_adonis_ccw_passphrase(
    entropy_seed: bytes,
    gates: int = 18,
    slices_per_gate: int = 12,
    pendulum: Iterable[int] = (-4, 3),
    word_count: int = 12,
) -> tuple[str, str]:
    pend_list = list(pendulum) or [0]
    acc = hashlib.sha256(b"SQ-NET::ADONIS-CCW-SEED::" + entropy_seed).digest()

    for g in range(gates):
        thread_gate = (5 * g) % gates
        theta_deg = ccw_gate_angle_deg(thread_gate, gates)
        note = ADONIS_NOTES[g % len(ADONIS_NOTES)]
        ring = (g // 6) + 1
        freq_hz = adonis_freq_from_angle(theta_deg, note, ring)

        for t in range(slices_per_gate):
            p_step = pend_list[(g * slices_per_gate + t) % len(pend_list)]
            phase_rad = math.radians(theta_deg) + (2.0 * math.pi * t / slices_per_gate)
            msg = (
                f"{g}:{thread_gate}:{t}:{note}:{ring}:{theta_deg:.8f}:"
                f"{freq_hz:.8f}:{p_step}:{math.sin(phase_rad):.12f}:{math.cos(phase_rad):.12f}"
            ).encode("utf-8")
            acc = hashlib.sha256(acc + msg).digest()

    words = [
        WORDLIST_64[acc[i % len(acc)] % len(WORDLIST_64)]
        for i in range(word_count)
    ]
    return " ".join(words), acc.hex()


def derive_sqnet_wallet(
    entropy_seed: bytes,
    domain_salt: str = "SQ-NET-CASSIUS-WALLET-V1",
) -> SqNetWalletBundle:
    passphrase, cascade_digest = derive_adonis_ccw_passphrase(entropy_seed)
    seed_bytes = hmac.new(
        b"SQ-NET::MASTER-SEED",
        domain_salt.encode("utf-8") + b"|" + entropy_seed + b"|" + passphrase.encode("utf-8"),
        hashlib.sha512,
    ).digest()[:32]

    priv_bytes = hmac.new(seed_bytes, b"SQ-NET::PRIVATE-KEY", hashlib.sha256).digest()
    pub_hash = hashlib.sha256(b"SQ-NET::PUBLIC-WALLET::" + priv_bytes).hexdigest()[:40]
    public_wallet_id = f"SQN1{pub_hash.upper()}"

    return SqNetWalletBundle(
        passphrase=passphrase,
        seed_hex=seed_bytes.hex(),
        public_wallet_id=public_wallet_id,
        private_key_hex=priv_bytes.hex(),
        cascade_digest=cascade_digest,
    )


if __name__ == "__main__":
    sample_local_entropy = hashlib.sha256(b"local-offline-puf-demo-only").digest()
    bundle = derive_sqnet_wallet(sample_local_entropy)
    print("Passphrase:     ", bundle.passphrase)
    print("Public Wallet:  ", bundle.public_wallet_id)
    print("Seed (256-bit): ", bundle.seed_hex)
    print("Private Key:    ", bundle.private_key_hex)
    print("Cascade Digest: ", bundle.cascade_digest)
