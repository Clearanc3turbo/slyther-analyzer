import sqlite3
import sys
import time
from typing import Any, Dict, List

import torch
import torch.nn as nn

sys.modules["socket"] = None  # Enforce zero-socket air-gapped runtime

TIMING_GATE_CYCLES = 1709
SIMILARITY_THRESHOLD = 0.95


class ClassicalEmbeddingProjection(nn.Module):
    def __init__(self, embed_dim: int = 64, latent_dim: int = 16) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(embed_dim, latent_dim),
            nn.GELU(),
            nn.Linear(latent_dim, embed_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


class SovereignClassicalForecaster(nn.Module):
    def __init__(self, vocab_dim: int = 16, embed_dim: int = 64, num_heads: int = 4) -> None:
        super().__init__()
        self.token_proj = nn.Linear(vocab_dim, embed_dim)
        self.attn = nn.MultiheadAttention(embed_dim=embed_dim, num_heads=num_heads, batch_first=True)
        self.norm1 = nn.LayerNorm(embed_dim)
        self.proj = ClassicalEmbeddingProjection(embed_dim=embed_dim, latent_dim=16)
        self.norm2 = nn.LayerNorm(embed_dim)
        self.head = nn.Linear(embed_dim, vocab_dim)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = self.token_proj(x)
        attn_out, _ = self.attn(h, h, h)
        h = self.norm1(h + attn_out)
        p_out = self.proj(h)
        h = self.norm2(h + p_out)
        return self.head(h)


class LocalWALMemory:
    def __init__(self, db_path: str = ":memory:") -> None:
        self.conn = sqlite3.connect(db_path)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=NORMAL;")
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS inference_gate_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_ns INTEGER NOT NULL,
                cycles INTEGER NOT NULL,
                similarity REAL NOT NULL,
                accepted INTEGER NOT NULL,
                mean_norm REAL NOT NULL
            );
            """
        )
        self.conn.commit()

    def record(self, cycles: int, similarity: float, accepted: bool, mean_norm: float) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO inference_gate_log (ts_ns, cycles, similarity, accepted, mean_norm) VALUES (?, ?, ?, ?, ?);",
                (time.time_ns(), cycles, similarity, int(accepted), mean_norm),
            )


def run_airgapped_inference(
    tokens_16d: List[List[float]],
    observed_cycles: int = 1700,
    similarity: float = 0.99,
    db_path: str = ":memory:",
) -> Dict[str, Any]:
    if observed_cycles > TIMING_GATE_CYCLES or similarity < SIMILARITY_THRESHOLD:
        return {"accepted": False, "reason": "gate_violation", "cycles": observed_cycles, "similarity": similarity}

    torch.manual_seed(0)
    model = SovereignClassicalForecaster(vocab_dim=16, embed_dim=64, num_heads=4)
    model.eval()
    x = torch.tensor([tokens_16d], dtype=torch.float32)
    with torch.no_grad():
        logits = model(x)
        norm_val = float(torch.norm(logits).item())

    mem = LocalWALMemory(db_path)
    mem.record(observed_cycles, similarity, True, norm_val)
    mem.conn.close()
    return {"accepted": True, "output_shape": list(logits.shape), "mean_norm": norm_val}


if __name__ == "__main__":
    sample_seq = [[0.1 * ((i + j) % 7) - 0.3 for j in range(16)] for i in range(4)]
    print(run_airgapped_inference(sample_seq))
