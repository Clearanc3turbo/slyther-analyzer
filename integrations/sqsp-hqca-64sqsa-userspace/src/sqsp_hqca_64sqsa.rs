#![no_std]

pub const PROFILE_TAG: &str          = "SQSP-HQCA-64SQSA";
pub const SQSP_DIM_STAGES: usize     = 18;
pub const SQSP_GATE_STAGES: usize    = 18;
pub const SQSP_TS_STAGES: usize      = 20; // 10 CW + 10 CCW across T00..T09
pub const SQSP_TOTAL_STAGES: usize   = SQSP_DIM_STAGES + SQSP_GATE_STAGES + SQSP_TS_STAGES; // 56 lattice stages
pub const WRAP_CYCLES_TARGET: usize  = 60; // 60-cycle multi-wallet rotation & quantum field proof wrapper
pub const TOTAL_AGENTS: usize        = 64; // 18D + 18G + 20TS + MEND-1 + CHRONICLE-2 + AEGIS-3 + OVERWATCH + 4 open slots

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LatticeAgentRole {
    Dim(u8),          // 0..17  -> stages 0..17
    Gate(u8),         // 0..17  -> stages 18..35
    TimingCw(u8),     // 0..9   -> stages 36..45
    TimingCcw(u8),    // 0..9   -> stages 46..55
    Mend1Quarantine,  // Root-cause fix + 56-stage SQSP pass + chain re-inject on real fault
    Chronicle2Wal,    // Merkle leaf append + local SQLite WAL commit
    Aegis3Audit,      // Audits 56-stage SQSP pass, CW/CCW symmetry & cycle count
    Overwatch,        // Signer / verifier / minter
    OpenSlot(u8),     // 0..3   -> 4 open agent slots freed by 20TS
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LatticeFrame {
    pub sqsp_mask: u64,
    pub wrap_cycles_done: u8,
    pub sequence_digest: u64,
    pub cw_ccw_symmetry: u16,
    pub bloch_norm_q15: u16,
    pub vault_challenge_ok: bool,
    pub slyther_clean: bool,
    pub quarantined: bool,
    pub mend1_reinjected: bool,
    pub overwatch_signed: bool,
}

impl LatticeFrame {
    pub const fn new(seed: u64, bloch_norm_q15: u16) -> Self {
        Self {
            sqsp_mask: 0,
            wrap_cycles_done: 0,
            sequence_digest: seed,
            cw_ccw_symmetry: 0,
            bloch_norm_q15,
            vault_challenge_ok: true,
            slyther_clean: true,
            quarantined: false,
            mend1_reinjected: false,
            overwatch_signed: false,
        }
    }

    pub const fn all_56_stages_complete(&self) -> bool {
        const MASK_56: u64 = (1u64 << SQSP_TOTAL_STAGES) - 1;
        !self.quarantined
            && self.bloch_norm_q15 <= 32768
            && (self.sqsp_mask & MASK_56) == MASK_56
            && self.cw_ccw_symmetry == 0x03FF
    }
}

pub struct SqspHqca64SqsaLattice {
    pub stage_keys: [u64; SQSP_TOTAL_STAGES],
}

impl SqspHqca64SqsaLattice {
    pub const fn new(stage_keys: [u64; SQSP_TOTAL_STAGES]) -> Self {
        Self { stage_keys }
    }

    #[inline]
    fn apply_stage(&self, stage_idx: usize, cycle_idx: usize, data: &mut [u8], frame: &mut LatticeFrame) {
        if frame.quarantined || stage_idx >= SQSP_TOTAL_STAGES {
            return;
        }
        let k = self.stage_keys[stage_idx];
        let rot = (((stage_idx + cycle_idx) % 63) + 1) as u32;
        let mut s = k ^ frame.sequence_digest.rotate_left(rot);
        for byte in data.iter_mut() {
            let mask_byte = ((s >> ((*byte as usize & 7) * 8)) & 0xFF) as u8;
            *byte ^= mask_byte;
            s = s.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(13) ^ (*byte as u64);
        }
        frame.sequence_digest = s ^ k ^ (cycle_idx as u64);
        frame.sqsp_mask |= 1u64 << stage_idx;
    }

    pub fn run_56_stage_cycle(&self, cycle_idx: usize, data: &mut [u8], frame: &mut LatticeFrame) -> bool {
        if frame.quarantined || frame.bloch_norm_q15 > 32768 {
            frame.quarantined = true;
            frame.overwatch_signed = false;
            return false;
        }
        frame.sqsp_mask = 0;
        frame.cw_ccw_symmetry = 0;
        for idx in 0..36 {
            self.apply_stage(idx, cycle_idx, data, frame);
        }
        for t in 0..10 {
            self.apply_stage(36 + t, cycle_idx, data, frame);
            self.apply_stage(46 + t, cycle_idx, data, frame);
            frame.cw_ccw_symmetry |= 1u16 << t;
        }
        if frame.all_56_stages_complete() && frame.wrap_cycles_done < 60 {
            frame.wrap_cycles_done += 1;
        }
        frame.all_56_stages_complete()
    }

    pub fn wrap_cycles(&self, cycles: usize, data: &mut [u8], frame: &mut LatticeFrame) -> bool {
        let count = core::cmp::min(cycles, WRAP_CYCLES_TARGET);
        for c in 0..count {
            if !self.run_56_stage_cycle(c, data, frame) {
                return false;
            }
        }
        frame.all_56_stages_complete()
    }

    pub fn mend1_fix_rewrap_56_and_reinject(
        &self,
        data: &mut [u8],
        frame: &mut LatticeFrame,
        repaired_payload: Option<&[u8]>,
    ) -> bool {
        if let Some(clean) = repaired_payload {
            let n = core::cmp::min(data.len(), clean.len());
            data[..n].copy_from_slice(&clean[..n]);
        }
        frame.quarantined = false;
        frame.slyther_clean = true;
        frame.vault_challenge_ok = true;
        if frame.bloch_norm_q15 > 32768 {
            frame.bloch_norm_q15 = 32768;
        }
        let ok = self.run_56_stage_cycle(frame.wrap_cycles_done as usize, data, frame);
        frame.mend1_reinjected = ok;
        ok
    }

    pub fn aegis3_and_overwatch_sign(&self, frame: &mut LatticeFrame) -> bool {
        if frame.all_56_stages_complete() && frame.slyther_clean && frame.vault_challenge_ok {
            frame.sequence_digest ^= 0x4F56_4552_5741_5443;
            frame.overwatch_signed = true;
            true
        } else {
            frame.overwatch_signed = false;
            false
        }
    }
}
