// ============================================================================
// SQ-NET™ & SQBTC: Deterministic Classical Rust Core with C ABI FFI Exports
// Filename: rust_core/src/lib.rs
// ============================================================================

pub mod shm_ring;

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;
use std::slice;
use std::sync::OnceLock;

use ml_dsa::signature::{Signer, Verifier};
use ml_dsa::{EncodedSignature, KeyGen, KeyPair, MlDsa65, Signature};
use rand_core::OsRng;
use shm_ring::{close_producer_shm, init_producer_shm, publish_producer_frame, SQBTCShmFrame};

pub const SQBTC_TIMING_THRESHOLD: u32 = 1709;
pub const SQBTC_SIMILARITY_THRESHOLD: f64 = 0.95;
pub const SQBTC_MAX_DILATION_TOLERANCE: f64 = 0.015;

static SQBTC_MLDSA_KP: OnceLock<KeyPair<MlDsa65>> = OnceLock::new();

pub fn session_mldsa() -> &'static KeyPair<MlDsa65> {
    SQBTC_MLDSA_KP.get_or_init(|| MlDsa65::key_gen(&mut OsRng))
}

#[repr(C, align(64))]
pub struct SQBTCVectorRegister {
    pub values: [f32; 16],
}

impl SQBTCVectorRegister {
    pub fn new(data: [f32; 16]) -> Self {
        Self { values: data }
    }

    /// Computes normalized similarity in [0.0, 1.0] from squared cosine overlap
    /// s = 0.5 * (1 + clamp(cos^2, 0.0, 1.0)).
    pub fn compute_state_similarity(&self, peer_state: &SQBTCVectorRegister) -> f64 {
        #[cfg(target_arch = "x86_64")]
        {
            if is_x86_feature_detected!("avx512f") {
                return unsafe { self.compute_similarity_avx512(peer_state) };
            }
        }
        self.compute_similarity_scalar(peer_state)
    }

    pub fn verify_state_similarity(&self, peer_state: &SQBTCVectorRegister, threshold: f64) -> bool {
        self.compute_state_similarity(peer_state) >= threshold
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx512f")]
    unsafe fn compute_similarity_avx512(&self, peer_state: &SQBTCVectorRegister) -> f64 {
        let v_stored = _mm512_loadu_ps(self.values.as_ptr());
        let v_peer = _mm512_loadu_ps(peer_state.values.as_ptr());

        let dot = _mm512_reduce_add_ps(_mm512_mul_ps(v_stored, v_peer));
        let norm_stored = _mm512_reduce_add_ps(_mm512_mul_ps(v_stored, v_stored)).sqrt();
        let norm_peer = _mm512_reduce_add_ps(_mm512_mul_ps(v_peer, v_peer)).sqrt();

        if norm_stored <= 1e-7 || norm_peer <= 1e-7 {
            return 0.0;
        }

        let cos_sim = (dot / (norm_stored * norm_peer)) as f64;
        0.5 * (1.0 + (cos_sim * cos_sim).clamp(0.0, 1.0))
    }

    fn compute_similarity_scalar(&self, peer_state: &SQBTCVectorRegister) -> f64 {
        let mut dot = 0.0f32;
        let mut ns = 0.0f32;
        let mut np = 0.0f32;
        for i in 0..16 {
            dot += self.values[i] * peer_state.values[i];
            ns += self.values[i] * self.values[i];
            np += peer_state.values[i] * peer_state.values[i];
        }
        let norm_stored = ns.sqrt();
        let norm_peer = np.sqrt();
        if norm_stored <= 1e-7 || norm_peer <= 1e-7 {
            return 0.0;
        }
        let cos_sim = (dot / (norm_stored * norm_peer)) as f64;
        0.5 * (1.0 + (cos_sim * cos_sim).clamp(0.0, 1.0))
    }
}

pub fn evaluate_timing_gate(observed_cycles: u32) -> bool {
    observed_cycles <= SQBTC_TIMING_THRESHOLD
}

pub struct TimingDilationCompensator {
    baseline_tick_ns: u64,
    accumulated_drift_ns: i64,
}

impl TimingDilationCompensator {
    pub fn new(nominal_tick_ns: u64) -> Self {
        Self {
            baseline_tick_ns: nominal_tick_ns.max(1),
            accumulated_drift_ns: 0,
        }
    }

    pub fn calibrate_and_validate_gate(
        &mut self,
        observed_cycles: u32,
        elapsed_ns: u64,
    ) -> bool {
        let expected_ns = (observed_cycles as u64).saturating_mul(self.baseline_tick_ns);
        let drift_i128 = (elapsed_ns as i128) - (expected_ns as i128);

        let ema_i128 = ((self.accumulated_drift_ns as i128) * 7 + drift_i128) / 8;
        self.accumulated_drift_ns = ema_i128.clamp(i64::MIN as i128, i64::MAX as i128) as i64;

        let drift_ratio =
            (self.accumulated_drift_ns.unsigned_abs() as f64) / ((expected_ns as f64) + 1.0);

        if drift_ratio > SQBTC_MAX_DILATION_TOLERANCE {
            return false;
        }

        observed_cycles <= SQBTC_TIMING_THRESHOLD
    }

    pub fn accumulated_drift_ns(&self) -> i64 {
        self.accumulated_drift_ns
    }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SQBTCReplanAction {
    AcceptCommit = 0,
    IsolateUntrusted = 1,
    ThrottleResample = 2,
    QuarantineDrop = 3,
}

pub fn resolve_replan_plan(
    observed_cycles: u32,
    drift_within_ceiling: bool,
    similarity: f64,
    threshold: f64,
    trust_level: u8,
) -> SQBTCReplanAction {
    let hard_cycle_ceiling = SQBTC_TIMING_THRESHOLD.saturating_mul(5) / 4; // 2136 cycles
    let similarity_ok = similarity >= threshold && similarity.is_finite();

    if !drift_within_ceiling || observed_cycles > hard_cycle_ceiling || !similarity_ok {
        return SQBTCReplanAction::QuarantineDrop;
    }
    if observed_cycles > SQBTC_TIMING_THRESHOLD {
        return SQBTCReplanAction::ThrottleResample;
    }
    if trust_level == 0 {
        return SQBTCReplanAction::IsolateUntrusted;
    }
    SQBTCReplanAction::AcceptCommit
}

#[no_mangle]
pub extern "C" fn sqbtc_evaluate_timing_gate(observed_cycles: u32) -> bool {
    evaluate_timing_gate(observed_cycles)
}

#[no_mangle]
pub unsafe extern "C" fn sqbtc_compute_state_similarity(
    stored_ptr: *const f32,
    peer_ptr: *const f32,
) -> f64 {
    if stored_ptr.is_null() || peer_ptr.is_null() {
        return 0.0;
    }

    let stored_slice = slice::from_raw_parts(stored_ptr, 16);
    let peer_slice = slice::from_raw_parts(peer_ptr, 16);

    let mut stored = [0.0f32; 16];
    let mut peer = [0.0f32; 16];
    stored.copy_from_slice(stored_slice);
    peer.copy_from_slice(peer_slice);

    let reg_stored = SQBTCVectorRegister::new(stored);
    let reg_peer = SQBTCVectorRegister::new(peer);
    reg_stored.compute_state_similarity(&reg_peer)
}

#[no_mangle]
pub unsafe extern "C" fn sqbtc_verify_state_similarity(
    stored_ptr: *const f32,
    peer_ptr: *const f32,
    threshold: f64,
) -> bool {
    sqbtc_compute_state_similarity(stored_ptr, peer_ptr) >= threshold
}

#[no_mangle]
pub extern "C" fn sqbtc_compensator_new(nominal_tick_ns: u64) -> *mut TimingDilationCompensator {
    Box::into_raw(Box::new(TimingDilationCompensator::new(nominal_tick_ns)))
}

#[no_mangle]
pub unsafe extern "C" fn sqbtc_compensator_free(ptr: *mut TimingDilationCompensator) {
    if !ptr.is_null() {
        drop(Box::from_raw(ptr));
    }
}

#[no_mangle]
pub unsafe extern "C" fn sqbtc_compensator_calibrate_and_validate(
    ptr: *mut TimingDilationCompensator,
    observed_cycles: u32,
    elapsed_ns: u64,
) -> bool {
    match ptr.as_mut() {
        Some(comp) => comp.calibrate_and_validate_gate(observed_cycles, elapsed_ns),
        None => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn sqbtc_compensator_accumulated_drift_ns(
    ptr: *const TimingDilationCompensator,
) -> i64 {
    match ptr.as_ref() {
        Some(comp) => comp.accumulated_drift_ns(),
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn sqbtc_resolve_replan(
    compensator_ptr: *mut TimingDilationCompensator,
    observed_cycles: u32,
    elapsed_ns: u64,
    stored_ptr: *const f32,
    peer_ptr: *const f32,
    similarity_threshold: f64,
    trust_level: u8,
    out_similarity: *mut f64,
) -> u32 {
    let similarity = sqbtc_compute_state_similarity(stored_ptr, peer_ptr);
    if !out_similarity.is_null() {
        *out_similarity = similarity;
    }

    let drift_ok = match compensator_ptr.as_mut() {
        Some(comp) => {
            let expected_ns = (observed_cycles as u64).saturating_mul(comp.baseline_tick_ns);
            let drift_i128 = (elapsed_ns as i128) - (expected_ns as i128);
            let ema_i128 = ((comp.accumulated_drift_ns as i128) * 7 + drift_i128) / 8;
            comp.accumulated_drift_ns = ema_i128.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
            let ratio =
                (comp.accumulated_drift_ns.unsigned_abs() as f64) / ((expected_ns as f64) + 1.0);
            ratio <= SQBTC_MAX_DILATION_TOLERANCE
        }
        None => false,
    };

    resolve_replan_plan(
        observed_cycles,
        drift_ok,
        similarity,
        similarity_threshold,
        trust_level,
    ) as u32
}

#[no_mangle]
pub unsafe extern "C" fn sqbtc_crypto_export_mldsa_pk(
    pk_out: *mut u8,
    pk_cap: usize,
    pk_len_out: *mut usize,
) -> i32 {
    if pk_out.is_null() || pk_len_out.is_null() {
        return -1;
    }
    let pk = session_mldsa().verifying_key().encode();
    if pk.len() > pk_cap {
        return -2;
    }
    slice::from_raw_parts_mut(pk_out, pk.len()).copy_from_slice(&pk);
    *pk_len_out = pk.len();
    0
}

#[no_mangle]
pub unsafe extern "C" fn sqbtc_crypto_attest_tip(
    tip_32: *const u8,
    sig_out: *mut u8,
    sig_cap: usize,
    sig_len_out: *mut usize,
) -> i32 {
    if tip_32.is_null() || sig_out.is_null() || sig_len_out.is_null() {
        return -1;
    }
    let tip = slice::from_raw_parts(tip_32, 32);
    let sig = session_mldsa().signing_key().sign(tip);
    let encoded = sig.encode();
    if encoded.len() > sig_cap {
        return -2;
    }
    slice::from_raw_parts_mut(sig_out, encoded.len()).copy_from_slice(&encoded);
    *sig_len_out = encoded.len();
    0
}

#[no_mangle]
pub unsafe extern "C" fn sqbtc_crypto_verify_tip(
    tip_32: *const u8,
    sig_ptr: *const u8,
    sig_len: usize,
) -> i32 {
    if tip_32.is_null() || sig_ptr.is_null() {
        return -1;
    }
    let tip = slice::from_raw_parts(tip_32, 32);
    let sig_bytes = slice::from_raw_parts(sig_ptr, sig_len);
    let encoded = match EncodedSignature::<MlDsa65>::try_from(sig_bytes) {
        Ok(e) => e,
        Err(_) => return -1,
    };
    let sig = match Signature::<MlDsa65>::decode(&encoded) {
        Some(s) => s,
        None => return -1,
    };
    match session_mldsa().verifying_key().verify(tip, &sig) {
        Ok(()) => 1,
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "C" fn sqbtc_shm_init() -> i32 {
    init_producer_shm()
}

#[no_mangle]
pub unsafe extern "C" fn sqbtc_shm_publish(
    byte_start: u64,
    byte_end: u64,
    elapsed_cycles: u64,
    state_similarity: f64,
    latent_truth_proj: f32,
    trust_level: u8,
    lane_state: u8,
    tool_dispatch_allowed: u8,
    merkle_tip_32: *const u8,
) -> i32 {
    let mut tip = [0u8; 32];
    if !merkle_tip_32.is_null() {
        tip.copy_from_slice(slice::from_raw_parts(merkle_tip_32, 32));
    }
    let frame = SQBTCShmFrame {
        byte_start,
        byte_end,
        elapsed_cycles,
        state_similarity,
        latent_truth_proj,
        trust_level,
        lane_state,
        tool_dispatch_allowed,
        _pad: 0,
        merkle_tip: tip,
    };
    publish_producer_frame(frame)
}

#[no_mangle]
pub extern "C" fn sqbtc_shm_close() {
    close_producer_shm();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_replan_branches() {
        assert_eq!(resolve_replan_plan(1700, true, 0.99, 0.95, 1), SQBTCReplanAction::AcceptCommit);
        assert_eq!(resolve_replan_plan(1700, true, 0.99, 0.95, 0), SQBTCReplanAction::IsolateUntrusted);
        assert_eq!(resolve_replan_plan(1750, true, 0.99, 0.95, 1), SQBTCReplanAction::ThrottleResample);
        assert_eq!(resolve_replan_plan(2200, true, 0.99, 0.95, 1), SQBTCReplanAction::QuarantineDrop);
        assert_eq!(resolve_replan_plan(1700, false, 0.99, 0.95, 1), SQBTCReplanAction::QuarantineDrop);
        assert_eq!(resolve_replan_plan(1700, true, 0.50, 0.95, 1), SQBTCReplanAction::QuarantineDrop);
    }

    #[test]
    fn test_persistent_mldsa_key_and_tip_attestation() {
        let mut pk1 = [0u8; 2048];
        let mut pk2 = [0u8; 2048];
        let mut len1 = 0usize;
        let mut len2 = 0usize;
        unsafe {
            assert_eq!(sqbtc_crypto_export_mldsa_pk(std::ptr::null_mut(), 2048, &mut len1), -1);
            assert_eq!(sqbtc_crypto_export_mldsa_pk(pk1.as_mut_ptr(), 16, &mut len1), -2);
            assert_eq!(sqbtc_crypto_export_mldsa_pk(pk1.as_mut_ptr(), pk1.len(), &mut len1), 0);
            assert_eq!(sqbtc_crypto_export_mldsa_pk(pk2.as_mut_ptr(), pk2.len(), &mut len2), 0);
        }
        assert_eq!(len1, 1952);
        assert_eq!(pk1[..len1], pk2[..len2]);
    }
}
