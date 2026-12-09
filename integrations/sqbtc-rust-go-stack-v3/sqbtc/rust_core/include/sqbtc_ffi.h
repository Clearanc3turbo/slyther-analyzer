#ifndef SQBTC_FFI_H
#define SQBTC_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct TimingDilationCompensator TimingDilationCompensator;

typedef enum SQBTCReplanAction {
    SQBTC_REPLAN_ACCEPT_COMMIT = 0,
    SQBTC_REPLAN_ISOLATE_UNTRUSTED = 1,
    SQBTC_REPLAN_THROTTLE_RESAMPLE = 2,
    SQBTC_REPLAN_QUARANTINE_DROP = 3
} SQBTCReplanAction;

/* Stateless timing gate & AVX-512/scalar swap-test */
bool sqbtc_evaluate_timing_gate(uint32_t observed_cycles);
double sqbtc_compute_swap_fidelity(const float *stored_ptr, const float *peer_ptr);
bool sqbtc_verify_swap_test(const float *stored_ptr, const float *peer_ptr, double threshold);

/* Stateful EMA clock-drift compensator */
TimingDilationCompensator *sqbtc_compensator_new(uint64_t nominal_tick_ns);
void sqbtc_compensator_free(TimingDilationCompensator *ptr);
bool sqbtc_compensator_calibrate_and_validate(
    TimingDilationCompensator *ptr,
    uint32_t observed_cycles,
    uint64_t elapsed_ns
);
int64_t sqbtc_compensator_accumulated_drift_ns(const TimingDilationCompensator *ptr);

/* Single-call solver replan resolver */
uint32_t sqbtc_resolve_replan(
    TimingDilationCompensator *compensator_ptr,
    uint32_t observed_cycles,
    uint64_t elapsed_ns,
    const float *stored_ptr,
    const float *peer_ptr,
    double fidelity_threshold,
    uint8_t trust_level,
    double *out_fidelity
);

/* Persistent ML-DSA-65 session keypair: public key export, tip signing, and verification */
int32_t sqbtc_crypto_export_mldsa_pk(uint8_t *pk_out, size_t pk_cap, size_t *pk_len_out);
int32_t sqbtc_crypto_attest_tip(
    const uint8_t *tip_32,
    uint8_t *sig_out,
    size_t sig_cap,
    size_t *sig_len_out
);
int32_t sqbtc_crypto_verify_tip(
    const uint8_t *tip_32,
    const uint8_t *sig_ptr,
    size_t sig_len
);

/* Cross-process /dev/shm SPSC ring producer FFI */
int32_t sqbtc_shm_init(void);
int32_t sqbtc_shm_publish(
    uint64_t byte_start,
    uint64_t byte_end,
    uint64_t elapsed_cycles,
    double h2_swap_fidelity,
    float latent_truth_proj,
    uint8_t trust_level,
    uint8_t qffrf_state,
    uint8_t tool_dispatch_allowed,
    const uint8_t *merkle_tip_32
);
void sqbtc_shm_close(void);

#ifdef __cplusplus
}
#endif

#endif /* SQBTC_FFI_H */
