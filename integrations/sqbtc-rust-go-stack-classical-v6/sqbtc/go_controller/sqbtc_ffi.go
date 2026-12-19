// ============================================================================
// SQ-NET™ & SQBTC: CGo FFI Bridge to Deterministic Rust Core
// Filename: go_controller/sqbtc_ffi.go
// ============================================================================

package main

/*
#cgo CFLAGS: -I${SRCDIR}/../rust_core/include
#cgo linux LDFLAGS: -L${SRCDIR}/../rust_core/target/release -lsqbtc_core -lm -ldl -lpthread -lrt
#cgo darwin LDFLAGS: -L${SRCDIR}/../rust_core/target/release -lsqbtc_core -lm
#include "sqbtc_ffi.h"
*/
import "C"
import (
	"fmt"
	"sync"
	"unsafe"
)

type ReplanAction uint32

const (
	ReplanAcceptCommit     ReplanAction = C.SQBTC_REPLAN_ACCEPT_COMMIT
	ReplanIsolateUntrusted ReplanAction = C.SQBTC_REPLAN_ISOLATE_UNTRUSTED
	ReplanThrottleResample ReplanAction = C.SQBTC_REPLAN_THROTTLE_RESAMPLE
	ReplanQuarantineDrop   ReplanAction = C.SQBTC_REPLAN_QUARANTINE_DROP
)

func (a ReplanAction) String() string {
	switch a {
	case ReplanAcceptCommit:
		return "REPLAN_ACCEPT_COMMIT"
	case ReplanIsolateUntrusted:
		return "REPLAN_ISOLATE_UNTRUSTED"
	case ReplanThrottleResample:
		return "REPLAN_THROTTLE_RESAMPLE"
	default:
		return "REPLAN_QUARANTINE_DROP"
	}
}

func EvaluateTimingGate(observedCycles uint32) bool {
	return bool(C.sqbtc_evaluate_timing_gate(C.uint32_t(observedCycles)))
}

func ComputeStateSimilarity(stored, peer [16]float32) float64 {
	return float64(C.sqbtc_compute_state_similarity(
		(*C.float)(unsafe.Pointer(&stored[0])),
		(*C.float)(unsafe.Pointer(&peer[0])),
	))
}

func VerifyStateSimilarity(stored, peer [16]float32, threshold float64) bool {
	return bool(C.sqbtc_verify_state_similarity(
		(*C.float)(unsafe.Pointer(&stored[0])),
		(*C.float)(unsafe.Pointer(&peer[0])),
		C.double(threshold),
	))
}

func ExportMLDSAPublicKey() ([]byte, error) {
	buf := make([]byte, 2048)
	var outLen C.size_t
	rc := C.sqbtc_crypto_export_mldsa_pk(
		(*C.uint8_t)(unsafe.Pointer(&buf[0])),
		C.size_t(len(buf)),
		&outLen,
	)
	if rc != 0 {
		return nil, fmt.Errorf("sqbtc_crypto_export_mldsa_pk failed with code %d", int(rc))
	}
	return buf[:int(outLen)], nil
}

func AttestMerkleTip(tip [32]byte) ([]byte, error) {
	sigBuf := make([]byte, 4096)
	var outLen C.size_t
	rc := C.sqbtc_crypto_attest_tip(
		(*C.uint8_t)(unsafe.Pointer(&tip[0])),
		(*C.uint8_t)(unsafe.Pointer(&sigBuf[0])),
		C.size_t(len(sigBuf)),
		&outLen,
	)
	if rc != 0 {
		return nil, fmt.Errorf("sqbtc_crypto_attest_tip failed with code %d", int(rc))
	}
	return sigBuf[:int(outLen)], nil
}

func VerifyMerkleTip(tip [32]byte, sig []byte) (bool, error) {
	if len(sig) == 0 {
		return false, fmt.Errorf("empty signature")
	}
	rc := C.sqbtc_crypto_verify_tip(
		(*C.uint8_t)(unsafe.Pointer(&tip[0])),
		(*C.uint8_t)(unsafe.Pointer(&sig[0])),
		C.size_t(len(sig)),
	)
	if rc < 0 {
		return false, fmt.Errorf("sqbtc_crypto_verify_tip rejected input (code %d)", int(rc))
	}
	return rc == 1, nil
}

func InitShmRing() error {
	if rc := C.sqbtc_shm_init(); rc != 0 {
		return fmt.Errorf("sqbtc_shm_init failed with code %d", int(rc))
	}
	return nil
}

func PublishShmFrame(
	byteStart, byteEnd, elapsedCycles uint64,
	stateSimilarity float64,
	latentTruth float32,
	trustLevel, laneState, toolDispatchAllowed uint8,
	merkleTip [32]byte,
) error {
	rc := C.sqbtc_shm_publish(
		C.uint64_t(byteStart),
		C.uint64_t(byteEnd),
		C.uint64_t(elapsedCycles),
		C.double(stateSimilarity),
		C.float(latentTruth),
		C.uint8_t(trustLevel),
		C.uint8_t(laneState),
		C.uint8_t(toolDispatchAllowed),
		(*C.uint8_t)(unsafe.Pointer(&merkleTip[0])),
	)
	if rc != 0 {
		return fmt.Errorf("sqbtc_shm_publish failed with code %d", int(rc))
	}
	return nil
}

func CloseShmRing() {
	C.sqbtc_shm_close()
}

type TimingDilationCompensator struct {
	mu  sync.Mutex
	ptr *C.TimingDilationCompensator
}

func NewTimingDilationCompensator(nominalTickNS uint64) *TimingDilationCompensator {
	return &TimingDilationCompensator{
		ptr: C.sqbtc_compensator_new(C.uint64_t(nominalTickNS)),
	}
}

func (t *TimingDilationCompensator) CalibrateAndValidateGate(observedCycles uint32, elapsedNS uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ptr == nil {
		return false
	}
	return bool(C.sqbtc_compensator_calibrate_and_validate(
		t.ptr,
		C.uint32_t(observedCycles),
		C.uint64_t(elapsedNS),
	))
}

func (t *TimingDilationCompensator) AccumulatedDriftNS() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ptr == nil {
		return 0
	}
	return int64(C.sqbtc_compensator_accumulated_drift_ns(t.ptr))
}

func (t *TimingDilationCompensator) ResolveReplan(
	observedCycles uint32,
	elapsedNS uint64,
	stored, peer [16]float32,
	threshold float64,
	trustLevel uint8,
) (ReplanAction, float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ptr == nil {
		return ReplanQuarantineDrop, 0.0
	}
	var sim C.double
	act := C.sqbtc_resolve_replan(
		t.ptr,
		C.uint32_t(observedCycles),
		C.uint64_t(elapsedNS),
		(*C.float)(unsafe.Pointer(&stored[0])),
		(*C.float)(unsafe.Pointer(&peer[0])),
		C.double(threshold),
		C.uint8_t(trustLevel),
		&sim,
	)
	return ReplanAction(act), float64(sim)
}

func (t *TimingDilationCompensator) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ptr != nil {
		C.sqbtc_compensator_free(t.ptr)
		t.ptr = nil
	}
}
