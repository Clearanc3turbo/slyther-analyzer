// ============================================================================
// SQ-NET™ & SQBTC: Integration, HTTP Gateway, Replan, Tamper & Concurrency Tests
// Filename: go_controller/sqbtc_controller_test.go
// ============================================================================

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func uniformState(val float32) [16]float32 {
	var s [16]float32
	for i := range s {
		s[i] = val
	}
	return s
}

func orthogonalPair() ([16]float32, [16]float32) {
	var a, b [16]float32
	for i := 0; i < 8; i++ {
		a[i] = 1.0
		b[i+8] = 1.0
	}
	return a, b
}

func seedLedger(t *testing.T, count int) *AirGappedSQBTCController {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "sqbtc_wal.db")
	ctrl, err := NewAirGappedSQBTCController(dbPath)
	if err != nil {
		t.Fatalf("NewAirGappedSQBTCController failed: %v", err)
	}
	t.Cleanup(func() { ctrl.Close() })

	stored := uniformState(0.25)
	for i := 1; i <= count; i++ {
		frame := SQBTCFrame{
			TokenID:      uint64(4000 + i),
			TimingCycles: 1700,
			PayloadLen:   64,
			TrustLevel:   1,
		}
		if _, err := ctrl.RouteAndCommitFrame(frame, 17_000, stored, stored); err != nil {
			t.Fatalf("seed commit %d failed: %v", i, err)
		}
	}
	return ctrl
}

func TestRustFFITimingGateAndSwapTest(t *testing.T) {
	if !EvaluateTimingGate(1709) || EvaluateTimingGate(1710) {
		t.Fatalf("unexpected timing gate boundary behavior")
	}
	a := uniformState(0.25)
	if math.Abs(ComputeSwapFidelity(a, a)-1.0) > 1e-6 {
		t.Fatalf("identical states should yield fidelity 1.0")
	}
	x, y := orthogonalPair()
	if VerifySwapTest(x, y, 0.95) {
		t.Fatalf("orthogonal states should fail 0.95 threshold")
	}
}

func TestSolverReplanResolver_AllBranches(t *testing.T) {
	ctrl := seedLedger(t, 0)
	stored := uniformState(0.25)
	orthA, orthB := orthogonalPair()

	// 1. Nominal trusted frame -> REPLAN_ACCEPT_COMMIT + tools allowed
	resOK, err := ctrl.ResolveAndExecuteReplan(
		SQBTCFrame{TokenID: 9001, TimingCycles: 1700, PayloadLen: 64, TrustLevel: 1},
		17_000, stored, stored,
	)
	if err != nil || resOK.Action != "REPLAN_ACCEPT_COMMIT" || !resOK.Committed || !resOK.ToolDispatchAllowed {
		t.Fatalf("unexpected nominal replan result: %+v err=%v", resOK, err)
	}

	// 2. Untrusted frame -> REPLAN_ISOLATE_UNTRUSTED + tools blocked
	resIso, err := ctrl.ResolveAndExecuteReplan(
		SQBTCFrame{TokenID: 9002, TimingCycles: 1695, PayloadLen: 64, TrustLevel: 0},
		16_950, stored, stored,
	)
	if err != nil || resIso.Action != "REPLAN_ISOLATE_UNTRUSTED" || !resIso.Committed || resIso.ToolDispatchAllowed {
		t.Fatalf("unexpected untrusted replan result: %+v err=%v", resIso, err)
	}

	// 3. Moderate cycle overshoot (1750 <= 2136) -> REPLAN_THROTTLE_RESAMPLE (no commit)
	resThr, err := ctrl.ResolveAndExecuteReplan(
		SQBTCFrame{TokenID: 9003, TimingCycles: 1750, PayloadLen: 64, TrustLevel: 1},
		17_500, stored, stored,
	)
	if err == nil || resThr == nil || resThr.Action != "REPLAN_THROTTLE_RESAMPLE" || resThr.Committed {
		t.Fatalf("unexpected throttle replan result: %+v err=%v", resThr, err)
	}

	// 4. Orthogonal low-fidelity vector -> REPLAN_QUARANTINE_DROP (no commit)
	resQ, err := ctrl.ResolveAndExecuteReplan(
		SQBTCFrame{TokenID: 9004, TimingCycles: 1700, PayloadLen: 64, TrustLevel: 1},
		17_000, orthA, orthB,
	)
	if err == nil || resQ == nil || resQ.Action != "REPLAN_QUARANTINE_DROP" || resQ.Committed {
		t.Fatalf("unexpected quarantine replan result: %+v err=%v", resQ, err)
	}

	if verified, vErr := ctrl.VerifyMerkleChain(); vErr != nil || verified != 2 {
		t.Fatalf("VerifyMerkleChain() = (%d, %v), want (2, nil)", verified, vErr)
	}
}

func TestHTTPGateway_PK_Ingest_Replan_Verify(t *testing.T) {
	ctrl := seedLedger(t, 0)
	handler := ctrl.NewHTTPHandler()

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pk", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /pk status = %d, want 200", rec.Code)
	}

	body := `{"token_id":777,"timing_cycles":1700,"elapsed_ns":17000,"payload_len":64,"trust_level":1}`
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/replan", bytes.NewBufferString(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /replan status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var res ReplanResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode /replan failed: %v", err)
	}
	if res.Action != "REPLAN_ACCEPT_COMMIT" || res.Receipt == nil {
		t.Fatalf("unexpected /replan response: %+v", res)
	}

	tipBytes, err := hex.DecodeString(res.Receipt.MerkleTipHex)
	if err != nil || len(tipBytes) != 32 {
		t.Fatalf("invalid merkle_tip_hex: %s", res.Receipt.MerkleTipHex)
	}
	sigBytes, err := hex.DecodeString(res.Receipt.MLDSASignatureHex)
	if err != nil {
		t.Fatalf("invalid mldsa_signature_hex: %v", err)
	}
	var tip [32]byte
	copy(tip[:], tipBytes)
	ok, err := VerifyMerkleTip(tip, sigBytes)
	if err != nil || !ok {
		t.Fatalf("HTTP receipt ML-DSA-65 signature failed verification: ok=%v err=%v", ok, err)
	}

	// Throttled frame over /replan should return 409 Conflict with REPLAN_THROTTLE_RESAMPLE
	thrBody := `{"token_id":778,"timing_cycles":1760,"elapsed_ns":17600,"payload_len":64,"trust_level":1}`
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/replan", bytes.NewBufferString(thrBody)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("POST /replan throttle status = %d, want 409", rec.Code)
	}
}

func TestVerifyMerkleChain_DetectsTampering(t *testing.T) {
	cases := []struct {
		name           string
		tamperSQL      string
		wantErrContain string
	}{
		{"modified_token_id", `UPDATE sqbtc_traffic_ledger SET token_id = 999999 WHERE id = 2;`, "payload tamper detected at row id=2"},
		{"modified_traffic_class", `UPDATE sqbtc_traffic_ledger SET traffic_class = 'BYPASSED' WHERE id = 3;`, "payload tamper detected at row id=3"},
		{"modified_quantum_fidelity", `UPDATE sqbtc_traffic_ledger SET quantum_fidelity = 0.999999 WHERE id = 2;`, "payload tamper detected at row id=2"},
		{"modified_timestamp", `UPDATE sqbtc_traffic_ledger SET timestamp = timestamp + 0.001 WHERE id = 3;`, "payload tamper detected at row id=3"},
		{"deleted_middle_row", `DELETE FROM sqbtc_traffic_ledger WHERE id = 2;`, "merkle chain break at row id=3"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := seedLedger(t, 4)
			if _, err := ctrl.db.Exec(tc.tamperSQL); err != nil {
				t.Fatalf("failed to apply tamper SQL: %v", err)
			}
			_, err := ctrl.VerifyMerkleChain()
			if err == nil || !strings.Contains(err.Error(), tc.wantErrContain) {
				t.Fatalf("VerifyMerkleChain() err = %v, want substring %q", err, tc.wantErrContain)
			}
		})
	}
}

func TestConcurrentRouteAndCommitFrame_NoMerkleFork(t *testing.T) {
	ctrl := seedLedger(t, 0)
	stored := uniformState(0.25)

	const workers = 8
	const perWorker = 10
	var wg sync.WaitGroup
	errCh := make(chan error, workers*perWorker)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				frame := SQBTCFrame{
					TokenID:      uint64(workerID*1000 + i + 1),
					TimingCycles: 1700,
					PayloadLen:   64,
					TrustLevel:   1,
				}
				if _, err := ctrl.RouteAndCommitFrame(frame, 17_000, stored, stored); err != nil {
					errCh <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent commit failed: %v", err)
	}

	verified, err := ctrl.VerifyMerkleChain()
	if err != nil {
		t.Fatalf("Merkle chain forked under concurrent writes: %v", err)
	}
	if verified != workers*perWorker {
		t.Fatalf("verified rows = %d, want %d", verified, workers*perWorker)
	}
}
