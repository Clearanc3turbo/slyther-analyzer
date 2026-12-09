// ============================================================================
// SQ-NET™ & SQBTC: FFI, ML-DSA-65 & SQLite WAL Throughput Benchmarks
// Filename: go_controller/sqbtc_bench_test.go
// ============================================================================

package main

import (
	"path/filepath"
	"testing"
)

func BenchmarkRustFFIStateSimilarity(b *testing.B) {
	stored := uniformState(0.25)
	live := uniformState(0.25)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ComputeStateSimilarity(stored, live) < 0.95 {
			b.Fatal("unexpected low similarity")
		}
	}
}

func BenchmarkRustFFICompensator(b *testing.B) {
	comp := NewTimingDilationCompensator(10)
	defer comp.Close()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !comp.CalibrateAndValidateGate(1700, 17_000) {
			b.Fatal("unexpected timing gate rejection")
		}
	}
}

func BenchmarkRustFFIResolveReplan(b *testing.B) {
	comp := NewTimingDilationCompensator(10)
	defer comp.Close()
	stored := uniformState(0.25)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		act, _ := comp.ResolveReplan(1700, 17_000, stored, stored, 0.95, 1)
		if act != ReplanAcceptCommit {
			b.Fatalf("unexpected action: %v", act)
		}
	}
}

func BenchmarkMLDSA65AttestTip(b *testing.B) {
	if _, err := ExportMLDSAPublicKey(); err != nil {
		b.Fatal(err)
	}
	var tip [32]byte
	tip[0] = 0x42
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := AttestMerkleTip(tip); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEndToEndRouteAndCommitWAL(b *testing.B) {
	dbPath := filepath.Join(b.TempDir(), "sqbtc_bench.db")
	ctrl, err := NewAirGappedSQBTCController(dbPath)
	if err != nil {
		b.Fatal(err)
	}
	defer ctrl.Close()

	stored := uniformState(0.25)
	live := uniformState(0.25)
	if _, err := ExportMLDSAPublicKey(); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		frame := SQBTCFrame{
			TokenID:      uint64(i + 1),
			TimingCycles: 1700,
			PayloadLen:   64,
			TrustLevel:   1,
		}
		if _, err := ctrl.RouteAndCommitFrame(frame, 17_000, stored, live); err != nil {
			b.Fatal(err)
		}
	}
}
