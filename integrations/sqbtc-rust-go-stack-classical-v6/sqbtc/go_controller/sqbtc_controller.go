// ============================================================================
// SQ-NET™ & SQBTC: Air-Gapped Ingress & Traffic Controller (Classical Rust FFI)
// Filename: go_controller/sqbtc_controller.go
// ============================================================================

package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"math"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

const genesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"

type SQBTCFrame struct {
	TokenID      uint64    `json:"token_id"`
	TimingCycles uint32    `json:"timing_cycles"`
	PayloadLen   uint32    `json:"payload_len"`
	TrustLevel   uint8     `json:"trust_level"`
	RawData      [256]byte `json:"-"`
}

type CommitReceipt struct {
	TokenID             uint64   `json:"token_id"`
	Similarity          float64  `json:"similarity"`
	CurrHash            string   `json:"curr_hash"`
	MerkleTipHex        string   `json:"merkle_tip_hex"`
	MLDSASignatureHex   string   `json:"mldsa_signature_hex"`
	ToolDispatchAllowed bool     `json:"tool_dispatch_allowed"`
	MerkleTipBytes      [32]byte `json:"-"`
}

type ReplanResult struct {
	Action              string         `json:"action"`
	Committed           bool           `json:"committed"`
	Similarity          float64        `json:"similarity"`
	DriftNS             int64          `json:"drift_ns"`
	ToolDispatchAllowed bool           `json:"tool_dispatch_allowed"`
	Receipt             *CommitReceipt `json:"receipt,omitempty"`
	Reason              string         `json:"reason,omitempty"`
}

type AirGappedSQBTCController struct {
	mu            sync.Mutex
	db            *sql.DB
	compensator   *TimingDilationCompensator
	lastHash      string
	similarityReq float64
	shmEnabled    bool
}

func canonicalFloatBits(v float64) uint64 {
	if v == 0 {
		v = 0
	}
	return math.Float64bits(v)
}

func computeEntryHash(
	tokenID uint64,
	trafficClass string,
	similarity float64,
	timestamp float64,
	prevHash string,
) string {
	rawPayload := fmt.Sprintf(
		"%d|%s|%016x|%016x|%s",
		tokenID,
		trafficClass,
		canonicalFloatBits(similarity),
		canonicalFloatBits(timestamp),
		prevHash,
	)
	hashBytes := sha256.Sum256([]byte(rawPayload))
	return hex.EncodeToString(hashBytes[:])
}

func NewAirGappedSQBTCController(dbPath string) (*AirGappedSQBTCController, error) {
	dsn := dbPath + "?_journal_mode=WAL&_sync=NORMAL&_mmap_size=268435456&_busy_timeout=5000"
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open SQBTC SQLite WAL ledger: %w", err)
	}

	schema := `
	CREATE TABLE IF NOT EXISTS sqbtc_traffic_ledger (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		token_id INTEGER NOT NULL,
		traffic_class TEXT NOT NULL,
		state_similarity REAL NOT NULL,
		timestamp REAL NOT NULL,
		prev_hash TEXT NOT NULL,
		curr_hash TEXT NOT NULL
	);`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to create SQBTC schema: %w", err)
	}

	ctrl := &AirGappedSQBTCController{
		db:            db,
		compensator:   NewTimingDilationCompensator(10),
		similarityReq: 0.95,
	}
	ctrl.lastHash = ctrl.fetchLastHash()
	return ctrl, nil
}

func (c *AirGappedSQBTCController) EnableShmPublish() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := InitShmRing(); err != nil {
		return err
	}
	c.shmEnabled = true
	return nil
}

func (c *AirGappedSQBTCController) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.shmEnabled {
		CloseShmRing()
		c.shmEnabled = false
	}
	if c.compensator != nil {
		c.compensator.Close()
	}
	if c.db != nil {
		return c.db.Close()
	}
	return nil
}

func (c *AirGappedSQBTCController) fetchLastHash() string {
	var currHash string
	err := c.db.QueryRow("SELECT curr_hash FROM sqbtc_traffic_ledger ORDER BY id DESC LIMIT 1;").Scan(&currHash)
	if err != nil {
		return genesisPrevHash
	}
	return currHash
}

func (c *AirGappedSQBTCController) RouteAndCommitFrame(
	frame SQBTCFrame,
	measuredElapsedNS uint64,
	storedState [16]float32,
	liveState [16]float32,
) (*CommitReceipt, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.compensator.CalibrateAndValidateGate(frame.TimingCycles, measuredElapsedNS) {
		return nil, fmt.Errorf(
			"dropped: timing gate or dilation ceiling breached (cycles=%d, drift_ns=%d)",
			frame.TimingCycles,
			c.compensator.AccumulatedDriftNS(),
		)
	}

	similarity := ComputeStateSimilarity(storedState, liveState)
	if similarity < c.similarityReq {
		return nil, fmt.Errorf("dropped: Rust similarity %.4f below %.2f threshold", similarity, c.similarityReq)
	}

	timestamp := float64(time.Now().UnixNano()) / 1e9
	trafficClass := "SQBTC_AIRGAPPED_ROUTED"
	if frame.TrustLevel == 0 {
		trafficClass = "SQBTC_UNTRUSTED_ISOLATED"
	}
	currHash := computeEntryHash(frame.TokenID, trafficClass, similarity, timestamp, c.lastHash)

	tx, err := c.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	query := `INSERT INTO sqbtc_traffic_ledger (token_id, traffic_class, state_similarity, timestamp, prev_hash, curr_hash) VALUES (?, ?, ?, ?, ?, ?);`
	if _, err := tx.Exec(query, int64(frame.TokenID), trafficClass, similarity, timestamp, c.lastHash, currHash); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	c.lastHash = currHash

	var tip [32]byte
	if decoded, err := hex.DecodeString(currHash); err == nil && len(decoded) == 32 {
		copy(tip[:], decoded)
	}

	sig, err := AttestMerkleTip(tip)
	if err != nil {
		return nil, fmt.Errorf("committed to WAL but ML-DSA-65 attestation failed: %w", err)
	}

	toolDispatch := uint8(0)
	if frame.TrustLevel == 1 {
		toolDispatch = 1
	}

	if c.shmEnabled {
		if err := PublishShmFrame(
			0,
			uint64(frame.PayloadLen),
			uint64(frame.TimingCycles),
			similarity,
			1.0,
			frame.TrustLevel,
			1,
			toolDispatch,
			tip,
		); err != nil {
			return nil, fmt.Errorf("committed to WAL but shm publish failed: %w", err)
		}
	}

	return &CommitReceipt{
		TokenID:             frame.TokenID,
		Similarity:          similarity,
		CurrHash:            currHash,
		MerkleTipHex:        currHash,
		MLDSASignatureHex:   hex.EncodeToString(sig),
		ToolDispatchAllowed: toolDispatch == 1,
		MerkleTipBytes:      tip,
	}, nil
}

func (c *AirGappedSQBTCController) ResolveAndExecuteReplan(
	frame SQBTCFrame,
	measuredElapsedNS uint64,
	storedState [16]float32,
	liveState [16]float32,
) (*ReplanResult, error) {
	action, similarity := c.compensator.ResolveReplan(
		frame.TimingCycles,
		measuredElapsedNS,
		storedState,
		liveState,
		c.similarityReq,
		frame.TrustLevel,
	)
	driftNS := c.compensator.AccumulatedDriftNS()

	switch action {
	case ReplanAcceptCommit, ReplanIsolateUntrusted:
		receipt, err := c.RouteAndCommitFrame(frame, measuredElapsedNS, storedState, liveState)
		if err != nil {
			return nil, err
		}
		return &ReplanResult{
			Action:              action.String(),
			Committed:           true,
			Similarity:          receipt.Similarity,
			DriftNS:             driftNS,
			ToolDispatchAllowed: receipt.ToolDispatchAllowed,
			Receipt:             receipt,
		}, nil

	case ReplanThrottleResample:
		return &ReplanResult{
			Action:              action.String(),
			Committed:           false,
			Similarity:          similarity,
			DriftNS:             driftNS,
			ToolDispatchAllowed: false,
			Reason:              "timing cycles exceeded 1709 within resample band; reschedule ingress window",
		}, fmt.Errorf("%s: cycles=%d drift_ns=%d", action.String(), frame.TimingCycles, driftNS)

	default:
		return &ReplanResult{
			Action:              ReplanQuarantineDrop.String(),
			Committed:           false,
			Similarity:          similarity,
			DriftNS:             driftNS,
			ToolDispatchAllowed: false,
			Reason:              "state similarity or timing dilation ceiling breached; frame quarantined",
		}, fmt.Errorf("%s: similarity=%.4f drift_ns=%d", action.String(), similarity, driftNS)
	}
}

func (c *AirGappedSQBTCController) VerifyMerkleChain() (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	rows, err := c.db.Query(`
		SELECT id, token_id, traffic_class, state_similarity, timestamp, prev_hash, curr_hash
		FROM sqbtc_traffic_ledger
		ORDER BY id ASC;
	`)
	if err != nil {
		return 0, fmt.Errorf("failed to query sqbtc_traffic_ledger: %w", err)
	}
	defer rows.Close()

	expectedPrev := genesisPrevHash
	verifiedCount := 0

	for rows.Next() {
		var (
			id           int64
			tokenIDRaw   int64
			trafficClass string
			similarity   float64
			timestamp    float64
			prevHash     string
			currHash     string
		)
		if err := rows.Scan(&id, &tokenIDRaw, &trafficClass, &similarity, &timestamp, &prevHash, &currHash); err != nil {
			return verifiedCount, fmt.Errorf("failed to scan ledger row: %w", err)
		}

		if !strings.EqualFold(prevHash, expectedPrev) {
			return verifiedCount, fmt.Errorf(
				"merkle chain break at row id=%d: prev_hash=%s, expected=%s",
				id, prevHash, expectedPrev,
			)
		}

		expectedCurr := computeEntryHash(uint64(tokenIDRaw), trafficClass, similarity, timestamp, prevHash)
		if !strings.EqualFold(currHash, expectedCurr) {
			return verifiedCount, fmt.Errorf(
				"payload tamper detected at row id=%d: curr_hash=%s, expected=%s",
				id, currHash, expectedCurr,
			)
		}

		expectedPrev = currHash
		verifiedCount++
	}

	if err := rows.Err(); err != nil {
		return verifiedCount, fmt.Errorf("ledger iteration error: %w", err)
	}

	return verifiedCount, nil
}

func main() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	dbPath := os.Getenv("SQBTC_WAL_PATH")
	if dbPath == "" {
		dbPath = "sqbtc_wal.db"
	}
	listenAddr := os.Getenv("SQBTC_LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8080"
	}

	controller, err := NewAirGappedSQBTCController(dbPath)
	if err != nil {
		log.Fatalf("[FATAL] %v", err)
	}
	defer controller.Close()

	if err := controller.EnableShmPublish(); err != nil {
		log.Printf("[WARN] /dev/shm ring unavailable (%v); continuing with WAL only", err)
	}

	pk, err := ExportMLDSAPublicKey()
	if err != nil {
		log.Fatalf("[FATAL] ML-DSA-65 public key export failed: %v", err)
	}
	log.Printf("[SQBTC] Persistent ML-DSA-65 verifying key ready (%d bytes).", len(pk))
	log.Printf("[SQBTC] HTTP gateway listening on http://%s (/replan)", listenAddr)

	srv := StartSQBTCGateway(listenAddr, controller)
	defer srv.Close()
	select {}
}
