// ============================================================================
// SQ-NET™ & SQBTC: Air-Gapped HTTP Gateway & Replan / Signing Endpoints
// Filename: go_controller/sqbtc_http.go
// ============================================================================

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"
)

type ReplanRequest struct {
	Frame             SQBTCFrame   `json:"frame"`
	MeasuredElapsedNS uint64       `json:"measured_elapsed_ns"`
	StoredState       [16]float32  `json:"stored_state"`
	LiveState         [16]float32  `json:"live_state"`
	WalletAddress     string       `json:"wallet_address,omitempty"`
}

type SignedReplanResponse struct {
	*ReplanResult
	MerkleTipHex  string `json:"merkle_tip_hex,omitempty"`
	MLDSAPubHex   string `json:"mldsa_pub_hex,omitempty"`
	MLDSASigHex   string `json:"mldsa_sig_hex,omitempty"`
	MLDSASigValid bool   `json:"mldsa_sig_valid,omitempty"`
	WalletAddress string `json:"wallet_address,omitempty"`
}

type SQBTCGateway struct {
	mu         sync.Mutex
	controller *AirGappedSQBTCController
}

func NewSQBTCGateway(ctrl *AirGappedSQBTCController) *SQBTCGateway {
	return &SQBTCGateway{controller: ctrl}
}

func (g *SQBTCGateway) handleReplan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req ReplanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON payload"})
		return
	}

	g.mu.Lock()
	res, err := g.controller.ResolveAndExecuteReplan(
		req.Frame,
		req.MeasuredElapsedNS,
		req.StoredState,
		req.LiveState,
	)
	g.mu.Unlock()

	if res == nil {
		w.WriteHeader(http.StatusInternalServerError)
		msg := "replan error"
		if err != nil {
			msg = err.Error()
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
		return
	}

	out := &SignedReplanResponse{
		ReplanResult:  res,
		WalletAddress: req.WalletAddress,
	}

	if res.Committed && res.Receipt != nil {
		var tipArr [32]byte
		tipBytes, decErr := hex.DecodeString(res.Receipt.CurrHash)
		pkBytes, pkErr := ExportMLDSAPublicKey()
		if decErr == nil && len(tipBytes) == 32 && pkErr == nil {
			copy(tipArr[:], tipBytes)
			pkDigest := sha256.Sum256(pkBytes)
			out.MerkleTipHex = res.Receipt.CurrHash
			out.MLDSAPubHex = hex.EncodeToString(pkDigest[:])
			if sigBytes, sigErr := AttestMerkleTip(tipArr); sigErr == nil {
				out.MLDSASigHex = hex.EncodeToString(sigBytes)
				if valid, vErr := VerifyMerkleTip(tipArr, sigBytes); vErr == nil {
					out.MLDSASigValid = valid
				}
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	if res.Committed {
		w.WriteHeader(http.StatusOK)
	} else {
		w.WriteHeader(http.StatusConflict)
	}
	_ = json.NewEncoder(w).Encode(out)
}

func StartSQBTCGateway(addr string, ctrl *AirGappedSQBTCController) *http.Server {
	gw := NewSQBTCGateway(ctrl)
	mux := http.NewServeMux()
	mux.HandleFunc("/replan", gw.handleReplan)

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "[SQBTC-HTTP] server error: %v
", err)
		}
	}()
	return srv
}
