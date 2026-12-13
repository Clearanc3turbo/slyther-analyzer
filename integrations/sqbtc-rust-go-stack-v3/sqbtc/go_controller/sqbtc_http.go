// ============================================================================
// SQ-NET™ & SQBTC: Concurrent HTTP Gateway (/health, /pk, /ingest, /replan, /verify)
// Filename: go_controller/sqbtc_http.go
// ============================================================================

package main

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
)

type IngestRequest struct {
	TokenID      uint64       `json:"token_id"`
	TimingCycles uint32       `json:"timing_cycles"`
	ElapsedNS    uint64       `json:"elapsed_ns"`
	PayloadLen   uint32       `json:"payload_len"`
	TrustLevel   uint8        `json:"trust_level"`
	StoredState  *[16]float32 `json:"stored_state,omitempty"`
	LiveState    *[16]float32 `json:"live_state,omitempty"`
}

func defaultUnitState() [16]float32 {
	var s [16]float32
	for i := range s {
		s[i] = 0.25
	}
	return s
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (c *AirGappedSQBTCController) decodeIngestPayload(r *http.Request) (SQBTCFrame, uint64, [16]float32, [16]float32, error) {
	var req IngestRequest
	if err := json.NewDecoder(http.MaxBytesReader(wOrNil(r), r.Body, 1<<20)).Decode(&req); err != nil {
		return SQBTCFrame{}, 0, [16]float32{}, [16]float32{}, err
	}

	stored := defaultUnitState()
	live := defaultUnitState()
	if req.StoredState != nil {
		stored = *req.StoredState
	}
	if req.LiveState != nil {
		live = *req.LiveState
	}
	elapsedNS := req.ElapsedNS
	if elapsedNS == 0 {
		elapsedNS = uint64(req.TimingCycles) * 10
	}

	frame := SQBTCFrame{
		TokenID:      req.TokenID,
		TimingCycles: req.TimingCycles,
		PayloadLen:   req.PayloadLen,
		TrustLevel:   req.TrustLevel,
	}
	return frame, elapsedNS, stored, live, nil
}

func wOrNil(r *http.Request) http.ResponseWriter {
	return nil
}

func (c *AirGappedSQBTCController) NewHTTPHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":      "ok",
			"shm_enabled": c.shmEnabled,
		})
	})

	mux.HandleFunc("GET /pk", func(w http.ResponseWriter, r *http.Request) {
		pk, err := ExportMLDSAPublicKey()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"algorithm":      "ML-DSA-65",
			"length_bytes":   len(pk),
			"public_key_hex": hex.EncodeToString(pk),
		})
	})

	mux.HandleFunc("POST /ingest", func(w http.ResponseWriter, r *http.Request) {
		var req IngestRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}

		stored := defaultUnitState()
		live := defaultUnitState()
		if req.StoredState != nil {
			stored = *req.StoredState
		}
		if req.LiveState != nil {
			live = *req.LiveState
		}
		elapsedNS := req.ElapsedNS
		if elapsedNS == 0 {
			elapsedNS = uint64(req.TimingCycles) * 10
		}

		frame := SQBTCFrame{
			TokenID:      req.TokenID,
			TimingCycles: req.TimingCycles,
			PayloadLen:   req.PayloadLen,
			TrustLevel:   req.TrustLevel,
		}

		receipt, err := c.RouteAndCommitFrame(frame, elapsedNS, stored, live)
		if err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, receipt)
	})

	mux.HandleFunc("POST /replan", func(w http.ResponseWriter, r *http.Request) {
		var req IngestRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}

		stored := defaultUnitState()
		live := defaultUnitState()
		if req.StoredState != nil {
			stored = *req.StoredState
		}
		if req.LiveState != nil {
			live = *req.LiveState
		}
		elapsedNS := req.ElapsedNS
		if elapsedNS == 0 {
			elapsedNS = uint64(req.TimingCycles) * 10
		}

		frame := SQBTCFrame{
			TokenID:      req.TokenID,
			TimingCycles: req.TimingCycles,
			PayloadLen:   req.PayloadLen,
			TrustLevel:   req.TrustLevel,
		}

		res, err := c.ResolveAndExecuteReplan(frame, elapsedNS, stored, live)
		if err != nil {
			status := http.StatusConflict
			if res == nil {
				status = http.StatusInternalServerError
				res = &ReplanResult{
					Action:    ReplanQuarantineDrop.String(),
					Committed: false,
					Reason:    err.Error(),
				}
			}
			writeJSON(w, status, res)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("GET /verify", func(w http.ResponseWriter, r *http.Request) {
		count, err := c.VerifyMerkleChain()
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{
				"valid":         false,
				"verified_rows": count,
				"error":         err.Error(),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"valid":         true,
			"verified_rows": count,
		})
	})

	return mux
}
