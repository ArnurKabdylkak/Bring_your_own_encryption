// Package api exposes the BYOE service over plain HTTP/JSON. The
// endpoints intentionally mirror the abstract operations described in
// the BYOE paper one-for-one so the practical implementation is easy
// to map back to the formal model:
//
//   POST /v1/encrypt   — request envelope encryption of a plaintext
//   POST /v1/decrypt   — recover plaintext given the envelope
//   GET  /healthz      — liveness
//   GET  /readyz       — readiness (probes the upstream KMS)
package api

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"byoe-service/internal/core"
	"byoe-service/internal/domain"
)

type Server struct {
	svc *core.BYOEService
	mux *http.ServeMux
}

func NewServer(svc *core.BYOEService) *Server {
	s := &Server{svc: svc, mux: http.NewServeMux()}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler { return logMiddleware(s.mux) }

func (s *Server) routes() {
	s.mux.HandleFunc("/v1/encrypt", s.handleEncrypt)
	s.mux.HandleFunc("/v1/decrypt", s.handleDecrypt)
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/readyz", s.handleReadyz)
}

func (s *Server) handleEncrypt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req domain.EncryptRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.svc.Encrypt(r.Context(), &req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDecrypt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req domain.DecryptRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.svc.Decrypt(r.Context(), &req)
	if err != nil {
		// Authentication failures and bad ciphertext are reported as
		// 400 — they reflect a malformed or tampered envelope rather
		// than a server fault.
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if err := s.svc.Health(r.Context()); err != nil {
		http.Error(w, "kms unavailable: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ready"))
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// logMiddleware emits a one-line audit record per request. For the
// article's practical part this doubles as our audit log — a real
// production deployment would forward these to a tamper-evident store.
func logMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		next.ServeHTTP(rec, r)
		log.Printf("audit method=%s path=%s status=%d dur=%s remote=%s",
			r.Method, r.URL.Path, rec.status, time.Since(start), r.RemoteAddr)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}
