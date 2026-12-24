// Command mockapi is the upstream API that the end-to-end tests monitor.
// Each service under /svc/{name} can be switched between modes through
// /control, so a test can break, degrade and repair targets on demand:
//
//	ok        200 with {"status":"ok","items":[...]}
//	error     500 (an L3 contract failure)
//	bad_data  200 with an empty status (an L4 data failure)
//
//	PUT /control/{name}?mode=error   one service
//	PUT /control?mode=error          every service (clears per-service modes)
//	GET /control                     current modes, as JSON
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
)

var modes = map[string]bool{"ok": true, "error": true, "bad_data": true}

type state struct {
	mu       sync.Mutex
	fallback string
	services map[string]string
}

func (s *state) mode(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m, ok := s.services[name]; ok {
		return m
	}
	return s.fallback
}

func main() {
	st := &state{fallback: "ok", services: map[string]string{}}
	http.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	http.HandleFunc("GET /svc/{name}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch st.mode(r.PathValue("name")) {
		case "error":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"upstream failure"}`))
		case "bad_data":
			_, _ = w.Write([]byte(`{"status":"","items":[]}`))
		default:
			_, _ = w.Write([]byte(`{"status":"ok","items":[{"id":1},{"id":2}]}`))
		}
	})
	control := func(w http.ResponseWriter, r *http.Request) {
		mode := r.URL.Query().Get("mode")
		if !modes[mode] {
			http.Error(w, "mode must be ok, error or bad_data", http.StatusBadRequest)
			return
		}
		st.mu.Lock()
		if name := strings.TrimSpace(r.PathValue("name")); name != "" {
			st.services[name] = mode
		} else {
			st.fallback, st.services = mode, map[string]string{}
		}
		st.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}
	http.HandleFunc("PUT /control", control)
	http.HandleFunc("PUT /control/{name}", control)
	http.HandleFunc("GET /control", func(w http.ResponseWriter, _ *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"default": st.fallback, "services": st.services})
	})
	log.Println("mockapi listening on :80")
	log.Fatal(http.ListenAndServe(":80", nil))
}
