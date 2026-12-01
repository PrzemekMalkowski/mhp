// Package nethttp serves a minihttp.Handler through net/http (the live server).
package nethttp

import (
	"net/http"

	"github.com/PrzemekMalkowski/mhp/internal/minihttp"
)

func Handler(h minihttp.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mw := &writer{w: w, h: minihttp.Header{}}
		h.ServeHTTP(mw, minihttp.FromURL(r.Context(), r.Method, r.URL))
		mw.start() // a response with headers and no body keeps them
	})
}

// writer hands the headers to net/http when the response starts, so net/http still sets what it sets itself
// (Content-Length, a sniffed Content-Type, Date).
type writer struct {
	w       http.ResponseWriter
	h       minihttp.Header
	started bool
}

func (w *writer) Header() minihttp.Header { return w.h }

func (w *writer) start() {
	if w.started {
		return
	}
	w.started = true
	for k, v := range w.h {
		w.w.Header()[http.CanonicalHeaderKey(k)] = v
	}
}

func (w *writer) WriteHeader(code int) { w.start(); w.w.WriteHeader(code) }

func (w *writer) Write(b []byte) (int, error) { w.start(); return w.w.Write(b) }

func (w *writer) Flush() {
	w.start()
	if f, ok := w.w.(http.Flusher); ok {
		f.Flush()
	}
}
