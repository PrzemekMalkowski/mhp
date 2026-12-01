package nethttp

import (
	"net/http/httptest"
	"testing"

	"github.com/PrzemekMalkowski/mhp/internal/minihttp"
)

func TestHeaders(t *testing.T) {
	for _, tc := range []struct {
		name string
		h    minihttp.HandlerFunc
		code int
		typ  string
		body string
	}{
		{"empty body keeps headers", func(w minihttp.ResponseWriter, r *minihttp.Request) {
			w.Header().Set("content-type", "text/plain")
			w.Header().Set("Content-Disposition", `attachment; filename="x.folded"`)
		}, 200, "text/plain", ""},
		{"status and body", func(w minihttp.ResponseWriter, r *minihttp.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(201)
			w.Write([]byte(`{"q":"` + r.URL.Query().Get("q") + `"}`))
		}, 201, "application/json", `{"q":"a b"}`},
		{"untyped body is sniffed by net/http", func(w minihttp.ResponseWriter, r *minihttp.Request) {
			w.Write([]byte("<html><body>x</body></html>"))
		}, 200, "text/html; charset=utf-8", "<html><body>x</body></html>"},
		{"error", func(w minihttp.ResponseWriter, r *minihttp.Request) { minihttp.Error(w, "no", minihttp.StatusNotFound) },
			404, "text/plain; charset=utf-8", "no\n"},
	} {
		rec := httptest.NewRecorder()
		Handler(tc.h).ServeHTTP(rec, httptest.NewRequest("GET", "/x?q=a+b", nil))
		if rec.Code != tc.code || rec.Header().Get("Content-Type") != tc.typ || rec.Body.String() != tc.body {
			t.Errorf("%s: %d %q %q", tc.name, rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
		}
		if tc.name == "empty body keeps headers" && rec.Header().Get("Content-Disposition") == "" {
			t.Errorf("%s: Content-Disposition lost", tc.name)
		}
	}
}
