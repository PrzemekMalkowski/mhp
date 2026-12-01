// Package minihttp is the part of net/http that internal/web's handlers use, without net/http itself: the offline
// copy runs those handlers compiled to WebAssembly, where net/http (and through it crypto/tls) would add ~0.7 MB
// to every page for nothing it needs. The live server serves the same handlers through net/http (package
// minihttp/nethttp); the offline copy calls them directly (Recorder).
package minihttp

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"mime"
	"net/url"
	"path"
	"strings"
)

const (
	MethodGet        = "GET"
	MethodPost       = "POST"
	StatusOK         = 200
	StatusBadRequest = 400
	StatusNotFound   = 404
)

// Header keys are kept canonical (Content-Type), like net/http's.
type Header map[string][]string

func (h Header) Set(k, v string) { h[canonical(k)] = []string{v} }
func (h Header) Add(k, v string) { k = canonical(k); h[k] = append(h[k], v) }
func (h Header) Get(k string) string {
	if v := h[canonical(k)]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func canonical(k string) string {
	b := []byte(strings.ToLower(k))
	up := true
	for i, c := range b {
		if up && c >= 'a' && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
		up = c == '-'
	}
	return string(b)
}

type ResponseWriter interface {
	Header() Header
	Write([]byte) (int, error)
	WriteHeader(code int)
}

// Flusher is implemented by writers that can send what was written so far (the live server's /events).
type Flusher interface{ Flush() }

type Request struct {
	Method string
	URL    *url.URL
	ctx    context.Context
}

func (r *Request) Context() context.Context { return r.ctx }

// NewRequest makes a request for target (a path with an optional query).
func NewRequest(ctx context.Context, method, target string) *Request {
	u, err := url.ParseRequestURI(target)
	if err != nil {
		u = &url.URL{Path: target}
	}
	return &Request{Method: method, URL: u, ctx: ctx}
}

// FromURL makes a request from an already parsed URL (minihttp/nethttp).
func FromURL(ctx context.Context, method string, u *url.URL) *Request {
	return &Request{Method: method, URL: u, ctx: ctx}
}

type Handler interface {
	ServeHTTP(ResponseWriter, *Request)
}

type HandlerFunc func(ResponseWriter, *Request)

func (f HandlerFunc) ServeHTTP(w ResponseWriter, r *Request) { f(w, r) }

// ServeMux routes exact paths; "/" takes everything else (the only patterns mhp registers).
type ServeMux struct{ m map[string]Handler }

func NewServeMux() *ServeMux                   { return &ServeMux{m: map[string]Handler{}} }
func (m *ServeMux) Handle(p string, h Handler) { m.m[p] = h }
func (m *ServeMux) HandleFunc(p string, f func(ResponseWriter, *Request)) {
	m.m[p] = HandlerFunc(f)
}
func (m *ServeMux) ServeHTTP(w ResponseWriter, r *Request) {
	if h, ok := m.m[r.URL.Path]; ok {
		h.ServeHTTP(w, r)
	} else if h, ok := m.m["/"]; ok {
		h.ServeHTTP(w, r)
	} else {
		Error(w, "404 page not found", StatusNotFound)
	}
}

// Error replies with a plain-text error, like net/http's.
func Error(w ResponseWriter, msg string, code int) {
	h := w.Header()
	delete(h, "Content-Length")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	fmt.Fprintln(w, msg)
}

// FileServer serves the files of fsys by path, typed by their extension.
func FileServer(fsys fs.FS) Handler {
	return HandlerFunc(func(w ResponseWriter, r *Request) {
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			Error(w, "404 page not found", StatusNotFound)
			return
		}
		if t := mime.TypeByExtension(path.Ext(name)); t != "" {
			w.Header().Set("Content-Type", t)
		}
		w.Write(b)
	})
}

// Recorder keeps a response in memory (the offline copy's requests).
type Recorder struct {
	Code    int
	Body    bytes.Buffer
	header  Header
	written bool
}

func NewRecorder() *Recorder { return &Recorder{Code: StatusOK, header: Header{}} }

func (r *Recorder) Header() Header { return r.header }

func (r *Recorder) WriteHeader(code int) {
	if !r.written {
		r.Code, r.written = code, true
	}
}

// Write gives a response without a type a plain-text one (every mhp handler sets its own; net/http would sniff).
func (r *Recorder) Write(b []byte) (int, error) {
	if !r.written {
		r.WriteHeader(StatusOK)
	}
	if r.Body.Len() == 0 && r.header.Get("Content-Type") == "" {
		r.header.Set("Content-Type", "text/plain; charset=utf-8")
	}
	return r.Body.Write(b)
}
