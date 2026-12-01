package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestGuard(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	h := guard(ok, []string{"db1.example.com", ""})
	self, _ := os.Hostname()
	for _, c := range []struct {
		method, host, hdr string
		code              int
	}{
		{"GET", "localhost:8080", "", 200},
		{"GET", "127.0.0.1:8080", "", 200},
		{"GET", "[::1]:8080", "", 200},
		{"GET", "10.0.2.15", "", 200},
		{"GET", "app.localhost:8080", "", 200},
		{"GET", self + ":8080", "", 200},
		{"GET", "DB1.example.com.:8080", "", 200}, // -allow-host, any case, trailing dot
		{"GET", "evil.example:8080", "", 403},     // DNS rebinding
		{"GET", "", "", 403},
		{"POST", "localhost:8080", "", 403}, // cross-site form
		{"POST", "localhost:8080", "1", 200},
		{"POST", "evil.example:8080", "1", 403},
		{"HEAD", "localhost:8080", "", 200},
	} {
		r := httptest.NewRequest(c.method, "/tracer?on=0", nil)
		r.Host = c.host
		if c.hdr != "" {
			r.Header.Set("X-MHP", c.hdr)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.code {
			t.Errorf("%s Host %q X-MHP %q: %d, want %d (%s)", c.method, c.host, c.hdr, w.Code, c.code, strings.TrimSpace(w.Body.String()))
		}
	}
}

func TestRedactArgs(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/sbin/mysqld --basedir=/usr --password=s3cret --port=3306":   "/usr/sbin/mysqld --basedir=/usr --password=*** --port=3306",
		"mysqld --key-buffer-size=8M --keyring-file-data=/var/lib/kr -p 3": "mysqld --key-buffer-size=8M --keyring-file-data=/var/lib/kr -p 3",
		"mongod --tlsCertificateKeyFilePassword hunter2 --port 27017":       "mongod --tlsCertificateKeyFilePassword *** --port 27017",
		"mongod --setParameter ldapQueryPassword=x --setParameter a=1":      "mongod --setParameter ldapQueryPassword=*** --setParameter a=1",
		"mongos --vault-token --bind_ip_all":                                "mongos --vault-token --bind_ip_all", // flag without value
		"app --uri mongodb://admin:pa:ss@h1:27017,h2/?authSource=admin":     "app --uri mongodb://admin:***@h1:27017,h2/?authSource=admin",
		"app --uri=mysql://root@h/db --API_KEY=abc --client-secret xyz":     "app --uri=mysql://root@h/db --API_KEY=*** --client-secret ***",
	} {
		if got := strings.Join(redactArgs(strings.Fields(in)), " "); got != want {
			t.Errorf("%s\n got  %s\n want %s", in, got, want)
		}
	}
}
