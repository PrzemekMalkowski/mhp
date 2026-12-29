package main

import (
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
)

// guard keeps other web sites out of the UI, which has no login:
//   - DNS rebinding: a page on evil.example whose name is made to resolve to this host (or to 127.0.0.1 through an
//     operator's browser) sends Host: evil.example. Only IP literals, localhost, this machine's own names and the
//     names given with -allow-host are served.
//   - Cross-site requests: a form on another site can POST here without the browser asking first, but it cannot add
//     a custom header (that needs a CORS preflight, which mhp never answers). The UI sends X-MHP on its POSTs, and a
//     POST without it is refused.
//   - Framing (a page that shows the UI in a frame and steers clicks onto it), and browsers guessing content types.
func guard(h http.Handler, extra []string) http.Handler {
	names := map[string]bool{"localhost": true}
	if host, err := os.Hostname(); err == nil {
		host = strings.ToLower(host)
		names[host] = true
		names[strings.SplitN(host, ".", 2)[0]] = true
	}
	for _, n := range extra {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" {
			names[n] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !hostAllowed(r.Host, names) {
			http.Error(w, "mhp: unknown host name "+r.Host+" (DNS rebinding guard); add it with -allow-host", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-MHP") == "" {
			http.Error(w, "mhp: "+r.Method+" needs the X-MHP header (cross-site request guard)", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func hostAllowed(hostport string, names map[string]bool) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil || strings.HasSuffix(host, ".localhost") {
		return true // a rebinding attack needs a name it controls; an address literal is not one
	}
	return names[host]
}

// sensitiveOpt matches option names whose value is a secret: --password=, --tlsCertificateKeyFilePassword,
// --setParameter ldapQueryPassword=..., --vault-token, --api-key.
var sensitiveOpt = regexp.MustCompile(`(?i)(password|passwd|passphrase|pwd|secret|token|credential|api[-_]?key|private[-_]?key)`)

// uriCreds matches user:password@ inside a URI (mongodb://, mysql://, http://).
var uriCreds = regexp.MustCompile(`(://[^:/@\s]*):[^@\s]*@`)

// redactArgs hides secrets in a command line (one argument per element) before it is shown in the UI, reports and
// offline copies. A -p short option is left alone: for servers it is mostly a port.
func redactArgs(args []string) []string {
	out := make([]string, len(args))
	hideNext := false
	for i, a := range args {
		a = uriCreds.ReplaceAllString(a, "$1:***@")
		switch {
		case hideNext && !strings.HasPrefix(a, "-"):
			a = "***"
			hideNext = false
		case strings.Contains(a, "="):
			hideNext = false
			k, _, _ := strings.Cut(a, "=")
			if sensitiveOpt.MatchString(k) {
				a = k + "=***"
			}
		default:
			hideNext = strings.HasPrefix(a, "-") && sensitiveOpt.MatchString(a)
		}
		out[i] = a
	}
	return out
}
