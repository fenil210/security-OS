// Package console serves the opt-in, local operator approval interface.
// The existing gateway handler remains the only authority for decisions.
package console

import (
	"embed"
	"net"
	"net/http"
)

//go:embed index.html console.css console.js
var assets embed.FS

// Wrap mounts static assets and rejects non-loopback Host values and foreign
// browser origins. No cookie/session or authorization logic is added here.
func Wrap(api http.Handler) http.Handler {
	m := http.NewServeMux()
	serve := func(name, media string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			b, err := assets.ReadFile(name)
			if err != nil {
				http.Error(w, "console unavailable", 500)
				return
			}
			w.Header().Set("Content-Type", media)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
			_, _ = w.Write(b)
		}
	}
	m.HandleFunc("GET /operator", serve("index.html", "text/html; charset=utf-8"))
	m.HandleFunc("GET /operator/console.css", serve("console.css", "text/css; charset=utf-8"))
	m.HandleFunc("GET /operator/console.js", serve("console.js", "text/javascript; charset=utf-8"))
	m.Handle("/", api)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, port, err := net.SplitHostPort(r.Host)
		ip := net.ParseIP(host)
		if err != nil || port == "" || ip == nil || !ip.IsLoopback() {
			http.Error(w, "literal loopback host required", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
			http.Error(w, "foreign browser origin denied", http.StatusForbidden)
			return
		}
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, "cross-site request denied", http.StatusForbidden)
			return
		}
		m.ServeHTTP(w, r)
	})
}
