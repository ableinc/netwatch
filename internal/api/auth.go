package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const cookieName = "netwatch_session"

// TokenPath returns where the generated token is kept.
func TokenPath(stateDir string) string { return filepath.Join(stateDir, "token") }

// LoadToken returns the configured token, or the one stored in stateDir,
// generating it on first use.
func LoadToken(configured, stateDir string) (string, error) {
	if configured != "" {
		return configured, nil
	}
	path := TokenPath(stateDir)
	b, err := os.ReadFile(path)
	if err == nil {
		if t := strings.TrimSpace(string(b)); len(t) >= 16 {
			return t, nil
		}
		return "", fmt.Errorf("%s does not contain a valid token; delete it to generate a new one", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	t := rand.Text()
	return t, os.WriteFile(path, []byte(t+"\n"), 0o600)
}

func (s *Server) session() string {
	m := hmac.New(sha256.New, []byte(s.token))
	m.Write([]byte("netwatch session"))
	return hex.EncodeToString(m.Sum(nil))
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *Server) authorized(r *http.Request) bool {
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return same(t, s.token)
	}
	c, err := r.Cookie(cookieName)
	return err == nil && same(c.Value, s.session())
}

func (s *Server) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			fail(w, http.StatusUnauthorized, "missing or invalid token")
			return
		}
		h(w, r)
	}
}

// hostAllowed defends against DNS rebinding: a hostile site can point its own
// name at this address, but cannot make a browser send an IP literal as Host.
func hostAllowed(host string, allowed []string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	return host == "localhost" || slices.ContainsFunc(allowed, func(a string) bool { return strings.EqualFold(a, host) })
}

// protect applies the checks and headers common to every response.
func (s *Server) protect(next http.Handler) http.Handler {
	next = http.NewCrossOriginProtection().Handler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if !hostAllowed(r.Host, s.engine.Config().Web.AllowedHosts) {
			fail(w, http.StatusForbidden, "host name not allowed; add it to web.allowed_hosts")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		next.ServeHTTP(w, r)
	})
}
