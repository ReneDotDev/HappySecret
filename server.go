package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed web/* client/*
var assets embed.FS
var idPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var apiPattern = regexp.MustCompile(`^/api/v1/secrets/([a-f0-9]{64})(/consume)?$`)

const timestampFormat = "2006-01-02T15:04:05.000Z"
const maxBody = 65536

type bucket struct {
	started  time.Time
	attempts int
}
type app struct {
	store        *store
	files        http.Handler
	packageBytes []byte
	packagePath  string
	mu           sync.Mutex
	limits       map[string]bucket
}

func newApp(s *store) (*app, error) {
	a := &app{store: s, limits: make(map[string]bucket)}
	web, err := fs.Sub(assets, "web")
	if err != nil {
		return nil, err
	}
	a.files = http.FileServer(http.FS(web))
	a.packageBytes, err = clientArchive()
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(a.packageBytes)
	a.packagePath = fmt.Sprintf("/client/%x.tgz", hash[:8])
	return a, nil
}
func clientArchive() ([]byte, error) {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, item := range []struct {
		source, name string
		mode         int64
	}{
		{"client/package.json", "package/package.json", 0644},
		{"client/run.mjs", "package/run.mjs", 0755},
		{"client/crypto.mjs", "package/crypto.mjs", 0644},
		{"client/LICENSE", "package/LICENSE", 0644},
		{"client/README.md", "package/README.md", 0644},
	} {
		content, err := assets.ReadFile(item.source)
		if err != nil {
			return nil, err
		}
		if err := tw.WriteHeader(&tar.Header{Name: item.name, Mode: item.mode, Size: int64(len(content))}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(content); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}
func fail(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

type headResponseWriter struct{ http.ResponseWriter }

func (w headResponseWriter) Write(p []byte) (int, error) { return len(p), nil }

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead {
		w = headResponseWriter{w}
	}
	for k, v := range map[string]string{
		"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
		"Permissions-Policy":      "camera=(), microphone=(), geolocation=()",
		"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
	} {
		w.Header().Set(k, v)
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive")
	if strings.HasPrefix(r.URL.Path, "/api/") {
		a.api(w, r)
		return
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "Use GET or HEAD.")
		return
	}
	switch {
	case r.URL.Path == "/healthz":
		writeJSON(w, 200, map[string]string{"status": "ok"})
	case r.URL.Path == "/client.json":
		writeJSON(w, 200, map[string]string{"packagePath": a.packagePath})
	case r.URL.Path == a.packagePath:
		w.Header().Set("Content-Type", "application/gzip")
		http.ServeContent(w, r, "client.tgz", time.Time{}, bytes.NewReader(a.packageBytes))
	case r.URL.Path == "/llms.txt" || r.URL.Path == "/llm.txt":
		content, _ := assets.ReadFile("web/llms.txt")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if r.Method != "HEAD" {
			w.Write(content)
		}
	case r.URL.Path == "/" || (strings.HasPrefix(r.URL.Path, "/s/") && idPattern.MatchString(strings.TrimPrefix(r.URL.Path, "/s/"))):
		content, _ := assets.ReadFile("web/index.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method != "HEAD" {
			w.Write(content)
		}
	case r.URL.Path == "/crypto.mjs":
		content, _ := assets.ReadFile("client/crypto.mjs")
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		if r.Method != "HEAD" {
			w.Write(content)
		}
	case r.URL.Path == "/app.js" || r.URL.Path == "/style.css" || r.URL.Path == "/favicon.svg" || r.URL.Path == "/robots.txt":
		a.files.ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}
func (a *app) allow(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for key, b := range a.limits {
		if now.Sub(b.started) >= time.Minute {
			delete(a.limits, key)
		}
	}
	b := a.limits[ip]
	if b.started.IsZero() {
		b.started = now
	}
	b.attempts++
	a.limits[ip] = b
	return b.attempts <= 30
}
func validEnvelope(e envelope, now time.Time) bool {
	if e.Version != 1 || e.Algorithm != "aes-256-gcm" || e.MaxViews < 1 || e.MaxViews > 100 {
		return false
	}
	nonce, err := base64.StdEncoding.Strict().DecodeString(e.Nonce)
	if err != nil || len(nonce) != 12 || base64.StdEncoding.EncodeToString(nonce) != e.Nonce {
		return false
	}
	packed, err := base64.StdEncoding.Strict().DecodeString(e.Ciphertext)
	if err != nil || len(packed) < 17 || len(packed) > 32784 || base64.StdEncoding.EncodeToString(packed) != e.Ciphertext {
		return false
	}
	expires, err := time.Parse(timestampFormat, e.ExpiresAt)
	return err == nil && expires.Format(timestampFormat) == e.ExpiresAt && expires.After(now) && !expires.After(now.Add(maxTTL))
}
func decodeEnvelope(w http.ResponseWriter, r *http.Request) (envelope, error) {
	e := envelope{MaxViews: 1}
	kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" {
		return e, errors.New("use application/json")
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		return e, err
	}
	// Reject null fields rather than silently treating them as omitted/default values.
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(body, &fields); err != nil || fields == nil {
		return e, errors.New("invalid object")
	}
	for _, v := range fields {
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return e, errors.New("null field")
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&e); err != nil {
		return e, err
	}
	if !validEnvelope(e, time.Now()) {
		return e, errors.New("invalid envelope")
	}
	return e, nil
}
func (a *app) api(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); origin != "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		// Host is preserved by the reverse proxy. Accept HTTPS public origins even when TLS terminates there.
		expected := scheme + "://" + r.Host
		if origin != expected && origin != "https://"+r.Host {
			fail(w, 403, "Cross-origin requests are not supported.")
			return
		}
	}
	match := apiPattern.FindStringSubmatch(r.URL.Path)
	if match == nil {
		fail(w, 404, "Unknown endpoint.")
		return
	}
	create := match[2] == "" && r.Method == "PUT"
	destroy := match[2] == "" && r.Method == "DELETE"
	consume := match[2] != "" && r.Method == "POST"
	if !create && !consume && !destroy {
		allowed := "PUT, DELETE"
		if match[2] != "" {
			allowed = "POST"
		}
		w.Header().Set("Allow", allowed)
		fail(w, 405, "Use PUT to create, DELETE to destroy, or POST /consume to reveal. GET never consumes a view.")
		return
	}
	if create {
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			ip = r.RemoteAddr
		}
		if !a.allow(ip) {
			w.Header().Set("Retry-After", "60")
			fail(w, 429, "Too many creation attempts. Wait one minute.")
			return
		}
		e, err := decodeEnvelope(w, r)
		if err != nil {
			fail(w, 400, "Invalid encrypted envelope. Limit: 32 KiB text, 1–100 views, expiry within 7 days.")
			return
		}
		err = a.store.create(match[1], e)
		switch {
		case errors.Is(err, errConflict):
			fail(w, 409, "ID already reserved. Generate a fresh random ID.")
		case errors.Is(err, errGone):
			fail(w, 400, "Expiration must be in the future.")
		case err != nil:
			fail(w, 500, "Storage unavailable.")
		default:
			writeJSON(w, 201, map[string]any{"id": match[1], "path": "/s/" + match[1], "expiresAt": e.ExpiresAt, "maxViews": e.MaxViews})
		}
		return
	}
	if destroy {
		if err := a.store.destroy(match[1]); err != nil {
			fail(w, 500, "Storage unavailable.")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	e, remaining, err := a.store.consume(match[1])
	if errors.Is(err, errGone) {
		fail(w, 410, "Secret unavailable: expired, already revealed, or nonexistent.")
		return
	}
	if err != nil {
		fail(w, 500, "Storage unavailable.")
		return
	}
	writeJSON(w, 200, struct {
		envelope
		Remaining int `json:"remainingViews"`
	}{e, remaining})
}
