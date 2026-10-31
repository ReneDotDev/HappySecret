package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testApp(t *testing.T) (*store, *app) {
	t.Helper()
	s, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	a, err := newApp(s)
	if err != nil {
		t.Fatal(err)
	}
	return s, a
}
func encrypted(t *testing.T, views int) (string, envelope, []byte) {
	t.Helper()
	rawID := make([]byte, 32)
	key := make([]byte, 32)
	nonce := make([]byte, 12)
	for _, b := range [][]byte{rawID, key, nonce} {
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
	}
	id := hex.EncodeToString(rawID)
	e := envelope{Version: 1, Algorithm: "aes-256-gcm", Nonce: base64.StdEncoding.EncodeToString(nonce), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(timestampFormat), MaxViews: views}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	aad := []byte(fmt.Sprintf("happysecret:v1:%s:%s:%d", id, e.ExpiresAt, views))
	e.Ciphertext = base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, []byte("test password 🔐"), aad))
	return id, e, key
}
func request(a http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
	}
	r := httptest.NewRequest(method, path, reader)
	r.RemoteAddr = "127.0.0.1:1234"
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}
func TestExchange(t *testing.T) {
	s, a := testApp(t)
	id, e, key := encrypted(t, 1)
	path := "/api/v1/secrets/" + id
	if r := request(a, "PUT", path, e); r.Code != 201 {
		t.Fatal(r.Code, r.Body.String())
	}
	for _, method := range []string{"GET", "HEAD"} {
		if r := request(a, method, "/s/"+id, nil); r.Code != 200 {
			t.Fatal(r.Code)
		}
		if r := request(a, method, path+"/consume", nil); r.Code != 405 {
			t.Fatal(r.Code)
		}
	}
	r := request(a, "POST", path+"/consume", nil)
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	var result struct {
		envelope
		Remaining int `json:"remainingViews"`
	}
	json.Unmarshal(r.Body.Bytes(), &result)
	if result.Remaining != 0 {
		t.Fatal(result.Remaining)
	}
	packed, _ := base64.StdEncoding.DecodeString(result.Ciphertext)
	nonce, _ := base64.StdEncoding.DecodeString(result.Nonce)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	text, err := gcm.Open(nil, nonce, packed, []byte(fmt.Sprintf("happysecret:v1:%s:%s:1", id, e.ExpiresAt)))
	if err != nil || string(text) != "test password 🔐" {
		t.Fatal("decryption failed", err)
	}
	if r := request(a, "POST", path+"/consume", nil); r.Code != 410 {
		t.Fatal(r.Code)
	}
	if r := request(a, "PUT", path, e); r.Code != 409 {
		t.Fatal(r.Code)
	}
	stored, err := os.ReadFile(s.path(id))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stored, []byte(e.Ciphertext)) || bytes.Contains(stored, []byte("test password")) {
		t.Fatal("secret retained in active record")
	}
}
func TestConcurrentConsumes(t *testing.T) {
	for _, views := range []int{1, 3, 10} {
		t.Run(fmt.Sprint(views), func(t *testing.T) {
			_, a := testApp(t)
			id, e, _ := encrypted(t, views)
			path := "/api/v1/secrets/" + id
			if request(a, "PUT", path, e).Code != 201 {
				t.Fatal("create")
			}
			var wg sync.WaitGroup
			codes := make(chan int, 40)
			for range 40 {
				wg.Add(1)
				go func() { defer wg.Done(); codes <- request(a, "POST", path+"/consume", nil).Code }()
			}
			wg.Wait()
			close(codes)
			success := 0
			for code := range codes {
				if code == 200 {
					success++
				} else if code != 410 {
					t.Fatal(code)
				}
			}
			if success != views {
				t.Fatalf("got %d successes, want %d", success, views)
			}
		})
	}
}
func TestDestroySecret(t *testing.T) {
	s, a := testApp(t)
	id, e, _ := encrypted(t, 3)
	path := "/api/v1/secrets/" + id
	if r := request(a, "PUT", path, e); r.Code != 201 {
		t.Fatal(r.Code)
	}
	if r := request(a, "POST", path+"/consume", nil); r.Code != 200 {
		t.Fatal(r.Code)
	}
	for range 2 {
		if r := request(a, "DELETE", path, nil); r.Code != 204 {
			t.Fatal(r.Code, r.Body.String())
		}
	}
	if r := request(a, "POST", path+"/consume", nil); r.Code != 410 {
		t.Fatal(r.Code)
	}
	if r := request(a, "PUT", path, e); r.Code != 409 {
		t.Fatal(r.Code)
	}
	stored, err := os.ReadFile(s.path(id))
	if err != nil || bytes.Contains(stored, []byte(e.Ciphertext)) {
		t.Fatal("ciphertext retained", err)
	}
	otherID, _, _ := encrypted(t, 1)
	if r := request(a, "DELETE", "/api/v1/secrets/"+otherID, nil); r.Code != 204 {
		t.Fatal(r.Code)
	}
}
func TestRestartExpiryAndLock(t *testing.T) {
	dir := t.TempDir()
	s, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := openStore(dir); err == nil {
		other.close()
		t.Fatal("accepted concurrent server")
	}
	id, e, _ := encrypted(t, 2)
	if err := s.create(id, e); err != nil {
		t.Fatal(err)
	}
	if _, left, err := s.consume(id); err != nil || left != 1 {
		t.Fatal(left, err)
	}
	s.close()
	s, err = openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if _, left, err := s.consume(id); err != nil || left != 0 {
		t.Fatal("view not persisted", left, err)
	}
	if _, _, err := s.consume(id); err != errGone {
		t.Fatal(err)
	}
	id2, e2, _ := encrypted(t, 1)
	if err := s.create(id2, e2); err != nil {
		t.Fatal(err)
	}
	expiry, _ := time.Parse(timestampFormat, e2.ExpiresAt)
	s.now = func() time.Time { return expiry.Add(time.Second) }
	if _, _, err := s.consume(id2); err != errGone {
		t.Fatal("expired record released", err)
	}
	r, _ := s.read(id2)
	if r.Envelope != nil {
		t.Fatal("expired ciphertext retained")
	}
	if err := s.create(id2, e2); err != errConflict {
		t.Fatal("expired ID reused", err)
	}
	s.now = func() time.Time { return expiry.Add(maxTTL + time.Second) }
	if err := s.cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.path(id2)); !os.IsNotExist(err) {
		t.Fatal("tombstone not cleaned", err)
	}
}
func TestCleanupRemovesExpiredCiphertext(t *testing.T) {
	s, _ := testApp(t)
	id, e, _ := encrypted(t, 1)
	s.create(id, e)
	expiry, _ := time.Parse(timestampFormat, e.ExpiresAt)
	s.now = func() time.Time { return expiry.Add(time.Second) }
	if err := s.cleanup(); err != nil {
		t.Fatal(err)
	}
	r, _ := s.read(id)
	if r.Envelope != nil {
		t.Fatal("cleanup retained ciphertext")
	}
}
func TestValidation(t *testing.T) {
	_, a := testApp(t)
	id, e, _ := encrypted(t, 1)
	path := "/api/v1/secrets/" + id
	original, _ := json.Marshal(e)
	changes := []map[string]any{
		{"key": "must not upload"}, {"plaintext": "must not upload"}, {"maxViews": nil}, {"maxViews": 0}, {"maxViews": 101}, {"maxViews": 1.5}, {"maxViews": "1"},
		{"v": nil}, {"v": 2}, {"algorithm": "aes-256-cbc"}, {"ciphertext": ""}, {"ciphertext": strings.Repeat("x", 70000)}, {"nonce": "AAAA"},
		{"expiresAt": time.Now().Add(-time.Second).UTC().Format(timestampFormat)}, {"expiresAt": time.Now().Add(8 * 24 * time.Hour).UTC().Format(timestampFormat)},
		{"expiresAt": "2030-01-01T00:00:00Z"},
	}
	for _, change := range changes {
		var fields map[string]any
		json.Unmarshal(original, &fields)
		for k, v := range change {
			fields[k] = v
		}
		if r := request(a, "PUT", path, fields); r.Code != 400 {
			t.Fatalf("accepted %v: %d", change, r.Code)
		}
	}
	var fields map[string]any
	json.Unmarshal(original, &fields)
	delete(fields, "maxViews")
	if r := request(a, "PUT", path, fields); r.Code != 201 {
		t.Fatal("default views failed", r.Code, r.Body.String())
	}
	r := request(a, "POST", path+"/consume", nil)
	if !strings.Contains(r.Body.String(), `"maxViews":1`) {
		t.Fatal(r.Body.String())
	}
}
func TestOriginAndLimits(t *testing.T) {
	_, a := testApp(t)
	id, e, _ := encrypted(t, 1)
	body, _ := json.Marshal(e)
	for _, origin := range []string{"https://untrusted.test", "null"} {
		r := httptest.NewRequest("PUT", "https://happy.test/api/v1/secrets/"+id, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	for range 30 {
		if !a.allow("test") {
			t.Fatal("limited too soon")
		}
	}
	if a.allow("test") {
		t.Fatal("rate limit not applied")
	}
	a.limits["expired"] = bucket{started: time.Now().Add(-time.Minute), attempts: 30}
	if !a.allow("expired") {
		t.Fatal("bucket did not reset")
	}
}
func TestEmbeddedAssetsAndClient(t *testing.T) {
	_, a := testApp(t)
	for _, path := range []string{"/", "/app.js", "/style.css", "/crypto.mjs", "/favicon.svg", "/llms.txt", "/llm.txt", "/client.json", a.packagePath, "/healthz"} {
		head := request(a, "HEAD", path, nil)
		if head.Code != 200 || head.Body.Len() != 0 {
			t.Fatal("HEAD response", path, head.Code, head.Body.Len())
		}
		r := request(a, "GET", path, nil)
		if r.Code != 200 {
			t.Fatal(path, r.Code)
		}
		if r.Header().Get("Cache-Control") != "no-store" || !strings.Contains(r.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatal("missing headers", path)
		}
	}
	if request(a, "GET", "/client/package.json", nil).Code != 404 {
		t.Fatal("unexpected asset exposure")
	}
	if request(a, "GET", "/s/invalid", nil).Code != 404 {
		t.Fatal("invalid ID served")
	}
	gz, err := gzip.NewReader(bytes.NewReader(a.packageBytes))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files := map[string]bool{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		files[h.Name] = true
		content, _ := io.ReadAll(tr)
		if h.Name == "package/run.mjs" && (h.Mode != 0755 || !bytes.HasPrefix(content, []byte("#!/usr/bin/env node"))) {
			t.Fatal("not executable")
		}
	}
	for _, name := range []string{"package/package.json", "package/run.mjs", "package/crypto.mjs"} {
		if !files[name] {
			t.Fatal("package missing", name)
		}
	}
	// All runtime files are embedded; no public/ or source checkout is consulted.
	if filepath.Ext(a.packagePath) != ".tgz" {
		t.Fatal(a.packagePath)
	}
}

func TestStartupRecovery(t *testing.T) {
	dir := t.TempDir()
	s, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	id, e, _ := encrypted(t, 1)
	e.ExpiresAt = time.Now().Add(-time.Hour).UTC().Format(timestampFormat)
	if err := s.write(id, record{Envelope: &e, Remaining: 1, ReservedUntil: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(dir, ".write-interrupted")
	if err := os.WriteFile(orphan, []byte("orphaned encrypted bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	s.close()
	s, err = openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	r, err := s.read(id)
	if err != nil || r.Envelope != nil {
		t.Fatal("startup did not remove expired ciphertext", err)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatal("startup did not clean incomplete write", err)
	}
}

func TestValidationBoundaries(t *testing.T) {
	_, e, _ := encrypted(t, 1)
	now := time.Now()
	for _, size := range []int{17, 32784} {
		e.Ciphertext = base64.StdEncoding.EncodeToString(make([]byte, size))
		if !validEnvelope(e, now) {
			t.Fatal("rejected valid encrypted payload size", size)
		}
	}
	for _, size := range []int{0, 16, 32785} {
		e.Ciphertext = base64.StdEncoding.EncodeToString(make([]byte, size))
		if validEnvelope(e, now) {
			t.Fatal("accepted invalid encrypted payload size", size)
		}
	}
	_, e, _ = encrypted(t, 100)
	e.ExpiresAt = now.Add(maxTTL).UTC().Format(timestampFormat)
	if !validEnvelope(e, now) {
		t.Fatal("rejected maximum expiry")
	}
	e.ExpiresAt = now.Add(maxTTL + time.Second).UTC().Format(timestampFormat)
	if validEnvelope(e, now) {
		t.Fatal("accepted expiry beyond limit")
	}
}
