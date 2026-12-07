package handler

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/redhat-et/pricetag-metering/internal/config"
)

func TestReadCookieAcceptsLegacyUncompressedPayload(t *testing.T) {
	t.Setenv("SESSION_SECRET", "test-session-secret")
	h := NewAuthHandler(config.Config{})
	payload, err := json.Marshal(sessionPayload{
		Username: "legacy@example.com",
		Groups:   []string{"enmaas-users"},
		Method:   "oidc",
		Exp:      time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{
		Name:  cookieName,
		Value: base64.RawURLEncoding.EncodeToString(payload) + "." + h.sign(payload),
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	if got := h.AuthenticatedUser(req); got != "legacy@example.com" {
		t.Fatalf("authenticated user = %q, want legacy@example.com", got)
	}
}

func TestReadCookieRejectsCorruptCompressedPayload(t *testing.T) {
	t.Setenv("SESSION_SECRET", "test-session-secret")
	h := NewAuthHandler(config.Config{})
	compressed, err := compressSessionPayload([]byte(`{"username":"alice","exp":9999999999}`))
	if err != nil {
		t.Fatal(err)
	}
	compressed = compressed[:len(compressed)-1]
	cookie := &http.Cookie{
		Name:  cookieName,
		Value: base64.RawURLEncoding.EncodeToString(compressed) + "." + h.sign(compressed),
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	if got := h.readCookie(req); got != nil {
		t.Fatal("corrupt compressed cookie was accepted")
	}
}

func TestSessionCookieCompressesSmallPayload(t *testing.T) {
	t.Setenv("SESSION_SECRET", "test-session-secret")
	h := NewAuthHandler(config.Config{})
	w := httptest.NewRecorder()
	if !h.setCookie(w, "small@example.com", nil, "", "oidc") {
		t.Fatal("small session cookie was not written")
	}
	parts := bytes.SplitN([]byte(w.Result().Cookies()[0].Value), []byte("."), 2)
	if len(parts) != 2 {
		t.Fatal("session cookie is not signed")
	}
	data, err := base64.RawURLEncoding.DecodeString(string(parts[0]))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		t.Fatal("new small session cookie is not compressed")
	}
}

func TestReadCookieRejectsDecompressedPayloadOverLimit(t *testing.T) {
	t.Setenv("SESSION_SECRET", "test-session-secret")
	h := NewAuthHandler(config.Config{})
	raw := bytes.Repeat([]byte("0123456789abcdef"), sessionPayloadLimit/16+1)
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	data := compressed.Bytes()
	cookie := &http.Cookie{
		Name:  cookieName,
		Value: base64.RawURLEncoding.EncodeToString(data) + "." + h.sign(data),
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	if got := h.readCookie(req); got != nil {
		t.Fatal("oversized decompressed cookie was accepted")
	}
}
