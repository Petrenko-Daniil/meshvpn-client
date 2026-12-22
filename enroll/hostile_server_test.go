package enroll

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/crypto"
	csync "meshvpn.local/core/sync"
)

// startEd25519TLSServer starts a loopback TLS 1.3 httptest.Server presenting a
// self-signed Ed25519 certificate and returns the server and its pinned Authority.
func startEd25519TLSServer(t *testing.T, h http.Handler) (*httptest.Server, Authority) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "hostile-authority.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, Authority{
		URL:    srv.URL,
		PinKey: hex.EncodeToString(pub),
	}
}

func startWebPKIServer(t *testing.T, h http.Handler) (*httptest.Server, *x509.CertPool, Authority) {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, pool, Authority{
		URL:    srv.URL,
		WebPKI: true,
	}
}

func validHealthBytes(t *testing.T) []byte {
	t.Helper()
	b, err := (&csync.HealthResponse{Version: csync.ProtocolVersion, OK: true}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func validChallengeBytes(t *testing.T) []byte {
	t.Helper()
	b, err := (&csync.GetBundleChallengeResponse{
		Version:     csync.ProtocolVersion,
		ChallengeID: bytes.Repeat([]byte{0x01}, 16),
		Box:         bytes.Repeat([]byte{0x02}, 80),
		ExpiresAt:   1_800_000_000,
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func validNotModifiedBundleBytes(t *testing.T) []byte {
	t.Helper()
	b, err := (&csync.GetBundleResponse{
		Version:   csync.ProtocolVersion,
		Status:    csync.BundleNotModified,
		ChainHead: bytes.Repeat([]byte{0x0a}, 32),
		OpsDigest: bytes.Repeat([]byte{0x0b}, 32),
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sampleBundleReq() *csync.GetBundleRequest {
	return &csync.GetBundleRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: bytes.Repeat([]byte{0x11}, 32),
		Audience: csync.Audience{
			Kind: csync.AudienceDevice,
			ID:   []byte("device-hostile-test"),
		},
	}
}

func sampleChallengeReq() *csync.GetBundleChallengeRequest {
	return &csync.GetBundleChallengeRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: bytes.Repeat([]byte{0x11}, 32),
		DeviceID:  []byte("device-hostile-test"),
	}
}

func TestAuthorityClientDefaultTimeouts(t *testing.T) {
	c := NewAuthorityClient()
	if got, want := c.requestTimeout(), time.Duration(csync.DefaultRequestTimeoutMs)*time.Millisecond; got != want {
		t.Fatalf("requestTimeout = %v, want %v", got, want)
	}
	if got, want := c.timeout(), time.Duration(csync.DefaultSyncOpsTimeoutMs)*time.Millisecond; got != want {
		t.Fatalf("timeout = %v, want %v", got, want)
	}
	c.Timeout = 2 * time.Second
	if c.requestTimeout() != 2*time.Second || c.timeout() != 2*time.Second {
		t.Fatalf("explicit Timeout ignored: req=%v bundle=%v", c.requestTimeout(), c.timeout())
	}
}

func TestHostileServerHugeBodies(t *testing.T) {
	const chunkSize = 16 << 10
	chunk := bytes.Repeat([]byte{0x41}, chunkSize)

	t.Run("health_chunked_overflow", func(t *testing.T) {
		var written atomic.Int64
		_, auth := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", cborContentType)
			w.WriteHeader(http.StatusOK)
			for written.Load() < 4<<20 {
				n, err := w.Write(chunk)
				written.Add(int64(n))
				if err != nil {
					return
				}
			}
		}))
		_, err := NewAuthorityClient().Health(context.Background(), auth)
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("Health huge body err = %v, want limit error", err)
		}
	})

	t.Run("health_huge_content_length_fails_fast", func(t *testing.T) {
		_, auth := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", cborContentType)
			w.Header().Set("Content-Length", "999999999")
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			// Wait for client to abort on Content-Length without streaming body.
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
		}))
		c := NewAuthorityClient()
		c.Timeout = 2 * time.Second
		start := time.Now()
		_, err := c.Health(context.Background(), auth)
		if err == nil || !strings.Contains(err.Error(), "content-length") {
			t.Fatalf("Health huge Content-Length err = %v, want content-length error", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("Health huge Content-Length did not fail fast: %v", elapsed)
		}
	})

	t.Run("challenge_overflow", func(t *testing.T) {
		_, auth := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", cborContentType)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte{0x42}, csync.MaxGetBundleChallengeResponseBytes+100))
		}))
		_, err := NewAuthorityClient().GetBundleChallenge(context.Background(), auth, sampleChallengeReq(), "tok-secret")
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("GetBundleChallenge huge body err = %v, want limit error", err)
		}
	})

	t.Run("bundle_overflow_and_content_length", func(t *testing.T) {
		_, authStream := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", cborContentType)
			w.WriteHeader(http.StatusOK)
			var total int64
			for total < csync.MaxGetBundleResponseBytes+1<<20 {
				n, err := w.Write(chunk)
				total += int64(n)
				if err != nil {
					return
				}
			}
		}))
		_, err := NewAuthorityClient().GetBundle(context.Background(), authStream, sampleBundleReq(), "tok-secret")
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("GetBundle huge body err = %v, want limit error", err)
		}

		_, authCL := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", cborContentType)
			w.Header().Set("Content-Length", fmt.Sprintf("%d", csync.MaxGetBundleResponseBytes+1))
			w.WriteHeader(http.StatusOK)
		}))
		_, err = NewAuthorityClient().GetBundle(context.Background(), authCL, sampleBundleReq(), "tok-secret")
		if err == nil || !strings.Contains(err.Error(), "content-length") {
			t.Fatalf("GetBundle huge Content-Length err = %v, want content-length error", err)
		}
	})

	t.Run("error_response_huge_body_capped", func(t *testing.T) {
		_, auth := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", cborContentType)
			w.WriteHeader(http.StatusInternalServerError)
			for i := 0; i < 64; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		}))
		_, err := NewAuthorityClient().GetBundle(context.Background(), auth, sampleBundleReq(), "tok-secret")
		var ae *AuthorityError
		if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusInternalServerError {
			t.Fatalf("huge 500 error = %v, want AuthorityError HTTP 500", err)
		}
	})

	t.Run("connect_proxy_huge_headers", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			_, _ = bufio.NewReader(c).ReadString('\n')
			_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n")
			line := "X-Pad: " + strings.Repeat("A", 1024) + "\r\n"
			for i := 0; i < 200; i++ {
				if _, err := io.WriteString(c, line); err != nil {
					return
				}
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err = DialHTTPConnect(ctx, nil, ln.Addr().String(), "user", "pass", "tcp", "198.51.100.1:443")
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("DialHTTPConnect huge headers err = %v, want limit error", err)
		}
	})
}

func TestHostileServerSlowDripTimeouts(t *testing.T) {
	t.Run("slow_headers", func(t *testing.T) {
		done := make(chan struct{})
		defer close(done)
		_, auth := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-done:
			case <-time.After(3 * time.Second):
			}
			w.Header().Set("Content-Type", cborContentType)
			w.WriteHeader(http.StatusOK)
		}))
		c := NewAuthorityClient()
		c.Timeout = 150 * time.Millisecond
		start := time.Now()
		_, err := c.Health(context.Background(), auth)
		if err == nil {
			t.Fatal("expected timeout on slow headers")
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("slow header request took too long: %v", time.Since(start))
		}
	})

	t.Run("slow_body_drip", func(t *testing.T) {
		_, auth := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", cborContentType)
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			for i := 0; i < 50; i++ {
				if _, err := w.Write([]byte{0xa2}); err != nil {
					return
				}
				if fl != nil {
					fl.Flush()
				}
				select {
				case <-r.Context().Done():
					return
				case <-time.After(50 * time.Millisecond):
				}
			}
		}))
		c := NewAuthorityClient()
		c.Timeout = 150 * time.Millisecond
		start := time.Now()
		_, err := c.GetBundle(context.Background(), auth, sampleBundleReq(), "tok-secret")
		if err == nil {
			t.Fatal("expected timeout on slow body drip")
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("slow body drip took too long: %v", time.Since(start))
		}
	})

	t.Run("slow_challenge_fails_over", func(t *testing.T) {
		w := newTestWorld(t)
		dir := t.TempDir()
		pub, err := GenerateKey(dir, false)
		if err != nil {
			t.Fatal(err)
		}
		_, tok := w.bundleToken(t, 0)
		_, slowAuth := startEd25519TLSServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
		}))
		good := newTestAuthorityStub(t, w, tok, pub)
		good.setBundle(w.makeBundle(t, bundleOpts{seq: 1, devicePub: pub}), 1, 0x01)

		mgr := NewManager(dir)
		mgr.Client.Timeout = 150 * time.Millisecond
		mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
		inv := &Invite{
			Version:     InviteVersion,
			NetworkID:   hex.EncodeToString(w.netID[:]),
			DeviceID:    hex.EncodeToString(w.deviceID),
			BundleToken: tok,
			Authorities: []Authority{slowAuth, good.authorityWithPinKey()},
		}
		res, err := mgr.Enroll(context.Background(), inv, false)
		if err != nil {
			t.Fatalf("Enroll failover past slow authority: %v", err)
		}
		if res.AuthorityURL != good.srv.URL {
			t.Fatalf("enrolled from %s, want %s", res.AuthorityURL, good.srv.URL)
		}
	})
}

func TestHostileServerRedirectsBlockedAndNoTokenLeak(t *testing.T) {
	const secretTok = "SuperSecretBundleTokenValue12345"

	var targetHits atomic.Int32
	var targetSawToken atomic.Bool
	targetHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if strings.Contains(r.Header.Get("Authorization"), secretTok) {
			targetSawToken.Store(true)
		}
		w.Header().Set("Content-Type", cborContentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(validNotModifiedBundleBytes(t))
	})
	plainTarget := httptest.NewServer(targetHandler)
	defer plainTarget.Close()
	tlsTarget, _, _ := startWebPKIServer(t, targetHandler)

	codes := []int{
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect,
	}

	for _, code := range codes {
		for _, target := range []struct {
			name string
			url  string
		}{
			{"other_https_host", tlsTarget.URL + "/steal"},
			{"http_downgrade", plainTarget.URL + "/steal"},
		} {
			t.Run(fmt.Sprintf("%d_%s", code, target.name), func(t *testing.T) {
				targetHits.Store(0)
				targetSawToken.Store(false)
				_, pool, auth := startWebPKIServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					http.Redirect(w, &http.Request{}, target.url, code)
				}))
				pool.AddCert(tlsTarget.Certificate())

				c := NewAuthorityClient()
				c.RootCAs = pool

				if _, err := c.Health(context.Background(), auth); err == nil {
					t.Fatal("Health followed redirect")
				}
				_, err := c.GetBundleChallenge(context.Background(), auth, sampleChallengeReq(), secretTok)
				var ae *AuthorityError
				if !errors.As(err, &ae) || ae.HTTPStatus != code {
					t.Fatalf("GetBundleChallenge err = %v, want AuthorityError HTTP %d", err, code)
				}
				if strings.Contains(err.Error(), "/steal") || strings.Contains(err.Error(), secretTok) {
					t.Fatalf("challenge error leaked redirect target or token: %v", err)
				}
				_, err = c.GetBundle(context.Background(), auth, sampleBundleReq(), secretTok)
				if !errors.As(err, &ae) || ae.HTTPStatus != code {
					t.Fatalf("GetBundle err = %v, want AuthorityError HTTP %d", err, code)
				}
				if targetHits.Load() != 0 {
					t.Fatalf("redirect target received %d requests, want 0", targetHits.Load())
				}
				if targetSawToken.Load() {
					t.Fatal("bundle_token leaked to redirect target")
				}
			})
		}
	}

	// Same-host redirect (e.g., to another path) is also not followed.
	t.Run("same_host_redirect_blocked", func(t *testing.T) {
		var altHits atomic.Int32
		_, auth := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/alt" {
				altHits.Add(1)
				w.Header().Set("Content-Type", cborContentType)
				_, _ = w.Write(validNotModifiedBundleBytes(t))
				return
			}
			w.Header().Set("Location", "/alt")
			w.WriteHeader(http.StatusTemporaryRedirect)
		}))
		_, err := NewAuthorityClient().GetBundle(context.Background(), auth, sampleBundleReq(), secretTok)
		var ae *AuthorityError
		if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusTemporaryRedirect {
			t.Fatalf("same-host redirect err = %v, want HTTP 307", err)
		}
		if altHits.Load() != 0 {
			t.Fatalf("same-host redirect target received %d requests, want 0", altHits.Load())
		}
	})
}

func TestHostileServerContentTypeValidation(t *testing.T) {
	healthOK := validHealthBytes(t)
	chOK := validChallengeBytes(t)
	bundleOK := validNotModifiedBundleBytes(t)

	badTypes := []struct {
		name string
		ct   string
	}{
		{"missing", ""},
		{"text_html", "text/html; charset=utf-8"},
		{"text_plain", "text/plain"},
		{"application_json", "application/json"},
		{"prefix_spoof", "application/cbor-evil"},
	}

	for _, tc := range badTypes {
		t.Run(tc.name, func(t *testing.T) {
			_, auth := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.ct != "" {
					w.Header().Set("Content-Type", tc.ct)
				} else {
					// Suppress net/http sniffing by explicitly setting nil.
					w.Header()["Content-Type"] = nil
				}
				w.WriteHeader(http.StatusOK)
				switch r.URL.Path {
				case csync.PathHealth:
					_, _ = w.Write(healthOK)
				case csync.PathGetBundleChallenge:
					_, _ = w.Write(chOK)
				case csync.PathGetBundle:
					_, _ = w.Write(bundleOK)
				}
			}))
			c := NewAuthorityClient()
			if _, err := c.Health(context.Background(), auth); err == nil || !strings.Contains(err.Error(), "Content-Type") {
				t.Fatalf("Health(%q) err = %v, want Content-Type error", tc.ct, err)
			}
			if _, err := c.GetBundleChallenge(context.Background(), auth, sampleChallengeReq(), "tok"); err == nil || !strings.Contains(err.Error(), "Content-Type") {
				t.Fatalf("GetBundleChallenge(%q) err = %v, want Content-Type error", tc.ct, err)
			}
			if _, err := c.GetBundle(context.Background(), auth, sampleBundleReq(), "tok"); err == nil || !strings.Contains(err.Error(), "Content-Type") {
				t.Fatalf("GetBundle(%q) err = %v, want Content-Type error", tc.ct, err)
			}
		})
	}

	t.Run("cbor_with_params_and_case_accepted", func(t *testing.T) {
		_, auth := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "APPLICATION/CBOR; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(healthOK)
		}))
		h, err := NewAuthorityClient().Health(context.Background(), auth)
		if err != nil || !h.OK {
			t.Fatalf("Health with valid media type params = %v, %v", h, err)
		}
	})

	t.Run("html_401_preserves_status_without_cbor_decode", func(t *testing.T) {
		popExpiredCBOR, err := (&csync.ErrorResponse{
			Version: csync.ProtocolVersion,
			Code:    csync.CodePopExpired,
		}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		_, auth := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write(popExpiredCBOR)
		}))
		_, err = NewAuthorityClient().GetBundle(context.Background(), auth, sampleBundleReq(), "tok")
		var ae *AuthorityError
		if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusUnauthorized || ae.Code != "" {
			t.Fatalf("html 401 err = %v (ae=%+v), want HTTP 401 with empty decoded Code", err, ae)
		}
		if !rejected(err) {
			t.Fatalf("expected updater.rejected(err) to be true for HTTP 401: %v", err)
		}
	})
}

func TestHostileServerTruncatedAndGarbage(t *testing.T) {
	healthOK := validHealthBytes(t)
	chOK := validChallengeBytes(t)
	bundleOK := validNotModifiedBundleBytes(t)

	t.Run("truncated_cbor", func(t *testing.T) {
		_, auth := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", cborContentType)
			w.WriteHeader(http.StatusOK)
			switch r.URL.Path {
			case csync.PathHealth:
				_, _ = w.Write(healthOK[:len(healthOK)-1])
			case csync.PathGetBundleChallenge:
				_, _ = w.Write(chOK[:len(chOK)/2])
			case csync.PathGetBundle:
				_, _ = w.Write(bundleOK[:len(bundleOK)/2])
			}
		}))
		c := NewAuthorityClient()
		if _, err := c.Health(context.Background(), auth); err == nil {
			t.Fatal("Health accepted truncated CBOR")
		}
		if _, err := c.GetBundleChallenge(context.Background(), auth, sampleChallengeReq(), "tok"); err == nil {
			t.Fatal("GetBundleChallenge accepted truncated CBOR")
		}
		if _, err := c.GetBundle(context.Background(), auth, sampleBundleReq(), "tok"); err == nil {
			t.Fatal("GetBundle accepted truncated CBOR")
		}
	})

	t.Run("truncated_http_body_mid_content_length", func(t *testing.T) {
		_, auth := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", cborContentType)
			w.Header().Set("Content-Length", "1000")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(healthOK)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			panic(http.ErrAbortHandler)
		}))
		if _, err := NewAuthorityClient().Health(context.Background(), auth); err == nil {
			t.Fatal("Health accepted aborted mid-body response")
		}
	})

	t.Run("garbage_and_trailing_bytes", func(t *testing.T) {
		cases := []struct {
			name string
			body []byte
		}{
			{"empty", nil},
			{"random_garbage", []byte{0xff, 0xfe, 0x01, 0x99, 0xde, 0xad}},
			{"html_in_cbor_header", []byte("<html>502 Bad Gateway</html>")},
			{"trailing_bytes", append(append([]byte(nil), bundleOK...), 0x00)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, auth := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", cborContentType)
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(tc.body)
				}))
				if _, err := NewAuthorityClient().GetBundle(context.Background(), auth, sampleBundleReq(), "tok"); err == nil {
					t.Fatalf("GetBundle accepted %s", tc.name)
				}
			})
		}
	})

	t.Run("garbage_500_error", func(t *testing.T) {
		_, auth := startEd25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", cborContentType)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("not-cbor-error"))
		}))
		_, err := NewAuthorityClient().GetBundle(context.Background(), auth, sampleBundleReq(), "tok")
		var ae *AuthorityError
		if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusInternalServerError {
			t.Fatalf("garbage 500 err = %v, want AuthorityError HTTP 500", err)
		}
	})

	t.Run("unexpected_bundle_status_and_not_modified_without_local", func(t *testing.T) {
		w := newTestWorld(t)
		dir := t.TempDir()
		pub, err := GenerateKey(dir, false)
		if err != nil {
			t.Fatal(err)
		}
		_, tok := w.bundleToken(t, 0)
		stub := newTestAuthorityStub(t, w, tok, pub)
		badStatusResp, _ := (&csync.GetBundleResponse{
			Version:   csync.ProtocolVersion,
			Status:    csync.BundleNotModified,
			ChainHead: bytes.Repeat([]byte{0x0a}, 32),
			OpsDigest: bytes.Repeat([]byte{0x0b}, 32),
		}).Encode()
		_, badAuth := startEd25519TLSServer(t, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if r.URL.Path == csync.PathGetBundleChallenge {
				stub.serveHTTP(rw, r)
				return
			}
			rw.Header().Set("Content-Type", cborContentType)
			rw.WriteHeader(http.StatusOK)
			_, _ = rw.Write(badStatusResp)
		}))
		mgr := NewManager(dir)
		mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
		inv := &Invite{
			Version:     InviteVersion,
			NetworkID:   hex.EncodeToString(w.netID[:]),
			DeviceID:    hex.EncodeToString(w.deviceID),
			BundleToken: tok,
			Authorities: []Authority{badAuth},
		}
		if _, err := mgr.Enroll(context.Background(), inv, false); err == nil || !strings.Contains(err.Error(), "no local bundle") {
			t.Fatalf("Enroll on not_modified without local bundle err = %v", err)
		}
	})
}

func TestHostileServerReplayAndFailover(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := w.bundleToken(t, 0)

	b1 := w.makeBundle(t, bundleOpts{seq: 1, devicePub: pub, entryIPByte: 10})
	b2 := w.makeBundle(t, bundleOpts{seq: 2, devicePub: pub, entryIPByte: 20})
	b3 := w.makeBundle(t, bundleOpts{seq: 3, devicePub: pub, entryIPByte: 30})
	b2Trunc := b2[:len(b2)-5]

	replayer := newTestAuthorityStub(t, w, tok, pub)
	replayer.setBundle(b2, 2, 0x02)

	healthy := newTestAuthorityStub(t, w, tok, pub)
	healthy.setBundle(b2, 2, 0x02)

	inv := &Invite{
		Version:     InviteVersion,
		NetworkID:   hex.EncodeToString(w.netID[:]),
		DeviceID:    hex.EncodeToString(w.deviceID),
		BundleToken: tok,
		Authorities: []Authority{replayer.authorityWithPinKey(), healthy.authorityWithPinKey()},
	}
	mgr := NewManager(dir)
	mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	if _, err := mgr.Enroll(context.Background(), inv, false); err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	origRaw, err := mgr.Store.LoadActiveBundleRaw()
	if err != nil {
		t.Fatal(err)
	}

	// Hostile server serves truncated bundle; active bundle stays intact and client fails over.
	replayer.setBundle(b2Trunc, 3, 0x03)
	healthy.setBundle(b3, 3, 0x03)
	res, err := mgr.Update(context.Background())
	if err != nil {
		t.Fatalf("Update failover past truncated bundle: %v", err)
	}
	if res.Seq != 3 || res.AuthorityURL != healthy.srv.URL {
		t.Fatalf("unexpected failover result: %+v", res)
	}

	// Hostile server replays older seq=1 while healthy is unavailable -> rejected as rollback.
	replayer.setBundle(b1, 1, 0x01)
	healthy.srv.Close()
	curRaw, err := mgr.Store.LoadActiveBundleRaw()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(curRaw, origRaw) {
		t.Fatal("expected active bundle to have updated to seq=3")
	}
	if _, err := mgr.Update(context.Background()); err == nil || !strings.Contains(err.Error(), bundle.CodeRollback) {
		t.Fatalf("Update on replayed older bundle err = %v, want %s", err, bundle.CodeRollback)
	}
	afterRaw, err := mgr.Store.LoadActiveBundleRaw()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterRaw, curRaw) {
		t.Fatal("active bundle modified after replayed older bundle")
	}
}

func TestHostileServerTokenRedactionInErrorsAndLogs(t *testing.T) {
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := w.bundleToken(t, 0)

	// Hostile authority echoes bundle_token in ErrorResponse fields and Content-Type,
	// with control characters and excessive length.
	_, auth := startEd25519TLSServer(t, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == csync.PathGetBundleChallenge {
			rw.Header().Set("Content-Type", "text/plain; x="+tok)
			rw.WriteHeader(http.StatusOK)
			return
		}
		errResp, encErr := (&csync.ErrorResponse{
			Version: csync.ProtocolVersion,
			Code:    "bad_" + tok,
			Detail:  "echoed\r\n" + tok + strings.Repeat("Z", 400),
		}).Encode()
		if encErr != nil {
			t.Error(encErr)
			return
		}
		rw.Header().Set("Content-Type", cborContentType)
		rw.WriteHeader(http.StatusUnauthorized)
		_, _ = rw.Write(errResp)
	}))

	// 1. Content-Type error must redact token.
	c := NewAuthorityClient()
	_, err = c.GetBundleChallenge(context.Background(), auth, sampleChallengeReq(), tok)
	if err == nil {
		t.Fatal("expected Content-Type error")
	}
	if strings.Contains(err.Error(), tok) {
		t.Fatalf("Content-Type error leaked bundle_token: %v", err)
	}

	// 2. AuthorityError from ErrorResponse must redact token, strip CRLF, and bound length.
	_, err = c.GetBundle(context.Background(), auth, sampleBundleReq(), tok)
	var ae *AuthorityError
	if !errors.As(err, &ae) {
		t.Fatalf("expected AuthorityError, got %v", err)
	}
	if strings.Contains(ae.Error(), tok) || strings.Contains(ae.Code, tok) || strings.Contains(ae.Detail, tok) {
		t.Fatalf("AuthorityError leaked bundle_token: %+v", ae)
	}
	if strings.ContainsAny(ae.Detail, "\r\n") {
		t.Fatalf("AuthorityError Detail kept control chars: %q", ae.Detail)
	}
	if len(ae.Detail) > maxErrorTextBytes+3 {
		t.Fatalf("AuthorityError Detail not bounded: len=%d", len(ae.Detail))
	}

	// 3. Updater slog output must not contain bundle_token or URL userinfo/query.
	good := newTestAuthorityStub(t, w, tok, pub)
	good.setBundle(w.makeBundle(t, bundleOpts{seq: 1, devicePub: pub}), 1, 0x01)
	mgr := NewManager(dir)
	mgr.Store.WithClock(func() time.Time { return w.baseTime.Add(time.Minute) })
	inv := &Invite{
		Version:     InviteVersion,
		NetworkID:   hex.EncodeToString(w.netID[:]),
		DeviceID:    hex.EncodeToString(w.deviceID),
		BundleToken: tok,
		Authorities: []Authority{good.authorityWithPinKey()},
	}
	if _, err := mgr.Enroll(context.Background(), inv, false); err != nil {
		t.Fatal(err)
	}
	// Replace state authority URL with userinfo + query secret pointing at hostile server.
	st, err := mgr.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	hostileURL := strings.Replace(auth.URL, "https://", "https://u:pwsecret@", 1) + "?token=" + tok
	st.Authorities = []Authority{{URL: hostileURL, PinKey: auth.PinKey}}
	if err := mgr.Store.SaveState(st); err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	u := &Updater{
		Manager: mgr,
		Apply:   func(context.Context, *ActiveBundle) error { return nil },
		Applied: 1,
		Log:     slog.New(slog.NewTextHandler(&logBuf, nil)),
	}
	if err := u.Once(context.Background()); err == nil {
		t.Fatal("expected Updater.Once failure")
	}
	logged := logBuf.String()
	for _, secret := range []string{tok, "pwsecret"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("updater log leaked secret %q: %s", secret, logged)
		}
	}

	// 4. DialHTTPConnect must redact proxy credentials echoed in non-200 status.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	const proxyPass = "proxy-secret-pass"
	basic := base64.StdEncoding.EncodeToString([]byte("u:" + proxyPass))
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = bufio.NewReader(conn).ReadString('\n')
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 407 Denied %s %s\r\n\r\n", proxyPass, basic)
	}()
	_, err = DialHTTPConnect(context.Background(), nil, ln.Addr().String(), "u", proxyPass, "tcp", "198.51.100.1:443")
	if err == nil {
		t.Fatal("expected CONNECT 407 error")
	}
	if strings.Contains(err.Error(), proxyPass) || strings.Contains(err.Error(), basic) {
		t.Fatalf("DialHTTPConnect leaked proxy credential: %v", err)
	}
}

func TestAuthorityClientUsesPerEndpointTimeoutWithPoP(t *testing.T) {
	// Ensure GetBundleWithPoP does not break when reusing a single TLS conn
	// across postChallenge (with child timeout) and postBundle.
	w := newTestWorld(t)
	dir := t.TempDir()
	pub, err := GenerateKey(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tok := w.bundleToken(t, 0)
	stub := newTestAuthorityStub(t, w, tok, pub)
	stub.setBundle(w.makeBundle(t, bundleOpts{seq: 1, devicePub: pub}), 1, 0x01)
	key, err := LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	req := &csync.GetBundleRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: w.netID[:],
		Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: w.deviceID},
	}
	// Check crypto.BoxKeySize matches key length.
	if len(key.Private) != crypto.BoxKeySize {
		t.Fatal("bad key size")
	}
	resp, err := NewAuthorityClient().GetBundleWithPoP(context.Background(), stub.authorityWithPinKey(), req, tok, key.Private[:])
	if err != nil {
		t.Fatalf("GetBundleWithPoP: %v", err)
	}
	if resp.Status != csync.BundleOK {
		t.Fatalf("status = %d, want BundleOK", resp.Status)
	}
}
