package network

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/phasehq/golang-sdk/v2/phase/dpop"
)

// recorded is one request as the test server received it.
type recorded struct {
	method string
	url    string
	header http.Header
}

// recordingServer answers every request with a body each caller can decode,
// and keeps what it was sent.
func recordingServer(t *testing.T) (*httptest.Server, func() []recorded) {
	t.Helper()
	var mu sync.Mutex
	var seen []recorded
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, recorded{method: r.Method, url: server.URL + r.URL.Path, header: r.Header.Clone()})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/secrets/tokens/"):
			_, _ = w.Write([]byte(`{"wrapped_key_share":"share"}`))
		case strings.Contains(r.URL.Path, "/public/"):
			_, _ = w.Write([]byte(`{}`))
		default:
			_, _ = w.Write([]byte(`[{"id":"1"}]`))
		}
	}))
	t.Cleanup(server.Close)
	return server, func() []recorded {
		mu.Lock()
		defer mu.Unlock()
		return append([]recorded(nil), seen...)
	}
}

// everyCall makes one request through each function of this package that
// carries a Phase bearer token.
func everyCall(t *testing.T, host string) int {
	t.Helper()
	const kind, token = "User", "token-value"
	ttl := 60
	calls := []func() error{
		func() error {
			resp, err := FetchPhaseUser(kind, token, host)
			if err == nil {
				resp.Body.Close()
			}
			return err
		},
		func() error { _, err := FetchAppKey(kind, token, host); return err },
		func() error { _, err := FetchPhaseSecrets(kind, token, "env", host, "/", ""); return err },
		func() error { _, err := FetchPhaseSecret(kind, token, "env", host, "digest", "/"); return err },
		func() error { return CreatePhaseSecrets(kind, token, "env", nil, host) },
		func() error { return UpdatePhaseSecrets(kind, token, "env", nil, host) },
		func() error { return DeletePhaseSecrets(kind, token, "env", nil, host) },
		func() error {
			_, err := FetchPhaseSecretsWithDynamic(kind, token, "env", host, "/", "", true, true, &ttl)
			return err
		},
		func() error { _, err := ListDynamicSecrets(kind, token, host, "app", "dev", "/"); return err },
		func() error {
			_, err := CreateDynamicSecretLease(kind, token, host, "app", "dev", "secret", &ttl)
			return err
		},
		func() error { _, err := ListDynamicSecretLeases(kind, token, host, "app", "dev", "secret"); return err },
		func() error {
			_, err := RenewDynamicSecretLease(kind, token, host, "app", "dev", "lease", ttl)
			return err
		},
		func() error { _, err := RevokeDynamicSecretLease(kind, token, host, "app", "dev", "lease"); return err },
	}
	for index, call := range calls {
		if err := call(); err != nil {
			t.Fatalf("call %d: %v", index, err)
		}
	}
	return len(calls)
}

func TestNoSignerSendsNoProof(t *testing.T) {
	SetRequestSigner(nil)
	server, seen := recordingServer(t)
	calls := everyCall(t, server.URL)
	requests := seen()
	if len(requests) != calls {
		t.Fatalf("the server saw %d requests, want %d", len(requests), calls)
	}
	for _, request := range requests {
		if len(request.header.Values(dpop.HeaderName)) != 0 {
			t.Fatalf("%s %s carried a DPoP header with no signer set", request.method, request.url)
		}
		if request.header.Get("Authorization") != "Bearer User token-value" {
			t.Fatalf("%s %s: Authorization = %q", request.method, request.url, request.header.Get("Authorization"))
		}
	}
}

func TestSignerSeesEveryRequestWithItsHeadersSet(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var signed int
	SetRequestSigner(func(req *http.Request) error {
		signed++
		// Every header the request goes out with is already there.
		if req.Header.Get("Authorization") == "" || req.Header.Get("User-Agent") == "" {
			t.Errorf("%s %s reached the signer before its headers were set", req.Method, req.URL)
		}
		if strings.HasSuffix(req.URL.Path, "/secrets/") && req.Header.Get("Environment") == "" {
			t.Errorf("%s %s reached the signer before its Environment header was set", req.Method, req.URL)
		}
		return dpop.SignRequest(key, req)
	})
	t.Cleanup(func() { SetRequestSigner(nil) })

	server, seen := recordingServer(t)
	calls := everyCall(t, server.URL)
	requests := seen()
	if len(requests) != calls || signed != calls {
		t.Fatalf("%d calls, %d signed, %d received", calls, signed, len(requests))
	}
	tokenHash := sha256.Sum256([]byte("token-value"))
	ids := map[string]bool{}
	for _, request := range requests {
		values := request.header.Values(dpop.HeaderName)
		if len(values) != 1 {
			t.Fatalf("%s %s carried %d DPoP headers, want one", request.method, request.url, len(values))
		}
		parts := strings.Split(values[0], ".")
		if len(parts) != 3 {
			t.Fatalf("%s %s: the proof has %d parts", request.method, request.url, len(parts))
		}
		signature, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || len(signature) != 64 {
			t.Fatalf("%s %s: signature of %d bytes (%v)", request.method, request.url, len(signature), err)
		}
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if !ecdsa.Verify(&key.PublicKey, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
			t.Fatalf("%s %s: the proof does not verify", request.method, request.url)
		}
		var claims struct {
			ID     string `json:"jti"`
			Method string `json:"htm"`
			URL    string `json:"htu"`
			Hash   string `json:"ath"`
		}
		rawClaims, _ := base64.RawURLEncoding.DecodeString(parts[1])
		if err := json.Unmarshal(rawClaims, &claims); err != nil {
			t.Fatal(err)
		}
		if claims.Method != request.method || claims.URL != request.url {
			t.Fatalf("the proof names %s %s, the request was %s %s", claims.Method, claims.URL, request.method, request.url)
		}
		if claims.Hash != base64.RawURLEncoding.EncodeToString(tokenHash[:]) {
			t.Fatalf("%s %s: ath does not match the token", request.method, request.url)
		}
		if ids[claims.ID] {
			t.Fatalf("jti %q was used for two requests", claims.ID)
		}
		ids[claims.ID] = true
	}
}

func TestAFailingSignerNeverFailsTheRequest(t *testing.T) {
	t.Cleanup(func() { SetRequestSigner(nil) })
	for name, signer := range map[string]RequestSigner{
		"an error": func(*http.Request) error { return errors.New("the key store is locked") },
		"a panic":  func(*http.Request) error { panic("the key store is gone") },
	} {
		SetRequestSigner(signer)
		server, seen := recordingServer(t)
		calls := everyCall(t, server.URL)
		requests := seen()
		if len(requests) != calls {
			t.Fatalf("%s: the server saw %d requests, want %d", name, len(requests), calls)
		}
		for _, request := range requests {
			if request.header.Get(dpop.HeaderName) != "" {
				t.Fatalf("%s: %s %s carried a DPoP header", name, request.method, request.url)
			}
		}
	}
}

func TestSetRequestSignerReplacesAndRemoves(t *testing.T) {
	t.Cleanup(func() { SetRequestSigner(nil) })
	server, seen := recordingServer(t)
	mark := func(value string) RequestSigner {
		return func(req *http.Request) error { req.Header.Set("X-Test-Signer", value); return nil }
	}
	fetch := func() string {
		if _, err := FetchAppKey("User", "token-value", server.URL); err != nil {
			t.Fatal(err)
		}
		requests := seen()
		return requests[len(requests)-1].header.Get("X-Test-Signer")
	}
	SetRequestSigner(mark("first"))
	if got := fetch(); got != "first" {
		t.Fatalf("signer = %q, want first", got)
	}
	SetRequestSigner(mark("second"))
	if got := fetch(); got != "second" {
		t.Fatalf("signer = %q, want second", got)
	}
	SetRequestSigner(nil)
	if got := fetch(); got != "" {
		t.Fatalf("signer = %q after it was removed", got)
	}
}

// A request that carries no Phase bearer token, such as an external identity
// login, still passes through the hook; a proof signer leaves it alone.
func TestSignerIsCalledForRequestsWithoutAToken(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var called int
	SetRequestSigner(func(req *http.Request) error {
		called++
		return dpop.SignRequest(key, req)
	})
	t.Cleanup(func() { SetRequestSigner(nil) })
	server, seen := recordingServer(t)
	if _, err := ExternalIdentityAuthAWS(server.URL, "service-account", nil, "url", "headers", "body", "POST"); err != nil {
		t.Fatal(err)
	}
	requests := seen()
	if called != 1 || len(requests) != 1 {
		t.Fatalf("signer called %d times for %d requests", called, len(requests))
	}
	if requests[0].header.Get(dpop.HeaderName) != "" {
		t.Fatal("a request with no bearer token was given a proof")
	}
}
