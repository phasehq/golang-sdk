package dpop

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

const testToken = "0f3c5d1e9a7b4c2d8e6f0a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5"

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// decoded is a proof taken apart the way a server reads it.
type decoded struct {
	header    map[string]any
	claims    map[string]any
	signed    string
	signature []byte
}

func decode(t *testing.T, proof string) decoded {
	t.Helper()
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatalf("the proof has %d parts, want 3", len(parts))
	}
	var out decoded
	for index, target := range []*map[string]any{&out.header, &out.claims} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[index])
		if err != nil {
			t.Fatalf("part %d is not base64url without padding: %v", index, err)
		}
		if err := json.Unmarshal(raw, target); err != nil {
			t.Fatalf("part %d is not JSON: %v", index, err)
		}
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("the signature is not base64url without padding: %v", err)
	}
	out.signed, out.signature = parts[0]+"."+parts[1], signature
	return out
}

// verifies checks the proof's signature with crypto/ecdsa against public,
// reading it as raw r||s.
func (d decoded) verifies(public *ecdsa.PublicKey) bool {
	if len(d.signature) != 64 {
		return false
	}
	digest := sha256.Sum256([]byte(d.signed))
	r := new(big.Int).SetBytes(d.signature[:32])
	s := new(big.Int).SetBytes(d.signature[32:])
	return ecdsa.Verify(public, digest[:], r, s)
}

func TestProofVerifiesWithTheSignersKey(t *testing.T) {
	key := newKey(t)
	proof, err := Proof(key, "GET", "https://console.phase.dev/service/secrets/tokens/", testToken)
	if err != nil {
		t.Fatal(err)
	}
	got := decode(t, proof)
	if !got.verifies(&key.PublicKey) {
		t.Fatal("the proof does not verify with the signer's public key")
	}
	if got.verifies(&newKey(t).PublicKey) {
		t.Fatal("the proof verifies with another key")
	}
}

func TestProofHeaderNamesTheKey(t *testing.T) {
	key := newKey(t)
	proof, err := Proof(key, "GET", "https://console.phase.dev/service/secrets/", testToken)
	if err != nil {
		t.Fatal(err)
	}
	// The header is exactly these members, in this order.
	rawHeader, _ := base64.RawURLEncoding.DecodeString(strings.Split(proof, ".")[0])
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	x := base64.RawURLEncoding.EncodeToString(point[1:33])
	y := base64.RawURLEncoding.EncodeToString(point[33:])
	want := `{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `"}}`
	if string(rawHeader) != want {
		t.Fatalf("header = %s\nwant     %s", rawHeader, want)
	}
	// The key in the header is the one that signed: rebuild it from x and y
	// alone and verify with it.
	got := decode(t, proof)
	jwk := got.header["jwk"].(map[string]any)
	xBytes, _ := base64.RawURLEncoding.DecodeString(jwk["x"].(string))
	yBytes, _ := base64.RawURLEncoding.DecodeString(jwk["y"].(string))
	if len(xBytes) != 32 || len(yBytes) != 32 {
		t.Fatalf("coordinates are %d and %d bytes, want 32 each", len(xBytes), len(yBytes))
	}
	fromHeader, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, xBytes...), yBytes...))
	if err != nil {
		t.Fatal(err)
	}
	if !got.verifies(fromHeader) {
		t.Fatal("the proof does not verify with the key in its header")
	}
}

func TestProofClaims(t *testing.T) {
	key := newKey(t)
	now := time.Unix(1796723041, 0)
	id := bytes.Repeat([]byte{0xA7}, 16)
	proof, err := proofAt(key, "post", "https://console.phase.dev/service/public/v1/secrets/dynamic/?app_id=1&env=dev#top", testToken, now, bytes.NewReader(id))
	if err != nil {
		t.Fatal(err)
	}
	got := decode(t, proof)
	if len(got.claims) != 5 {
		t.Fatalf("the proof has %d claims, want jti, htm, htu, iat and ath only: %v", len(got.claims), got.claims)
	}
	if jti := got.claims["jti"]; jti != base64.RawURLEncoding.EncodeToString(id) || len(jti.(string)) != 22 {
		t.Fatalf("jti = %v, want the 16 random bytes as 22 base64url characters", jti)
	}
	if htm := got.claims["htm"]; htm != "POST" {
		t.Fatalf("htm = %v, want the method in upper case", htm)
	}
	if htu := got.claims["htu"]; htu != "https://console.phase.dev/service/public/v1/secrets/dynamic/" {
		t.Fatalf("htu = %v, want the URL without its query and fragment", htu)
	}
	if iat := got.claims["iat"]; iat != float64(1796723041) {
		t.Fatalf("iat = %v, want the time in Unix seconds", iat)
	}
	tokenHash := sha256.Sum256([]byte(testToken))
	if ath := got.claims["ath"]; ath != base64.RawURLEncoding.EncodeToString(tokenHash[:]) {
		t.Fatalf("ath = %v, want base64url of SHA-256 over the token", ath)
	}
	if !got.verifies(&key.PublicKey) {
		t.Fatal("the proof does not verify")
	}
}

func TestProofUsesTheClockAndAFreshIDEachTime(t *testing.T) {
	key := newKey(t)
	before := time.Now().Unix()
	seen := map[string]bool{}
	for range 20 {
		proof, err := Proof(key, "GET", "https://console.phase.dev/service/secrets/", testToken)
		if err != nil {
			t.Fatal(err)
		}
		got := decode(t, proof)
		id := got.claims["jti"].(string)
		if raw, err := base64.RawURLEncoding.DecodeString(id); err != nil || len(raw) != 16 {
			t.Fatalf("jti %q is not 16 bytes of base64url", id)
		}
		if seen[id] {
			t.Fatalf("jti %q was used twice", id)
		}
		seen[id] = true
		if iat := int64(got.claims["iat"].(float64)); iat < before || iat > time.Now().Unix() {
			t.Fatalf("iat = %d, want the current time", iat)
		}
	}
}

func TestProofMethodDefaultsToGET(t *testing.T) {
	proof, err := Proof(newKey(t), "", "https://console.phase.dev/service/secrets/", testToken)
	if err != nil {
		t.Fatal(err)
	}
	if htm := decode(t, proof).claims["htm"]; htm != "GET" {
		t.Fatalf("htm = %v, want GET for a request with no method", htm)
	}
}

func TestProofKeepsThePathAsSent(t *testing.T) {
	for requestURL, want := range map[string]string{
		"http://localhost:8000/service/secrets/tokens/":           "http://localhost:8000/service/secrets/tokens/",
		"https://phase.example.com/phase/service/secrets/?x=1":    "https://phase.example.com/phase/service/secrets/",
		"https://user:secret@phase.example.com/service/secrets/":  "https://phase.example.com/service/secrets/",
		"https://phase.example.com/service/a%20b/":                "https://phase.example.com/service/a%20b/",
		"https://phase.example.com/service/secrets/?":             "https://phase.example.com/service/secrets/",
		"https://phase.example.com:8443/service/secrets/#section": "https://phase.example.com:8443/service/secrets/",
	} {
		proof, err := Proof(newKey(t), "GET", requestURL, testToken)
		if err != nil {
			t.Fatalf("%s: %v", requestURL, err)
		}
		if htu := decode(t, proof).claims["htu"]; htu != want {
			t.Fatalf("htu for %s = %v, want %s", requestURL, htu, want)
		}
	}
}

func TestProofRefusesWhatItCannotSign(t *testing.T) {
	key := newKey(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, attempt := range map[string]func() (string, error){
		"no signer":       func() (string, error) { return Proof(nil, "GET", "https://phase.example.com/", testToken) },
		"an RSA key":      func() (string, error) { return Proof(rsaKey, "GET", "https://phase.example.com/", testToken) },
		"a P-384 key":     func() (string, error) { return Proof(p384, "GET", "https://phase.example.com/", testToken) },
		"no token":        func() (string, error) { return Proof(key, "GET", "https://phase.example.com/", "") },
		"a relative URL":  func() (string, error) { return Proof(key, "GET", "/service/secrets/", testToken) },
		"an unparsed URL": func() (string, error) { return Proof(key, "GET", "https://phase.example.com/%zz", testToken) },
		"no randomness": func() (string, error) {
			return proofAt(key, "GET", "https://phase.example.com/", testToken, time.Now(), bytes.NewReader(nil))
		},
	} {
		if proof, err := attempt(); err == nil || proof != "" {
			t.Fatalf("%s: proof = %q, err = %v, want an error and no proof", name, proof, err)
		}
	}
}

// stubSigner holds a real key and returns its signatures in another form.
type stubSigner struct {
	key  *ecdsa.PrivateKey
	sign func(key *ecdsa.PrivateKey, digest []byte) ([]byte, error)
}

func (s stubSigner) Public() crypto.PublicKey { return &s.key.PublicKey }
func (s stubSigner) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	return s.sign(s.key, digest)
}

func rawSign(key *ecdsa.PrivateKey, digest []byte) ([]byte, error) {
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return raw, nil
}

func TestProofAcceptsRawAndASN1Signatures(t *testing.T) {
	key := newKey(t)
	for name, signer := range map[string]crypto.Signer{
		"ASN.1, as the standard library signs": key,
		"ASN.1, from another signer": stubSigner{key: key, sign: func(key *ecdsa.PrivateKey, digest []byte) ([]byte, error) {
			return ecdsa.SignASN1(rand.Reader, key, digest)
		}},
		"raw r||s": stubSigner{key: key, sign: rawSign},
	} {
		for range 50 {
			proof, err := Proof(signer, "GET", "https://console.phase.dev/service/secrets/", testToken)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			got := decode(t, proof)
			if len(got.signature) != 64 {
				t.Fatalf("%s: the signature is %d bytes, want raw r||s of 64", name, len(got.signature))
			}
			if !got.verifies(&key.PublicKey) {
				t.Fatalf("%s: the proof does not verify", name)
			}
		}
	}
}

func TestProofRefusesASignatureThatDoesNotVerify(t *testing.T) {
	key, other := newKey(t), newKey(t)
	for name, sign := range map[string]func(*ecdsa.PrivateKey, []byte) ([]byte, error){
		"another key's ASN.1 signature": func(_ *ecdsa.PrivateKey, digest []byte) ([]byte, error) {
			return ecdsa.SignASN1(rand.Reader, other, digest)
		},
		"another key's raw signature": func(_ *ecdsa.PrivateKey, digest []byte) ([]byte, error) { return rawSign(other, digest) },
		"zeros":                       func(*ecdsa.PrivateKey, []byte) ([]byte, error) { return make([]byte, 64), nil },
		"nothing":                     func(*ecdsa.PrivateKey, []byte) ([]byte, error) { return nil, nil },
		"a short signature":           func(*ecdsa.PrivateKey, []byte) ([]byte, error) { return []byte{1, 2, 3}, nil },
		"an error":                    func(*ecdsa.PrivateKey, []byte) ([]byte, error) { return nil, errors.New("the key store is locked") },
	} {
		proof, err := Proof(stubSigner{key: key, sign: sign}, "GET", "https://console.phase.dev/service/secrets/", testToken)
		if err == nil || proof != "" {
			t.Fatalf("%s: proof = %q, err = %v, want an error and no proof", name, proof, err)
		}
	}
}

// A coordinate with leading zero bytes is shorter in ASN.1 than 32 bytes; raw
// r||s pads each half on the left.
func TestRawFromASN1PadsShortValues(t *testing.T) {
	short, err := asn1.Marshal(struct{ R, S *big.Int }{big.NewInt(0x0102), big.NewInt(0x7F)})
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := rawFromASN1(short)
	if !ok || len(raw) != 64 {
		t.Fatalf("raw = %x, ok = %v", raw, ok)
	}
	want := make([]byte, 64)
	want[30], want[31], want[63] = 0x01, 0x02, 0x7F
	if !bytes.Equal(raw, want) {
		t.Fatalf("raw = %x\nwant  %x", raw, want)
	}

	tooLong := new(big.Int).Lsh(big.NewInt(1), 256)
	for name, value := range map[string]any{
		"a zero r":      struct{ R, S *big.Int }{big.NewInt(0), big.NewInt(1)},
		"a negative s":  struct{ R, S *big.Int }{big.NewInt(1), big.NewInt(-1)},
		"an r too long": struct{ R, S *big.Int }{tooLong, big.NewInt(1)},
	} {
		encoded, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if raw, ok := rawFromASN1(encoded); ok {
			t.Fatalf("%s was read as a signature: %x", name, raw)
		}
	}
	if _, ok := rawFromASN1(append(short, 0)); ok {
		t.Fatal("trailing bytes after the signature were accepted")
	}
	if _, ok := rawFromASN1([]byte("not asn.1")); ok {
		t.Fatal("bytes that are not ASN.1 were accepted")
	}
}

func TestSignRawSignsTheMessageDigest(t *testing.T) {
	key := newKey(t)
	message := []byte("phase-webauth-device-v1\n9b2e4c61f0a87d35e2c94b1076af3d58c41e7b920d6fa3158e04c7b2916d5fa0")
	for name, signer := range map[string]crypto.Signer{"ASN.1": key, "raw": stubSigner{key: key, sign: rawSign}} {
		signature, err := SignRaw(signer, message)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(signature) != 64 {
			t.Fatalf("%s: the signature is %d bytes, want 64", name, len(signature))
		}
		if encoded := base64.RawURLEncoding.EncodeToString(signature); len(encoded) != 86 {
			t.Fatalf("%s: the signature is %d base64url characters, want 86", name, len(encoded))
		}
		digest := sha256.Sum256(message)
		r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
		if !ecdsa.Verify(&key.PublicKey, digest[:], r, s) {
			t.Fatalf("%s: the signature does not verify over SHA-256 of the message", name)
		}
	}
	if _, err := SignRaw(nil, message); err == nil {
		t.Fatal("no signer was accepted")
	}
}

func TestSignRequestAddsTheHeaderForAPhaseBearerToken(t *testing.T) {
	key := newKey(t)
	req, err := http.NewRequest(http.MethodPut, "https://console.phase.dev/service/secrets/?page=2", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer User "+testToken)
	if err := SignRequest(key, req); err != nil {
		t.Fatal(err)
	}
	values := req.Header.Values(HeaderName)
	if len(values) != 1 {
		t.Fatalf("%d DPoP headers, want exactly one", len(values))
	}
	got := decode(t, values[0])
	if !got.verifies(&key.PublicKey) {
		t.Fatal("the header does not verify")
	}
	tokenHash := sha256.Sum256([]byte(testToken))
	if got.claims["htm"] != "PUT" || got.claims["htu"] != "https://console.phase.dev/service/secrets/" ||
		got.claims["ath"] != base64.RawURLEncoding.EncodeToString(tokenHash[:]) {
		t.Fatalf("claims = %v", got.claims)
	}

	// Signing again replaces the header; it never adds a second one.
	if err := SignRequest(key, req); err != nil {
		t.Fatal(err)
	}
	if again := req.Header.Values(HeaderName); len(again) != 1 || again[0] == values[0] {
		t.Fatalf("signing again left %d headers", len(again))
	}
}

func TestSignRequestLeavesOtherRequestsAlone(t *testing.T) {
	key := newKey(t)
	for name, authorization := range map[string]string{
		"no Authorization header": "",
		"a bare bearer token":     "Bearer " + testToken,
		"basic authentication":    "Basic dXNlcjpwYXNz",
		"four words":              "Bearer User " + testToken + " extra",
		"another scheme":          "Token User " + testToken,
	} {
		req, _ := http.NewRequest(http.MethodGet, "https://console.phase.dev/service/secrets/", nil)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		if err := SignRequest(key, req); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if req.Header.Get(HeaderName) != "" {
			t.Fatalf("%s: the request was signed", name)
		}
	}
	if err := SignRequest(key, nil); err != nil {
		t.Fatalf("a nil request: %v", err)
	}
}

func TestSignRequestLeavesTheHeaderOffWhenSigningFails(t *testing.T) {
	failing := stubSigner{key: newKey(t), sign: func(*ecdsa.PrivateKey, []byte) ([]byte, error) {
		return nil, errors.New("the key store is locked")
	}}
	req, _ := http.NewRequest(http.MethodGet, "https://console.phase.dev/service/secrets/", nil)
	req.Header.Set("Authorization", "Bearer ServiceAccount "+testToken)
	req.Header.Set(HeaderName, "left over from an earlier attempt")
	if err := SignRequest(failing, req); err == nil {
		t.Fatal("a failing signer reported no error")
	}
	if got := req.Header.Get(HeaderName); got != "" {
		t.Fatalf("the request kept a DPoP header after signing failed: %q", got)
	}
	if req.Header.Get("Authorization") == "" {
		t.Fatal("the Authorization header was removed")
	}
}

func TestBearerToken(t *testing.T) {
	for authorization, want := range map[string]string{
		"Bearer User abc":           "abc",
		"Bearer ServiceAccount abc": "abc",
		"Bearer Agent abc":          "abc",
		"bearer User abc":           "abc",
		"  Bearer   User   abc  ":   "abc",
	} {
		if token, ok := BearerToken(authorization); !ok || token != want {
			t.Fatalf("BearerToken(%q) = %q, %v", authorization, token, ok)
		}
	}
	for _, authorization := range []string{"", "Bearer abc", "Basic User abc", "Bearer User abc def"} {
		if token, ok := BearerToken(authorization); ok || token != "" {
			t.Fatalf("BearerToken(%q) = %q, %v, want none", authorization, token, ok)
		}
	}
}
