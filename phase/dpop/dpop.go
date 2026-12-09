// Package dpop builds the proof a Phase client sends next to its bearer
// token, so the Console can accept a token that is pinned to a device only
// from the device that holds the key. The proof is shaped after RFC 9449
// (DPoP) and signed with ES256.
//
// The key can be any crypto.Signer that holds a P-256 key: one in memory, or
// one that never leaves a hardware store. A signer may return its signature
// as ASN.1 DER, as the standard library does, or as raw r||s; the proof
// always carries raw r||s.
//
// The package uses the standard library only.
package dpop

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// HeaderName is the request header that carries the proof.
const HeaderName = "DPoP"

const (
	proofType      = "dpop+jwt"
	proofAlgorithm = "ES256"
	// coordinateSize is the length in bytes of one P-256 coordinate, and of
	// each half of a raw signature.
	coordinateSize = 32
)

type proofHeader struct {
	Type      string   `json:"typ"`
	Algorithm string   `json:"alg"`
	Key       proofJWK `json:"jwk"`
}

type proofJWK struct {
	KeyType string `json:"kty"`
	Curve   string `json:"crv"`
	X       string `json:"x"`
	Y       string `json:"y"`
}

type proofClaims struct {
	ID       string `json:"jti"`
	Method   string `json:"htm"`
	URL      string `json:"htu"`
	IssuedAt int64  `json:"iat"`
	// TokenHash ties the proof to one token: SHA-256 of the token value.
	TokenHash string `json:"ath"`
}

// Proof returns the value of the DPoP header for one request: a compact JWS
// signed by signer, naming the HTTP method, the request URL without its
// query and fragment, the time, a random id, and the hash of token. token is
// the bearer token value as it is sent, the third word of a Phase
// Authorization header.
func Proof(signer crypto.Signer, method, requestURL, token string) (string, error) {
	return proofAt(signer, method, requestURL, token, time.Now(), rand.Reader)
}

func proofAt(signer crypto.Signer, method, requestURL, token string, now time.Time, random io.Reader) (string, error) {
	public, err := publicKey(signer)
	if err != nil {
		return "", err
	}
	if token == "" {
		return "", errors.New("dpop: a token is required")
	}
	target, err := proofURL(requestURL)
	if err != nil {
		return "", err
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}
	id := make([]byte, 16)
	if _, err := io.ReadFull(random, id); err != nil {
		return "", fmt.Errorf("dpop: make a proof id: %w", err)
	}
	point, err := public.Bytes()
	if err != nil || len(point) != 1+2*coordinateSize {
		return "", errors.New("dpop: the signer's public key cannot be encoded")
	}
	tokenHash := sha256.Sum256([]byte(token))

	header, err := json.Marshal(proofHeader{
		Type:      proofType,
		Algorithm: proofAlgorithm,
		Key: proofJWK{
			KeyType: "EC",
			Curve:   "P-256",
			X:       encode(point[1 : 1+coordinateSize]),
			Y:       encode(point[1+coordinateSize:]),
		},
	})
	if err != nil {
		return "", fmt.Errorf("dpop: encode the proof header: %w", err)
	}
	claims, err := json.Marshal(proofClaims{
		ID:        encode(id),
		Method:    method,
		URL:       target,
		IssuedAt:  now.Unix(),
		TokenHash: encode(tokenHash[:]),
	})
	if err != nil {
		return "", fmt.Errorf("dpop: encode the proof claims: %w", err)
	}
	signed := encode(header) + "." + encode(claims)
	signature, err := signRaw(signer, public, []byte(signed))
	if err != nil {
		return "", err
	}
	return signed + "." + encode(signature), nil
}

// SignRequest adds the DPoP header to a request that carries a Phase bearer
// token ("Authorization: Bearer <kind> <token>"). A request without one is
// left alone, and that is not an error. When the proof cannot be made the
// request is left without the header and the error says why.
func SignRequest(signer crypto.Signer, req *http.Request) error {
	if req == nil || req.URL == nil {
		return nil
	}
	token, ok := BearerToken(req.Header.Get("Authorization"))
	if !ok {
		return nil
	}
	proof, err := Proof(signer, req.Method, req.URL.String(), token)
	if err != nil {
		req.Header.Del(HeaderName)
		return err
	}
	req.Header.Set(HeaderName, proof)
	return nil
}

// BearerToken returns the token value of a Phase Authorization header, its
// third word, and whether the header is one.
func BearerToken(authorization string) (string, bool) {
	words := strings.Fields(authorization)
	if len(words) != 3 || !strings.EqualFold(words[0], "Bearer") {
		return "", false
	}
	return words[2], true
}

// SignRaw signs the SHA-256 digest of message and returns the signature as
// raw r||s: 64 bytes, each half big-endian and left-padded. It is the form
// every signature by a device key takes on the wire.
func SignRaw(signer crypto.Signer, message []byte) ([]byte, error) {
	public, err := publicKey(signer)
	if err != nil {
		return nil, err
	}
	return signRaw(signer, public, message)
}

func signRaw(signer crypto.Signer, public *ecdsa.PublicKey, message []byte) ([]byte, error) {
	digest := sha256.Sum256(message)
	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("dpop: sign: %w", err)
	}
	// ASN.1 first: it is what the standard library and most hardware stores
	// return. A candidate is only taken when it verifies, so a raw signature
	// that happens to parse as ASN.1 is still read the right way, and a
	// signer that returns something else never produces a proof.
	if raw, ok := rawFromASN1(signature); ok && verifyRaw(public, digest[:], raw) {
		return raw, nil
	}
	if len(signature) == 2*coordinateSize && verifyRaw(public, digest[:], signature) {
		return append([]byte(nil), signature...), nil
	}
	return nil, errors.New("dpop: the signer returned a signature that does not verify with its public key")
}

// rawFromASN1 reads an ASN.1 DER ECDSA signature and returns it as r||s.
func rawFromASN1(signature []byte) ([]byte, bool) {
	var parsed struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(signature, &parsed)
	if err != nil || len(rest) != 0 || parsed.R == nil || parsed.S == nil {
		return nil, false
	}
	if parsed.R.Sign() <= 0 || parsed.S.Sign() <= 0 ||
		parsed.R.BitLen() > 8*coordinateSize || parsed.S.BitLen() > 8*coordinateSize {
		return nil, false
	}
	raw := make([]byte, 2*coordinateSize)
	parsed.R.FillBytes(raw[:coordinateSize])
	parsed.S.FillBytes(raw[coordinateSize:])
	return raw, true
}

func verifyRaw(public *ecdsa.PublicKey, digest, raw []byte) bool {
	if len(raw) != 2*coordinateSize {
		return false
	}
	r := new(big.Int).SetBytes(raw[:coordinateSize])
	s := new(big.Int).SetBytes(raw[coordinateSize:])
	return ecdsa.Verify(public, digest, r, s)
}

func publicKey(signer crypto.Signer) (*ecdsa.PublicKey, error) {
	if signer == nil {
		return nil, errors.New("dpop: a signer is required")
	}
	public, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || public == nil || public.Curve != elliptic.P256() {
		return nil, errors.New("dpop: the signer must hold a P-256 key")
	}
	return public, nil
}

// proofURL is the request URL as the proof names it: without query, fragment
// or user information, otherwise as the client sends it.
func proofURL(requestURL string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(requestURL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", errors.New("dpop: the request URL must be absolute")
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	parsed.RawFragment = ""
	return parsed.String(), nil
}

func encode(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}
