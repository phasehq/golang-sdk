//go:build go1.26

package xwing

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// encapsulateDerand is the specification's EncapsulateDerand (section 5.4.1):
// the first 32 bytes of eseed drive ML-KEM-768, the last 32 are the one-time
// X25519 private key. It runs the package's own encapsulate.
func encapsulateDerand(t *testing.T, publicKey, eseed []byte) (ciphertext, sharedSecret []byte) {
	t.Helper()
	if len(eseed) != 64 {
		t.Fatalf("eseed is %d bytes", len(eseed))
	}
	oneTime, err := ecdh.X25519().NewPrivateKey(eseed[32:])
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, sharedSecret, err = encapsulate(publicKey, oneTime, func(key *mlkem.EncapsulationKey768) ([]byte, []byte, error) {
		return mlkemtest.Encapsulate768(key, eseed[:32])
	})
	if err != nil {
		t.Fatal(err)
	}
	return ciphertext, sharedSecret
}

// With the randomness fixed, encapsulation gives the specification's and
// libsodium's ciphertext and shared secret, byte for byte.
func TestEncapsulationMatchesTheVectors(t *testing.T) {
	type vector struct {
		name               string
		publicKey, eseed   []byte
		ciphertext, secret []byte
	}
	var vectors []vector
	for i, v := range loadVectors[specVectors](t, "xwing_spec_vectors.json").Vectors {
		vectors = append(vectors, vector{"specification vector " + string(rune('0'+i)), unhex(t, v.PK), unhex(t, v.Eseed), unhex(t, v.CT), unhex(t, v.SS)})
	}
	libsodium := loadVectors[libsodiumVectors](t, "xwing_libsodium_vectors.json")
	for _, v := range libsodium.LibsodiumTestSuite {
		vectors = append(vectors, vector{"libsodium " + v.Name, unbase64(t, v.PK), unhex(t, v.Eseed), unbase64(t, v.CT), unhex(t, v.SS)})
	}
	for _, v := range libsodium.Generated {
		vectors = append(vectors, vector{"libsodium seed " + v.Seed[:8], unbase64(t, v.PK), unhex(t, v.Eseed), unbase64(t, v.CT), unhex(t, v.SS)})
	}
	if len(vectors) != 3+4+48 {
		t.Fatalf("read %d vectors, want 55", len(vectors))
	}
	for _, v := range vectors {
		ciphertext, secret := encapsulateDerand(t, v.publicKey, v.eseed)
		if !bytes.Equal(ciphertext, v.ciphertext) {
			t.Errorf("%s: a different ciphertext", v.name)
		}
		if !bytes.Equal(secret, v.secret) {
			t.Errorf("%s: a different shared secret", v.name)
		}
	}
}

// Go's standard library has X-Wing inside its HPKE package. It does not hand
// out the shared secret, but it does turn a seed into a key pair, and that
// must be the same key pair.
func TestKeyGenerationMatchesTheStandardLibrary(t *testing.T) {
	var seeds [][]byte
	for _, v := range loadVectors[specVectors](t, "xwing_spec_vectors.json").Vectors {
		seeds = append(seeds, unhex(t, v.Seed))
	}
	for _, v := range loadVectors[libsodiumVectors](t, "xwing_libsodium_vectors.json").Generated {
		seeds = append(seeds, unhex(t, v.Seed))
	}
	for i, seed := range seeds {
		theirs, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(keyFromSeed(t, seed).PublicKey(), theirs.PublicKey().Bytes()) {
			t.Errorf("seed %d: a different public key from the standard library's", i)
		}
	}
}

// hpkeBox is the key and nonce HPKE derives from a KEM's shared secret for its
// first message (RFC 9180, section 5.1, base mode, HKDF-SHA256 and
// ChaCha20-Poly1305). The tests use it to exchange a message with the standard
// library's X-Wing, which works only when both sides hold the same secret.
func hpkeBox(t *testing.T, sharedSecret []byte) (cipher.AEAD, []byte) {
	t.Helper()
	kem := hpke.MLKEM768X25519().ID()
	suite := append([]byte("HPKE"), byte(kem>>8), byte(kem), 0x00, 0x01, 0x00, 0x03)
	extract := func(salt []byte, label string, input []byte) []byte {
		labeled := append(append(append([]byte("HPKE-v1"), suite...), label...), input...)
		out, err := hkdf.Extract(sha256.New, labeled, salt)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	expand := func(key []byte, label string, info []byte, length int) []byte {
		labeled := append(append(append([]byte{byte(length >> 8), byte(length)}, "HPKE-v1"...), suite...), label...)
		out, err := hkdf.Expand(sha256.New, key, string(append(labeled, info...)), length)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	context := append([]byte{0x00}, extract(nil, "psk_id_hash", nil)...)
	context = append(context, extract(nil, "info_hash", nil)...)
	secret := extract(sharedSecret, "secret", nil)
	aead, err := chacha20poly1305.New(expand(secret, "key", context, chacha20poly1305.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return aead, expand(secret, "base_nonce", context, chacha20poly1305.NonceSize)
}

// Go's standard library has X-Wing inside its HPKE package and does not hand
// out the shared secret. A message exchanged with it, in each direction, opens
// only when this package's secret is the standard library's secret.
func TestSharedSecretsMatchTheStandardLibrary(t *testing.T) {
	message := []byte("exchanged with the standard library's X-Wing")
	for i, v := range loadVectors[libsodiumVectors](t, "xwing_libsodium_vectors.json").Generated[:16] {
		seed := unhex(t, v.Seed)
		ours := keyFromSeed(t, seed)
		theirs, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
		if err != nil {
			t.Fatal(err)
		}

		// The standard library encapsulates and seals; this package decapsulates.
		theirPublic, err := hpke.MLKEM768X25519().NewPublicKey(ours.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := hpke.Seal(theirPublic, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), nil, message)
		if err != nil {
			t.Fatal(err)
		}
		secret, err := ours.Decapsulate(sealed[:CiphertextSize])
		if err != nil {
			t.Fatal(err)
		}
		aead, nonce := hpkeBox(t, secret)
		if opened, err := aead.Open(nil, nonce, sealed[CiphertextSize:], nil); err != nil || !bytes.Equal(opened, message) {
			t.Errorf("seed %d: Decapsulate did not arrive at the standard library's secret", i)
		}

		// This package encapsulates and seals; the standard library decapsulates.
		ciphertext, secret, err := Encapsulate(ours.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		aead, nonce = hpkeBox(t, secret)
		ourSealed := append(ciphertext, aead.Seal(nil, nonce, message, nil)...)
		if opened, err := hpke.Open(theirs, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), nil, ourSealed); err != nil || !bytes.Equal(opened, message) {
			t.Errorf("seed %d: the standard library did not arrive at Encapsulate's secret: %v", i, err)
		}
	}
}
