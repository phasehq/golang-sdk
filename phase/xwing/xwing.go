// Package xwing implements X-Wing, the hybrid key encapsulation mechanism
// that runs ML-KEM-768 and X25519 side by side and hashes both results into
// one shared secret (draft-connolly-cfrg-xwing-kem). The secret stays safe
// while either of the two holds.
//
// The two halves and the hash come from Go's standard library. What this
// package adds is the specification's arrangement of them: how a seed becomes
// a key pair, how the two public keys and the two ciphertexts are laid end to
// end, and what goes into the final hash. Its tests hold every one of those to
// the specification's own test vectors and to values made by libsodium, the
// library the Console's browser code uses, so a key or a ciphertext from
// either side is read the same way by the other.
//
// A receiver makes a key pair and hands out its public key. A sender calls
// Encapsulate, or Seal for a whole value, and the receiver calls Decapsulate
// or Open. The Phase CLI's login is a receiver: a browser seals the new token
// to its one-time key.
package xwing

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"errors"
)

const (
	// SeedSize is the size of a private key as the specification stores it.
	SeedSize = 32
	// PublicKeySize is an ML-KEM-768 encapsulation key followed by an X25519
	// public key.
	PublicKeySize = mlkem.EncapsulationKeySize768 + x25519Size
	// CiphertextSize is an ML-KEM-768 ciphertext followed by the sender's
	// one-time X25519 public key.
	CiphertextSize = mlkem.CiphertextSize768 + x25519Size
	// SharedSecretSize is the size of the secret both sides arrive at.
	SharedSecretSize = 32

	x25519Size = 32
)

// label is XWingLabel, the six bytes the specification puts at the end of the
// combiner's input (section 5.3). They are the ASCII characters \./ /^\ and
// are there only to keep this hash apart from every other use of SHA3-256.
var label = [6]byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c}

var (
	errSeedSize       = errors.New("xwing: a private key seed is 32 bytes")
	errPublicKeySize  = errors.New("xwing: a public key is 1216 bytes")
	errCiphertextSize = errors.New("xwing: a ciphertext is 1120 bytes")
)

// PrivateKey is an X-Wing key pair.
type PrivateKey struct {
	postQuantum *mlkem.DecapsulationKey768
	classical   *ecdh.PrivateKey
	// publicKey is the ML-KEM-768 encapsulation key, then the X25519 public key.
	publicKey []byte
}

// GenerateKey makes a new key pair from the system's random source.
func GenerateKey() (*PrivateKey, error) {
	seed := make([]byte, SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return NewPrivateKey(seed)
}

// NewPrivateKey turns a 32-byte seed into its key pair, as the specification's
// expandDecapsulationKey does (section 5.2): SHAKE256 stretches the seed to 96
// bytes, of which the first 64 are the ML-KEM-768 seed and the last 32 the
// X25519 private key.
func NewPrivateKey(seed []byte) (*PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, errSeedSize
	}
	expanded := sha3.SumSHAKE256(seed, mlkem.SeedSize+x25519Size)
	postQuantum, err := mlkem.NewDecapsulationKey768(expanded[:mlkem.SeedSize])
	if err != nil {
		return nil, err
	}
	classical, err := ecdh.X25519().NewPrivateKey(expanded[mlkem.SeedSize:])
	if err != nil {
		return nil, err
	}
	publicKey := make([]byte, 0, PublicKeySize)
	publicKey = append(publicKey, postQuantum.EncapsulationKey().Bytes()...)
	publicKey = append(publicKey, classical.PublicKey().Bytes()...)
	return &PrivateKey{postQuantum: postQuantum, classical: classical, publicKey: publicKey}, nil
}

// PublicKey is the 1216 bytes a sender encapsulates to.
func (k *PrivateKey) PublicKey() []byte {
	return bytes.Clone(k.publicKey)
}

// Decapsulate recovers the shared secret from a ciphertext made for this key
// (section 5.5).
//
// A ciphertext that was altered gives a different secret, not an error: that
// is how ML-KEM answers one, so the caller learns of it when whatever the
// secret protects fails to open. The one refusal is an X25519 value that
// could only give an all-zero result, which libsodium refuses too.
func (k *PrivateKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != CiphertextSize {
		return nil, errCiphertextSize
	}
	postQuantumCiphertext := ciphertext[:mlkem.CiphertextSize768]
	classicalCiphertext := ciphertext[mlkem.CiphertextSize768:]

	postQuantumSecret, err := k.postQuantum.Decapsulate(postQuantumCiphertext)
	if err != nil {
		return nil, err
	}
	sender, err := ecdh.X25519().NewPublicKey(classicalCiphertext)
	if err != nil {
		return nil, err
	}
	classicalSecret, err := k.classical.ECDH(sender)
	if err != nil {
		return nil, err
	}
	return combine(postQuantumSecret, classicalSecret, classicalCiphertext, k.classical.PublicKey().Bytes()), nil
}

// Encapsulate makes a fresh shared secret for the holder of publicKey, and
// the ciphertext that lets them recover it (section 5.4).
func Encapsulate(publicKey []byte) (ciphertext, sharedSecret []byte, err error) {
	oneTime, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return encapsulate(publicKey, oneTime, func(key *mlkem.EncapsulationKey768) (sharedKey, ciphertext []byte, err error) {
		sharedKey, ciphertext = key.Encapsulate()
		return sharedKey, ciphertext, nil
	})
}

// encapsulate is Encapsulate with its two sources of randomness handed in, so
// the tests can run it on the fixed inputs of the published test vectors.
func encapsulate(
	publicKey []byte,
	oneTime *ecdh.PrivateKey,
	postQuantumEncapsulate func(*mlkem.EncapsulationKey768) (sharedKey, ciphertext []byte, err error),
) (ciphertext, sharedSecret []byte, err error) {
	if len(publicKey) != PublicKeySize {
		return nil, nil, errPublicKeySize
	}
	// NewEncapsulationKey768 runs the check of the key that the specification
	// requires before encapsulating (FIPS 203, section 7.2).
	postQuantumKey, err := mlkem.NewEncapsulationKey768(publicKey[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, nil, err
	}
	classicalKeyBytes := publicKey[mlkem.EncapsulationKeySize768:]
	classicalKey, err := ecdh.X25519().NewPublicKey(classicalKeyBytes)
	if err != nil {
		return nil, nil, err
	}

	postQuantumSecret, postQuantumCiphertext, err := postQuantumEncapsulate(postQuantumKey)
	if err != nil {
		return nil, nil, err
	}
	classicalCiphertext := oneTime.PublicKey().Bytes()
	classicalSecret, err := oneTime.ECDH(classicalKey)
	if err != nil {
		return nil, nil, err
	}

	ciphertext = make([]byte, 0, CiphertextSize)
	ciphertext = append(ciphertext, postQuantumCiphertext...)
	ciphertext = append(ciphertext, classicalCiphertext...)
	return ciphertext, combine(postQuantumSecret, classicalSecret, classicalCiphertext, classicalKeyBytes), nil
}

// combine is the specification's Combiner (section 5.3): SHA3-256 over the
// ML-KEM-768 secret, the X25519 secret, the X25519 ciphertext, the X25519
// public key and the label, in that order.
func combine(postQuantumSecret, classicalSecret, classicalCiphertext, classicalPublicKey []byte) []byte {
	input := make([]byte, 0, mlkem.SharedKeySize+3*x25519Size+len(label))
	input = append(input, postQuantumSecret...)
	input = append(input, classicalSecret...)
	input = append(input, classicalCiphertext...)
	input = append(input, classicalPublicKey...)
	input = append(input, label[:]...)
	sum := sha3.Sum256(input)
	return sum[:]
}
