package xwing

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
)

// SealPrefix starts every value sealed to an X-Wing key.
const SealPrefix = "ph:xw1:"

// errSealed is the one answer for anything that does not open: a value that
// is not a sealed value, one sealed to another key or for another purpose,
// and one that was altered.
var errSealed = errors.New("xwing: the sealed value could not be opened")

// A sealed value is SealPrefix followed by the standard base64 of
//
//	X-Wing ciphertext (1120 bytes) || nonce (24 bytes) || XChaCha20-Poly1305 box
//
// The box's key is BLAKE2b-256, keyed with the X-Wing shared secret, over the
// context: a line of text that names what the value is for. Opening needs the
// same context, so a value sealed for one purpose does not open as another.

// Seal encrypts plaintext so that only the holder of publicKey can read it,
// and only when they open it with the same context.
func Seal(plaintext, publicKey []byte, context string) (string, error) {
	ciphertext, sharedSecret, err := Encapsulate(publicKey)
	if err != nil {
		return "", err
	}
	aead, err := sealingCipher(sharedSecret, context)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := make([]byte, 0, CiphertextSize+len(nonce)+len(plaintext)+chacha20poly1305.Overhead)
	sealed = append(sealed, ciphertext...)
	sealed = append(sealed, nonce...)
	sealed = aead.Seal(sealed, nonce, plaintext, nil)
	return SealPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Open reads a value that was sealed to this key with the same context.
func (k *PrivateKey) Open(sealed, context string) ([]byte, error) {
	encoded, ok := strings.CutPrefix(sealed, SealPrefix)
	if !ok {
		return nil, errSealed
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	// The decoder skips line breaks and lets unused bits be set. A sealed
	// value has one spelling, so anything that does not encode back to
	// itself is refused.
	if err != nil || base64.StdEncoding.EncodeToString(raw) != encoded {
		return nil, errSealed
	}
	if len(raw) < CiphertextSize+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, errSealed
	}
	sharedSecret, err := k.Decapsulate(raw[:CiphertextSize])
	if err != nil {
		return nil, errSealed
	}
	aead, err := sealingCipher(sharedSecret, context)
	if err != nil {
		return nil, errSealed
	}
	nonce := raw[CiphertextSize : CiphertextSize+chacha20poly1305.NonceSizeX]
	plaintext, err := aead.Open(nil, nonce, raw[CiphertextSize+chacha20poly1305.NonceSizeX:], nil)
	if err != nil {
		return nil, errSealed
	}
	return plaintext, nil
}

// sealingCipher derives the box's key from the shared secret and the context.
func sealingCipher(sharedSecret []byte, context string) (cipher.AEAD, error) {
	hash, err := blake2b.New256(sharedSecret)
	if err != nil {
		return nil, err
	}
	hash.Write([]byte(context))
	return chacha20poly1305.NewX(hash.Sum(nil))
}
