package xwing

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The vectors are in testdata:
//
//   - xwing_spec_vectors.json holds the specification's own test vectors,
//     copied from its text.
//   - xwing_libsodium_vectors.json holds values computed by libsodium, the
//     library the Console's browser code uses: the cases of libsodium's own
//     test suite, 48 more from fixed seeds, ciphertexts with one bit flipped,
//     and awkward X25519 values. generate.js makes it.

type specVectors struct {
	Vectors []struct {
		Seed, Eseed, PK, CT, SS string
	}
}

type altered struct {
	At  int
	Xor byte
	SS  string
}

type libsodiumVectors struct {
	LibsodiumTestSuite []struct {
		Name, Seed, Eseed, PKPrefix, CTPrefix, SS, PK, CT string
	}
	Generated []struct {
		Seed, Eseed, PK, CT, SS string
		AlteredPostQuantum      altered
		AlteredClassical        altered
	}
	ClassicalEdgeCases struct {
		Seed, CT string
		Cases    []struct{ Name, Point, SS string }
	}
}

func loadVectors[T any](t *testing.T, name string) T {
	t.Helper()
	var vectors T
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

func unhex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func unbase64(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func keyFromSeed(t *testing.T, seed []byte) *PrivateKey {
	t.Helper()
	key, err := NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSizesAreTheSpecifications(t *testing.T) {
	if SeedSize != 32 || PublicKeySize != 1216 || CiphertextSize != 1120 || SharedSecretSize != 32 {
		t.Fatalf("sizes are %d, %d, %d, %d; the specification says 32, 1216, 1120, 32", SeedSize, PublicKeySize, CiphertextSize, SharedSecretSize)
	}
	if hex.EncodeToString(label[:]) != "5c2e2f2f5e5c" {
		t.Fatalf("the label is %x; the specification gives 5c2e2f2f5e5c", label)
	}
}

func TestSpecificationVectors(t *testing.T) {
	vectors := loadVectors[specVectors](t, "xwing_spec_vectors.json").Vectors
	if len(vectors) != 3 {
		t.Fatalf("read %d vectors, the specification has 3", len(vectors))
	}
	for i, vector := range vectors {
		key := keyFromSeed(t, unhex(t, vector.Seed))
		if !bytes.Equal(key.PublicKey(), unhex(t, vector.PK)) {
			t.Errorf("vector %d: the seed gave a different public key", i)
		}
		secret, err := key.Decapsulate(unhex(t, vector.CT))
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		if !bytes.Equal(secret, unhex(t, vector.SS)) {
			t.Errorf("vector %d: the ciphertext gave a different shared secret", i)
		}
	}
}

func TestLibsodiumTestSuiteVectors(t *testing.T) {
	vectors := loadVectors[libsodiumVectors](t, "xwing_libsodium_vectors.json").LibsodiumTestSuite
	if len(vectors) != 4 {
		t.Fatalf("read %d vectors, libsodium's test suite has 4", len(vectors))
	}
	for _, vector := range vectors {
		key := keyFromSeed(t, unhex(t, vector.Seed))
		publicKey, ciphertext := unbase64(t, vector.PK), unbase64(t, vector.CT)
		// The prefixes are the values in libsodium's test files.
		if !bytes.HasPrefix(key.PublicKey(), unhex(t, vector.PKPrefix)) || !bytes.Equal(key.PublicKey(), publicKey) {
			t.Errorf("%s: the seed gave a different public key", vector.Name)
		}
		if !bytes.HasPrefix(ciphertext, unhex(t, vector.CTPrefix)) {
			t.Fatalf("%s: the stored ciphertext is not the one in libsodium's test suite", vector.Name)
		}
		secret, err := key.Decapsulate(ciphertext)
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		if !bytes.Equal(secret, unhex(t, vector.SS)) {
			t.Errorf("%s: the ciphertext gave a different shared secret", vector.Name)
		}
	}
}

func TestMatchesLibsodiumOnGeneratedVectors(t *testing.T) {
	vectors := loadVectors[libsodiumVectors](t, "xwing_libsodium_vectors.json").Generated
	if len(vectors) != 48 {
		t.Fatalf("read %d vectors, want 48", len(vectors))
	}
	for i, vector := range vectors {
		key := keyFromSeed(t, unhex(t, vector.Seed))
		if !bytes.Equal(key.PublicKey(), unbase64(t, vector.PK)) {
			t.Errorf("vector %d: the seed gave a different public key from libsodium's", i)
		}
		ciphertext := unbase64(t, vector.CT)
		secret, err := key.Decapsulate(ciphertext)
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		if !bytes.Equal(secret, unhex(t, vector.SS)) {
			t.Errorf("vector %d: a different shared secret from libsodium's", i)
		}

		// One flipped bit, in either half: the same different secret that
		// libsodium arrives at, and never the real one.
		for name, flip := range map[string]altered{"ML-KEM half": vector.AlteredPostQuantum, "X25519 half": vector.AlteredClassical} {
			changed := bytes.Clone(ciphertext)
			changed[flip.At] ^= flip.Xor
			got, err := key.Decapsulate(changed)
			if err != nil {
				t.Fatalf("vector %d, bit flipped in the %s: %v", i, name, err)
			}
			if !bytes.Equal(got, unhex(t, flip.SS)) {
				t.Errorf("vector %d, bit flipped in the %s: a different result from libsodium's", i, name)
			}
			if bytes.Equal(got, secret) {
				t.Errorf("vector %d, bit flipped in the %s: still gave the real shared secret", i, name)
			}
		}
	}
}

func TestAwkwardX25519ValuesAreHandledAsLibsodiumHandlesThem(t *testing.T) {
	edge := loadVectors[libsodiumVectors](t, "xwing_libsodium_vectors.json").ClassicalEdgeCases
	key := keyFromSeed(t, unhex(t, edge.Seed))
	ciphertext := unbase64(t, edge.CT)
	refused, accepted := 0, 0
	for _, c := range edge.Cases {
		changed := bytes.Clone(ciphertext)
		copy(changed[CiphertextSize-x25519Size:], unhex(t, c.Point))
		secret, err := key.Decapsulate(changed)
		if c.SS == "rejected" {
			refused++
			if err == nil {
				t.Errorf("%s: libsodium refuses this ciphertext, and it was accepted", c.Name)
			}
			continue
		}
		accepted++
		if err != nil {
			t.Errorf("%s: libsodium accepts this ciphertext, and it was refused: %v", c.Name, err)
		} else if !bytes.Equal(secret, unhex(t, c.SS)) {
			t.Errorf("%s: a different shared secret from libsodium's", c.Name)
		}
	}
	// The points of low order are refused; values at or above the prime are
	// read the way X25519 reads them.
	if refused != 7 || accepted != 3 {
		t.Fatalf("%d refused and %d accepted, want 7 and 3", refused, accepted)
	}
}

func TestEncapsulateAndDecapsulateAgree(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(key.PublicKey()) != PublicKeySize {
		t.Fatalf("the public key is %d bytes", len(key.PublicKey()))
	}
	ciphertext, sent, err := Encapsulate(key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(ciphertext) != CiphertextSize || len(sent) != SharedSecretSize {
		t.Fatalf("the ciphertext is %d bytes and the secret %d", len(ciphertext), len(sent))
	}
	received, err := key.Decapsulate(ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sent, received) {
		t.Fatal("the two sides arrived at different secrets")
	}

	// Each encapsulation is new, and another key gets nothing from it.
	again, secretAgain, err := Encapsulate(key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(again, ciphertext) || bytes.Equal(secretAgain, sent) {
		t.Fatal("two encapsulations gave the same result")
	}
	other, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(other.PublicKey(), key.PublicKey()) {
		t.Fatal("two generated keys are the same")
	}
	if wrong, err := other.Decapsulate(ciphertext); err == nil && bytes.Equal(wrong, sent) {
		t.Fatal("another key recovered the secret")
	}
}

func TestThePublicKeyIsACopy(t *testing.T) {
	key := keyFromSeed(t, make([]byte, SeedSize))
	first := key.PublicKey()
	first[0] ^= 0xff
	if bytes.Equal(first, key.PublicKey()) {
		t.Fatal("changing the returned public key changed the key")
	}
}

func TestWrongSizesAreRefused(t *testing.T) {
	for _, size := range []int{0, 31, 33, 64} {
		if _, err := NewPrivateKey(make([]byte, size)); err == nil {
			t.Errorf("a seed of %d bytes was accepted", size)
		}
	}
	key := keyFromSeed(t, make([]byte, SeedSize))
	for _, size := range []int{0, 32, CiphertextSize - 1, CiphertextSize + 1} {
		if _, err := key.Decapsulate(make([]byte, size)); err == nil {
			t.Errorf("a ciphertext of %d bytes was accepted", size)
		}
	}
	for _, size := range []int{0, 32, PublicKeySize - 1, PublicKeySize + 1} {
		if _, _, err := Encapsulate(make([]byte, size)); err == nil {
			t.Errorf("a public key of %d bytes was accepted", size)
		}
	}
}

func TestAMalformedPublicKeyIsRefused(t *testing.T) {
	publicKey := keyFromSeed(t, make([]byte, SeedSize)).PublicKey()

	// An ML-KEM key whose numbers are out of range fails the check the
	// specification requires before encapsulating.
	outOfRange := bytes.Clone(publicKey)
	for i := 0; i < 96; i++ {
		outOfRange[i] = 0xff
	}
	if _, _, err := Encapsulate(outOfRange); err == nil {
		t.Error("an ML-KEM key with out-of-range values was accepted")
	}

	// An X25519 key of low order can only give an all-zero secret.
	lowOrder := bytes.Clone(publicKey)
	copy(lowOrder[PublicKeySize-x25519Size:], make([]byte, x25519Size))
	if _, _, err := Encapsulate(lowOrder); err == nil {
		t.Error("an all-zero X25519 key was accepted")
	}
}
