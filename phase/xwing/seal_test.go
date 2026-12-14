package xwing

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

const sealTestContext = "phase-webauth-seal-v1\nZk3vN0qXh2s8Jc4LwP1tQg\npss"

// sealedByTheConsole holds values sealed by the Console's own sealing
// function, which runs on libsodium in the browser, to the key pair of seed
// 00 01 02 ... 1f.
type sealedByTheConsole struct {
	SessionID string
	Seed      string
	Values    []struct{ Field, Plaintext, Sealed string }
}

func TestOpensWhatTheConsoleSealed(t *testing.T) {
	fixture := loadVectors[sealedByTheConsole](t, "sealed_by_the_console.json")
	key := keyFromSeed(t, unhex(t, fixture.Seed))
	if len(fixture.Values) != 5 {
		t.Fatalf("read %d values, want 5", len(fixture.Values))
	}
	for _, value := range fixture.Values {
		context := "phase-webauth-seal-v1\n" + fixture.SessionID + "\n" + value.Field
		opened, err := key.Open(value.Sealed, context)
		if err != nil {
			t.Fatalf("%s %q: %v", value.Field, value.Plaintext, err)
		}
		if string(opened) != value.Plaintext {
			t.Errorf("%s: opened to %q, want %q", value.Field, opened, value.Plaintext)
		}
		// Sealed for one field of one request, and for nothing else.
		other := "email"
		if value.Field == "email" {
			other = "pss"
		}
		for name, wrong := range map[string]string{
			"the other field":       "phase-webauth-seal-v1\n" + fixture.SessionID + "\n" + other,
			"another login request": "phase-webauth-seal-v1\nAa1bB2cC3dD4eE5fF6gG7h\n" + value.Field,
			"no context":            "",
		} {
			if _, err := key.Open(value.Sealed, wrong); err == nil {
				t.Errorf("%s: opened for %s", value.Field, name)
			}
		}
	}
}

func TestSealAndOpenAgree(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, plaintext := range [][]byte{nil, []byte("x"), []byte("pss_user:v1:a token"), bytes.Repeat([]byte{0xff, 0x00}, 2000)} {
		sealed, err := Seal(plaintext, key.PublicKey(), sealTestContext)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(sealed, "ph:xw1:") {
			t.Fatalf("sealed value starts %q", sealed[:8])
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sealed, SealPrefix))
		if err != nil || len(raw) != CiphertextSize+24+len(plaintext)+16 {
			t.Fatalf("sealed value is %d bytes for %d of plaintext: %v", len(raw), len(plaintext), err)
		}
		if len(plaintext) > 8 && bytes.Contains(raw, plaintext) {
			t.Fatal("the sealed value carries the plaintext")
		}
		opened, err := key.Open(sealed, sealTestContext)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(opened, plaintext) {
			t.Fatalf("opened to %d bytes, want %d", len(opened), len(plaintext))
		}
	}

	// Sealing the same value twice never gives the same result.
	first, _ := Seal([]byte("same"), key.PublicKey(), sealTestContext)
	second, _ := Seal([]byte("same"), key.PublicKey(), sealTestContext)
	if first == second {
		t.Fatal("two seals of one value are the same")
	}
}

// unusedBitsSet spells the same bytes another way: a value whose length is
// not a multiple of three leaves bits in its last base64 character that
// carry nothing, and here one of them is set.
func unusedBitsSet(t *testing.T, sealed string) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	padding := len(sealed) - len(strings.TrimRight(sealed, "="))
	if padding == 0 {
		t.Fatal("this value has no unused bits to set")
	}
	last := len(sealed) - padding - 1
	index := strings.IndexByte(alphabet, sealed[last])
	return sealed[:last] + string(alphabet[index|1]) + sealed[last+1:]
}

func TestOpenRefusesWhatWasNotSealedForIt(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	// Twenty bytes, so the sealed value's base64 ends in padding.
	plaintext := []byte("pss_user:v1:a token!")
	sealed, err := Seal(plaintext, key.PublicKey(), sealTestContext)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(sealed, SealPrefix))
	encode := func(raw []byte) string { return SealPrefix + base64.StdEncoding.EncodeToString(raw) }
	flipped := func(at int) string {
		changed := bytes.Clone(raw)
		changed[at] ^= 0x01
		return encode(changed)
	}
	sealedForOther, _ := Seal(plaintext, other.PublicKey(), sealTestContext)

	refused := map[string]string{
		"sealed to another key":             sealedForOther,
		"a bit flipped in the ML-KEM part":  flipped(10),
		"a bit flipped in the X25519 part":  flipped(CiphertextSize - 1),
		"a bit flipped in the nonce":        flipped(CiphertextSize + 3),
		"a bit flipped in the box":          flipped(CiphertextSize + 24 + 2),
		"a bit flipped in the tag":          flipped(len(raw) - 1),
		"cut short":                         encode(raw[:len(raw)-1]),
		"only a ciphertext and a nonce":     encode(raw[:CiphertextSize+24]),
		"one byte short of an empty box":    encode(raw[:CiphertextSize+24+15]),
		"something added":                   encode(append(bytes.Clone(raw), 0)),
		"empty":                             "",
		"the prefix alone":                  SealPrefix,
		"no prefix":                         strings.TrimPrefix(sealed, SealPrefix),
		"the earlier login's prefix":        "ph:v1:" + strings.TrimPrefix(sealed, SealPrefix),
		"another version":                   "ph:xw2:" + strings.TrimPrefix(sealed, SealPrefix),
		"not base64":                        SealPrefix + "not base64!",
		"URL-safe base64":                   SealPrefix + base64.URLEncoding.EncodeToString(raw),
		"base64 without its padding":        strings.TrimRight(sealed, "="),
		"a line break in the base64":        sealed[:40] + "\n" + sealed[40:],
		"a line break after it":             sealed + "\n",
		"unused bits set in the last group": unusedBitsSet(t, sealed),
		"a space before it":                 " " + sealed,
		"the plaintext itself":              string(plaintext),
	}
	for name, value := range refused {
		// Padding may not be there to trim, in which case that case is the
		// good value and is skipped.
		if value == sealed {
			continue
		}
		if opened, err := key.Open(value, sealTestContext); err == nil {
			t.Errorf("%s: opened to %q", name, opened)
		}
	}
	if _, err := key.Open(sealed, sealTestContext+" "); err == nil {
		t.Error("opened with a different context")
	}
	// The good value still opens, so every refusal above was for its own reason.
	if opened, err := key.Open(sealed, sealTestContext); err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("the unchanged value did not open: %v", err)
	}
}

// Every refusal reads the same, so it tells a caller nothing about why.
func TestOpenGivesOneErrorForEveryRefusal(t *testing.T) {
	key, _ := GenerateKey()
	other, _ := GenerateKey()
	sealedForOther, _ := Seal([]byte("x"), other.PublicKey(), sealTestContext)
	for _, value := range []string{"", "ph:xw1:", "ph:xw1:AAAA", sealedForOther} {
		if _, err := key.Open(value, sealTestContext); err != errSealed {
			t.Errorf("Open(%.12q...) = %v, want the one refusal", value, err)
		}
	}
}

func TestSealRefusesAKeyOfTheWrongSize(t *testing.T) {
	if _, err := Seal([]byte("x"), make([]byte, 32), sealTestContext); err == nil {
		t.Fatal("sealed to an X25519-sized key")
	}
}
