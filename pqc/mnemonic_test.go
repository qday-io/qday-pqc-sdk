package pqc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

const (
	testMnemonic12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	testMnemonic24 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
)

func TestNewMnemonic(t *testing.T) {
	for _, words := range []int{12, 15, 18, 21, 24} {
		mn, err := NewMnemonic(words)
		if err != nil {
			t.Fatalf("words=%d: %v", words, err)
		}
		if got := len(strings.Fields(mn)); got != words {
			t.Fatalf("words=%d: got %d tokens", words, got)
		}
		if err := ValidateMnemonic(mn); err != nil {
			t.Fatalf("words=%d: invalid mnemonic: %v", words, err)
		}
	}
}

func TestNewMnemonicRejectsWordCount(t *testing.T) {
	if _, err := NewMnemonic(11); !errors.Is(err, ErrInvalidWordCount) {
		t.Fatalf("got %v, want ErrInvalidWordCount", err)
	}
}

func TestValidateMnemonic(t *testing.T) {
	if err := ValidateMnemonic(testMnemonic12); err != nil {
		t.Fatal(err)
	}
	if err := ValidateMnemonic(testMnemonic24); err != nil {
		t.Fatal(err)
	}
	if err := ValidateMnemonic("not a mnemonic"); !errors.Is(err, ErrInvalidMnemonic) {
		t.Fatalf("got %v, want ErrInvalidMnemonic", err)
	}
}

func TestGenerateFromMnemonicDeterministic(t *testing.T) {
	for _, alg := range []string{AlgMLDSA44, AlgMLDSA65, AlgMLDSA87} {
		t.Run(alg, func(t *testing.T) {
			a, err := GenerateFromMnemonic(alg, testMnemonic24, "")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(a.Clean)
			b, err := GenerateFromMnemonic(alg, testMnemonic24, "")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(b.Clean)

			if !bytes.Equal(a.PublicKey(), b.PublicKey()) {
				t.Fatal("same mnemonic should yield the same public key")
			}
			if !bytes.Equal(a.SecretKey(), b.SecretKey()) {
				t.Fatal("same mnemonic should yield the same secret key")
			}

			msg := []byte("mnemonic sign")
			sig, err := a.Sign(msg)
			if err != nil {
				t.Fatal(err)
			}
			ok, err := Verify(a.Algorithm(), msg, sig, b.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			if !ok {
				t.Fatal("signature from first signer should verify with second public key")
			}
		})
	}
}

func TestGenerateFromMnemonicPassphraseChangesKey(t *testing.T) {
	plain, err := GenerateFromMnemonic(AlgMLDSA65, testMnemonic24, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(plain.Clean)
	secret, err := GenerateFromMnemonic(AlgMLDSA65, testMnemonic24, "pass")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secret.Clean)
	if bytes.Equal(plain.PublicKey(), secret.PublicKey()) {
		t.Fatal("passphrase should change the derived key")
	}
}

func TestGenerateFromMnemonicDifferentAlgorithms(t *testing.T) {
	a, err := GenerateFromMnemonic(AlgMLDSA44, testMnemonic24, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Clean)
	b, err := GenerateFromMnemonic(AlgMLDSA65, testMnemonic24, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Clean)
	if bytes.Equal(a.PublicKey(), b.PublicKey()) {
		t.Fatal("different algorithms should not share a public key")
	}
}

func TestGenerateFromMnemonicRejectsWeakEntropy(t *testing.T) {
	if _, err := GenerateFromMnemonic(AlgMLDSA65, testMnemonic12, ""); !errors.Is(err, ErrMnemonicEntropy) {
		t.Fatalf("ML-DSA-65: got %v, want ErrMnemonicEntropy", err)
	}
	if _, err := GenerateFromMnemonic(AlgMLDSA87, testMnemonic12, ""); !errors.Is(err, ErrMnemonicEntropy) {
		t.Fatalf("ML-DSA-87: got %v, want ErrMnemonicEntropy", err)
	}
	s, err := GenerateFromMnemonic(AlgMLDSA44, testMnemonic12, "")
	if err != nil {
		t.Fatalf("ML-DSA-44 should accept a 12-word mnemonic: %v", err)
	}
	t.Cleanup(s.Clean)
}

func TestGenerateFromMnemonicRejectsNonMLDSA(t *testing.T) {
	for _, alg := range []string{AlgFalcon512, AlgSLHDSAPureSHA2_128F} {
		if !IsAlgorithmEnabled(alg) {
			continue
		}
		if _, err := GenerateFromMnemonic(alg, testMnemonic24, ""); !errors.Is(err, ErrMnemonicAlgorithm) {
			t.Fatalf("%s: got %v, want ErrMnemonicAlgorithm", alg, err)
		}
	}
}

func TestGenerateFromMnemonicInvalid(t *testing.T) {
	if _, err := GenerateFromMnemonic(AlgMLDSA65, "not a mnemonic", ""); !errors.Is(err, ErrInvalidMnemonic) {
		t.Fatalf("got %v, want ErrInvalidMnemonic", err)
	}
	if _, err := GenerateFromMnemonic("", testMnemonic24, ""); !errors.Is(err, ErrAlgorithmRequired) {
		t.Fatalf("got %v, want ErrAlgorithmRequired", err)
	}
}

func TestGenerateFromMnemonicFIPS204Vector(t *testing.T) {
	// Same (mnemonic, alg) as the previous liboqs keypair_internal path.
	s, err := GenerateFromMnemonic(AlgMLDSA65, testMnemonic24, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Clean)
	pk, sk := s.PublicKey(), s.SecretKey()
	if got := hex.EncodeToString(sha256Sum(pk)); got != "cd6dc13965e07fb0d7c176ad62d662fee3394df1536a1e39f00b947cd6e1bba8" {
		t.Fatalf("public key sha256 = %s", got)
	}
	if got := hex.EncodeToString(sha256Sum(sk)); got != "dc24f4fe338a8af8301582f6d2e37dc1fda08241e6640db8d29200345fc7e188" {
		t.Fatalf("secret key sha256 = %s", got)
	}
	if got := hex.EncodeToString(pk[:32]); got != "80dfd50b9c923fb686cfac8c0fa5eb8878482e551459b5ef2e353b1772b9ec7c" {
		t.Fatalf("public key head = %s", got)
	}
}

func TestMLDSAKeypairFromSeedRejects(t *testing.T) {
	if _, _, err := mlDSAKeypairFromSeed(AlgFalcon512, make([]byte, mlDSASeedLen)); !errors.Is(err, ErrMnemonicAlgorithm) {
		t.Fatalf("got %v, want ErrMnemonicAlgorithm", err)
	}
	if _, _, err := mlDSAKeypairFromSeed(AlgMLDSA65, make([]byte, 16)); err == nil {
		t.Fatal("short seed should fail")
	}
}

func sha256Sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}
