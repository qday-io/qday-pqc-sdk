package pqc

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/open-quantum-safe/liboqs-go/oqs"
	"github.com/tyler-smith/go-bip39"
	"golang.org/x/crypto/sha3"
)

const mnemonicDomain = "qday-pqc-sdk/v2/"

// NewMnemonic returns a new BIP-39 English mnemonic.
// words must be 12, 15, 18, 21, or 24.
func NewMnemonic(words int) (string, error) {
	bits, err := mnemonicEntropyBits(words)
	if err != nil {
		return "", err
	}
	entropy, err := bip39.NewEntropy(bits)
	if err != nil {
		return "", fmt.Errorf("mnemonic entropy: %w", err)
	}
	mnemonic, err := bip39.NewMnemonic(entropy)
	if err != nil {
		return "", fmt.Errorf("mnemonic: %w", err)
	}
	return mnemonic, nil
}

// ValidateMnemonic reports whether mnemonic is a valid BIP-39 English phrase.
func ValidateMnemonic(mnemonic string) error {
	if !bip39.IsMnemonicValid(mnemonic) {
		return ErrInvalidMnemonic
	}
	return nil
}

// GenerateFromMnemonic derives an ML-DSA key pair from a BIP-39 English mnemonic.
// passphrase is the optional BIP-39 passphrase; use "" when none is set.
//
// Only ML-DSA-44/65/87 are accepted. The BIP-39 seed is expanded with SHAKE256
// to the 32-byte FIPS 204 ξ, then this SDK runs KeyGen_internal(ξ) (Algorithm 6).
// Sign and verify still go through liboqs. The process-wide liboqs RNG is not
// modified, and no liboqs-internal C symbols are used.
//
// The same (mnemonic, passphrase, algorithm) tuple yields the same key pair.
// Word count must supply at least as much entropy as the algorithm’s NIST
// category: 12 words for ML-DSA-44, 18 for ML-DSA-65, 24 for ML-DSA-87.
func GenerateFromMnemonic(alg, mnemonic, passphrase string) (*Signer, error) {
	alg, err := normalizeAlg(alg)
	if err != nil {
		return nil, err
	}
	if !isMLDSA(alg) {
		return nil, fmt.Errorf("%w: %s", ErrMnemonicAlgorithm, alg)
	}
	if err := ValidateMnemonic(mnemonic); err != nil {
		return nil, err
	}
	if err := checkMnemonicEntropy(alg, mnemonic); err != nil {
		return nil, err
	}

	bip39Seed := bip39.NewSeed(mnemonic, passphrase)
	defer wipe(bip39Seed)

	xi := deriveMLDSASeed(alg, bip39Seed)
	defer wipe(xi)

	pk, sk, err := mlDSAKeypairFromSeed(alg, xi)
	if err != nil {
		return nil, err
	}
	defer wipe(sk)

	details, err := AlgorithmDetails(alg)
	if err != nil {
		return nil, err
	}
	s := &Signer{
		alg:       alg,
		secretKey: append([]byte(nil), sk...),
		publicKey: pk,
		details:   details,
	}
	if err := s.checkKeyPair(); err != nil {
		s.Clean()
		return nil, err
	}
	return s, nil
}

func isMLDSA(alg string) bool {
	switch alg {
	case AlgMLDSA44, AlgMLDSA65, AlgMLDSA87:
		return true
	default:
		return false
	}
}

func deriveMLDSASeed(alg string, bip39Seed []byte) []byte {
	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte(mnemonicDomain))
	_, _ = xof.Write([]byte(alg))
	_, _ = xof.Write([]byte{0})
	_, _ = xof.Write(bip39Seed)
	out := make([]byte, mlDSASeedLen)
	_, _ = xof.Read(out)
	return out
}

func checkMnemonicEntropy(alg, mnemonic string) error {
	bits, err := mnemonicEntropyBits(len(strings.Fields(mnemonic)))
	if err != nil {
		return err
	}
	need := minMnemonicEntropyBits(alg)
	if bits < need {
		return fmt.Errorf("%w: %d-bit mnemonic, %s needs %d bits", ErrMnemonicEntropy, bits, alg, need)
	}
	return nil
}

func minMnemonicEntropyBits(alg string) int {
	switch alg {
	case AlgMLDSA87:
		return 256
	case AlgMLDSA65:
		return 192
	default:
		return 128
	}
}

func mnemonicEntropyBits(words int) (int, error) {
	switch words {
	case 12:
		return 128, nil
	case 15:
		return 160, nil
	case 18:
		return 192, nil
	case 21:
		return 224, nil
	case 24:
		return 256, nil
	default:
		return 0, ErrInvalidWordCount
	}
}

func wipe(b []byte) {
	if len(b) == 0 {
		return
	}
	oqs.MemCleanse(b)
	runtime.KeepAlive(b)
}
