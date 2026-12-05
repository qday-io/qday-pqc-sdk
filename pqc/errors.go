package pqc

import "errors"

var (
	// ErrAlgorithmRequired is returned when the algorithm name is missing.
	ErrAlgorithmRequired = errors.New("algorithm is required")
	// ErrUnsupportedAlgorithm is returned when alg is not an explicit SDK
	// allowlist name, or is not enabled in this liboqs build.
	ErrUnsupportedAlgorithm = errors.New("unsupported algorithm")
	// ErrLiboqsVersion is returned when the linked liboqs is not 0.16.x.
	ErrLiboqsVersion = errors.New("liboqs 0.16.x required")
	// ErrMnemonicAlgorithm is returned when GenerateFromMnemonic is used with
	// an algorithm other than ML-DSA-44/65/87.
	ErrMnemonicAlgorithm = errors.New("mnemonic keygen supports ML-DSA only")
	// ErrInvalidKeyLength is returned when a key is not the size required by alg.
	ErrInvalidKeyLength = errors.New("invalid key length")
	// ErrKeyPairMismatch is returned when secretKey and publicKey are not a pair.
	ErrKeyPairMismatch = errors.New("secret key does not match public key")
	// ErrSignerCleaned is returned when Sign is called after Clean.
	ErrSignerCleaned = errors.New("signer has been cleaned")
	// ErrContextUnsupported is returned when a non-empty context string is used
	// with an algorithm that does not support it.
	ErrContextUnsupported = errors.New("algorithm does not support a context string")
	// ErrInvalidMnemonic is returned when a BIP-39 mnemonic is malformed.
	ErrInvalidMnemonic = errors.New("invalid mnemonic")
	// ErrInvalidWordCount is returned when NewMnemonic is given an unsupported length.
	ErrInvalidWordCount = errors.New("mnemonic word count must be 12, 15, 18, 21, or 24")
	// ErrMnemonicEntropy is returned when the mnemonic has less entropy than alg requires.
	ErrMnemonicEntropy = errors.New("mnemonic entropy is below the algorithm requirement")
)
