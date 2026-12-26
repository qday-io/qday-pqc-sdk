package pqc

import (
	"fmt"
	"strings"

	"github.com/open-quantum-safe/liboqs-go/oqs"
)

// Signature algorithm names this SDK accepts. Names are case-sensitive.
const (
	AlgMLDSA44 = "ML-DSA-44"
	AlgMLDSA65 = "ML-DSA-65"
	AlgMLDSA87 = "ML-DSA-87"

	AlgFalcon512        = "Falcon-512"
	AlgFalcon1024       = "Falcon-1024"
	AlgFalconPadded512  = "Falcon-padded-512"
	AlgFalconPadded1024 = "Falcon-padded-1024"

	// SLH-DSA (FIPS 205) pure parameter sets. Prehash and other liboqs names
	// are rejected by Generate, New, Verify, and GenerateFromMnemonic.
	AlgSLHDSAPureSHA2_128S  = "SLH_DSA_PURE_SHA2_128S"
	AlgSLHDSAPureSHA2_128F  = "SLH_DSA_PURE_SHA2_128F"
	AlgSLHDSAPureSHA2_192S  = "SLH_DSA_PURE_SHA2_192S"
	AlgSLHDSAPureSHA2_192F  = "SLH_DSA_PURE_SHA2_192F"
	AlgSLHDSAPureSHA2_256S  = "SLH_DSA_PURE_SHA2_256S"
	AlgSLHDSAPureSHA2_256F  = "SLH_DSA_PURE_SHA2_256F"
	AlgSLHDSAPureSHAKE_128S = "SLH_DSA_PURE_SHAKE_128S"
	AlgSLHDSAPureSHAKE_128F = "SLH_DSA_PURE_SHAKE_128F"
	AlgSLHDSAPureSHAKE_192S = "SLH_DSA_PURE_SHAKE_192S"
	AlgSLHDSAPureSHAKE_192F = "SLH_DSA_PURE_SHAKE_192F"
	AlgSLHDSAPureSHAKE_256S = "SLH_DSA_PURE_SHAKE_256S"
	AlgSLHDSAPureSHAKE_256F = "SLH_DSA_PURE_SHAKE_256F"
)

var supportedAlgorithmList = []string{
	AlgMLDSA44, AlgMLDSA65, AlgMLDSA87,
	AlgFalcon512, AlgFalcon1024, AlgFalconPadded512, AlgFalconPadded1024,
	AlgSLHDSAPureSHA2_128S, AlgSLHDSAPureSHA2_128F,
	AlgSLHDSAPureSHA2_192S, AlgSLHDSAPureSHA2_192F,
	AlgSLHDSAPureSHA2_256S, AlgSLHDSAPureSHA2_256F,
	AlgSLHDSAPureSHAKE_128S, AlgSLHDSAPureSHAKE_128F,
	AlgSLHDSAPureSHAKE_192S, AlgSLHDSAPureSHAKE_192F,
	AlgSLHDSAPureSHAKE_256S, AlgSLHDSAPureSHAKE_256F,
}

var supportedAlgorithms = func() map[string]struct{} {
	m := make(map[string]struct{}, len(supportedAlgorithmList))
	for _, alg := range supportedAlgorithmList {
		m[alg] = struct{}{}
	}
	return m
}()

// Version returns the linked liboqs version string.
func Version() string {
	return oqs.LiboqsVersion()
}

// SupportedAlgorithms returns the algorithms this SDK accepts.
func SupportedAlgorithms() []string {
	out := make([]string, len(supportedAlgorithmList))
	copy(out, supportedAlgorithmList)
	return out
}

// EnabledAlgorithms returns supported algorithms that are also enabled in this
// liboqs build. Names are case-sensitive.
func EnabledAlgorithms() []string {
	out := make([]string, 0, len(supportedAlgorithmList))
	for _, alg := range supportedAlgorithmList {
		if oqs.IsSigEnabled(alg) {
			out = append(out, alg)
		}
	}
	return out
}

// IsAlgorithmEnabled reports whether alg is in the SDK allowlist and enabled
// in this liboqs build.
func IsAlgorithmEnabled(alg string) bool {
	alg = strings.TrimSpace(alg)
	if _, ok := supportedAlgorithms[alg]; !ok {
		return false
	}
	return oqs.IsSigEnabled(alg)
}

func normalizeAlg(alg string) (string, error) {
	alg = strings.TrimSpace(alg)
	if alg == "" {
		return "", ErrAlgorithmRequired
	}
	if err := checkLiboqsVersion(); err != nil {
		return "", err
	}
	if _, ok := supportedAlgorithms[alg]; !ok {
		return "", fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, alg)
	}
	if !oqs.IsSigEnabled(alg) {
		return "", fmt.Errorf("%w: %q is not enabled in this liboqs", ErrUnsupportedAlgorithm, alg)
	}
	return alg, nil
}

func checkLiboqsVersion() error {
	v := strings.TrimSpace(oqs.LiboqsVersion())
	if v == "0.17" || strings.HasPrefix(v, "0.17.") || strings.HasPrefix(v, "0.17-") {
		return nil
	}
	return fmt.Errorf("%w: got %q", ErrLiboqsVersion, v)
}

// AlgorithmDetails returns parameters for alg without creating a key pair.
func AlgorithmDetails(alg string) (Details, error) {
	alg, err := normalizeAlg(alg)
	if err != nil {
		return Details{}, err
	}
	sig := oqs.Signature{}
	defer sig.Clean()
	if err := sig.Init(alg, nil); err != nil {
		return Details{}, fmt.Errorf("init algorithm %q: %w", alg, err)
	}
	return detailsFrom(sig.Details()), nil
}

// Details describes a signature algorithm (liboqs-go field names).
type Details struct {
	Name               string
	Version            string
	ClaimedNISTLevel   int
	IsEUFCMA           bool
	IsSUFCMA           bool
	SigWithCtxSupport  bool
	LengthPublicKey    int
	LengthSecretKey    int
	MaxLengthSignature int
}

func (d Details) String() string {
	return fmt.Sprintf(
		"Name: %s\nVersion: %s\nClaimed NIST level: %d\nIs EUF_CMA: %v\nIs SUF_CMA: %v\nContext string: %v\nLength public key (bytes): %d\nLength secret key (bytes): %d\nMax length signature (bytes): %d",
		d.Name,
		d.Version,
		d.ClaimedNISTLevel,
		d.IsEUFCMA,
		d.IsSUFCMA,
		d.SigWithCtxSupport,
		d.LengthPublicKey,
		d.LengthSecretKey,
		d.MaxLengthSignature,
	)
}

func detailsFrom(d oqs.SignatureDetails) Details {
	return Details{
		Name:               d.Name,
		Version:            d.Version,
		ClaimedNISTLevel:   d.ClaimedNISTLevel,
		IsEUFCMA:           d.IsEUFCMA,
		IsSUFCMA:           d.IsSUFCMA,
		SigWithCtxSupport:  d.SigWithCtxSupport,
		LengthPublicKey:    d.LengthPublicKey,
		LengthSecretKey:    d.LengthSecretKey,
		MaxLengthSignature: d.MaxLengthSignature,
	}
}
