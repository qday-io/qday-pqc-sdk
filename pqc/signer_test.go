package pqc

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

func TestSignTwiceStillVerifies(t *testing.T) {
	s, err := Generate(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Clean)
	for i, msg := range [][]byte{[]byte("first"), []byte("second")} {
		sig, err := s.Sign(msg)
		if err != nil {
			t.Fatalf("sign %d: %v", i, err)
		}
		ok, err := Verify(s.Algorithm(), msg, sig, s.PublicKey())
		if err != nil {
			t.Fatalf("verify %d: %v", i, err)
		}
		if !ok {
			t.Fatalf("expected signature %d to verify", i)
		}
	}
}

func TestSignVerify(t *testing.T) {
	testSignVerifyAlg(t, AlgMLDSA65)
}

func TestSignVerifyFalcon512(t *testing.T) {
	testSignVerifyAlg(t, AlgFalcon512)
}

func TestSignVerifyFalconPadded512(t *testing.T) {
	testSignVerifyAlg(t, AlgFalconPadded512)
}

func TestSignVerifySLHDSAPureSHA2_128F(t *testing.T) {
	testSignVerifyAlg(t, AlgSLHDSAPureSHA2_128F)
}

func testSignVerifyAlg(t *testing.T, alg string) {
	t.Helper()
	if !IsAlgorithmEnabled(alg) {
		t.Skipf("%s is not enabled in this liboqs build", alg)
	}
	msg := []byte("pqc sign/verify test")

	s, err := Generate(alg)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	t.Cleanup(s.Clean)
	if len(s.PublicKey()) == 0 {
		t.Fatal("expected non-empty public key")
	}
	if s.Details().Name != alg {
		t.Fatalf("details name = %q, want %q", s.Details().Name, alg)
	}

	sig, err := s.Sign(msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(sig) == 0 {
		t.Fatal("expected non-empty signature")
	}

	ok, err := Verify(alg, msg, sig, s.PublicKey())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !ok {
		t.Fatal("expected valid signature")
	}

	v, err := NewVerifier(alg, s.PublicKey())
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	ok, err = v.Verify(msg, sig)
	if err != nil {
		t.Fatalf("Verifier.Verify: %v", err)
	}
	if !ok {
		t.Fatal("expected verifier to accept signature")
	}

	tampered := append([]byte(nil), msg...)
	tampered[0] ^= 0x01
	ok, err = Verify(alg, tampered, sig, s.PublicKey())
	if err != nil {
		t.Fatalf("Verify tampered: %v", err)
	}
	if ok {
		t.Fatal("expected tampered message to fail verification")
	}
}

func TestNewRoundTrip(t *testing.T) {
	first, err := Generate(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.Clean)

	second, err := New(first.Algorithm(), first.SecretKey(), first.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(second.Clean)

	msg := []byte("round-trip")
	sig, err := first.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.PublicKey(), second.PublicKey()) {
		t.Fatal("reconstructed public key mismatch")
	}
	ok, err := Verify(second.Algorithm(), msg, sig, second.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("signature should verify with reconstructed signer")
	}
}

func TestNewDoesNotWipeCallerSecretKey(t *testing.T) {
	s, err := Generate(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Clean)
	sk := s.SecretKey()
	pk := s.PublicKey()
	copySK := append([]byte(nil), sk...)

	loaded, err := New(s.Algorithm(), sk, pk)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(loaded.Clean)
	if !bytes.Equal(sk, copySK) {
		t.Fatal("New must not wipe the caller secret key buffer")
	}
}

func TestNewRejectsMismatchedKeyPair(t *testing.T) {
	a, err := Generate(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Clean)
	b, err := Generate(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Clean)
	if _, err := New(a.Algorithm(), a.SecretKey(), b.PublicKey()); !errors.Is(err, ErrKeyPairMismatch) {
		t.Fatalf("got %v, want ErrKeyPairMismatch", err)
	}
}

func TestNewRejectsWrongKeyLength(t *testing.T) {
	s, err := Generate(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Clean)
	if _, err := New(s.Algorithm(), s.SecretKey()[:1], s.PublicKey()); !errors.Is(err, ErrInvalidKeyLength) {
		t.Fatalf("secret key: got %v, want ErrInvalidKeyLength", err)
	}
	if _, err := New(s.Algorithm(), s.SecretKey(), s.PublicKey()[:1]); !errors.Is(err, ErrInvalidKeyLength) {
		t.Fatalf("public key: got %v, want ErrInvalidKeyLength", err)
	}
}

func TestGenerateRequiresAlgorithm(t *testing.T) {
	if _, err := Generate(""); !errors.Is(err, ErrAlgorithmRequired) {
		t.Fatalf("got %v, want ErrAlgorithmRequired", err)
	}
	if _, err := Generate("   "); !errors.Is(err, ErrAlgorithmRequired) {
		t.Fatalf("got %v, want ErrAlgorithmRequired", err)
	}
}

func TestNewRequiresAlgorithm(t *testing.T) {
	if _, err := New("", []byte{1}, []byte{1}); !errors.Is(err, ErrAlgorithmRequired) {
		t.Fatalf("got %v, want ErrAlgorithmRequired", err)
	}
}

func TestVerifyRequiresAlgorithm(t *testing.T) {
	if _, err := Verify("", []byte("m"), []byte{1}, []byte{1}); !errors.Is(err, ErrAlgorithmRequired) {
		t.Fatalf("Verify: got %v, want ErrAlgorithmRequired", err)
	}
	if _, err := NewVerifier("", []byte{1}); !errors.Is(err, ErrAlgorithmRequired) {
		t.Fatalf("NewVerifier: got %v, want ErrAlgorithmRequired", err)
	}
	v := &Verifier{}
	if _, err := v.Verify([]byte("m"), []byte{1}); !errors.Is(err, ErrAlgorithmRequired) {
		t.Fatalf("Verifier: got %v, want ErrAlgorithmRequired", err)
	}
}

func TestSignRequiresAlgorithm(t *testing.T) {
	s := &Signer{secretKey: []byte{1}}
	if _, err := s.Sign([]byte("x")); !errors.Is(err, ErrAlgorithmRequired) {
		t.Fatalf("got %v, want ErrAlgorithmRequired", err)
	}
}

func TestGenerateUnknownAlgorithm(t *testing.T) {
	if _, err := Generate("not-a-real-algorithm"); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("got %v, want ErrUnsupportedAlgorithm", err)
	}
}

func TestGenerateRejectsOffListAlgorithm(t *testing.T) {
	if _, err := Generate("MAYO-1"); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("got %v, want ErrUnsupportedAlgorithm", err)
	}
	if _, err := Generate("SLH_DSA_SHA2_256_PREHASH_SHA2_128F"); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("prehash: got %v, want ErrUnsupportedAlgorithm", err)
	}
	if IsAlgorithmEnabled("MAYO-1") {
		t.Fatal("off-list algorithm should not report as enabled")
	}
}

func TestSignAfterClean(t *testing.T) {
	s, err := Generate(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	s.Clean()
	if _, err := s.Sign([]byte("x")); !errors.Is(err, ErrSignerCleaned) {
		t.Fatalf("got %v, want ErrSignerCleaned", err)
	}
}

func TestSignConcurrent(t *testing.T) {
	s, err := Generate(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Clean)

	const n = 8
	var wg sync.WaitGroup
	errCh := make(chan error, n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			msg := []byte{byte(i)}
			sig, err := s.Sign(msg)
			if err != nil {
				errCh <- err
				return
			}
			ok, err := Verify(s.Algorithm(), msg, sig, s.PublicKey())
			if err != nil {
				errCh <- err
				return
			}
			if !ok {
				errCh <- errors.New("signature did not verify")
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestSignVerifyWithContext(t *testing.T) {
	s, err := Generate(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Clean)
	if !s.Details().SigWithCtxSupport {
		t.Fatal("ML-DSA-65 should support a context string")
	}

	msg := []byte("context message")
	ctx := []byte("qday-pqc-sdk")
	sig, err := s.SignWithContext(msg, ctx)
	if err != nil {
		t.Fatal(err)
	}

	ok, err := VerifyWithContext(s.Algorithm(), msg, sig, ctx, s.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected context signature to verify")
	}

	ok, err = VerifyWithContext(s.Algorithm(), msg, sig, []byte("other"), s.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("expected wrong context to fail verification")
	}

	v, err := NewVerifier(s.Algorithm(), s.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	ok, err = v.VerifyWithContext(msg, sig, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected Verifier context check to succeed")
	}
}

func TestSignWithContextUnsupported(t *testing.T) {
	s, err := Generate(AlgFalcon512)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Clean)
	if s.Details().SigWithCtxSupport {
		t.Skip("this Falcon-512 build supports context strings")
	}
	if _, err := s.SignWithContext([]byte("x"), []byte("ctx")); !errors.Is(err, ErrContextUnsupported) {
		t.Fatalf("got %v, want ErrContextUnsupported", err)
	}
}

func TestEnabledAlgorithms(t *testing.T) {
	supported := SupportedAlgorithms()
	if len(supported) == 0 {
		t.Fatal("expected supported algorithms")
	}
	algs := EnabledAlgorithms()
	if len(algs) == 0 {
		t.Fatal("expected enabled algorithms")
	}
	allow := make(map[string]struct{}, len(supported))
	for _, alg := range supported {
		allow[alg] = struct{}{}
	}
	for _, alg := range algs {
		if _, ok := allow[alg]; !ok {
			t.Fatalf("EnabledAlgorithms returned off-list %q", alg)
		}
	}
	if !IsAlgorithmEnabled(AlgMLDSA65) {
		t.Fatal("ML-DSA-65 should be enabled")
	}
	if IsAlgorithmEnabled("") {
		t.Fatal("empty algorithm should not be enabled")
	}
	if err := checkLiboqsVersion(); err != nil {
		t.Fatal(err)
	}

	d, err := AlgorithmDetails(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != AlgMLDSA65 || d.LengthPublicKey == 0 || d.LengthSecretKey == 0 {
		t.Fatalf("unexpected details: %+v", d)
	}
	if _, err := AlgorithmDetails(""); !errors.Is(err, ErrAlgorithmRequired) {
		t.Fatalf("got %v, want ErrAlgorithmRequired", err)
	}
	if _, err := AlgorithmDetails("MAYO-1"); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("got %v, want ErrUnsupportedAlgorithm", err)
	}
}
