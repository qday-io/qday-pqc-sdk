// Package pqc is a Go SDK for post-quantum signatures.
//
// It wraps [liboqs-go] (ML-DSA / FIPS 204 and other algorithms enabled in
// liboqs). Building requires CGO and a system liboqs installation.
//
// Sign and verify are independent flows. They share only algorithm names and
// encodings. A verifier never holds a secret key; a signer never verifies.
//
// Sign (secret key stays on this side):
//
//	signer, err := pqc.Generate(pqc.AlgMLDSA65)
//	if err != nil {
//		return err
//	}
//	defer signer.Clean()
//	sig, err := signer.Sign([]byte("hello pqc"))
//	// publish algorithm, message, signature, and signer.PublicKey()
//
// Verify (public key only; typically another process):
//
//	ok, err := pqc.Verify(alg, message, signature, publicKey)
//
// Reconstruct a signer from key bytes with [New]. Derive an ML-DSA key pair
// from a BIP-39 mnemonic with [GenerateFromMnemonic] (FIPS 204 KeyGen_internal
// in this package; sign still uses liboqs). Both belong to the sign flow.
//
// [liboqs-go]: https://github.com/open-quantum-safe/liboqs-go
package pqc
