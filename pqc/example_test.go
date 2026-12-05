package pqc_test

import (
	"fmt"
	"log"

	"github.com/qday-io/qday-pqc-sdk/pqc"
)

func ExampleSigner_Sign() {
	signer, err := pqc.Generate(pqc.AlgMLDSA65)
	if err != nil {
		log.Fatal(err)
	}
	defer signer.Clean()

	sig, err := signer.Sign([]byte("hello pqc"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(signer.Algorithm())
	fmt.Println(len(sig) > 0)
	// Output:
	// ML-DSA-65
	// true
}

func ExampleVerify() {
	// Fixture from the sign flow; verify uses only public material.
	signer, err := pqc.Generate(pqc.AlgMLDSA65)
	if err != nil {
		log.Fatal(err)
	}
	defer signer.Clean()
	msg := []byte("hello pqc")
	sig, err := signer.Sign(msg)
	if err != nil {
		log.Fatal(err)
	}
	alg, pk := signer.Algorithm(), signer.PublicKey()

	ok, err := pqc.Verify(alg, msg, sig, pk)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ok)
	// Output: true
}

func ExampleNew() {
	first, err := pqc.Generate(pqc.AlgMLDSA65)
	if err != nil {
		log.Fatal(err)
	}
	defer first.Clean()

	signer, err := pqc.New(first.Algorithm(), first.SecretKey(), first.PublicKey())
	if err != nil {
		log.Fatal(err)
	}
	defer signer.Clean()

	sig, err := signer.Sign([]byte("hello pqc"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(signer.Algorithm())
	fmt.Println(len(sig) > 0)
	// Output:
	// ML-DSA-65
	// true
}
