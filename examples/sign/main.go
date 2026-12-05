package main

import (
	"flag"
	"fmt"
	"log"

	"github.com/qday-io/qday-pqc-sdk/pqc"
)

func main() {
	alg := flag.String("alg", "", "signature algorithm (required)")
	flag.Parse()

	signer, err := pqc.Generate(*alg)
	if err != nil {
		log.Fatal(err)
	}
	defer signer.Clean()

	msg := []byte("hello pqc")
	sig, err := signer.Sign(msg)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("algorithm=%s\n", signer.Algorithm())
	fmt.Printf("message_b64=%s\n", pqc.EncodeBase64(msg))
	fmt.Printf("public_key_b64=%s\n", pqc.EncodeBase64(signer.PublicKey()))
	fmt.Printf("signature_b64=%s\n", pqc.EncodeBase64(sig))
}
