package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"github.com/qday-io/qday-pqc-sdk/pqc"
)

func main() {
	alg := flag.String("alg", "", "signature algorithm (required)")
	message := flag.String("message", "", "UTF-8 message")
	messageB64 := flag.String("message-b64", "", "message as RFC 4648 Base64")
	publicKeyB64 := flag.String("public-key-b64", "", "public key as RFC 4648 Base64")
	signatureB64 := flag.String("signature-b64", "", "signature as RFC 4648 Base64")
	flag.Parse()

	if *alg == "" {
		log.Fatal(pqc.ErrAlgorithmRequired)
	}

	envelope, err := loadEnvelope(*alg, *message, *messageB64, *publicKeyB64, *signatureB64)
	if err != nil {
		log.Fatal(err)
	}

	msg, err := pqc.DecodeMessage(envelope.message, envelope.messageB64)
	if err != nil {
		log.Fatal(err)
	}
	pk, err := pqc.DecodeBase64("public_key_b64", envelope.publicKeyB64)
	if err != nil {
		log.Fatal(err)
	}
	sig, err := pqc.DecodeBase64("signature_b64", envelope.signatureB64)
	if err != nil {
		log.Fatal(err)
	}

	v, err := pqc.NewVerifier(envelope.alg, pk)
	if err != nil {
		log.Fatal(err)
	}
	ok, err := v.Verify(msg, sig)
	if err != nil {
		log.Fatal(err)
	}
	if !ok {
		log.Fatal("invalid signature")
	}
	fmt.Printf("algorithm=%s valid=%v\n", v.Algorithm(), ok)
}

type envelope struct {
	alg          string
	message      string
	messageB64   string
	publicKeyB64 string
	signatureB64 string
}

func loadEnvelope(alg, message, messageB64, publicKeyB64, signatureB64 string) (envelope, error) {
	out := envelope{
		alg:          alg,
		message:      message,
		messageB64:   messageB64,
		publicKeyB64: publicKeyB64,
		signatureB64: signatureB64,
	}
	if out.publicKeyB64 != "" && out.signatureB64 != "" && (out.message != "" || out.messageB64 != "") {
		return out, nil
	}

	parsed, err := parseEnvelope(os.Stdin)
	if err != nil {
		return envelope{}, err
	}
	if parsed.alg != "" && parsed.alg != out.alg {
		return envelope{}, fmt.Errorf("%w: flag %q envelope %q", pqc.ErrUnsupportedAlgorithm, out.alg, parsed.alg)
	}
	if out.message == "" && out.messageB64 == "" {
		out.message = parsed.message
		out.messageB64 = parsed.messageB64
	}
	if out.publicKeyB64 == "" {
		out.publicKeyB64 = parsed.publicKeyB64
	}
	if out.signatureB64 == "" {
		out.signatureB64 = parsed.signatureB64
	}
	if out.publicKeyB64 == "" || out.signatureB64 == "" || (out.message == "" && out.messageB64 == "") {
		return envelope{}, fmt.Errorf("verify needs -alg plus message, public_key_b64, and signature_b64 (flags or stdin from examples/sign)")
	}
	return out, nil
}

func parseEnvelope(r io.Reader) (envelope, error) {
	var out envelope
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "algorithm":
			out.alg = value
		case "message":
			out.message = value
		case "message_b64":
			out.messageB64 = value
		case "public_key_b64":
			out.publicKeyB64 = value
		case "signature_b64":
			out.signatureB64 = value
		}
	}
	if err := sc.Err(); err != nil {
		return envelope{}, err
	}
	return out, nil
}
