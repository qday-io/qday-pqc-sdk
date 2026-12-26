# qday-pqc-sdk

Go SDK for post-quantum **sign** and **verify**. It does not implement the algorithms itself: every `Generate` / `Sign` / `Verify` call goes through [liboqs](https://github.com/open-quantum-safe/liboqs) (C) via [liboqs-go](https://github.com/open-quantum-safe/liboqs-go) v0.17.0 (ML-DSA / FIPS 204, SLH-DSA / FIPS 205, Falcon, and others).

```
pqc/                 keygen, sign, verify, mnemonic, encodings
examples/sign/       sign flow: generate keys and sign
examples/verify/     verify flow: public key only
examples/mnemonic/   sign flow: BIP-39 mnemonic → ML-DSA key pair, then sign (ML-DSA only)
```

Sign and verify are independent processes. The signer publishes algorithm, message, signature, and public key. The verifier never sees a secret key.

```bash
go run ./examples/sign -alg ML-DSA-65 | go run ./examples/verify -alg ML-DSA-65
```

The algorithm must be passed explicitly on both sides. Empty or unknown names return `pqc.ErrAlgorithmRequired` / `pqc.ErrUnsupportedAlgorithm`.

Any machine or container that **builds or runs** code importing this module must have a matching liboqs shared library. Pure-Go `go get` is not enough.

## liboqs

### What you need

| Piece | Role |
| --- | --- |
| liboqs **0.17.x** | C library (`liboqs.so` / `liboqs.dylib`) that performs keygen, sign, verify |
| `oqs/oqs.h` | Headers used at **compile** time (CGO) |
| pkg-config + `liboqs-go.pc` | Tells CGO where those headers and libs are |
| `CGO_ENABLED=1` | Required; this SDK cannot build with CGO off |
| Runtime loader path | Process must find `liboqs` when the binary starts |

Use **liboqs 0.17**, the same series as `liboqs-go v0.17.0`. A different major/minor can fail at link time or reject algorithm names (Dilithium and SPHINCS+ names are not valid in 0.17).

Check the library your process actually loaded:

```go
fmt.Println(pqc.Version())            // liboqs version string
fmt.Println(pqc.EnabledAlgorithms())  // signature names compiled into that build
```

### Install the C library

**macOS (Homebrew)**

```bash
brew install liboqs pkgconf openssl@3
```

Headers and dylib typically land in `/opt/homebrew` (Apple Silicon) or `/usr/local` (Intel). Confirm the bottle is **0.17.x**.

**Linux (from source, recommended)**

Needs a C compiler, CMake, Ninja or Make, and OpenSSL headers (`libssl-dev` on Debian/Ubuntu).

```bash
git clone --depth 1 --branch 0.17.0 https://github.com/open-quantum-safe/liboqs.git
cmake -S liboqs -B liboqs/build -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=ON \
    -DCMAKE_INSTALL_PREFIX=/usr/local
cmake --build liboqs/build --parallel
sudo cmake --install liboqs/build
sudo ldconfig
```

Change `CMAKE_INSTALL_PREFIX` if you cannot install into `/usr/local`. Then use that prefix in `liboqs-go.pc` and in `LD_LIBRARY_PATH`.

### Runtime: finding `liboqs`

Compile-time pkg-config does **not** automatically make the dynamic linker find the library.

| Platform | Typical fix |
| --- | --- |
| Linux | `sudo ldconfig` after install to `/usr/local/lib`, or `export LD_LIBRARY_PATH=/usr/local/lib` |
| macOS Homebrew | Usually works via the dylib install name; if not, `export DYLD_LIBRARY_PATH=/opt/homebrew/lib` |
| Docker | Install liboqs in **both** the build stage (headers + `.so`) and the runtime stage (`.so`). Run `ldconfig` or set `LD_LIBRARY_PATH`. |

If the binary starts and then errors on `liboqs.so.0` / `liboqs.dylib`, the runtime path is wrong, not the Go import.

### CGO: `liboqs-go.pc`

liboqs-go contains `#cgo pkg-config: liboqs-go`. At `go build` / `go test`, pkg-config must resolve a file named `liboqs-go.pc` whose include and lib paths match **this** install. Do not reuse a `.pc` from another machine.

Confirm:

```bash
pkg-config --cflags --libs liboqs-go
```

You should see `-I…/include` and `-L… -loqs`. If pkg-config says the package was not found, `PKG_CONFIG_PATH` is wrong.

**Linux** (liboqs in `/usr/local`): after `go mod download`, liboqs-go already ships a `.pc` for that prefix:

```bash
export PKG_CONFIG_PATH="$(go env GOMODCACHE)/github.com/open-quantum-safe/liboqs-go@v0.17.0/.config${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export CGO_ENABLED=1
export LD_LIBRARY_PATH="/usr/local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
```

**macOS (Homebrew, Apple Silicon):**

```bash
mkdir -p "$HOME/.local/lib/pkgconfig"
cat > "$HOME/.local/lib/pkgconfig/liboqs-go.pc" <<'EOF'
prefix=/opt/homebrew
Name: liboqs-go
Description: Go bindings for liboqs
Version: 0.17.0
Cflags: -I${prefix}/include
Ldflags: '-extldflags "-Wl,-stack_size -Wl,0x1000000"'
Libs: -L${prefix}/lib -loqs -L${prefix}/opt/openssl@3/lib -lcrypto
EOF
export PKG_CONFIG_PATH="$HOME/.local/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export CGO_ENABLED=1
# If link fails with a macOS version mismatch against the Homebrew bottle:
# export MACOSX_DEPLOYMENT_TARGET=26.0
```

On Intel Homebrew, use `prefix=/usr/local`. After changing a `.pc` file, run `go clean -cache` so CGO picks it up.

### Docker / third-party images

Install liboqs in the image (source build as above). Write a `liboqs-go.pc` whose paths match that image prefix. Set `PKG_CONFIG_PATH` and `CGO_ENABLED=1` for the Go build. Copy `liboqs.so*` into the runtime image and run `ldconfig` (or set `LD_LIBRARY_PATH`). You do not copy anything from this repository’s tree for pkg-config.

## Install this SDK

```bash
go get github.com/qday-io/qday-pqc-sdk
```

Requires Go 1.21+ and the liboqs setup above. Then:

```bash
make vet
make test
make example
```

## Usage

### Sign

Secret key stays in this process. Publish algorithm, message, signature, and public key.

```go
signer, err := pqc.Generate(pqc.AlgMLDSA65)
if err != nil {
	log.Fatal(err)
}
defer signer.Clean()

sig, err := signer.Sign([]byte("hello pqc"))
if err != nil {
	log.Fatal(err)
}
```

From a BIP-39 mnemonic (optional passphrase; `""` if unused):

```go
mnemonic, err := pqc.NewMnemonic(24)
signer, err := pqc.GenerateFromMnemonic(pqc.AlgMLDSA65, mnemonic, "")
```

> **Mnemonic is ML-DSA only.** `GenerateFromMnemonic` accepts `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`. Falcon, Falcon-padded, and SLH-DSA are valid for `Generate` / `Sign` / `Verify`, but **not** for mnemonic derivation — they return `pqc.ErrMnemonicAlgorithm`. The allowlist below is not the mnemonic allowlist.

The BIP-39 seed is reduced to the FIPS 204 32-byte ξ and expanded with `KeyGen_internal` in this SDK (not a liboqs-internal symbol). Entropy must match the algorithm: 12 words for `ML-DSA-44`, 18 for `ML-DSA-65`, 24 for `ML-DSA-87`. Too few words returns `pqc.ErrMnemonicEntropy`. The same mnemonic, passphrase, and algorithm reproduce the same key pair. `pqc.ValidateMnemonic` checks a phrase before deriving. Rebuild a signer from existing key bytes with `pqc.New(alg, secretKey, publicKey)`; a secret/public mismatch returns `pqc.ErrKeyPairMismatch`. `New` copies the secret key and does not wipe the caller’s buffer. ML-DSA context strings use `SignWithContext`. Call `signer.Clean()` when finished so the secret key is wiped. The linked liboqs must be 0.17.x.

### Verify

Public key only. This process does not generate keys or hold a secret key.

```go
ok, err := pqc.Verify(alg, message, signature, publicKey)
if err != nil {
	log.Fatal(err)
}
```

Or `pqc.NewVerifier(alg, publicKey)` when the same public key is used more than once. Use `VerifyWithContext` when the signer used `SignWithContext`.

| Flow | API | Description |
| --- | --- | --- |
| Sign | `pqc.Generate` | New key pair (liboqs random keygen) |
| Sign | `pqc.NewMnemonic` | New BIP-39 English mnemonic (12–24 words) |
| Sign | `pqc.GenerateFromMnemonic` | ML-DSA key pair from mnemonic + optional passphrase |
| Sign | `pqc.ValidateMnemonic` | Check a BIP-39 phrase |
| Sign | `pqc.New` | Reconstruct from secret and public key bytes |
| Sign | `(*Signer).Sign` | Detached signature (liboqs sign) |
| Sign | `(*Signer).SignWithContext` | Detached signature with a context string |
| Sign | `(*Signer).Clean` | Zero the in-memory secret key |
| Verify | `pqc.Verify` / `pqc.NewVerifier` | Verify a signature (liboqs verify) |
| Verify | `pqc.VerifyWithContext` | Verify with the same context string used at sign time |
| Either | `pqc.AlgorithmDetails` | Key and signature sizes for an algorithm, no key pair |
| Either | `pqc.Version` | Linked liboqs version |
| Either | `pqc.SupportedAlgorithms` | Algorithms this SDK accepts |
| Either | `pqc.EnabledAlgorithms` | Supported algorithms also enabled in this liboqs build |
| Either | `pqc.EncodeBase64` / `DecodeBase64` | RFC 4648 encodings for keys and signatures |

The `alg` argument is required and must be one of the constants below (or the matching string). Empty returns `pqc.ErrAlgorithmRequired`. Any other name, or a listed name compiled out of this liboqs, returns `pqc.ErrUnsupportedAlgorithm`. There is no default algorithm.

## Algorithms

Only the following names are accepted. Callers must pass one explicitly.

`Generate`, `New`, `Sign`, and `Verify` accept every name in this section (when enabled in the linked liboqs). **`GenerateFromMnemonic` does not:** it only accepts the three ML-DSA rows. Falcon and SLH-DSA return `pqc.ErrMnemonicAlgorithm`.

**ML-DSA (FIPS 204)** — the only family that supports BIP-39 mnemonic keygen

| Constant | Value | NIST category | Notes |
| --- | --- | --- | --- |
| `pqc.AlgMLDSA44` | `ML-DSA-44` | 2 | Smaller keys/signatures; mnemonic OK (12+ words) |
| `pqc.AlgMLDSA65` | `ML-DSA-65` | 3 | Balanced size; mnemonic OK (18+ words) |
| `pqc.AlgMLDSA87` | `ML-DSA-87` | 5 | Highest of the three; mnemonic OK (24 words) |

**Falcon** — sign/verify only; no mnemonic

| Constant | Value | Notes |
| --- | --- | --- |
| `pqc.AlgFalcon512` | `Falcon-512` | Variable-length signatures |
| `pqc.AlgFalcon1024` | `Falcon-1024` | Variable-length signatures |
| `pqc.AlgFalconPadded512` | `Falcon-padded-512` | Fixed-length padded signatures |
| `pqc.AlgFalconPadded1024` | `Falcon-padded-1024` | Fixed-length padded signatures |

**SLH-DSA (FIPS 205), pure** — sign/verify only; no mnemonic

`S` is small (slower sign), `F` is fast (larger signatures). NIST categories: 128 → 1, 192 → 3, 256 → 5.

| Constant | Value |
| --- | --- |
| `pqc.AlgSLHDSAPureSHA2_128S` | `SLH_DSA_PURE_SHA2_128S` |
| `pqc.AlgSLHDSAPureSHA2_128F` | `SLH_DSA_PURE_SHA2_128F` |
| `pqc.AlgSLHDSAPureSHA2_192S` | `SLH_DSA_PURE_SHA2_192S` |
| `pqc.AlgSLHDSAPureSHA2_192F` | `SLH_DSA_PURE_SHA2_192F` |
| `pqc.AlgSLHDSAPureSHA2_256S` | `SLH_DSA_PURE_SHA2_256S` |
| `pqc.AlgSLHDSAPureSHA2_256F` | `SLH_DSA_PURE_SHA2_256F` |
| `pqc.AlgSLHDSAPureSHAKE_128S` | `SLH_DSA_PURE_SHAKE_128S` |
| `pqc.AlgSLHDSAPureSHAKE_128F` | `SLH_DSA_PURE_SHAKE_128F` |
| `pqc.AlgSLHDSAPureSHAKE_192S` | `SLH_DSA_PURE_SHAKE_192S` |
| `pqc.AlgSLHDSAPureSHAKE_192F` | `SLH_DSA_PURE_SHAKE_192F` |
| `pqc.AlgSLHDSAPureSHAKE_256S` | `SLH_DSA_PURE_SHAKE_256S` |
| `pqc.AlgSLHDSAPureSHAKE_256F` | `SLH_DSA_PURE_SHAKE_256F` |

Names outside this list (MAYO, CROSS, UOV, SNOVA, MQOM, SLH-DSA prehash, Dilithium, SPHINCS+) return `ErrUnsupportedAlgorithm`. List the accepted, currently linked set with `pqc.EnabledAlgorithms()`.
