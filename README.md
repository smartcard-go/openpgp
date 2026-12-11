# smartcard-go/openpgp

Pure-Go (`CGO_ENABLED=0`) OpenPGP Smart Card 3.4 SDK (`D2 76 00 01 24 01`), virtual card emulator (`openpgptest`), and CLI (`cmd/openpgp`) built on [`github.com/smartcard-go/iso7816`](https://github.com/smartcard-go/iso7816) and [`github.com/smartcard-go/pcsc`](https://github.com/smartcard-go/pcsc).

Works with **any** compliant OpenPGP smart card (Nitrokey, Gnuk, SmartPGP, JavaCard OpenPGP, YubiKey, etc.). For YubiKey-specific extensions (hardware attestation, UIF touch policies, SCP03/SCP11), see [`github.com/smartcard-go/yubikey/openpgp`](https://github.com/smartcard-go/yubikey).

## Packages

- **`openpgp`** (`github.com/smartcard-go/openpgp`): Standard OpenPGP Smart Card 3.4 client supporting `Info`, `VerifyPIN`, `ChangePIN`, `ResetRetryCounter`, `SetForceSig`, `SetCardholderName`, `SetPublicKeyURL`, `SetAlgorithm`, `GenerateKey`, `PublicKey`, `Sign`, `Decrypt`, `Authenticate`, `GetData`/`PutData`, and `Reset`.
- **`openpgptest`** (`github.com/smartcard-go/openpgp/openpgptest`): In-memory OpenPGP Smart Card 3.4 emulator for offline testing with `go test -race` and `pcsctest`.
- **`cmd/openpgp`**: Simple, idiomatic Cobra CLI with dynamic PC/SC reader, slot, algorithm, and file-extension shell completions.

## Quick Start

```bash
go build ./cmd/openpgp
./openpgp readers
./openpgp info
./openpgp cardholder set-name "Doe<<Jane"
./openpgp keys generate sig --algorithm ed25519
./openpgp keys export sig --out sig.pub
./openpgp pin change user
```
