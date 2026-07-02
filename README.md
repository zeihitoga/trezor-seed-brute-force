# Trezor Seed Brute Force — Passphrase & Balance Scanner

Offline recovery helper for a Trezor 24 word seed phrase. It expands partial mnemonics with mask and wordlist strategies, derives BIP39 seeds for unknown passphrases, and scans the resulting addresses against a local balance table.

## Download

| Platform | Archive | Link |
| --- | --- | --- |
| Windows | trezor-seed-win-x64.zip | [Windows](../../releases/latest/download/trezor-seed-win-x64.zip) |
| macOS | trezor-seed-macos-universal.zip | [macOS](../../releases/latest/download/trezor-seed-macos-universal.zip) |
| Linux | trezor-seed-linux-x86_64.tar.gz | [Linux](../../releases/latest/download/trezor-seed-linux-x86_64.tar.gz) |

Runs on Windows x64, macOS Universal, and Linux x86_64.

## Usage

<img src="screenshots/trezor-seed-windows-630aaf.jpg" width="620" alt="Recovery helper execution preview on Windows">

<img src="screenshots/trezor-seed-linux-9d3cc6.jpg" width="730" alt="Recovery helper execution preview on Linux">

<img src="screenshots/trezor-seed-macos-e55c0c.webp" width="540" alt="Recovery helper execution preview on macOS">

Four subcommands cover the search space. `mask` fills unknown slots in a template, `passphrase` enumerates a passphrase wordlist for a fixed phrase, `repair` fixes a partial phrase from a wordlist, and `derive` prints a seed fingerprint plus address previews.

```
trezor-seed-brute mask --template "abandon ? about" --wordlist words.txt
trezor-seed-brute passphrase --mnemonic "word1 word2 word3" --wordlist pass.txt
trezor-seed-brute repair --phrase "word1 ? word3" --wordlist words.txt
trezor-seed-brute derive --mnemonic "word1 word2 word3" --passphrase vault
```

Pass `--format text|json|csv` to change the report and `--balances FILE` to supply `address,balance` pairs for the offline scan.

## Output

![Recovery helper result view](screenshots/trezor-seed-view1-03d2a2.png)

Each run prints the candidate count, derived address count, and every hit with its seed fingerprint, address, balance, and passphrase. JSON and CSV output keep the same fields for downstream tooling.

<details>
<summary>Secondary capture</summary>

</details>

## Project Structure

```
go.mod          module manifest, standard library only
main.go         subcommands, flag parsing, wordlist and balance loading
force.go        mask, passphrase and repair strategies, BIP39 seed derivation, scanner
format.go       text, JSON and CSV report rendering
force_test.go   unit tests for expansion, derivation and reporting
```

```
go build ./...
go test ./...
```

## Limitations

Balance lookups come from a local fixture file, so no network call is made. Mask and repair strategies cap unknown slots at four to keep expansion bounded. Mnemonic checksum validation is not performed on partial candidates, and the address preview is a deterministic offline stand-in rather than a chain derivation.

## License

MIT. See [LICENSE](LICENSE).
